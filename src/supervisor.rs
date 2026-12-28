//! Confined Frida stdio JSON-RPC worker supervisor (`FridaWorkerSupervisor`) with
//! async lifecycle fencing, atomic capacity reservations, isolated local vs confined-remote
//! worker pools, monotonic worker generation tracking, pre-attach target identity allowlist
//! verification, session/script/hook ownership fencing, and injectable [`FridaWorkerTransport`].

pub mod mock_transport;
mod ops;
pub mod ownership;
pub mod protocol;
mod sessions;
pub mod stdio_transport;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{AuthorizationBinding, CapabilitySpec, SessionId, TrustClass};
use oms_sdk::CancelSignal;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

pub use self::{
    mock_transport::{MockFridaWorkerTransport, RecordedWorkerRequest},
    ownership::{SessionAuthorityMeta, SessionLifecycleKind, SessionOwnershipTable, WorkerScope},
    protocol::{
        BoundedEventRing, WorkerInboundFrame, WorkerRequestFrame, validate_worker_ready_info,
    },
    stdio_transport::{
        ConfinedStdioWorkerTransport, StdioWorkerConfig, build_worker_confinement_policy,
    },
};
use crate::{
    error::FridaError,
    policy::{FridaToolConfig, normalize_device_key},
    types::{FridaWorkerLiveState, WorkerReadyInfo},
    worker_script::FRIDA_PROTOCOL_VERSION,
};

/// Pluggable async transport backing [`FridaWorkerSupervisor`].
#[async_trait]
pub trait FridaWorkerTransport: Send + Sync {
    /// Ensure the worker process or backing transport is started and handshake-verified.
    async fn ensure_started(
        &self,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<WorkerReadyInfo, FridaError>;

    /// Issue a single JSON-RPC worker operation with an explicit deadline and cancel signal.
    async fn request(
        &self,
        op: &str,
        params: Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Value, FridaError>;

    /// Gracefully shut down and terminate the worker process.
    async fn shutdown(&self, timeout: Duration) -> Result<(), FridaError>;

    /// Snapshot of live transport status counters.
    fn live_state(&self) -> FridaWorkerLiveState;
}

/// Parameters for [`FridaWorkerSupervisor::attach`].
#[derive(Debug, Clone)]
pub struct AttachProcessParams<'a> {
    pub device: Option<&'a str>,
    pub pid: Option<u32>,
    pub name: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub granted_capabilities: &'a [CapabilitySpec],
    pub binding: Option<&'a AuthorizationBinding>,
}

/// Parameters for [`FridaWorkerSupervisor::spawn_process`].
#[derive(Debug, Clone)]
pub struct SpawnProcessParams {
    pub device: Option<String>,
    pub program: String,
    pub target_id: String,
    pub args: Option<Vec<String>>,
    pub cwd: Option<String>,
    pub env: Option<BTreeMap<String, String>>,
}

/// Parameters for [`FridaWorkerSupervisor::install_hook`].
#[derive(Debug, Clone)]
pub struct InstallHookParams {
    pub session: String,
    pub target: String,
    pub nargs: Option<usize>,
    pub strings: Option<Vec<usize>>,
    pub backtrace: bool,
    pub retval: bool,
}

/// Parameters for [`FridaWorkerSupervisor::drain_messages`].
#[derive(Debug, Clone)]
pub struct DrainMessagesParams {
    pub session: Option<String>,
    pub limit: Option<usize>,
    pub since: Option<u64>,
    pub clear: bool,
}

/// Parameters for [`FridaWorkerSupervisor::exports`] and [`FridaWorkerSupervisor::symbols`].
#[derive(Debug, Clone, Copy)]
pub struct ModuleQueryParams<'a> {
    pub session: &'a str,
    pub module: &'a str,
    pub filter: Option<&'a str>,
    pub limit: Option<usize>,
}

/// Parameters for [`FridaWorkerSupervisor::scan_memory`].
#[derive(Debug, Clone, Copy)]
pub struct ScanMemoryParams<'a> {
    pub session: &'a str,
    pub target: &'a str,
    pub size: usize,
    pub pattern: &'a str,
    pub limit: Option<usize>,
}

/// Long-lived Frida worker supervisor coordinating isolated local/remote worker lifecycles,
/// async lifecycle fencing, atomic capacity reservations, and typed RPC calls across all 27
/// actions.
pub struct FridaWorkerSupervisor {
    pub(super) config: FridaToolConfig,
    custom_transport: Option<Arc<dyn FridaWorkerTransport>>,
    local_transport: Arc<ConfinedStdioWorkerTransport>,
    remote_transports: Mutex<BTreeMap<String, Arc<ConfinedStdioWorkerTransport>>>,
    pub(super) ownership: Arc<Mutex<SessionOwnershipTable>>,
    lifecycle: RwLock<()>,
}

impl std::fmt::Debug for FridaWorkerSupervisor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FridaWorkerSupervisor")
            .field("config", &self.config)
            .field("live", &self.live_state())
            .finish_non_exhaustive()
    }
}

impl FridaWorkerSupervisor {
    /// Construct a supervisor using `config.transport` if provided, or isolated confined stdio
    /// JSON-RPC worker transports (local `allow_network = false`, per-origin confined remote
    /// workers with `allow_network = true` and `allow_unix_sockets = false`).
    pub fn new(config: FridaToolConfig) -> Self {
        let local_transport = Arc::new(ConfinedStdioWorkerTransport::new(
            StdioWorkerConfig::for_local(&config),
        ));
        let custom_transport = config.transport.clone();
        Self {
            config,
            custom_transport,
            local_transport,
            remote_transports: Mutex::new(BTreeMap::new()),
            ownership: Arc::new(Mutex::new(SessionOwnershipTable::default())),
            lifecycle: RwLock::new(()),
        }
    }

    /// Construct a supervisor backed by an explicit [`FridaWorkerTransport`].
    ///
    /// Records the custom transport on `config` so [`Self::effective_trust_class`] always
    /// enforces [`TrustClass::PrivilegedService`] rather than [`TrustClass::ConfinedNative`].
    pub fn with_transport(
        mut config: FridaToolConfig,
        transport: Arc<dyn FridaWorkerTransport>,
    ) -> Self {
        let local_transport = Arc::new(ConfinedStdioWorkerTransport::new(
            StdioWorkerConfig::for_local(&config),
        ));
        config.transport = Some(Arc::clone(&transport));
        Self {
            config,
            custom_transport: Some(transport),
            local_transport,
            remote_transports: Mutex::new(BTreeMap::new()),
            ownership: Arc::new(Mutex::new(SessionOwnershipTable::default())),
            lifecycle: RwLock::new(()),
        }
    }

    /// Return the enforceable [`TrustClass`] for this supervisor.
    pub const fn effective_trust_class(&self) -> TrustClass {
        if self.custom_transport.is_some() {
            return TrustClass::PrivilegedService;
        }
        self.config.effective_trust_class()
    }

    /// Return the module identifier matching [`Self::effective_trust_class`].
    pub const fn effective_module_id(&self) -> &'static str {
        if self.custom_transport.is_some() {
            return crate::UNCONFINED_MODULE_ID;
        }
        self.config.effective_module_id()
    }

    /// Snapshot of live worker counters for the primary/local transport.
    pub fn live_state(&self) -> FridaWorkerLiveState {
        if let Some(ref custom) = self.custom_transport {
            return custom.live_state();
        }
        self.local_transport.live_state()
    }

    /// Snapshot of live worker counters for a specific [`WorkerScope`].
    pub fn live_state_for_scope(&self, scope: &WorkerScope) -> FridaWorkerLiveState {
        if let Some(ref custom) = self.custom_transport {
            return custom.live_state();
        }
        match scope {
            WorkerScope::Local => self.local_transport.live_state(),
            WorkerScope::Remote(key) => self
                .remote_transports
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key)
                .map_or_else(FridaWorkerLiveState::default, |transport| {
                    transport.live_state()
                }),
        }
    }

    /// Return the [`StdioWorkerConfig`] that will be used for a remote device selector.
    pub fn remote_worker_config(&self, device: &str) -> StdioWorkerConfig {
        let key = normalize_device_key(Some(device));
        StdioWorkerConfig::for_remote(&self.config, &key)
    }

    /// Ensure the local/default worker is running and verified via `ping`.
    pub async fn ensure_started(
        &self,
        cancel: &CancelSignal,
    ) -> Result<WorkerReadyInfo, FridaError> {
        self.ensure_started_for_scope(&WorkerScope::Local, cancel)
            .await
            .map(|(ready, _gen)| ready)
    }

    /// Ensure the worker for `scope` is running and verified via `ping`, returning its
    /// [`WorkerReadyInfo`] and live monotonic worker generation without wiping active sessions
    /// belonging to the current generation.
    pub async fn ensure_started_for_scope(
        &self,
        scope: &WorkerScope,
        cancel: &CancelSignal,
    ) -> Result<(WorkerReadyInfo, u64), FridaError> {
        let (_guard, _transport, ready, generation) = self
            .ensure_started_and_fence_read(scope, self.config.start_timeout, cancel)
            .await?;
        Ok((ready, generation))
    }

    /// Administrative shutdown tearing down all worker transports (local and remote) and clearing
    /// all session ownership state atomically under the exclusive async lifecycle lock.
    pub async fn shutdown_all(&self) -> Result<(), FridaError> {
        let _write_guard = self.lifecycle.write().await;
        self.shutdown_all_locked().await
    }

    /// Stop all worker transports on behalf of `caller`, atomically fenced against concurrent
    /// `attach`, `spawn`, and startup operations. Fails closed (`ForeignOwnerConflict`) if
    /// another OMS session owns an active or in-flight reserved Frida session.
    pub async fn stop_for_session(&self, caller: SessionId) -> Result<(), FridaError> {
        let _write_guard = self.lifecycle.write().await;
        self.reconcile_all_scopes();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((resource, owner)) = table.first_foreign_active_or_reserved_session(caller)
            {
                return Err(FridaError::ForeignOwnerConflict {
                    resource,
                    owner,
                    attempted: caller,
                });
            }
        }
        self.shutdown_all_locked().await
    }

    /// Verify and return persistent [`SessionAuthorityMeta`] for `session` owned by `caller`,
    /// failing closed on unknown sessions, foreign owners, or retired worker generations.
    pub fn session_authority_for_caller(
        &self,
        caller: SessionId,
        session: &str,
    ) -> Result<SessionAuthorityMeta, FridaError> {
        let scope = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_scope(session);
        let live_gen = scope
            .as_ref()
            .and_then(|worker_scope| self.live_generation_and_reconcile(worker_scope));
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_authority(session, caller, live_gen)
    }

    /// Verify and return `(frida_session_id, SessionAuthorityMeta)` for `script_id` owned by
    /// `caller`, failing closed on foreign owners or retired worker generations.
    pub fn script_authority_for_caller(
        &self,
        caller: SessionId,
        script_id: &str,
    ) -> Result<(String, SessionAuthorityMeta), FridaError> {
        let scope = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .script_scope(script_id);
        let live_gen = scope
            .as_ref()
            .and_then(|worker_scope| self.live_generation_and_reconcile(worker_scope));
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .script_authority(script_id, caller, live_gen)
    }

    /// Return all live-generation sessions `(session_id, meta)` owned by `caller`.
    pub fn owned_sessions_for_caller(
        &self,
        caller: SessionId,
    ) -> Vec<(String, SessionAuthorityMeta)> {
        self.reconcile_all_scopes();
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .owned_sessions(caller)
    }

    /// Peek persistent [`SessionAuthorityMeta`] for `invocation_capabilities`.
    pub fn peek_session_authority(&self, session: &str) -> Option<SessionAuthorityMeta> {
        self.reconcile_all_scopes();
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peek_session_authority(session)
    }

    /// Peek persistent `(session_id, SessionAuthorityMeta)` for `script_id` for
    /// `invocation_capabilities`.
    pub fn peek_script_authority(&self, script_id: &str) -> Option<(String, SessionAuthorityMeta)> {
        self.reconcile_all_scopes();
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peek_script_authority(script_id)
    }

    pub(crate) const fn has_custom_transport(&self) -> bool {
        self.custom_transport.is_some()
    }

    pub(super) fn transport_for_scope(
        &self,
        scope: &WorkerScope,
    ) -> Result<Arc<dyn FridaWorkerTransport>, FridaError> {
        if let Some(ref custom) = self.custom_transport {
            return Ok(Arc::clone(custom));
        }
        match scope {
            WorkerScope::Local => {
                Ok(Arc::clone(&self.local_transport) as Arc<dyn FridaWorkerTransport>)
            }
            WorkerScope::Remote(key) => {
                let mut map = self
                    .remote_transports
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(existing) = map.get(key) {
                    return Ok(Arc::clone(existing) as Arc<dyn FridaWorkerTransport>);
                }
                if map.len() >= self.config.max_active_sessions.max(1) {
                    return Err(FridaError::LimitExceeded(format!(
                        "maximum concurrent remote worker scope limit ({}) reached",
                        self.config.max_active_sessions
                    )));
                }
                let transport = Arc::new(ConfinedStdioWorkerTransport::new(
                    StdioWorkerConfig::for_remote(&self.config, key),
                ));
                map.insert(key.clone(), Arc::clone(&transport));
                Ok(transport as Arc<dyn FridaWorkerTransport>)
            }
        }
    }

    pub(super) fn require_running_transport(
        &self,
        scope: &WorkerScope,
    ) -> Result<(Arc<dyn FridaWorkerTransport>, u64), FridaError> {
        let transport = self.transport_for_scope(scope)?;
        let live = transport.live_state();
        if !live.running {
            self.evict_stale_for_scope(scope, None);
            return Err(FridaError::WorkerNotRunning(format!(
                "Frida worker for scope `{}` is not running",
                scope.domain_suffix()
            )));
        }
        self.evict_stale_for_scope(scope, Some(live.generation));
        Ok((transport, live.generation))
    }

    pub(super) fn verified_session_transport(
        &self,
        caller: SessionId,
        session: &str,
    ) -> Result<(Arc<dyn FridaWorkerTransport>, SessionAuthorityMeta), FridaError> {
        let scope = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_scope(session)
            .ok_or_else(|| FridaError::NotFound(format!("unknown Frida session `{session}`")))?;
        let live_gen = self.live_generation_and_reconcile(&scope);
        let meta = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_authority(session, caller, live_gen)?;
        let (transport, running_gen) = self.require_running_transport(&scope)?;
        if meta.worker_generation != running_gen {
            return Err(FridaError::NotFound(format!(
                "Frida session `{session}` belonged to retired worker generation {}",
                meta.worker_generation
            )));
        }
        Ok((transport, meta))
    }

    pub(super) fn verified_script_transport(
        &self,
        caller: SessionId,
        script_id: &str,
    ) -> Result<(Arc<dyn FridaWorkerTransport>, String, SessionAuthorityMeta), FridaError> {
        let scope = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .script_scope(script_id)
            .ok_or_else(|| FridaError::NotFound(format!("unknown Frida script `{script_id}`")))?;
        let live_gen = self.live_generation_and_reconcile(&scope);
        let (sid, meta) = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .script_authority(script_id, caller, live_gen)?;
        let (transport, running_gen) = self.require_running_transport(&scope)?;
        if meta.worker_generation != running_gen {
            return Err(FridaError::NotFound(format!(
                "Frida script `{script_id}` belonged to retired worker generation {}",
                meta.worker_generation
            )));
        }
        Ok((transport, sid, meta))
    }

    pub(super) async fn acquire_lifecycle_read(
        &self,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<RwLockReadGuard<'_, ()>, FridaError> {
        if cancel.is_cancelled() {
            return Err(FridaError::Cancelled(
                "frida operation cancelled before acquiring lifecycle fence".to_owned(),
            ));
        }
        let mut cancel_watch = cancel.clone();
        tokio::select! {
            biased;
            () = cancel_watch.cancelled() => Err(FridaError::Cancelled(
                "frida operation cancelled while waiting for lifecycle fence".to_owned(),
            )),
            timed = tokio::time::timeout(timeout, self.lifecycle.read()) => timed.map_err(|_| {
                FridaError::TimedOut("timed out acquiring worker lifecycle fence".to_owned())
            }),
        }
    }

    async fn acquire_lifecycle_write(
        &self,
        cancel: &CancelSignal,
    ) -> Result<RwLockWriteGuard<'_, ()>, FridaError> {
        if cancel.is_cancelled() {
            return Err(FridaError::Cancelled(
                "frida lifecycle transition cancelled".to_owned(),
            ));
        }
        let mut cancel_watch = cancel.clone();
        tokio::select! {
            biased;
            () = cancel_watch.cancelled() => Err(FridaError::Cancelled(
                "frida lifecycle transition cancelled while waiting".to_owned(),
            )),
            guard = self.lifecycle.write() => Ok(guard),
        }
    }

    pub(super) async fn ensure_started_and_fence_read(
        &self,
        scope: &WorkerScope,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<
        (
            RwLockReadGuard<'_, ()>,
            Arc<dyn FridaWorkerTransport>,
            WorkerReadyInfo,
            u64,
        ),
        FridaError,
    > {
        let transport = self.transport_for_scope(scope)?;
        {
            let read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
            let live = transport.live_state();
            if live.running {
                let ready = WorkerReadyInfo {
                    protocol: FRIDA_PROTOCOL_VERSION,
                    frida_version: live.frida_version.unwrap_or_default(),
                    python: String::new(),
                    executable: live.python.unwrap_or_default(),
                };
                self.evict_stale_for_scope(scope, Some(live.generation));
                return Ok((read_guard, transport, ready, live.generation));
            }
        }
        let write_guard = self.acquire_lifecycle_write(cancel).await?;
        let ready = transport
            .ensure_started(self.config.start_timeout, cancel)
            .await?;
        let live = transport.live_state();
        if !live.running {
            return Err(FridaError::WorkerNotRunning(
                "Frida worker did not stay running after startup handshake".to_owned(),
            ));
        }
        self.evict_stale_for_scope(scope, Some(live.generation));
        let read_guard = write_guard.downgrade();
        Ok((read_guard, transport, ready, live.generation))
    }

    fn evict_stale_for_scope(&self, scope: &WorkerScope, live_generation: Option<u64>) {
        let mut table = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.custom_transport.is_some() {
            match live_generation {
                Some(gen_id) => table.evict_all_stale_generation(gen_id),
                None => table.clear_all(),
            }
        } else {
            table.evict_scope_stale(scope, live_generation);
        }
    }

    fn live_generation_and_reconcile(&self, scope: &WorkerScope) -> Option<u64> {
        let live = self.live_state_for_scope(scope);
        let active_gen = live.running.then_some(live.generation);
        self.evict_stale_for_scope(scope, active_gen);
        active_gen
    }

    pub(super) fn reconcile_all_scopes(&self) {
        if self.custom_transport.is_some() {
            let live = self.live_state();
            self.evict_stale_for_scope(
                &WorkerScope::Local,
                live.running.then_some(live.generation),
            );
            return;
        }
        let _ = self.live_generation_and_reconcile(&WorkerScope::Local);
        let remote_keys: Vec<String> = self
            .remote_transports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        for key in remote_keys {
            let _ = self.live_generation_and_reconcile(&WorkerScope::Remote(key));
        }
    }

    async fn shutdown_all_locked(&self) -> Result<(), FridaError> {
        let mut first_err: Option<FridaError> = None;
        if let Some(ref custom) = self.custom_transport {
            if let Err(err) = custom.shutdown(self.config.shutdown_timeout).await {
                first_err = Some(err);
            }
        } else {
            if let Err(err) = self
                .local_transport
                .shutdown(self.config.shutdown_timeout)
                .await
            {
                first_err = Some(err);
            }
            let remotes: Vec<Arc<ConfinedStdioWorkerTransport>> = {
                let mut map = self
                    .remote_transports
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                std::mem::take(&mut *map).into_values().collect()
            };
            for remote in remotes {
                if let Err(err) = remote.shutdown(self.config.shutdown_timeout).await {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear_all();
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(super) async fn request_raw_on(
        &self,
        transport: &Arc<dyn FridaWorkerTransport>,
        scope: &WorkerScope,
        op: &str,
        params: Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Value, FridaError> {
        let result = transport.request(op, params, timeout, cancel).await;
        if let Err(ref error) = result {
            let live = transport.live_state();
            if !live.running
                || matches!(
                    error,
                    FridaError::WorkerNotRunning(_) | FridaError::TransportClosed(_)
                )
            {
                self.evict_stale_for_scope(scope, None);
            }
        }
        result
    }

    pub(super) async fn call_json_on<T: DeserializeOwned>(
        &self,
        transport: &Arc<dyn FridaWorkerTransport>,
        scope: &WorkerScope,
        op: &str,
        params: Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<T, FridaError> {
        let value = self
            .request_raw_on(transport, scope, op, params, timeout, cancel)
            .await?;
        serde_json::from_value(value).map_err(|error| {
            FridaError::WorkerProtocol(format!(
                "malformed `{op}` response from Frida worker: {error}"
            ))
        })
    }
}
