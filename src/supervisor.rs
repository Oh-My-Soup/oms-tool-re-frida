//! Confined Frida stdio JSON-RPC worker supervisor (`FridaWorkerSupervisor`) with
//! session/script/hook ownership fencing, bounded resource caps (`CS-37`), RPC deadlines,
//! and injectable [`FridaWorkerTransport`].

pub mod mock_transport;
pub mod ownership;
pub mod protocol;
pub mod stdio_transport;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::SessionId;
use oms_sdk::CancelSignal;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub use self::{
    mock_transport::{MockFridaWorkerTransport, RecordedWorkerRequest},
    ownership::SessionOwnershipTable,
    protocol::{BoundedEventRing, WorkerInboundFrame, WorkerRequestFrame},
    stdio_transport::{
        ConfinedStdioWorkerTransport, StdioWorkerConfig, build_worker_confinement_policy,
    },
};
use crate::{
    error::FridaError,
    policy::FridaToolConfig,
    types::{
        FridaApplicationInfo, FridaDeviceInfo, FridaExportInfo, FridaHookInfo, FridaMemoryRead,
        FridaMemoryWriteResult, FridaMessagesDrain, FridaModuleInfo, FridaProcessInfo,
        FridaRangeInfo, FridaResolvedSymbol, FridaRuntimeSnapshot, FridaScanMatch, FridaScriptInfo,
        FridaSessionInfo, FridaThreadInfo, FridaWorkerLiveState, WorkerReadyInfo,
    },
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

/// Parameters for [`FridaWorkerSupervisor::spawn_process`].
#[derive(Debug, Clone)]
pub struct SpawnProcessParams {
    pub device: Option<String>,
    pub program: String,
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

/// Long-lived Frida worker supervisor coordinating worker lifecycle, session ownership fencing,
/// and typed RPC calls across all 27 actions.
pub struct FridaWorkerSupervisor {
    config: FridaToolConfig,
    transport: Arc<dyn FridaWorkerTransport>,
    ownership: Mutex<SessionOwnershipTable>,
}

impl std::fmt::Debug for FridaWorkerSupervisor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FridaWorkerSupervisor")
            .field("config", &self.config)
            .field("live", &self.transport.live_state())
            .finish_non_exhaustive()
    }
}

impl FridaWorkerSupervisor {
    /// Construct a supervisor using `config.transport` if provided, or the default confined
    /// stdio JSON-RPC worker transport.
    pub fn new(config: FridaToolConfig) -> Self {
        let transport: Arc<dyn FridaWorkerTransport> =
            config.transport.clone().unwrap_or_else(|| {
                Arc::new(ConfinedStdioWorkerTransport::new(StdioWorkerConfig {
                    workspace_dir: config.workspace_dir.clone(),
                    python_executable: config.python_executable.clone(),
                    execution_mode: config.execution_mode,
                    authorization_domain_id: config.authorization_domain_id.clone(),
                    allowed_env: config.allowed_env.clone(),
                    max_frame_bytes: config.max_worker_frame_bytes,
                    max_buffered_messages: config.max_buffered_messages,
                    max_buffered_event_bytes: config.max_buffered_event_bytes,
                    allow_network: false,
                }))
            });
        Self::with_transport(config, transport)
    }

    /// Construct a supervisor backed by an explicit [`FridaWorkerTransport`].
    pub fn with_transport(
        config: FridaToolConfig,
        transport: Arc<dyn FridaWorkerTransport>,
    ) -> Self {
        Self {
            config,
            transport,
            ownership: Mutex::new(SessionOwnershipTable::default()),
        }
    }

    /// Snapshot of live worker counters.
    pub fn live_state(&self) -> FridaWorkerLiveState {
        self.transport.live_state()
    }

    /// Ensure the backing worker is running and verified via `ping`.
    ///
    /// Clears any stale session ownership records if the worker had crashed or been retired
    /// before this startup so restarted workers never collide with old IDs.
    pub async fn ensure_started(
        &self,
        cancel: &CancelSignal,
    ) -> Result<WorkerReadyInfo, FridaError> {
        let was_running = self.transport.live_state().running;
        if !was_running {
            self.clear_ownership();
        }
        let ready = self
            .transport
            .ensure_started(self.config.start_timeout, cancel)
            .await?;
        if !was_running {
            self.clear_ownership();
        }
        Ok(ready)
    }

    /// Administrative shutdown tearing down the worker and clearing all session ownership state.
    pub async fn shutdown_all(&self) -> Result<(), FridaError> {
        let res = self.transport.shutdown(self.config.shutdown_timeout).await;
        self.clear_ownership();
        res
    }

    /// Stop the worker on behalf of `caller`, failing closed if another OMS session owns an
    /// active Frida session (`ForeignOwnerConflict`).
    pub async fn stop_for_session(&self, caller: SessionId) -> Result<(), FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((resource, owner)) = table.first_foreign_active_session(caller) {
                return Err(FridaError::ForeignOwnerConflict {
                    resource,
                    owner,
                    attempted: caller,
                });
            }
        }
        self.shutdown_all().await
    }

    pub async fn devices(
        &self,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaDeviceInfo>, FridaError> {
        self.call_json("devices", json!({}), timeout, cancel).await
    }

    pub async fn processes(
        &self,
        device: Option<&str>,
        filter: Option<&str>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaProcessInfo>, FridaError> {
        self.call_json(
            "processes",
            json!({ "device": device, "filter": filter }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn applications(
        &self,
        device: Option<&str>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaApplicationInfo>, FridaError> {
        self.call_json("applications", json!({ "device": device }), timeout, cancel)
            .await
    }

    pub async fn attach(
        &self,
        caller: SessionId,
        device: Option<&str>,
        pid: Option<u32>,
        name: Option<&str>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaSessionInfo, FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            table.ensure_session_capacity(self.config.max_active_sessions)?;
        }
        let info: FridaSessionInfo = self
            .call_json(
                "attach",
                json!({ "device": device, "pid": pid, "name": name }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .register_session(info.id.clone(), caller);
        Ok(info)
    }

    pub async fn spawn_process(
        &self,
        caller: SessionId,
        params: SpawnProcessParams,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaSessionInfo, FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            table.ensure_session_capacity(self.config.max_active_sessions)?;
        }
        let info: FridaSessionInfo = self
            .call_json(
                "spawn",
                json!({
                    "device": params.device,
                    "program": params.program,
                    "args": params.args,
                    "cwd": params.cwd,
                    "env": params.env,
                }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .register_session(info.id.clone(), caller);
        Ok(info)
    }

    pub async fn resume(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaSessionInfo, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json("resume", json!({ "session": session }), timeout, cancel)
            .await
    }

    pub async fn kill(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<u32, FridaError> {
        self.verify_session_owner(session, caller)?;
        let resp: Value = self
            .request_raw("kill", json!({ "session": session }), timeout, cancel)
            .await?;
        let killed = resp
            .get("killed")
            .and_then(Value::as_u64)
            .and_then(|val| u32::try_from(val).ok())
            .ok_or_else(|| {
                FridaError::WorkerProtocol("worker `kill` response missing numeric `killed`".into())
            })?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_session_detached(session, caller)?;
        Ok(killed)
    }

    pub async fn detach(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<String, FridaError> {
        self.verify_session_owner(session, caller)?;
        let resp: Value = self
            .request_raw("detach", json!({ "session": session }), timeout, cancel)
            .await?;
        let detached = resp
            .get("detached")
            .and_then(Value::as_str)
            .unwrap_or(session)
            .to_owned();
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_session_detached(session, caller)?;
        Ok(detached)
    }

    /// Return a runtime snapshot filtered strictly to sessions, scripts, and hooks owned by `caller`.
    pub async fn sessions(
        &self,
        caller: SessionId,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaRuntimeSnapshot, FridaError> {
        let mut snapshot: FridaRuntimeSnapshot = self
            .call_json("sessions", json!({}), timeout, cancel)
            .await?;
        let owned = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .owned_session_ids(caller);
        snapshot.sessions.retain(|entry| owned.contains(&entry.id));
        snapshot
            .scripts
            .retain(|entry| owned.contains(&entry.session));
        snapshot
            .hooks
            .retain(|entry| owned.contains(&entry.session));
        Ok(snapshot)
    }

    pub async fn load_script(
        &self,
        caller: SessionId,
        session: &str,
        source: &str,
        name: Option<&str>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaScriptInfo, FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            table.ensure_script_capacity(session, caller, self.config.max_scripts_per_session)?;
        }
        let loaded: FridaScriptInfo = self
            .call_json(
                "load",
                json!({ "session": session, "source": source, "name": name }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .register_script(session, loaded.id.clone());
        Ok(loaded)
    }

    pub async fn unload_script(
        &self,
        caller: SessionId,
        script_id: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<String, FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            table.verify_script_owner(script_id, caller)?;
        }
        let _resp: Value = self
            .request_raw("unload", json!({ "script": script_id }), timeout, cancel)
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_script(script_id, caller)?;
        Ok(script_id.to_owned())
    }

    pub async fn call_script(
        &self,
        caller: SessionId,
        script_id: &str,
        method: &str,
        call_args: Vec<Value>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Value, FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            table.verify_script_owner(script_id, caller)?;
        }
        self.request_raw(
            "call",
            json!({ "script": script_id, "method": method, "args": call_args }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn eval_script(
        &self,
        caller: SessionId,
        session: &str,
        source: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Value, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.request_raw(
            "eval",
            json!({ "session": session, "source": source }),
            timeout,
            cancel,
        )
        .await
    }

    /// Drain buffered asynchronous messages strictly scoped to `caller`'s owned Frida sessions.
    pub async fn drain_messages(
        &self,
        caller: SessionId,
        params: DrainMessagesParams,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaMessagesDrain, FridaError> {
        if let Some(ref target_session) = params.session {
            self.verify_session_owner(target_session, caller)?;
            return self
                .call_json(
                    "messages",
                    json!({
                        "session": target_session,
                        "limit": params.limit,
                        "since": params.since,
                        "clear": params.clear,
                    }),
                    timeout,
                    cancel,
                )
                .await;
        }

        // Unfiltered drain: iterate caller-owned sessions so `clear: true` never wipes a foreign
        // OMS session's unread events.
        let owned = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .owned_session_ids(caller);
        if owned.is_empty() {
            return Ok(FridaMessagesDrain {
                messages: Vec::new(),
                returned: 0,
                matched: 0,
                dropped: 0,
                cursor: params.since.unwrap_or(0),
            });
        }

        let max_total = params
            .limit
            .unwrap_or(self.config.max_buffered_messages)
            .clamp(1, self.config.max_buffered_messages);
        let mut combined = Vec::new();
        let mut total_matched = 0usize;
        let mut max_dropped = 0u64;
        let mut max_cursor = params.since.unwrap_or(0);

        for sid in owned {
            let remaining = max_total.saturating_sub(combined.len());
            if remaining == 0 {
                break;
            }
            let part: FridaMessagesDrain = self
                .call_json(
                    "messages",
                    json!({
                        "session": sid,
                        "limit": remaining,
                        "since": params.since,
                        "clear": params.clear,
                    }),
                    timeout,
                    cancel,
                )
                .await?;
            total_matched = total_matched.saturating_add(part.matched);
            max_dropped = max_dropped.max(part.dropped);
            max_cursor = max_cursor.max(part.cursor);
            combined.extend(part.messages);
        }
        combined.sort_by_key(|record| record.seq);
        combined.truncate(max_total);
        if let Some(last) = combined.last() {
            max_cursor = max_cursor.max(last.seq);
        }
        let returned = combined.len();
        Ok(FridaMessagesDrain {
            messages: combined,
            returned,
            matched: total_matched,
            dropped: max_dropped,
            cursor: max_cursor,
        })
    }

    pub async fn modules(
        &self,
        caller: SessionId,
        session: &str,
        filter: Option<&str>,
        limit: Option<usize>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaModuleInfo>, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json(
            "modules",
            json!({ "session": session, "filter": filter, "limit": limit }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn exports(
        &self,
        caller: SessionId,
        params: ModuleQueryParams<'_>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaExportInfo>, FridaError> {
        self.verify_session_owner(params.session, caller)?;
        self.call_json(
            "exports",
            json!({
                "session": params.session,
                "module": params.module,
                "filter": params.filter,
                "limit": params.limit,
            }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn symbols(
        &self,
        caller: SessionId,
        params: ModuleQueryParams<'_>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaExportInfo>, FridaError> {
        self.verify_session_owner(params.session, caller)?;
        self.call_json(
            "symbols",
            json!({
                "session": params.session,
                "module": params.module,
                "filter": params.filter,
                "limit": params.limit,
            }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn ranges(
        &self,
        caller: SessionId,
        session: &str,
        protection: Option<&str>,
        limit: Option<usize>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaRangeInfo>, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json(
            "ranges",
            json!({ "session": session, "protection": protection, "limit": limit }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn threads(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaThreadInfo>, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json("threads", json!({ "session": session }), timeout, cancel)
            .await
    }

    pub async fn resolve(
        &self,
        caller: SessionId,
        session: &str,
        target: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaResolvedSymbol, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json(
            "resolve",
            json!({ "session": session, "target": target }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn read_memory(
        &self,
        caller: SessionId,
        session: &str,
        target: &str,
        size: usize,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaMemoryRead, FridaError> {
        self.verify_session_owner(session, caller)?;
        if size == 0 || size > self.config.max_read_bytes {
            return Err(FridaError::LimitExceeded(format!(
                "memory read size {size} out of bounds (1..={})",
                self.config.max_read_bytes
            )));
        }
        self.call_json(
            "read",
            json!({ "session": session, "target": target, "size": size }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn write_memory(
        &self,
        caller: SessionId,
        session: &str,
        target: &str,
        hex_payload: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaMemoryWriteResult, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json(
            "write",
            json!({ "session": session, "target": target, "data": hex_payload }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn scan_memory(
        &self,
        caller: SessionId,
        params: ScanMemoryParams<'_>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaScanMatch>, FridaError> {
        self.verify_session_owner(params.session, caller)?;
        if params.size == 0 || params.size > self.config.max_scan_bytes {
            return Err(FridaError::LimitExceeded(format!(
                "memory scan size {} out of bounds (1..={})",
                params.size, self.config.max_scan_bytes
            )));
        }
        self.call_json(
            "scan",
            json!({
                "session": params.session,
                "target": params.target,
                "size": params.size,
                "pattern": params.pattern,
                "limit": params.limit,
            }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn install_hook(
        &self,
        caller: SessionId,
        params: InstallHookParams,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaHookInfo, FridaError> {
        self.reconcile_ownership_with_worker();
        {
            let table = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            table.ensure_hook_capacity(
                &params.session,
                caller,
                self.config.max_hooks_per_session,
            )?;
        }
        let hook: FridaHookInfo = self
            .call_json(
                "hook",
                json!({
                    "session": params.session,
                    "target": params.target,
                    "nargs": params.nargs,
                    "strings": params.strings,
                    "backtrace": params.backtrace,
                    "retval": params.retval,
                }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .register_hook(&params.session, hook.id.clone());
        Ok(hook)
    }

    pub async fn remove_hook(
        &self,
        caller: SessionId,
        session: &str,
        hook_id: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<String, FridaError> {
        self.verify_session_owner(session, caller)?;
        let _resp: Value = self
            .request_raw(
                "unhook",
                json!({ "session": session, "hook": hook_id }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_hook(session, hook_id, caller)?;
        Ok(hook_id.to_owned())
    }

    pub async fn hooks(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaHookInfo>, FridaError> {
        self.verify_session_owner(session, caller)?;
        self.call_json("hooks", json!({ "session": session }), timeout, cancel)
            .await
    }

    fn clear_ownership(&self) {
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear_all();
    }

    fn reconcile_ownership_with_worker(&self) {
        if !self.transport.live_state().running {
            self.clear_ownership();
        }
    }

    fn verify_session_owner(&self, session: &str, caller: SessionId) -> Result<(), FridaError> {
        self.reconcile_ownership_with_worker();
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .verify_session_owner(session, caller)
    }

    async fn request_raw(
        &self,
        op: &str,
        params: Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Value, FridaError> {
        let result = self.transport.request(op, params, timeout, cancel).await;
        if let Err(ref error) = result {
            if !self.transport.live_state().running
                || matches!(
                    error,
                    FridaError::WorkerNotRunning(_) | FridaError::TransportClosed(_)
                )
            {
                self.clear_ownership();
            }
        }
        result
    }

    async fn call_json<T: DeserializeOwned>(
        &self,
        op: &str,
        params: Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<T, FridaError> {
        let value = self.request_raw(op, params, timeout, cancel).await?;
        serde_json::from_value(value).map_err(|error| {
            FridaError::WorkerProtocol(format!(
                "malformed `{op}` response from Frida worker: {error}"
            ))
        })
    }
}
