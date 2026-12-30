//! Session lifecycle operations (`attach`, `spawn_process`, `resume`, `kill`, `detach`,
//! `sessions`) on [`FridaWorkerSupervisor`], fenced under the async lifecycle lock with atomic
//! RAII capacity reservations and pre-attach stable target identity verification.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use oms_contracts::SessionId;
use oms_sdk::CancelSignal;
use serde_json::{Value, json};

use crate::{
    error::FridaError,
    policy::{
        canonical_remote_tcp_origin, device_requires_network, frida_kill_handle,
        normalize_device_key,
    },
    supervisor::{
        AttachProcessParams, FridaWorkerSupervisor, FridaWorkerTransport, SpawnProcessParams,
        ownership::{
            SessionAuthorityMeta, SessionLifecycleKind, SessionOwnershipTable, WorkerScope,
        },
    },
    types::{FridaProcessIdentity, FridaRuntimeSnapshot, FridaSessionInfo},
};

/// RAII reservation guard that automatically rolls back an uncommitted session slot on error,
/// timeout, cancellation, or future drop.
struct SessionReservationGuard {
    ownership: Arc<Mutex<SessionOwnershipTable>>,
    reservation_id: u64,
    committed: bool,
}

impl SessionReservationGuard {
    fn acquire(
        ownership: &Arc<Mutex<SessionOwnershipTable>>,
        owner: SessionId,
        scope: WorkerScope,
        generation: u64,
        max_active_sessions: usize,
    ) -> Result<Self, FridaError> {
        let reservation_id = ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reserve_session(owner, scope, generation, max_active_sessions)?;
        Ok(Self {
            ownership: Arc::clone(ownership),
            reservation_id,
            committed: false,
        })
    }

    fn commit(mut self, session_id: String, meta: SessionAuthorityMeta) -> Result<(), FridaError> {
        let result = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .commit_session_reservation(self.reservation_id, session_id, meta);
        self.committed = true;
        result
    }
}

impl Drop for SessionReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .cancel_session_reservation(self.reservation_id);
        }
    }
}

impl FridaWorkerSupervisor {
    /// Atomically reserve capacity, inspect live target process identity BEFORE `device.attach`,
    /// verify the configured `attach_allowlist` and target-bound `frida-attach:<id>` capability
    /// grant, attach with pinned `expectedIdentity`, install the fixed resident agent, and commit
    /// or roll back ownership atomically under the async lifecycle lock.
    pub async fn attach(
        &self,
        caller: SessionId,
        params: AttachProcessParams<'_>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaSessionInfo, FridaError> {
        if self.config.attach_allowlist.is_empty() {
            return Err(FridaError::CapabilityDenied(
                "attach denied: attach_allowlist is empty (configure explicit target rules first)"
                    .to_owned(),
            ));
        }
        let scope = WorkerScope::from_device(params.device);
        let (_read_guard, transport, _ready, generation) = self
            .ensure_started_and_fence_read(&scope, timeout, cancel)
            .await?;

        let reservation = SessionReservationGuard::acquire(
            &self.ownership,
            caller,
            scope.clone(),
            generation,
            self.config.max_active_sessions,
        )?;

        // Pre-attach read-only target identity resolution: NEVER call `device.attach` until the
        // live target's stable identity matches the allowlist AND target-bound grant.
        let candidates: Vec<FridaProcessIdentity> = self
            .call_json_on(
                &transport,
                &scope,
                "inspect_target",
                json!({
                    "device": params.device,
                    "pid": params.pid,
                    "name": params.name,
                }),
                timeout,
                cancel,
            )
            .await?;

        if candidates.is_empty() {
            return Err(FridaError::NotFound(format!(
                "attach target not found on device `{}`",
                normalize_device_key(params.device)
            )));
        }

        let mut authorized = Vec::new();
        let mut last_deny: Option<FridaError> = None;
        for candidate in candidates {
            match self.config.attach_allowlist.authorize_live_target(
                params.device,
                params.target_id,
                &candidate,
                params.granted_capabilities,
                params.binding,
            ) {
                Ok(rule) => authorized.push((candidate, rule.clone())),
                Err(err) => last_deny = Some(err),
            }
        }

        let (matched_identity, matched_rule) = match authorized.len() {
            0 => {
                return Err(last_deny.unwrap_or_else(|| {
                    FridaError::CapabilityDenied(
                        "attach target is not authorized by attach_allowlist".to_owned(),
                    )
                }));
            }
            1 => authorized.into_iter().next().ok_or_else(|| {
                FridaError::CapabilityDenied("attach target resolution failed".to_owned())
            })?,
            count => {
                return Err(FridaError::InvalidArgument(format!(
                    "attach target is ambiguous ({count} matching allowlisted processes); specify `pid` or a narrower target rule"
                )));
            }
        };

        let expected_json = serde_json::to_value(&matched_identity).map_err(|error| {
            FridaError::WorkerProtocol(format!("failed serializing expectedIdentity: {error}"))
        })?;
        let info: FridaSessionInfo = self
            .call_json_on(
                &transport,
                &scope,
                "attach",
                json!({
                    "device": params.device,
                    "pid": matched_identity.pid,
                    "name": matched_identity.name,
                    "expectedIdentity": expected_json,
                }),
                timeout,
                cancel,
            )
            .await?;

        let norm_device = normalize_device_key(params.device);
        let requires_network = device_requires_network(params.device);
        let remote_origin = params
            .device
            .and_then(canonical_remote_tcp_origin)
            .or_else(|| info.origin.clone());
        let kill_handle = matched_rule.kill_handle()?;
        let meta = SessionAuthorityMeta {
            owner: caller,
            worker_scope: scope,
            worker_generation: generation,
            device: norm_device,
            requires_network,
            remote_origin,
            target_id: matched_rule.id.clone(),
            kill_handle,
            allow_kill: matched_rule.allow_kill,
            lifecycle_kind: SessionLifecycleKind::Attached,
            agent_installed: info.agent_installed,
            process_identity: info.process_identity.clone().or(Some(matched_identity)),
        };

        if cancel.is_cancelled() {
            self.best_effort_detach(&transport, &info.id).await;
            return Err(FridaError::Cancelled(
                "frida `attach` cancelled before ownership commit".to_owned(),
            ));
        }
        if let Err(error) = reservation.commit(info.id.clone(), meta) {
            self.best_effort_detach(&transport, &info.id).await;
            return Err(error);
        }
        Ok(info)
    }

    /// Atomically reserve capacity, spawn a suspended target with eager agent installation, and
    /// commit ownership — cleaning up the suspended process on every failure/cancellation path.
    pub async fn spawn_process(
        &self,
        caller: SessionId,
        params: SpawnProcessParams,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaSessionInfo, FridaError> {
        let scope = WorkerScope::from_device(params.device.as_deref());
        let (_read_guard, transport, _ready, generation) = self
            .ensure_started_and_fence_read(&scope, timeout, cancel)
            .await?;

        let reservation = SessionReservationGuard::acquire(
            &self.ownership,
            caller,
            scope.clone(),
            generation,
            self.config.max_active_sessions,
        )?;

        let info: FridaSessionInfo = self
            .call_json_on(
                &transport,
                &scope,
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

        let norm_device = normalize_device_key(params.device.as_deref());
        let requires_network = device_requires_network(params.device.as_deref());
        let remote_origin = params
            .device
            .as_deref()
            .and_then(canonical_remote_tcp_origin)
            .or_else(|| info.origin.clone());
        let kill_handle = frida_kill_handle(&params.target_id)?;
        let meta = SessionAuthorityMeta {
            owner: caller,
            worker_scope: scope,
            worker_generation: generation,
            device: norm_device,
            requires_network,
            remote_origin,
            target_id: params.target_id,
            kill_handle,
            allow_kill: true,
            lifecycle_kind: if info.pending_resume {
                SessionLifecycleKind::SpawnedSuspended
            } else {
                SessionLifecycleKind::SpawnedResumed
            },
            agent_installed: info.agent_installed,
            process_identity: info.process_identity.clone(),
        };

        if cancel.is_cancelled() {
            self.best_effort_detach(&transport, &info.id).await;
            return Err(FridaError::Cancelled(
                "frida `spawn` cancelled before ownership commit; suspended target cleaned up"
                    .to_owned(),
            ));
        }
        if let Err(error) = reservation.commit(info.id.clone(), meta) {
            self.best_effort_detach(&transport, &info.id).await;
            return Err(error);
        }
        Ok(info)
    }

    pub async fn resume(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaSessionInfo, FridaError> {
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_session_transport(caller, session)?;
        let info: FridaSessionInfo = self
            .call_json_on(
                &transport,
                &meta.worker_scope,
                "resume",
                json!({ "session": session }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_session_resumed(session, caller, Some(meta.worker_generation))?;
        Ok(info)
    }

    pub async fn kill(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<u32, FridaError> {
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_session_transport(caller, session)?;
        if !meta.allow_kill {
            return Err(FridaError::CapabilityDenied(format!(
                "kill is forbidden by attach allowlist policy for target `{}`",
                meta.target_id
            )));
        }
        let resp: Value = self
            .request_raw_on(
                &transport,
                &meta.worker_scope,
                "kill",
                json!({ "session": session }),
                timeout,
                cancel,
            )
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
            .mark_session_detached(session, caller, Some(meta.worker_generation))?;
        Ok(killed)
    }

    pub async fn detach(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<String, FridaError> {
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_session_transport(caller, session)?;
        let resp: Value = self
            .request_raw_on(
                &transport,
                &meta.worker_scope,
                "detach",
                json!({ "session": session }),
                timeout,
                cancel,
            )
            .await?;
        let detached = resp
            .get("detached")
            .and_then(Value::as_str)
            .unwrap_or(session)
            .to_owned();
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_session_detached(session, caller, Some(meta.worker_generation))?;
        Ok(detached)
    }

    /// Return a runtime snapshot filtered strictly to sessions, scripts, and hooks owned by
    /// `caller` across authorized live workers.
    pub async fn sessions(
        &self,
        caller: SessionId,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<FridaRuntimeSnapshot, FridaError> {
        let owned_entries = self.owned_sessions_for_caller(caller);
        let owned_ids: BTreeSet<String> =
            owned_entries.iter().map(|(sid, _)| sid.clone()).collect();
        let remote_scopes: BTreeSet<WorkerScope> = owned_entries
            .iter()
            .filter(|(_, meta)| matches!(meta.worker_scope, WorkerScope::Remote(_)))
            .map(|(_, meta)| meta.worker_scope.clone())
            .collect();

        if self.has_custom_transport() || remote_scopes.is_empty() {
            let (_read_guard, local_transport, _, _) = self
                .ensure_started_and_fence_read(&WorkerScope::Local, timeout, cancel)
                .await?;
            let allowed_ids = if self.has_custom_transport() {
                owned_ids
            } else {
                self.ownership
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .owned_session_ids_for_scope(caller, &WorkerScope::Local)
            };
            let mut snapshot: FridaRuntimeSnapshot = self
                .call_json_on(
                    &local_transport,
                    &WorkerScope::Local,
                    "sessions",
                    json!({}),
                    timeout,
                    cancel,
                )
                .await?;
            snapshot
                .sessions
                .retain(|entry| allowed_ids.contains(&entry.id));
            snapshot
                .scripts
                .retain(|entry| allowed_ids.contains(&entry.session));
            snapshot
                .hooks
                .retain(|entry| allowed_ids.contains(&entry.session));
            return Ok(snapshot);
        }

        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let mut combined: Option<FridaRuntimeSnapshot> = None;

        let mut query_scopes = Vec::new();
        if self.live_state_for_scope(&WorkerScope::Local).running {
            query_scopes.push(WorkerScope::Local);
        }
        query_scopes.extend(remote_scopes);

        for scope in query_scopes {
            let scope_owned_ids = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .owned_session_ids_for_scope(caller, &scope);
            if scope_owned_ids.is_empty() {
                continue;
            }
            if let Ok((transport, _)) = self.require_running_transport(&scope) {
                if let Ok(mut part) = self
                    .call_json_on::<FridaRuntimeSnapshot>(
                        &transport,
                        &scope,
                        "sessions",
                        json!({}),
                        timeout,
                        cancel,
                    )
                    .await
                {
                    part.sessions
                        .retain(|entry| scope_owned_ids.contains(&entry.id));
                    part.scripts
                        .retain(|entry| scope_owned_ids.contains(&entry.session));
                    part.hooks
                        .retain(|entry| scope_owned_ids.contains(&entry.session));
                    match combined.as_mut() {
                        Some(acc) => {
                            acc.pending_messages =
                                acc.pending_messages.saturating_add(part.pending_messages);
                            acc.sessions.extend(part.sessions);
                            acc.scripts.extend(part.scripts);
                            acc.hooks.extend(part.hooks);
                        }
                        None => combined = Some(part),
                    }
                }
            }
        }

        Ok(combined.unwrap_or_else(|| FridaRuntimeSnapshot {
            frida_version: String::new(),
            python: String::new(),
            sessions: Vec::new(),
            scripts: Vec::new(),
            hooks: Vec::new(),
            pending_messages: 0,
        }))
    }

    async fn best_effort_detach(&self, transport: &Arc<dyn FridaWorkerTransport>, sid: &str) {
        let never = CancelSignal::never();
        drop(
            transport
                .request(
                    "detach",
                    json!({ "session": sid }),
                    Duration::from_secs(2),
                    &never,
                )
                .await,
        );
    }
}
