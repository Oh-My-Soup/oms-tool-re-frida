//! Discovery, script, hook, message, and memory RPC methods on [`FridaWorkerSupervisor`],
//! fenced under the async lifecycle lock with atomic per-session script/hook reservations.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use oms_contracts::SessionId;
use oms_sdk::CancelSignal;
use serde_json::{Value, json};

use crate::{
    error::FridaError,
    supervisor::{
        DrainMessagesParams, FridaWorkerSupervisor, InstallHookParams, ModuleQueryParams,
        ScanMemoryParams,
        ownership::{SessionAuthorityMeta, SessionOwnershipTable, WorkerScope},
    },
    types::{
        FridaApplicationInfo, FridaDeviceInfo, FridaExportInfo, FridaHookInfo, FridaMemoryRead,
        FridaMemoryWriteResult, FridaMessagesDrain, FridaModuleInfo, FridaProcessInfo,
        FridaRangeInfo, FridaResolvedSymbol, FridaScanMatch, FridaScriptInfo, FridaThreadInfo,
    },
};

struct ScriptReservationGuard {
    ownership: Arc<Mutex<SessionOwnershipTable>>,
    session_id: String,
    reservation_id: u64,
    committed: bool,
}

impl ScriptReservationGuard {
    fn commit(mut self, script_id: String) -> Result<(), FridaError> {
        let result = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .commit_script_reservation(&self.session_id, self.reservation_id, script_id);
        self.committed = true;
        result
    }
}

impl Drop for ScriptReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .cancel_script_reservation(&self.session_id, self.reservation_id);
        }
    }
}

struct HookReservationGuard {
    ownership: Arc<Mutex<SessionOwnershipTable>>,
    session_id: String,
    reservation_id: u64,
    committed: bool,
}

impl HookReservationGuard {
    fn commit(mut self, hook_id: String) -> Result<(), FridaError> {
        let result = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .commit_hook_reservation(&self.session_id, self.reservation_id, hook_id);
        self.committed = true;
        result
    }
}

impl Drop for HookReservationGuard {
    fn drop(&mut self) {
        if !self.committed {
            self.ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .cancel_hook_reservation(&self.session_id, self.reservation_id);
        }
    }
}

impl FridaWorkerSupervisor {
    pub async fn devices(
        &self,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaDeviceInfo>, FridaError> {
        let (_read_guard, transport, _, _) = self
            .ensure_started_and_fence_read(&WorkerScope::Local, timeout, cancel)
            .await?;
        self.call_json_on(
            &transport,
            &WorkerScope::Local,
            "devices",
            json!({}),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn processes(
        &self,
        device: Option<&str>,
        filter: Option<&str>,
        limit: Option<usize>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaProcessInfo>, FridaError> {
        let scope = WorkerScope::from_device(device);
        let (_read_guard, transport, _, _) = self
            .ensure_started_and_fence_read(&scope, timeout, cancel)
            .await?;
        self.call_json_on(
            &transport,
            &scope,
            "processes",
            json!({ "device": device, "filter": filter, "limit": limit }),
            timeout,
            cancel,
        )
        .await
    }

    pub async fn applications(
        &self,
        device: Option<&str>,
        limit: Option<usize>,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaApplicationInfo>, FridaError> {
        let scope = WorkerScope::from_device(device);
        let (_read_guard, transport, _, _) = self
            .ensure_started_and_fence_read(&scope, timeout, cancel)
            .await?;
        self.call_json_on(
            &transport,
            &scope,
            "applications",
            json!({ "device": device, "limit": limit }),
            timeout,
            cancel,
        )
        .await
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_session_transport(caller, session)?;
        let (reservation_id, _) = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reserve_script(
                session,
                caller,
                Some(meta.worker_generation),
                self.config.max_scripts_per_session,
            )?;
        let guard = ScriptReservationGuard {
            ownership: Arc::clone(&self.ownership),
            session_id: session.to_owned(),
            reservation_id,
            committed: false,
        };
        let loaded: FridaScriptInfo = self
            .call_json_on(
                &transport,
                &meta.worker_scope,
                "load",
                json!({ "session": session, "source": source, "name": name }),
                timeout,
                cancel,
            )
            .await?;
        if let Err(error) = guard.commit(loaded.id.clone()) {
            let never = CancelSignal::never();
            drop(
                transport
                    .request(
                        "unload",
                        json!({ "script": loaded.id }),
                        Duration::from_secs(2),
                        &never,
                    )
                    .await,
            );
            return Err(error);
        }
        Ok(loaded)
    }

    pub async fn unload_script(
        &self,
        caller: SessionId,
        script_id: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<String, FridaError> {
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, _sid, meta) = self.verified_script_transport(caller, script_id)?;
        let _resp: Value = self
            .request_raw_on(
                &transport,
                &meta.worker_scope,
                "unload",
                json!({ "script": script_id }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_script(script_id, caller, Some(meta.worker_generation))?;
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, _sid, meta) = self.verified_script_transport(caller, script_id)?;
        self.request_raw_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.request_raw_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        if let Some(ref target_session) = params.session {
            let (transport, meta) = self.verified_session_transport(caller, target_session)?;
            return self
                .call_json_on(
                    &transport,
                    &meta.worker_scope,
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
        self.reconcile_all_scopes();
        let owned: Vec<(String, SessionAuthorityMeta)> = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .owned_sessions(caller);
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

        for (sid, meta) in owned {
            let remaining = max_total.saturating_sub(combined.len());
            if remaining == 0 {
                break;
            }
            let (transport, _) = self.require_running_transport(&meta.worker_scope)?;
            let part: FridaMessagesDrain = self
                .call_json_on(
                    &transport,
                    &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, params.session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, params.session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
            "threads",
            json!({ "session": session }),
            timeout,
            cancel,
        )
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        if size == 0 || size > self.config.max_read_bytes {
            return Err(FridaError::LimitExceeded(format!(
                "memory read size {size} out of bounds (1..={})",
                self.config.max_read_bytes
            )));
        }
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        if params.size == 0 || params.size > self.config.max_scan_bytes {
            return Err(FridaError::LimitExceeded(format!(
                "memory scan size {} out of bounds (1..={})",
                params.size, self.config.max_scan_bytes
            )));
        }
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, params.session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, &params.session)?;
        let (reservation_id, _) = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reserve_hook(
                &params.session,
                caller,
                Some(meta.worker_generation),
                self.config.max_hooks_per_session,
            )?;
        let guard = HookReservationGuard {
            ownership: Arc::clone(&self.ownership),
            session_id: params.session.clone(),
            reservation_id,
            committed: false,
        };
        let hook: FridaHookInfo = self
            .call_json_on(
                &transport,
                &meta.worker_scope,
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
        guard.commit(hook.id.clone())?;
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
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        let _resp: Value = self
            .request_raw_on(
                &transport,
                &meta.worker_scope,
                "unhook",
                json!({ "session": session, "hook": hook_id }),
                timeout,
                cancel,
            )
            .await?;
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_hook(session, hook_id, caller, Some(meta.worker_generation))?;
        Ok(hook_id.to_owned())
    }

    pub async fn hooks(
        &self,
        caller: SessionId,
        session: &str,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Vec<FridaHookInfo>, FridaError> {
        let _read_guard = self.acquire_lifecycle_read(timeout, cancel).await?;
        let (transport, meta) = self.verified_agent_session_transport(caller, session)?;
        self.call_json_on(
            &transport,
            &meta.worker_scope,
            "hooks",
            json!({ "session": session }),
            timeout,
            cancel,
        )
        .await
    }

    /// Enforce eager agent installation at the host boundary: every resident-agent inspection or
    /// mutation call requires that the fixed `oms-agent` was already installed during critical
    /// `attach`/`spawn`.
    fn verified_agent_session_transport(
        &self,
        caller: SessionId,
        session: &str,
    ) -> Result<
        (
            Arc<dyn crate::supervisor::FridaWorkerTransport>,
            SessionAuthorityMeta,
        ),
        FridaError,
    > {
        let (transport, meta) = self.verified_session_transport(caller, session)?;
        if !meta.agent_installed {
            return Err(FridaError::CapabilityDenied(format!(
                "session `{session}` does not have the fixed oms-agent installed from attach/spawn; refusing lazy JavaScript injection"
            )));
        }
        Ok((transport, meta))
    }
}
