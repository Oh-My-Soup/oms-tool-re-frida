//! Deterministic in-memory mock implementation of [`crate::FridaWorkerTransport`] supporting all
//! 27 Frida operations, `inspect_target`, simulated process memory (read/write/wildcard-pattern
//! scan), pinned process identity & PID-reuse detection, suspended spawn cleanup tracking,
//! monotonic worker generations, scripts, hooks, bounded message ring buffer, and injectable
//! latency or error faults.

mod ops;

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use oms_sdk::{CancelSignal, Clock, FixedClock};
use serde_json::{Value, json};
use tokio::sync::Barrier;

use self::ops::{
    cleanup_pending_spawns, encode_err, op_attach, op_call, op_detach, op_eval, op_exports,
    op_hook, op_hooks, op_inspect_target, op_kill, op_load, op_messages, op_modules, op_ranges,
    op_read, op_resolve, op_resume, op_scan, op_sessions, op_spawn, op_unhook, op_unload, op_write,
    require_live_session,
};
use crate::{
    error::FridaError,
    supervisor::FridaWorkerTransport,
    types::{
        DEFAULT_MAX_BUFFERED_MESSAGES, FridaApplicationInfo, FridaDeviceInfo, FridaExportInfo,
        FridaHookInfo, FridaMessageKind, FridaMessageRecord, FridaModuleInfo, FridaProcessInfo,
        FridaRangeInfo, FridaSessionInfo, FridaThreadInfo, FridaWorkerLiveState, WorkerReadyInfo,
    },
    worker_script::FRIDA_PROTOCOL_VERSION,
};

/// One recorded RPC request observed by [`MockFridaWorkerTransport`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedWorkerRequest {
    pub op: String,
    pub params: Value,
}

#[derive(Debug, Clone)]
pub(super) struct MockSessionState {
    pub(super) info: FridaSessionInfo,
    pub(super) spawned: bool,
    pub(super) scripts: BTreeMap<String, MockScriptState>,
    pub(super) hooks: BTreeMap<String, FridaHookInfo>,
    pub(super) next_hook_id: u64,
}

#[derive(Debug, Clone)]
pub(super) struct MockScriptState {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) source: String,
}

#[derive(Debug)]
pub(super) struct MockInner {
    pub(super) running: bool,
    pub(super) generation: u64,
    pub(super) frida_version: String,
    pub(super) python: String,
    pub(super) devices: Vec<FridaDeviceInfo>,
    pub(super) processes: Vec<FridaProcessInfo>,
    pub(super) applications: Vec<FridaApplicationInfo>,
    pub(super) modules: Vec<FridaModuleInfo>,
    pub(super) exports: BTreeMap<String, Vec<FridaExportInfo>>,
    pub(super) symbols: BTreeMap<String, Vec<FridaExportInfo>>,
    pub(super) ranges: Vec<FridaRangeInfo>,
    pub(super) threads: Vec<FridaThreadInfo>,
    pub(super) resolved_addresses: BTreeMap<String, (u64, Option<String>)>,
    pub(super) memory: BTreeMap<u64, Vec<u8>>,
    pub(super) sessions: BTreeMap<String, MockSessionState>,
    pub(super) script_owner: BTreeMap<String, String>,
    pub(super) messages: VecDeque<FridaMessageRecord>,
    pub(super) max_buffered_messages: usize,
    pub(super) dropped_messages: u64,
    pub(super) next_seq: u64,
    pub(super) next_id: u64,
    pub(super) next_spawn_pid: u32,
    pub(super) next_attach_agent_installed: bool,
    pub(super) killed_pids: Vec<u32>,
    pub(super) recorded: Vec<RecordedWorkerRequest>,
    pub(super) op_delay: BTreeMap<String, Duration>,
    pub(super) op_barrier: BTreeMap<String, (Arc<Barrier>, Option<Arc<Barrier>>)>,
    pub(super) op_error: BTreeMap<String, String>,
    pub(super) clock: FixedClock,
}

impl Default for MockInner {
    fn default() -> Self {
        let mut exports = BTreeMap::new();
        exports.insert(
            "libdemo.so".to_owned(),
            vec![
                FridaExportInfo {
                    kind: "function".to_owned(),
                    name: "check_license".to_owned(),
                    address: "0x1000".to_owned(),
                },
                FridaExportInfo {
                    kind: "function".to_owned(),
                    name: "process_token".to_owned(),
                    address: "0x1200".to_owned(),
                },
            ],
        );

        let mut symbols = BTreeMap::new();
        symbols.insert(
            "libdemo.so".to_owned(),
            vec![FridaExportInfo {
                kind: "function".to_owned(),
                name: "internal_verify".to_owned(),
                address: "0x1400".to_owned(),
            }],
        );

        let mut resolved_addresses = BTreeMap::new();
        resolved_addresses.insert(
            "libdemo.so!check_license".to_owned(),
            (0x1000, Some("check_license".to_owned())),
        );
        resolved_addresses.insert(
            "check_license".to_owned(),
            (0x1000, Some("check_license".to_owned())),
        );
        resolved_addresses.insert(
            "libdemo.so!process_token".to_owned(),
            (0x1200, Some("process_token".to_owned())),
        );

        let mut memory = BTreeMap::new();
        memory.insert(
            0x1000,
            vec![
                0x48, 0x8b, 0x05, 0x11, 0x22, 0x33, 0x44, 0xc3, 0x90, 0x90, 0x48, 0x8b, 0x45, 0xf8,
                0x55, 0xc3,
            ],
        );

        Self {
            running: false,
            generation: 0,
            frida_version: "17.17.0".to_owned(),
            python: "/usr/bin/python3".to_owned(),
            devices: vec![
                FridaDeviceInfo {
                    id: "local".to_owned(),
                    name: "Local System".to_owned(),
                    kind: "local".to_owned(),
                },
                FridaDeviceInfo {
                    id: "usb".to_owned(),
                    name: "USB Device".to_owned(),
                    kind: "usb".to_owned(),
                },
            ],
            processes: vec![
                FridaProcessInfo {
                    pid: 4242,
                    name: "target_app".to_owned(),
                    executable_path: Some("/workspace/target_app".to_owned()),
                    start_time: Some("2026-12-28T09:00:00Z".to_owned()),
                    uid: Some(1000),
                },
                FridaProcessInfo {
                    pid: 8080,
                    name: "daemon_svc".to_owned(),
                    executable_path: Some("/usr/sbin/daemon_svc".to_owned()),
                    start_time: Some("2026-12-28T08:00:00Z".to_owned()),
                    uid: Some(0),
                },
            ],
            applications: vec![FridaApplicationInfo {
                identifier: "com.example.target".to_owned(),
                name: "Example Target".to_owned(),
                pid: Some(4242),
            }],
            modules: vec![FridaModuleInfo {
                name: "libdemo.so".to_owned(),
                base: "0x1000".to_owned(),
                size: 0x4000,
                path: "/workspace/libdemo.so".to_owned(),
            }],
            exports,
            symbols,
            ranges: vec![FridaRangeInfo {
                base: "0x1000".to_owned(),
                size: 0x4000,
                protection: "r-x".to_owned(),
                path: Some("/workspace/libdemo.so".to_owned()),
            }],
            threads: vec![
                FridaThreadInfo {
                    id: 101,
                    state: "running".to_owned(),
                },
                FridaThreadInfo {
                    id: 102,
                    state: "waiting".to_owned(),
                },
            ],
            resolved_addresses,
            memory,
            sessions: BTreeMap::new(),
            script_owner: BTreeMap::new(),
            messages: VecDeque::new(),
            max_buffered_messages: DEFAULT_MAX_BUFFERED_MESSAGES,
            dropped_messages: 0,
            next_seq: 0,
            next_id: 0,
            next_spawn_pid: 9000,
            next_attach_agent_installed: true,
            killed_pids: Vec::new(),
            recorded: Vec::new(),
            op_delay: BTreeMap::new(),
            op_barrier: BTreeMap::new(),
            op_error: BTreeMap::new(),
            clock: FixedClock::new(1_700_000_000_000),
        }
    }
}

/// Injectable deterministic mock transport for testing [`crate::FridaTool`] and
/// [`crate::FridaWorkerSupervisor`] offline without a live Frida runtime.
pub struct MockFridaWorkerTransport {
    inner: Mutex<MockInner>,
}

impl Default for MockFridaWorkerTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl MockFridaWorkerTransport {
    /// Construct a new mock transport pre-populated with realistic local fixtures.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MockInner::default()),
        }
    }

    /// Seed or replace a simulated memory block at `base_address`.
    pub fn set_memory(&self, base_address: u64, bytes: Vec<u8>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.memory.insert(base_address, bytes);
    }

    /// Read back a simulated memory block at `base_address`.
    pub fn get_memory(&self, base_address: u64) -> Option<Vec<u8>> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.memory.get(&base_address).cloned()
    }

    /// Replace the mock process table (for testing target allowlists and PID reuse).
    pub fn set_processes(&self, processes: Vec<FridaProcessInfo>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.processes = processes;
    }

    /// Replace or insert a single mock process by PID (simulating PID reuse with a different
    /// executable path or start time).
    pub fn replace_process(&self, process: FridaProcessInfo) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = inner
            .processes
            .iter_mut()
            .find(|proc_info| proc_info.pid == process.pid)
        {
            *existing = process;
        } else {
            inner.processes.push(process);
        }
    }

    /// Configure whether future `attach` calls report `agentInstalled = true`.
    pub fn set_next_attach_agent_installed(&self, installed: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.next_attach_agent_installed = installed;
    }

    /// Simulate a worker crash and restart with a bumped monotonic generation.
    pub fn simulate_worker_restart(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        cleanup_pending_spawns(&mut inner);
        inner.sessions.clear();
        inner.script_owner.clear();
        inner.next_id = 0;
        inner.generation = inner.generation.saturating_add(1);
        inner.running = true;
    }

    /// Return all PIDs killed by `kill`, `detach` of suspended spawns, or `shutdown`.
    pub fn killed_pids(&self) -> Vec<u32> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .killed_pids
            .clone()
    }

    /// Configure the maximum buffered message ring capacity on the mock worker.
    pub fn set_max_buffered_messages(&self, cap: usize) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.max_buffered_messages = cap.max(1);
    }

    /// Push a synthetic asynchronous message into the worker's ring buffer.
    pub fn push_message(
        &self,
        kind: FridaMessageKind,
        session: impl Into<String>,
        script: Option<String>,
        payload: Value,
        data: Option<String>,
    ) -> u64 {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        push_message_locked(&mut inner, kind, session.into(), script, payload, data)
    }

    /// Inject an artificial latency on `op` to test RPC deadlines, concurrency, and cancellation.
    pub fn set_op_delay(&self, op: impl Into<String>, delay: Duration) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.op_delay.insert(op.into(), delay);
    }

    /// Clear any injected latency on `op`.
    pub fn clear_op_delay(&self, op: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.op_delay.remove(op);
    }

    /// Synchronize `op` using deterministic [`Barrier`]s instead of timing sleeps:
    /// - `entered` is awaited as soon as `request(op, ...)` begins (after supervisor locks and
    ///   reservations are acquired);
    /// - `release` (when `Some`) holds `request(op, ...)` in flight until the test releases it
    ///   (while honoring `timeout` and `cancel`).
    pub fn set_op_barrier(
        &self,
        op: impl Into<String>,
        entered: Arc<Barrier>,
        release: Option<Arc<Barrier>>,
    ) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.op_barrier.insert(op.into(), (entered, release));
    }

    /// Clear any deterministic synchronization barrier registered on `op`.
    pub fn clear_op_barrier(&self, op: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.op_barrier.remove(op);
    }

    /// Inject a worker operational failure on `op`.
    pub fn set_op_error(&self, op: impl Into<String>, message: impl Into<String>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.op_error.insert(op.into(), message.into());
    }

    /// Clear any injected worker operational failure on `op`.
    pub fn clear_op_error(&self, op: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.op_error.remove(op);
    }

    /// Return all RPC requests observed by this transport in invocation order.
    pub fn recorded_requests(&self) -> Vec<RecordedWorkerRequest> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recorded
            .clone()
    }

    fn dispatch_locked(&self, op: &str, params: &Value) -> Result<Value, FridaError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.running && op != "ping" {
            return Err(FridaError::WorkerNotRunning(
                "mock Frida worker is not running".to_owned(),
            ));
        }
        inner.recorded.push(RecordedWorkerRequest {
            op: op.to_owned(),
            params: params.clone(),
        });
        if let Some(err_msg) = inner.op_error.get(op).cloned() {
            return Err(FridaError::WorkerOperation(err_msg));
        }

        match op {
            "ping" => Ok(json!({
                "protocol": FRIDA_PROTOCOL_VERSION,
                "fridaVersion": inner.frida_version,
                "python": "3.12.0",
                "executable": inner.python,
            })),
            "devices" => serde_json::to_value(&inner.devices).map_err(|error| encode_err(&error)),
            "processes" => {
                let needle = params
                    .get("filter")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let list: Vec<FridaProcessInfo> = inner
                    .processes
                    .iter()
                    .filter(|proc_info| {
                        needle.is_empty()
                            || proc_info.name.to_ascii_lowercase().contains(&needle)
                            || proc_info.pid.to_string() == needle
                    })
                    .cloned()
                    .collect();
                serde_json::to_value(list).map_err(|error| encode_err(&error))
            }
            "applications" => {
                serde_json::to_value(&inner.applications).map_err(|error| encode_err(&error))
            }
            "inspect_target" => op_inspect_target(&inner, params),
            "attach" => op_attach(&mut inner, params),
            "spawn" => op_spawn(&mut inner, params),
            "resume" => op_resume(&mut inner, params),
            "kill" => op_kill(&mut inner, params),
            "detach" => op_detach(&mut inner, params),
            "sessions" => op_sessions(&inner),
            "load" => op_load(&mut inner, params),
            "unload" => op_unload(&mut inner, params),
            "call" => op_call(&inner, params),
            "eval" => op_eval(&inner, params),
            "messages" => Ok(op_messages(&mut inner, params)),
            "modules" => op_modules(&inner, params),
            "exports" => op_exports(&inner, params, false),
            "symbols" => op_exports(&inner, params, true),
            "ranges" => op_ranges(&inner, params),
            "threads" => {
                let _session = require_live_session(&inner, params)?;
                serde_json::to_value(&inner.threads).map_err(|error| encode_err(&error))
            }
            "resolve" => op_resolve(&inner, params),
            "read" => op_read(&inner, params),
            "write" => op_write(&mut inner, params),
            "scan" => op_scan(&inner, params),
            "hook" => op_hook(&mut inner, params),
            "unhook" => op_unhook(&mut inner, params),
            "hooks" => op_hooks(&inner, params),
            "shutdown" => {
                cleanup_pending_spawns(&mut inner);
                inner.running = false;
                inner.sessions.clear();
                inner.script_owner.clear();
                Ok(json!({"shutdown": true}))
            }
            other => Err(FridaError::WorkerOperation(format!(
                "unsupported mock op `{other}`"
            ))),
        }
    }
}

#[async_trait]
impl FridaWorkerTransport for MockFridaWorkerTransport {
    async fn ensure_started(
        &self,
        _timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<WorkerReadyInfo, FridaError> {
        if cancel.is_cancelled() {
            return Err(FridaError::Cancelled(
                "mock Frida worker startup cancelled".to_owned(),
            ));
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.running {
            inner.running = true;
            inner.generation = inner.generation.saturating_add(1);
        }
        Ok(WorkerReadyInfo {
            protocol: FRIDA_PROTOCOL_VERSION,
            frida_version: inner.frida_version.clone(),
            python: "3.12.0".to_owned(),
            executable: inner.python.clone(),
        })
    }

    async fn request(
        &self,
        op: &str,
        params: Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Value, FridaError> {
        if cancel.is_cancelled() {
            return Err(FridaError::Cancelled(format!(
                "frida `{op}` cancelled before dispatch"
            )));
        }
        let (delay, barrier) = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            (
                inner.op_delay.get(op).copied(),
                inner.op_barrier.get(op).cloned(),
            )
        };
        if let Some((entered, release)) = barrier {
            let mut cancel_watch = cancel.clone();
            tokio::select! {
                biased;
                () = cancel_watch.cancelled() => {
                    return Err(FridaError::Cancelled(format!("frida `{op}` cancelled")));
                }
                timed = tokio::time::timeout(timeout, entered.wait()) => {
                    if timed.is_err() {
                        return Err(FridaError::TimedOut(format!(
                            "frida `{op}` timed out after {}ms",
                            timeout.as_millis()
                        )));
                    }
                }
            }
            if let Some(release_barrier) = release {
                let mut cancel_watch = cancel.clone();
                tokio::select! {
                    biased;
                    () = cancel_watch.cancelled() => {
                        return Err(FridaError::Cancelled(format!("frida `{op}` cancelled")));
                    }
                    timed = tokio::time::timeout(timeout, release_barrier.wait()) => {
                        if timed.is_err() {
                            return Err(FridaError::TimedOut(format!(
                                "frida `{op}` timed out after {}ms",
                                timeout.as_millis()
                            )));
                        }
                    }
                }
            }
        }
        if let Some(sleep_for) = delay {
            let mut cancel_watch = cancel.clone();
            let sleep_fut = tokio::time::sleep(sleep_for);
            tokio::select! {
                biased;
                () = cancel_watch.cancelled() => {
                    return Err(FridaError::Cancelled(format!("frida `{op}` cancelled")));
                }
                timed = tokio::time::timeout(timeout, sleep_fut) => {
                    if timed.is_err() {
                        return Err(FridaError::TimedOut(format!(
                            "frida `{op}` timed out after {}ms",
                            timeout.as_millis()
                        )));
                    }
                }
            }
        }
        self.dispatch_locked(op, &params)
    }

    async fn shutdown(&self, _timeout: Duration) -> Result<(), FridaError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        cleanup_pending_spawns(&mut inner);
        inner.running = false;
        inner.sessions.clear();
        inner.script_owner.clear();
        Ok(())
    }

    fn live_state(&self) -> FridaWorkerLiveState {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        FridaWorkerLiveState {
            running: inner.running,
            generation: inner.generation,
            frida_version: Some(inner.frida_version.clone()),
            python: Some(inner.python.clone()),
            events_seen: inner.next_seq,
            dropped_events: inner.dropped_messages,
        }
    }
}

pub(super) fn push_message_locked(
    inner: &mut MockInner,
    kind: FridaMessageKind,
    session: String,
    script: Option<String>,
    payload: Value,
    data: Option<String>,
) -> u64 {
    if inner.messages.len() >= inner.max_buffered_messages {
        inner.messages.pop_front();
        inner.dropped_messages = inner.dropped_messages.saturating_add(1);
    }
    inner.next_seq = inner.next_seq.saturating_add(1);
    let seq = inner.next_seq;
    let timestamp = inner.clock.now_unix_ms();
    inner.messages.push_back(FridaMessageRecord {
        seq,
        kind,
        session,
        script,
        payload,
        data,
        timestamp,
    });
    seq
}
