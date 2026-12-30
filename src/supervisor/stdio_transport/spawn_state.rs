//! Bounded host-side state machine tracking two-phase acknowledged `spawn` requests
//! (`Requested` -> `Prepared` -> `Invoking` -> `Created` / `AbortedBeforeSpawn` / `Cleaned`)
//! with cryptographic spawn correlation tokens (`CS-37`).

use std::{
    collections::{BTreeMap, hash_map::RandomState},
    hash::{BuildHasher, Hasher},
    sync::{Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::sync::oneshot;

use crate::{
    error::FridaError, supervisor::protocol::WorkerInboundFrame, types::FridaProcessIdentity,
};

pub(super) const MAX_TRACKED_INFLIGHT_SPAWNS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpawnLifecyclePhase {
    Requested,
    Prepared,
    Invoking,
    Created,
    AbortedBeforeSpawn,
    Cleaned,
}

#[derive(Debug, Clone)]
pub(super) struct InFlightSpawnState {
    pub(super) request_id: String,
    pub(super) device: String,
    pub(super) program: String,
    pub(super) args: Vec<String>,
    pub(super) spawn_token: String,
    pub(super) phase: SpawnLifecyclePhase,
    pub(super) pid: Option<u32>,
    pub(super) process_identity: Option<FridaProcessIdentity>,
    pub(super) pre_spawn_pids: Vec<u32>,
    pub(super) pre_spawn_truncated: bool,
    pub(super) suspected_pids: Vec<u32>,
    pub(super) unconfirmed_reason: Option<String>,
}

impl InFlightSpawnState {
    pub(super) const fn is_terminal_clean(&self) -> bool {
        matches!(
            self.phase,
            SpawnLifecyclePhase::Cleaned | SpawnLifecyclePhase::AbortedBeforeSpawn
        )
    }
}

#[derive(Default)]
pub(super) struct SpawnTracker {
    spawns: Mutex<BTreeMap<String, InFlightSpawnState>>,
    prepared_waiters: Mutex<BTreeMap<String, oneshot::Sender<()>>>,
}

impl SpawnTracker {
    pub(super) fn register_spawn(
        &self,
        req_id: &str,
        generation: u64,
        seq: u64,
        params: &mut serde_json::Value,
    ) -> Result<oneshot::Receiver<()>, FridaError> {
        let spawn_token = generate_spawn_token(generation, seq);
        let device = params
            .get("device")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("local")
            .to_owned();
        let program = params
            .get("program")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let args: Vec<String> = params
            .get("args")
            .and_then(serde_json::Value::as_array)
            .map_or_default(|items| {
                items
                    .iter()
                    .filter_map(|val| val.as_str().map(str::to_owned))
                    .collect()
            });
        if let Some(obj) = params.as_object_mut() {
            obj.insert(
                "spawnToken".to_owned(),
                serde_json::Value::String(spawn_token.clone()),
            );
        }
        {
            let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
            prune_terminal_spawns(&mut spawns);
            if spawns.len() >= MAX_TRACKED_INFLIGHT_SPAWNS {
                return Err(FridaError::LimitExceeded(format!(
                    "in-flight spawn tracker full (cap {MAX_TRACKED_INFLIGHT_SPAWNS})"
                )));
            }
            spawns.insert(
                req_id.to_owned(),
                InFlightSpawnState {
                    request_id: req_id.to_owned(),
                    device,
                    program,
                    args,
                    spawn_token,
                    phase: SpawnLifecyclePhase::Requested,
                    pid: None,
                    process_identity: None,
                    pre_spawn_pids: Vec::new(),
                    pre_spawn_truncated: false,
                    suspected_pids: Vec::new(),
                    unconfirmed_reason: None,
                },
            );
        }
        let (prep_tx, prep_rx) = oneshot::channel();
        self.prepared_waiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(req_id.to_owned(), prep_tx);
        Ok(prep_rx)
    }

    pub(super) fn mark_invoking(&self, req_id: &str) {
        let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = spawns.get_mut(req_id) {
            if matches!(
                state.phase,
                SpawnLifecyclePhase::Requested | SpawnLifecyclePhase::Prepared
            ) {
                state.phase = SpawnLifecyclePhase::Invoking;
            }
        }
    }

    pub(super) fn remove_waiter(&self, req_id: &str) {
        self.prepared_waiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(req_id);
    }

    pub(super) fn clear_all_waiters(&self) {
        self.prepared_waiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub(super) fn remove_entry(&self, req_id: &str) {
        self.spawns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(req_id);
        self.remove_waiter(req_id);
    }

    pub(super) fn take_uncleaned(&self, req_id: &str) -> Option<InFlightSpawnState> {
        self.remove_waiter(req_id);
        let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
        spawns
            .remove(req_id)
            .filter(|state| !state.is_terminal_clean())
    }

    pub(super) fn apply_control_reply(
        &self,
        target_req_id: Option<&str>,
        reply: &serde_json::Value,
    ) {
        let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(arr) = reply
            .get("cleanedPids")
            .and_then(serde_json::Value::as_array)
        {
            for item in arr {
                if let Some(pid) = item.as_u64().and_then(|val| u32::try_from(val).ok()) {
                    let mut matched = false;
                    for state in spawns.values_mut() {
                        if state.pid == Some(pid) {
                            state.phase = SpawnLifecyclePhase::Cleaned;
                            matched = true;
                        }
                    }
                    if !matched {
                        if let Some(req_id) = target_req_id {
                            if let Some(state) = spawns.get_mut(req_id) {
                                state.pid = Some(pid);
                                state.phase = SpawnLifecyclePhase::Cleaned;
                            }
                        }
                    }
                }
            }
        }
        if let Some(req_id) = target_req_id {
            if let Some(state) = spawns.get_mut(req_id) {
                if reply
                    .get("abortedBeforeSpawn")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                    && state.phase != SpawnLifecyclePhase::Cleaned
                {
                    state.phase = SpawnLifecyclePhase::AbortedBeforeSpawn;
                }
                if let Some(suspected) = reply
                    .get("suspectedPids")
                    .and_then(serde_json::Value::as_array)
                {
                    for item in suspected.iter().take(32) {
                        if let Some(pid) = item.as_u64().and_then(|val| u32::try_from(val).ok()) {
                            if !state.suspected_pids.contains(&pid) {
                                state.suspected_pids.push(pid);
                            }
                        }
                    }
                }
                if let Some(reason) = reply
                    .get("reconcileReason")
                    .and_then(serde_json::Value::as_str)
                {
                    if !reason.is_empty() {
                        state.unconfirmed_reason = Some(reason.to_owned());
                    }
                }
            }
        }
    }

    pub(super) fn apply_inbound_frame(&self, frame: WorkerInboundFrame) {
        match frame {
            WorkerInboundFrame::SpawnPrepared {
                request_id,
                device,
                program,
                spawn_token,
                pre_spawn_pids,
                pre_spawn_truncated,
            } => {
                {
                    let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(entry) = spawns.get_mut(&request_id) {
                        entry.device = device;
                        if !program.is_empty() {
                            entry.program = program;
                        }
                        if !spawn_token.is_empty() {
                            entry.spawn_token = spawn_token;
                        }
                        entry.pre_spawn_pids = pre_spawn_pids;
                        entry.pre_spawn_truncated = pre_spawn_truncated;
                        if entry.phase == SpawnLifecyclePhase::Requested {
                            entry.phase = SpawnLifecyclePhase::Prepared;
                        }
                    }
                }
                let waiter = self
                    .prepared_waiters
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&request_id);
                if let Some(tx) = waiter {
                    if tx.send(()).is_err() {}
                }
            }
            WorkerInboundFrame::SpawnInvoking {
                request_id,
                device,
                spawn_token,
            } => {
                let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = spawns.get_mut(&request_id) {
                    entry.device = device;
                    if !spawn_token.is_empty() {
                        entry.spawn_token = spawn_token;
                    }
                    if matches!(
                        entry.phase,
                        SpawnLifecyclePhase::Requested | SpawnLifecyclePhase::Prepared
                    ) {
                        entry.phase = SpawnLifecyclePhase::Invoking;
                    }
                }
            }
            WorkerInboundFrame::SpawnAborted { request_id, .. } => {
                let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = spawns.get_mut(&request_id) {
                    if !matches!(
                        entry.phase,
                        SpawnLifecyclePhase::Created | SpawnLifecyclePhase::Cleaned
                    ) {
                        entry.phase = SpawnLifecyclePhase::AbortedBeforeSpawn;
                    }
                }
            }
            WorkerInboundFrame::SpawnCreated {
                request_id,
                device,
                pid,
                process_identity,
            } => {
                let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = spawns.get_mut(&request_id) {
                    entry.device = device;
                    entry.pid = Some(pid);
                    entry.process_identity = process_identity;
                    if entry.phase != SpawnLifecyclePhase::Cleaned {
                        entry.phase = SpawnLifecyclePhase::Created;
                    }
                } else {
                    prune_terminal_spawns(&mut spawns);
                    if spawns.len() < MAX_TRACKED_INFLIGHT_SPAWNS {
                        spawns.insert(
                            request_id.clone(),
                            InFlightSpawnState {
                                request_id,
                                device,
                                program: String::new(),
                                args: Vec::new(),
                                spawn_token: String::new(),
                                phase: SpawnLifecyclePhase::Created,
                                pid: Some(pid),
                                process_identity,
                                pre_spawn_pids: Vec::new(),
                                pre_spawn_truncated: false,
                                suspected_pids: Vec::new(),
                                unconfirmed_reason: None,
                            },
                        );
                    }
                }
            }
            WorkerInboundFrame::SpawnCleaned { request_id, pid } => {
                let mut spawns = self.spawns.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = spawns.get_mut(&request_id) {
                    if entry.pid.is_none() || entry.pid == Some(pid) {
                        entry.pid = Some(pid);
                        entry.phase = SpawnLifecyclePhase::Cleaned;
                    }
                } else {
                    prune_terminal_spawns(&mut spawns);
                    if spawns.len() < MAX_TRACKED_INFLIGHT_SPAWNS {
                        spawns.insert(
                            request_id.clone(),
                            InFlightSpawnState {
                                request_id,
                                device: String::new(),
                                program: String::new(),
                                args: Vec::new(),
                                spawn_token: String::new(),
                                phase: SpawnLifecyclePhase::Cleaned,
                                pid: Some(pid),
                                process_identity: None,
                                pre_spawn_pids: Vec::new(),
                                pre_spawn_truncated: false,
                                suspected_pids: Vec::new(),
                                unconfirmed_reason: None,
                            },
                        );
                    }
                }
            }
            WorkerInboundFrame::Response { .. }
            | WorkerInboundFrame::Event { .. }
            | WorkerInboundFrame::Noise => {}
        }
    }
}

fn generate_spawn_token(generation: u64, seq: u64) -> String {
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |dur| dur.as_nanos());
    let pid = std::process::id();

    let mut hasher_hi = RandomState::new().build_hasher();
    hasher_hi.write_u64(generation);
    hasher_hi.write_u64(seq);
    hasher_hi.write_u32(pid);
    hasher_hi.write_u128(now_nanos);
    let hi = hasher_hi.finish();

    let mut hasher_lo = RandomState::new().build_hasher();
    hasher_lo.write_u64(hi);
    hasher_lo.write_u64(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    hasher_lo.write_u32(pid.rotate_left(13));
    let lo = hasher_lo.finish();

    format!("oms-spawn-{hi:016x}{lo:016x}")
}

fn prune_terminal_spawns(spawns: &mut BTreeMap<String, InFlightSpawnState>) {
    if spawns.len() < MAX_TRACKED_INFLIGHT_SPAWNS {
        return;
    }
    let terminal_keys: Vec<String> = spawns
        .iter()
        .filter(|(_, state)| state.is_terminal_clean())
        .map(|(key, _)| key.clone())
        .collect();
    for key in terminal_keys {
        spawns.remove(&key);
    }
}
