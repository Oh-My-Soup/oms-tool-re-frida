//! Supervised NDJSON worker connection, bounded reader loop, out-of-band cooperative
//! cancellation, spawn progress tracking, and graceful-exit-before-SIGKILL teardown.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use oms_confinement::{ConfinedChild, ProcessTree};
use oms_sdk::CancelSignal;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{Mutex as AsyncMutex, oneshot},
    task::AbortHandle,
};

use super::StdioWorkerConfig;
use crate::{
    error::FridaError,
    supervisor::protocol::{
        BoundedEventRing, WorkerInboundFrame, WorkerRequestFrame, parse_worker_frame,
        read_bounded_ndjson_line, validate_worker_ready_info,
    },
    types::{FridaProcessIdentity, FridaWorkerLiveState, WorkerReadyInfo},
};

const CLEAN_EXIT_WAIT_GRACE: Duration = Duration::from_millis(500);

pub(super) type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;
type PendingMap = BTreeMap<String, oneshot::Sender<Result<serde_json::Value, FridaError>>>;

#[derive(Debug, Clone)]
pub(super) struct InFlightSpawnState {
    pub(super) device: String,
    pub(super) pid: u32,
    pub(super) process_identity: Option<FridaProcessIdentity>,
    pub(super) cleaned: bool,
}

pub(super) enum SupervisedProcess {
    Confined(ConfinedChild),
    CleanEnv(ProcessTree),
    ConnectedOnly,
}

impl SupervisedProcess {
    pub(super) const fn is_connected_only(&self) -> bool {
        matches!(self, Self::ConnectedOnly)
    }

    async fn wait_then_kill_and_reap(&mut self, wait_grace: Duration) {
        match self {
            Self::Confined(child) => {
                if !wait_grace.is_zero() {
                    drop(tokio::time::timeout(wait_grace, child.wait()).await);
                }
                drop(child.kill_tree().await);
            }
            Self::CleanEnv(tree) => {
                if !wait_grace.is_zero() {
                    drop(tokio::time::timeout(wait_grace, tree.wait()).await);
                }
                drop(tree.kill().await);
            }
            Self::ConnectedOnly => {}
        }
    }
}

pub(super) struct WorkerConnection {
    pub(super) generation: u64,
    pub(super) max_frame_bytes: usize,
    pub(super) connected_only: bool,
    writer: AsyncMutex<Option<BoxAsyncWrite>>,
    pending: Arc<Mutex<PendingMap>>,
    in_flight_spawns: Arc<Mutex<BTreeMap<String, InFlightSpawnState>>>,
    events: Arc<Mutex<BoundedEventRing>>,
    alive: Arc<AtomicBool>,
    request_counter: AtomicU64,
    pub(super) ready: WorkerReadyInfo,
    process: AsyncMutex<SupervisedProcess>,
    reader_task: AbortHandle,
    worker_dir: Option<PathBuf>,
}

impl WorkerConnection {
    pub(super) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub(super) async fn send_request(
        &self,
        op: &str,
        params: serde_json::Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<serde_json::Value, FridaError> {
        self.send_request_tracked(op, params, timeout, cancel)
            .await
            .1
    }

    pub(super) async fn send_request_tracked(
        &self,
        op: &str,
        params: serde_json::Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> (String, Result<serde_json::Value, FridaError>) {
        let seq = self.request_counter.fetch_add(1, Ordering::Relaxed);
        let req_id = format!("req-{seq}");
        if cancel.is_cancelled() {
            return (
                req_id,
                Err(FridaError::Cancelled(format!(
                    "frida `{op}` cancelled before dispatch"
                ))),
            );
        }
        let frame = match WorkerRequestFrame::new(req_id.clone(), op, params) {
            Ok(built) => built,
            Err(error) => return (req_id, Err(error)),
        };
        let encoded = match frame.encode_ndjson_line_bounded(self.max_frame_bytes) {
            Ok(bytes) => bytes,
            Err(error) => return (req_id, Err(error)),
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.insert(req_id.clone(), reply_tx);
        }

        let write_result = {
            let mut writer_guard = self.writer.lock().await;
            if let Some(writer) = writer_guard.as_mut() {
                match writer.write_all(&encoded).await {
                    Ok(()) => writer.flush().await,
                    Err(error) => Err(error),
                }
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "worker stdin is already closed",
                ))
            }
        };
        if let Err(error) = write_result {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.remove(&req_id);
            return (
                req_id,
                Err(FridaError::TransportClosed(format!(
                    "failed writing `{op}` request to Frida worker: {error}"
                ))),
            );
        }

        let mut cancel_watch = cancel.clone();
        let outcome = tokio::select! {
            biased;
            () = cancel_watch.cancelled() => {
                let mut pending = self
                    .pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                pending.remove(&req_id);
                return (
                    req_id,
                    Err(FridaError::Cancelled(format!(
                        "frida `{op}` cancelled while awaiting worker reply"
                    ))),
                );
            }
            timed = tokio::time::timeout(timeout, reply_rx) => timed,
        };

        let result = match outcome {
            Ok(Ok(reply)) => reply,
            Ok(Err(_closed)) => Err(FridaError::TransportClosed(format!(
                "frida worker exited before replying to `{op}`"
            ))),
            Err(_elapsed) => {
                let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                pending.remove(&req_id);
                Err(FridaError::TimedOut(format!(
                    "frida `{op}` timed out after {}ms",
                    timeout.as_millis()
                )))
            }
        };
        (req_id, result)
    }

    fn mark_cleaned_pids_from_reply(&self, reply: &serde_json::Value) {
        let Some(arr) = reply
            .get("cleanedPids")
            .and_then(serde_json::Value::as_array)
        else {
            return;
        };
        let mut spawns = self
            .in_flight_spawns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for item in arr {
            if let Some(pid) = item.as_u64().and_then(|val| u32::try_from(val).ok()) {
                for state in spawns.values_mut() {
                    if state.pid == pid {
                        state.cleaned = true;
                    }
                }
            }
        }
    }

    pub(super) async fn cancel_inflight_request(&self, target_req_id: &str, grace: Duration) {
        if !self.is_alive() {
            return;
        }
        let wait_ms = u64::try_from(grace.as_millis())
            .unwrap_or(u64::MAX)
            .clamp(50, 15_000);
        let rpc_deadline = grace.saturating_add(Duration::from_millis(500));
        let never = CancelSignal::never();
        if let Ok(reply) = self
            .send_request(
                "cancel",
                serde_json::json!({
                    "targetId": target_req_id,
                    "waitMs": wait_ms,
                }),
                rpc_deadline,
                &never,
            )
            .await
        {
            self.mark_cleaned_pids_from_reply(&reply);
        }
    }

    pub(super) fn clear_tracked_spawn(&self, req_id: &str) {
        let mut spawns = self
            .in_flight_spawns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        spawns.remove(req_id);
    }

    pub(super) fn take_uncleaned_spawn(&self, req_id: &str) -> Option<InFlightSpawnState> {
        let mut spawns = self
            .in_flight_spawns
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        spawns.remove(req_id).filter(|state| !state.cleaned)
    }

    pub(super) async fn shutdown(&self, timeout: Duration) {
        let was_alive = self.alive.swap(false, Ordering::AcqRel);
        if was_alive {
            let wait_ms = u64::try_from(timeout.as_millis())
                .unwrap_or(u64::MAX)
                .min(15_000);
            let rpc_deadline = timeout.saturating_add(Duration::from_millis(500));
            let never = CancelSignal::never();
            if let Ok(reply) = self
                .send_request(
                    "shutdown",
                    serde_json::json!({ "waitMs": wait_ms }),
                    rpc_deadline,
                    &never,
                )
                .await
            {
                self.mark_cleaned_pids_from_reply(&reply);
            }
        }
        if let Some(mut writer) = self.writer.lock().await.take() {
            drop(writer.shutdown().await);
            drop(writer);
        }
        let wait_grace = timeout.min(CLEAN_EXIT_WAIT_GRACE);
        let mut process = self.process.lock().await;
        process.wait_then_kill_and_reap(wait_grace).await;
        self.reader_task.abort();
        fail_all_pending(&self.pending, "frida worker shut down");
        if let Some(dir) = &self.worker_dir {
            drop(std::fs::remove_dir_all(dir));
        }
    }

    pub(super) fn live_state(&self) -> FridaWorkerLiveState {
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        FridaWorkerLiveState {
            running: self.is_alive(),
            generation: self.generation,
            frida_version: Some(self.ready.frida_version.clone()),
            python: Some(self.ready.executable.clone()),
            events_seen: events.events_seen(),
            dropped_events: events.dropped_events(),
        }
    }
}

impl Drop for WorkerConnection {
    fn drop(&mut self) {
        self.reader_task.abort();
        if let Some(dir) = &self.worker_dir {
            drop(std::fs::remove_dir_all(dir));
        }
    }
}

pub(super) struct StreamConnectContext<'a> {
    pub(super) generation: u64,
    pub(super) process: SupervisedProcess,
    pub(super) worker_dir: Option<PathBuf>,
    pub(super) config: &'a StdioWorkerConfig,
    pub(super) last_live: Arc<Mutex<FridaWorkerLiveState>>,
    pub(super) handshake_timeout: Duration,
    pub(super) cancel: &'a CancelSignal,
}

pub(super) async fn connect_over_streams<R>(
    writer: BoxAsyncWrite,
    reader: R,
    ctx: StreamConnectContext<'_>,
) -> Result<Arc<WorkerConnection>, FridaError>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(BTreeMap::new()));
    let in_flight_spawns: Arc<Mutex<BTreeMap<String, InFlightSpawnState>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let events = Arc::new(Mutex::new(BoundedEventRing::new(
        ctx.config.max_buffered_messages,
        ctx.config.max_buffered_event_bytes,
    )));
    let alive = Arc::new(AtomicBool::new(true));
    let max_frame_bytes = ctx.config.max_frame_bytes;
    let generation = ctx.generation;
    let connected_only = ctx.process.is_connected_only();

    let reader_pending = Arc::clone(&pending);
    let reader_spawns = Arc::clone(&in_flight_spawns);
    let reader_events = Arc::clone(&events);
    let reader_alive = Arc::clone(&alive);
    let shared_live_state = Arc::clone(&ctx.last_live);
    let reader_handle = tokio::spawn(async move {
        let mut buffered = BufReader::new(reader);
        loop {
            match read_bounded_ndjson_line(&mut buffered, max_frame_bytes).await {
                Ok(Some(line)) => match parse_worker_frame(&line) {
                    WorkerInboundFrame::Response {
                        id,
                        ok,
                        result,
                        error,
                    } => {
                        let sender = {
                            let mut map = reader_pending
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            map.remove(&id)
                        };
                        if let Some(tx) = sender {
                            let reply = if ok {
                                Ok(result.unwrap_or(serde_json::Value::Null))
                            } else {
                                Err(FridaError::WorkerOperation(
                                    error
                                        .unwrap_or_else(|| "unknown Frida worker error".to_owned()),
                                ))
                            };
                            drop(tx.send(reply));
                        }
                    }
                    WorkerInboundFrame::SpawnCreated {
                        request_id,
                        device,
                        pid,
                        process_identity,
                    } => {
                        let mut spawns =
                            reader_spawns.lock().unwrap_or_else(PoisonError::into_inner);
                        let already_cleaned = spawns
                            .get(&request_id)
                            .is_some_and(|existing| existing.cleaned);
                        spawns.insert(
                            request_id,
                            InFlightSpawnState {
                                device,
                                pid,
                                process_identity,
                                cleaned: already_cleaned,
                            },
                        );
                    }
                    WorkerInboundFrame::SpawnCleaned { request_id, pid } => {
                        let mut spawns =
                            reader_spawns.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(entry) = spawns.get_mut(&request_id) {
                            if entry.pid == pid {
                                entry.cleaned = true;
                            }
                        } else {
                            spawns.insert(
                                request_id,
                                InFlightSpawnState {
                                    device: String::new(),
                                    pid,
                                    process_identity: None,
                                    cleaned: true,
                                },
                            );
                        }
                    }
                    WorkerInboundFrame::Event { record, .. } => {
                        let mut ring = reader_events.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(rec) = record {
                            ring.push(rec);
                        } else {
                            ring.record_seen();
                        }
                    }
                    WorkerInboundFrame::Noise => {}
                },
                Ok(None) => {
                    reader_alive.store(false, Ordering::Release);
                    shared_live_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .running = false;
                    fail_all_pending(&reader_pending, "Frida worker stdout closed (EOF)");
                    break;
                }
                Err(error) => {
                    reader_alive.store(false, Ordering::Release);
                    shared_live_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .running = false;
                    fail_all_pending(&reader_pending, &error.to_string());
                    break;
                }
            }
        }
    })
    .abort_handle();

    let mut provisional = WorkerConnection {
        generation,
        max_frame_bytes,
        connected_only,
        writer: AsyncMutex::new(Some(writer)),
        pending,
        in_flight_spawns,
        events,
        alive,
        request_counter: AtomicU64::new(1),
        ready: WorkerReadyInfo {
            protocol: 1,
            frida_version: String::new(),
            python: String::new(),
            executable: String::new(),
        },
        process: AsyncMutex::new(ctx.process),
        reader_task: reader_handle,
        worker_dir: ctx.worker_dir,
    };

    let ping_val = match provisional
        .send_request(
            "ping",
            serde_json::json!({}),
            ctx.handshake_timeout,
            ctx.cancel,
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            provisional.shutdown(Duration::from_secs(1)).await;
            return Err(error);
        }
    };

    let ready: WorkerReadyInfo = match serde_json::from_value(ping_val) {
        Ok(info) => info,
        Err(error) => {
            provisional.shutdown(Duration::from_secs(1)).await;
            return Err(FridaError::WorkerProtocol(format!(
                "invalid ping handshake payload from worker: {error}"
            )));
        }
    };
    if let Err(error) = validate_worker_ready_info(&ready) {
        provisional.shutdown(Duration::from_secs(1)).await;
        return Err(error);
    }
    provisional.ready = ready;
    Ok(Arc::new(provisional))
}

fn fail_all_pending(pending: &Arc<Mutex<PendingMap>>, reason: &str) {
    let mut map = pending.lock().unwrap_or_else(PoisonError::into_inner);
    let drained: Vec<_> = std::mem::take(&mut *map).into_values().collect();
    drop(map);
    for sender in drained {
        drop(sender.send(Err(FridaError::TransportClosed(reason.to_owned()))));
    }
}
