//! Supervised NDJSON worker connection, bounded reader loop, two-phase acknowledged spawn
//! handshake (`spawn_prepared` -> `spawn_commit` -> `spawn_invoking` -> `spawn_created` /
//! `spawn_aborted` / `spawn_cleaned`), out-of-band cooperative cancellation, bounded in-flight
//! bookkeeping (`CS-37`), and graceful-exit-before-SIGKILL teardown.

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
    time::Instant,
};

use super::{
    StdioWorkerConfig,
    spawn_state::{InFlightSpawnState, SpawnTracker},
};
use crate::{
    error::FridaError,
    supervisor::protocol::{
        BoundedEventRing, WorkerInboundFrame, WorkerRequestFrame, parse_worker_frame,
        read_bounded_ndjson_line, validate_worker_ready_info,
    },
    types::{FridaWorkerLiveState, WorkerReadyInfo},
};

const CLEAN_EXIT_WAIT_GRACE: Duration = Duration::from_millis(500);
const MAX_INFLIGHT_REQUESTS: usize = 128;

pub(super) type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;
type PendingMap = BTreeMap<String, oneshot::Sender<Result<serde_json::Value, FridaError>>>;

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
    spawns: Arc<SpawnTracker>,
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
        self.send_simple_request(op, params, timeout, cancel)
            .await
            .1
    }

    async fn send_simple_request(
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
            if pending.len() >= MAX_INFLIGHT_REQUESTS {
                return (
                    req_id,
                    Err(FridaError::LimitExceeded(format!(
                        "in-flight worker request limit ({MAX_INFLIGHT_REQUESTS}) reached"
                    ))),
                );
            }
            pending.insert(req_id.clone(), reply_tx);
        }
        if let Err(error) = self.write_encoded_frame(&encoded, op).await {
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&req_id);
            return (req_id, Err(error));
        }
        let deadline = Instant::now() + timeout;
        let mut cancel_watch = cancel.clone();
        let outcome = tokio::select! {
            biased;
            () = cancel_watch.cancelled() => {
                self.pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&req_id);
                return (
                    req_id,
                    Err(FridaError::Cancelled(format!(
                        "frida `{op}` cancelled while awaiting worker reply"
                    ))),
                );
            }
            () = tokio::time::sleep_until(deadline) => {
                self.pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&req_id);
                return (
                    req_id,
                    Err(FridaError::TimedOut(format!(
                        "frida `{op}` timed out after {}ms",
                        timeout.as_millis()
                    ))),
                );
            }
            reply = reply_rx => reply,
        };
        (req_id, unpack_reply(op, outcome))
    }

    async fn write_encoded_frame(&self, encoded: &[u8], op: &str) -> Result<(), FridaError> {
        let mut writer_guard = self.writer.lock().await;
        let write_result = if let Some(writer) = writer_guard.as_mut() {
            match writer.write_all(encoded).await {
                Ok(()) => writer.flush().await,
                Err(error) => Err(error),
            }
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "worker stdin is already closed",
            ))
        };
        write_result.map_err(|error| {
            FridaError::TransportClosed(format!(
                "failed writing `{op}` request to Frida worker: {error}"
            ))
        })
    }

    pub(super) async fn send_request_tracked(
        &self,
        op: &str,
        mut params: serde_json::Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> (String, Result<serde_json::Value, FridaError>) {
        if op != "spawn" {
            return self.send_simple_request(op, params, timeout, cancel).await;
        }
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

        let prep_rx = match self
            .spawns
            .register_spawn(&req_id, self.generation, seq, &mut params)
        {
            Ok(rx) => rx,
            Err(error) => return (req_id, Err(error)),
        };

        let frame = match WorkerRequestFrame::new(req_id.clone(), op, params) {
            Ok(built) => built,
            Err(error) => {
                self.spawns.remove_entry(&req_id);
                return (req_id, Err(error));
            }
        };
        let encoded = match frame.encode_ndjson_line_bounded(self.max_frame_bytes) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.spawns.remove_entry(&req_id);
                return (req_id, Err(error));
            }
        };

        let (reply_tx, mut reply_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if pending.len() >= MAX_INFLIGHT_REQUESTS {
                drop(pending);
                self.spawns.remove_entry(&req_id);
                return (
                    req_id,
                    Err(FridaError::LimitExceeded(format!(
                        "in-flight worker request limit ({MAX_INFLIGHT_REQUESTS}) reached"
                    ))),
                );
            }
            pending.insert(req_id.clone(), reply_tx);
        }

        if let Err(error) = self.write_encoded_frame(&encoded, op).await {
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&req_id);
            self.spawns.remove_entry(&req_id);
            return (req_id, Err(error));
        }

        let deadline = Instant::now() + timeout;
        let mut cancel_watch = cancel.clone();

        let pre_commit_outcome = tokio::select! {
            biased;
            () = cancel_watch.cancelled() => Err(FridaError::Cancelled(format!(
                "frida `{op}` cancelled before spawn commit"
            ))),
            () = tokio::time::sleep_until(deadline) => Err(FridaError::TimedOut(format!(
                "frida `{op}` timed out after {}ms before spawn commit",
                timeout.as_millis()
            ))),
            reply = &mut reply_rx => {
                return (req_id, unpack_reply(op, reply));
            }
            prep = prep_rx => Ok(prep.is_ok()),
        };
        match pre_commit_outcome {
            Err(err) => {
                self.remove_pending_and_waiter(&req_id);
                return (req_id, Err(err));
            }
            Ok(true) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || cancel.is_cancelled() {
                    self.remove_pending_and_waiter(&req_id);
                    let err = if cancel.is_cancelled() {
                        FridaError::Cancelled(format!("frida `{op}` cancelled before spawn commit"))
                    } else {
                        FridaError::TimedOut(format!(
                            "frida `{op}` timed out after {}ms before spawn commit",
                            timeout.as_millis()
                        ))
                    };
                    return (req_id, Err(err));
                }
                if let Err(commit_err) = self.send_spawn_commit(&req_id, remaining, cancel).await {
                    self.remove_pending_and_waiter(&req_id);
                    return (req_id, Err(commit_err));
                }
            }
            Ok(false) => {}
        }

        let outcome = tokio::select! {
            biased;
            () = cancel_watch.cancelled() => {
                self.remove_pending_and_waiter(&req_id);
                return (
                    req_id,
                    Err(FridaError::Cancelled(format!(
                        "frida `{op}` cancelled while awaiting worker reply"
                    ))),
                );
            }
            () = tokio::time::sleep_until(deadline) => {
                self.remove_pending_and_waiter(&req_id);
                return (
                    req_id,
                    Err(FridaError::TimedOut(format!(
                        "frida `{op}` timed out after {}ms",
                        timeout.as_millis()
                    ))),
                );
            }
            reply = reply_rx => reply,
        };
        self.spawns.remove_waiter(&req_id);
        (req_id, unpack_reply(op, outcome))
    }

    async fn send_spawn_commit(
        &self,
        target_req_id: &str,
        remaining: Duration,
        cancel: &CancelSignal,
    ) -> Result<(), FridaError> {
        let reply = self
            .send_request(
                "spawn_commit",
                serde_json::json!({ "targetId": target_req_id }),
                remaining,
                cancel,
            )
            .await?;
        let committed = reply
            .get("committed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if committed {
            self.spawns.mark_invoking(target_req_id);
        }
        Ok(())
    }

    fn remove_pending_and_waiter(&self, req_id: &str) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(req_id);
        self.spawns.remove_waiter(req_id);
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
            self.spawns.apply_control_reply(Some(target_req_id), &reply);
        }
    }

    pub(super) fn clear_tracked_spawn(&self, req_id: &str) {
        self.spawns.remove_entry(req_id);
    }

    pub(super) fn take_uncleaned_spawn(&self, req_id: &str) -> Option<InFlightSpawnState> {
        self.spawns.take_uncleaned(req_id)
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
                self.spawns.apply_control_reply(None, &reply);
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
        self.spawns.clear_all_waiters();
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

fn unpack_reply(
    op: &str,
    outcome: Result<Result<serde_json::Value, FridaError>, oneshot::error::RecvError>,
) -> Result<serde_json::Value, FridaError> {
    match outcome {
        Ok(reply) => reply,
        Err(_closed) => Err(FridaError::TransportClosed(format!(
            "frida worker exited before replying to `{op}`"
        ))),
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
    let spawns = Arc::new(SpawnTracker::default());
    let events = Arc::new(Mutex::new(BoundedEventRing::new(
        ctx.config.max_buffered_messages,
        ctx.config.max_buffered_event_bytes,
    )));
    let alive = Arc::new(AtomicBool::new(true));
    let max_frame_bytes = ctx.config.max_frame_bytes;
    let generation = ctx.generation;
    let connected_only = ctx.process.is_connected_only();

    let reader_pending = Arc::clone(&pending);
    let reader_spawns = Arc::clone(&spawns);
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
                    frame @ (WorkerInboundFrame::SpawnPrepared { .. }
                    | WorkerInboundFrame::SpawnInvoking { .. }
                    | WorkerInboundFrame::SpawnAborted { .. }
                    | WorkerInboundFrame::SpawnCreated { .. }
                    | WorkerInboundFrame::SpawnCleaned { .. }) => {
                        reader_spawns.apply_inbound_frame(frame);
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
                    reader_spawns.clear_all_waiters();
                    break;
                }
                Err(error) => {
                    reader_alive.store(false, Ordering::Release);
                    shared_live_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .running = false;
                    fail_all_pending(&reader_pending, &error.to_string());
                    reader_spawns.clear_all_waiters();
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
        spawns,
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
