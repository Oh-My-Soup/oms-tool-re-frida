//! Confined stdio JSON-RPC worker transport (`ConfinedStdioWorkerTransport`) built on
//! [`oms_confinement::spawn_confined_with_stdio`] / [`oms_confinement::spawn_clean_env`].
//!
//! Manages a private worker script directory, clean environment, bounded NDJSON framing,
//! asynchronous event ring buffer, per-request RPC deadlines, cooperative cancellation, and
//! deterministic process-tree termination on timeout, shutdown, or `Drop`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{
    ConfinedChild, ConfinementPolicy, ProcessTree, ResourceLimits, StdioConfig, StdioMode,
    default_search_path, spawn_clean_env, spawn_confined_with_stdio,
};
use oms_platform_user::{canonicalize, private};
use oms_sdk::CancelSignal;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{Mutex as AsyncMutex, oneshot},
    task::AbortHandle,
};

use crate::{
    error::FridaError,
    policy::FridaExecutionMode,
    supervisor::{
        FridaWorkerTransport,
        protocol::{
            BoundedEventRing, WorkerInboundFrame, WorkerRequestFrame, parse_worker_frame,
            read_bounded_ndjson_line,
        },
    },
    types::{FridaWorkerLiveState, WorkerReadyInfo},
    worker_script::FRIDA_WORKER_SCRIPT,
};

const WORKER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

static WORKER_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

type BoxAsyncWrite = Box<dyn AsyncWrite + Unpin + Send>;
type PendingMap = BTreeMap<String, oneshot::Sender<Result<serde_json::Value, FridaError>>>;

enum SupervisedProcess {
    Confined(ConfinedChild),
    CleanEnv(ProcessTree),
    ConnectedOnly,
}

impl SupervisedProcess {
    async fn kill_and_reap(&mut self) {
        match self {
            Self::Confined(child) => drop(child.kill_tree().await),
            Self::CleanEnv(tree) => drop(tree.kill().await),
            Self::ConnectedOnly => {}
        }
    }
}

struct WorkerConnection {
    writer: AsyncMutex<BoxAsyncWrite>,
    pending: Arc<Mutex<PendingMap>>,
    events: Arc<Mutex<BoundedEventRing>>,
    alive: Arc<AtomicBool>,
    request_counter: AtomicU64,
    ready: WorkerReadyInfo,
    process: AsyncMutex<SupervisedProcess>,
    reader_task: AbortHandle,
    worker_dir: Option<PathBuf>,
}

impl WorkerConnection {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    async fn send_request(
        &self,
        op: &str,
        params: serde_json::Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<serde_json::Value, FridaError> {
        if cancel.is_cancelled() {
            return Err(FridaError::Cancelled(format!(
                "frida `{op}` cancelled before dispatch"
            )));
        }
        let seq = self.request_counter.fetch_add(1, Ordering::Relaxed);
        let req_id = format!("req-{seq}");
        let frame = WorkerRequestFrame::new(req_id.clone(), op, params)?;
        let encoded = frame.encode_ndjson_line()?;

        let (reply_tx, reply_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.insert(req_id.clone(), reply_tx);
        }

        let write_result = {
            let mut writer = self.writer.lock().await;
            let write_res = writer.write_all(&encoded).await;
            match write_res {
                Ok(()) => writer.flush().await,
                Err(error) => Err(error),
            }
        };
        if let Err(error) = write_result {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.remove(&req_id);
            return Err(FridaError::TransportClosed(format!(
                "failed writing `{op}` request to Frida worker: {error}"
            )));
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
                return Err(FridaError::Cancelled(format!(
                    "frida `{op}` cancelled while awaiting worker reply"
                )));
            }
            timed = tokio::time::timeout(timeout, reply_rx) => timed,
        };

        match outcome {
            Ok(Ok(result)) => result,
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
        }
    }

    async fn shutdown(&self, timeout: Duration) {
        self.alive.store(false, Ordering::Release);
        let never = CancelSignal::never();
        drop(
            self.send_request("shutdown", serde_json::json!({}), timeout, &never)
                .await,
        );
        self.reader_task.abort();
        let mut process = self.process.lock().await;
        process.kill_and_reap().await;
        fail_all_pending(&self.pending, "frida worker shut down");
        if let Some(dir) = &self.worker_dir {
            drop(std::fs::remove_dir_all(dir));
        }
    }

    fn live_state(&self) -> FridaWorkerLiveState {
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        FridaWorkerLiveState {
            running: self.is_alive(),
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

/// Configuration for [`ConfinedStdioWorkerTransport`].
#[derive(Debug, Clone)]
pub struct StdioWorkerConfig {
    pub workspace_dir: PathBuf,
    pub python_executable: Option<PathBuf>,
    pub execution_mode: FridaExecutionMode,
    pub authorization_domain_id: String,
    pub allowed_env: Vec<(String, String)>,
    pub max_frame_bytes: usize,
    pub max_buffered_messages: usize,
    pub max_buffered_event_bytes: usize,
    pub allow_network: bool,
}

/// Real stdio NDJSON transport that spawns and supervises the confined Python Frida worker.
pub struct ConfinedStdioWorkerTransport {
    config: StdioWorkerConfig,
    connection: AsyncMutex<Option<Arc<WorkerConnection>>>,
    last_live: Arc<Mutex<FridaWorkerLiveState>>,
}

impl ConfinedStdioWorkerTransport {
    /// Construct a new confined stdio worker transport (lazy startup on first invocation).
    pub fn new(config: StdioWorkerConfig) -> Self {
        Self {
            config,
            connection: AsyncMutex::new(None),
            last_live: Arc::new(Mutex::new(FridaWorkerLiveState::default())),
        }
    }

    /// Construct a transport already connected to arbitrary async byte streams (for deterministic
    /// NDJSON protocol, framing-limit, and deadline tests using `tokio::io::duplex`).
    pub async fn from_connected_streams<W, R>(
        config: StdioWorkerConfig,
        writer: W,
        reader: R,
        handshake_timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Self, FridaError>
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        let last_live = Arc::new(Mutex::new(FridaWorkerLiveState::default()));
        let conn = connect_over_streams(
            Box::new(writer),
            reader,
            StreamConnectContext {
                process: SupervisedProcess::ConnectedOnly,
                worker_dir: None,
                config: &config,
                last_live: Arc::clone(&last_live),
                handshake_timeout,
                cancel,
            },
        )
        .await?;
        let live = conn.live_state();
        *last_live.lock().unwrap_or_else(PoisonError::into_inner) = live;
        Ok(Self {
            config,
            connection: AsyncMutex::new(Some(conn)),
            last_live,
        })
    }

    async fn spawn_connection(
        &self,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<Arc<WorkerConnection>, FridaError> {
        let python = resolve_worker_python(self.config.python_executable.as_deref())?;
        let (worker_dir, worker_script_path) = materialize_private_worker_script()?;

        let spawn_result = match self.config.execution_mode {
            FridaExecutionMode::OsConfined => {
                let policy = build_worker_confinement_policy(&python, &worker_dir, &self.config)?;
                let mut child = spawn_confined_with_stdio(
                    &policy,
                    ["-u", "--", &worker_script_path.to_string_lossy()],
                    WORKER_STDIO,
                )?;
                let stdin = child.take_stdin().ok_or_else(|| {
                    FridaError::TransportClosed("confined Frida worker missing stdin".to_owned())
                })?;
                let stdout = child.take_stdout().ok_or_else(|| {
                    FridaError::TransportClosed("confined Frida worker missing stdout".to_owned())
                })?;
                Ok((
                    Box::new(stdin) as BoxAsyncWrite,
                    stdout,
                    SupervisedProcess::Confined(child),
                ))
            }
            FridaExecutionMode::CleanEnvProcess => {
                let working_dir = self
                    .config
                    .workspace_dir
                    .is_dir()
                    .then_some(self.config.workspace_dir.as_path());
                let mut tree = spawn_clean_env(
                    &python,
                    ["-u", "--", &worker_script_path.to_string_lossy()],
                    working_dir,
                    &self.config.allowed_env,
                    WORKER_STDIO,
                )
                .map_err(|error| {
                    FridaError::Io(format!(
                        "failed spawning Frida worker `{}`: {error}",
                        python.display()
                    ))
                })?;
                let stdin = tree.take_stdin().ok_or_else(|| {
                    FridaError::TransportClosed("Frida worker missing stdin".to_owned())
                })?;
                let stdout = tree.take_stdout().ok_or_else(|| {
                    FridaError::TransportClosed("Frida worker missing stdout".to_owned())
                })?;
                Ok((
                    Box::new(stdin) as BoxAsyncWrite,
                    stdout,
                    SupervisedProcess::CleanEnv(tree),
                ))
            }
        };

        let (writer, stdout, process) = match spawn_result {
            Ok(parts) => parts,
            Err(error) => {
                drop(std::fs::remove_dir_all(&worker_dir));
                return Err(error);
            }
        };

        connect_over_streams(
            writer,
            stdout,
            StreamConnectContext {
                process,
                worker_dir: Some(worker_dir),
                config: &self.config,
                last_live: Arc::clone(&self.last_live),
                handshake_timeout: timeout,
                cancel,
            },
        )
        .await
    }
}

#[async_trait]
impl FridaWorkerTransport for ConfinedStdioWorkerTransport {
    async fn ensure_started(
        &self,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<WorkerReadyInfo, FridaError> {
        let mut guard = self.connection.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.is_alive() {
                return Ok(existing.ready.clone());
            }
            if let Some(dead) = guard.take() {
                dead.shutdown(Duration::from_secs(1)).await;
            }
        }
        let conn = self.spawn_connection(timeout, cancel).await?;
        let ready = conn.ready.clone();
        *self
            .last_live
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = conn.live_state();
        *guard = Some(conn);
        Ok(ready)
    }

    async fn request(
        &self,
        op: &str,
        params: serde_json::Value,
        timeout: Duration,
        cancel: &CancelSignal,
    ) -> Result<serde_json::Value, FridaError> {
        let conn = {
            let guard = self.connection.lock().await;
            guard
                .as_ref()
                .filter(|active| active.is_alive())
                .cloned()
                .ok_or_else(|| {
                    FridaError::WorkerNotRunning("Frida worker is not started".to_owned())
                })?
        };
        let result = conn.send_request(op, params, timeout, cancel).await;
        *self
            .last_live
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = conn.live_state();

        // Retire ONLY this connection instance (`Arc::ptr_eq`) on timeout, cancellation, or
        // transport failure so a concurrently respawned worker is never torn down by an old call.
        if matches!(
            result,
            Err(FridaError::TimedOut(_)
                | FridaError::Cancelled(_)
                | FridaError::TransportClosed(_)
                | FridaError::LimitExceeded(_))
        ) {
            let retired = {
                let mut guard = self.connection.lock().await;
                if guard
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(&conn, active))
                {
                    guard.take()
                } else {
                    None
                }
            };
            if let Some(active) = retired {
                active.shutdown(Duration::from_secs(1)).await;
                let mut live = self
                    .last_live
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                live.running = false;
            }
        }
        result
    }

    async fn shutdown(&self, timeout: Duration) -> Result<(), FridaError> {
        let active = {
            let mut guard = self.connection.lock().await;
            guard.take()
        };
        if let Some(conn) = active {
            conn.shutdown(timeout).await;
        }
        let mut live = self
            .last_live
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        live.running = false;
        Ok(())
    }

    fn live_state(&self) -> FridaWorkerLiveState {
        self.last_live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct StreamConnectContext<'a> {
    process: SupervisedProcess,
    worker_dir: Option<PathBuf>,
    config: &'a StdioWorkerConfig,
    last_live: Arc<Mutex<FridaWorkerLiveState>>,
    handshake_timeout: Duration,
    cancel: &'a CancelSignal,
}

async fn connect_over_streams<R>(
    writer: BoxAsyncWrite,
    reader: R,
    ctx: StreamConnectContext<'_>,
) -> Result<Arc<WorkerConnection>, FridaError>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(BTreeMap::new()));
    let events = Arc::new(Mutex::new(BoundedEventRing::new(
        ctx.config.max_buffered_messages,
        ctx.config.max_buffered_event_bytes,
    )));
    let alive = Arc::new(AtomicBool::new(true));
    let max_frame_bytes = ctx.config.max_frame_bytes;

    let reader_pending = Arc::clone(&pending);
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
        writer: AsyncMutex::new(writer),
        pending,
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

/// Build the [`ConfinementPolicy`] used to spawn the Frida Python worker subprocess.
pub fn build_worker_confinement_policy(
    python_exec: &Path,
    worker_dir: &Path,
    config: &StdioWorkerConfig,
) -> Result<ConfinementPolicy, FridaError> {
    let canonical_python = canonicalize(python_exec).map_err(|error| {
        FridaError::Io(format!(
            "failed canonicalizing Python executable `{}`: {error}",
            python_exec.display()
        ))
    })?;

    let mut rlimits = ResourceLimits::read_only_default();
    rlimits.max_open_files = Some(128);
    rlimits.max_address_space_bytes = Some(2 * 1024 * 1024 * 1024);

    let mut policy =
        ConfinementPolicy::new(canonical_python, config.authorization_domain_id.clone())
            .with_read_only_path(worker_dir)
            .with_allow_network(config.allow_network)
            .with_allow_subprocess(false)
            .with_allow_standard_devices(true)
            .with_rlimits(rlimits)
            .with_allowed_env(config.allowed_env.clone());

    if config.workspace_dir.is_dir() {
        let canonical_ws = canonicalize(&config.workspace_dir).map_err(|error| {
            FridaError::WorkspaceViolation(format!(
                "failed canonicalizing workspace directory `{}`: {error}",
                config.workspace_dir.display()
            ))
        })?;
        policy = policy
            .with_read_only_path(&canonical_ws)
            .with_working_dir(&canonical_ws);
    }

    policy.validate()?;
    Ok(policy)
}

fn materialize_private_worker_script() -> Result<(PathBuf, PathBuf), FridaError> {
    let seq = WORKER_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("oms-frida-worker-{pid}-{seq}"));
    private::create_trusted_dir(&dir).map_err(|error| {
        FridaError::Io(format!(
            "failed creating private Frida worker directory `{}`: {error}",
            dir.display()
        ))
    })?;
    let script_path = dir.join("worker.py");
    private::replace_file(&script_path, FRIDA_WORKER_SCRIPT.as_bytes()).map_err(|error| {
        drop(std::fs::remove_dir_all(&dir));
        FridaError::Io(format!(
            "failed writing private Frida worker script `{}`: {error}",
            script_path.display()
        ))
    })?;
    Ok((dir, script_path))
}

fn resolve_worker_python(explicit: Option<&Path>) -> Result<PathBuf, FridaError> {
    if let Some(path) = explicit {
        if path.is_file() {
            return canonicalize(path).map_err(|error| {
                FridaError::Io(format!(
                    "configured Frida Python `{}` cannot be resolved: {error}",
                    path.display()
                ))
            });
        }
        return Err(FridaError::NotFound(format!(
            "configured Frida Python executable `{}` does not exist",
            path.display()
        )));
    }

    let candidates: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe"]
    } else {
        &["python3", "python"]
    };
    let search_path = default_search_path();
    for dir in std::env::split_paths(&search_path) {
        for name in candidates {
            let candidate = dir.join(name);
            if candidate.is_file() {
                if let Ok(resolved) = canonicalize(&candidate) {
                    return Ok(resolved);
                }
            }
        }
    }

    Err(FridaError::NotFound(
        "no Python 3 interpreter found in sanitized search PATH; configure `python_executable`"
            .to_owned(),
    ))
}
