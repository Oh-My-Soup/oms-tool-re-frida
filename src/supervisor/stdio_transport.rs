//! Confined stdio JSON-RPC worker transport (`ConfinedStdioWorkerTransport`) built on
//! [`oms_confinement::spawn_confined_with_stdio`] / [`oms_confinement::spawn_clean_env`].
//!
//! Manages a private worker script directory, clean environment, pre-allocation bounded NDJSON
//! framing (both inbound and outbound), exact pinned-version handshake verification, monotonic
//! worker generation tracking, asynchronous event ring buffer, per-request RPC deadlines,
//! cancellation-safe spawn handshake & suspended-PID cleanup (out-of-band `cancel` + graceful
//! shutdown + orphan recovery before hard `SIGKILL`), and deterministic process-tree termination.

mod confinement;
mod connection;
mod spawn_state;

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{StdioConfig, StdioMode, spawn_clean_env, spawn_confined_with_stdio};
use oms_sdk::CancelSignal;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
};

pub use self::confinement::build_worker_confinement_policy;
use self::{
    confinement::{
        build_worker_confinement_policy_with_generation, effective_worker_env,
        materialize_private_worker_script, resolve_worker_python,
    },
    connection::{
        BoxAsyncWrite, StreamConnectContext, SupervisedProcess, WorkerConnection,
        connect_over_streams,
    },
    spawn_state::InFlightSpawnState,
};
use crate::{
    error::FridaError,
    policy::{FridaExecutionMode, FridaToolConfig},
    supervisor::FridaWorkerTransport,
    types::{
        DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_RPC_RESULT_BYTES, DEFAULT_MAX_SCAN_BYTES,
        DEFAULT_MAX_SCRIPT_SOURCE_BYTES, DEFAULT_MAX_WRITE_BYTES, DEFAULT_SHUTDOWN_TIMEOUT_SECS,
        FridaWorkerLiveState, WorkerReadyInfo,
    },
};

const WORKER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

static WORKER_GENERATION_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    pub allow_unix_sockets: bool,
    pub allowed_remote_device: Option<String>,
    pub max_read_bytes: usize,
    pub max_scan_bytes: usize,
    pub max_write_bytes: usize,
    pub max_script_source_bytes: usize,
    pub max_rpc_result_bytes: usize,
    pub shutdown_timeout: Duration,
}

impl StdioWorkerConfig {
    /// Construct a network-disabled (`allow_network = false`) local/USB worker configuration
    /// derived from `config`.
    pub fn for_local(config: &FridaToolConfig) -> Self {
        Self {
            workspace_dir: config.workspace_dir.clone(),
            python_executable: config.python_executable.clone(),
            execution_mode: config.execution_mode,
            authorization_domain_id: format!("{}:local", config.authorization_domain_id),
            allowed_env: config.allowed_env.clone(),
            max_frame_bytes: config.max_worker_frame_bytes,
            max_buffered_messages: config.max_buffered_messages,
            max_buffered_event_bytes: config.max_buffered_event_bytes,
            allow_network: false,
            allow_unix_sockets: false,
            allowed_remote_device: None,
            max_read_bytes: config.max_read_bytes,
            max_scan_bytes: config.max_scan_bytes,
            max_write_bytes: config.max_write_bytes,
            max_script_source_bytes: config.max_script_source_bytes,
            max_rpc_result_bytes: config.max_rpc_result_bytes,
            shutdown_timeout: config.shutdown_timeout,
        }
    }

    /// Construct a remote-capable worker configuration that PRESERVES `config.execution_mode`
    /// (`OsConfined` stays OS-confined via Landlock/seccomp with `allow_network = true`,
    /// `allow_unix_sockets = false`, distinct `authorization_domain_id`, and worker-side remote
    /// device pinning).
    pub fn for_remote(config: &FridaToolConfig, remote_device_key: &str) -> Self {
        Self {
            workspace_dir: config.workspace_dir.clone(),
            python_executable: config.python_executable.clone(),
            execution_mode: config.execution_mode,
            authorization_domain_id: format!(
                "{}:remote:{remote_device_key}",
                config.authorization_domain_id
            ),
            allowed_env: config.allowed_env.clone(),
            max_frame_bytes: config.max_worker_frame_bytes,
            max_buffered_messages: config.max_buffered_messages,
            max_buffered_event_bytes: config.max_buffered_event_bytes,
            allow_network: true,
            allow_unix_sockets: false,
            allowed_remote_device: Some(remote_device_key.to_owned()),
            max_read_bytes: config.max_read_bytes,
            max_scan_bytes: config.max_scan_bytes,
            max_write_bytes: config.max_write_bytes,
            max_script_source_bytes: config.max_script_source_bytes,
            max_rpc_result_bytes: config.max_rpc_result_bytes,
            shutdown_timeout: config.shutdown_timeout,
        }
    }

    /// Minimal constructor with safe defaults for tests and custom setups.
    pub fn minimal(
        workspace_dir: PathBuf,
        authorization_domain_id: impl Into<String>,
        allowed_env: Vec<(String, String)>,
        max_frame_bytes: usize,
    ) -> Self {
        Self {
            workspace_dir,
            python_executable: None,
            execution_mode: FridaExecutionMode::OsConfined,
            authorization_domain_id: authorization_domain_id.into(),
            allowed_env,
            max_frame_bytes,
            max_buffered_messages: 64,
            max_buffered_event_bytes: 64 * 1024,
            allow_network: false,
            allow_unix_sockets: false,
            allowed_remote_device: None,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            max_write_bytes: DEFAULT_MAX_WRITE_BYTES,
            max_script_source_bytes: DEFAULT_MAX_SCRIPT_SOURCE_BYTES,
            max_rpc_result_bytes: DEFAULT_MAX_RPC_RESULT_BYTES,
            shutdown_timeout: Duration::from_secs(DEFAULT_SHUTDOWN_TIMEOUT_SECS),
        }
    }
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

    /// Borrow this transport's [`StdioWorkerConfig`].
    pub fn config(&self) -> &StdioWorkerConfig {
        &self.config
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
        let generation = WORKER_GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let last_live = Arc::new(Mutex::new(FridaWorkerLiveState::default()));
        let conn = connect_over_streams(
            Box::new(writer),
            reader,
            StreamConnectContext {
                generation,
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
        let generation = WORKER_GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let effective_env = effective_worker_env(&self.config, Some(generation));

        let spawn_result = match self.config.execution_mode {
            FridaExecutionMode::OsConfined => {
                let policy = build_worker_confinement_policy_with_generation(
                    &python,
                    &worker_dir,
                    &self.config,
                    Some(generation),
                )?;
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
                    &effective_env,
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
                generation,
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

    async fn recover_orphan_spawn(&self, orphan: &mut InFlightSpawnState, grace: Duration) -> bool {
        let never = CancelSignal::never();
        let Ok(recovery_conn) = self.spawn_connection(grace, &never).await else {
            return false;
        };
        let cleaned = if let Some(pid) = orphan.pid {
            let expected_identity = orphan
                .process_identity
                .as_ref()
                .and_then(|ident| serde_json::to_value(ident).ok());
            recovery_conn
                .send_request(
                    "cleanup_spawn",
                    serde_json::json!({
                        "device": orphan.device,
                        "pid": pid,
                        "expectedIdentity": expected_identity,
                    }),
                    grace,
                    &never,
                )
                .await
                .is_ok()
        } else if !orphan.spawn_token.is_empty() && !orphan.program.is_empty() {
            match recovery_conn
                .send_request(
                    "reconcile_spawn",
                    serde_json::json!({
                        "device": orphan.device,
                        "program": orphan.program,
                        "args": orphan.args,
                        "spawnToken": orphan.spawn_token,
                        "preSpawnPids": orphan.pre_spawn_pids,
                        "preSpawnTruncated": orphan.pre_spawn_truncated,
                        "requestId": orphan.request_id,
                    }),
                    grace,
                    &never,
                )
                .await
            {
                Ok(reply) => {
                    let status = reply
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if let Some(suspected) = reply
                        .get("suspectedPids")
                        .and_then(serde_json::Value::as_array)
                    {
                        for item in suspected.iter().take(32) {
                            if let Some(pid) = item.as_u64().and_then(|val| u32::try_from(val).ok())
                            {
                                if !orphan.suspected_pids.contains(&pid) {
                                    orphan.suspected_pids.push(pid);
                                }
                            }
                        }
                    }
                    if let Some(reason) = reply.get("reason").and_then(serde_json::Value::as_str) {
                        if !reason.is_empty() {
                            orphan.unconfirmed_reason = Some(reason.to_owned());
                        }
                    }
                    status == "cleaned"
                }
                Err(_) => false,
            }
        } else {
            false
        };
        recovery_conn.shutdown(Duration::from_secs(2)).await;
        cleaned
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
                dead.shutdown(self.config.shutdown_timeout).await;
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
        let (req_id, mut result) = conn.send_request_tracked(op, params, timeout, cancel).await;
        *self
            .last_live
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = conn.live_state();

        if result.is_ok() {
            conn.clear_tracked_spawn(&req_id);
            return result;
        }

        // Cancellation-safe handshake before retiring the worker: on timeout or cancellation,
        // send an out-of-band `cancel` control frame so an in-flight `device.spawn`, `attach`,
        // or agent load cleans up and reports any suspended PID BEFORE graceful shutdown.
        let cleanup_grace = self.config.shutdown_timeout.max(Duration::from_millis(250));
        if matches!(
            result,
            Err(FridaError::TimedOut(_) | FridaError::Cancelled(_))
        ) {
            conn.cancel_inflight_request(&req_id, cleanup_grace).await;
        }

        // Retire ONLY this connection instance (`Arc::ptr_eq`) on timeout, cancellation, or
        // transport/frame failure so a concurrently respawned worker is never torn down by an old
        // call, and pending suspended spawns inside the worker are cleaned up on graceful shutdown.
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
                active.shutdown(cleanup_grace).await;
                let mut live = self
                    .last_live
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                live.running = false;
            }
        }

        // If `spawn` was not confirmed aborted-before-spawn or cleaned (either a PID was reported
        // via `spawn_created` or `device.spawn()` hung / worker crashed before returning a PID),
        // run verified orphan recovery / token reconciliation on a fresh worker before surfacing
        // any unconfirmed spawn state to the caller.
        if op == "spawn" {
            if let Some(mut orphan) = conn.take_uncleaned_spawn(&req_id) {
                let recovered = if conn.connected_only {
                    false
                } else {
                    self.recover_orphan_spawn(&mut orphan, cleanup_grace).await
                };
                if !recovered {
                    result = annotate_uncleaned_spawn_error(result, &orphan);
                }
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

fn annotate_uncleaned_spawn_error(
    result: Result<serde_json::Value, FridaError>,
    orphan: &InFlightSpawnState,
) -> Result<serde_json::Value, FridaError> {
    let suffix = if let Some(pid) = orphan.pid {
        format!(
            " (unconfirmed suspended spawn pid {pid} on device `{}`)",
            orphan.device
        )
    } else {
        let suspected = if orphan.suspected_pids.is_empty() {
            String::new()
        } else {
            let list: Vec<String> = orphan
                .suspected_pids
                .iter()
                .map(ToString::to_string)
                .collect();
            format!("; suspected pids: [{}]", list.join(", "))
        };
        let reason = orphan
            .unconfirmed_reason
            .as_deref()
            .map_or_else(String::new, |msg| format!("; {msg}"));
        format!(
            " (unconfirmed unreturned spawn token {} for `{}` on device `{}`{suspected}{reason})",
            orphan.spawn_token, orphan.program, orphan.device
        )
    };
    result.map_err(|err| match err {
        FridaError::TimedOut(msg) => FridaError::TimedOut(format!("{msg}{suffix}")),
        FridaError::Cancelled(msg) => FridaError::Cancelled(format!("{msg}{suffix}")),
        FridaError::TransportClosed(msg) => FridaError::TransportClosed(format!("{msg}{suffix}")),
        FridaError::WorkerOperation(msg) => FridaError::WorkerOperation(format!("{msg}{suffix}")),
        other => other,
    })
}
