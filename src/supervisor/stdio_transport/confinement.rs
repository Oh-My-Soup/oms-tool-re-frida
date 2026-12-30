//! Worker subprocess environment construction, OS confinement policy assembly, private worker
//! script materialization, and Python interpreter resolution for
//! [`super::ConfinedStdioWorkerTransport`].

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use oms_confinement::{ConfinementPolicy, ResourceLimits, default_search_path};
use oms_platform_user::{canonicalize, private};

use super::StdioWorkerConfig;
use crate::{error::FridaError, worker_script::FRIDA_WORKER_SCRIPT};

static WORKER_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) fn effective_worker_env(
    config: &StdioWorkerConfig,
    generation: Option<u64>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = config
        .allowed_env
        .iter()
        .filter(|(key, _)| !key.starts_with("OMS_FRIDA_"))
        .cloned()
        .collect();
    if let Some(gen_id) = generation {
        env.push(("OMS_FRIDA_WORKER_GENERATION".to_owned(), gen_id.to_string()));
    }
    env.push((
        "OMS_FRIDA_MAX_FRAME_BYTES".to_owned(),
        config.max_frame_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_BUFFERED_MESSAGES".to_owned(),
        config.max_buffered_messages.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_BUFFERED_EVENT_BYTES".to_owned(),
        config.max_buffered_event_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_READ_BYTES".to_owned(),
        config.max_read_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_SCAN_BYTES".to_owned(),
        config.max_scan_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_WRITE_BYTES".to_owned(),
        config.max_write_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_SCRIPT_SOURCE_BYTES".to_owned(),
        config.max_script_source_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_MAX_RPC_RESULT_BYTES".to_owned(),
        config.max_rpc_result_bytes.to_string(),
    ));
    env.push((
        "OMS_FRIDA_ALLOW_NETWORK".to_owned(),
        if config.allow_network { "1" } else { "0" }.to_owned(),
    ));
    if let Some(ref allowed_dev) = config.allowed_remote_device {
        env.push(("OMS_FRIDA_ALLOWED_DEVICE".to_owned(), allowed_dev.clone()));
    }
    env
}

/// Build the [`ConfinementPolicy`] used to spawn the Frida Python worker subprocess.
pub fn build_worker_confinement_policy(
    python_exec: &Path,
    worker_dir: &Path,
    config: &StdioWorkerConfig,
) -> Result<ConfinementPolicy, FridaError> {
    build_worker_confinement_policy_with_generation(python_exec, worker_dir, config, None)
}

pub(super) fn build_worker_confinement_policy_with_generation(
    python_exec: &Path,
    worker_dir: &Path,
    config: &StdioWorkerConfig,
    generation: Option<u64>,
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
            .with_allow_unix_sockets(config.allow_unix_sockets)
            .with_allow_subprocess(false)
            .with_allow_standard_devices(true)
            .with_rlimits(rlimits)
            .with_allowed_env(effective_worker_env(config, generation));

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

pub(super) fn materialize_private_worker_script() -> Result<(PathBuf, PathBuf), FridaError> {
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

pub(super) fn resolve_worker_python(explicit: Option<&Path>) -> Result<PathBuf, FridaError> {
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
