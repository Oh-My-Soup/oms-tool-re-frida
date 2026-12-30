//! Embedded Python Frida worker source and protocol constants.
//!
//! The worker speaks newline-delimited JSON-RPC over stdio with aggregate-byte- and count-bounded
//! event and dispatch queues, active-request-aware cancellation retention, bounded pending-spawn
//! bookkeeping (`CS-37`), eager fixed-agent installation during critical `attach`/`spawn` (zero
//! lazy JS injection on read actions), and pinned process identity verification (`startTime` /
//! `/proc` start ticks / `pidfd`). Its two-phase acknowledged `frida.Cancellable` spawn protocol
//! (`spawn_prepared` -> `spawn_commit` -> `spawn_invoking` -> `spawn_created`/`spawn_aborted`/
//! `spawn_cleaned`) retains token reconciliation while rejecting non-local spawn unless the
//! trusted device binding guarantees cleanup identity before invocation. It also enforces stopping
//! `Memory.scan`, bounded hook string reads, pre-allocation frame, argument, and RPC/eval result
//! byte caps, and the exact pinned Frida version declared in [`FRIDA_PINNED_DEPENDENCY`].

use crate::error::FridaError;

/// NDJSON wire protocol version spoken between [`crate::FridaWorkerSupervisor`] and the Python
/// worker.
pub const FRIDA_PROTOCOL_VERSION: u32 = 1;

/// Major version corresponding to [`FRIDA_PINNED_DEPENDENCY`].
pub const MIN_SUPPORTED_FRIDA_MAJOR: u32 = 17;

/// Exact pinned Frida runtime version enforced during worker handshake and RPC dispatch.
pub const FRIDA_PINNED_VERSION: &str = "17.17.0";

/// Pinned Frida Python package requirement matching the resident JS agent API and
/// `requirements-worker.txt`.
pub const FRIDA_PINNED_DEPENDENCY: &str = "frida==17.17.0";

/// Embedded `requirements-worker.txt` pinning the exact supported Frida Python package.
pub fn worker_requirements_txt() -> &'static str {
    include_str!("../requirements-worker.txt")
}

/// Extract the exact pinned Frida version from [`FRIDA_PINNED_DEPENDENCY`], failing closed if
/// the constant is not a valid `frida==<major>.<minor>.<patch>` pin.
pub fn pinned_frida_version() -> Result<&'static str, FridaError> {
    let version = FRIDA_PINNED_DEPENDENCY
        .trim()
        .strip_prefix("frida==")
        .ok_or_else(|| {
            FridaError::WorkerProtocol(format!(
                "invalid FRIDA_PINNED_DEPENDENCY `{FRIDA_PINNED_DEPENDENCY}`: expected exact `frida==<version>` pin"
            ))
        })?;
    let mut parts = version.split('.');
    let valid_triplet = parts
        .next()
        .is_some_and(|seg| !seg.is_empty() && seg.bytes().all(|byte| byte.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|seg| !seg.is_empty() && seg.bytes().all(|byte| byte.is_ascii_digit()))
        && parts
            .next()
            .is_some_and(|seg| !seg.is_empty() && seg.bytes().all(|byte| byte.is_ascii_digit()))
        && parts.next().is_none();
    if !valid_triplet || version != FRIDA_PINNED_VERSION {
        return Err(FridaError::WorkerProtocol(format!(
            "inconsistent FRIDA_PINNED_DEPENDENCY `{FRIDA_PINNED_DEPENDENCY}`"
        )));
    }
    Ok(version)
}

/// Returns `true` iff `version` exactly matches the pinned Frida runtime version in
/// [`FRIDA_PINNED_DEPENDENCY`].
pub fn is_supported_frida_version(version: &str) -> bool {
    let trimmed = version.trim();
    pinned_frida_version().is_ok_and(|expected| trimmed == expected)
}

/// Embedded resident JavaScript agent installed strictly during critical `attach`/`spawn`.
pub const FRIDA_AGENT_SOURCE: &str = include_str!("worker_script/agent.js");

/// Embedded Python worker script materialized into a private directory when starting a real
/// stdio worker subprocess.
pub const FRIDA_WORKER_SCRIPT: &str = concat!(
    include_str!("worker_script/worker_head.py"),
    include_str!("worker_script/agent.js"),
    "\n\"\"\"\n\n",
    include_str!("worker_script/worker_bounds.py"),
    "\n",
    include_str!("worker_script/worker_runtime.py"),
    "\n",
    include_str!("worker_script/worker_ops.py"),
);
