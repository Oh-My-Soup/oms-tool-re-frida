//! Embedded Python Frida worker source and protocol constants.
//!
//! The worker speaks newline-delimited JSON-RPC over stdio with byte- and count-bounded
//! asynchronous `event` ring buffers, eager fixed-agent installation during critical
//! `attach`/`spawn` (zero lazy JS injection on read actions), pinned process identity
//! verification (`startTime` / `/proc` start ticks / `pidfd`), automatic cleanup of still-
//! suspended spawned processes on every exit/failure path, stopping `Memory.scan`, bounded hook
//! string reads, and pre-allocation frame/argument byte caps. It targets Frida 17.x APIs.

/// NDJSON wire protocol version spoken between [`crate::FridaWorkerSupervisor`] and the Python
/// worker.
pub const FRIDA_PROTOCOL_VERSION: u32 = 1;

/// Minimum supported Frida major version matching the resident agent and full-scope process APIs.
pub const MIN_SUPPORTED_FRIDA_MAJOR: u32 = 17;

/// Pinned Frida Python package requirement matching the resident JS agent API.
pub const FRIDA_PINNED_DEPENDENCY: &str = "frida==17.17.0";

/// Embedded resident JavaScript agent installed strictly during critical `attach`/`spawn`.
pub const FRIDA_AGENT_SOURCE: &str = include_str!("worker_script/agent.js");

/// Embedded Python worker script materialized into a private directory when starting a real
/// stdio worker subprocess.
pub const FRIDA_WORKER_SCRIPT: &str = concat!(
    include_str!("worker_script/worker_head.py"),
    include_str!("worker_script/agent.js"),
    "\n\"\"\"\n\n",
    include_str!("worker_script/worker_runtime.py"),
    "\n",
    include_str!("worker_script/worker_ops.py"),
);
