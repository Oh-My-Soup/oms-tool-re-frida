//! Domain types, all 27 [`FridaAction`] variants, input parameters, protocol DTOs, and
//! bounded resource limits (`CS-37`) for `oms-tool-re-frida`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Canonical tool identifier advertised in [`oms_contracts::ToolDescriptor`].
pub const FRIDA_TOOL_ID: &str = "frida";

/// Canonical workspace root handle advertised in `oms-module.toml` and capability requests.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Program handle authorizing confined Frida worker process execution (read-only inspection).
pub const FRIDA_WORKER_HANDLE: &str = "frida-worker";

/// High-privilege program handle authorizing invasive instrumentation, code injection,
/// memory writes, process spawn/attach/kill, and lifecycle control (`SchedulingClass::Exec`).
pub const FRIDA_EXEC_HANDLE: &str = "frida-exec";

/// Prefix for target-bound attach capability handles (`frida-attach:<target_id>`).
pub const FRIDA_ATTACH_HANDLE_PREFIX: &str = "frida-attach:";

/// Prefix for target-bound kill capability handles (`frida-kill:<target_id>`).
pub const FRIDA_KILL_HANDLE_PREFIX: &str = "frida-kill:";

/// Default per-operation RPC timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Minimum allowed per-operation RPC timeout in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 5;

/// Maximum allowed per-operation RPC timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 600;

/// Default worker startup handshake timeout in seconds.
pub const DEFAULT_START_TIMEOUT_SECS: u64 = 60;

/// Default worker graceful shutdown timeout in seconds.
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 5;

/// Default maximum memory read size per `read` call (64 KiB).
pub const DEFAULT_MAX_READ_BYTES: usize = 64 * 1024;

/// Absolute hard ceiling for memory read size per `read` call (1 MiB).
pub const HARD_MAX_READ_BYTES: usize = 1024 * 1024;

/// Default maximum memory scan region size per `scan` call (4 MiB).
pub const DEFAULT_MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// Absolute hard ceiling for memory scan region size per `scan` call (16 MiB).
pub const HARD_MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum hex write payload size in decoded bytes per `write` call (64 KiB).
pub const DEFAULT_MAX_WRITE_BYTES: usize = 64 * 1024;

/// Absolute hard ceiling for hex write payload size in decoded bytes per `write` call (256 KiB).
pub const HARD_MAX_WRITE_BYTES: usize = 256 * 1024;

/// Default maximum JavaScript source size for `load` / `eval` (512 KiB).
pub const DEFAULT_MAX_SCRIPT_SOURCE_BYTES: usize = 512 * 1024;

/// Default maximum serialized byte budget for `call` / `eval` RPC results (`CS-37`, 64 KiB).
pub const DEFAULT_MAX_RPC_RESULT_BYTES: usize = 64 * 1024;

/// Absolute hard ceiling for `call` / `eval` RPC results enforced pre-allocation (`CS-37`, 64 KiB).
pub const HARD_MAX_RPC_RESULT_BYTES: usize = 64 * 1024;

/// Default maximum NDJSON line frame size accepted from the Frida worker (4 MiB).
pub const DEFAULT_MAX_WORKER_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum asynchronous messages retained in the worker/host ring buffer.
pub const DEFAULT_MAX_BUFFERED_MESSAGES: usize = 4_096;

/// Default maximum total bytes retained in the host-side event ring buffer (2 MiB).
pub const DEFAULT_MAX_BUFFERED_EVENT_BYTES: usize = 2 * 1024 * 1024;

/// Default inline text output byte cap returned in `ToolOutput` (64 KiB).
pub const DEFAULT_MAX_INLINE_OUTPUT_BYTES: usize = 64 * 1024;

/// Default maximum active Frida sessions per supervisor instance.
pub const DEFAULT_MAX_ACTIVE_SESSIONS: usize = 16;

/// Default maximum loaded user scripts per Frida session.
pub const DEFAULT_MAX_SCRIPTS_PER_SESSION: usize = 64;

/// Default maximum installed interceptor hooks per Frida session.
pub const DEFAULT_MAX_HOOKS_PER_SESSION: usize = 128;

/// Maximum hook argument capture count (`nargs`), matching the Frida resident agent cap.
pub const MAX_HOOK_NARGS: usize = 8;

/// Maximum `spawn` argument count.
pub const MAX_SPAWN_ARGS: usize = 64;

/// Maximum single `spawn` argument byte length.
pub const MAX_SPAWN_ARG_BYTES: usize = 4 * 1024;

/// Maximum `spawn` custom environment variable count.
pub const MAX_SPAWN_ENV_VARS: usize = 64;

/// Maximum single `spawn` environment variable value byte length.
pub const MAX_SPAWN_ENV_VALUE_BYTES: usize = 4 * 1024;

/// Maximum rows returned by any list/scan/messages action.
pub const MAX_LIST_LIMIT: usize = 4_096;

/// Default row limit for `messages` drain when omitted.
pub const DEFAULT_MESSAGES_LIMIT: usize = 200;

/// Maximum length of a target spec, symbol, module, filter, or identifier string.
pub const MAX_IDENTIFIER_BYTES: usize = 512;

/// Maximum length of a memory scan pattern string.
pub const MAX_SCAN_PATTERN_BYTES: usize = 1_024;

/// Maximum number of JSON RPC `call_args` forwarded to a script export (`CS-37`).
pub const MAX_CALL_ARGS: usize = 32;

/// Maximum serialized UTF-8 byte size of `call_args` (`CS-37`).
pub const MAX_CALL_ARGS_BYTES: usize = 64 * 1024;

/// Maximum JSON nesting depth permitted inside `call_args` (`CS-37`).
pub const MAX_CALL_ARG_DEPTH: usize = 16;

/// Maximum UTF-8 byte length read for a single hooked string argument (`CS-37`).
pub const MAX_HOOK_STRING_BYTES: usize = 512;

/// Maximum UTF-8 byte length of a single error message crossing the tool boundary (`CS-37`).
pub const MAX_ERROR_MESSAGE_BYTES: usize = 4 * 1024;

/// Maximum UTF-8 byte length of a single worker-buffered asynchronous message (`CS-37`).
pub const MAX_SINGLE_MESSAGE_BYTES: usize = 64 * 1024;

/// Maximum raw binary byte length attached to a single asynchronous message (`CS-37`).
pub const MAX_MESSAGE_DATA_BYTES: usize = 32 * 1024;

/// Maximum raw byte length decoded from one spawned-process stdio chunk (`CS-37`).
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 16 * 1024;

/// All 27 supported actions of the `frida` live dynamic instrumentation tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FridaAction {
    Devices,
    Processes,
    Applications,
    Attach,
    Spawn,
    Resume,
    Kill,
    Detach,
    Sessions,
    Load,
    Unload,
    Call,
    Eval,
    Messages,
    Modules,
    Exports,
    Symbols,
    Ranges,
    Threads,
    Resolve,
    Read,
    Write,
    Scan,
    Hook,
    Unhook,
    Hooks,
    Stop,
}

impl FridaAction {
    /// Complete ordered list of all 27 supported Frida tool actions.
    pub const ALL: [Self; 27] = [
        Self::Devices,
        Self::Processes,
        Self::Applications,
        Self::Attach,
        Self::Spawn,
        Self::Resume,
        Self::Kill,
        Self::Detach,
        Self::Sessions,
        Self::Load,
        Self::Unload,
        Self::Call,
        Self::Eval,
        Self::Messages,
        Self::Modules,
        Self::Exports,
        Self::Symbols,
        Self::Ranges,
        Self::Threads,
        Self::Resolve,
        Self::Read,
        Self::Write,
        Self::Scan,
        Self::Hook,
        Self::Unhook,
        Self::Hooks,
        Self::Stop,
    ];

    /// Canonical lowercase action name used in tool JSON schemas and worker RPC frames.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Devices => "devices",
            Self::Processes => "processes",
            Self::Applications => "applications",
            Self::Attach => "attach",
            Self::Spawn => "spawn",
            Self::Resume => "resume",
            Self::Kill => "kill",
            Self::Detach => "detach",
            Self::Sessions => "sessions",
            Self::Load => "load",
            Self::Unload => "unload",
            Self::Call => "call",
            Self::Eval => "eval",
            Self::Messages => "messages",
            Self::Modules => "modules",
            Self::Exports => "exports",
            Self::Symbols => "symbols",
            Self::Ranges => "ranges",
            Self::Threads => "threads",
            Self::Resolve => "resolve",
            Self::Read => "read",
            Self::Write => "write",
            Self::Scan => "scan",
            Self::Hook => "hook",
            Self::Unhook => "unhook",
            Self::Hooks => "hooks",
            Self::Stop => "stop",
        }
    }

    /// Returns `true` iff this action only observes target/runtime state without injecting code,
    /// mutating memory, or altering process/session lifecycle.
    pub const fn is_read_only(self) -> bool {
        match self {
            Self::Devices
            | Self::Processes
            | Self::Applications
            | Self::Sessions
            | Self::Messages
            | Self::Modules
            | Self::Exports
            | Self::Symbols
            | Self::Ranges
            | Self::Threads
            | Self::Resolve
            | Self::Read
            | Self::Scan
            | Self::Hooks => true,
            Self::Attach
            | Self::Spawn
            | Self::Resume
            | Self::Kill
            | Self::Detach
            | Self::Load
            | Self::Unload
            | Self::Call
            | Self::Eval
            | Self::Write
            | Self::Hook
            | Self::Unhook
            | Self::Stop => false,
        }
    }

    /// Returns `true` iff this action performs invasive process control, code injection,
    /// script execution, hooking, or memory mutation (`ApprovalSeverity::Critical`).
    pub const fn is_invasive_exec(self) -> bool {
        match self {
            Self::Attach
            | Self::Spawn
            | Self::Resume
            | Self::Kill
            | Self::Load
            | Self::Call
            | Self::Eval
            | Self::Write
            | Self::Hook => true,
            Self::Devices
            | Self::Processes
            | Self::Applications
            | Self::Detach
            | Self::Sessions
            | Self::Unload
            | Self::Messages
            | Self::Modules
            | Self::Exports
            | Self::Symbols
            | Self::Ranges
            | Self::Threads
            | Self::Resolve
            | Self::Read
            | Self::Scan
            | Self::Unhook
            | Self::Hooks
            | Self::Stop => false,
        }
    }

    /// Returns `true` iff this action tears down an existing session, script, hook, or worker.
    pub const fn is_lifecycle_control(self) -> bool {
        match self {
            Self::Detach | Self::Unload | Self::Unhook | Self::Stop => true,
            Self::Devices
            | Self::Processes
            | Self::Applications
            | Self::Attach
            | Self::Spawn
            | Self::Resume
            | Self::Kill
            | Self::Sessions
            | Self::Load
            | Self::Call
            | Self::Eval
            | Self::Messages
            | Self::Modules
            | Self::Exports
            | Self::Symbols
            | Self::Ranges
            | Self::Threads
            | Self::Resolve
            | Self::Read
            | Self::Write
            | Self::Scan
            | Self::Hook
            | Self::Hooks => false,
        }
    }
}

/// Exact list of read-only Frida action names.
pub const FRIDA_READONLY_ACTIONS: [&str; 14] = [
    "devices",
    "processes",
    "applications",
    "sessions",
    "messages",
    "modules",
    "exports",
    "symbols",
    "ranges",
    "threads",
    "resolve",
    "read",
    "scan",
    "hooks",
];

/// Exact list of critical invasive/mutating Frida action names.
pub const FRIDA_CRITICAL_ACTIONS: [&str; 9] = [
    "attach", "spawn", "resume", "kill", "load", "call", "eval", "write", "hook",
];

/// Structured input arguments deserialized from [`oms_contracts::ToolInvocation::arguments_json`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FridaToolInput {
    pub action: FridaAction,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub name: Option<String>,
    /// Optional explicit allowlist target rule identifier bound on `attach`.
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    /// Optional workspace-confined script file path for `load` or `eval`.
    #[serde(default)]
    pub script_file: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub call_args: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub protection: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub nargs: Option<usize>,
    #[serde(default)]
    pub strings: Option<Vec<usize>>,
    #[serde(default)]
    pub backtrace: Option<bool>,
    #[serde(default)]
    pub retval: Option<bool>,
    #[serde(default)]
    pub hook: Option<String>,
    #[serde(default)]
    pub since: Option<u64>,
    #[serde(default)]
    pub clear: Option<bool>,
    #[serde(default)]
    pub python: Option<String>,
    #[serde(default)]
    pub timeout: Option<u64>,
}

/// A Frida device: local host, USB device, or remote `frida-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaDeviceInfo {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// Stable target process identity pinned at attach/spawn time and verified before every
/// lifecycle operation (`resume` / `kill`) to prevent numeric-PID reuse attacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FridaProcessIdentity {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// One process enumerated on a Frida device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FridaProcessInfo {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// One installed application enumerated on a Frida device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaApplicationInfo {
    pub identifier: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Live or detached Frida session metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FridaSessionInfo {
    pub id: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub device: String,
    #[serde(default)]
    pub scripts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached: Option<String>,
    #[serde(default)]
    pub pending_resume: bool,
    #[serde(default)]
    pub agent_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_identity: Option<FridaProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// Loaded JavaScript agent metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaScriptInfo {
    pub id: String,
    pub session: String,
    pub name: String,
}

/// Kinds of asynchronous messages emitted by the Frida worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FridaMessageKind {
    Send,
    Error,
    Hook,
    Detached,
    Output,
}

impl FridaMessageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Error => "error",
            Self::Hook => "hook",
            Self::Detached => "detached",
            Self::Output => "output",
        }
    }
}

/// One buffered asynchronous message from a target script, hook, lifecycle event, or stdio stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaMessageRecord {
    pub seq: u64,
    pub kind: FridaMessageKind,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    pub payload: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    pub timestamp: u64,
}

/// Result of draining buffered messages from the worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaMessagesDrain {
    pub messages: Vec<FridaMessageRecord>,
    pub returned: usize,
    pub matched: usize,
    pub dropped: u64,
    pub cursor: u64,
}

/// Loaded module in the target process address space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaModuleInfo {
    pub name: String,
    pub base: String,
    pub size: u64,
    pub path: String,
}

/// Exported or internal symbol in a target module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaExportInfo {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub address: String,
}

/// Virtual memory range in the target process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaRangeInfo {
    pub base: String,
    pub size: u64,
    pub protection: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Target process thread descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaThreadInfo {
    pub id: u64,
    pub state: String,
}

/// Result of resolving an address, `module!symbol`, or bare symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaResolvedSymbol {
    pub spec: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Result of reading memory from the target process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaMemoryRead {
    pub address: String,
    pub size: usize,
    pub hex: String,
}

/// Result of writing hex bytes into target memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaMemoryWriteResult {
    pub address: String,
    pub size: usize,
}

/// One memory scan match returned by `scan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaScanMatch {
    pub address: String,
    pub size: usize,
}

/// Installed `Interceptor` hook metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaHookInfo {
    pub id: String,
    #[serde(default)]
    pub session: String,
    pub spec: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Worker runtime snapshot returned by the `sessions` action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FridaRuntimeSnapshot {
    pub frida_version: String,
    pub python: String,
    #[serde(default)]
    pub sessions: Vec<FridaSessionInfo>,
    #[serde(default)]
    pub scripts: Vec<FridaScriptInfo>,
    #[serde(default)]
    pub hooks: Vec<FridaHookInfo>,
    #[serde(default)]
    pub pending_messages: usize,
}

/// Worker handshake metadata returned by `ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerReadyInfo {
    pub protocol: u32,
    pub frida_version: String,
    pub python: String,
    pub executable: String,
}

/// Live transport status counters exposed by [`crate::FridaWorkerSupervisor`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaWorkerLiveState {
    pub running: bool,
    #[serde(default)]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frida_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python: Option<String>,
    pub events_seen: u64,
    pub dropped_events: u64,
}
