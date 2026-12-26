//! `oms-tool-re-frida` — Confined Frida live process dynamic instrumentation tool (`oms_sdk::Tool`)
//! with all 27 actions, dynamic R13 capability classification, stateful session ownership fencing,
//! strict `WorkspaceBoundary` confinement, bounded memory/scan/output caps (`CS-37`), pre-output
//! memory dump redaction (`CS-55`), and standalone Protobuf stdio RPC server.
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` across library and binary crates (`CS-15`).
//! - `trust_class = "confined_native"` declared in `oms-module.toml` (`CS-23`).
//! - Fail-closed capability enforcement on every invocation: empty `granted_capabilities` or
//!   missing `workspace-root` / `frida-worker` / `frida-exec` handles always returns
//!   [`oms_sdk::SdkError::CapabilityDenied`] (`CS-34`).
//! - Read-only discovery/inspection actions (`SchedulingClass::Read`, `ApprovalSeverity::Low`)
//!   are strictly separated from invasive instrumentation and memory mutation actions
//!   (`SchedulingClass::Exec`, `ApprovalSeverity::Critical`).
//! - Stateful session ownership fencing binds every Frida session, script, and hook to its
//!   creating OMS [`oms_contracts::SessionId`].
//! - Strict [`oms_platform_fs_safe::WorkspaceBoundary`] and [`oms_platform_fs_safe::ConfinedRoot`]
//!   confinement on scripts, local spawn targets, working directories, and interpreter overrides.
//! - Clean-environment worker spawning via `oms-confinement`, bounded NDJSON framing, bounded
//!   asynchronous event ring buffers, per-call RPC deadlines (`CS-37`), and pre-output secret
//!   redaction across memory hex dumps, ASCII columns, and structured JSON (`CS-55`).

#![forbid(unsafe_code)]

pub mod error;
pub mod policy;
pub mod redaction;
pub mod supervisor;
pub mod tool;
pub mod types;
pub mod worker_script;

use std::sync::Arc;

use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};

pub use crate::{
    error::FridaError,
    policy::{
        FridaActionClassification, FridaAuthorityTier, FridaExecutionMode, FridaToolConfig,
        FridaWorkspacePolicy, WorkspaceAccessRequest, authorize_frida_capabilities,
        canonical_remote_tcp_origin, classify_frida_action, default_sanitized_frida_env,
        device_requires_network, effective_script_read_limit, validate_spawn_args,
        validate_spawn_env,
    },
    redaction::{MIN_REDACTED_KEY_BYTES, MemoryRedactor, REDACTED_PLACEHOLDER, RedactedMemoryRead},
    supervisor::{
        BoundedEventRing, ConfinedStdioWorkerTransport, DrainMessagesParams, FridaWorkerSupervisor,
        FridaWorkerTransport, InstallHookParams, MockFridaWorkerTransport, ModuleQueryParams,
        RecordedWorkerRequest, ScanMemoryParams, SessionOwnershipTable, SpawnProcessParams,
        StdioWorkerConfig, WorkerInboundFrame, WorkerRequestFrame, build_worker_confinement_policy,
    },
    tool::FridaTool,
    types::{
        DEFAULT_MAX_ACTIVE_SESSIONS, DEFAULT_MAX_BUFFERED_EVENT_BYTES,
        DEFAULT_MAX_BUFFERED_MESSAGES, DEFAULT_MAX_HOOKS_PER_SESSION,
        DEFAULT_MAX_INLINE_OUTPUT_BYTES, DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_SCAN_BYTES,
        DEFAULT_MAX_SCRIPT_SOURCE_BYTES, DEFAULT_MAX_SCRIPTS_PER_SESSION,
        DEFAULT_MAX_WORKER_FRAME_BYTES, DEFAULT_MAX_WRITE_BYTES, DEFAULT_MESSAGES_LIMIT,
        DEFAULT_SHUTDOWN_TIMEOUT_SECS, DEFAULT_START_TIMEOUT_SECS, DEFAULT_TIMEOUT_SECS,
        FRIDA_CRITICAL_ACTIONS, FRIDA_EXEC_HANDLE, FRIDA_READONLY_ACTIONS, FRIDA_TOOL_ID,
        FRIDA_WORKER_HANDLE, FridaAction, FridaApplicationInfo, FridaDeviceInfo, FridaExportInfo,
        FridaHookInfo, FridaMemoryRead, FridaMemoryWriteResult, FridaMessageKind,
        FridaMessageRecord, FridaMessagesDrain, FridaModuleInfo, FridaProcessInfo, FridaRangeInfo,
        FridaResolvedSymbol, FridaRuntimeSnapshot, FridaScanMatch, FridaScriptInfo,
        FridaSessionInfo, FridaThreadInfo, FridaToolInput, FridaWorkerLiveState,
        HARD_MAX_READ_BYTES, HARD_MAX_SCAN_BYTES, HARD_MAX_WRITE_BYTES, MAX_HOOK_NARGS,
        MAX_IDENTIFIER_BYTES, MAX_LIST_LIMIT, MAX_SCAN_PATTERN_BYTES, MAX_SPAWN_ARG_BYTES,
        MAX_SPAWN_ARGS, MAX_SPAWN_ENV_VALUE_BYTES, MAX_SPAWN_ENV_VARS, MAX_TIMEOUT_SECS,
        MIN_TIMEOUT_SECS, WORKSPACE_ROOT_HANDLE, WorkerReadyInfo,
    },
    worker_script::{FRIDA_PINNED_DEPENDENCY, FRIDA_PROTOCOL_VERSION, FRIDA_WORKER_SCRIPT},
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-re-frida";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-re-frida`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-re-frida`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`FridaTool`] for `config`.
pub fn build_rpc_server(config: FridaToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(FridaTool::new(config)))
}

/// Serve [`FridaTool`] over confined Protobuf stdio RPC for `connection_epoch`.
pub async fn serve_tool_stdio(
    config: FridaToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
