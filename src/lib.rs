//! `oms-tool-re-frida` — Confined Frida live process dynamic instrumentation tool (`oms_sdk::Tool`)
//! with all 27 actions, dynamic R13 capability classification, target-bound attach/kill
//! authorization, persistent remote origin & worker generation fencing, async lifecycle
//! concurrency fencing, pinned process identity & suspended-spawn cleanup, strict
//! `WorkspaceBoundary` confinement, pre-allocation bounded memory/scan/frame/output caps
//! (`CS-37`), pre-output & error secret redaction (`CS-55`), and standalone Protobuf stdio RPC
//! server.
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` across library and binary crates (`CS-15`).
//! - `trust_class = "confined_native"` declared in `oms-module.toml` (`CS-23`), while explicit
//!   unconfined `CleanEnvProcess` mode advertises `TrustClass::PrivilegedService` under
//!   [`UNCONFINED_MODULE_ID`] (`oms-module.privileged.toml`) and NEVER claims `ConfinedNative`.
//! - Fail-closed capability enforcement on every invocation: empty `granted_capabilities` or
//!   missing `workspace-root` / `frida-worker` / `frida-exec` / `frida-attach:<id>` /
//!   `frida-kill:<id>` handles always returns [`oms_sdk::SdkError::CapabilityDenied`] (`CS-34`).
//! - Fixed resident JS agent is installed eagerly during critical `attach`/`spawn`; read-only
//!   actions NEVER lazily inject JavaScript.
//! - Stateful session ownership fencing binds every Frida session, script, and hook to its
//!   creating OMS [`oms_contracts::SessionId`], canonical remote origin/device, and monotonic
//!   worker generation, reauthorizing remote network grants on every follow-up call.
//! - Strict [`oms_platform_fs_safe::WorkspaceBoundary`] and [`oms_platform_fs_safe::ConfinedRoot`]
//!   confinement on scripts, local spawn targets, working directories, and interpreter overrides.
//! - Clean-environment OS-confined worker spawning via `oms-confinement`, pre-allocation bounded
//!   NDJSON framing & `call_args`, stopping `Memory.scan`, bounded hook strings, byte-bounded
//!   asynchronous event ring buffers, per-call RPC deadlines (`CS-37`), and pre-output/error
//!   secret redaction across memory dumps, JSON outputs, and every error crossing the tool
//!   boundary (`CS-55`).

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
        FridaActionClassification, FridaAttachAllowlist, FridaAttachTargetRule, FridaAuthorityTier,
        FridaExecutionMode, FridaToolConfig, FridaWorkspacePolicy, WorkspaceAccessRequest,
        authorize_frida_capabilities, canonical_remote_tcp_origin, classify_frida_action,
        classify_frida_action_with_target, default_sanitized_frida_env, device_requires_network,
        effective_script_read_limit, frida_attach_handle, frida_kill_handle, frida_spawn_target_id,
        has_any_attach_target_grant, has_any_kill_target_grant, normalize_device_key,
        validate_spawn_args, validate_spawn_env, verify_invocation_binding,
        verify_target_handle_grant,
    },
    redaction::{MIN_REDACTED_KEY_BYTES, MemoryRedactor, REDACTED_PLACEHOLDER, RedactedMemoryRead},
    supervisor::{
        AttachProcessParams, BoundedEventRing, ConfinedStdioWorkerTransport, DrainMessagesParams,
        FridaWorkerSupervisor, FridaWorkerTransport, InstallHookParams, MockFridaWorkerTransport,
        ModuleQueryParams, RecordedWorkerRequest, ScanMemoryParams, SessionAuthorityMeta,
        SessionLifecycleKind, SessionOwnershipTable, SpawnProcessParams, StdioWorkerConfig,
        WorkerInboundFrame, WorkerRequestFrame, WorkerScope, build_worker_confinement_policy,
        validate_worker_ready_info,
    },
    tool::FridaTool,
    types::{
        DEFAULT_MAX_ACTIVE_SESSIONS, DEFAULT_MAX_BUFFERED_EVENT_BYTES,
        DEFAULT_MAX_BUFFERED_MESSAGES, DEFAULT_MAX_HOOKS_PER_SESSION,
        DEFAULT_MAX_INLINE_OUTPUT_BYTES, DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_RPC_RESULT_BYTES,
        DEFAULT_MAX_SCAN_BYTES, DEFAULT_MAX_SCRIPT_SOURCE_BYTES, DEFAULT_MAX_SCRIPTS_PER_SESSION,
        DEFAULT_MAX_WORKER_FRAME_BYTES, DEFAULT_MAX_WRITE_BYTES, DEFAULT_MESSAGES_LIMIT,
        DEFAULT_SHUTDOWN_TIMEOUT_SECS, DEFAULT_START_TIMEOUT_SECS, DEFAULT_TIMEOUT_SECS,
        FRIDA_ATTACH_HANDLE_PREFIX, FRIDA_CRITICAL_ACTIONS, FRIDA_EXEC_HANDLE,
        FRIDA_KILL_HANDLE_PREFIX, FRIDA_READONLY_ACTIONS, FRIDA_TOOL_ID, FRIDA_WORKER_HANDLE,
        FridaAction, FridaApplicationInfo, FridaDeviceInfo, FridaExportInfo, FridaHookInfo,
        FridaMemoryRead, FridaMemoryWriteResult, FridaMessageKind, FridaMessageRecord,
        FridaMessagesDrain, FridaModuleInfo, FridaProcessIdentity, FridaProcessInfo,
        FridaRangeInfo, FridaResolvedSymbol, FridaRuntimeSnapshot, FridaScanMatch, FridaScriptInfo,
        FridaSessionInfo, FridaThreadInfo, FridaToolInput, FridaWorkerLiveState,
        HARD_MAX_READ_BYTES, HARD_MAX_RPC_RESULT_BYTES, HARD_MAX_SCAN_BYTES, HARD_MAX_WRITE_BYTES,
        MAX_CALL_ARG_DEPTH, MAX_CALL_ARGS, MAX_CALL_ARGS_BYTES, MAX_ERROR_MESSAGE_BYTES,
        MAX_HOOK_NARGS, MAX_HOOK_STRING_BYTES, MAX_IDENTIFIER_BYTES, MAX_LIST_LIMIT,
        MAX_MESSAGE_DATA_BYTES, MAX_OUTPUT_CHUNK_BYTES, MAX_SCAN_PATTERN_BYTES,
        MAX_SINGLE_MESSAGE_BYTES, MAX_SPAWN_ARG_BYTES, MAX_SPAWN_ARGS, MAX_SPAWN_ENV_VALUE_BYTES,
        MAX_SPAWN_ENV_VARS, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS, WORKSPACE_ROOT_HANDLE,
        WorkerReadyInfo,
    },
    worker_script::{
        FRIDA_AGENT_SOURCE, FRIDA_PINNED_DEPENDENCY, FRIDA_PINNED_VERSION, FRIDA_PROTOCOL_VERSION,
        FRIDA_WORKER_SCRIPT, MIN_SUPPORTED_FRIDA_MAJOR, is_supported_frida_version,
        pinned_frida_version, worker_requirements_txt,
    },
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and confined RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-re-frida";

/// Separate OMS module identifier advertised when running in unconfined `CleanEnvProcess`
/// (`TrustClass::PrivilegedService`) mode (`oms-module.privileged.toml`).
pub const UNCONFINED_MODULE_ID: &str = "oms/tool-re-frida-privileged";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-re-frida`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for confined native execution (`TrustClass::ConfinedNative`).
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Embedded `oms-module.privileged.toml` manifest for unconfined `CleanEnvProcess` execution
/// (`TrustClass::PrivilegedService`).
pub fn privileged_module_manifest_toml() -> &'static str {
    include_str!("../oms-module.privileged.toml")
}

/// Build the confined native RPC [`HandshakeInfo`] advertised by `oms-tool-re-frida`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build the RPC [`HandshakeInfo`] accurately reflecting `config.execution_mode` and transport:
/// - Built-in `FridaExecutionMode::OsConfined` (`config.transport.is_none()`) ->
///   `MODULE_ID` + `TrustClass::ConfinedNative`
/// - `FridaExecutionMode::CleanEnvProcess` OR any custom injected transport
///   (`config.transport.is_some()`) -> `UNCONFINED_MODULE_ID` + `TrustClass::PrivilegedService`
pub fn handshake_info_for_config(config: &FridaToolConfig, limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        config.effective_module_id(),
        MODULE_VERSION,
        config.effective_trust_class(),
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`FridaTool`] for `config`.
pub fn build_rpc_server(config: FridaToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    let info = handshake_info_for_config(&config, &limits);
    RpcToolServer::new(info)
        .with_limits(limits)
        .with_tool(Arc::new(FridaTool::new(config)))
}

/// Serve [`FridaTool`] over Protobuf stdio RPC for `connection_epoch`.
pub async fn serve_tool_stdio(
    config: FridaToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
