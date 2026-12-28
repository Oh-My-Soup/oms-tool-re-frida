//! Security policy, R13 action classification, fail-closed capability verification (`CS-34`),
//! workspace path confinement, and [`FridaToolConfig`] for `oms-tool-re-frida`.

pub mod target;
pub mod workspace;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use oms_confinement::{CHILD_LOCALE, default_search_path};
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, FsConstraints, NetworkProtocol, RedirectPolicy,
    RelativeResourcePath, ResourceHandleId, SchedulingClass, TrustClass,
};
use oms_sdk::fs_grant::{authorize_fs_list, authorize_fs_read};
use serde::{Deserialize, Serialize};

pub(crate) use self::workspace::is_local_device;
pub use self::{
    target::{
        FridaAttachAllowlist, FridaAttachTargetRule, frida_attach_handle, frida_kill_handle,
        frida_spawn_target_id, has_any_attach_target_grant, has_any_kill_target_grant,
        normalize_device_key, verify_invocation_binding, verify_target_handle_grant,
    },
    workspace::{FridaWorkspacePolicy, validate_spawn_args, validate_spawn_env},
};
use crate::{
    MODULE_ID, UNCONFINED_MODULE_ID,
    error::FridaError,
    redaction::MemoryRedactor,
    supervisor::FridaWorkerTransport,
    types::{
        DEFAULT_MAX_ACTIVE_SESSIONS, DEFAULT_MAX_BUFFERED_EVENT_BYTES,
        DEFAULT_MAX_BUFFERED_MESSAGES, DEFAULT_MAX_HOOKS_PER_SESSION,
        DEFAULT_MAX_INLINE_OUTPUT_BYTES, DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_RPC_RESULT_BYTES,
        DEFAULT_MAX_SCAN_BYTES, DEFAULT_MAX_SCRIPT_SOURCE_BYTES, DEFAULT_MAX_SCRIPTS_PER_SESSION,
        DEFAULT_MAX_WORKER_FRAME_BYTES, DEFAULT_MAX_WRITE_BYTES, DEFAULT_SHUTDOWN_TIMEOUT_SECS,
        DEFAULT_START_TIMEOUT_SECS, DEFAULT_TIMEOUT_SECS, FRIDA_EXEC_HANDLE, FRIDA_WORKER_HANDLE,
        FridaAction, HARD_MAX_READ_BYTES, HARD_MAX_RPC_RESULT_BYTES, HARD_MAX_SCAN_BYTES,
        HARD_MAX_WRITE_BYTES, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS, WORKSPACE_ROOT_HANDLE,
    },
};

/// How the Frida worker subprocess is launched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FridaExecutionMode {
    /// Launch the worker under OS confinement (`oms_confinement::spawn_confined_with_stdio`).
    #[default]
    OsConfined,
    /// Launch the worker as a clean-environment process tree (`oms_confinement::spawn_clean_env`).
    ///
    /// Required only on hosts where OS seccomp/sandbox filters block process-debugging syscalls
    /// needed by Frida itself; must be explicitly opted into by operator configuration.
    CleanEnvProcess,
}

/// Authority tier required by a classified [`FridaAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FridaAuthorityTier {
    /// Read-only discovery, session inspection, symbol resolution, memory reads, and scans.
    ReadOnlyInspection,
    /// Lifecycle teardown (`detach`, `unload`, `unhook`, `stop`).
    LifecycleControl,
    /// Invasive process control, code injection, script execution, hooking, or memory mutation.
    InvasiveInstrumentation,
}

/// One workspace file or directory access required by a Frida invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAccessRequest {
    /// Workspace-relative path required by the invocation.
    pub path: RelativeResourcePath,
    /// Maximum read size in bytes (`0` for directory checks such as `cwd`).
    pub max_bytes: u64,
    /// `true` when checking a directory (`cwd`) via `authorize_fs_list`; `false` for files.
    pub is_directory: bool,
}

/// Dynamic R13 classification of a Frida tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FridaActionClassification {
    pub action: FridaAction,
    pub is_read_only: bool,
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub authority_tier: FridaAuthorityTier,
    pub requires_exec_grant: bool,
    pub requires_network: bool,
    /// Trimmed remote device selector when `requires_network` is `true`.
    pub remote_device: Option<String>,
    /// Optional target-bound capability handle (`frida-attach:<id>` or `frida-kill:<id>`).
    pub required_target_handle: Option<ResourceHandleId>,
    pub required_capabilities: Vec<CapabilitySpec>,
}

/// Construct a validated [`ResourceHandleId`] from a static handle constant.
pub(crate) fn parse_resource_handle(name: &'static str) -> Result<ResourceHandleId, FridaError> {
    ResourceHandleId::new(name).map_err(|error| {
        FridaError::CapabilityDenied(format!("invalid static resource handle `{name}`: {error}"))
    })
}

/// Returns `true` iff `device` targets a remote/networked Frida device rather than local or USB.
///
/// Recognizes Frida's built-in remote device IDs (`"remote"`, `"socket"`, `"tcp"`, `"barebone"`),
/// prefixed forms (`"socket@..."`, `"tcp@..."`, `"tcp://..."`), and any `host:port` or `@` spec
/// case-insensitively.
pub fn device_requires_network(device: Option<&str>) -> bool {
    let Some(trimmed) = device.map(str::trim).filter(|val| !val.is_empty()) else {
        return false;
    };
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("usb") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(lower.as_str(), "remote" | "socket" | "tcp" | "barebone")
        || lower.starts_with("socket@")
        || lower.starts_with("tcp@")
        || lower.starts_with("tcp://")
        || lower.contains(':')
        || lower.contains('@')
}

/// Normalize an explicit remote Frida TCP endpoint (`host:port`, `tcp://host:port`,
/// `socket@host:port`, `tcp@host:port`, or `[ipv6]:port`) to canonical `"tcp://<host>:<port>"`.
///
/// Returns `None` for generic aliases (`"remote"`, `"socket"`, `"tcp"`, `"barebone"`) or
/// malformed specs without an explicit non-zero port so `NetworkConnect` matching fails closed.
pub fn canonical_remote_tcp_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let authority = lower
        .strip_prefix("tcp://")
        .or_else(|| lower.strip_prefix("socket@"))
        .or_else(|| lower.strip_prefix("tcp@"))
        .unwrap_or(lower.as_str());
    if authority.is_empty()
        || authority.bytes().any(|byte| {
            byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'@')
        })
    {
        return None;
    }

    let (host, port_str) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host_part = authority.get(..=close)?;
        let rest = authority.get(close.saturating_add(1)..)?;
        let port_part = rest.strip_prefix(':')?;
        if host_part.len() <= 2 {
            return None;
        }
        (host_part, port_part)
    } else {
        let (host_part, port_part) = authority.rsplit_once(':')?;
        if host_part.is_empty() || host_part.contains(':') {
            return None;
        }
        (host_part, port_part)
    };

    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(format!("tcp://{host}:{port}"))
}

/// Classify a [`FridaAction`] (and optional `device` selector) into its [`SchedulingClass`],
/// [`ApprovalSeverity`], [`FridaAuthorityTier`], and required [`CapabilitySpec`] set.
///
/// Rules:
/// - Read-only actions (`devices`, `processes`, `applications`, `sessions`, `messages`, `modules`,
///   `exports`, `symbols`, `ranges`, `threads`, `resolve`, `read`, `scan`, `hooks`):
///   `SchedulingClass::Read`, `ApprovalSeverity::Low`, requires `workspace-root` (`FsRead`) and
///   `frida-worker` (`ProcessSpawn`).
/// - Invasive/mutating actions (`attach`, `spawn`, `resume`, `kill`, `load`, `call`, `eval`,
///   `write`, `hook`):
///   `SchedulingClass::Exec`, `ApprovalSeverity::Critical`, requires `workspace-root` (`FsRead`),
///   `frida-worker`, and `frida-exec` (`ProcessSpawn`).
/// - Lifecycle teardown actions (`detach`, `unload`, `unhook`, `stop`):
///   `SchedulingClass::Exec`, `ApprovalSeverity::High`, requires `workspace-root` (`FsRead`),
///   `frida-worker`, and `frida-exec` (`ProcessSpawn`).
pub fn classify_frida_action(
    action: FridaAction,
    device: Option<&str>,
) -> FridaActionClassification {
    classify_frida_action_with_target(action, device, None)
}

/// Classify a [`FridaAction`] with an optional target-bound capability handle
/// (`frida-attach:<id>` or `frida-kill:<id>`).
pub fn classify_frida_action_with_target(
    action: FridaAction,
    device: Option<&str>,
    required_target_handle: Option<ResourceHandleId>,
) -> FridaActionClassification {
    let requires_network = device_requires_network(device);
    let remote_device = requires_network
        .then(|| device.map(str::trim).filter(|val| !val.is_empty()))
        .flatten()
        .map(str::to_owned);

    let mut required_capabilities = Vec::new();
    if let Ok(root_handle) = parse_resource_handle(WORKSPACE_ROOT_HANDLE) {
        required_capabilities.push(CapabilitySpec::FsRead {
            root_handle,
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        });
    }

    let (is_read_only, scheduling_class, approval_severity, authority_tier, requires_exec_grant) =
        if action.is_read_only() {
            if let Ok(worker_handle) = parse_resource_handle(FRIDA_WORKER_HANDLE) {
                required_capabilities.push(CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![worker_handle],
                    allow_network: false,
                });
            }
            (
                true,
                SchedulingClass::Read,
                ApprovalSeverity::Low,
                FridaAuthorityTier::ReadOnlyInspection,
                false,
            )
        } else {
            let (severity, tier) = if action.is_invasive_exec() {
                (
                    ApprovalSeverity::Critical,
                    FridaAuthorityTier::InvasiveInstrumentation,
                )
            } else {
                (ApprovalSeverity::High, FridaAuthorityTier::LifecycleControl)
            };
            let mut allowed_program_handles: Vec<ResourceHandleId> =
                [FRIDA_WORKER_HANDLE, FRIDA_EXEC_HANDLE]
                    .into_iter()
                    .filter_map(|handle| parse_resource_handle(handle).ok())
                    .collect();
            if let Some(ref target_handle) = required_target_handle {
                if !allowed_program_handles.contains(target_handle) {
                    allowed_program_handles.push(target_handle.clone());
                }
            }
            if !allowed_program_handles.is_empty() {
                required_capabilities.push(CapabilitySpec::ProcessSpawn {
                    allowed_program_handles,
                    allow_network: false,
                });
            }
            (false, SchedulingClass::Exec, severity, tier, true)
        };

    if let Some(origin) = remote_device
        .as_deref()
        .and_then(canonical_remote_tcp_origin)
    {
        required_capabilities.push(CapabilitySpec::NetworkConnect {
            origin,
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        });
    }

    FridaActionClassification {
        action,
        is_read_only,
        scheduling_class,
        approval_severity,
        authority_tier,
        requires_exec_grant,
        requires_network,
        remote_device,
        required_target_handle,
        required_capabilities,
    }
}

/// Compute the strictest effective script read byte limit authorized by `granted_capabilities`
/// for `req_path` (bounded by `configured_max_bytes`).
///
/// Returns `None` if no `FsRead` grant authorizes reading even 1 byte of `req_path` (taking into
/// account `subpath`, `allow_subdirectories`, `allowed_extensions`, and `max_read_bytes`).
pub fn effective_script_read_limit(
    granted_capabilities: &[CapabilitySpec],
    req_path: &RelativeResourcePath,
    configured_max_bytes: usize,
) -> Option<usize> {
    let root_handle = parse_resource_handle(WORKSPACE_ROOT_HANDLE).ok()?;
    let mut best_limit: Option<usize> = None;

    for grant in granted_capabilities {
        let CapabilitySpec::FsRead { constraints, .. } = grant else {
            continue;
        };
        if !authorize_fs_read(std::slice::from_ref(grant), &root_handle, req_path, 1) {
            continue;
        }
        let grant_cap = match constraints.max_read_bytes {
            None => configured_max_bytes,
            Some(cap) => {
                let cap_usize = usize::try_from(cap).unwrap_or(usize::MAX);
                configured_max_bytes.min(cap_usize)
            }
        };
        best_limit = Some(best_limit.map_or(grant_cap, |prev| prev.max(grant_cap)));
    }
    best_limit
}

/// Fail-closed verification that `granted_capabilities` authorizes `classification` and every
/// requested workspace file/directory path (`CS-34`, `CS-85`).
///
/// Empty `granted_capabilities` ALWAYS returns [`FridaError::CapabilityDenied`].
/// Every explicit file/directory path is validated through `oms_sdk::fs_grant` (`authorize_fs_read`
/// / `authorize_fs_list`), enforcing `root_handle`, `subpath`, `allow_subdirectories`,
/// `allowed_extensions`, and `max_read_bytes`. Remote `NetworkConnect` grants MUST match
/// `NetworkProtocol::Tcp`, `RedirectPolicy::DenyAll`, and the canonical target `tcp://host:port`.
pub fn authorize_frida_capabilities(
    classification: &FridaActionClassification,
    required_fs_paths: &[WorkspaceAccessRequest],
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), FridaError> {
    if granted_capabilities.is_empty() {
        return Err(FridaError::CapabilityDenied(format!(
            "frida action `{}` denied: granted_capabilities is empty",
            classification.action.as_str()
        )));
    }

    let root_handle = parse_resource_handle(WORKSPACE_ROOT_HANDLE)?;
    let expected_remote_origin = classification
        .remote_device
        .as_deref()
        .and_then(canonical_remote_tcp_origin);

    let mut has_root_fs_read = false;
    let mut has_worker_spawn = false;
    let mut has_exec_spawn = false;
    let mut has_network_grant = false;

    for grant in granted_capabilities {
        match grant {
            CapabilitySpec::FsRead {
                root_handle: granted_root,
                subpath,
                ..
            } => {
                if granted_root == &root_handle
                    && subpath.as_ref().is_none_or(RelativeResourcePath::is_root)
                {
                    has_root_fs_read = true;
                }
            }
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                ..
            } => {
                // `ProcessSpawn { allow_network: true }` MUST NEVER satisfy remote Frida network
                // authority: every remote operation requires an origin-specific `NetworkConnect`
                // grant so origin pinning and later revocation cannot be bypassed.
                if allowed_program_handles
                    .iter()
                    .any(|handle| handle.as_str() == FRIDA_WORKER_HANDLE)
                {
                    has_worker_spawn = true;
                }
                if allowed_program_handles
                    .iter()
                    .any(|handle| handle.as_str() == FRIDA_EXEC_HANDLE)
                {
                    has_exec_spawn = true;
                }
            }
            CapabilitySpec::NetworkConnect {
                origin,
                protocol,
                redirect_policy,
            } => {
                if *protocol == NetworkProtocol::Tcp && *redirect_policy == RedirectPolicy::DenyAll
                {
                    if let (Some(expected), Some(granted_origin)) = (
                        expected_remote_origin.as_deref(),
                        canonical_remote_tcp_origin(origin),
                    ) {
                        if granted_origin == expected {
                            has_network_grant = true;
                        }
                    }
                }
            }
            CapabilitySpec::FsWrite { .. }
            | CapabilitySpec::SecretUse { .. }
            | CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. }
            | CapabilitySpec::Delegate { .. } => {}
        }
    }

    if required_fs_paths.is_empty() {
        if !has_root_fs_read {
            return Err(FridaError::CapabilityDenied(format!(
                "frida action `{}` requires FsRead grant on `{WORKSPACE_ROOT_HANDLE}`",
                classification.action.as_str()
            )));
        }
    } else {
        for req in required_fs_paths {
            let authorized = if req.is_directory {
                authorize_fs_list(granted_capabilities, &root_handle, &req.path)
            } else {
                authorize_fs_read(granted_capabilities, &root_handle, &req.path, req.max_bytes)
            };
            if !authorized {
                return Err(FridaError::CapabilityDenied(format!(
                    "frida action `{}` lacks authorized FsRead grant for workspace path `{}`",
                    classification.action.as_str(),
                    req.path.as_str()
                )));
            }
        }
    }

    if !has_worker_spawn {
        return Err(FridaError::CapabilityDenied(format!(
            "frida action `{}` requires ProcessSpawn grant including `{FRIDA_WORKER_HANDLE}`",
            classification.action.as_str()
        )));
    }

    if classification.requires_exec_grant && !has_exec_spawn {
        return Err(FridaError::CapabilityDenied(format!(
            "frida action `{}` requires ProcessSpawn grant including `{FRIDA_EXEC_HANDLE}` ({:?})",
            classification.action.as_str(),
            classification.approval_severity
        )));
    }

    // Synthetic `frida-exec` alone MUST NEVER authorize attaching to or killing arbitrary
    // OS processes: require explicit target-bound `frida-attach:<id>` / `frida-kill:<id>`
    // handles before reaching the worker.
    if let Some(ref required_target) = classification.required_target_handle {
        verify_target_handle_grant(required_target, granted_capabilities, None)?;
    } else if classification.action == FridaAction::Attach
        && !has_any_attach_target_grant(granted_capabilities)
    {
        return Err(FridaError::CapabilityDenied(
            "frida action `attach` requires a target-bound `frida-attach:<target_id>` handle in ProcessSpawn; bare `frida-exec` cannot attach to arbitrary processes".to_owned(),
        ));
    } else if classification.action == FridaAction::Kill
        && !has_any_kill_target_grant(granted_capabilities)
    {
        return Err(FridaError::CapabilityDenied(
            "frida action `kill` requires a target-bound `frida-kill:<target_id>` handle in ProcessSpawn; bare `frida-exec` cannot kill arbitrary processes".to_owned(),
        ));
    }

    if classification.requires_network {
        let Some(ref expected_origin) = expected_remote_origin else {
            let target_label = classification.remote_device.as_deref().unwrap_or("remote");
            return Err(FridaError::CapabilityDenied(format!(
                "frida action `{}` targeting unpinned remote alias `{target_label}` denied: specify an explicit host:port endpoint authorized by an origin-specific Tcp/DenyAll NetworkConnect grant",
                classification.action.as_str()
            )));
        };
        if !has_network_grant {
            return Err(FridaError::CapabilityDenied(format!(
                "frida action `{}` targeting remote origin `{expected_origin}` requires an exact Tcp/DenyAll NetworkConnect grant (ProcessSpawn allow_network cannot bypass origin-specific NetworkConnect)",
                classification.action.as_str()
            )));
        }
    }

    Ok(())
}

/// Sanitized non-interactive environment allowlist passed to spawned Frida worker subprocesses.
pub fn default_sanitized_frida_env(workspace_dir: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".to_owned(), default_search_path()),
        (
            "HOME".to_owned(),
            workspace_dir.to_string_lossy().into_owned(),
        ),
        ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
        ("LC_ALL".to_owned(), CHILD_LOCALE.to_owned()),
        ("TERM".to_owned(), "dumb".to_owned()),
        ("PYTHONNOUSERSITE".to_owned(), "1".to_owned()),
        ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
        ("PYTHONUNBUFFERED".to_owned(), "1".to_owned()),
    ]
}

/// Configuration for [`crate::FridaTool`] and [`crate::FridaWorkerSupervisor`].
#[derive(Clone)]
pub struct FridaToolConfig {
    /// Authorized workspace root directory confining scripts, local spawn targets, and `cwd`.
    pub workspace_dir: PathBuf,
    /// Optional explicit Python 3 executable configured by the host operator.
    pub python_executable: Option<PathBuf>,
    /// Whether a per-call `python` parameter may override the interpreter (default `false`).
    ///
    /// Even when enabled, per-call overrides are strictly confined inside `workspace_dir`.
    pub allow_python_override: bool,
    /// Subprocess confinement mode for the Frida stdio worker (default `OsConfined`).
    pub execution_mode: FridaExecutionMode,
    /// Non-empty authorization domain identifier bound into [`oms_confinement::ConfinementPolicy`].
    pub authorization_domain_id: String,
    /// Default per-call RPC deadline when `timeout` is omitted.
    pub request_timeout: Duration,
    /// Deadline for worker startup handshake (`ping`).
    pub start_timeout: Duration,
    /// Deadline for graceful worker shutdown before hard process-tree termination.
    pub shutdown_timeout: Duration,
    /// Maximum bytes read per `read` call (`1..=HARD_MAX_READ_BYTES`).
    pub max_read_bytes: usize,
    /// Maximum region bytes scanned per `scan` call (`1..=HARD_MAX_SCAN_BYTES`).
    pub max_scan_bytes: usize,
    /// Maximum decoded bytes written per `write` call (`1..=HARD_MAX_WRITE_BYTES`).
    pub max_write_bytes: usize,
    /// Maximum UTF-8 bytes allowed for `load`/`eval` JavaScript source or `script_file`.
    pub max_script_source_bytes: usize,
    /// Maximum serialized byte budget for `call`/`eval` RPC results enforced pre-allocation (`CS-37`).
    pub max_rpc_result_bytes: usize,
    /// Maximum NDJSON response line bytes accepted from the worker (`CS-37`).
    pub max_worker_frame_bytes: usize,
    /// Maximum asynchronous messages retained in the bounded ring buffer (`CS-37`).
    pub max_buffered_messages: usize,
    /// Maximum total bytes retained in the host-side event ring buffer (`CS-37`).
    pub max_buffered_event_bytes: usize,
    /// Maximum inline output text bytes returned in `ToolOutput`.
    pub max_inline_output_bytes: usize,
    /// Maximum concurrent live Frida sessions tracked by the supervisor.
    pub max_active_sessions: usize,
    /// Maximum loaded user scripts per Frida session.
    pub max_scripts_per_session: usize,
    /// Maximum installed interceptor hooks per Frida session.
    pub max_hooks_per_session: usize,
    /// Explicit environment variable allowlist for the confined worker subprocess.
    pub allowed_env: Vec<(String, String)>,
    /// Fail-closed target allowlist governing which processes `attach` (and `kill`) may target.
    pub attach_allowlist: FridaAttachAllowlist,
    /// Pre-output secret redactor applied to memory dumps, outputs, and errors (`CS-55`).
    pub redactor: MemoryRedactor,
    /// Optional injectable worker transport (for deterministic tests or custom transports).
    pub transport: Option<Arc<dyn FridaWorkerTransport>>,
}

impl std::fmt::Debug for FridaToolConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FridaToolConfig")
            .field("workspace_dir", &self.workspace_dir)
            .field("python_executable", &self.python_executable)
            .field("allow_python_override", &self.allow_python_override)
            .field("execution_mode", &self.execution_mode)
            .field("authorization_domain_id", &self.authorization_domain_id)
            .field("request_timeout", &self.request_timeout)
            .field("max_read_bytes", &self.max_read_bytes)
            .field("max_scan_bytes", &self.max_scan_bytes)
            .field("max_write_bytes", &self.max_write_bytes)
            .field("max_worker_frame_bytes", &self.max_worker_frame_bytes)
            .field("max_buffered_messages", &self.max_buffered_messages)
            .field("max_inline_output_bytes", &self.max_inline_output_bytes)
            .field(
                "attach_allowlist_rules",
                &self.attach_allowlist.rules().len(),
            )
            .field("has_custom_transport", &self.transport.is_some())
            .finish_non_exhaustive()
    }
}

impl FridaToolConfig {
    /// Create a fail-closed default [`FridaToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        let workspace_dir = workspace_dir.into();
        let allowed_env = default_sanitized_frida_env(&workspace_dir);
        Self {
            workspace_dir,
            python_executable: None,
            allow_python_override: false,
            execution_mode: FridaExecutionMode::OsConfined,
            authorization_domain_id: "oms/tool-re-frida".to_owned(),
            request_timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            start_timeout: Duration::from_secs(DEFAULT_START_TIMEOUT_SECS),
            shutdown_timeout: Duration::from_secs(DEFAULT_SHUTDOWN_TIMEOUT_SECS),
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            max_write_bytes: DEFAULT_MAX_WRITE_BYTES,
            max_script_source_bytes: DEFAULT_MAX_SCRIPT_SOURCE_BYTES,
            max_rpc_result_bytes: DEFAULT_MAX_RPC_RESULT_BYTES,
            max_worker_frame_bytes: DEFAULT_MAX_WORKER_FRAME_BYTES,
            max_buffered_messages: DEFAULT_MAX_BUFFERED_MESSAGES,
            max_buffered_event_bytes: DEFAULT_MAX_BUFFERED_EVENT_BYTES,
            max_inline_output_bytes: DEFAULT_MAX_INLINE_OUTPUT_BYTES,
            max_active_sessions: DEFAULT_MAX_ACTIVE_SESSIONS,
            max_scripts_per_session: DEFAULT_MAX_SCRIPTS_PER_SESSION,
            max_hooks_per_session: DEFAULT_MAX_HOOKS_PER_SESSION,
            allowed_env,
            attach_allowlist: FridaAttachAllowlist::new(),
            redactor: MemoryRedactor::new(),
            transport: None,
        }
    }

    /// Return the enforceable [`TrustClass`] matching `self.execution_mode` and transport.
    ///
    /// ONLY built-in `OsConfined` execution (`self.transport.is_none()`) may advertise
    /// [`TrustClass::ConfinedNative`]. Unconfined `CleanEnvProcess` mode AND any custom injected
    /// [`FridaWorkerTransport`] MUST advertise [`TrustClass::PrivilegedService`] rather than
    /// falsely claiming OS confinement.
    pub const fn effective_trust_class(&self) -> TrustClass {
        if self.transport.is_some() {
            return TrustClass::PrivilegedService;
        }
        match self.execution_mode {
            FridaExecutionMode::OsConfined => TrustClass::ConfinedNative,
            FridaExecutionMode::CleanEnvProcess => TrustClass::PrivilegedService,
        }
    }

    /// Return the module identifier matching [`Self::effective_trust_class`].
    pub const fn effective_module_id(&self) -> &'static str {
        if self.transport.is_some() {
            return UNCONFINED_MODULE_ID;
        }
        match self.execution_mode {
            FridaExecutionMode::OsConfined => MODULE_ID,
            FridaExecutionMode::CleanEnvProcess => UNCONFINED_MODULE_ID,
        }
    }

    /// Add one stable target rule to the fail-closed `attach` allowlist.
    pub fn with_attach_target(mut self, rule: FridaAttachTargetRule) -> Self {
        self.attach_allowlist.add_rule(rule);
        self
    }

    /// Replace the configured `attach` target allowlist.
    pub fn with_attach_allowlist(mut self, allowlist: FridaAttachAllowlist) -> Self {
        self.attach_allowlist = allowlist;
        self
    }

    pub fn with_python_executable(mut self, python: impl Into<PathBuf>) -> Self {
        self.python_executable = Some(python.into());
        self
    }

    pub fn with_allow_python_override(mut self, allow: bool) -> Self {
        self.allow_python_override = allow;
        self
    }

    pub fn with_execution_mode(mut self, mode: FridaExecutionMode) -> Self {
        self.execution_mode = mode;
        self
    }

    pub fn with_authorization_domain_id(mut self, domain_id: impl Into<String>) -> Self {
        self.authorization_domain_id = domain_id.into();
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_start_timeout(mut self, timeout: Duration) -> Self {
        self.start_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_max_read_bytes(mut self, max_bytes: usize) -> Self {
        self.max_read_bytes = max_bytes.clamp(1, HARD_MAX_READ_BYTES);
        self
    }

    pub fn with_max_scan_bytes(mut self, max_bytes: usize) -> Self {
        self.max_scan_bytes = max_bytes.clamp(1, HARD_MAX_SCAN_BYTES);
        self
    }

    pub fn with_max_write_bytes(mut self, max_bytes: usize) -> Self {
        self.max_write_bytes = max_bytes.clamp(1, HARD_MAX_WRITE_BYTES);
        self
    }

    pub fn with_max_script_source_bytes(mut self, max_bytes: usize) -> Self {
        self.max_script_source_bytes = max_bytes.max(1);
        self
    }

    pub fn with_max_rpc_result_bytes(mut self, max_bytes: usize) -> Self {
        self.max_rpc_result_bytes = max_bytes.clamp(256, HARD_MAX_RPC_RESULT_BYTES);
        self
    }

    pub fn with_max_worker_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_worker_frame_bytes = max_bytes.max(1024);
        self
    }

    pub fn with_max_buffered_messages(mut self, max_messages: usize) -> Self {
        self.max_buffered_messages = max_messages.max(1);
        self
    }

    pub fn with_max_inline_output_bytes(mut self, max_bytes: usize) -> Self {
        self.max_inline_output_bytes = max_bytes.max(256);
        self
    }

    pub fn with_max_active_sessions(mut self, max_sessions: usize) -> Self {
        self.max_active_sessions = max_sessions.max(1);
        self
    }

    pub fn with_allowed_env(mut self, env: Vec<(String, String)>) -> Self {
        self.allowed_env = env;
        self
    }

    pub fn with_redacted_secrets<I, S>(mut self, secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        for secret in secrets {
            self.redactor.register_secret(secret.as_ref());
        }
        self
    }

    pub fn with_transport(mut self, transport: Arc<dyn FridaWorkerTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Resolve the effective per-call timeout honoring `MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS`
    /// when a caller supplies an explicit timeout, or `self.request_timeout` when omitted.
    pub fn effective_timeout(&self, requested_secs: Option<u64>) -> Duration {
        match requested_secs {
            Some(secs) => Duration::from_secs(secs.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS)),
            None => self.request_timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_resource_handles_validate_cleanly() {
        assert_eq!(
            parse_resource_handle(WORKSPACE_ROOT_HANDLE)
                .unwrap()
                .as_str(),
            WORKSPACE_ROOT_HANDLE
        );
        assert_eq!(
            parse_resource_handle(FRIDA_WORKER_HANDLE).unwrap().as_str(),
            FRIDA_WORKER_HANDLE
        );
        assert_eq!(
            parse_resource_handle(FRIDA_EXEC_HANDLE).unwrap().as_str(),
            FRIDA_EXEC_HANDLE
        );
        assert_eq!(
            classify_frida_action(FridaAction::Devices, None)
                .required_capabilities
                .len(),
            2
        );
        assert_eq!(
            classify_frida_action(FridaAction::Attach, None)
                .required_capabilities
                .len(),
            2
        );
    }

    #[test]
    fn empty_granted_capabilities_denied_for_all_actions() {
        for action in FridaAction::ALL {
            let class = classify_frida_action(action, None);
            let err = authorize_frida_capabilities(&class, &[], &[]).unwrap_err();
            assert!(matches!(err, FridaError::CapabilityDenied(_)), "{action:?}");
        }
    }

    #[test]
    fn remote_device_detection_and_origin_canonicalization_cover_socket_and_tcp_forms() {
        assert!(!device_requires_network(None));
        assert!(!device_requires_network(Some("local")));
        assert!(!device_requires_network(Some("USB")));
        for remote in [
            "remote",
            "socket",
            "SOCKET",
            "tcp",
            "barebone",
            "SOCKET@127.0.0.1:27042",
            "tcp@127.0.0.1:27042",
            "tcp://127.0.0.1:27042",
            "169.254.169.254:27042",
        ] {
            assert!(device_requires_network(Some(remote)), "{remote}");
        }
        assert_eq!(
            canonical_remote_tcp_origin("SOCKET@127.0.0.1:27042").as_deref(),
            Some("tcp://127.0.0.1:27042")
        );
        assert_eq!(canonical_remote_tcp_origin("remote"), None);
        assert_eq!(canonical_remote_tcp_origin("socket"), None);
        assert_eq!(canonical_remote_tcp_origin("https://docs.rs"), None);
    }

    #[test]
    fn readonly_grant_allows_inspection_and_denies_invasive_and_lifecycle_actions() {
        let readonly_grants = vec![
            CapabilitySpec::FsRead {
                root_handle: parse_resource_handle(WORKSPACE_ROOT_HANDLE).unwrap(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            },
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![parse_resource_handle(FRIDA_WORKER_HANDLE).unwrap()],
                allow_network: false,
            },
        ];

        for action in FridaAction::ALL {
            let class = classify_frida_action(action, None);
            let result = authorize_frida_capabilities(&class, &[], &readonly_grants);
            if action.is_read_only() {
                assert!(result.is_ok(), "{action:?} should be authorized");
                assert_eq!(class.scheduling_class, SchedulingClass::Read);
                assert_eq!(class.approval_severity, ApprovalSeverity::Low);
            } else {
                assert!(
                    matches!(result, Err(FridaError::CapabilityDenied(_))),
                    "{action:?} must require frida-exec"
                );
                assert_eq!(class.scheduling_class, SchedulingClass::Exec);
                if action.is_invasive_exec() {
                    assert_eq!(class.approval_severity, ApprovalSeverity::Critical);
                } else {
                    assert_eq!(class.approval_severity, ApprovalSeverity::High);
                }
            }
        }
    }
}
