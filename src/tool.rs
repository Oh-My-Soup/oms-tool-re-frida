//! Slot 3 [`FridaTool`] implementing [`oms_sdk::Tool`] across all 27 Frida actions with
//! fail-closed capability checks (`CS-34`), dynamic R13 action classification, target-bound
//! attach/kill authorization, persistent remote origin reauthorization on every follow-up call,
//! workspace path confinement, session ownership fencing, and pre-output/error secret redaction
//! (`CS-55`).

mod dispatch;
mod render;
mod schema;

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, FsConstraints, MountMode, ResourceHandleId, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput, TrustClass,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize as _;
use serde_json::Value;

use self::{
    dispatch::{DispatchContext, dispatch_action},
    schema::{frida_input_schema_json, validate_input},
};
use crate::{
    UNCONFINED_MODULE_ID,
    error::FridaError,
    policy::{
        FridaActionClassification, FridaToolConfig, FridaWorkspacePolicy, WorkspaceAccessRequest,
        authorize_frida_capabilities, canonical_remote_tcp_origin,
        classify_frida_action_with_target, effective_script_read_limit, frida_attach_handle,
        is_local_device, normalize_device_key, parse_resource_handle, verify_invocation_binding,
    },
    supervisor::{FridaWorkerSupervisor, WorkerScope},
    types::{
        FRIDA_EXEC_HANDLE, FRIDA_TOOL_ID, FRIDA_WORKER_HANDLE, FridaAction, FridaToolInput,
        WORKSPACE_ROOT_HANDLE,
    },
};

/// Slot 3 Frida live process dynamic instrumentation tool (`oms_sdk::Tool`).
#[derive(Clone)]
pub struct FridaTool {
    config: Arc<FridaToolConfig>,
    supervisor: Arc<FridaWorkerSupervisor>,
    workspace: Option<FridaWorkspacePolicy>,
}

impl std::fmt::Debug for FridaTool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FridaTool")
            .field("config", &self.config)
            .field("supervisor", &self.supervisor)
            .finish_non_exhaustive()
    }
}

impl FridaTool {
    /// Construct a new [`FridaTool`] backed by a fresh [`FridaWorkerSupervisor`].
    ///
    /// Performs zero filesystem I/O so zero-FS confined RPC handshakes succeed immediately.
    pub fn new(config: FridaToolConfig) -> Self {
        let supervisor = Arc::new(FridaWorkerSupervisor::new(config.clone()));
        Self::with_supervisor(config, supervisor)
    }

    /// Construct a [`FridaTool`] sharing an existing [`FridaWorkerSupervisor`].
    pub fn with_supervisor(
        config: FridaToolConfig,
        supervisor: Arc<FridaWorkerSupervisor>,
    ) -> Self {
        let workspace = FridaWorkspacePolicy::new(&config.workspace_dir).ok();
        Self {
            config: Arc::new(config),
            supervisor,
            workspace,
        }
    }

    /// Borrow the tool's configuration.
    pub fn config(&self) -> &FridaToolConfig {
        &self.config
    }

    /// Borrow the underlying [`FridaWorkerSupervisor`].
    pub fn supervisor(&self) -> &Arc<FridaWorkerSupervisor> {
        &self.supervisor
    }

    /// Return the enforceable [`TrustClass`] for this tool instance, forcing
    /// [`TrustClass::PrivilegedService`] if either the config or attached supervisor uses a
    /// custom transport or unconfined execution mode.
    pub fn effective_trust_class(&self) -> TrustClass {
        if self.supervisor.has_custom_transport() {
            return TrustClass::PrivilegedService;
        }
        self.config.effective_trust_class()
    }

    /// Return the module identifier matching [`Self::effective_trust_class`].
    pub fn effective_module_id(&self) -> &'static str {
        if self.supervisor.has_custom_transport() {
            return UNCONFINED_MODULE_ID;
        }
        self.config.effective_module_id()
    }

    /// Gracefully shut down the underlying Frida workers and clear all sessions.
    pub async fn shutdown_all(&self) -> Result<(), FridaError> {
        self.supervisor.shutdown_all().await
    }

    fn require_workspace(&self) -> Result<&FridaWorkspacePolicy, FridaError> {
        self.workspace.as_ref().ok_or_else(|| {
            FridaError::WorkspaceViolation(format!(
                "configured workspace_dir `{}` must be an absolute path without `..` components",
                self.config.workspace_dir.display()
            ))
        })
    }

    /// Collect EVERY workspace file/directory path required by `input` so no path (such as `cwd`,
    /// local `program`, `script_file`, or `python` override) can bypass subpath/constraint checks.
    ///
    /// Also computes the effective script read byte cap honoring any matching grant's
    /// `FsConstraints::max_read_bytes`.
    fn required_workspace_access(
        &self,
        input: &FridaToolInput,
        granted_capabilities: Option<&[CapabilitySpec]>,
    ) -> Result<(Vec<WorkspaceAccessRequest>, usize), FridaError> {
        let workspace = self.require_workspace()?;
        let mut requests = Vec::new();
        let mut effective_script_limit = self.config.max_script_source_bytes;

        if matches!(input.action, FridaAction::Load | FridaAction::Eval) {
            if let Some(ref script_file) = input.script_file {
                let path = workspace.relative_resource_path(script_file)?;
                let cap = match granted_capabilities {
                    Some(grants) => effective_script_read_limit(
                        grants,
                        &path,
                        self.config.max_script_source_bytes,
                    )
                    .unwrap_or(self.config.max_script_source_bytes),
                    None => self.config.max_script_source_bytes,
                };
                effective_script_limit = cap;
                requests.push(WorkspaceAccessRequest {
                    path,
                    max_bytes: u64::try_from(cap).unwrap_or(u64::MAX),
                    is_directory: false,
                });
            }
        }

        if input.action == FridaAction::Spawn {
            if is_local_device(input.device.as_deref()) {
                if let Some(ref program) = input.program {
                    requests.push(WorkspaceAccessRequest {
                        path: workspace.relative_resource_path(program)?,
                        max_bytes: 1,
                        is_directory: false,
                    });
                }
            }
            if let Some(ref cwd) = input.cwd {
                requests.push(WorkspaceAccessRequest {
                    path: workspace.relative_resource_path(cwd)?,
                    max_bytes: 0,
                    is_directory: true,
                });
            }
        }

        if let Some(ref raw_python) = input.python {
            if self.config.allow_python_override {
                requests.push(WorkspaceAccessRequest {
                    path: workspace.relative_resource_path(raw_python)?,
                    max_bytes: 1,
                    is_directory: false,
                });
            }
        }

        Ok((requests, effective_script_limit))
    }

    fn resolve_static_attach_handle(
        &self,
        input: &FridaToolInput,
    ) -> Result<Option<ResourceHandleId>, FridaError> {
        if self.config.attach_allowlist.is_empty() {
            return Err(FridaError::CapabilityDenied(
                "attach denied: attach_allowlist is empty (no stable target identities configured)"
                    .to_owned(),
            ));
        }
        let matching = self.config.attach_allowlist.matching_rules_for_request(
            input.device.as_deref(),
            input.target_id.as_deref(),
            input.name.as_deref(),
        );
        if matching.is_empty() {
            return Err(FridaError::CapabilityDenied(format!(
                "attach denied: no allowlisted target rule matches device `{}`",
                normalize_device_key(input.device.as_deref())
            )));
        }
        if matching.len() == 1 {
            if let Some(rule) = matching.first() {
                return Ok(Some(rule.attach_handle()?));
            }
        }
        if let Some(ref raw_id) = input.target_id {
            return Ok(Some(frida_attach_handle(raw_id.trim())?));
        }
        Ok(None)
    }

    fn invocation_capabilities_inner(
        &self,
        arguments: &Value,
    ) -> Result<Vec<CapabilitySpec>, FridaError> {
        let input = FridaToolInput::deserialize(arguments).map_err(|error| {
            FridaError::InvalidArgument(format!("invalid frida tool arguments: {error}"))
        })?;

        let mut effective_device = input.device.clone();
        let mut target_handle: Option<ResourceHandleId> = None;

        match input.action {
            FridaAction::Attach => {
                target_handle = self.resolve_static_attach_handle(&input)?;
            }
            FridaAction::Kill => {
                if let Some(ref sid) = input.session {
                    if let Some(meta) = self.supervisor.peek_session_authority(sid.trim()) {
                        if !meta.allow_kill {
                            return Err(FridaError::CapabilityDenied(format!(
                                "kill is forbidden by attach allowlist policy for target `{}`",
                                meta.target_id
                            )));
                        }
                        effective_device = Some(meta.device);
                        target_handle = Some(meta.kill_handle);
                    }
                }
            }
            FridaAction::Call | FridaAction::Unload => {
                if let Some(ref script_id) = input.script {
                    if let Some((_, meta)) = self.supervisor.peek_script_authority(script_id.trim())
                    {
                        effective_device = Some(meta.device);
                    }
                }
            }
            _ => {
                if let Some(ref sid) = input.session {
                    if let Some(meta) = self.supervisor.peek_session_authority(sid.trim()) {
                        effective_device = Some(meta.device);
                    }
                }
            }
        }

        let classification = classify_frida_action_with_target(
            input.action,
            effective_device.as_deref(),
            target_handle,
        );
        if classification.requires_network
            && classification
                .remote_device
                .as_deref()
                .and_then(canonical_remote_tcp_origin)
                .is_none()
        {
            let target_label = classification.remote_device.as_deref().unwrap_or("remote");
            return Err(FridaError::CapabilityDenied(format!(
                "frida action `{}` targeting unpinned remote alias `{target_label}` requires an explicit host:port endpoint for origin-specific NetworkConnect authorization",
                classification.action.as_str()
            )));
        }
        let (fs_reqs, _) = self.required_workspace_access(&input, None)?;

        let mut capabilities = Vec::new();
        if fs_reqs.is_empty() {
            capabilities.extend(classification.required_capabilities);
        } else {
            let root_handle = parse_resource_handle(WORKSPACE_ROOT_HANDLE)?;
            for req in fs_reqs {
                capabilities.push(CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: Some(req.path),
                    constraints: FsConstraints {
                        max_read_bytes: (!req.is_directory && req.max_bytes > 1)
                            .then_some(req.max_bytes),
                        allow_list_dir: req.is_directory,
                        allow_subdirectories: false,
                        allowed_extensions: Vec::new(),
                    },
                });
            }
            for cap in classification.required_capabilities {
                if !matches!(cap, CapabilitySpec::FsRead { .. }) {
                    capabilities.push(cap);
                }
            }
        }
        Ok(capabilities)
    }

    async fn execute_inner(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "frida invocation cancelled before execution".to_owned(),
            ));
        }

        let input: FridaToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid frida tool arguments: {error}"))
            })?;

        let base_classification =
            classify_frida_action_with_target(input.action, input.device.as_deref(), None);
        if invocation.granted_capabilities.is_empty() {
            authorize_frida_capabilities(
                &base_classification,
                &[],
                &invocation.granted_capabilities,
            )?;
        }

        let workspace = self.require_workspace()?;
        let (fs_reqs, effective_script_limit) =
            self.required_workspace_access(&input, Some(&invocation.granted_capabilities))?;

        // 1. Fail-closed initial capability check before touching any workspace or worker state.
        authorize_frida_capabilities(
            &base_classification,
            &fs_reqs,
            &invocation.granted_capabilities,
        )?;
        verify_invocation_binding(&invocation, None)?;

        // 2. Validate arguments and CS-37 caps before looking up sessions or starting workers.
        validate_input(&input, &self.config)?;

        // 3. Reauthorize persistent session/script origin, worker generation, target handles,
        //    and eager agent installation on EVERY follow-up operation.
        let (effective_classification, effective_scope) =
            self.authorize_bound_target(&input, &fs_reqs, &invocation)?;

        let timeout = self.config.effective_timeout(input.timeout);
        ctx.progress
            .emit(format!("frida {}", input.action.as_str()), None, None)
            .await?;

        let output = dispatch_action(
            &input,
            &effective_classification,
            DispatchContext {
                caller: invocation.session_id,
                config: &self.config,
                workspace,
                supervisor: &self.supervisor,
                timeout,
                cancel: &ctx.cancel,
                script_read_limit: effective_script_limit,
                granted_capabilities: &invocation.granted_capabilities,
                binding: invocation.binding.as_ref(),
                effective_scope,
            },
        )
        .await?;

        Ok(output)
    }

    fn authorize_bound_target(
        &self,
        input: &FridaToolInput,
        fs_reqs: &[WorkspaceAccessRequest],
        invocation: &ToolInvocation,
    ) -> Result<(FridaActionClassification, WorkerScope), FridaError> {
        let caller = invocation.session_id;
        let grants = &invocation.granted_capabilities;

        if input.action == FridaAction::Attach {
            let static_handle = self.resolve_static_attach_handle(input)?;
            let class = classify_frida_action_with_target(
                FridaAction::Attach,
                input.device.as_deref(),
                static_handle.clone(),
            );
            authorize_frida_capabilities(&class, fs_reqs, grants)?;
            verify_invocation_binding(invocation, static_handle.as_ref())?;
            let scope = WorkerScope::from_device(input.device.as_deref());
            return Ok((class, scope));
        }

        if matches!(input.action, FridaAction::Call | FridaAction::Unload) {
            let script_id = input
                .script
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .ok_or_else(|| {
                    FridaError::InvalidArgument(format!(
                        "{} requires `script`",
                        input.action.as_str()
                    ))
                })?;
            let (_sid, meta) = self
                .supervisor
                .script_authority_for_caller(caller, script_id)?;
            ensure_device_matches_session(input.device.as_deref(), &meta.device)?;
            let class = classify_frida_action_with_target(input.action, Some(&meta.device), None);
            authorize_frida_capabilities(&class, fs_reqs, grants)?;
            verify_invocation_binding(invocation, None)?;
            return Ok((class, meta.worker_scope));
        }

        if let Some(sid) = input
            .session
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            let meta = self.supervisor.session_authority_for_caller(caller, sid)?;
            ensure_device_matches_session(input.device.as_deref(), &meta.device)?;
            if is_resident_agent_read_action(input.action) && !meta.agent_installed {
                return Err(FridaError::CapabilityDenied(format!(
                    "session `{sid}` does not have the fixed oms-agent installed from attach/spawn; read actions cannot lazily inject JavaScript"
                )));
            }
            let required_handle = if input.action == FridaAction::Kill {
                if !meta.allow_kill {
                    return Err(FridaError::CapabilityDenied(format!(
                        "kill is forbidden by attach allowlist policy for target `{}`",
                        meta.target_id
                    )));
                }
                Some(meta.kill_handle.clone())
            } else {
                None
            };
            let class = classify_frida_action_with_target(
                input.action,
                Some(&meta.device),
                required_handle.clone(),
            );
            authorize_frida_capabilities(&class, fs_reqs, grants)?;
            verify_invocation_binding(invocation, required_handle.as_ref())?;
            return Ok((class, meta.worker_scope));
        }

        // Unfiltered `messages` or `sessions`: reauthorize every owned remote session so a caller
        // cannot continue reading remote events/snapshots after network grants are revoked.
        if matches!(input.action, FridaAction::Messages | FridaAction::Sessions) {
            let owned = self.supervisor.owned_sessions_for_caller(caller);
            for (_sid, meta) in owned {
                if meta.requires_network {
                    let remote_class =
                        classify_frida_action_with_target(input.action, Some(&meta.device), None);
                    authorize_frida_capabilities(&remote_class, fs_reqs, grants)?;
                }
            }
        }

        let class = classify_frida_action_with_target(input.action, input.device.as_deref(), None);
        let scope = WorkerScope::from_device(input.device.as_deref());
        Ok((class, scope))
    }
}

fn ensure_device_matches_session(
    requested_device: Option<&str>,
    bound_device: &str,
) -> Result<(), FridaError> {
    if let Some(raw) = requested_device
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        if normalize_device_key(Some(raw)) != normalize_device_key(Some(bound_device)) {
            return Err(FridaError::CapabilityDenied(format!(
                "requested device `{raw}` does not match session bound origin/device `{bound_device}`"
            )));
        }
    }
    Ok(())
}

const fn is_resident_agent_read_action(action: FridaAction) -> bool {
    matches!(
        action,
        FridaAction::Modules
            | FridaAction::Exports
            | FridaAction::Symbols
            | FridaAction::Ranges
            | FridaAction::Threads
            | FridaAction::Resolve
            | FridaAction::Read
            | FridaAction::Scan
            | FridaAction::Hooks
    )
}

#[async_trait]
impl Tool for FridaTool {
    fn descriptor(&self) -> ToolDescriptor {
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
        let allowed_program_handles: Vec<_> = [FRIDA_WORKER_HANDLE, FRIDA_EXEC_HANDLE]
            .into_iter()
            .filter_map(|handle| parse_resource_handle(handle).ok())
            .collect();
        if !allowed_program_handles.is_empty() {
            required_capabilities.push(CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                allow_network: false,
            });
        }

        ToolDescriptor {
            tool_id: FRIDA_TOOL_ID.to_owned(),
            description: "Dynamic instrumentation of live processes through a confined Frida worker: discover devices/processes, attach allowlisted targets or spawn suspended targets, inject JavaScript agents, hook functions, resolve symbols, and inspect/scan/patch target memory."
                .to_owned(),
            input_schema_json: frida_input_schema_json(),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Critical,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities,
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        self.invocation_capabilities_inner(arguments)
            .map_err(SdkError::from)
            .map_err(|err| self.config.redactor.redact_sdk_error(err))
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        self.execute_inner(invocation, ctx)
            .await
            .map_err(|err| self.config.redactor.redact_sdk_error(err))
    }
}
