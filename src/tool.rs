//! Slot 3 [`FridaTool`] implementing [`oms_sdk::Tool`] across all 27 Frida actions with
//! fail-closed capability checks (`CS-34`), dynamic R13 action classification, workspace path
//! confinement, session ownership fencing, and pre-output memory redaction (`CS-55`).

mod dispatch;
mod render;
mod schema;

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, FsConstraints, MountMode, SchedulingClass, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize as _;
use serde_json::Value;

use self::{
    dispatch::{DispatchContext, dispatch_action},
    schema::{frida_input_schema_json, validate_input},
};
use crate::{
    error::FridaError,
    policy::{
        FridaToolConfig, FridaWorkspacePolicy, WorkspaceAccessRequest,
        authorize_frida_capabilities, classify_frida_action, effective_script_read_limit,
        is_local_device, parse_resource_handle,
    },
    supervisor::FridaWorkerSupervisor,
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

    /// Gracefully shut down the underlying Frida worker and clear all sessions.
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
            description: "Dynamic instrumentation of live processes through a confined Frida worker: discover devices/processes, attach or spawn suspended targets, inject JavaScript agents, hook functions, resolve symbols, and inspect/scan/patch target memory."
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
        let input = FridaToolInput::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid frida tool arguments: {error}"))
        })?;
        let classification = classify_frida_action(input.action, input.device.as_deref());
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

    async fn execute(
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

        let classification = classify_frida_action(input.action, input.device.as_deref());
        if invocation.granted_capabilities.is_empty() {
            authorize_frida_capabilities(&classification, &[], &invocation.granted_capabilities)?;
        }

        let workspace = self.require_workspace()?;
        let (fs_reqs, effective_script_limit) =
            self.required_workspace_access(&input, Some(&invocation.granted_capabilities))?;

        // Fail-closed capability gate on EVERY invocation: empty `granted_capabilities`, missing
        // handles, mismatched remote origins, or unauthorized workspace subpaths ALWAYS return
        // `SdkError::CapabilityDenied`.
        authorize_frida_capabilities(&classification, &fs_reqs, &invocation.granted_capabilities)?;

        validate_input(&input, &self.config)?;

        let timeout = self.config.effective_timeout(input.timeout);
        ctx.progress
            .emit(format!("frida {}", input.action.as_str()), None, None)
            .await?;

        let output = dispatch_action(
            &input,
            &classification,
            DispatchContext {
                caller: invocation.session_id,
                config: &self.config,
                workspace,
                supervisor: &self.supervisor,
                timeout,
                cancel: &ctx.cancel,
                script_read_limit: effective_script_limit,
            },
        )
        .await?;

        Ok(output)
    }
}
