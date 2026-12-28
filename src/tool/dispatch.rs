//! Exhaustive 27-action dispatch for [`crate::FridaTool`], combining [`FridaWorkspacePolicy`]
//! confinement, [`crate::FridaWorkerSupervisor`] session fencing, [`crate::MemoryRedactor`]
//! pre-output scrubbing (`CS-55`), and bounded inline formatting (`CS-37`).

use std::time::Duration;

use oms_contracts::{AuthorizationBinding, CapabilitySpec, ContentBlock, SessionId, ToolOutput};
use oms_sdk::CancelSignal;
use serde_json::{Map, Value, json};

use crate::{
    error::FridaError,
    policy::{
        FridaActionClassification, FridaToolConfig, FridaWorkspacePolicy, frida_spawn_target_id,
        is_local_device, validate_spawn_args, validate_spawn_env,
    },
    supervisor::{
        AttachProcessParams, DrainMessagesParams, FridaWorkerSupervisor, InstallHookParams,
        ModuleQueryParams, ScanMemoryParams, SpawnProcessParams, WorkerScope,
    },
    tool::render::{
        finalize_inline_output, format_applications, format_devices, format_exports, format_hooks,
        format_messages, format_modules, format_processes, format_ranges, format_redacted_hex_dump,
        format_scan_matches, format_snapshot, format_threads, stringify_json,
    },
    types::{FridaAction, FridaToolInput},
};

/// Borrowed execution context for [`dispatch_action`].
pub(super) struct DispatchContext<'a> {
    pub(super) caller: SessionId,
    pub(super) config: &'a FridaToolConfig,
    pub(super) workspace: &'a FridaWorkspacePolicy,
    pub(super) supervisor: &'a FridaWorkerSupervisor,
    pub(super) timeout: Duration,
    pub(super) cancel: &'a CancelSignal,
    pub(super) script_read_limit: usize,
    pub(super) granted_capabilities: &'a [CapabilitySpec],
    pub(super) binding: Option<&'a AuthorizationBinding>,
    pub(super) effective_scope: WorkerScope,
}

/// Execute a validated, capability-authorized [`FridaToolInput`] against `ctx.supervisor`.
pub(super) async fn dispatch_action(
    input: &FridaToolInput,
    classification: &FridaActionClassification,
    ctx: DispatchContext<'_>,
) -> Result<ToolOutput, FridaError> {
    let DispatchContext {
        caller,
        config,
        workspace,
        supervisor,
        timeout,
        cancel,
        script_read_limit,
        granted_capabilities,
        binding,
        effective_scope,
    } = ctx;
    if let Some(ref raw_python) = input.python {
        let _validated = workspace.validate_python_override(
            config.allow_python_override,
            config.python_executable.as_deref(),
            raw_python,
        )?;
    }

    let mut details = Map::new();
    details.insert("action".to_owned(), json!(input.action.as_str()));
    details.insert("success".to_owned(), json!(true));
    details.insert(
        "scheduling_class".to_owned(),
        json!(classification.scheduling_class),
    );
    details.insert(
        "approval_severity".to_owned(),
        json!(classification.approval_severity),
    );

    if input.action == FridaAction::Stop {
        supervisor.stop_for_session(caller).await?;
        return Ok(build_output(
            "Frida worker stopped; all owned sessions detached.",
            details,
            config,
            false,
        ));
    }

    let (ready, _) = supervisor
        .ensure_started_for_scope(&effective_scope, cancel)
        .await?;
    details.insert("fridaVersion".to_owned(), json!(ready.frida_version));

    match input.action {
        FridaAction::Devices => {
            let devices = supervisor.devices(timeout, cancel).await?;
            let text = format_devices(&devices);
            details.insert(
                "devices".to_owned(),
                serde_json::to_value(devices).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Processes => {
            let all = supervisor
                .processes(
                    input.device.as_deref(),
                    input.filter.as_deref(),
                    input.limit,
                    timeout,
                    cancel,
                )
                .await?;
            let total = all.len();
            let capped = apply_limit(all, input.limit);
            let text = format_processes(&capped, total);
            details.insert(
                "processes".to_owned(),
                serde_json::to_value(&capped).map_err(|error| encode_err(&error))?,
            );
            details.insert("total".to_owned(), json!(total));
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Applications => {
            let apps = supervisor
                .applications(input.device.as_deref(), input.limit, timeout, cancel)
                .await?;
            let needle = input
                .filter
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .map(str::to_ascii_lowercase);
            let filtered: Vec<_> = match needle {
                Some(ref sub) => apps
                    .into_iter()
                    .filter(|app| {
                        app.name.to_ascii_lowercase().contains(sub)
                            || app.identifier.to_ascii_lowercase().contains(sub)
                    })
                    .collect(),
                None => apps,
            };
            let capped = apply_limit(filtered, input.limit);
            let text = format_applications(&capped);
            details.insert(
                "applications".to_owned(),
                serde_json::to_value(&capped).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Attach => {
            let info = supervisor
                .attach(
                    caller,
                    AttachProcessParams {
                        device: input.device.as_deref(),
                        pid: input.pid,
                        name: input.name.as_deref(),
                        target_id: input.target_id.as_deref(),
                        granted_capabilities,
                        binding,
                    },
                    timeout,
                    cancel,
                )
                .await?;
            let name_note = info
                .name
                .as_deref()
                .map_or_else(String::new, |name| format!(" ({name})"));
            let text = format!("Attached {} to pid {}{name_note}.", info.id, info.pid);
            details.insert("session".to_owned(), json!(info.id));
            details.insert(
                "sessionInfo".to_owned(),
                serde_json::to_value(&info).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Spawn => {
            let raw_program = required_str(input.program.as_deref(), "spawn requires `program`")?;
            let safe_program =
                workspace.validate_spawn_program(input.device.as_deref(), raw_program)?;
            let target_key = if is_local_device(input.device.as_deref()) {
                workspace
                    .relative_resource_path(raw_program)
                    .map_or_else(|_| safe_program.clone(), |rel| rel.as_str().to_owned())
            } else {
                safe_program.clone()
            };
            let target_id = frida_spawn_target_id(input.device.as_deref(), &target_key);
            if let Some(ref args) = input.args {
                validate_spawn_args(args)?;
            }
            let safe_cwd = input
                .cwd
                .as_deref()
                .map(|raw| workspace.validate_spawn_cwd(raw))
                .transpose()?
                .map(|path| path.to_string_lossy().into_owned());
            if let Some(ref env_map) = input.env {
                validate_spawn_env(env_map)?;
            }
            let info = supervisor
                .spawn_process(
                    caller,
                    SpawnProcessParams {
                        device: input.device.clone(),
                        program: safe_program,
                        target_id,
                        args: input.args.clone(),
                        cwd: safe_cwd,
                        env: input.env.clone(),
                    },
                    timeout,
                    cancel,
                )
                .await?;
            let text = format!(
                "Spawned pid {} suspended and attached as {}. Instrument it now, then call action \"resume\" to start execution.",
                info.pid, info.id
            );
            details.insert("session".to_owned(), json!(info.id));
            details.insert(
                "sessionInfo".to_owned(),
                serde_json::to_value(&info).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Resume => {
            let sid = required_str(input.session.as_deref(), "resume requires `session`")?;
            let info = supervisor.resume(caller, sid, timeout, cancel).await?;
            let text = format!("Resumed pid {}.", info.pid);
            details.insert("session".to_owned(), json!(info.id));
            details.insert(
                "sessionInfo".to_owned(),
                serde_json::to_value(&info).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Kill => {
            let sid = required_str(input.session.as_deref(), "kill requires `session`")?;
            let killed_pid = supervisor.kill(caller, sid, timeout, cancel).await?;
            let text = format!("Killed pid {killed_pid}.");
            details.insert("session".to_owned(), json!(sid));
            details.insert("killed".to_owned(), json!(killed_pid));
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Detach => {
            let sid = required_str(input.session.as_deref(), "detach requires `session`")?;
            let detached = supervisor.detach(caller, sid, timeout, cancel).await?;
            let text = format!("Detached {detached}.");
            details.insert("session".to_owned(), json!(detached));
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Sessions => {
            let snapshot = supervisor.sessions(caller, timeout, cancel).await?;
            let text = format_snapshot(&snapshot);
            details.insert(
                "snapshot".to_owned(),
                serde_json::to_value(&snapshot).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Load => {
            let sid = required_str(input.session.as_deref(), "load requires `session`")?;
            let source = resolve_script_source(
                input,
                workspace,
                config.max_script_source_bytes,
                script_read_limit,
            )?;
            let loaded = supervisor
                .load_script(caller, sid, &source, input.name.as_deref(), timeout, cancel)
                .await?;
            let text = format!(
                "Loaded script {} ({}) into {}.",
                loaded.id, loaded.name, loaded.session
            );
            details.insert("session".to_owned(), json!(loaded.session));
            details.insert("script".to_owned(), json!(loaded.id));
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Unload => {
            let script_id = required_str(input.script.as_deref(), "unload requires `script`")?;
            let unloaded = supervisor
                .unload_script(caller, script_id, timeout, cancel)
                .await?;
            let text = format!("Unloaded script {unloaded}.");
            details.insert("script".to_owned(), json!(unloaded));
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Call => {
            let script_id = required_str(input.script.as_deref(), "call requires `script`")?;
            let method = required_str(input.method.as_deref(), "call requires `method`")?;
            let raw_val = supervisor
                .call_script(
                    caller,
                    script_id,
                    method,
                    input.call_args.clone().unwrap_or_default(),
                    timeout,
                    cancel,
                )
                .await?;
            let redacted = config.redactor.redact_json_value(&raw_val);
            let text = stringify_json(&redacted);
            details.insert("script".to_owned(), json!(script_id));
            details.insert("value".to_owned(), redacted);
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Eval => {
            let sid = required_str(input.session.as_deref(), "eval requires `session`")?;
            let source = resolve_script_source(
                input,
                workspace,
                config.max_script_source_bytes,
                script_read_limit,
            )?;
            let raw_val = supervisor
                .eval_script(caller, sid, &source, timeout, cancel)
                .await?;
            let redacted = config.redactor.redact_json_value(&raw_val);
            let text = stringify_json(&redacted);
            details.insert("session".to_owned(), json!(sid));
            details.insert("value".to_owned(), redacted);
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Messages => {
            let mut drained = supervisor
                .drain_messages(
                    caller,
                    DrainMessagesParams {
                        session: input.session.clone(),
                        limit: input.limit,
                        since: input.since,
                        clear: input.clear.unwrap_or(false),
                    },
                    timeout,
                    cancel,
                )
                .await?;
            drained.messages = drained
                .messages
                .iter()
                .map(|record| config.redactor.redact_message_record(record))
                .collect();
            let text = format_messages(&drained);
            if let Some(ref sid) = input.session {
                details.insert("session".to_owned(), json!(sid));
            }
            details.insert(
                "messages".to_owned(),
                serde_json::to_value(&drained.messages).map_err(|error| encode_err(&error))?,
            );
            details.insert("cursor".to_owned(), json!(drained.cursor));
            details.insert("dropped".to_owned(), json!(drained.dropped));
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Modules => {
            let sid = required_str(input.session.as_deref(), "modules requires `session`")?;
            let modules = supervisor
                .modules(
                    caller,
                    sid,
                    input.filter.as_deref(),
                    input.limit,
                    timeout,
                    cancel,
                )
                .await?;
            let text = format_modules(&modules);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "modules".to_owned(),
                serde_json::to_value(&modules).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Exports => {
            let sid = required_str(input.session.as_deref(), "exports requires `session`")?;
            let module = required_str(input.module.as_deref(), "exports requires `module`")?;
            let rows = supervisor
                .exports(
                    caller,
                    ModuleQueryParams {
                        session: sid,
                        module,
                        filter: input.filter.as_deref(),
                        limit: input.limit,
                    },
                    timeout,
                    cancel,
                )
                .await?;
            let text = format_exports(module, &rows);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "exports".to_owned(),
                serde_json::to_value(&rows).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Symbols => {
            let sid = required_str(input.session.as_deref(), "symbols requires `session`")?;
            let module = required_str(input.module.as_deref(), "symbols requires `module`")?;
            let rows = supervisor
                .symbols(
                    caller,
                    ModuleQueryParams {
                        session: sid,
                        module,
                        filter: input.filter.as_deref(),
                        limit: input.limit,
                    },
                    timeout,
                    cancel,
                )
                .await?;
            let text = format_exports(module, &rows);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "exports".to_owned(),
                serde_json::to_value(&rows).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Ranges => {
            let sid = required_str(input.session.as_deref(), "ranges requires `session`")?;
            let ranges = supervisor
                .ranges(
                    caller,
                    sid,
                    input.protection.as_deref(),
                    input.limit,
                    timeout,
                    cancel,
                )
                .await?;
            let text = format_ranges(&ranges);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "ranges".to_owned(),
                serde_json::to_value(&ranges).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Threads => {
            let sid = required_str(input.session.as_deref(), "threads requires `session`")?;
            let threads = supervisor.threads(caller, sid, timeout, cancel).await?;
            let text = format_threads(&threads);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "threads".to_owned(),
                serde_json::to_value(&threads).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Resolve => {
            let sid = required_str(input.session.as_deref(), "resolve requires `session`")?;
            let target = required_str(input.target.as_deref(), "resolve requires `target`")?;
            let resolved = supervisor
                .resolve(caller, sid, target, timeout, cancel)
                .await?;
            let sym_suffix = resolved
                .symbol
                .as_deref()
                .map_or_else(String::new, |sym| format!(" ({sym})"));
            let text = format!("{} -> {}{sym_suffix}", resolved.spec, resolved.address);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "value".to_owned(),
                serde_json::to_value(&resolved).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Read => {
            let sid = required_str(input.session.as_deref(), "read requires `session`")?;
            let target = required_str(input.target.as_deref(), "read requires `target`")?;
            let size = input
                .size
                .ok_or_else(|| FridaError::InvalidArgument("read requires `size`".to_owned()))?;
            let raw_read = supervisor
                .read_memory(caller, sid, target, size, timeout, cancel)
                .await?;
            let redacted = config.redactor.redact_memory_read(&raw_read);
            let text = format_redacted_hex_dump(&redacted);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "read".to_owned(),
                json!({
                    "address": redacted.address,
                    "size": redacted.size,
                    "hex": redacted.redacted_hex,
                    "redacted_spans": redacted.redacted_spans,
                    "redacted_bytes": redacted.redacted_bytes,
                }),
            );
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Write => {
            let sid = required_str(input.session.as_deref(), "write requires `session`")?;
            let target = required_str(input.target.as_deref(), "write requires `target`")?;
            let data = required_str(input.data.as_deref(), "write requires `data`")?;
            let written = supervisor
                .write_memory(caller, sid, target, data, timeout, cancel)
                .await?;
            let text = format!("Wrote {} byte(s) at {}.", written.size, written.address);
            details.insert("session".to_owned(), json!(sid));
            details.insert("address".to_owned(), json!(written.address));
            details.insert("size".to_owned(), json!(written.size));
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Scan => {
            let sid = required_str(input.session.as_deref(), "scan requires `session`")?;
            let target = required_str(input.target.as_deref(), "scan requires `target`")?;
            let pattern = required_str(input.pattern.as_deref(), "scan requires `pattern`")?;
            let size = input
                .size
                .ok_or_else(|| FridaError::InvalidArgument("scan requires `size`".to_owned()))?;
            let matches = supervisor
                .scan_memory(
                    caller,
                    ScanMemoryParams {
                        session: sid,
                        target,
                        size,
                        pattern,
                        limit: input.limit,
                    },
                    timeout,
                    cancel,
                )
                .await?;
            let text = format_scan_matches(&matches);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "matches".to_owned(),
                serde_json::to_value(&matches).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Hook => {
            let sid = required_str(input.session.as_deref(), "hook requires `session`")?;
            let target = required_str(input.target.as_deref(), "hook requires `target`")?;
            let hook = supervisor
                .install_hook(
                    caller,
                    InstallHookParams {
                        session: sid.to_owned(),
                        target: target.to_owned(),
                        nargs: input.nargs,
                        strings: input.strings.clone(),
                        backtrace: input.backtrace.unwrap_or(false),
                        retval: input.retval.unwrap_or(true),
                    },
                    timeout,
                    cancel,
                )
                .await?;
            let sym_note = hook
                .symbol
                .as_deref()
                .map_or_else(String::new, |sym| format!(" ({sym})"));
            let text = format!(
                "Hook {} attached at {}{sym_note}. Call action \"messages\" to drain what it captures.",
                hook.id, hook.address
            );
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "hook".to_owned(),
                serde_json::to_value(&hook).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Unhook => {
            let sid = required_str(input.session.as_deref(), "unhook requires `session`")?;
            let hook_id = required_str(input.hook.as_deref(), "unhook requires `hook`")?;
            let detached = supervisor
                .remove_hook(caller, sid, hook_id, timeout, cancel)
                .await?;
            let text = format!("Detached hook {detached}.");
            details.insert("session".to_owned(), json!(sid));
            details.insert("hook".to_owned(), json!(detached));
            Ok(build_output(&text, details, config, false))
        }
        FridaAction::Hooks => {
            let sid = required_str(input.session.as_deref(), "hooks requires `session`")?;
            let hooks = supervisor.hooks(caller, sid, timeout, cancel).await?;
            let text = format_hooks(&hooks);
            details.insert("session".to_owned(), json!(sid));
            details.insert(
                "hooks".to_owned(),
                serde_json::to_value(&hooks).map_err(|error| encode_err(&error))?,
            );
            Ok(build_output(&text, details, config, true))
        }
        FridaAction::Stop => Ok(build_output(
            "Frida worker stopped; all owned sessions detached.",
            details,
            config,
            false,
        )),
    }
}

fn resolve_script_source(
    input: &FridaToolInput,
    workspace: &FridaWorkspacePolicy,
    config_max_bytes: usize,
    grant_max_bytes: usize,
) -> Result<String, FridaError> {
    if let Some(ref script_file) = input.script_file {
        let limit = config_max_bytes.min(grant_max_bytes);
        return workspace
            .read_confined_script(script_file, limit)
            .map_err(|error| match error {
                FridaError::LimitExceeded(msg) if grant_max_bytes < config_max_bytes => {
                    FridaError::CapabilityDenied(format!(
                        "script_file exceeds granted FsConstraints::max_read_bytes ({grant_max_bytes}): {msg}"
                    ))
                }
                other => other,
            });
    }
    let source = required_str(input.source.as_deref(), "script source is required")?;
    if source.len() > config_max_bytes {
        return Err(FridaError::LimitExceeded(format!(
            "script source length {} exceeds {config_max_bytes} byte cap",
            source.len()
        )));
    }
    Ok(source.to_owned())
}

fn required_str<'a>(value: Option<&'a str>, message: &str) -> Result<&'a str, FridaError> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| FridaError::InvalidArgument(message.to_owned()))
}

fn apply_limit<T>(mut rows: Vec<T>, limit: Option<usize>) -> Vec<T> {
    if let Some(cap) = limit {
        rows.truncate(cap);
    }
    rows
}

fn build_output(
    text: &str,
    mut details: Map<String, Value>,
    config: &FridaToolConfig,
    redact_surface: bool,
) -> ToolOutput {
    let scrubbed_text = if redact_surface {
        config.redactor.redact_text(text)
    } else {
        text.to_owned()
    };
    let (bounded_text, truncated) =
        finalize_inline_output(&scrubbed_text, config.max_inline_output_bytes);
    if truncated {
        details.insert("truncated".to_owned(), json!(true));
    }
    let details_json = if redact_surface {
        config.redactor.redact_json_value(&Value::Object(details))
    } else {
        Value::Object(details)
    };
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text: bounded_text }],
        details_json,
        is_error: false,
        artifacts: Vec::new(),
    }
}

fn encode_err(error: &serde_json::Error) -> FridaError {
    FridaError::WorkerProtocol(format!("failed serializing tool details: {error}"))
}
