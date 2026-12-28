//! JSON Schema definition and strict parameter validation for all 27 [`FridaAction`] variants,
//! including pre-serialization `call_args` count, nesting-depth, and byte bounds (`CS-37`).

use serde_json::{Value, json};

use crate::{
    error::FridaError,
    policy::FridaToolConfig,
    types::{
        FridaAction, FridaToolInput, MAX_CALL_ARG_DEPTH, MAX_CALL_ARGS, MAX_CALL_ARGS_BYTES,
        MAX_HOOK_NARGS, MAX_IDENTIFIER_BYTES, MAX_LIST_LIMIT, MAX_SCAN_PATTERN_BYTES,
        MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS,
    },
};

/// Build the strict JSON Schema advertised by [`crate::FridaTool::descriptor`].
pub(super) fn frida_input_schema_json() -> Value {
    let actions: Vec<&str> = FridaAction::ALL.iter().map(|act| act.as_str()).collect();
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": actions,
                "description": "Frida dynamic instrumentation operation to execute."
            },
            "device": {
                "type": "string",
                "description": "Frida device id: local (default), usb, remote, or an explicit device id."
            },
            "pid": {
                "type": "integer",
                "minimum": 1,
                "description": "attach only: target process id."
            },
            "name": {
                "type": "string",
                "description": "attach: process name; load: script label."
            },
            "target_id": {
                "type": "string",
                "description": "attach only: optional allowlist target rule identifier bound to frida-attach:<target_id>."
            },
            "program": {
                "type": "string",
                "description": "spawn only: workspace-contained local executable path; non-local spawn is rejected by the tool before process creation."
            },
            "args": {
                "type": "array",
                "items": { "type": "string" },
                "description": "spawn only: argv passed after program."
            },
            "cwd": {
                "type": "string",
                "description": "spawn only: workspace-contained working directory."
            },
            "env": {
                "type": "object",
                "additionalProperties": { "type": "string" },
                "description": "spawn only: sanitized environment variables for the spawned process."
            },
            "session": {
                "type": "string",
                "description": "Frida session id returned by attach or spawn."
            },
            "script": {
                "type": "string",
                "description": "Script id returned by load."
            },
            "source": {
                "type": "string",
                "description": "load: agent JavaScript; eval: expression evaluated inside the target."
            },
            "script_file": {
                "type": "string",
                "description": "load/eval: optional workspace-confined JavaScript file path (mutually exclusive with source)."
            },
            "method": {
                "type": "string",
                "description": "call only: rpc.exports method name on a loaded script."
            },
            "call_args": {
                "type": "array",
                "maxItems": MAX_CALL_ARGS,
                "description": "call only: bounded JSON arguments forwarded to the RPC method."
            },
            "target": {
                "type": "string",
                "description": "Target address (0x...), module!symbol, or bare symbol."
            },
            "module": {
                "type": "string",
                "description": "exports/symbols only: target module name."
            },
            "filter": {
                "type": "string",
                "description": "Case-insensitive substring filter for list actions."
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_LIST_LIMIT,
                "description": "Maximum rows returned by list, scan, or messages actions."
            },
            "protection": {
                "type": "string",
                "description": "ranges only: protection mask such as r-x (default r--)."
            },
            "size": {
                "type": "integer",
                "minimum": 1,
                "description": "read/scan only: byte count."
            },
            "data": {
                "type": "string",
                "description": "write only: hex payload (e.g. `90 90` or `9090`)."
            },
            "pattern": {
                "type": "string",
                "description": "scan only: Frida hex match pattern (e.g. `48 8b ?? ??`)."
            },
            "nargs": {
                "type": "integer",
                "minimum": 0,
                "maximum": MAX_HOOK_NARGS,
                "description": "hook only: argument count to capture on entry (max 8)."
            },
            "strings": {
                "type": "array",
                "items": { "type": "integer", "minimum": 0, "maximum": 7 },
                "description": "hook only: argument indices to also decode as bounded UTF-8/UTF-16 strings."
            },
            "backtrace": {
                "type": "boolean",
                "description": "hook only: capture a bounded stack backtrace on entry."
            },
            "retval": {
                "type": "boolean",
                "description": "hook only: emit the return value on leave (default true)."
            },
            "hook": {
                "type": "string",
                "description": "unhook only: hook id returned by hook."
            },
            "since": {
                "type": "integer",
                "minimum": 0,
                "description": "messages only: return records with seq greater than this cursor."
            },
            "clear": {
                "type": "boolean",
                "description": "messages only: remove returned records from the buffer."
            },
            "python": {
                "type": "string",
                "description": "Optional Python interpreter override (disabled unless permitted by host policy)."
            },
            "timeout": {
                "type": "integer",
                "minimum": MIN_TIMEOUT_SECS,
                "maximum": MAX_TIMEOUT_SECS,
                "description": "Operation timeout in seconds (default 60; range 5-600)."
            }
        },
        "required": ["action"]
    })
}

/// Validate input syntax, required arguments, and `CS-37` size bounds before invoking the worker.
pub(super) fn validate_input(
    input: &FridaToolInput,
    config: &FridaToolConfig,
) -> Result<(), FridaError> {
    validate_opt_identifier("device", input.device.as_deref())?;
    validate_opt_identifier("session", input.session.as_deref())?;
    validate_opt_identifier("script", input.script.as_deref())?;
    validate_opt_identifier("name", input.name.as_deref())?;
    validate_opt_identifier("target_id", input.target_id.as_deref())?;
    validate_opt_identifier("method", input.method.as_deref())?;
    validate_opt_identifier("target", input.target.as_deref())?;
    validate_opt_identifier("module", input.module.as_deref())?;
    validate_opt_identifier("filter", input.filter.as_deref())?;
    validate_opt_identifier("protection", input.protection.as_deref())?;
    validate_opt_identifier("hook", input.hook.as_deref())?;

    if !matches!(input.action, FridaAction::Load | FridaAction::Eval) && input.script_file.is_some()
    {
        return Err(FridaError::InvalidArgument(format!(
            "`script_file` is only valid for load and eval, not {}",
            input.action.as_str()
        )));
    }

    if let Some(ref call_args) = input.call_args {
        if input.action != FridaAction::Call {
            return Err(FridaError::InvalidArgument(format!(
                "`call_args` is only valid for call, not {}",
                input.action.as_str()
            )));
        }
        validate_call_args_bounds(call_args)?;
    }

    if let Some(limit) = input.limit {
        if limit == 0 || limit > MAX_LIST_LIMIT {
            return Err(FridaError::LimitExceeded(format!(
                "limit {limit} out of bounds (1..={MAX_LIST_LIMIT})"
            )));
        }
    }

    if let Some(nargs) = input.nargs {
        if nargs > MAX_HOOK_NARGS {
            return Err(FridaError::LimitExceeded(format!(
                "hook nargs {nargs} exceeds cap {MAX_HOOK_NARGS}"
            )));
        }
    }

    if let Some(ref strings) = input.strings {
        if strings.len() > MAX_HOOK_NARGS {
            return Err(FridaError::LimitExceeded(format!(
                "hook strings list length {} exceeds cap {MAX_HOOK_NARGS}",
                strings.len()
            )));
        }
        if strings.iter().any(|&idx| idx >= MAX_HOOK_NARGS) {
            return Err(FridaError::InvalidArgument(format!(
                "hook strings indices must be in 0..{MAX_HOOK_NARGS}"
            )));
        }
    }

    match input.action {
        FridaAction::Devices
        | FridaAction::Processes
        | FridaAction::Applications
        | FridaAction::Sessions
        | FridaAction::Messages
        | FridaAction::Stop => Ok(()),
        FridaAction::Attach => {
            if input.pid.is_none() && is_blank(input.name.as_deref()) {
                return Err(FridaError::InvalidArgument(
                    "attach requires `pid` or `name`".to_owned(),
                ));
            }
            if input.pid == Some(0) {
                return Err(FridaError::InvalidArgument(
                    "attach `pid` must be greater than 0".to_owned(),
                ));
            }
            Ok(())
        }
        FridaAction::Spawn => {
            if is_blank(input.program.as_deref()) {
                return Err(FridaError::InvalidArgument(
                    "spawn requires `program`".to_owned(),
                ));
            }
            Ok(())
        }
        FridaAction::Resume
        | FridaAction::Kill
        | FridaAction::Detach
        | FridaAction::Modules
        | FridaAction::Ranges
        | FridaAction::Threads
        | FridaAction::Hooks => {
            require_non_empty("session", input.session.as_deref(), input.action)
        }
        FridaAction::Load | FridaAction::Eval => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            let has_source = !is_blank(input.source.as_deref());
            let has_file = !is_blank(input.script_file.as_deref());
            if has_source && has_file {
                return Err(FridaError::InvalidArgument(format!(
                    "{} accepts either `source` or `script_file`, not both",
                    input.action.as_str()
                )));
            }
            if !has_source && !has_file {
                return Err(FridaError::InvalidArgument(format!(
                    "{} requires `source` or `script_file`",
                    input.action.as_str()
                )));
            }
            if let Some(src) = input.source.as_deref() {
                if src.len() > config.max_script_source_bytes {
                    return Err(FridaError::LimitExceeded(format!(
                        "{} source length {} exceeds {} byte cap",
                        input.action.as_str(),
                        src.len(),
                        config.max_script_source_bytes
                    )));
                }
            }
            Ok(())
        }
        FridaAction::Unload => require_non_empty("script", input.script.as_deref(), input.action),
        FridaAction::Call => {
            require_non_empty("script", input.script.as_deref(), input.action)?;
            require_non_empty("method", input.method.as_deref(), input.action)
        }
        FridaAction::Exports | FridaAction::Symbols => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            require_non_empty("module", input.module.as_deref(), input.action)
        }
        FridaAction::Resolve | FridaAction::Hook => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            require_non_empty("target", input.target.as_deref(), input.action)
        }
        FridaAction::Read => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            require_non_empty("target", input.target.as_deref(), input.action)?;
            let size = input
                .size
                .ok_or_else(|| FridaError::InvalidArgument("read requires `size`".to_owned()))?;
            if size == 0 || size > config.max_read_bytes {
                return Err(FridaError::LimitExceeded(format!(
                    "read size {size} exceeds allowed range 1..={}",
                    config.max_read_bytes
                )));
            }
            Ok(())
        }
        FridaAction::Write => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            require_non_empty("target", input.target.as_deref(), input.action)?;
            let raw_hex = input
                .data
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .ok_or_else(|| {
                    FridaError::InvalidArgument("write requires hex `data`".to_owned())
                })?;
            let decoded_len = validate_hex_payload(raw_hex)?;
            if decoded_len == 0 || decoded_len > config.max_write_bytes {
                return Err(FridaError::LimitExceeded(format!(
                    "write payload size {decoded_len} bytes exceeds allowed range 1..={}",
                    config.max_write_bytes
                )));
            }
            Ok(())
        }
        FridaAction::Scan => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            require_non_empty("target", input.target.as_deref(), input.action)?;
            let pattern = input
                .pattern
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .ok_or_else(|| FridaError::InvalidArgument("scan requires `pattern`".to_owned()))?;
            if pattern.len() > MAX_SCAN_PATTERN_BYTES {
                return Err(FridaError::LimitExceeded(format!(
                    "scan pattern length {} exceeds {MAX_SCAN_PATTERN_BYTES} byte cap",
                    pattern.len()
                )));
            }
            let size = input
                .size
                .ok_or_else(|| FridaError::InvalidArgument("scan requires `size`".to_owned()))?;
            if size == 0 || size > config.max_scan_bytes {
                return Err(FridaError::LimitExceeded(format!(
                    "scan size {size} exceeds allowed range 1..={}",
                    config.max_scan_bytes
                )));
            }
            Ok(())
        }
        FridaAction::Unhook => {
            require_non_empty("session", input.session.as_deref(), input.action)?;
            require_non_empty("hook", input.hook.as_deref(), input.action)
        }
    }
}

/// Enforce count, nesting depth, and byte budget on `call_args` BEFORE serialization (`CS-37`).
pub(super) fn validate_call_args_bounds(args: &[Value]) -> Result<(), FridaError> {
    if args.len() > MAX_CALL_ARGS {
        return Err(FridaError::LimitExceeded(format!(
            "call_args count {} exceeds limit {MAX_CALL_ARGS}",
            args.len()
        )));
    }
    let mut remaining = MAX_CALL_ARGS_BYTES;
    for arg in args {
        account_json_value(arg, 1, &mut remaining)?;
    }
    Ok(())
}

fn account_json_value(
    value: &Value,
    depth: usize,
    remaining_bytes: &mut usize,
) -> Result<(), FridaError> {
    if depth > MAX_CALL_ARG_DEPTH {
        return Err(FridaError::LimitExceeded(format!(
            "call_args nesting depth exceeds cap {MAX_CALL_ARG_DEPTH}"
        )));
    }
    let cost = match value {
        Value::Null => 4,
        Value::Bool(flag) => {
            if *flag {
                4
            } else {
                5
            }
        }
        Value::Number(num) => num.to_string().len(),
        Value::String(text) => text.len().saturating_add(2),
        Value::Array(_) | Value::Object(_) => 2,
    };
    *remaining_bytes = remaining_bytes.checked_sub(cost).ok_or_else(|| {
        FridaError::LimitExceeded(format!("call_args exceeds {MAX_CALL_ARGS_BYTES} byte cap"))
    })?;

    match value {
        Value::Array(items) => {
            for item in items {
                *remaining_bytes = remaining_bytes.checked_sub(1).ok_or_else(|| {
                    FridaError::LimitExceeded(format!(
                        "call_args exceeds {MAX_CALL_ARGS_BYTES} byte cap"
                    ))
                })?;
                account_json_value(item, depth.saturating_add(1), remaining_bytes)?;
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let key_cost = key.len().saturating_add(4);
                *remaining_bytes = remaining_bytes.checked_sub(key_cost).ok_or_else(|| {
                    FridaError::LimitExceeded(format!(
                        "call_args exceeds {MAX_CALL_ARGS_BYTES} byte cap"
                    ))
                })?;
                account_json_value(item, depth.saturating_add(1), remaining_bytes)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

/// Validate a hex payload (allowing whitespace and `:` separators) and return decoded byte count.
pub(super) fn validate_hex_payload(raw: &str) -> Result<usize, FridaError> {
    let mut digits = 0usize;
    for byte in raw.bytes() {
        if byte.is_ascii_hexdigit() {
            digits = digits
                .checked_add(1)
                .ok_or_else(|| FridaError::LimitExceeded("hex payload length overflow".into()))?;
        } else if !byte.is_ascii_whitespace() && byte != b':' {
            return Err(FridaError::InvalidArgument(
                "write `data` contains non-hex characters".to_owned(),
            ));
        }
    }
    if digits == 0 || !digits.is_multiple_of(2) {
        return Err(FridaError::InvalidArgument(
            "write `data` must contain a non-empty even number of hex digits".to_owned(),
        ));
    }
    Ok(digits / 2)
}

fn is_blank(value: Option<&str>) -> bool {
    value.is_none_or(|text| text.trim().is_empty())
}

fn require_non_empty(
    field: &str,
    value: Option<&str>,
    action: FridaAction,
) -> Result<(), FridaError> {
    if is_blank(value) {
        return Err(FridaError::InvalidArgument(format!(
            "{} requires `{field}`",
            action.as_str()
        )));
    }
    Ok(())
}

fn validate_opt_identifier(field: &str, value: Option<&str>) -> Result<(), FridaError> {
    let Some(text) = value else {
        return Ok(());
    };
    if text.len() > MAX_IDENTIFIER_BYTES {
        return Err(FridaError::LimitExceeded(format!(
            "`{field}` length {} exceeds {MAX_IDENTIFIER_BYTES} byte cap",
            text.len()
        )));
    }
    if text.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(FridaError::InvalidArgument(format!(
            "`{field}` must not contain NUL or ASCII control characters"
        )));
    }
    Ok(())
}
