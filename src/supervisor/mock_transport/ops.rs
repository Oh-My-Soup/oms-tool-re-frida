//! Mock worker operation handlers for [`super::MockFridaWorkerTransport`].

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{MockInner, MockScriptState, MockSessionState, push_message_locked};
use crate::{
    error::FridaError,
    policy::canonical_remote_tcp_origin,
    types::{
        FridaExportInfo, FridaHookInfo, FridaMemoryRead, FridaMessageKind, FridaMessageRecord,
        FridaModuleInfo, FridaProcessIdentity, FridaProcessInfo, FridaRangeInfo,
        FridaResolvedSymbol, FridaRuntimeSnapshot, FridaScanMatch, FridaScriptInfo,
        FridaSessionInfo,
    },
};

fn next_prefixed_id(inner: &mut MockInner, prefix: &str) -> String {
    inner.next_id = inner.next_id.saturating_add(1);
    format!("{prefix}-{}", inner.next_id)
}

fn identity_from_proc(proc_info: &FridaProcessInfo) -> FridaProcessIdentity {
    FridaProcessIdentity {
        pid: proc_info.pid,
        name: proc_info.name.clone(),
        executable_path: proc_info.executable_path.clone(),
        start_time: proc_info.start_time.clone(),
        uid: proc_info.uid,
    }
}

fn verify_pinned_identity(
    processes: &[FridaProcessInfo],
    pinned: Option<&FridaProcessIdentity>,
    action: &str,
) -> Result<(), FridaError> {
    let Some(expected) = pinned else {
        return Err(FridaError::WorkerOperation(format!(
            "refusing {action}: stable process identity is not pinned"
        )));
    };
    let Some(current) = processes
        .iter()
        .find(|proc_info| proc_info.pid == expected.pid)
    else {
        return Err(FridaError::WorkerOperation(format!(
            "refusing {action}: process pid {} no longer exists",
            expected.pid
        )));
    };
    if current.name != expected.name
        || current.executable_path != expected.executable_path
        || current.start_time != expected.start_time
        || current.uid != expected.uid
    {
        return Err(FridaError::WorkerOperation(format!(
            "refusing {action}: process identity changed for pid {} (PID reuse detected)",
            expected.pid
        )));
    }
    Ok(())
}

pub(super) fn cleanup_pending_spawns(inner: &mut MockInner) {
    let pending_pids: Vec<u32> = inner
        .sessions
        .values()
        .filter(|state| state.spawned && state.info.pending_resume && state.info.detached.is_none())
        .map(|state| state.info.pid)
        .collect();
    for pid in pending_pids {
        inner.killed_pids.push(pid);
        inner.processes.retain(|proc_info| proc_info.pid != pid);
    }
}

pub(super) fn require_live_session<'a>(
    inner: &'a MockInner,
    params: &Value,
) -> Result<&'a MockSessionState, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("session is required".to_owned()))?;
    let state = inner
        .sessions
        .get(sid)
        .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
    if let Some(reason) = &state.info.detached {
        return Err(FridaError::WorkerOperation(format!(
            "session {sid} is detached ({reason})"
        )));
    }
    Ok(state)
}

pub(super) fn op_inspect_target(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let pid_arg = params
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|val| u32::try_from(val).ok());
    let name_arg = params.get("name").and_then(Value::as_str);
    if pid_arg.is_none() && name_arg.is_none() {
        return Err(FridaError::InvalidArgument(
            "inspect_target requires pid or name".to_owned(),
        ));
    }
    let matches: Vec<FridaProcessIdentity> = inner
        .processes
        .iter()
        .filter(|proc_info| {
            pid_arg.is_none_or(|pid| proc_info.pid == pid)
                && name_arg.is_none_or(|name| proc_info.name == name)
        })
        .map(identity_from_proc)
        .collect();
    serde_json::to_value(matches).map_err(|error| encode_err(&error))
}

pub(super) fn op_attach(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let device = params
        .get("device")
        .and_then(Value::as_str)
        .unwrap_or("local")
        .to_owned();
    let pid_arg = params
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|val| u32::try_from(val).ok());
    let name_arg = params.get("name").and_then(Value::as_str);

    let proc_info = if let Some(pid) = pid_arg {
        inner
            .processes
            .iter()
            .find(|entry| entry.pid == pid)
            .cloned()
            .ok_or_else(|| FridaError::NotFound(format!("process not found: pid {pid}")))?
    } else if let Some(target_name) = name_arg {
        inner
            .processes
            .iter()
            .find(|entry| entry.name == target_name)
            .cloned()
            .ok_or_else(|| FridaError::NotFound(format!("process not found: {target_name}")))?
    } else {
        return Err(FridaError::InvalidArgument(
            "attach requires pid or name".to_owned(),
        ));
    };

    let actual_identity = identity_from_proc(&proc_info);
    if let Some(expected_val) = params.get("expectedIdentity") {
        let expected: FridaProcessIdentity =
            serde_json::from_value(expected_val.clone()).map_err(|error| {
                FridaError::WorkerProtocol(format!("invalid expectedIdentity: {error}"))
            })?;
        if actual_identity != expected {
            return Err(FridaError::WorkerOperation(format!(
                "attach rejected: live process identity changed for pid {} (PID reuse detected)",
                actual_identity.pid
            )));
        }
    }

    let sid = next_prefixed_id(inner, "session");
    let origin = canonical_remote_tcp_origin(&device);
    let info = FridaSessionInfo {
        id: sid.clone(),
        pid: actual_identity.pid,
        name: Some(actual_identity.name.clone()),
        device,
        scripts: Vec::new(),
        detached: None,
        pending_resume: false,
        agent_installed: inner.next_attach_agent_installed,
        process_identity: Some(actual_identity),
        origin,
    };
    inner.sessions.insert(
        sid,
        MockSessionState {
            info: info.clone(),
            spawned: false,
            scripts: BTreeMap::new(),
            hooks: BTreeMap::new(),
            next_hook_id: 1,
        },
    );
    serde_json::to_value(info).map_err(|error| encode_err(&error))
}

pub(super) fn op_spawn(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let device = params
        .get("device")
        .and_then(Value::as_str)
        .unwrap_or("local")
        .to_owned();
    let program = params
        .get("program")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("spawn requires program".to_owned()))?;
    inner.next_spawn_pid = inner.next_spawn_pid.saturating_add(1);
    let pid = inner.next_spawn_pid;
    let sid = next_prefixed_id(inner, "session");
    let identity = FridaProcessIdentity {
        pid,
        name: program.to_owned(),
        executable_path: Some(program.to_owned()),
        start_time: Some(format!("2026-12-28T09:30:{:02}Z", pid % 60)),
        uid: Some(1000),
    };
    inner.processes.push(FridaProcessInfo {
        pid: identity.pid,
        name: identity.name.clone(),
        executable_path: identity.executable_path.clone(),
        start_time: identity.start_time.clone(),
        uid: identity.uid,
    });
    let origin = canonical_remote_tcp_origin(&device);
    let info = FridaSessionInfo {
        id: sid.clone(),
        pid,
        name: Some(program.to_owned()),
        device,
        scripts: Vec::new(),
        detached: None,
        pending_resume: true,
        agent_installed: true,
        process_identity: Some(identity),
        origin,
    };
    inner.sessions.insert(
        sid,
        MockSessionState {
            info: info.clone(),
            spawned: true,
            scripts: BTreeMap::new(),
            hooks: BTreeMap::new(),
            next_hook_id: 1,
        },
    );
    serde_json::to_value(info).map_err(|error| encode_err(&error))
}

pub(super) fn op_resume(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("resume requires session".to_owned()))?;
    let pinned = {
        let state = inner
            .sessions
            .get(sid)
            .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
        if let Some(reason) = &state.info.detached {
            return Err(FridaError::WorkerOperation(format!(
                "session {sid} is detached ({reason})"
            )));
        }
        if !state.info.pending_resume {
            return Err(FridaError::WorkerOperation(format!(
                "session {sid} is not pending resume"
            )));
        }
        state.info.process_identity.clone()
    };
    verify_pinned_identity(&inner.processes, pinned.as_ref(), "resume")?;
    let state = inner
        .sessions
        .get_mut(sid)
        .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
    state.info.pending_resume = false;
    serde_json::to_value(&state.info).map_err(|error| encode_err(&error))
}

pub(super) fn op_kill(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("kill requires session".to_owned()))?;
    let pinned = {
        let state = inner
            .sessions
            .get(sid)
            .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
        if let Some(reason) = &state.info.detached {
            return Err(FridaError::WorkerOperation(format!(
                "session {sid} is detached ({reason})"
            )));
        }
        state.info.process_identity.clone()
    };
    verify_pinned_identity(&inner.processes, pinned.as_ref(), "kill")?;
    let pid = {
        let state = inner
            .sessions
            .get_mut(sid)
            .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
        state.info.detached = Some("process-terminated".to_owned());
        state.info.pending_resume = false;
        state.info.pid
    };
    inner.killed_pids.push(pid);
    inner.processes.retain(|proc_info| proc_info.pid != pid);
    push_message_locked(
        inner,
        FridaMessageKind::Detached,
        sid.to_owned(),
        None,
        json!({"reason": "process-terminated"}),
        None,
    );
    Ok(json!({"killed": pid}))
}

pub(super) fn op_detach(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("detach requires session".to_owned()))?;
    let (removed_scripts, pending_spawn_pid): (Vec<String>, Option<u32>) = {
        let state = inner
            .sessions
            .get_mut(sid)
            .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
        if let Some(reason) = &state.info.detached {
            return Err(FridaError::WorkerOperation(format!(
                "session {sid} is already detached ({reason})"
            )));
        }
        let kill_pid = (state.spawned && state.info.pending_resume).then_some(state.info.pid);
        state.info.detached = Some("detached by request".to_owned());
        state.info.pending_resume = false;
        let ids: Vec<String> = state.scripts.keys().cloned().collect();
        state.scripts.clear();
        state.info.scripts.clear();
        state.hooks.clear();
        (ids, kill_pid)
    };
    if let Some(pid) = pending_spawn_pid {
        inner.killed_pids.push(pid);
        inner.processes.retain(|proc_info| proc_info.pid != pid);
    }
    for script_id in removed_scripts {
        inner.script_owner.remove(&script_id);
    }
    Ok(json!({"detached": sid}))
}

pub(super) fn op_sessions(inner: &MockInner) -> Result<Value, FridaError> {
    let sessions: Vec<FridaSessionInfo> = inner
        .sessions
        .values()
        .map(|entry| entry.info.clone())
        .collect();
    let scripts: Vec<FridaScriptInfo> = inner
        .sessions
        .values()
        .flat_map(|entry| {
            entry.scripts.values().map(|script| FridaScriptInfo {
                id: script.id.clone(),
                session: entry.info.id.clone(),
                name: script.name.clone(),
            })
        })
        .collect();
    let hooks: Vec<FridaHookInfo> = inner
        .sessions
        .values()
        .flat_map(|entry| entry.hooks.values().cloned())
        .collect();
    let snapshot = FridaRuntimeSnapshot {
        frida_version: inner.frida_version.clone(),
        python: inner.python.clone(),
        sessions,
        scripts,
        hooks,
        pending_messages: inner.messages.len(),
    };
    serde_json::to_value(snapshot).map_err(|error| encode_err(&error))
}

pub(super) fn op_load(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("load requires session".to_owned()))?
        .to_owned();
    let source = params
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("load requires source".to_owned()))?
        .to_owned();
    let script_id = next_prefixed_id(inner, "script");
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&script_id)
        .to_owned();

    let state = inner
        .sessions
        .get_mut(&sid)
        .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
    if let Some(reason) = &state.info.detached {
        return Err(FridaError::WorkerOperation(format!(
            "session {sid} is detached ({reason})"
        )));
    }
    state.scripts.insert(
        script_id.clone(),
        MockScriptState {
            id: script_id.clone(),
            name: name.clone(),
            source,
        },
    );
    state.info.scripts.push(script_id.clone());
    inner.script_owner.insert(script_id.clone(), sid.clone());
    Ok(json!({
        "id": script_id,
        "session": sid,
        "name": name,
    }))
}

pub(super) fn op_unload(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let script_id = params
        .get("script")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("unload requires script".to_owned()))?;
    let sid = inner
        .script_owner
        .remove(script_id)
        .ok_or_else(|| FridaError::NotFound(format!("unknown script: {script_id}")))?;
    if let Some(state) = inner.sessions.get_mut(&sid) {
        state.scripts.remove(script_id);
        state.info.scripts.retain(|id| id != script_id);
    }
    Ok(json!({"unloaded": script_id}))
}

pub(super) fn op_call(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let script_id = params
        .get("script")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("call requires script".to_owned()))?;
    let method = params
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("call requires method".to_owned()))?;
    let sid = inner
        .script_owner
        .get(script_id)
        .ok_or_else(|| FridaError::NotFound(format!("unknown script: {script_id}")))?;
    let state = inner
        .sessions
        .get(sid)
        .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
    let script = state
        .scripts
        .get(script_id)
        .ok_or_else(|| FridaError::NotFound(format!("unknown script: {script_id}")))?;
    let args = params.get("args").cloned().unwrap_or_else(|| json!([]));
    Ok(json!({
        "script": script.id,
        "method": method,
        "args": args,
        "sourceLen": script.source.len(),
    }))
}

pub(super) fn op_eval(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let source = params
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("eval requires source".to_owned()))?;
    Ok(json!({"evaluated": source}))
}

pub(super) fn op_messages(inner: &mut MockInner, params: &Value) -> Value {
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .unwrap_or(200)
        .clamp(1, inner.max_buffered_messages);
    let session_filter = params.get("session").and_then(Value::as_str);
    let since = params.get("since").and_then(Value::as_u64).unwrap_or(0);
    let clear = params
        .get("clear")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let selected: Vec<FridaMessageRecord> = inner
        .messages
        .iter()
        .filter(|msg| msg.seq > since && session_filter.is_none_or(|wanted| msg.session == wanted))
        .cloned()
        .collect();
    let matched = selected.len();
    let trimmed: Vec<FridaMessageRecord> = selected.into_iter().take(limit).collect();
    let returned = trimmed.len();
    let cursor = trimmed.last().map_or(since, |msg| msg.seq);
    let dropped = inner.dropped_messages;

    if clear {
        let returned_seqs: Vec<u64> = trimmed.iter().map(|msg| msg.seq).collect();
        inner
            .messages
            .retain(|msg| !returned_seqs.contains(&msg.seq));
        inner.dropped_messages = 0;
    }

    json!({
        "messages": trimmed,
        "returned": returned,
        "matched": matched,
        "dropped": dropped,
        "cursor": cursor,
    })
}

pub(super) fn op_modules(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let needle = params
        .get("filter")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .unwrap_or(0);
    let mut rows: Vec<FridaModuleInfo> = inner
        .modules
        .iter()
        .filter(|module| {
            needle.is_empty()
                || module.name.to_ascii_lowercase().contains(&needle)
                || module.path.to_ascii_lowercase().contains(&needle)
        })
        .cloned()
        .collect();
    if limit > 0 {
        rows.truncate(limit);
    }
    serde_json::to_value(rows).map_err(|error| encode_err(&error))
}

pub(super) fn op_exports(
    inner: &MockInner,
    params: &Value,
    symbols: bool,
) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let module = params
        .get("module")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("module is required".to_owned()))?;
    let source_map = if symbols {
        &inner.symbols
    } else {
        &inner.exports
    };
    let entries = source_map
        .get(module)
        .ok_or_else(|| FridaError::NotFound(format!("module not found: {module}")))?;
    let needle = params
        .get("filter")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .unwrap_or(0);
    let mut rows: Vec<FridaExportInfo> = entries
        .iter()
        .filter(|entry| needle.is_empty() || entry.name.to_ascii_lowercase().contains(&needle))
        .cloned()
        .collect();
    if limit > 0 {
        rows.truncate(limit);
    }
    serde_json::to_value(rows).map_err(|error| encode_err(&error))
}

pub(super) fn op_ranges(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let protection = params.get("protection").and_then(Value::as_str);
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .unwrap_or(0);
    let mut rows: Vec<FridaRangeInfo> = inner
        .ranges
        .iter()
        .filter(|range| protection.is_none_or(|mask| range.protection.contains(mask)))
        .cloned()
        .collect();
    if limit > 0 {
        rows.truncate(limit);
    }
    serde_json::to_value(rows).map_err(|error| encode_err(&error))
}

fn resolve_spec_address(
    inner: &MockInner,
    spec: &str,
) -> Result<(u64, Option<String>), FridaError> {
    let trimmed = spec.trim();
    if let Some((addr, sym)) = inner.resolved_addresses.get(trimmed) {
        return Ok((*addr, sym.clone()));
    }
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !hex_part.is_empty() && hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        if let Ok(addr) = u64::from_str_radix(hex_part, 16) {
            if addr != 0 {
                return Ok((addr, None));
            }
        }
    }
    Err(FridaError::NotFound(format!("could not resolve: {spec}")))
}

pub(super) fn op_resolve(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let spec = params
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("resolve requires target".to_owned()))?;
    let (addr, symbol) = resolve_spec_address(inner, spec)?;
    let resolved = FridaResolvedSymbol {
        spec: spec.to_owned(),
        address: format!("0x{addr:x}"),
        symbol,
    };
    serde_json::to_value(resolved).map_err(|error| encode_err(&error))
}

pub(super) fn op_read(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let spec = params
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("read requires target".to_owned()))?;
    let size = params
        .get("size")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .ok_or_else(|| FridaError::InvalidArgument("read requires positive size".to_owned()))?;
    let (addr, _) = resolve_spec_address(inner, spec)?;
    let bytes = read_simulated_memory(&inner.memory, addr, size)?;
    let out = FridaMemoryRead {
        address: format!("0x{addr:x}"),
        size: bytes.len(),
        hex: hex::encode(&bytes),
    };
    serde_json::to_value(out).map_err(|error| encode_err(&error))
}

pub(super) fn op_write(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let spec = params
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("write requires target".to_owned()))?;
    let data = params
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("write requires hex data".to_owned()))?;
    let (addr, _) = resolve_spec_address(inner, spec)?;
    let clean: String = data
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != ':')
        .collect();
    let decoded = hex::decode(&clean).map_err(|error| {
        FridaError::InvalidArgument(format!("invalid hex write payload: {error}"))
    })?;
    let written = decoded.len();
    write_simulated_memory(&mut inner.memory, addr, &decoded);
    Ok(json!({
        "address": format!("0x{addr:x}"),
        "size": written,
    }))
}

pub(super) fn op_scan(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let _session = require_live_session(inner, params)?;
    let spec = params
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("scan requires target".to_owned()))?;
    let pattern = params
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("scan requires pattern".to_owned()))?;
    let size = params
        .get("size")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .ok_or_else(|| FridaError::InvalidArgument("scan requires positive size".to_owned()))?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|val| usize::try_from(val).ok())
        .unwrap_or(0);
    let (addr, _) = resolve_spec_address(inner, spec)?;
    let region = read_simulated_memory(&inner.memory, addr, size)?;
    let tokens = parse_scan_pattern(pattern)?;
    let mut hits = Vec::new();
    if !tokens.is_empty() && tokens.len() <= region.len() {
        let last_start = region.len().saturating_sub(tokens.len());
        for offset in 0..=last_start {
            let is_hit = tokens.iter().enumerate().all(|(idx, expected)| {
                let actual = region.get(offset.saturating_add(idx)).copied();
                match (expected, actual) {
                    (None, Some(_)) => true,
                    (Some(want), Some(have)) => *want == have,
                    _ => false,
                }
            });
            if is_hit {
                let match_addr = addr.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
                hits.push(FridaScanMatch {
                    address: format!("0x{match_addr:x}"),
                    size: tokens.len(),
                });
                if limit > 0 && hits.len() >= limit {
                    break;
                }
            }
        }
    }
    serde_json::to_value(hits).map_err(|error| encode_err(&error))
}

pub(super) fn op_hook(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("hook requires session".to_owned()))?
        .to_owned();
    let spec = params
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("hook requires target".to_owned()))?;
    let (addr, symbol) = resolve_spec_address(inner, spec)?;
    let state = inner
        .sessions
        .get_mut(&sid)
        .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
    if let Some(reason) = &state.info.detached {
        return Err(FridaError::WorkerOperation(format!(
            "session {sid} is detached ({reason})"
        )));
    }
    let id = state.next_hook_id.to_string();
    state.next_hook_id = state.next_hook_id.saturating_add(1);
    let hook = FridaHookInfo {
        id: id.clone(),
        session: sid,
        spec: spec.to_owned(),
        address: format!("0x{addr:x}"),
        symbol,
    };
    state.hooks.insert(id, hook.clone());
    serde_json::to_value(hook).map_err(|error| encode_err(&error))
}

pub(super) fn op_unhook(inner: &mut MockInner, params: &Value) -> Result<Value, FridaError> {
    let sid = params
        .get("session")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("unhook requires session".to_owned()))?;
    let hook_id = params
        .get("hook")
        .and_then(Value::as_str)
        .ok_or_else(|| FridaError::InvalidArgument("unhook requires hook".to_owned()))?;
    let state = inner
        .sessions
        .get_mut(sid)
        .ok_or_else(|| FridaError::NotFound(format!("unknown session: {sid}")))?;
    if state.hooks.remove(hook_id).is_none() {
        return Err(FridaError::NotFound(format!("unknown hook: {hook_id}")));
    }
    Ok(json!({"id": hook_id}))
}

pub(super) fn op_hooks(inner: &MockInner, params: &Value) -> Result<Value, FridaError> {
    let state = require_live_session(inner, params)?;
    let list: Vec<FridaHookInfo> = state.hooks.values().cloned().collect();
    serde_json::to_value(list).map_err(|error| encode_err(&error))
}

fn read_simulated_memory(
    memory: &BTreeMap<u64, Vec<u8>>,
    addr: u64,
    size: usize,
) -> Result<Vec<u8>, FridaError> {
    for (&base, buf) in memory {
        let end = base.saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        let req_end = addr.saturating_add(u64::try_from(size).unwrap_or(u64::MAX));
        if addr >= base && req_end <= end {
            let start_off = usize::try_from(addr.saturating_sub(base)).unwrap_or(usize::MAX);
            if let Some(slice) = buf.get(start_off..start_off.saturating_add(size)) {
                return Ok(slice.to_vec());
            }
        }
    }
    Err(FridaError::WorkerOperation(format!(
        "unreadable memory at 0x{addr:x} ({size} bytes)"
    )))
}

fn write_simulated_memory(memory: &mut BTreeMap<u64, Vec<u8>>, addr: u64, bytes: &[u8]) {
    for (&base, buf) in memory.iter_mut() {
        let end = base.saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        let req_end = addr.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if addr >= base && req_end <= end {
            let start_off = usize::try_from(addr.saturating_sub(base)).unwrap_or(usize::MAX);
            if let Some(target) = buf.get_mut(start_off..start_off.saturating_add(bytes.len())) {
                target.copy_from_slice(bytes);
                return;
            }
        }
    }
    memory.insert(addr, bytes.to_vec());
}

fn parse_scan_pattern(pattern: &str) -> Result<Vec<Option<u8>>, FridaError> {
    let mut out = Vec::new();
    for part in pattern.split_whitespace() {
        if part == "??" || part == "?" {
            out.push(None);
        } else if part.len() == 2 {
            let byte = u8::from_str_radix(part, 16).map_err(|error| {
                FridaError::InvalidArgument(format!("invalid scan byte `{part}`: {error}"))
            })?;
            out.push(Some(byte));
        } else {
            return Err(FridaError::InvalidArgument(format!(
                "invalid scan pattern token `{part}`"
            )));
        }
    }
    if out.is_empty() {
        return Err(FridaError::InvalidArgument(
            "scan pattern must not be empty".to_owned(),
        ));
    }
    Ok(out)
}

pub(super) fn encode_err(error: &serde_json::Error) -> FridaError {
    FridaError::WorkerProtocol(format!("failed serializing mock worker result: {error}"))
}
