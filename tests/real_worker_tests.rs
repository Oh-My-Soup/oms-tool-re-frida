//! Hermetic real-worker integration tests executing the ACTUAL embedded `FRIDA_WORKER_SCRIPT`
//! via a real `python3` subprocess under [`ConfinedStdioWorkerTransport`], paired with a
//! workspace-contained fake `frida` Python package so all tests run 100% offline without network
//! access or touching host processes.
//!
//! Validates:
//! - Real worker startup, NDJSON protocol handshake, and Frida >= 17 version validation (both
//!   positive startup and fail-closed rejection of incompatible Frida < 17).
//! - Eager `AGENT_SOURCE` installation during `attach`/`spawn` and zero lazy JS injection on
//!   read-only actions.
//! - Pinned process identity preventing numeric-PID reuse attacks on `resume` and `kill`.
//! - Cleanup of still-suspended spawned targets on spawn-attach failure, agent-load failure,
//!   `detach`, `shutdown`, and stdin EOF (retirement).
//! - Worker-side pre-allocation byte, row, frame, and `call_args` limits plus device network
//!   pinning.

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "hermetic real-worker integration tests"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use oms_contracts::{
    BranchId, CapabilitySpec, FsConstraints, LogicalCallId, NetworkProtocol, RedirectPolicy,
    ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_re_frida::{
    ConfinedStdioWorkerTransport, FRIDA_EXEC_HANDLE, FRIDA_PINNED_DEPENDENCY, FRIDA_TOOL_ID,
    FRIDA_WORKER_HANDLE, FridaAttachTargetRule, FridaError, FridaExecutionMode, FridaTool,
    FridaToolConfig, FridaWorkerTransport, StdioWorkerConfig, WORKSPACE_ROOT_HANDLE,
    default_sanitized_frida_env, frida_attach_handle, worker_requirements_txt,
};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Hermetic Python fake `frida` package written into `<workspace>/hermetic_site/frida/__init__.py`
/// so the REAL `FRIDA_WORKER_SCRIPT` runs end-to-end under real `python3` and records every
/// `create_script`, `load`, `attach`, `spawn`, `resume`, `kill`, and `detach` call.
const HERMETIC_FAKE_FRIDA_PY: &str = r#"
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

__version__ = os.environ.get("FAKE_FRIDA_VERSION", "17.17.0")
_STATE_FILE = os.environ.get("FAKE_FRIDA_STATE_FILE", "")
_PROCS_FILE = os.environ.get("FAKE_FRIDA_PROCS_FILE", "")
_JS_RUNTIME = os.environ.get("FAKE_FRIDA_JS_RUNTIME", "")
_JS_PREFIX = json.loads(os.environ.get("FAKE_FRIDA_JS_PREFIX", "[]"))

_ACTIVE_CANCELLABLE = threading.local()


class OperationCancelledError(Exception):
    pass


class Cancellable:
    def __init__(self):
        self._event = threading.Event()

    @property
    def is_cancelled(self):
        return self._event.is_set()

    def cancel(self):
        self._event.set()
        _log_event("cancellable_cancelled", {})

    def wait_cancel(self, timeout):
        return self._event.wait(timeout=timeout)

    def __enter__(self):
        stack = getattr(_ACTIVE_CANCELLABLE, "stack", None)
        if stack is None:
            stack = []
            _ACTIVE_CANCELLABLE.stack = stack
        stack.append(self)
        return self

    def __exit__(self, *exc):
        _ACTIVE_CANCELLABLE.stack.pop()
        return False


def _current_cancellable():
    stack = getattr(_ACTIVE_CANCELLABLE, "stack", None)
    return stack[-1] if stack else None


def _load_overrides():
    if not _STATE_FILE or not os.path.exists(_STATE_FILE):
        return {}
    try:
        with open(_STATE_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return {}


def _load_shared_procs():
    if not _PROCS_FILE or not os.path.exists(_PROCS_FILE):
        return {}
    try:
        with open(_PROCS_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return {}


def _save_shared_procs(data):
    if not _PROCS_FILE:
        return
    tmp = _PROCS_FILE + f".{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    os.replace(tmp, _PROCS_FILE)


def _log_event(kind, detail):
    log_path = os.environ.get("FAKE_FRIDA_LOG_FILE", "")
    if not log_path:
        return
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"event": kind, "detail": detail}) + "\n")
        handle.flush()


class _Core:
    class RPCException(Exception):
        pass


core = _Core()


def _exec_real_js_export(script_source, method, args):
    harness = (
        "'use strict';\n"
        "const __emit = typeof print === 'function' && typeof console === 'undefined' ? print : console.log;\n"
        "globalThis.rpc = { exports: {} };\n"
        "globalThis.send = function() {};\n"
        "globalThis.ptr = function(v) { return { _v: String(v), isNull() { return this._v === '0x0'; }, toString() { return this._v; } }; };\n"
        "globalThis.Process = { enumerateModules() { return []; }, findModuleByName() { return null; }, enumerateRanges() { return []; }, enumerateThreads() { return []; } };\n"
        "globalThis.Module = { findGlobalExportByName() { return null; } };\n"
        "globalThis.DebugSymbol = { fromName() { return null; }, fromAddress() { return null; } };\n"
        "globalThis.Memory = { scan() {} };\n"
        "globalThis.Interceptor = { attach() { return { detach() {} }; } };\n"
        "globalThis.Thread = { backtrace() { return []; } };\n"
        "globalThis.Backtracer = { ACCURATE: 1 };\n"
        + script_source
        + "\n;(async function() {\n"
        f"  const __fn = globalThis.rpc.exports[{json.dumps(method)}];\n"
        f"  if (typeof __fn !== 'function') throw new Error('missing export: ' + {json.dumps(method)});\n"
        f"  const __res = await __fn(...{json.dumps(args)});\n"
        "  __emit(JSON.stringify({ ok: true, result: __res }));\n"
        "})().catch(err => {\n"
        "  __emit(JSON.stringify({ ok: false, error: String(err && err.message ? err.message : err) }));\n"
        "});\n"
    )
    temp_dir = os.path.dirname(_STATE_FILE) if _STATE_FILE else None
    fd, path = tempfile.mkstemp(prefix="oms-js-rpc-", suffix=".js", dir=temp_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(harness)
        proc = subprocess.run(
            [_JS_RUNTIME, *_JS_PREFIX, path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        raise _Core.RPCException(f"JS runtime produced no output: {proc.stderr.strip()}")
    payload = json.loads(lines[-1])
    if not payload.get("ok"):
        raise _Core.RPCException(payload.get("error") or "JS RPC export threw")
    return payload.get("result")


class _FakeExports:
    def __init__(self, script):
        self._script = script

    def __getattr__(self, method):
        if _JS_RUNTIME:
            def _call_real_js(*args):
                _log_event("real_js_rpc_call", {"script": self._script.name, "method": method})
                return _exec_real_js_export(self._script.source, method, list(args))
            return _call_real_js
        raise AttributeError(method)

    def read(self, spec, size):
        return {"address": str(spec), "size": size, "hex": "41" * min(size, 64)}

    def modules(self, filt, limit):
        overrides = _load_overrides()
        if overrides.get("huge_modules_frame"):
            return [
                {"name": f"lib{idx}.so", "base": "0x1000", "size": 4096, "path": "/ws/" + ("m" * 200)}
                for idx in range(40)
            ]
        return [{"name": "libdemo.so", "base": "0x1000", "size": 4096, "path": "/ws/libdemo.so"}]

    def write(self, spec, hex_payload):
        _log_event("agent_write", {"spec": str(spec), "len": len(hex_payload)})
        return {"address": str(spec), "size": len(hex_payload) // 2}

    def hooks(self):
        return []

    def evaluate(self, source, max_bytes=65536):
        _log_event("agent_evaluate", {"source": source, "max_bytes": max_bytes})
        if _JS_RUNTIME and not source.startswith("__"):
            return _exec_real_js_export(self._script.source, "evaluate", [source, max_bytes])
        if source == "__HUGE_OUTBOUND__":
            return "Z" * 16384
        if source == "__HUGE_LIST__":
            return ["item"] * 5000
        if source == "__DEEP_OBJ__":
            node = "leaf"
            for _ in range(45):
                node = [node]
            return node
        if source == "__HUGE_BYTES__":
            return b"B" * 16384
        if source == "__CONTROL_CHAR_AMPLIFY__":
            return "\x00" * 1000
        if source == "__BYTES_AMPLIFY__":
            return b"\x00" * 900
        if source == "__SPAM_MESSAGES__":
            for idx in range(20):
                self._script._emit_msg({"type": "send", "payload": {"idx": idx, "blob": "B" * 400}}, b"D" * 128)
            return "spammed"
        return {"eval": source, "maxBytes": max_bytes}

    def echo(self, *args):
        _log_event("rpc_call_echo", {"argc": len(args)})
        if _JS_RUNTIME:
            return _exec_real_js_export(self._script.source, "echo", list(args))
        return list(args)

    def huge_rpc(self):
        _log_event("rpc_call_huge", {})
        if _JS_RUNTIME:
            return _exec_real_js_export(self._script.source, "huge_rpc", [])
        return "R" * 16384

    def huge_rpc_list(self):
        _log_event("rpc_call_huge_list", {})
        if _JS_RUNTIME:
            return _exec_real_js_export(self._script.source, "huge_rpc_list", [])
        return ["r"] * 5000


class _FakeScript:
    def __init__(self, session, source, name):
        self.session = session
        self.source = source
        self.name = name
        self._listeners = []
        self.exports_sync = _FakeExports(self)
        self.loaded = False

    def on(self, event, callback):
        if event == "message":
            self._listeners.append(callback)

    def _emit_msg(self, message, data=None):
        for cb in list(self._listeners):
            cb(message, data)

    def load(self):
        overrides = _load_overrides()
        _log_event("script_load", {"name": self.name, "pid": self.session.pid})
        if overrides.get("block_agent_load_ms") and self.name == "oms-agent":
            _log_event("agent_load_blocking", {"pid": self.session.pid})
            time.sleep(float(overrides["block_agent_load_ms"]) / 1000.0)
        if overrides.get("fail_agent_load") and self.name == "oms-agent":
            raise RuntimeError("injected agent load failure")
        self.loaded = True

    def unload(self):
        _log_event("script_unload", {"name": self.name, "pid": self.session.pid})


class _FakeSession:
    def __init__(self, pid):
        self.pid = pid
        self.is_detached = False
        self._listeners = []

    def on(self, event, callback):
        self._listeners.append((event, callback))

    def create_script(self, source, name=None):
        _log_event(
            "create_script",
            {
                "name": name,
                "pid": self.pid,
                "len": len(source),
                "has_rpc_bounder": "__omsBoundResult" in source,
            },
        )
        return _FakeScript(self, source, name or "unnamed")

    def detach(self):
        self.is_detached = True
        _log_event("session_detach", {"pid": self.pid})
        for event, cb in list(self._listeners):
            if event == "detached":
                cb("detached-by-request", None)


class _FakeProc:
    def __init__(self, pid, name, path, started, uid=1000, extra_params=None):
        self.pid = pid
        self.name = name
        self.parameters = {"path": path, "started": started, "uid": uid}
        if isinstance(extra_params, dict):
            self.parameters.update(extra_params)


class _FakeDevice:
    def __init__(self, dev_id, name, kind):
        self.id = dev_id
        self.name = name
        self.type = kind
        self._next_spawn_pid = 51000
        self._spawned_procs = {}
        self._output_listeners = []
        self._wedged = False

    def on(self, event, cb):
        if event == "output":
            self._output_listeners.append(cb)

    def enumerate_processes(self, pids=None, scope="minimal"):
        overrides = _load_overrides()
        if self._wedged:
            _log_event("device_enumerate_wedged", {"device": self.id})
            time.sleep(30.0)
        if overrides.get("delay_before_prepare_ms"):
            _log_event("device_prepare_blocking", {"device": self.id})
            time.sleep(float(overrides["delay_before_prepare_ms"]) / 1000.0)
        procs = {
            42420: _FakeProc(42420, "target_app", "/workspace/target_app", "2026-12-28T09:00:00Z", 1000),
            **self._spawned_procs,
        }
        for pid_str, spec in _load_shared_procs().items():
            pid_int = int(pid_str)
            if spec is not None:
                extra = {}
                if "env" in spec and spec["env"] is not None:
                    extra["env"] = spec["env"]
                if "argv" in spec and spec["argv"] is not None:
                    extra["argv"] = spec["argv"]
                procs[pid_int] = _FakeProc(
                    pid_int,
                    spec["name"],
                    spec.get("path"),
                    spec.get("started"),
                    spec.get("uid", 1000),
                    extra_params=extra,
                )
        for pid_str, spec in overrides.get("processes", {}).items():
            pid_int = int(pid_str)
            if spec is None:
                procs.pop(pid_int, None)
            else:
                procs[pid_int] = _FakeProc(
                    pid_int,
                    spec["name"],
                    spec.get("path"),
                    spec.get("started"),
                    spec.get("uid", 1000),
                )
        items = list(procs.values())
        if pids is not None:
            wanted = set(pids)
            items = [p for p in items if p.pid in wanted]
        return items

    def enumerate_applications(self):
        return []

    def attach(self, pid):
        overrides = _load_overrides()
        _log_event("device_attach", {"device": self.id, "pid": pid})
        if overrides.get("crash_on_attach"):
            if overrides.get("reuse_pid_on_crash"):
                shared = _load_shared_procs()
                shared[str(int(pid))] = {
                    "name": "reused_innocent_daemon",
                    "path": "/usr/sbin/reused_innocent_daemon",
                    "started": "2026-12-28T23:59:59Z",
                    "uid": 9999,
                }
                _save_shared_procs(shared)
            _log_event("device_attach_crash", {"device": self.id, "pid": pid})
            os._exit(1)
        if overrides.get("block_attach_ms"):
            _log_event("device_attach_blocking", {"device": self.id, "pid": pid})
            time.sleep(float(overrides["block_attach_ms"]) / 1000.0)
        if overrides.get("fail_attach_pid") == pid or overrides.get("fail_next_spawn_attach"):
            raise RuntimeError(f"injected attach failure for pid {pid}")
        return _FakeSession(int(pid))

    def spawn(self, target, stdio="pipe", **kwargs):
        overrides = _load_overrides()
        cancellable = _current_cancellable()
        prog = target[0] if isinstance(target, list) else str(target)
        argv = list(target) if isinstance(target, list) else [prog]
        spawn_env = kwargs.get("env") if isinstance(kwargs.get("env"), dict) else {}

        if overrides.get("abort_spawn_on_cancel") and cancellable is not None:
            _log_event("device_spawn_cancellable_wait", {"device": self.id, "program": prog})
            if cancellable.wait_cancel(timeout=float(overrides.get("delay_spawn_ms") or 5000) / 1000.0):
                _log_event("device_spawn_cancelled_via_cancellable", {"device": self.id, "program": prog})
                raise OperationCancelledError("spawn cancelled via frida.Cancellable")

        if overrides.get("hang_spawn_after_create_ms"):
            # Simulate remote frida-server creating the suspended process and then hanging
            # BEFORE returning the PID to the client!
            self._next_spawn_pid += 1
            pid = self._next_spawn_pid
            started = f"2026-12-28T09:40:{pid % 60:02d}Z"
            extra = {"argv": argv}
            if not overrides.get("omit_spawn_token_telemetry"):
                extra["env"] = dict(spawn_env)
            self._spawned_procs[pid] = _FakeProc(pid, prog, prog, started, 1000, extra_params=extra)
            shared = _load_shared_procs()
            shared[str(pid)] = {
                "name": prog,
                "path": prog,
                "started": started,
                "uid": 1000,
                "argv": argv,
                "env": None if overrides.get("omit_spawn_token_telemetry") else dict(spawn_env),
            }
            if overrides.get("spawn_concurrent_innocent"):
                self._next_spawn_pid += 1
                innocent_pid = self._next_spawn_pid
                innocent_extra = {"argv": argv}
                if not overrides.get("omit_spawn_token_telemetry"):
                    innocent_extra["env"] = {}
                self._spawned_procs[innocent_pid] = _FakeProc(
                    innocent_pid, prog, prog, started, 1000, extra_params=innocent_extra
                )
                shared[str(innocent_pid)] = {
                    "name": prog,
                    "path": prog,
                    "started": started,
                    "uid": 1000,
                    "argv": argv,
                    "env": None if overrides.get("omit_spawn_token_telemetry") else {},
                }
                _log_event(
                    "innocent_concurrent_proc",
                    {"device": self.id, "pid": innocent_pid, "program": prog},
                )
            _save_shared_procs(shared)
            if overrides.get("wedge_device_on_hang_spawn"):
                self._wedged = True
            _log_event(
                "device_spawn_created_then_hung",
                {
                    "device": self.id,
                    "pid": pid,
                    "program": prog,
                    "has_token": bool(spawn_env.get("OMS_FRIDA_SPAWN_TOKEN")),
                },
            )
            time.sleep(float(overrides["hang_spawn_after_create_ms"]) / 1000.0)
            return pid

        if overrides.get("delay_spawn_ms"):
            _log_event("device_spawn_blocking", {"device": self.id})
            time.sleep(float(overrides["delay_spawn_ms"]) / 1000.0)
        self._next_spawn_pid += 1
        pid = self._next_spawn_pid
        started = None if overrides.get("omit_spawn_started") else f"2026-12-28T09:40:{pid % 60:02d}Z"
        extra = {"argv": argv}
        if not overrides.get("omit_spawn_token_telemetry"):
            extra["env"] = dict(spawn_env)
        self._spawned_procs[pid] = _FakeProc(pid, prog, prog, started, 1000, extra_params=extra)
        shared = _load_shared_procs()
        shared[str(pid)] = {
            "name": prog,
            "path": prog,
            "started": started,
            "uid": 1000,
            "argv": argv,
            "env": None if overrides.get("omit_spawn_token_telemetry") else dict(spawn_env),
        }
        _save_shared_procs(shared)
        _log_event("device_spawn", {"device": self.id, "pid": pid, "program": prog})
        return pid

    def resume(self, pid):
        _log_event("device_resume", {"device": self.id, "pid": pid})

    def kill(self, pid):
        overrides = _load_overrides()
        if overrides.get("fail_kill"):
            _log_event("device_kill_failed", {"device": self.id, "pid": pid})
            raise RuntimeError(f"injected kill failure for pid {pid}")
        if overrides.get("delay_kill_ms"):
            _log_event("device_kill_started", {"device": self.id, "pid": pid})
            time.sleep(float(overrides["delay_kill_ms"]) / 1000.0)
        self._spawned_procs.pop(int(pid), None)
        shared = _load_shared_procs()
        if str(int(pid)) in shared:
            shared.pop(str(int(pid)), None)
            _save_shared_procs(shared)
        _log_event("device_kill", {"device": self.id, "pid": pid})
        if overrides.get("delay_kill_ms"):
            _log_event("device_kill_completed", {"device": self.id, "pid": pid})


_DEVICES = {
    "local": _FakeDevice("local", "Hermetic Local", "local"),
    "usb": _FakeDevice("usb", "Hermetic USB", "usb"),
    "remote": _FakeDevice("remote", "Hermetic Remote", "remote"),
    "127.0.0.1:27042": _FakeDevice("127.0.0.1:27042", "Hermetic TCP", "remote"),
}


def enumerate_devices():
    overrides = _load_overrides()
    if overrides.get("delay_devices_ms"):
        _log_event("enumerate_devices_blocking", {})
        time.sleep(float(overrides["delay_devices_ms"]) / 1000.0)
    return list(_DEVICES.values())


def get_local_device():
    return _DEVICES["local"]


def get_usb_device(timeout=5):
    return _DEVICES["usb"]


def get_remote_device():
    return _DEVICES["remote"]


def get_device(device_id, timeout=5):
    if device_id in _DEVICES:
        return _DEVICES[device_id]
    return _FakeDevice(device_id, f"Device {device_id}", "remote")
"#;

fn find_python3() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &["python.exe", "python3.exe"]
    } else {
        &["python3", "python"]
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in candidates {
            let full = dir.join(name);
            if full.is_file()
                && std::process::Command::new(&full)
                    .args([
                        "-c",
                        "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)",
                    ])
                    .output()
                    .is_ok_and(|out| out.status.success())
            {
                return Some(full);
            }
        }
    }
    None
}

fn setup_hermetic_site(workspace: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let site_dir = workspace.join("hermetic_site");
    let pkg_dir = site_dir.join("frida");
    let dist_info = site_dir.join("frida-17.17.0.dist-info");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::create_dir_all(&dist_info).unwrap();
    fs::write(pkg_dir.join("__init__.py"), HERMETIC_FAKE_FRIDA_PY).unwrap();
    fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: frida\nVersion: 17.17.0\n",
    )
    .unwrap();
    let state_file = workspace.join("fake_state.json");
    let log_file = workspace.join("fake_events.jsonl");
    let procs_file = workspace.join("fake_procs.json");
    fs::write(&state_file, "{}").unwrap();
    fs::write(&procs_file, "{}").unwrap();
    (site_dir, state_file, log_file)
}

fn read_event_log(log_file: &Path) -> Vec<Value> {
    let Ok(content) = fs::read_to_string(log_file) else {
        return Vec::new();
    };
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect()
}

fn build_hermetic_worker_config(
    workspace: &Path,
    python: &Path,
    site_dir: &Path,
    state_file: &Path,
    log_file: &Path,
    frida_version: &str,
    execution_mode: FridaExecutionMode,
) -> StdioWorkerConfig {
    let mut env = default_sanitized_frida_env(workspace);
    env.push((
        "PYTHONPATH".to_owned(),
        site_dir.to_string_lossy().into_owned(),
    ));
    env.push(("FAKE_FRIDA_VERSION".to_owned(), frida_version.to_owned()));
    env.push((
        "FAKE_FRIDA_STATE_FILE".to_owned(),
        state_file.to_string_lossy().into_owned(),
    ));
    env.push((
        "FAKE_FRIDA_LOG_FILE".to_owned(),
        log_file.to_string_lossy().into_owned(),
    ));
    env.push((
        "FAKE_FRIDA_PROCS_FILE".to_owned(),
        workspace
            .join("fake_procs.json")
            .to_string_lossy()
            .into_owned(),
    ));
    let mut cfg = StdioWorkerConfig::minimal(
        workspace.to_path_buf(),
        "oms/tool-re-frida-real-worker-test",
        env,
        64 * 1024,
    );
    cfg.python_executable = Some(python.to_path_buf());
    cfg.execution_mode = execution_mode;
    cfg
}

#[tokio::test]
async fn real_python_worker_startup_protocol_and_version_validation_under_confined_transport() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    // 1. Positive real-worker startup under CleanEnvProcess (and OsConfined on Linux when supported).
    let cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    let transport = ConfinedStdioWorkerTransport::new(cfg);
    let ready = transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(ready.protocol, 1);
    assert_eq!(ready.frida_version, "17.17.0");
    assert_ne!(ready.python, "");
    assert!(transport.live_state().running);
    assert!(transport.live_state().generation >= 1);

    let devices = transport
        .request(
            "devices",
            json!({}),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert!(devices.to_string().contains("Hermetic Local"));

    // Local worker (`allow_network = false`) MUST reject remote devices inside worker.py!
    let remote_err = transport
        .request(
            "processes",
            json!({ "device": "127.0.0.1:27042" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        remote_err
            .to_string()
            .contains("network access is disabled"),
        "local worker must reject remote device, got {remote_err:?}"
    );
    transport.shutdown(Duration::from_secs(5)).await.unwrap();
    assert!(!transport.live_state().running);

    // 2. Every non-pinned Frida version (<17, other 17.x, >=18, suffixed) MUST fail closed
    //    during handshake with WorkerProtocol!
    assert_eq!(worker_requirements_txt().trim(), FRIDA_PINNED_DEPENDENCY);
    for unpinned in [
        "16.5.9",
        "17.0.0",
        "17.16.9",
        "17.17.1",
        "17.18.0",
        "17.32.2",
        "18.0.0",
        "17.17.0-dev",
    ] {
        let bad_cfg = build_hermetic_worker_config(
            temp.path(),
            &python,
            &site_dir,
            &state_file,
            &log_file,
            unpinned,
            FridaExecutionMode::CleanEnvProcess,
        );
        let bad_transport = ConfinedStdioWorkerTransport::new(bad_cfg);
        let ver_err = bad_transport
            .ensure_started(Duration::from_secs(10), &CancelSignal::never())
            .await
            .unwrap_err();
        assert!(
            matches!(ver_err, FridaError::WorkerProtocol(_)),
            "unpinned Frida `{unpinned}` must fail handshake validation, got {ver_err:?}"
        );
        assert!(!bad_transport.live_state().running);
    }

    // 2b. Direct worker invocation skipping `ping` MUST ALSO fail closed inside worker.py!
    let worker_ver_script = temp.path().join("worker_pin_direct.py");
    fs::write(&worker_ver_script, oms_tool_re_frida::FRIDA_WORKER_SCRIPT).unwrap();
    let mut direct_child = tokio::process::Command::new(&python)
        .args(["-u", "--", &worker_ver_script.to_string_lossy()])
        .env_clear()
        .envs(oms_confinement::system_variables())
        .env("PYTHONPATH", &site_dir)
        .env("FAKE_FRIDA_VERSION", "17.18.0")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut d_stdin = direct_child.stdin.take().unwrap();
    let d_stdout = direct_child.stdout.take().unwrap();
    let mut d_reader = tokio::io::BufReader::new(d_stdout);
    tokio::io::AsyncWriteExt::write_all(&mut d_stdin, b"{\"id\":\"d1\",\"op\":\"devices\"}\n")
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut d_stdin).await.unwrap();
    let mut d_reply = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut d_reader, &mut d_reply)
        .await
        .unwrap();
    assert!(
        d_reply.contains("\"ok\":false") && d_reply.contains("frida==17.17.0"),
        "direct worker op with non-pinned Frida must fail closed, got {d_reply}"
    );
    drop(d_stdin);
    let _ = tokio::time::timeout(Duration::from_secs(5), direct_child.wait()).await;

    // 3. On Linux hosts with Landlock + seccomp support, also validate REAL OsConfined startup!
    #[cfg(target_os = "linux")]
    if oms_confinement::probe_confinement_support().is_ok() {
        let mut confined_cfg = build_hermetic_worker_config(
            temp.path(),
            &python,
            &site_dir,
            &state_file,
            &log_file,
            "17.17.0",
            FridaExecutionMode::OsConfined,
        );
        // Disable log-file and shared-procs writes inside read-only OsConfined sandbox (RLIMIT_FSIZE=0).
        confined_cfg
            .allowed_env
            .retain(|(key, _)| key != "FAKE_FRIDA_LOG_FILE" && key != "FAKE_FRIDA_PROCS_FILE");
        let confined_transport = ConfinedStdioWorkerTransport::new(confined_cfg);
        let confined_ready = confined_transport
            .ensure_started(Duration::from_secs(10), &CancelSignal::never())
            .await
            .unwrap();
        assert_eq!(confined_ready.protocol, 1);
        assert_eq!(confined_ready.frida_version, "17.17.0");
        confined_transport
            .shutdown(Duration::from_secs(5))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn real_python_worker_eagerly_installs_agent_on_attach_and_forbids_lazy_js_on_read() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // 1. Attach MUST eagerly install `oms-agent` right during `attach` and report agentInstalled=true.
    let attached = transport
        .request(
            "attach",
            json!({
                "device": "local",
                "pid": 42420,
                "expectedIdentity": {
                    "pid": 42420,
                    "name": "target_app",
                    "executablePath": "/workspace/target_app",
                    "startTime": "2026-12-28T09:00:00Z",
                    "uid": 1000
                }
            }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(attached.get("agentInstalled"), Some(&json!(true)));
    let sid = attached
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let events_after_attach = read_event_log(&log_file);
    let create_count_after_attach = events_after_attach
        .iter()
        .filter(|entry| entry.get("event") == Some(&json!("create_script")))
        .count();
    assert_eq!(
        create_count_after_attach, 1,
        "oms-agent must be installed eagerly during attach"
    );

    // 2. Subsequent read-only `read` & `modules` MUST NOT call `create_script` again!
    let rd = transport
        .request(
            "read",
            json!({ "session": sid, "target": "0x1000", "size": 8 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(rd.get("size"), Some(&json!(8)));
    let _mods = transport
        .request(
            "modules",
            json!({ "session": sid }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();

    let events_after_reads = read_event_log(&log_file);
    let create_count_after_reads = events_after_reads
        .iter()
        .filter(|entry| entry.get("event") == Some(&json!("create_script")))
        .count();
    assert_eq!(
        create_count_after_reads, 1,
        "read actions must NEVER lazily inject scripts"
    );

    // 3. Spawn MUST also eagerly install `oms-agent`, and follow-up `read` triggers 0 scripts.
    let spawned = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/spawned_eager" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(spawned.get("agentInstalled"), Some(&json!(true)));
    let spawn_sid = spawned
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let _spawn_rd = transport
        .request(
            "read",
            json!({ "session": spawn_sid, "target": "0x1000", "size": 4 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let create_count_after_spawn_read = read_event_log(&log_file)
        .iter()
        .filter(|entry| entry.get("event") == Some(&json!("create_script")))
        .count();
    assert_eq!(
        create_count_after_spawn_read, 2,
        "spawn installs oms-agent eagerly once and read adds zero lazy injections"
    );

    transport.shutdown(Duration::from_secs(5)).await.unwrap();
}

#[tokio::test]
async fn real_python_worker_blocks_pid_reuse_and_cleans_suspended_spawns_on_every_exit_path() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // 1. Spawn suspended target #1, then mutate fake process table to simulate PID reuse.
    let spawn1 = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin1" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid1 = spawn1.get("id").and_then(Value::as_str).unwrap().to_owned();
    let pid1 = spawn1.get("pid").and_then(Value::as_u64).unwrap();

    fs::write(
        &state_file,
        json!({
            "processes": {
                pid1.to_string(): {
                    "name": "unrelated_daemon",
                    "path": "/usr/sbin/unrelated",
                    "started": "2026-12-28T11:59:59Z",
                    "uid": 1000
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let resume_err = transport
        .request(
            "resume",
            json!({ "session": sid1 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        resume_err.to_string().contains("PID reuse"),
        "expected PID reuse denial on resume, got {resume_err:?}"
    );
    let kill_err = transport
        .request(
            "kill",
            json!({ "session": sid1 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        kill_err.to_string().contains("PID reuse"),
        "expected PID reuse denial on kill, got {kill_err:?}"
    );

    // Confirm neither resume nor kill executed against reused pid1 while PID reuse was active!
    let reuse_events = read_event_log(&log_file);
    assert!(
        !reuse_events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(pid1))
        }),
        "reused pid1 must NEVER be killed when process identity changed"
    );
    assert!(
        !reuse_events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_resume"))
                && entry.pointer("/detail/pid") == Some(&json!(pid1))
        }),
        "reused pid1 must NEVER be resumed when process identity changed"
    );

    // Clear PID-reuse override before testing cleanup paths.
    fs::write(&state_file, "{}").unwrap();

    // 2. Spawn fails during agent load -> worker MUST detach AND kill the suspended PID!
    fs::write(&state_file, json!({ "fail_agent_load": true }).to_string()).unwrap();
    let fail_load = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_fail_load" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        fail_load
            .to_string()
            .contains("injected agent load failure")
    );
    fs::write(&state_file, "{}").unwrap();

    let events = read_event_log(&log_file);
    let failed_spawn_pid = events
        .iter()
        .rev()
        .find(|entry| {
            entry.get("event") == Some(&json!("device_spawn"))
                && entry.pointer("/detail/program") == Some(&json!("/workspace/bin_fail_load"))
        })
        .and_then(|entry| entry.pointer("/detail/pid").and_then(Value::as_u64))
        .unwrap();
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(failed_spawn_pid))
        }),
        "agent load failure during spawn must kill newly spawned suspended pid {failed_spawn_pid}"
    );

    // 3. Spawn fails during attach -> worker MUST kill the newly spawned suspended PID!
    fs::write(
        &state_file,
        json!({ "fail_next_spawn_attach": true }).to_string(),
    )
    .unwrap();
    let fail_attach = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_fail_attach" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(fail_attach.to_string().contains("injected attach failure"));
    fs::write(&state_file, "{}").unwrap();

    let events = read_event_log(&log_file);
    let failed_attach_pid = events
        .iter()
        .rev()
        .find(|entry| {
            entry.get("event") == Some(&json!("device_spawn"))
                && entry.pointer("/detail/program") == Some(&json!("/workspace/bin_fail_attach"))
        })
        .and_then(|entry| entry.pointer("/detail/pid").and_then(Value::as_u64))
        .unwrap();
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(failed_attach_pid))
        }),
        "attach failure during spawn must kill newly spawned suspended pid {failed_attach_pid}"
    );

    // 4. Spawn suspended target #2 -> `detach` MUST kill still-suspended spawn BEFORE `session.detach()`.
    let spawn2 = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_detach" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid2 = spawn2.get("id").and_then(Value::as_str).unwrap().to_owned();
    let pid2 = spawn2.get("pid").and_then(Value::as_u64).unwrap();
    transport
        .request(
            "detach",
            json!({ "session": sid2 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let events = read_event_log(&log_file);
    let kill2_idx = events
        .iter()
        .position(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(pid2))
        })
        .expect("detach must kill still-suspended spawned pid");
    let detach2_idx = events
        .iter()
        .position(|entry| {
            entry.get("event") == Some(&json!("session_detach"))
                && entry.pointer("/detail/pid") == Some(&json!(pid2))
        })
        .expect("detach must also detach the session");
    assert!(
        kill2_idx < detach2_idx,
        "suspended spawn must be killed BEFORE session.detach() fires on_detached (kill_idx={kill2_idx}, detach_idx={detach2_idx})"
    );

    // 4b. Spawn suspended target #2b, then simulate PID reuse BEFORE `detach`:
    //     `detach` MUST fail closed on PID reuse and NEVER call `device.kill(pid_reused)`!
    let spawn_reused = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_detach_reused" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid_reused = spawn_reused
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let pid_reused = spawn_reused.get("pid").and_then(Value::as_u64).unwrap();
    fs::write(
        &state_file,
        json!({
            "processes": {
                pid_reused.to_string(): {
                    "name": "reused_other_proc",
                    "path": "/usr/bin/reused_other_proc",
                    "started": "2026-12-28T12:00:00Z",
                    "uid": 999
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    transport
        .request(
            "detach",
            json!({ "session": sid_reused }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let events_after_reused_detach = read_event_log(&log_file);
    assert!(
        !events_after_reused_detach.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(pid_reused))
        }),
        "detach cleanup must NEVER kill a reused PID ({pid_reused})"
    );
    fs::write(&state_file, "{}").unwrap();

    // 4c. Process with NO stable identity anchor (`started: None`, no `pidfd`) must fail closed
    //     on `kill` AND `detach` (never falling through to bare numeric `device.kill(pid)`!).
    fs::write(
        &state_file,
        json!({ "omit_spawn_started": true }).to_string(),
    )
    .unwrap();
    let spawn_unanchored = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_no_anchor" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid_unanchored = spawn_unanchored
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let pid_unanchored = spawn_unanchored.get("pid").and_then(Value::as_u64).unwrap();
    let no_anchor_kill = transport
        .request(
            "kill",
            json!({ "session": sid_unanchored }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        no_anchor_kill
            .to_string()
            .contains("stable process identity is not pinned"),
        "unanchored kill must fail closed, got {no_anchor_kill:?}"
    );
    transport
        .request(
            "detach",
            json!({ "session": sid_unanchored }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let events_no_anchor = read_event_log(&log_file);
    assert!(
        !events_no_anchor.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(pid_unanchored))
        }),
        "detach cleanup must fail closed without calling numeric device.kill on unanchored pid {pid_unanchored}"
    );
    fs::write(&state_file, "{}").unwrap();

    // 4d. Spawn suspended target, then simulate UID change (PID reuse) BEFORE `kill` and `shutdown`:
    //     both `kill` AND `shutdown` cleanup MUST fail closed and NEVER kill pid_uid_changed!
    let spawn_uid_changed = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_uid_reused" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid_uid_changed = spawn_uid_changed
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let pid_uid_changed = spawn_uid_changed
        .get("pid")
        .and_then(Value::as_u64)
        .unwrap();
    fs::write(
        &state_file,
        json!({
            "processes": {
                pid_uid_changed.to_string(): {
                    "name": "/workspace/bin_uid_reused",
                    "path": "/workspace/bin_uid_reused",
                    "started": format!("2026-12-28T09:40:{:02}Z", pid_uid_changed % 60),
                    "uid": 2000
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let uid_mismatch_kill = transport
        .request(
            "kill",
            json!({ "session": sid_uid_changed }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(uid_mismatch_kill.to_string().contains("uid changed"));

    // 5. Spawn suspended target #3 -> `shutdown` MUST kill still-suspended spawn #3 while NOT
    //    killing PID-reused/uid-mismatched pid_uid_changed!
    let spawn3 = transport
        .request(
            "spawn",
            json!({ "device": "local", "program": "/workspace/bin_shutdown" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let pid3 = spawn3.get("pid").and_then(Value::as_u64).unwrap();
    transport.shutdown(Duration::from_secs(5)).await.unwrap();

    let events = read_event_log(&log_file);
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(pid3))
        }),
        "shutdown must kill still-suspended spawned pid {pid3}"
    );
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(pid_uid_changed))
        }),
        "shutdown cleanup must NEVER kill uid-mismatched reused pid {pid_uid_changed}"
    );
    // Confirm reused pid1 was never resumed at any point.
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_resume"))
                && entry.pointer("/detail/pid") == Some(&json!(pid1))
        }),
        "reused pid1 must NEVER be resumed"
    );

    // 6. Stdin EOF (unplanned host disconnect / retirement without `shutdown` RPC) MUST STILL
    //    clean up and kill still-suspended spawned processes via `Worker.serve()` `finally:`!
    fs::write(&state_file, "{}").unwrap();
    let eof_log = temp.path().join("eof_events.jsonl");
    let worker_script_path = temp.path().join("worker_eof.py");
    fs::write(&worker_script_path, oms_tool_re_frida::FRIDA_WORKER_SCRIPT).unwrap();
    let mut child = tokio::process::Command::new(&python)
        .args(["-u", "--", &worker_script_path.to_string_lossy()])
        .env_clear()
        .envs(oms_confinement::system_variables())
        .env("PYTHONPATH", &site_dir)
        .env("FAKE_FRIDA_VERSION", "17.17.0")
        .env("FAKE_FRIDA_STATE_FILE", &state_file)
        .env("FAKE_FRIDA_LOG_FILE", &eof_log)
        .env("PYTHONUNBUFFERED", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let mut child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut reader = tokio::io::BufReader::new(child_stdout);
    tokio::io::AsyncWriteExt::write_all(
        &mut child_stdin,
        b"{\"id\":\"r1\",\"op\":\"spawn\",\"device\":\"local\",\"program\":\"/workspace/bin_eof\"}\n",
    )
    .await
    .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut child_stdin)
        .await
        .unwrap();
    let mut saw_spawn_prepared = false;
    let mut saw_spawn_invoking = false;
    let mut saw_spawn_created = false;
    let mut eof_pid: Option<u64> = None;
    for _ in 0..8 {
        let mut reply_line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut reply_line)
            .await
            .unwrap();
        let frame_val: Value = serde_json::from_str(reply_line.trim()).unwrap();
        if frame_val.get("event") == Some(&json!("spawn_prepared")) {
            saw_spawn_prepared = true;
            assert_eq!(frame_val.get("requestId"), Some(&json!("r1")));
            tokio::io::AsyncWriteExt::write_all(
                &mut child_stdin,
                b"{\"id\":\"ack1\",\"op\":\"spawn_commit\",\"targetId\":\"r1\"}\n",
            )
            .await
            .unwrap();
            tokio::io::AsyncWriteExt::flush(&mut child_stdin)
                .await
                .unwrap();
            continue;
        }
        if frame_val.get("event") == Some(&json!("spawn_invoking")) {
            saw_spawn_invoking = true;
            continue;
        }
        if frame_val.get("event") == Some(&json!("spawn_created")) {
            saw_spawn_created = true;
            assert_eq!(frame_val.get("requestId"), Some(&json!("r1")));
            continue;
        }
        if frame_val.get("id") == Some(&json!("r1")) {
            eof_pid = frame_val.pointer("/result/pid").and_then(Value::as_u64);
            break;
        }
    }
    assert!(
        saw_spawn_prepared && saw_spawn_invoking && saw_spawn_created,
        "spawn must complete two-phase acknowledged handshake (prepared={saw_spawn_prepared}, invoking={saw_spawn_invoking}, created={saw_spawn_created})"
    );
    let eof_pid = eof_pid.expect("spawn must return numeric result.pid");
    // Drop stdin immediately (EOF without sending `shutdown`) and wait for worker exit.
    drop(child_stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());

    let eof_events = read_event_log(&eof_log);
    assert!(
        eof_events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(eof_pid))
        }),
        "stdin EOF without shutdown RPC must still kill still-suspended spawned pid {eof_pid}"
    );
}

#[tokio::test]
async fn real_python_worker_enforces_preallocation_frame_buffer_and_call_args_limits() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.max_frame_bytes = 4096;
    cfg.max_buffered_messages = 100;
    cfg.max_buffered_event_bytes = 2048;
    cfg.max_write_bytes = 4;
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());

    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // 1. Pinned remote worker allows its pinned origin and refuses other remote hosts AND local.
    let ok_remote = transport
        .request(
            "processes",
            json!({ "device": "127.0.0.1:27042" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await;
    assert!(ok_remote.is_ok());

    for forbidden_dev in ["169.254.169.254:27042", "local", "usb"] {
        let bad_dev = transport
            .request(
                "processes",
                json!({ "device": forbidden_dev }),
                Duration::from_secs(5),
                &CancelSignal::never(),
            )
            .await
            .unwrap_err();
        assert!(
            bad_dev.to_string().contains("pinned to"),
            "remote-pinned worker must refuse `{forbidden_dev}`, got {bad_dev:?}"
        );
    }

    let attached = transport
        .request(
            "attach",
            json!({ "device": "127.0.0.1:27042", "pid": 42420 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid = attached
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // 2. Worker-side pre-allocation eval result cap: oversized string, list, deep object, and
    //    raw bytes all fail BEFORE JSON serialization, AND oversized non-eval frame still trips
    //    the NDJSON outbound frame cap.
    for huge_expr in [
        "__HUGE_OUTBOUND__",
        "__HUGE_LIST__",
        "__DEEP_OBJ__",
        "__HUGE_BYTES__",
        "__CONTROL_CHAR_AMPLIFY__",
        "__BYTES_AMPLIFY__",
    ] {
        let eval_cap_err = transport
            .request(
                "eval",
                json!({ "session": sid, "source": huge_expr }),
                Duration::from_secs(5),
                &CancelSignal::never(),
            )
            .await
            .unwrap_err();
        let msg = eval_cap_err.to_string();
        assert!(
            msg.contains("byte cap")
                || msg.contains("depth exceeded")
                || msg.contains("node count"),
            "eval `{huge_expr}` must fail pre-allocation result cap, got {eval_cap_err:?}"
        );
    }

    // Verify `op_eval` forwarded the bounded `max_bytes` into `agent.exports_sync.evaluate`.
    let ok_eval = transport
        .request(
            "eval",
            json!({ "session": sid, "source": "1 + 1" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let forwarded_cap = ok_eval.get("maxBytes").and_then(Value::as_u64).unwrap();
    assert!(
        forwarded_cap <= 3584,
        "op_eval must forward cap bounded by max_frame_bytes - 512, got {forwarded_cap}"
    );

    // Outbound NDJSON frame cap on a large non-eval response (`modules`).
    fs::write(
        &state_file,
        json!({ "huge_modules_frame": true }).to_string(),
    )
    .unwrap();
    let frame_cap_err = transport
        .request(
            "modules",
            json!({ "session": sid }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        frame_cap_err.to_string().contains("byte frame cap"),
        "expected outbound NDJSON frame cap error on huge modules, got {frame_cap_err:?}"
    );
    fs::write(&state_file, "{}").unwrap();

    // 3. Worker-side byte-bounded message ring buffer evicts old messages even below count cap (100).
    let _ = transport
        .request(
            "eval",
            json!({ "session": sid, "source": "__SPAM_MESSAGES__" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let drained = transport
        .request(
            "messages",
            json!({ "session": sid, "limit": 100 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let dropped = drained.get("dropped").and_then(Value::as_u64).unwrap_or(0);
    let returned = drained.get("returned").and_then(Value::as_u64).unwrap_or(0);
    assert!(
        dropped > 0 && returned < 20,
        "byte-bounded worker ring buffer must evict oldest records (dropped={dropped}, returned={returned})"
    );

    // 4. Worker-side `op_load` wraps user script with JS pre-allocation RPC result bounder AND
    //    `op_call` enforces both `args` cap BEFORE invocation and result cap BEFORE JSON encoding.
    let loaded = transport
        .request(
            "load",
            json!({ "session": sid, "source": "rpc.exports = { echo() {}, huge_rpc() {}, huge_rpc_list() {} };" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let script_id = loaded.get("id").and_then(Value::as_str).unwrap().to_owned();
    let load_events = read_event_log(&log_file);
    assert!(
        load_events.iter().any(|entry| {
            entry.get("event") == Some(&json!("create_script"))
                && entry.pointer("/detail/name") != Some(&json!("oms-agent"))
                && entry.pointer("/detail/has_rpc_bounder") == Some(&json!(true))
        }),
        "op_load must wrap user script with JS pre-allocation RPC bounder before create_script"
    );
    for huge_method in ["huge_rpc", "huge_rpc_list"] {
        let rpc_cap_err = transport
            .request(
                "call",
                json!({ "script": script_id, "method": huge_method, "args": [] }),
                Duration::from_secs(5),
                &CancelSignal::never(),
            )
            .await
            .unwrap_err();
        assert!(
            rpc_cap_err.to_string().contains("byte cap")
                || rpc_cap_err.to_string().contains("node count"),
            "op_call `{huge_method}` must fail pre-allocation result cap, got {rpc_cap_err:?}"
        );
    }
    let too_many_args: Vec<Value> = (0..40_u32).map(|num| json!(num)).collect();
    let call_err = transport
        .request(
            "call",
            json!({ "script": script_id, "method": "echo", "args": too_many_args }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(call_err.to_string().contains("exceeds cap"));
    let events = read_event_log(&log_file);
    assert!(
        !events
            .iter()
            .any(|entry| entry.get("event") == Some(&json!("rpc_call_echo"))),
        "worker op_call must reject oversized args BEFORE invoking target RPC export"
    );

    // 4b. Worker-side `op_write` enforces exact decoded hex byte cap (unspaced 5 bytes > 4 byte cap).
    let write_cap_err = transport
        .request(
            "write",
            json!({ "session": sid, "target": "0x1000", "data": "9090909090" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        write_cap_err.to_string().contains("4 byte cap"),
        "unspaced hex exceeding max_write_bytes must fail closed, got {write_cap_err:?}"
    );
    let events_write = read_event_log(&log_file);
    assert!(
        !events_write
            .iter()
            .any(|entry| entry.get("event") == Some(&json!("agent_write"))),
        "oversized op_write must fail before calling agent write"
    );

    // 5. Host outbound NDJSON encoder rejects oversized outbound request BEFORE writing to worker.
    let oversized_src = "A".repeat(8192);
    let out_err = transport
        .request(
            "eval",
            json!({ "session": sid, "source": oversized_src }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(matches!(out_err, FridaError::LimitExceeded(_)));

    transport.shutdown(Duration::from_secs(5)).await.unwrap();

    // 6. Worker-side `_read_bounded_stdin_line` rejects oversized raw inbound NDJSON line BEFORE
    //    `json.loads` and continues handling subsequent valid requests cleanly.
    let worker_path = temp.path().join("worker_inbound_cap.py");
    fs::write(&worker_path, oms_tool_re_frida::FRIDA_WORKER_SCRIPT).unwrap();
    let mut child = tokio::process::Command::new(&python)
        .args(["-u", "--", &worker_path.to_string_lossy()])
        .env_clear()
        .envs(oms_confinement::system_variables())
        .env("PYTHONPATH", &site_dir)
        .env("FAKE_FRIDA_VERSION", "17.17.0")
        .env("OMS_FRIDA_MAX_FRAME_BYTES", "2048")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = tokio::io::BufReader::new(stdout);

    let giant_line = format!(
        "{{\"id\":\"big\",\"op\":\"ping\",\"pad\":\"{}\"}}\n",
        "X".repeat(4096)
    );
    tokio::io::AsyncWriteExt::write_all(&mut stdin, giant_line.as_bytes())
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stdin, b"{\"id\":\"ok1\",\"op\":\"ping\"}\n")
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut stdin).await.unwrap();

    let mut line1 = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line1)
        .await
        .unwrap();
    assert!(
        line1.contains("inbound request frame exceeded 2048 byte cap"),
        "expected inbound frame cap rejection, got {line1}"
    );
    let mut line2 = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line2)
        .await
        .unwrap();
    assert!(
        line2.contains("\"id\":\"ok1\"") && line2.contains("\"ok\":true"),
        "worker must remain healthy after rejecting oversized inbound frame, got {line2}"
    );
    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
}

#[tokio::test]
async fn real_multi_worker_local_and_remote_sessions_isolate_ids_ownership_snapshots_and_stop() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut env = default_sanitized_frida_env(temp.path());
    env.push((
        "PYTHONPATH".to_owned(),
        site_dir.to_string_lossy().into_owned(),
    ));
    env.push(("FAKE_FRIDA_VERSION".to_owned(), "17.17.0".to_owned()));
    env.push((
        "FAKE_FRIDA_STATE_FILE".to_owned(),
        state_file.to_string_lossy().into_owned(),
    ));
    env.push((
        "FAKE_FRIDA_LOG_FILE".to_owned(),
        log_file.to_string_lossy().into_owned(),
    ));
    env.push((
        "FAKE_FRIDA_PROCS_FILE".to_owned(),
        temp.path()
            .join("fake_procs.json")
            .to_string_lossy()
            .into_owned(),
    ));

    let remote_dev = "127.0.0.1:27042";
    let remote_origin = "tcp://127.0.0.1:27042";
    let config = FridaToolConfig::new(temp.path())
        .with_python_executable(&python)
        .with_execution_mode(FridaExecutionMode::CleanEnvProcess)
        .with_allowed_env(env)
        .with_attach_target(
            FridaAttachTargetRule::new("local_target")
                .with_device("local")
                .with_process_name("target_app")
                .with_executable_path("/workspace/target_app")
                .with_uid(1000),
        )
        .with_attach_target(
            FridaAttachTargetRule::new("remote_target")
                .with_device(remote_dev)
                .with_process_name("target_app")
                .with_executable_path("/workspace/target_app")
                .with_uid(1000),
        );
    let tool = FridaTool::new(config);

    let session_a = SessionId::new(101);
    let session_b = SessionId::new(202);
    let make_inv = |owner: SessionId, args: Value, grants: Vec<CapabilitySpec>| ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: FRIDA_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: owner,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: grants,
    };
    let make_ctx = || ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("multi-worker real test")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };

    let local_grants = vec![
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        },
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                ResourceHandleId::new(FRIDA_WORKER_HANDLE).unwrap(),
                ResourceHandleId::new(FRIDA_EXEC_HANDLE).unwrap(),
                frida_attach_handle("local_target").unwrap(),
            ],
            allow_network: false,
        },
    ];
    let remote_grants = vec![
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        },
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                ResourceHandleId::new(FRIDA_WORKER_HANDLE).unwrap(),
                ResourceHandleId::new(FRIDA_EXEC_HANDLE).unwrap(),
                frida_attach_handle("remote_target").unwrap(),
            ],
            allow_network: false,
        },
        CapabilitySpec::NetworkConnect {
            origin: remote_origin.to_owned(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        },
    ];

    // 1. Session A attaches on `local_transport`, Session B attaches on `remote_transports`.
    let attach_a = tool
        .execute(
            make_inv(
                session_a,
                json!({ "action": "attach", "device": "local", "pid": 42420 }),
                local_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    let sid_a = attach_a
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let attach_b = tool
        .execute(
            make_inv(
                session_b,
                json!({ "action": "attach", "device": remote_dev, "pid": 42420 }),
                remote_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    let sid_b = attach_b
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // Globally unique generation-prefixed IDs MUST NEVER collide across workers!
    assert_ne!(
        sid_a, sid_b,
        "local and remote workers must emit globally unique session IDs"
    );
    assert!(sid_a.starts_with("session-g"), "got {sid_a}");
    assert!(sid_b.starts_with("session-g"), "got {sid_b}");

    // Load scripts in both sessions and verify unique script IDs.
    let load_a = tool
        .execute(
            make_inv(
                session_a,
                json!({ "action": "load", "session": sid_a, "source": "send('a');" }),
                local_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    let script_a = load_a
        .details_json
        .get("script")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let load_b = tool
        .execute(
            make_inv(
                session_b,
                json!({ "action": "load", "session": sid_b, "source": "send('b');" }),
                remote_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    let script_b = load_b
        .details_json
        .get("script")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    assert_ne!(script_a, script_b);

    // 2. Per-scope `sessions` snapshot isolation: neither owner sees the other's session or script.
    let local_snap = tool
        .execute(
            make_inv(
                session_a,
                json!({ "action": "sessions" }),
                local_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    let local_snapshot_text = local_snap.details_json.to_string();
    assert!(local_snapshot_text.contains(&sid_a));
    assert!(local_snapshot_text.contains(&script_a));
    assert!(!local_snapshot_text.contains(&sid_b));
    assert!(!local_snapshot_text.contains(&script_b));

    let remote_snap = tool
        .execute(
            make_inv(
                session_b,
                json!({ "action": "sessions" }),
                remote_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    let remote_snapshot_text = remote_snap.details_json.to_string();
    assert!(remote_snapshot_text.contains(&sid_b));
    assert!(remote_snapshot_text.contains(&script_b));
    assert!(!remote_snapshot_text.contains(&sid_a));
    assert!(!remote_snapshot_text.contains(&script_a));

    // 3. Session B's `stop` MUST fail closed (`ForeignOwnerConflict`) because Session A's local
    //    session is still active — never destroying Session A's local worker!
    let stop_b = tool
        .execute(
            make_inv(
                session_b,
                json!({ "action": "stop" }),
                remote_grants.clone(),
            ),
            make_ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(stop_b, SdkError::CapabilityDenied(_)));

    // 4. Session A's local session remains alive and readable!
    let read_a = tool
        .execute(
            make_inv(
                session_a,
                json!({ "action": "read", "session": sid_a, "target": "0x1000", "size": 4 }),
                local_grants,
            ),
            make_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(read_a.details_json.pointer("/read/size"), Some(&json!(4)));

    tool.shutdown_all().await.unwrap();
}

async fn wait_for_log_event(log_file: &Path, event_name: &str, timeout: Duration) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(found) = read_event_log(log_file)
            .into_iter()
            .find(|entry| entry.get("event") == Some(&json!(event_name)))
        {
            return found;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for hermetic event `{event_name}`"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn real_python_worker_timeout_during_blocking_device_spawn_cleans_up_remote_suspended_pid() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(3);

    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // Inject blocking `device.spawn` (600ms) on a REMOTE device while host times out at 250ms.
    // The host MUST send out-of-band `cancel` with cleanup grace instead of SIGKILLing the worker,
    // so when `device.spawn` finishes returning the PID, the worker immediately kills it without
    // calling `device.attach`.
    fs::write(&state_file, json!({ "delay_spawn_ms": 600 }).to_string()).unwrap();

    let err = transport
        .request(
            "spawn",
            json!({ "device": "127.0.0.1:27042", "program": "/remote/app_slow_spawn" }),
            Duration::from_millis(250),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FridaError::TimedOut(_)),
        "expected TimedOut, got {err:?}"
    );
    assert!(!transport.live_state().running);

    let events = read_event_log(&log_file);
    let spawned_pid = events
        .iter()
        .find(|entry| {
            entry.get("event") == Some(&json!("device_spawn"))
                && entry.pointer("/detail/device") == Some(&json!("127.0.0.1:27042"))
        })
        .and_then(|entry| entry.pointer("/detail/pid").and_then(Value::as_u64))
        .expect("slow device.spawn must complete within cancel grace and record its pid");
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/device") == Some(&json!("127.0.0.1:27042"))
                && entry.pointer("/detail/pid") == Some(&json!(spawned_pid))
        }),
        "timed-out slow remote spawn pid {spawned_pid} must be killed before worker exit"
    );
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_attach"))
                && entry.pointer("/detail/pid") == Some(&json!(spawned_pid))
        }),
        "cancelled spawn must skip device.attach after killing suspended pid {spawned_pid}"
    );
}

#[tokio::test]
async fn real_python_worker_cancel_during_blocking_attach_kills_remote_suspended_pid_before_exit() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(2);

    let transport = Arc::new(ConfinedStdioWorkerTransport::new(cfg));
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // `device.spawn` succeeds immediately and emits `spawn_created`; `device.attach` blocks 10s.
    fs::write(&state_file, json!({ "block_attach_ms": 10000 }).to_string()).unwrap();

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let transport_clone = Arc::clone(&transport);
    let spawn_task = tokio::spawn(async move {
        transport_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_block_attach" }),
                Duration::from_secs(15),
                &cancel_rx,
            )
            .await
    });

    // Wait deterministically until worker is inside the blocking `device.attach` call, then cancel!
    let attach_evt =
        wait_for_log_event(&log_file, "device_attach_blocking", Duration::from_secs(5)).await;
    let spawned_pid = attach_evt
        .pointer("/detail/pid")
        .and_then(Value::as_u64)
        .unwrap();
    let _ = cancel_tx.send(true);

    let err = spawn_task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, FridaError::Cancelled(_)),
        "expected Cancelled, got {err:?}"
    );
    assert!(!transport.live_state().running);

    let events = read_event_log(&log_file);
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/device") == Some(&json!("127.0.0.1:27042"))
                && entry.pointer("/detail/pid") == Some(&json!(spawned_pid))
        }),
        "out-of-band cancel must kill remote suspended pid {spawned_pid} while device.attach is blocked"
    );
}

#[tokio::test]
async fn real_python_worker_timeout_during_blocking_agent_load_kills_remote_suspended_pid() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(2);

    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // `device.spawn` and `device.attach` succeed, then `oms-agent` `script.load` blocks 10s.
    fs::write(
        &state_file,
        json!({ "block_agent_load_ms": 10000 }).to_string(),
    )
    .unwrap();

    let err = transport
        .request(
            "spawn",
            json!({ "device": "127.0.0.1:27042", "program": "/remote/app_block_agent" }),
            Duration::from_millis(300),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FridaError::TimedOut(_)),
        "expected TimedOut during blocked agent load, got {err:?}"
    );
    assert!(!transport.live_state().running);

    let events = read_event_log(&log_file);
    let spawned_pid = events
        .iter()
        .find(|entry| entry.get("event") == Some(&json!("device_spawn")))
        .and_then(|entry| entry.pointer("/detail/pid").and_then(Value::as_u64))
        .unwrap();
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/device") == Some(&json!("127.0.0.1:27042"))
                && entry.pointer("/detail/pid") == Some(&json!(spawned_pid))
        }),
        "timeout during blocked agent load must kill remote suspended pid {spawned_pid}"
    );
}

#[tokio::test]
async fn real_python_worker_orphan_spawn_recovery_cleans_suspended_pid_after_worker_crash() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(3);

    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // Worker emits `spawn_created` and then crashes (`os._exit(1)`) inside `device.attach`.
    // Because the host recorded `(device, pid, processIdentity)` from `spawn_created`, it spawns
    // a fresh recovery worker and issues verified `cleanup_spawn` to kill the orphaned remote PID!
    fs::write(&state_file, json!({ "crash_on_attach": true }).to_string()).unwrap();

    let err = transport
        .request(
            "spawn",
            json!({ "device": "127.0.0.1:27042", "program": "/remote/app_crash_attach" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FridaError::TransportClosed(_)),
        "expected TransportClosed on worker crash, got {err:?}"
    );

    let events = read_event_log(&log_file);
    let spawned_pid = events
        .iter()
        .find(|entry| entry.get("event") == Some(&json!("device_spawn")))
        .and_then(|entry| entry.pointer("/detail/pid").and_then(Value::as_u64))
        .unwrap();
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/device") == Some(&json!("127.0.0.1:27042"))
                && entry.pointer("/detail/pid") == Some(&json!(spawned_pid))
        }),
        "orphan recovery via spawn_created handshake must kill remote suspended pid {spawned_pid}"
    );
}

#[tokio::test]
async fn real_python_worker_orphan_recovery_refuses_reused_pid_including_linux_pidfd() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    // 1. Remote crash + PID reuse BEFORE orphan recovery: `cleanup_spawn` MUST fail closed,
    //    NEVER call `device.kill(pid)`, and host MUST report unconfirmed suspended spawn pid!
    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(3);

    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();
    fs::write(
        &state_file,
        json!({ "crash_on_attach": true, "reuse_pid_on_crash": true }).to_string(),
    )
    .unwrap();

    let err = transport
        .request(
            "spawn",
            json!({ "device": "127.0.0.1:27042", "program": "/remote/app_reuse_crash" }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    let events = read_event_log(&log_file);
    let spawned_pid = events
        .iter()
        .find(|entry| entry.get("event") == Some(&json!("device_spawn")))
        .and_then(|entry| entry.pointer("/detail/pid").and_then(Value::as_u64))
        .unwrap();
    assert!(
        err.to_string()
            .contains(&format!("unconfirmed suspended spawn pid {spawned_pid}")),
        "failed orphan recovery must surface unconfirmed pid {spawned_pid}, got {err:?}"
    );
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(spawned_pid))
        }),
        "orphan recovery must NEVER kill a reused PID ({spawned_pid})"
    );

    // 2. Local `cleanup_spawn` against a REAL live local child process (so Linux `os.pidfd_open`
    //    succeeds!) with a mismatched `expectedIdentity` MUST verify identity BEFORE `pidfd_send_signal`,
    //    reject with PID reuse, and leave the innocent live child process untouched on Linux, macOS,
    //    and Windows!
    let mut innocent_child = tokio::process::Command::new(&python)
        .args(["-c", "import time; time.sleep(30)"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let innocent_pid = innocent_child.id().unwrap();
    // Seed `state_file` so `enumerate_processes` observes the mismatched live process on macOS
    // and Windows (where `/proc` does not exist) while Linux also opens a real `pidfd`.
    fs::write(
        &state_file,
        json!({
            "processes": {
                innocent_pid.to_string(): {
                    "name": "python3",
                    "path": "/usr/bin/python3",
                    "started": "2026-12-28T13:00:00Z",
                    "uid": 1000
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let local_cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    let local_transport = ConfinedStdioWorkerTransport::new(local_cfg);
    local_transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();
    let local_err = local_transport
        .request(
            "cleanup_spawn",
            json!({
                "device": "local",
                "pid": innocent_pid,
                "expectedIdentity": {
                    "pid": innocent_pid,
                    "name": "completely_different_program",
                    "executablePath": "/workspace/not_python",
                    "startTime": "linux-ticks:1",
                    "uid": 1000
                }
            }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        local_err.to_string().contains("PID reuse"),
        "local cleanup_spawn with mismatched identity must fail closed before pidfd SIGKILL, got {local_err:?}"
    );
    assert!(
        innocent_child.try_wait().unwrap().is_none(),
        "innocent live local process pid {innocent_pid} must NEVER be killed via pidfd on identity mismatch"
    );

    let _ = innocent_child.kill().await;
    let _ = innocent_child.wait().await;
    local_transport
        .shutdown(Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn real_python_worker_failed_kill_never_emits_false_spawn_cleaned_and_shutdown_waits_for_slow_kill()
 {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    // 1. When `device.kill` fails during out-of-band cancel, worker MUST NOT emit false
    //    `spawn_cleaned` or list the PID in `cleanedPids`, so host surfaces unconfirmed pid!
    let mut fail_cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    fail_cfg.allow_network = true;
    fail_cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    fail_cfg.shutdown_timeout = Duration::from_secs(2);

    let fail_transport = Arc::new(ConfinedStdioWorkerTransport::new(fail_cfg));
    fail_transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();
    fs::write(
        &state_file,
        json!({ "block_attach_ms": 10000, "fail_kill": true }).to_string(),
    )
    .unwrap();

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let fail_clone = Arc::clone(&fail_transport);
    let cancel_task = tokio::spawn(async move {
        fail_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_fail_kill" }),
                Duration::from_secs(15),
                &cancel_rx,
            )
            .await
    });
    let attach_evt =
        wait_for_log_event(&log_file, "device_attach_blocking", Duration::from_secs(5)).await;
    let failed_pid = attach_evt
        .pointer("/detail/pid")
        .and_then(Value::as_u64)
        .unwrap();
    let _ = cancel_tx.send(true);

    let fail_err = cancel_task.await.unwrap().unwrap_err();
    assert!(
        matches!(fail_err, FridaError::Cancelled(_))
            && fail_err
                .to_string()
                .contains(&format!("unconfirmed suspended spawn pid {failed_pid}")),
        "failed kill must NOT emit false spawn_cleaned and must annotate unconfirmed pid {failed_pid}, got {fail_err:?}"
    );

    // 2. When `op_spawn` wins cleanup and runs a slow `device.kill(pid)`, `op_cancel`/`op_shutdown`
    //    MUST wait on `cleanup_done` until `device.kill` completes instead of exiting mid-kill!
    let log_file_2 = temp.path().join("slow_kill_events.jsonl");
    let mut slow_cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file_2,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    slow_cfg.allow_network = true;
    slow_cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    slow_cfg.shutdown_timeout = Duration::from_secs(3);

    let slow_transport = Arc::new(ConfinedStdioWorkerTransport::new(slow_cfg));
    slow_transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();
    fs::write(
        &state_file,
        json!({ "delay_spawn_ms": 250, "delay_kill_ms": 250 }).to_string(),
    )
    .unwrap();

    let (slow_cancel_tx, slow_cancel_rx) = CancelSignal::channel();
    let slow_clone = Arc::clone(&slow_transport);
    let slow_task = tokio::spawn(async move {
        slow_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_slow_kill" }),
                Duration::from_secs(15),
                &slow_cancel_rx,
            )
            .await
    });
    // Wait deterministically until worker has entered blocking `device.spawn`, then cancel so
    // `op_spawn` is guaranteed to return its PID and run the slow `device.kill` under `cleanup_done`.
    wait_for_log_event(&log_file_2, "device_spawn_blocking", Duration::from_secs(5)).await;
    let _ = slow_cancel_tx.send(true);

    let slow_err = slow_task.await.unwrap().unwrap_err();
    assert!(matches!(slow_err, FridaError::Cancelled(_)));

    let slow_events = read_event_log(&log_file_2);
    assert!(
        slow_events
            .iter()
            .any(|entry| entry.get("event") == Some(&json!("device_kill_completed"))),
        "shutdown/cancel must wait on cleanup_done until slow in-flight device.kill finishes: {slow_events:?}"
    );
}

fn find_working_js_runtime_for_e2e() -> (PathBuf, Vec<String>) {
    let mut candidates: Vec<(PathBuf, Vec<String>)> = Vec::new();
    let names: &[(&str, &[&str])] = if cfg!(windows) {
        &[
            ("node.exe", &[]),
            ("bun.exe", &[]),
            ("deno.exe", &["run", "--no-prompt"]),
            ("qjs.exe", &[]),
        ]
    } else {
        &[
            ("node", &[]),
            ("bun", &[]),
            ("deno", &["run", "--no-prompt"]),
            ("qjs", &[]),
        ]
    };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for (exe, prefix) in names {
                let full = dir.join(exe);
                if full.is_file() {
                    candidates.push((full, prefix.iter().map(|item| (*item).to_owned()).collect()));
                }
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        for (dir1, dir2, bin) in [(".local", "bin", "bun"), (".bun", "bin", "bun")] {
            let candidate = home_path.join(dir1).join(dir2).join(bin);
            if candidate.is_file() {
                candidates.push((candidate, Vec::new()));
            }
        }
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let win_bun = PathBuf::from(profile)
            .join(".bun")
            .join("bin")
            .join("bun.exe");
        if win_bun.is_file() {
            candidates.push((win_bun, Vec::new()));
        }
    }
    #[cfg(target_os = "macos")]
    for mac_path in [
        "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc",
        "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/jsc",
    ] {
        let mac_jsc = PathBuf::from(mac_path);
        if mac_jsc.is_file() {
            candidates.push((mac_jsc, Vec::new()));
        }
    }
    let temp = TempDir::new().unwrap();
    let probe = temp.path().join("probe_e2e.js");
    fs::write(
        &probe,
        "const __p = typeof print === 'function' && typeof console === 'undefined' ? print : console.log; __p('OK');",
    )
    .unwrap();
    for (prog, prefix) in candidates {
        let mut cmd = std::process::Command::new(&prog);
        for arg in &prefix {
            cmd.arg(arg);
        }
        cmd.arg(&probe);
        if let Ok(out) = cmd.output() {
            if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("OK") {
                return (prog, prefix);
            }
        }
    }
    panic!("no working JS runtime found for end-to-end real worker JS bounder test");
}

#[tokio::test]
async fn real_python_worker_acknowledged_spawn_aborts_before_device_spawn_on_precommit_cancel() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(2);

    let transport = Arc::new(ConfinedStdioWorkerTransport::new(cfg));
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // Delay inside pre-spawn baseline enumeration so cancel arrives BEFORE `spawn_commit`.
    // Worker MUST abort cleanly with `spawn_aborted` and NEVER call `device.spawn()`.
    fs::write(
        &state_file,
        json!({ "delay_before_prepare_ms": 1000 }).to_string(),
    )
    .unwrap();

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let transport_clone = Arc::clone(&transport);
    let spawn_task = tokio::spawn(async move {
        transport_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_precommit_cancel" }),
                Duration::from_secs(10),
                &cancel_rx,
            )
            .await
    });
    wait_for_log_event(&log_file, "device_prepare_blocking", Duration::from_secs(5)).await;
    let _ = cancel_tx.send(true);

    let err = spawn_task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, FridaError::Cancelled(_)),
        "expected Cancelled, got {err:?}"
    );
    assert!(
        !err.to_string().contains("unconfirmed"),
        "pre-commit abort must confirm zero process created without unconfirmed warning, got {err:?}"
    );

    let events = read_event_log(&log_file);
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_spawn"))
                || entry.get("event") == Some(&json!("device_spawn_created_then_hung"))
        }),
        "pre-commit cancellation must NEVER invoke device.spawn(): {events:?}"
    );
}

#[tokio::test]
async fn real_python_worker_remote_hung_device_spawn_never_returning_pid_is_identified_and_cleaned_by_token()
 {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    // 1. In-worker reconciliation when remote `device.spawn()` creates a suspended process,
    //    an innocent concurrent process with the SAME name/argv starts without our token,
    //    and `device.spawn()` then HANGS FOREVER (never returns PID!).
    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(3);

    let transport = Arc::new(ConfinedStdioWorkerTransport::new(cfg));
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    fs::write(
        &state_file,
        json!({
            "hang_spawn_after_create_ms": 60000,
            "spawn_concurrent_innocent": true
        })
        .to_string(),
    )
    .unwrap();

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let t_clone = Arc::clone(&transport);
    let task = tokio::spawn(async move {
        t_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_hung_never_returns" }),
                Duration::from_secs(15),
                &cancel_rx,
            )
            .await
    });

    let hung_evt = wait_for_log_event(
        &log_file,
        "device_spawn_created_then_hung",
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(hung_evt.pointer("/detail/has_token"), Some(&json!(true)));
    let leaked_pid = hung_evt
        .pointer("/detail/pid")
        .and_then(Value::as_u64)
        .unwrap();
    let innocent_evt = wait_for_log_event(
        &log_file,
        "innocent_concurrent_proc",
        Duration::from_secs(5),
    )
    .await;
    let innocent_pid = innocent_evt
        .pointer("/detail/pid")
        .and_then(Value::as_u64)
        .unwrap();
    assert_ne!(leaked_pid, innocent_pid);

    let _ = cancel_tx.send(true);
    let err = task.await.unwrap().unwrap_err();
    assert!(matches!(err, FridaError::Cancelled(_)));
    assert!(
        !err.to_string().contains("unconfirmed"),
        "token-reconciled hung spawn must confirm cleanup, got {err:?}"
    );

    let events = read_event_log(&log_file);
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(leaked_pid))
        }),
        "hung remote spawn pid {leaked_pid} must be identified by OMS_FRIDA_SPAWN_TOKEN and killed"
    );
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(innocent_pid))
        }),
        "innocent concurrent process pid {innocent_pid} with same name MUST NEVER be killed"
    );

    // 2. Wedged-device recovery: when BOTH `device.spawn()` AND `device.enumerate_processes()`
    //    hang on the original worker's TCP connection, the host retires the wedged worker and
    //    spawns a FRESH recovery worker running `reconcile_spawn` on a clean connection to kill
    //    the leaked remote suspended target!
    let log_file_2 = temp.path().join("wedged_recovery.jsonl");
    fs::write(temp.path().join("fake_procs.json"), "{}").unwrap();
    let mut cfg2 = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file_2,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg2.allow_network = true;
    cfg2.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg2.shutdown_timeout = Duration::from_millis(1200);

    let transport2 = Arc::new(ConfinedStdioWorkerTransport::new(cfg2));
    transport2
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    fs::write(
        &state_file,
        json!({
            "hang_spawn_after_create_ms": 60000,
            "wedge_device_on_hang_spawn": true,
            "spawn_concurrent_innocent": true
        })
        .to_string(),
    )
    .unwrap();

    let (wedged_tx, wedged_signal) = CancelSignal::channel();
    let t_clone2 = Arc::clone(&transport2);
    let task2 = tokio::spawn(async move {
        t_clone2
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_wedged_conn" }),
                Duration::from_secs(15),
                &wedged_signal,
            )
            .await
    });
    let hung_evt2 = wait_for_log_event(
        &log_file_2,
        "device_spawn_created_then_hung",
        Duration::from_secs(5),
    )
    .await;
    let wedged_leaked_pid = hung_evt2
        .pointer("/detail/pid")
        .and_then(Value::as_u64)
        .unwrap();
    let wedged_innocent_pid = wait_for_log_event(
        &log_file_2,
        "innocent_concurrent_proc",
        Duration::from_secs(5),
    )
    .await
    .pointer("/detail/pid")
    .and_then(Value::as_u64)
    .unwrap();

    let _ = wedged_tx.send(true);
    let err2 = task2.await.unwrap().unwrap_err();
    assert!(matches!(err2, FridaError::Cancelled(_)));
    assert!(
        !err2.to_string().contains("unconfirmed"),
        "fresh recovery worker reconcile_spawn must recover wedged hung remote spawn, got {err2:?}"
    );

    let events2 = read_event_log(&log_file_2);
    assert!(
        events2
            .iter()
            .any(|entry| entry.get("event") == Some(&json!("device_enumerate_wedged"))),
        "test must exercise wedged in-worker connection fallback"
    );
    assert!(
        events2.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(wedged_leaked_pid))
        }),
        "fresh recovery worker must identify and kill wedged remote spawn pid {wedged_leaked_pid}"
    );
    assert!(
        !events2.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(wedged_innocent_pid))
        }),
        "fresh recovery worker must NEVER kill innocent concurrent pid {wedged_innocent_pid}"
    );
}

#[tokio::test]
async fn real_python_worker_remote_hung_device_spawn_without_verifiable_token_refuses_guess_kill_and_surfaces_unconfirmed_orphan()
 {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_millis(1200);

    let transport = Arc::new(ConfinedStdioWorkerTransport::new(cfg));
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    // Opaque remote frida-server does NOT expose `env`/token in `enumerate_processes(scope="full")`.
    // Worker + recovery worker MUST refuse unverified guess-kill AND surface explicit unconfirmed
    // unreturned spawn diagnostics naming the token and suspected PID!
    fs::write(
        &state_file,
        json!({
            "hang_spawn_after_create_ms": 60000,
            "omit_spawn_token_telemetry": true
        })
        .to_string(),
    )
    .unwrap();

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let t_clone = Arc::clone(&transport);
    let task = tokio::spawn(async move {
        t_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/opaque_hung_app" }),
                Duration::from_secs(15),
                &cancel_rx,
            )
            .await
    });

    let hung_evt = wait_for_log_event(
        &log_file,
        "device_spawn_created_then_hung",
        Duration::from_secs(5),
    )
    .await;
    let opaque_pid = hung_evt
        .pointer("/detail/pid")
        .and_then(Value::as_u64)
        .unwrap();
    let _ = cancel_tx.send(true);

    let err = task.await.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(err, FridaError::Cancelled(_))
            && msg.contains("unconfirmed unreturned spawn token oms-spawn-")
            && msg.contains(&opaque_pid.to_string()),
        "opaque hung remote spawn must surface unconfirmed token + suspected pid {opaque_pid}, got {err:?}"
    );

    let events = read_event_log(&log_file);
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_kill"))
                && entry.pointer("/detail/pid") == Some(&json!(opaque_pid))
        }),
        "without verifiable spawn token, reconciliation must fail closed and NEVER guess-kill pid {opaque_pid}"
    );
}

#[tokio::test]
async fn real_python_worker_cancellable_aborts_inflight_device_spawn_cleanly() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_secs(2);

    let transport = Arc::new(ConfinedStdioWorkerTransport::new(cfg));
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    fs::write(
        &state_file,
        json!({ "abort_spawn_on_cancel": true, "delay_spawn_ms": 10000 }).to_string(),
    )
    .unwrap();

    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let t_clone = Arc::clone(&transport);
    let task = tokio::spawn(async move {
        t_clone
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/cancellable_app" }),
                Duration::from_secs(15),
                &cancel_rx,
            )
            .await
    });

    wait_for_log_event(
        &log_file,
        "device_spawn_cancellable_wait",
        Duration::from_secs(5),
    )
    .await;
    let _ = cancel_tx.send(true);
    let err = task.await.unwrap().unwrap_err();
    assert!(matches!(err, FridaError::Cancelled(_)));

    let events = read_event_log(&log_file);
    assert!(
        events
            .iter()
            .any(|entry| entry.get("event") == Some(&json!("cancellable_cancelled"))),
        "op_cancel must trigger frida.Cancellable.cancel()"
    );
    assert!(
        events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_spawn_cancelled_via_cancellable"))
        }),
        "in-flight device.spawn must unblock via frida.Cancellable"
    );
}

#[tokio::test]
async fn real_python_worker_bounds_and_prunes_dispatch_queue_cancelled_set_and_pending_spawns() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    // 1. Live subprocess backpressure test: OMS_FRIDA_MAX_DISPATCH_QUEUE=2,
    //    OMS_FRIDA_MAX_CANCELLED_REQUESTS=4. Block dispatch thread on 1 slow `devices` call,
    //    fill 2 queue slots, then verify the 4th request is IMMEDIATELY rejected with backpressure
    //    without blocking out-of-band `cancel` frames!
    fs::write(&state_file, json!({ "delay_devices_ms": 2000 }).to_string()).unwrap();
    let worker_path = temp.path().join("worker_bounded_queue.py");
    fs::write(&worker_path, oms_tool_re_frida::FRIDA_WORKER_SCRIPT).unwrap();

    let mut child = tokio::process::Command::new(&python)
        .args(["-u", "--", &worker_path.to_string_lossy()])
        .env_clear()
        .envs(oms_confinement::system_variables())
        .env("PYTHONPATH", &site_dir)
        .env("FAKE_FRIDA_VERSION", "17.17.0")
        .env("FAKE_FRIDA_STATE_FILE", &state_file)
        .env("FAKE_FRIDA_LOG_FILE", &log_file)
        .env("OMS_FRIDA_MAX_DISPATCH_QUEUE", "2")
        .env("OMS_FRIDA_MAX_CANCELLED_REQUESTS", "4")
        .env("OMS_FRIDA_MAX_PENDING_SPAWNS", "4")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = tokio::io::BufReader::new(stdout);

    // Send slow #1 and wait until dispatch thread has popped it and entered enumerate_devices().
    tokio::io::AsyncWriteExt::write_all(&mut stdin, b"{\"id\":\"q1\",\"op\":\"devices\"}\n")
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut stdin).await.unwrap();
    wait_for_log_event(
        &log_file,
        "enumerate_devices_blocking",
        Duration::from_secs(5),
    )
    .await;

    // Fill the 2-slot dispatch queue (`q2`, `q3`), then send `q4` (MUST fail immediately!) and
    // an out-of-band `cancel` for `q2` (MUST succeed immediately without blocking!).
    tokio::io::AsyncWriteExt::write_all(
        &mut stdin,
        concat!(
            "{\"id\":\"q2\",\"op\":\"ping\"}\n",
            "{\"id\":\"q3\",\"op\":\"ping\"}\n",
            "{\"id\":\"q4\",\"op\":\"ping\"}\n",
            "{\"id\":\"c2\",\"op\":\"cancel\",\"targetId\":\"q2\"}\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut stdin).await.unwrap();

    let mut saw_queue_full = false;
    let mut saw_oob_cancel = false;
    let mut saw_q2_cancelled = false;
    let mut saw_q3_ok = false;
    for _ in 0..5 {
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line),
        )
        .await
        .unwrap()
        .unwrap();
        let frame: Value = serde_json::from_str(line.trim()).unwrap();
        match frame.get("id").and_then(Value::as_str) {
            Some("q4") => {
                assert_eq!(frame.get("ok"), Some(&json!(false)));
                assert!(
                    frame
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .contains("dispatch queue full"),
                    "expected dispatch queue full rejection on q4, got {frame}"
                );
                saw_queue_full = true;
            }
            Some("c2") => {
                assert_eq!(frame.get("ok"), Some(&json!(true)));
                saw_oob_cancel = true;
            }
            Some("q2") => {
                assert_eq!(frame.get("ok"), Some(&json!(false)));
                assert!(
                    frame
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .contains("cancelled"),
                    "expected q2 cancelled before dispatch, got {frame}"
                );
                saw_q2_cancelled = true;
            }
            Some("q3") => {
                assert_eq!(frame.get("ok"), Some(&json!(true)));
                saw_q3_ok = true;
            }
            _ => {}
        }
    }
    assert!(
        saw_queue_full && saw_oob_cancel && saw_q2_cancelled && saw_q3_ok,
        "queue_full={saw_queue_full} oob_cancel={saw_oob_cancel} q2_cancelled={saw_q2_cancelled} q3_ok={saw_q3_ok}"
    );
    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;

    // 2. Direct Python bookkeeping invariant check on the REAL Worker class:
    //    - 500 bogus cancels stay strictly <= OMS_FRIDA_MAX_CANCELLED_REQUESTS (4) with FIFO pruning
    //    - Consumed cancellations are immediately removed from _cancelled_requests
    //    - Completed pending spawns behind a stuck oldest pending spawn are pruned (never leaking!)
    //    - Active in-flight pending spawns beyond OMS_FRIDA_MAX_PENDING_SPAWNS (4) fail closed!
    let check_py = r#"
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("oms_worker_bk", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

w = mod.Worker()
assert w._max_dispatch_queue == 2
assert w._max_cancelled_requests == 4
assert w._max_pending_spawns == 4

# Flood 500 bogus cancellations -> strictly bounded to 4 most recent!
for idx in range(500):
    w.op_cancel({"targetId": f"bogus-{idx}"})
    assert len(w._cancelled_requests) <= 4, len(w._cancelled_requests)
assert list(w._cancelled_requests.keys()) == ["bogus-496", "bogus-497", "bogus-498", "bogus-499"]

# Consuming a cancelled request prunes it immediately.
assert w._consume_cancelled_request("bogus-499") is True
assert "bogus-499" not in w._cancelled_requests
assert len(w._cancelled_requests) == 3

# Register 1 stuck oldest pending spawn + 100 completed spawns behind it -> MUST prune completed
# spawns behind the stuck entry and never exceed _max_pending_spawns!
stuck = w._register_pending_spawn("stuck-0", "local", "/ws/stuck")
for idx in range(100):
    p = w._register_pending_spawn(f"done-{idx}", "local", "/ws/done")
    p.done.set()
    assert len(w._pending_spawns) <= 4, len(w._pending_spawns)
assert "stuck-0" in w._pending_spawns

# Filling all 4 slots with ACTIVE (in-flight) pending spawns rejects the 5th fail-closed!
w._register_pending_spawn("active-1", "local", "/ws/a1")
w._register_pending_spawn("active-2", "local", "/ws/a2")
w._register_pending_spawn("active-3", "local", "/ws/a3")
failed = False
try:
    w._register_pending_spawn("active-4", "local", "/ws/a4")
except mod.WorkerError as exc:
    failed = "pending spawn tracker full" in str(exc)
assert failed, "active pending spawns beyond cap must fail closed"
print("BOOKKEEPING_OK")
"#;
    let bk_out = std::process::Command::new(&python)
        .args(["-c", check_py, &worker_path.to_string_lossy()])
        .env("PYTHONPATH", &site_dir)
        .env("FAKE_FRIDA_VERSION", "17.17.0")
        .env("OMS_FRIDA_MAX_DISPATCH_QUEUE", "2")
        .env("OMS_FRIDA_MAX_CANCELLED_REQUESTS", "4")
        .env("OMS_FRIDA_MAX_PENDING_SPAWNS", "4")
        .output()
        .unwrap();
    assert!(
        bk_out.status.success()
            && String::from_utf8_lossy(&bk_out.stdout).contains("BOOKKEEPING_OK"),
        "bookkeeping invariant check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bk_out.stdout),
        String::from_utf8_lossy(&bk_out.stderr)
    );
}

#[tokio::test]
async fn real_python_worker_executes_actual_js_bounders_end_to_end_over_stdio_rpc() {
    let Some(python) = find_python3() else {
        return;
    };
    let (js_runtime, js_prefix) = find_working_js_runtime_for_e2e();
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.max_frame_bytes = 4096;
    cfg.max_rpc_result_bytes = 1024;
    cfg.allowed_env.push((
        "FAKE_FRIDA_JS_RUNTIME".to_owned(),
        js_runtime.to_string_lossy().into_owned(),
    ));
    cfg.allowed_env.push((
        "FAKE_FRIDA_JS_PREFIX".to_owned(),
        serde_json::to_string(&js_prefix).unwrap(),
    ));

    let transport = ConfinedStdioWorkerTransport::new(cfg);
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    let attached = transport
        .request(
            "attach",
            json!({ "device": "local", "pid": 42420 }),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let sid = attached
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // 1. Positive eval executes ACTUAL `FRIDA_AGENT_SOURCE` in real JS runtime.
    let ok_eval = transport
        .request(
            "eval",
            json!({ "session": sid, "source": "({ sum: 20 + 22, tag: 'real-js' })" }),
            Duration::from_secs(10),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(ok_eval, json!({ "sum": 42, "tag": "real-js" }));

    // 2. Hostile eval expressions fail INSIDE the ACTUAL target JS `measureAndValidateResult`!
    for (label, expr, expected_err) in [
        ("huge string", "'A'.repeat(100000)", "eval result exceeded"),
        (
            "dag bomb",
            "(() => { let a = 'x'; for (let i = 0; i < 20; i++) a = [a, a]; return a; })()",
            "eval result",
        ),
        (
            "toJSON bomb",
            "({ toJSON() { return 'B'.repeat(100000); } })",
            "custom toJSON",
        ),
        (
            "lazy getter bomb",
            "({ get boom() { return 'G'.repeat(100000); } })",
            "accessor property",
        ),
        (
            "huge ArrayBuffer",
            "new ArrayBuffer(10 * 1024 * 1024)",
            "eval result exceeded",
        ),
    ] {
        let err = transport
            .request(
                "eval",
                json!({ "session": sid, "source": expr }),
                Duration::from_secs(10),
                &CancelSignal::never(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(expected_err),
            "end-to-end real-JS eval `{label}` expected `{expected_err}`, got {err:?}"
        );
    }

    // 3. Load a real user JS script wrapped by `worker.py`'s `_wrap_user_rpc_script` and invoke
    //    its exports through real JS runtime!
    let loaded = transport
        .request(
            "load",
            json!({
                "session": sid,
                "source": r#"
rpc.exports = {
  echo(v) { return { echoed: v }; },
  huge_rpc() { return "R".repeat(100000); },
  async huge_async() { return "Q".repeat(100000); },
  getter_bomb() { return { get boom() { return "G".repeat(100000); } }; },
  buf_bomb() { return new Uint8Array(10 * 1024 * 1024); },
};
rpc.exports.added_late = () => "L".repeat(100000);
"#
            }),
            Duration::from_secs(10),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    let script_id = loaded.get("id").and_then(Value::as_str).unwrap().to_owned();

    let echo_ok = transport
        .request(
            "call",
            json!({ "script": script_id, "method": "echo", "args": ["hello"] }),
            Duration::from_secs(10),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(echo_ok, json!({ "echoed": "hello" }));

    for (method, expected_err) in [
        ("huge_rpc", "rpc result exceeded"),
        ("huge_async", "rpc result exceeded"),
        ("getter_bomb", "accessor property"),
        ("buf_bomb", "rpc result exceeded"),
        ("added_late", "rpc result exceeded"),
    ] {
        let err = transport
            .request(
                "call",
                json!({ "script": script_id, "method": method, "args": [] }),
                Duration::from_secs(10),
                &CancelSignal::never(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains(expected_err),
            "end-to-end real-JS RPC `{method}` expected `{expected_err}`, got {err:?}"
        );
    }

    transport.shutdown(Duration::from_secs(5)).await.unwrap();
}

#[tokio::test]
async fn real_python_worker_cancelling_spawn_queued_behind_slow_op_confirms_pre_spawn_abort() {
    let Some(python) = find_python3() else {
        return;
    };
    let temp = TempDir::new().unwrap();
    let (site_dir, state_file, log_file) = setup_hermetic_site(temp.path());

    // 1. Cancel a `spawn` queued behind a slow `devices` op (longer than shutdown_timeout):
    //    `op_cancel` MUST immediately confirm `abortedBeforeSpawn: true` without waiting on
    //    the slow op or falsely triggering recovery / `unconfirmed` diagnostics!
    let mut cfg = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg.allow_network = true;
    cfg.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg.shutdown_timeout = Duration::from_millis(600);

    let transport = Arc::new(ConfinedStdioWorkerTransport::new(cfg));
    transport
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();

    fs::write(&state_file, json!({ "delay_devices_ms": 5000 }).to_string()).unwrap();

    let t_dev = Arc::clone(&transport);
    let devices_task = tokio::spawn(async move {
        t_dev
            .request(
                "devices",
                json!({}),
                Duration::from_secs(10),
                &CancelSignal::never(),
            )
            .await
    });
    wait_for_log_event(
        &log_file,
        "enumerate_devices_blocking",
        Duration::from_secs(5),
    )
    .await;

    // Now enqueue `spawn` while dispatch thread is busy in `devices` for 5s, then cancel after 100ms!
    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let t_spawn = Arc::clone(&transport);
    let spawn_task = tokio::spawn(async move {
        t_spawn
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_queued_cancel" }),
                Duration::from_secs(10),
                &cancel_rx,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = cancel_tx.send(true);

    let err = spawn_task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, FridaError::Cancelled(_)),
        "expected Cancelled for queued spawn, got {err:?}"
    );
    assert!(
        !err.to_string().contains("unconfirmed"),
        "queued pre-invoked spawn cancel MUST confirm pre-spawn abort without unconfirmed warning, got {err:?}"
    );
    let _ = devices_task.await;

    let events = read_event_log(&log_file);
    assert!(
        !events.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_spawn"))
                || entry.get("event") == Some(&json!("device_spawn_created_then_hung"))
        }),
        "queued cancelled spawn must NEVER invoke device.spawn(): {events:?}"
    );

    // 2. Also verify pre-spawn prepare blocking LONGER than shutdown_timeout confirms clean abort!
    let log_file_2 = temp.path().join("slow_prepare_cancel.jsonl");
    let mut cfg2 = build_hermetic_worker_config(
        temp.path(),
        &python,
        &site_dir,
        &state_file,
        &log_file_2,
        "17.17.0",
        FridaExecutionMode::CleanEnvProcess,
    );
    cfg2.allow_network = true;
    cfg2.allowed_remote_device = Some("tcp://127.0.0.1:27042".to_owned());
    cfg2.shutdown_timeout = Duration::from_millis(400);

    let transport2 = Arc::new(ConfinedStdioWorkerTransport::new(cfg2));
    transport2
        .ensure_started(Duration::from_secs(10), &CancelSignal::never())
        .await
        .unwrap();
    fs::write(
        &state_file,
        json!({ "delay_before_prepare_ms": 5000 }).to_string(),
    )
    .unwrap();

    let (prep_cancel_tx, prep_cancel_signal) = CancelSignal::channel();
    let t_spawn2 = Arc::clone(&transport2);
    let spawn_task2 = tokio::spawn(async move {
        t_spawn2
            .request(
                "spawn",
                json!({ "device": "127.0.0.1:27042", "program": "/remote/app_slow_prepare_cancel" }),
                Duration::from_secs(10),
                &prep_cancel_signal,
            )
            .await
    });
    wait_for_log_event(
        &log_file_2,
        "device_prepare_blocking",
        Duration::from_secs(5),
    )
    .await;
    let _ = prep_cancel_tx.send(true);

    let err2 = spawn_task2.await.unwrap().unwrap_err();
    assert!(
        matches!(err2, FridaError::Cancelled(_)),
        "expected Cancelled for slow-prepare spawn, got {err2:?}"
    );
    assert!(
        !err2.to_string().contains("unconfirmed"),
        "slow-prepare pre-invoked spawn cancel MUST confirm pre-spawn abort without unconfirmed warning, got {err2:?}"
    );
    let events2 = read_event_log(&log_file_2);
    assert!(
        !events2.iter().any(|entry| {
            entry.get("event") == Some(&json!("device_spawn"))
                || entry.get("event") == Some(&json!("device_spawn_created_then_hung"))
        }),
        "slow-prepare cancelled spawn must NEVER invoke device.spawn(): {events2:?}"
    );
}
