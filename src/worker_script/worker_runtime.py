def _canonical_remote_origin(raw: str) -> str | None:
    trimmed = raw.strip()
    if not trimmed:
        return None
    lower = trimmed.lower()
    for prefix in ("tcp://", "socket@", "tcp@"):
        if lower.startswith(prefix):
            authority = lower[len(prefix):]
            break
    else:
        authority = lower
    if not authority or any(
        ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "/\\?#" or ch == "@" for ch in authority
    ):
        return None
    if authority.startswith("["):
        close = authority.find("]")
        if close <= 1:
            return None
        host = authority[: close + 1]
        rest = authority[close + 1 :]
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    else:
        if ":" not in authority:
            return None
        host, port_str = authority.rsplit(":", 1)
        if not host or ":" in host:
            return None
    try:
        port = int(port_str)
    except ValueError:
        return None
    if port <= 0 or port > 65535:
        return None
    return f"tcp://{host}:{port}"


def _is_remote_device_key(device_key: str | None) -> bool:
    trimmed = (device_key or "").strip()
    if not trimmed:
        return False
    lower = trimmed.lower()
    if lower in ("local", "usb"):
        return False
    return (
        lower in ("remote", "socket", "tcp", "barebone")
        or lower.startswith("socket@")
        or lower.startswith("tcp@")
        or lower.startswith("tcp://")
        or ":" in lower
        or "@" in lower
    )


def _normalize_device_key(device_key: str | None) -> str:
    trimmed = (device_key or "").strip()
    if not trimmed or trimmed.lower() == "local":
        return "local"
    if trimmed.lower() == "usb":
        return "usb"
    origin = _canonical_remote_origin(trimmed)
    if origin is not None:
        return origin
    return trimmed.lower()


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    suffix = "... [truncated]"
    budget = max(0, max_bytes - len(suffix))
    return encoded[:budget].decode("utf-8", errors="ignore") + suffix


def _read_linux_proc_identity(pid: int) -> tuple[str | None, str | None, int | None]:
    if sys.platform != "linux":
        return (None, None, None)
    exe_path: str | None = None
    start_ticks: str | None = None
    uid_val: int | None = None
    try:
        exe_path = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe_path = None
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as handle:
            raw_stat = handle.read()
        rparen = raw_stat.rfind(")")
        if rparen != -1:
            fields = raw_stat[rparen + 2 :].split()
            if len(fields) > 19:
                start_ticks = f"linux-ticks:{fields[19]}"
    except OSError:
        start_ticks = None
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        uid_val = int(parts[1])
                    break
    except (OSError, ValueError):
        uid_val = None
    return (exe_path, start_ticks, uid_val)


def _try_open_pidfd(device_key: str, pid: int) -> int | None:
    if _normalize_device_key(device_key) != "local" or pid <= 0:
        return None
    open_fn = getattr(os, "pidfd_open", None)
    if open_fn is None:
        return None
    try:
        return int(open_fn(pid))
    except OSError:
        return None


def _pidfd_has_exited(pidfd: int | None) -> bool:
    if pidfd is None:
        return False
    try:
        readable, _, _ = select.select([pidfd], [], [], 0.0)
        return bool(readable)
    except (OSError, ValueError):
        return True


def _close_pidfd(pidfd: int | None) -> None:
    if pidfd is None:
        return
    try:
        os.close(pidfd)
    except OSError:
        pass


def _try_pidfd_sigkill(pidfd: int | None) -> bool:
    if pidfd is None:
        return False
    send_fn = getattr(signal, "pidfd_send_signal", None)
    if send_fn is None:
        return False
    try:
        send_fn(pidfd, signal.SIGKILL)
        return True
    except OSError:
        return False


class ProcessIdentity:
    def __init__(
        self,
        pid: int,
        name: str,
        executable_path: str | None = None,
        start_time: str | None = None,
        uid: int | None = None,
        proc_start_ticks: str | None = None,
    ) -> None:
        self.pid = pid
        self.name = name
        self.executable_path = executable_path
        self.start_time = start_time
        self.uid = uid
        self.proc_start_ticks = proc_start_ticks

    def has_stable_anchor(self, pidfd: int | None = None) -> bool:
        return bool(self.start_time or self.proc_start_ticks or pidfd is not None)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"pid": self.pid, "name": self.name}
        if self.executable_path is not None:
            out["executablePath"] = self.executable_path
        if self.start_time is not None:
            out["startTime"] = self.start_time
        if self.uid is not None:
            out["uid"] = self.uid
        return out


class ScriptRecord:
    def __init__(self, script_id: str, name: str, script: Any) -> None:
        self.id = script_id
        self.name = name
        self.script = script


class SessionRecord:
    def __init__(
        self,
        sid: str,
        session: Any,
        device_id: str,
        pid: int,
        name: str | None,
        identity: ProcessIdentity | None,
        pidfd: int | None,
        spawned: bool,
    ) -> None:
        self.id = sid
        self.session = session
        self.device_id = device_id
        self.pid = pid
        self.name = name
        self.identity = identity
        self.pidfd = pidfd
        self.spawned = spawned
        self.scripts: dict[str, ScriptRecord] = {}
        self.agent: Any = None
        self.detached: str | None = None
        self.pending_resume = False


class PendingSpawn:
    """Cancellation-safe tracker for an in-flight `spawn` handshake across `device.spawn`,
    `device.attach`, and eager agent installation."""

    def __init__(self, request_id: str, device_key: str, program: str) -> None:
        self.request_id = request_id
        self.device_key = device_key
        self.program = program
        self.lock = threading.Lock()
        self.cancelled = threading.Event()
        self.done = threading.Event()
        self.cleanup_done = threading.Event()
        self.device: Any = None
        self.pid: int | None = None
        self.identity: ProcessIdentity | None = None
        self.pidfd: int | None = None
        self.session: Any = None
        self.record: SessionRecord | None = None
        self.cleanup_started = False
        self.cleaned = False
        self.cleaned_pid: int | None = None
        self.promoted = False


class WorkerBase:
    def __init__(self) -> None:
        self._stdout_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._sessions: dict[str, SessionRecord] = {}
        self._script_owner: dict[str, str] = {}
        self._pending_spawns: dict[str, PendingSpawn] = {}
        self._pending_spawn_order: deque[str] = deque()
        self._cancelled_requests: set[str] = set()
        self._shutting_down = threading.Event()
        self._messages: deque[tuple[dict[str, Any], int]] = deque()
        self._buffered_bytes = 0
        self._dropped = 0
        self._seq = 0
        self._counter = 0
        self._devices_by_id: dict[str, Any] = {}
        self._output_hooked: set[str] = set()
        self._max_frame_bytes = _env_int(
            "OMS_FRIDA_MAX_FRAME_BYTES", HARD_MAX_FRAME_BYTES, 1024, HARD_MAX_FRAME_BYTES
        )
        self._max_buffered_messages = _env_int(
            "OMS_FRIDA_MAX_BUFFERED_MESSAGES",
            HARD_MAX_BUFFERED_MESSAGES,
            1,
            HARD_MAX_BUFFERED_MESSAGES,
        )
        self._max_buffered_event_bytes = _env_int(
            "OMS_FRIDA_MAX_BUFFERED_EVENT_BYTES",
            HARD_MAX_BUFFERED_EVENT_BYTES,
            1024,
            HARD_MAX_BUFFERED_EVENT_BYTES,
        )
        self._max_read_bytes = _env_int(
            "OMS_FRIDA_MAX_READ_BYTES", HARD_MAX_READ_BYTES, 1, HARD_MAX_READ_BYTES
        )
        self._max_scan_bytes = _env_int(
            "OMS_FRIDA_MAX_SCAN_BYTES", HARD_MAX_SCAN_BYTES, 1, HARD_MAX_SCAN_BYTES
        )
        self._max_write_bytes = _env_int(
            "OMS_FRIDA_MAX_WRITE_BYTES", HARD_MAX_WRITE_BYTES, 1, HARD_MAX_WRITE_BYTES
        )
        self._max_script_source_bytes = _env_int(
            "OMS_FRIDA_MAX_SCRIPT_SOURCE_BYTES",
            HARD_MAX_SCRIPT_SOURCE_BYTES,
            1,
            HARD_MAX_SCRIPT_SOURCE_BYTES,
        )
        configured_rpc_cap = _env_int(
            "OMS_FRIDA_MAX_RPC_RESULT_BYTES",
            HARD_MAX_RPC_RESULT_BYTES,
            256,
            HARD_MAX_RPC_RESULT_BYTES,
        )
        self._max_rpc_result_bytes = min(
            configured_rpc_cap, max(256, self._max_frame_bytes - 512)
        )
        self._allow_network = _env_bool("OMS_FRIDA_ALLOW_NETWORK", True)
        self._worker_generation = _env_int("OMS_FRIDA_WORKER_GENERATION", 0, 0, (1 << 63) - 1)
        raw_allowed_dev = (os.environ.get("OMS_FRIDA_ALLOWED_DEVICE") or "").strip()
        self._allowed_device: str | None = (
            _normalize_device_key(raw_allowed_dev) if raw_allowed_dev else None
        )

    def _verify_pinned_frida_version(self) -> None:
        actual = str(getattr(frida, "__version__", "")).strip()
        if actual != PINNED_FRIDA_VERSION:
            raise WorkerError(
                f"unsupported Frida runtime version '{actual}' (requires {PINNED_FRIDA_DEPENDENCY})"
            )

    def _next_id(self, prefix: str) -> str:
        with self._state_lock:
            self._counter += 1
            if self._worker_generation > 0:
                return f"{prefix}-g{self._worker_generation}-{self._counter}"
            return f"{prefix}-p{os.getpid()}-{self._counter}"

    def _register_pending_spawn(
        self, request_id: str, device_key: str, program: str
    ) -> PendingSpawn:
        pending = PendingSpawn(request_id, device_key, program)
        with self._state_lock:
            self._pending_spawns[request_id] = pending
            self._pending_spawn_order.append(request_id)
            while len(self._pending_spawn_order) > 64:
                oldest_id = self._pending_spawn_order[0]
                oldest = self._pending_spawns.get(oldest_id)
                if oldest is not None and not oldest.done.is_set():
                    break
                self._pending_spawn_order.popleft()
                self._pending_spawns.pop(oldest_id, None)
        return pending

    def _emit_line(self, line: str) -> None:
        with self._stdout_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    def _emit(self, frame: dict[str, Any]) -> None:
        try:
            line = _bounded_json_dumps(frame, self._max_frame_bytes)
        except FrameLimitError:
            if "id" in frame:
                fallback = {
                    "id": frame.get("id"),
                    "ok": False,
                    "error": f"worker response exceeded {self._max_frame_bytes} byte frame cap",
                }
                self._emit_line(json.dumps(fallback, separators=(",", ":")))
            return
        self._emit_line(line)

    def _emit_error(self, request_id: Any, message: str) -> None:
        bounded = _truncate_utf8(str(message), HARD_MAX_ERROR_BYTES)
        self._emit({"id": request_id, "ok": False, "error": bounded})

    def _buffer(
        self,
        kind: str,
        session_id: str,
        payload: Any,
        script_id: str | None = None,
        data: bytes | None = None,
    ) -> None:
        bounded_data_b64: str | None = None
        if data:
            clipped = data[:HARD_MAX_MESSAGE_DATA_BYTES]
            bounded_data_b64 = base64.b64encode(clipped).decode("ascii")

        with self._state_lock:
            self._seq += 1
            seq = self._seq
            record: dict[str, Any] = {
                "seq": seq,
                "kind": kind,
                "session": session_id,
                "payload": payload,
                "timestamp": int(time.time() * 1000),
            }
            if script_id:
                record["script"] = script_id
            if bounded_data_b64 is not None:
                record["data"] = bounded_data_b64

            max_record_bytes = min(HARD_MAX_SINGLE_MESSAGE_BYTES, self._max_buffered_event_bytes)
            try:
                encoded_record = _bounded_json_dumps(record, max_record_bytes)
            except FrameLimitError:
                record = {
                    "seq": seq,
                    "kind": kind,
                    "session": session_id,
                    "payload": {
                        "truncated": True,
                        "reason": f"message exceeded {max_record_bytes} byte cap",
                    },
                    "timestamp": record["timestamp"],
                }
                if script_id:
                    record["script"] = script_id
                encoded_record = json.dumps(record, separators=(",", ":"))

            record_bytes = len(encoded_record.encode("utf-8"))
            if record_bytes > self._max_buffered_event_bytes:
                self._dropped += 1
                return

            while self._messages and (
                len(self._messages) >= self._max_buffered_messages
                or self._buffered_bytes + record_bytes > self._max_buffered_event_bytes
            ):
                _, evicted_bytes = self._messages.popleft()
                self._buffered_bytes = max(0, self._buffered_bytes - evicted_bytes)
                self._dropped += 1

            self._messages.append((record, record_bytes))
            self._buffered_bytes += record_bytes

        self._emit({"event": "message", "record": record})

    def _device(self, device_id: str | None) -> Any:
        key = (device_id or "local").strip() or "local"
        norm = _normalize_device_key(key)
        if _is_remote_device_key(key) and not self._allow_network:
            raise WorkerError(f"remote device '{key}' denied: worker network access is disabled")
        if self._allowed_device is not None and norm != self._allowed_device:
            raise WorkerError(
                f"device '{key}' denied: worker is pinned to '{self._allowed_device}'"
            )
        with self._state_lock:
            cached = self._devices_by_id.get(key)
        if cached is not None:
            return cached
        try:
            if key.lower() == "local":
                device = frida.get_local_device()
            elif key.lower() == "usb":
                device = frida.get_usb_device(timeout=5)
            elif key.lower() == "remote":
                device = frida.get_remote_device()
            else:
                device = frida.get_device(key, timeout=5)
        except Exception as exc:
            raise WorkerError(f"could not open frida device '{key}': {exc}") from exc
        with self._state_lock:
            self._devices_by_id[key] = device
        return device

    def _enumerate_processes_full(
        self, device: Any, pids: list[int] | None = None
    ) -> list[Any]:
        if pids is not None:
            try:
                return list(device.enumerate_processes(pids=pids, scope="full"))
            except TypeError:
                pass
        try:
            procs = list(device.enumerate_processes(scope="full"))
        except TypeError:
            procs = list(device.enumerate_processes())
        if pids is not None:
            wanted = set(pids)
            return [proc for proc in procs if proc.pid in wanted]
        return procs

    def _identity_from_proc(self, device_key: str, proc: Any) -> ProcessIdentity:
        pid = int(proc.pid)
        name = str(proc.name)
        params = getattr(proc, "parameters", None)
        if not isinstance(params, dict):
            params = {}
        exe_path = params.get("path")
        if exe_path is not None:
            exe_path = str(exe_path)
        start_time = params.get("started")
        if start_time is not None:
            start_time = str(start_time)
        raw_uid = params.get("uid")
        uid_val: int | None = None
        if isinstance(raw_uid, int):
            uid_val = raw_uid
        proc_start_ticks: str | None = None
        if _normalize_device_key(device_key) == "local":
            proc_exe, proc_ticks, proc_uid = _read_linux_proc_identity(pid)
            if exe_path is None and proc_exe is not None:
                exe_path = proc_exe
            proc_start_ticks = proc_ticks
            if start_time is None and proc_ticks is not None:
                start_time = proc_ticks
            if uid_val is None and proc_uid is not None:
                uid_val = proc_uid
        return ProcessIdentity(
            pid=pid,
            name=name,
            executable_path=exe_path,
            start_time=start_time,
            uid=uid_val,
            proc_start_ticks=proc_start_ticks,
        )

    def _identity_from_dict(
        self, expected: dict[str, Any] | None, fallback_pid: int
    ) -> ProcessIdentity | None:
        if not isinstance(expected, dict):
            return None
        pid_val = int(expected.get("pid") or fallback_pid)
        name = str(expected.get("name") or pid_val)
        exe_path = expected.get("executablePath")
        if exe_path is not None:
            exe_path = str(exe_path)
        start_time = expected.get("startTime")
        if start_time is not None:
            start_time = str(start_time)
        raw_uid = expected.get("uid")
        uid_val = int(raw_uid) if isinstance(raw_uid, int) else None
        proc_ticks = (
            start_time
            if isinstance(start_time, str) and start_time.startswith("linux-ticks:")
            else None
        )
        return ProcessIdentity(
            pid=pid_val,
            name=name,
            executable_path=exe_path,
            start_time=start_time,
            uid=uid_val,
            proc_start_ticks=proc_ticks,
        )

    def _capture_process_identity(
        self,
        device: Any,
        device_key: str,
        pid: int,
        fallback_name: str | None = None,
    ) -> ProcessIdentity | None:
        try:
            matches = self._enumerate_processes_full(device, pids=[pid])
        except Exception:
            matches = []
        if matches:
            return self._identity_from_proc(device_key, matches[0])
        if _normalize_device_key(device_key) == "local":
            proc_exe, proc_ticks, proc_uid = _read_linux_proc_identity(pid)
            if proc_ticks is not None or proc_exe is not None:
                return ProcessIdentity(
                    pid=pid,
                    name=fallback_name or str(pid),
                    executable_path=proc_exe,
                    start_time=proc_ticks,
                    uid=proc_uid,
                    proc_start_ticks=proc_ticks,
                )
        return None

    def _verify_expected_identity(
        self, actual: ProcessIdentity | None, expected: dict[str, Any] | None
    ) -> None:
        if not expected:
            return
        if actual is None:
            raise WorkerError("target process identity could not be verified (process missing)")
        exp_pid = expected.get("pid")
        if exp_pid is not None and actual.pid != int(exp_pid):
            raise WorkerError(f"target pid mismatch: expected {exp_pid}, observed {actual.pid}")
        exp_name = expected.get("name")
        if exp_name is not None and actual.name != str(exp_name):
            raise WorkerError(
                f"target name mismatch: expected '{exp_name}', observed '{actual.name}'"
            )
        exp_exe = expected.get("executablePath")
        if exp_exe is not None and actual.executable_path != str(exp_exe):
            raise WorkerError(
                f"target executablePath mismatch: expected '{exp_exe}', observed '{actual.executable_path}'"
            )
        exp_start = expected.get("startTime")
        if exp_start is not None and actual.start_time != str(exp_start):
            raise WorkerError(
                f"target startTime mismatch (possible PID reuse): expected '{exp_start}', observed '{actual.start_time}'"
            )
        exp_uid = expected.get("uid")
        if exp_uid is not None and actual.uid != int(exp_uid):
            raise WorkerError(f"target uid mismatch: expected {exp_uid}, observed {actual.uid}")

    def _verify_live_identity(self, record: SessionRecord, action_label: str) -> None:
        if record.detached:
            raise WorkerError(f"session {record.id} is detached ({record.detached})")
        if getattr(record.session, "is_detached", False):
            raise WorkerError(f"session {record.id} is detached")
        if _pidfd_has_exited(record.pidfd):
            raise WorkerError(
                f"refusing {action_label}: pinned process pid {record.pid} has already exited (PID reuse detected)"
            )
        pinned = record.identity
        if pinned is None or not pinned.has_stable_anchor(record.pidfd):
            raise WorkerError(
                f"refusing {action_label}: stable process identity is not pinned for pid {record.pid}"
            )
        device = self._device(record.device_id)
        current = self._capture_process_identity(device, record.device_id, record.pid)
        if current is None:
            raise WorkerError(
                f"refusing {action_label}: process pid {record.pid} no longer exists"
            )
        if pinned.start_time is not None and current.start_time != pinned.start_time:
            raise WorkerError(
                f"refusing {action_label}: process startTime changed for pid {record.pid} (PID reuse detected)"
            )
        if (
            pinned.proc_start_ticks is not None
            and current.proc_start_ticks != pinned.proc_start_ticks
        ):
            raise WorkerError(
                f"refusing {action_label}: kernel start ticks changed for pid {record.pid} (PID reuse detected)"
            )
        if (
            pinned.executable_path is not None
            and current.executable_path != pinned.executable_path
        ):
            raise WorkerError(
                f"refusing {action_label}: executable path changed for pid {record.pid} (PID reuse detected)"
            )
        if current.name != pinned.name:
            raise WorkerError(
                f"refusing {action_label}: process name changed for pid {record.pid} (PID reuse detected)"
            )
        if pinned.uid is not None and current.uid != pinned.uid:
            raise WorkerError(
                f"refusing {action_label}: process uid changed for pid {record.pid} (PID reuse detected)"
            )

    def _kill_pid_verified(
        self,
        device: Any,
        device_key: str,
        pid: int,
        pinned: ProcessIdentity | None,
        pidfd: int | None,
        verify_before_pidfd_kill: bool = False,
    ) -> None:
        if _pidfd_has_exited(pidfd):
            _close_pidfd(pidfd)
            return
        if not verify_before_pidfd_kill and _try_pidfd_sigkill(pidfd):
            _close_pidfd(pidfd)
            return
        anchor_pidfd = None if verify_before_pidfd_kill else pidfd
        if pinned is None or not pinned.has_stable_anchor(anchor_pidfd):
            _close_pidfd(pidfd)
            raise WorkerError(
                f"refusing kill: stable process identity is not pinned for pid {pid}"
            )
        current = self._capture_process_identity(device, device_key, pid)
        if current is None:
            _close_pidfd(pidfd)
            return
        if pinned.start_time is not None and current.start_time != pinned.start_time:
            _close_pidfd(pidfd)
            raise WorkerError(
                f"refusing kill: process startTime changed for pid {pid} (PID reuse detected)"
            )
        if (
            pinned.proc_start_ticks is not None
            and current.proc_start_ticks != pinned.proc_start_ticks
        ):
            _close_pidfd(pidfd)
            raise WorkerError(
                f"refusing kill: kernel start ticks changed for pid {pid} (PID reuse detected)"
            )
        if (
            pinned.executable_path is not None
            and current.executable_path != pinned.executable_path
        ):
            _close_pidfd(pidfd)
            raise WorkerError(
                f"refusing kill: executable path changed for pid {pid} (PID reuse detected)"
            )
        if current.name != pinned.name:
            _close_pidfd(pidfd)
            raise WorkerError(
                f"refusing kill: process name changed for pid {pid} (PID reuse detected)"
            )
        if pinned.uid is not None and current.uid != pinned.uid:
            _close_pidfd(pidfd)
            raise WorkerError(
                f"refusing kill: process uid changed for pid {pid} (PID reuse detected)"
            )
        if verify_before_pidfd_kill:
            if _pidfd_has_exited(pidfd):
                _close_pidfd(pidfd)
                return
            if _try_pidfd_sigkill(pidfd):
                _close_pidfd(pidfd)
                return
        try:
            device.kill(pid)
        finally:
            _close_pidfd(pidfd)

    def _kill_verified_record(self, record: SessionRecord, verify_first: bool = True) -> None:
        if verify_first:
            self._verify_live_identity(record, "kill")
        device = self._device(record.device_id)
        pidfd = record.pidfd
        record.pidfd = None
        self._kill_pid_verified(device, record.device_id, record.pid, record.identity, pidfd)

    def _cleanup_pending_spawn(
        self, pending: PendingSpawn, wait_secs: float = 0.0
    ) -> int | None:
        already_started = False
        with pending.lock:
            if pending.cleanup_started:
                already_started = True
            elif pending.promoted:
                rec = pending.record
                if rec is None or not rec.pending_resume or rec.detached:
                    return None
                pending.cleanup_started = True
                pid = rec.pid
                record = rec
                session = None
                device = None
                device_key = pending.device_key
                identity = None
                pidfd = None
            else:
                if pending.pid is None:
                    return None
                pending.cleanup_started = True
                pid = pending.pid
                record = pending.record
                session = pending.session
                device = pending.device
                device_key = pending.device_key
                identity = pending.identity
                pidfd = pending.pidfd
                pending.pidfd = None

        if already_started:
            if not pending.cleanup_done.is_set() and wait_secs > 0.0:
                pending.cleanup_done.wait(timeout=wait_secs)
            with pending.lock:
                return pending.cleaned_pid

        kill_succeeded = False
        try:
            if record is not None:
                kill_succeeded = self._cleanup_session_record(record, "spawn cancelled")
                with self._state_lock:
                    self._sessions.pop(record.id, None)
            else:
                if device is not None:
                    try:
                        self._kill_pid_verified(device, device_key, pid, identity, pidfd)
                        kill_succeeded = True
                    except Exception:
                        _close_pidfd(pidfd)
                else:
                    _close_pidfd(pidfd)
                if session is not None:
                    try:
                        session.detach()
                    except Exception:
                        pass

            if kill_succeeded:
                with pending.lock:
                    pending.cleaned = True
                    pending.cleaned_pid = pid
                self._emit(
                    {"event": "spawn_cleaned", "requestId": pending.request_id, "pid": pid}
                )
                return pid
            return None
        finally:
            pending.cleanup_done.set()

    def _cleanup_all_pending_spawns(self, wait_secs: float = 0.0) -> list[int]:
        with self._state_lock:
            spawns = list(self._pending_spawns.values())
        deadline = time.monotonic() + max(0.0, wait_secs)
        cleaned: list[int] = []
        for pending in spawns:
            pending.cancelled.set()
            pid = self._cleanup_pending_spawn(pending, wait_secs=0.0)
            if pid is not None and pid not in cleaned:
                cleaned.append(pid)
        if wait_secs > 0.0:
            for pending in spawns:
                if pending.cleanup_started and not pending.cleanup_done.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    pending.cleanup_done.wait(timeout=remaining)
                elif not pending.done.is_set() and not pending.cleanup_started and not pending.promoted:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    pending.done.wait(timeout=remaining)
                    self._cleanup_pending_spawn(
                        pending, wait_secs=max(0.0, deadline - time.monotonic())
                    )
                with pending.lock:
                    done_pid = pending.cleaned_pid
                if done_pid is not None and done_pid not in cleaned:
                    cleaned.append(done_pid)
        return cleaned

    def _hook_output(self, device: Any, device_key: str) -> None:
        if device_key in self._output_hooked:
            return
        self._output_hooked.add(device_key)

        def on_output(pid: int, fd: int, data: bytes) -> None:
            clipped = data[:HARD_MAX_OUTPUT_CHUNK_BYTES]
            text = clipped.decode("utf-8", errors="replace")
            target = None
            with self._state_lock:
                for rec in self._sessions.values():
                    if rec.pid == pid and not rec.detached:
                        target = rec.id
                        break
            self._buffer("output", target or f"pid-{pid}", {"pid": pid, "fd": fd, "text": text})

        device.on("output", on_output)

    def _require_session(self, session_id: str | None) -> SessionRecord:
        if not session_id:
            raise WorkerError("session is required")
        with self._state_lock:
            record = self._sessions.get(session_id)
        if record is None:
            raise WorkerError(f"unknown session: {session_id}")
        if record.detached:
            raise WorkerError(f"session {session_id} is detached ({record.detached})")
        return record

    def _register_session(
        self,
        session: Any,
        device_id: str,
        pid: int,
        name: str | None,
        identity: ProcessIdentity | None,
        pidfd: int | None,
        spawned: bool,
    ) -> SessionRecord:
        sid = self._next_id("session")
        record = SessionRecord(sid, session, device_id, pid, name, identity, pidfd, spawned)

        def on_detached(reason: str, crash: Any = None) -> None:
            with self._state_lock:
                record.detached = str(reason)
                record.pending_resume = False
                for script_id in list(record.scripts):
                    self._script_owner.pop(script_id, None)
                record.scripts.clear()
                record.agent = None
                old_pidfd = record.pidfd
                record.pidfd = None
            _close_pidfd(old_pidfd)
            detail: dict[str, Any] = {"reason": str(reason)}
            if crash is not None:
                detail["crash"] = _truncate_utf8(str(crash), HARD_MAX_ERROR_BYTES)
            self._buffer("detached", sid, detail)

        session.on("detached", on_detached)
        with self._state_lock:
            self._sessions[sid] = record
        return record

    def _install_agent(self, record: SessionRecord) -> Any:
        if record.agent is not None:
            return record.agent
        script = record.session.create_script(AGENT_SOURCE, name="oms-agent")
        script.on("message", self._script_listener(record.id, "agent"))
        script.load()
        record.agent = script
        return script

    def _require_agent(self, record: SessionRecord) -> Any:
        if record.agent is None:
            raise WorkerError(
                f"fixed oms-agent is not installed for session {record.id}; read actions cannot lazily inject JavaScript"
            )
        return record.agent

    def _script_listener(self, session_id: str, script_id: str):
        def listener(message: dict[str, Any], data: bytes | None) -> None:
            kind = "send"
            payload: Any = message
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict) and payload.get("__oms_hook"):
                    kind = "hook"
                    payload = {k: v for k, v in payload.items() if k != "__oms_hook"}
            elif message.get("type") == "error":
                kind = "error"
            self._buffer(kind, session_id, payload, script_id=script_id, data=data)

        return listener

    def _session_info(self, record: SessionRecord) -> dict[str, Any]:
        info: dict[str, Any] = {
            "id": record.id,
            "pid": record.pid,
            "name": record.name,
            "device": record.device_id,
            "scripts": list(record.scripts.keys()),
            "detached": record.detached,
            "pendingResume": record.pending_resume,
            "agentInstalled": record.agent is not None,
        }
        if record.identity is not None:
            info["processIdentity"] = record.identity.to_dict()
        origin = _canonical_remote_origin(record.device_id)
        if origin is not None:
            info["origin"] = origin
        return info

    def _cleanup_session_record(self, record: SessionRecord, detach_reason: str) -> bool:
        was_pending_spawn = bool(record.spawned and record.pending_resume and not record.detached)
        for script_record in list(record.scripts.values()):
            try:
                script_record.script.unload()
            except Exception:
                pass
        if record.agent is not None:
            try:
                record.agent.unload()
            except Exception:
                pass
        # Kill still-suspended spawns BEFORE detaching the session so `on_detached` does not close
        # `record.pidfd` prematurely and a ptrace-stopped target cannot resume before termination.
        kill_succeeded = True
        if was_pending_spawn:
            record.pending_resume = False
            try:
                self._kill_verified_record(record, verify_first=False)
            except Exception:
                kill_succeeded = False
        if not record.detached:
            try:
                record.session.detach()
            except Exception:
                pass
        with self._state_lock:
            record.detached = record.detached or detach_reason
            record.pending_resume = False
            for script_id in list(record.scripts):
                self._script_owner.pop(script_id, None)
            record.scripts.clear()
            record.agent = None
            old_pidfd = record.pidfd
            record.pidfd = None
        _close_pidfd(old_pidfd)
        return kill_succeeded

    def _cleanup_all_sessions(self) -> None:
        with self._state_lock:
            records = [rec for rec in self._sessions.values() if not rec.detached]
        for record in records:
            self._cleanup_session_record(record, "worker shutdown")
