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


def _device_guarantees_spawn_cleanup_identity(device: Any) -> bool:
    """Return true only for a device capability asserted by the trusted Frida binding itself."""
    probe = getattr(device, "supports_spawn_cleanup_identity", None)
    if not callable(probe):
        return False
    try:
        return probe() is True
    except Exception:
        return False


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


def _create_frida_cancellable() -> Any:
    cls = getattr(frida, "Cancellable", None)
    if cls is None:
        return None
    try:
        return cls()
    except Exception:
        return None


def _cancel_frida_cancellable(cancellable: Any) -> None:
    if cancellable is None:
        return
    cancel_fn = getattr(cancellable, "cancel", None)
    if callable(cancel_fn):
        try:
            cancel_fn()
        except Exception:
            pass


def _read_linux_proc_has_spawn_token(pid: int, spawn_token: str) -> bool | None:
    if sys.platform != "linux" or pid <= 0 or not spawn_token:
        return None
    needle = f"{SPAWN_TOKEN_ENV_VAR}={spawn_token}".encode("utf-8")
    try:
        with open(f"/proc/{pid}/environ", "rb") as handle:
            raw = handle.read(256 * 1024)
    except OSError:
        return None
    for entry in raw.split(b"\x00"):
        if entry == needle:
            return True
    return False


def _proc_spawn_token_check(device_key: str, proc: Any, spawn_token: str) -> bool | None:
    if not spawn_token:
        return None
    params = getattr(proc, "parameters", None)
    if isinstance(params, dict):
        for key in ("spawnToken", "spawn_token"):
            if key in params:
                val = params.get(key)
                return isinstance(val, str) and val == spawn_token
        for env_key in ("env", "envp"):
            env_val = params.get(env_key)
            if isinstance(env_val, dict):
                return env_val.get(SPAWN_TOKEN_ENV_VAR) == spawn_token
            if isinstance(env_val, (list, tuple)):
                expected = f"{SPAWN_TOKEN_ENV_VAR}={spawn_token}"
                return any(str(item) == expected for item in env_val)
    if _normalize_device_key(device_key) == "local":
        return _read_linux_proc_has_spawn_token(int(proc.pid), spawn_token)
    return None


def _proc_matches_program(proc: Any, program: str) -> bool:
    if not program:
        return False
    base = os.path.basename(program)
    name = str(getattr(proc, "name", "") or "")
    params = getattr(proc, "parameters", None)
    path = str(params.get("path") or "") if isinstance(params, dict) else ""
    if name in (program, base):
        return True
    if path and (path == program or os.path.basename(path) == base):
        return True
    return False


def _proc_matches_program_and_argv(proc: Any, program: str, expected_args: list[str]) -> bool:
    if not _proc_matches_program(proc, program):
        return False
    params = getattr(proc, "parameters", None)
    if not isinstance(params, dict):
        return True
    argv = params.get("argv")
    if not isinstance(argv, (list, tuple)) or not argv:
        return True
    base = os.path.basename(program)
    first = str(argv[0])
    if first not in (program, base) and os.path.basename(first) != base:
        return False
    rest = [str(item) for item in argv[1:]]
    return rest == expected_args


def _normalize_request_id(raw: Any) -> str:
    if raw is None:
        return ""
    text = str(raw).strip()
    if not text or len(text.encode("utf-8")) > HARD_MAX_REQUEST_ID_BYTES:
        return ""
    return text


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
    """Acknowledged, cancellation-safe tracker for an in-flight `spawn` handshake across
    pre-spawn commit, cancellable `device.spawn`, `device.attach`, eager agent installation,
    and unreturned-PID token reconciliation."""

    def __init__(
        self,
        request_id: str,
        device_key: str,
        program: str,
        args: list[str] | None = None,
        spawn_token: str | None = None,
    ) -> None:
        self.request_id = request_id
        self.device_key = device_key
        self.program = program
        self.args: list[str] = list(args) if args else []
        self.spawn_token: str = spawn_token or f"oms-spawn-{secrets.token_hex(16)}"
        self.lock = threading.Lock()
        self.commit_event = threading.Event()
        self.cancelled = threading.Event()
        self.done = threading.Event()
        self.cleanup_done = threading.Event()
        self.reconcile_done = threading.Event()
        self.committed = False
        self.spawn_invoked = False
        self.aborted_before_spawn = False
        self.cancellable: Any = None
        self.device: Any = None
        self.pre_spawn_pids: set[int] = set()
        self.pre_spawn_truncated = False
        self.pid: int | None = None
        self.identity: ProcessIdentity | None = None
        self.pidfd: int | None = None
        self.session: Any = None
        self.record: SessionRecord | None = None
        self.cleanup_started = False
        self.cleaned = False
        self.cleaned_pid: int | None = None
        self.promoted = False
        self.reconcile_started = False
        self.reconcile_status: str | None = None
        self.reconcile_reason: str | None = None
        self.suspected_pids: list[int] = []

    def cancel_frida(self) -> None:
        with self.lock:
            cancellable = self.cancellable
        _cancel_frida_cancellable(cancellable)

    def is_finished(self) -> bool:
        return self.done.is_set() and (not self.cleanup_started or self.cleanup_done.is_set())


class BoundedDispatchQueue:
    def __init__(self, max_count: int, max_bytes: int) -> None:
        self._queue: queue.Queue[tuple[Any, dict[str, Any], int] | None] = queue.Queue(
            maxsize=max_count
        )
        self._max_bytes = max_bytes
        self._queued_bytes = 0
        self._lock = threading.Lock()

    def put_nowait(
        self, item: tuple[Any, dict[str, Any]] | None, frame_bytes: int = 0
    ) -> None:
        if item is None:
            self._queue.put_nowait(None)
            return
        with self._lock:
            if frame_bytes > self._max_bytes - self._queued_bytes:
                raise queue.Full
            self._queued_bytes += frame_bytes
        try:
            self._queue.put_nowait((item[0], item[1], frame_bytes))
        except queue.Full:
            with self._lock:
                self._queued_bytes -= frame_bytes
            raise

    def get(self) -> tuple[Any, dict[str, Any], int] | None:
        item = self._queue.get()
        self._release_bytes(item)
        return item

    def get_nowait(self) -> tuple[Any, dict[str, Any], int] | None:
        item = self._queue.get_nowait()
        self._release_bytes(item)
        return item

    def _release_bytes(self, item: tuple[Any, dict[str, Any], int] | None) -> None:
        if item is None:
            return
        with self._lock:
            self._queued_bytes -= item[2]


class WorkerBase:
    def __init__(self) -> None:
        self._stdout_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._sessions: OrderedDict[str, SessionRecord] = OrderedDict()
        self._script_owner: dict[str, str] = {}
        self._pending_spawns: OrderedDict[str, PendingSpawn] = OrderedDict()
        self._active_requests: set[str] = set()
        self._cancelled_requests: OrderedDict[str, bool] = OrderedDict()
        self._shutting_down = threading.Event()
        self._messages: deque[tuple[dict[str, Any], int]] = deque()
        self._buffered_bytes = 0
        self._dropped = 0
        self._seq = 0
        self._counter = 0
        self._devices_by_id: OrderedDict[str, Any] = OrderedDict()
        self._output_hooked: set[str] = set()
        self._max_dispatch_queue = _env_int(
            "OMS_FRIDA_MAX_DISPATCH_QUEUE",
            HARD_MAX_DISPATCH_QUEUE,
            1,
            HARD_MAX_DISPATCH_QUEUE,
        )
        self._max_dispatch_queue_bytes = _env_int(
            "OMS_FRIDA_MAX_DISPATCH_QUEUE_BYTES",
            HARD_MAX_DISPATCH_QUEUE_BYTES,
            1024,
            HARD_MAX_DISPATCH_QUEUE_BYTES,
        )
        configured_cancelled_requests = _env_int(
            "OMS_FRIDA_MAX_CANCELLED_REQUESTS",
            HARD_MAX_CANCELLED_REQUESTS,
            1,
            HARD_MAX_CANCELLED_REQUESTS,
        )
        self._max_cancelled_requests = max(
            configured_cancelled_requests, self._max_dispatch_queue + 1
        )
        self._max_pending_spawns = _env_int(
            "OMS_FRIDA_MAX_PENDING_SPAWNS",
            HARD_MAX_PENDING_SPAWNS,
            1,
            HARD_MAX_PENDING_SPAWNS,
        )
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

    def _register_dispatch_request(self, request_id: Any) -> bool:
        norm = _normalize_request_id(request_id)
        if not norm:
            return True
        with self._state_lock:
            if norm in self._active_requests:
                return False
            self._active_requests.add(norm)
            return True

    def _complete_dispatch_request(self, request_id: Any) -> None:
        norm = _normalize_request_id(request_id)
        if not norm:
            return
        with self._state_lock:
            self._active_requests.discard(norm)
            self._cancelled_requests.pop(norm, None)

    def _record_cancelled_request(self, target_id: str) -> None:
        norm = _normalize_request_id(target_id)
        if not norm:
            return
        with self._state_lock:
            if norm in self._cancelled_requests:
                self._cancelled_requests.move_to_end(norm)
            else:
                self._cancelled_requests[norm] = True
            while len(self._cancelled_requests) > self._max_cancelled_requests:
                removable = next(
                    (
                        request_id
                        for request_id in self._cancelled_requests
                        if request_id not in self._active_requests
                    ),
                    None,
                )
                if removable is None:
                    raise WorkerError("active cancelled request bookkeeping exceeded hard cap")
                self._cancelled_requests.pop(removable, None)

    def _is_cancelled_request(self, request_id: str) -> bool:
        norm = _normalize_request_id(request_id)
        if not norm:
            return False
        with self._state_lock:
            return norm in self._cancelled_requests

    def _prune_cancelled_request(self, request_id: str) -> None:
        norm = _normalize_request_id(request_id)
        if not norm:
            return
        with self._state_lock:
            if norm not in self._active_requests:
                self._cancelled_requests.pop(norm, None)

    def _prune_pending_spawns_locked(self, max_completed_keep: int = 8) -> None:
        completed_ids = [
            req_id
            for req_id, entry in self._pending_spawns.items()
            if entry.is_finished()
        ]
        excess = len(completed_ids) - max(0, max_completed_keep)
        if excess > 0:
            for req_id in completed_ids[:excess]:
                self._pending_spawns.pop(req_id, None)

    def _register_pending_spawn(
        self,
        request_id: str,
        device_key: str,
        program: str,
        args: list[str] | None = None,
        spawn_token: str | None = None,
    ) -> PendingSpawn:
        with self._state_lock:
            existing = self._pending_spawns.get(request_id)
            if existing is not None:
                return existing
            self._prune_pending_spawns_locked()
            if len(self._pending_spawns) >= self._max_pending_spawns:
                self._prune_pending_spawns_locked(max_completed_keep=0)
            if len(self._pending_spawns) >= self._max_pending_spawns:
                raise WorkerError(
                    f"pending spawn tracker full (cap {self._max_pending_spawns}); retry after active spawns finish"
                )
            pending = PendingSpawn(
                request_id,
                device_key,
                program,
                args=args,
                spawn_token=spawn_token,
            )
            if request_id in self._cancelled_requests:
                pending.cancelled.set()
            self._pending_spawns[request_id] = pending
            return pending

    def _remove_pending_spawn(self, request_id: str) -> None:
        with self._state_lock:
            self._pending_spawns.pop(request_id, None)

    def _prune_detached_sessions_locked(self) -> None:
        if len(self._sessions) <= HARD_MAX_RETAINED_SESSIONS:
            return
        detached_ids = [
            sid for sid, record in self._sessions.items() if record.detached
        ]
        excess = len(self._sessions) - HARD_MAX_RETAINED_SESSIONS
        for sid in detached_ids[:excess]:
            self._sessions.pop(sid, None)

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
            self._devices_by_id.move_to_end(key)
            while len(self._devices_by_id) > HARD_MAX_CACHED_DEVICES:
                evicted_key, _ = self._devices_by_id.popitem(last=False)
                self._output_hooked.discard(evicted_key)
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
            if pending.cleaned:
                return pending.cleaned_pid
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

    def _capture_pre_spawn_pids(
        self, device: Any, program: str
    ) -> tuple[list[int], bool]:
        matching: list[int] = []
        truncated = False
        try:
            procs = self._enumerate_processes_full(device)
        except Exception:
            return ([], True)
        for proc in procs:
            if not _proc_matches_program(proc, program):
                continue
            if len(matching) >= HARD_MAX_PRE_SPAWN_PIDS:
                truncated = True
                break
            matching.append(int(proc.pid))
        return (matching, truncated)

    def _verify_and_kill_token_matched_proc(
        self,
        device: Any,
        device_key: str,
        pid: int,
        spawn_token: str,
    ) -> bool:
        pidfd = _try_open_pidfd(device_key, pid)
        try:
            if _pidfd_has_exited(pidfd):
                return True
            live_procs = self._enumerate_processes_full(device, pids=[pid])
            if not live_procs:
                if _normalize_device_key(device_key) == "local":
                    token_ok = _read_linux_proc_has_spawn_token(pid, spawn_token)
                    if token_ok is not True:
                        return False
                else:
                    return True
            else:
                token_ok = _proc_spawn_token_check(device_key, live_procs[0], spawn_token)
                if token_ok is not True:
                    return False
            if _pidfd_has_exited(pidfd):
                return True
            if _try_pidfd_sigkill(pidfd):
                return True
            device.kill(pid)
            return True
        except Exception:
            return False
        finally:
            _close_pidfd(pidfd)

    def _reconcile_unreturned_spawn_params(
        self,
        device_key: str,
        program: str,
        args: list[str],
        spawn_token: str,
        pre_spawn_pids: set[int],
        pre_spawn_truncated: bool,
        request_id: str | None = None,
        device: Any = None,
    ) -> dict[str, Any]:
        target_device = device if device is not None else self._device(device_key)
        procs = self._enumerate_processes_full(target_device)

        token_matched_pids: list[int] = []
        suspected_pids: list[int] = []
        for proc in procs:
            pid = int(proc.pid)
            if pid in pre_spawn_pids:
                continue
            token_state = _proc_spawn_token_check(device_key, proc, spawn_token)
            if token_state is True:
                if pid not in token_matched_pids:
                    token_matched_pids.append(pid)
                continue
            if (
                not pre_spawn_truncated
                and len(suspected_pids) < 32
                and _proc_matches_program_and_argv(proc, program, args)
            ):
                suspected_pids.append(pid)

        # Also check Frida pending-spawn queue if supported by the device.
        enum_pending = getattr(target_device, "enumerate_pending_spawn", None)
        if callable(enum_pending):
            try:
                for sp in enum_pending():
                    sp_pid = int(getattr(sp, "pid", 0) or 0)
                    if sp_pid <= 0 or sp_pid in pre_spawn_pids:
                        continue
                    sp_token = getattr(sp, "spawn_token", None) or getattr(sp, "spawnToken", None)
                    if isinstance(sp_token, str) and sp_token == spawn_token:
                        if sp_pid not in token_matched_pids:
                            token_matched_pids.append(sp_pid)
                    elif (
                        not pre_spawn_truncated
                        and sp_pid not in suspected_pids
                        and len(suspected_pids) < 32
                    ):
                        ident = str(getattr(sp, "identifier", "") or "")
                        if ident in (program, os.path.basename(program)):
                            suspected_pids.append(sp_pid)
            except Exception:
                pass

        if token_matched_pids:
            cleaned_pids: list[int] = []
            for pid in token_matched_pids:
                if self._verify_and_kill_token_matched_proc(
                    target_device, device_key, pid, spawn_token
                ):
                    cleaned_pids.append(pid)
                    if request_id:
                        self._emit(
                            {
                                "event": "spawn_cleaned",
                                "requestId": request_id,
                                "pid": pid,
                                "verifiedBy": "spawn_token",
                            }
                        )
            if cleaned_pids:
                return {
                    "status": "cleaned",
                    "verifiedBy": "spawn_token",
                    "cleanedPids": cleaned_pids,
                    "suspectedPids": [],
                }
            return {
                "status": "unconfirmed_kill_failed",
                "cleanedPids": [],
                "suspectedPids": token_matched_pids,
                "reason": "token-matched suspended spawn could not be killed",
            }

        if pre_spawn_truncated:
            return {
                "status": "unconfirmed_truncated",
                "cleanedPids": [],
                "suspectedPids": [],
                "reason": "pre-spawn process baseline exceeded cap; cannot safely identify unreturned spawn without verifiable spawn token",
            }
        if suspected_pids:
            return {
                "status": "unconfirmed_ambiguous",
                "cleanedPids": [],
                "suspectedPids": suspected_pids,
                "reason": "matching new process(es) lack verifiable OMS_FRIDA_SPAWN_TOKEN; refusing unverified kill",
            }
        return {
            "status": "unconfirmed_not_found",
            "cleanedPids": [],
            "suspectedPids": [],
            "reason": "spawn was invoked without returning a PID and no token-verified process was observed",
        }

    def _reconcile_unreturned_spawn(
        self, pending: PendingSpawn, wait_secs: float = 0.5
    ) -> dict[str, Any]:
        with pending.lock:
            if pending.cleaned:
                return {
                    "status": "cleaned",
                    "cleanedPids": (
                        [pending.cleaned_pid] if pending.cleaned_pid is not None else []
                    ),
                    "suspectedPids": [],
                }
            if pending.aborted_before_spawn or not pending.spawn_invoked:
                return {
                    "status": "aborted_before_spawn",
                    "cleanedPids": [],
                    "suspectedPids": [],
                }
            if pending.pid is not None:
                known_pid = pending.pid
            else:
                known_pid = None
            already_started = pending.reconcile_started
            if known_pid is None and not already_started:
                pending.reconcile_started = True
                device = pending.device
                device_key = pending.device_key
                program = pending.program
                args = list(pending.args)
                spawn_token = pending.spawn_token
                pre_spawn_pids = set(pending.pre_spawn_pids)
                pre_spawn_truncated = pending.pre_spawn_truncated
                request_id = pending.request_id

        if known_pid is not None:
            cleaned = self._cleanup_pending_spawn(pending, wait_secs=wait_secs)
            if cleaned is not None:
                return {
                    "status": "cleaned",
                    "cleanedPids": [cleaned],
                    "suspectedPids": [],
                }
            return {
                "status": "unconfirmed_kill_failed",
                "cleanedPids": [],
                "suspectedPids": [known_pid],
                "reason": f"failed verifying/killing suspended spawn pid {known_pid}",
            }

        if already_started:
            if not pending.reconcile_done.is_set() and wait_secs > 0.0:
                pending.reconcile_done.wait(timeout=wait_secs)
            with pending.lock:
                return {
                    "status": pending.reconcile_status or "unconfirmed_wedged",
                    "cleanedPids": (
                        [pending.cleaned_pid] if pending.cleaned_pid is not None else []
                    ),
                    "suspectedPids": list(pending.suspected_pids),
                    "reason": pending.reconcile_reason,
                }

        outcome: dict[str, Any] = {}

        def _runner() -> None:
            try:
                outcome["result"] = self._reconcile_unreturned_spawn_params(
                    device_key=device_key,
                    program=program,
                    args=args,
                    spawn_token=spawn_token,
                    pre_spawn_pids=pre_spawn_pids,
                    pre_spawn_truncated=pre_spawn_truncated,
                    request_id=request_id,
                    device=device,
                )
            except Exception as exc:
                outcome["result"] = {
                    "status": "unconfirmed_error",
                    "cleanedPids": [],
                    "suspectedPids": [],
                    "reason": _truncate_utf8(str(exc), 512),
                }

        worker = threading.Thread(
            target=_runner, name="oms-frida-spawn-reconcile", daemon=True
        )
        worker.start()
        worker.join(timeout=max(0.25, wait_secs))
        if "result" not in outcome:
            res: dict[str, Any] = {
                "status": "unconfirmed_wedged",
                "cleanedPids": [],
                "suspectedPids": [],
                "reason": "device connection wedged during in-worker spawn reconciliation",
            }
        else:
            res = outcome["result"]

        with pending.lock:
            pending.reconcile_status = str(res.get("status") or "unconfirmed_error")
            pending.reconcile_reason = res.get("reason")
            pending.suspected_pids = list(res.get("suspectedPids") or [])
            cleaned_list = list(res.get("cleanedPids") or [])
            if pending.reconcile_status == "cleaned" and cleaned_list:
                pending.cleaned = True
                pending.cleaned_pid = int(cleaned_list[0])
        pending.reconcile_done.set()
        return res

    def _cleanup_all_pending_spawns(self, wait_secs: float = 0.0) -> list[int]:
        with self._state_lock:
            spawns = list(self._pending_spawns.values())
        deadline = time.monotonic() + max(0.0, wait_secs)
        cleaned: list[int] = []
        for pending in spawns:
            emit_aborted = False
            with pending.lock:
                pending.cancelled.set()
                pending.commit_event.set()
                if not pending.spawn_invoked and not pending.aborted_before_spawn:
                    pending.aborted_before_spawn = True
                    emit_aborted = True
            if emit_aborted:
                self._emit(
                    {
                        "event": "spawn_aborted",
                        "requestId": pending.request_id,
                        "phase": "before_spawn",
                    }
                )
            pending.cancel_frida()
            pid = self._cleanup_pending_spawn(pending, wait_secs=0.0)
            if pid is not None and pid not in cleaned:
                cleaned.append(pid)
        if wait_secs > 0.0:
            for pending in spawns:
                with pending.lock:
                    already_aborted = pending.aborted_before_spawn
                if already_aborted:
                    continue
                if pending.cleanup_started and not pending.cleanup_done.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    pending.cleanup_done.wait(timeout=remaining)
                elif not pending.done.is_set() and not pending.cleanup_started and not pending.promoted:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    wait_slice = (
                        min(remaining * 0.5, 1.0)
                        if pending.spawn_invoked and pending.pid is None
                        else remaining
                    )
                    pending.done.wait(timeout=wait_slice)
                    if pending.pid is not None:
                        self._cleanup_pending_spawn(
                            pending, wait_secs=max(0.0, deadline - time.monotonic())
                        )
                    elif pending.spawn_invoked and not pending.cleaned:
                        reconcile_rem = max(0.25, deadline - time.monotonic())
                        self._reconcile_unreturned_spawn(pending, wait_secs=reconcile_rem)
                elif pending.spawn_invoked and pending.pid is None and not pending.cleaned:
                    reconcile_rem = max(0.25, deadline - time.monotonic())
                    self._reconcile_unreturned_spawn(pending, wait_secs=reconcile_rem)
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
            self._prune_detached_sessions_locked()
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
            self._prune_detached_sessions_locked()
        _close_pidfd(old_pidfd)
        return kill_succeeded

    def _cleanup_all_sessions(self) -> None:
        with self._state_lock:
            records = [rec for rec in self._sessions.values() if not rec.detached]
        for record in records:
            self._cleanup_session_record(record, "worker shutdown")
