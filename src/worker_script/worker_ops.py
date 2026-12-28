class Worker(WorkerBase):
    def op_ping(self, _req: dict[str, Any]) -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "fridaVersion": frida.__version__,
            "python": sys.version.split()[0],
            "executable": sys.executable,
        }

    def op_devices(self, _req: dict[str, Any]) -> Any:
        out = []
        for dev in frida.enumerate_devices():
            out.append({"id": dev.id, "name": dev.name, "type": str(dev.type)})
            if len(out) >= HARD_MAX_LIST_LIMIT:
                break
        return out

    def op_processes(self, req: dict[str, Any]) -> Any:
        device_key = req.get("device") or "local"
        device = self._device(device_key)
        needle = (req.get("filter") or "").lower()
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        out = []
        for proc in self._enumerate_processes_full(device):
            if needle and needle not in proc.name.lower() and needle != str(proc.pid):
                continue
            out.append(self._identity_from_proc(device_key, proc).to_dict())
            if len(out) >= limit:
                break
        return out

    def op_applications(self, req: dict[str, Any]) -> Any:
        device = self._device(req.get("device"))
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        out = []
        for app in device.enumerate_applications():
            entry: dict[str, Any] = {"identifier": app.identifier, "name": app.name}
            if getattr(app, "pid", 0):
                entry["pid"] = app.pid
            out.append(entry)
            if len(out) >= limit:
                break
        return out

    def op_inspect_target(self, req: dict[str, Any]) -> Any:
        device_key = req.get("device") or "local"
        device = self._device(device_key)
        pid = req.get("pid")
        name = req.get("name")
        if pid is None and not name:
            raise WorkerError("inspect_target requires pid or name")
        out = []
        if pid is not None:
            pid_int = int(pid)
            for proc in self._enumerate_processes_full(device, pids=[pid_int]):
                identity = self._identity_from_proc(device_key, proc)
                if name and identity.name != str(name):
                    continue
                out.append(identity.to_dict())
        else:
            wanted = str(name)
            for proc in self._enumerate_processes_full(device):
                if proc.name != wanted:
                    continue
                out.append(self._identity_from_proc(device_key, proc).to_dict())
                if len(out) >= 32:
                    break
        return out

    def op_attach(self, req: dict[str, Any]) -> Any:
        device_key = req.get("device") or "local"
        device = self._device(device_key)
        req_pid = req.get("pid")
        req_name = req.get("name")
        expected = req.get("expectedIdentity")
        if req_pid is None and not req_name:
            raise WorkerError("attach requires pid or name")

        if req_pid is not None:
            target_pid = int(req_pid)
            pre_identity = self._capture_process_identity(device, device_key, target_pid, req_name)
        else:
            matches = [
                self._identity_from_proc(device_key, proc)
                for proc in self._enumerate_processes_full(device)
                if proc.name == str(req_name)
            ]
            if not matches:
                raise WorkerError(f"process not found: {req_name}")
            if len(matches) > 1:
                raise WorkerError(f"ambiguous attach target name '{req_name}' matched {len(matches)} processes")
            pre_identity = matches[0]
            target_pid = pre_identity.pid

        self._verify_expected_identity(pre_identity, expected)
        pidfd = _try_open_pidfd(device_key, target_pid)
        session: Any = None
        record: SessionRecord | None = None
        try:
            session = device.attach(target_pid)
            resolved_pid = (
                int(session.pid) if hasattr(session, "pid") and session.pid else target_pid
            )
            if _pidfd_has_exited(pidfd):
                raise WorkerError(
                    f"target process pid {target_pid} exited during attach (possible PID reuse)"
                )
            post_identity = self._capture_process_identity(
                device, device_key, resolved_pid, pre_identity.name if pre_identity else req_name
            )
            self._verify_expected_identity(post_identity, expected)
            if pre_identity is not None and post_identity is not None:
                if (
                    pre_identity.start_time is not None
                    and post_identity.start_time != pre_identity.start_time
                ):
                    raise WorkerError(
                        f"target process startTime changed during attach for pid {resolved_pid} (PID reuse detected)"
                    )
                if (
                    pre_identity.executable_path is not None
                    and post_identity.executable_path != pre_identity.executable_path
                ):
                    raise WorkerError(
                        f"target executablePath changed during attach for pid {resolved_pid} (PID reuse detected)"
                    )
            pinned = post_identity or pre_identity
            resolved_name = pinned.name if pinned is not None else req_name
            record = self._register_session(
                session, device_key, resolved_pid, resolved_name, pinned, pidfd, spawned=False
            )
            pidfd = None
            self._install_agent(record)
            return self._session_info(record)
        except Exception as exc:
            if record is not None:
                self._cleanup_session_record(record, "attach failed")
                with self._state_lock:
                    self._sessions.pop(record.id, None)
            elif session is not None:
                try:
                    session.detach()
                except Exception:
                    pass
            _close_pidfd(pidfd)
            if isinstance(exc, WorkerError):
                raise
            raise WorkerError(f"attach failed for pid {target_pid}: {exc}") from exc

    def op_spawn(self, req: dict[str, Any]) -> Any:
        device_key = req.get("device") or "local"
        device = self._device(device_key)
        program = req.get("program")
        if not program:
            raise WorkerError("spawn requires program")
        argv = req.get("args") or []
        spawn_target: Any = [program, *argv] if argv else program
        kwargs: dict[str, Any] = {}
        if req.get("cwd"):
            kwargs["cwd"] = req["cwd"]
        if req.get("env"):
            kwargs["env"] = req["env"]
        self._hook_output(device, device_key)
        try:
            pid = int(device.spawn(spawn_target, stdio="pipe", **kwargs))
        except Exception as exc:
            raise WorkerError(f"spawn failed for {program!r}: {exc}") from exc

        pidfd = _try_open_pidfd(device_key, pid)
        identity = self._capture_process_identity(device, device_key, pid, fallback_name=str(program))
        session: Any = None
        record: SessionRecord | None = None
        try:
            session = device.attach(pid)
            record = self._register_session(
                session, device_key, pid, str(program), identity, pidfd, spawned=True
            )
            pidfd = None
            record.pending_resume = True
            self._install_agent(record)
            return self._session_info(record)
        except Exception as exc:
            if record is not None:
                self._cleanup_session_record(record, "spawn failed")
                with self._state_lock:
                    self._sessions.pop(record.id, None)
            else:
                if session is not None:
                    try:
                        session.detach()
                    except Exception:
                        pass
                try:
                    self._kill_pid_verified(device, device_key, pid, identity, pidfd)
                except Exception:
                    _close_pidfd(pidfd)
            if isinstance(exc, WorkerError):
                raise
            raise WorkerError(f"spawn setup failed for {program!r}: {exc}") from exc

    def op_resume(self, req: dict[str, Any]) -> Any:
        record = self._require_session(req.get("session"))
        if not record.pending_resume:
            raise WorkerError(f"session {record.id} is not pending resume")
        self._verify_live_identity(record, "resume")
        self._device(record.device_id).resume(record.pid)
        record.pending_resume = False
        return self._session_info(record)

    def op_kill(self, req: dict[str, Any]) -> Any:
        record = self._require_session(req.get("session"))
        self._kill_verified_record(record, verify_first=True)
        try:
            record.session.detach()
        except Exception:
            pass
        with self._state_lock:
            record.detached = "killed by request"
            record.pending_resume = False
            for script_id in list(record.scripts):
                self._script_owner.pop(script_id, None)
            record.scripts.clear()
            record.agent = None
        return {"killed": record.pid}

    def op_detach(self, req: dict[str, Any]) -> Any:
        record = self._require_session(req.get("session"))
        self._cleanup_session_record(record, "detached by request")
        return {"detached": record.id}

    def op_sessions(self, _req: dict[str, Any]) -> Any:
        with self._state_lock:
            records = list(self._sessions.values())
            sessions = [self._session_info(record) for record in records]
            scripts = [
                {"id": script.id, "session": record.id, "name": script.name}
                for record in records
                for script in record.scripts.values()
            ]
            pending = len(self._messages)
        hooks = []
        for record in records:
            if record.agent is None or record.detached:
                continue
            try:
                for hook in record.agent.exports_sync.hooks():
                    hook["session"] = record.id
                    hooks.append(hook)
                    if len(hooks) >= HARD_MAX_LIST_LIMIT:
                        break
            except Exception:
                pass
        return {
            "fridaVersion": frida.__version__,
            "python": sys.executable,
            "sessions": sessions,
            "scripts": scripts,
            "hooks": hooks,
            "pendingMessages": pending,
        }

    def op_load(self, req: dict[str, Any]) -> Any:
        record = self._require_session(req.get("session"))
        source = req.get("source")
        if not isinstance(source, str) or not source:
            raise WorkerError("load requires source")
        if len(source.encode("utf-8")) > self._max_script_source_bytes:
            raise WorkerError(f"script source exceeds {self._max_script_source_bytes} byte cap")
        script_id = self._next_id("script")
        name = req.get("name") or script_id
        script = record.session.create_script(source, name=name)
        script.on("message", self._script_listener(record.id, script_id))
        script.load()
        with self._state_lock:
            record.scripts[script_id] = ScriptRecord(script_id, str(name), script)
            self._script_owner[script_id] = record.id
        return {"id": script_id, "session": record.id, "name": name}

    def op_unload(self, req: dict[str, Any]) -> Any:
        script_id = req.get("script")
        with self._state_lock:
            owner = self._script_owner.get(script_id or "")
            record = self._sessions.get(owner or "")
            script_record = record.scripts.get(script_id) if record else None
        if script_record is None or record is None:
            raise WorkerError(f"unknown script: {script_id}")
        script_record.script.unload()
        with self._state_lock:
            record.scripts.pop(script_id, None)
            self._script_owner.pop(script_id, None)
        return {"unloaded": script_id}

    def op_call(self, req: dict[str, Any]) -> Any:
        script_id = req.get("script")
        method = req.get("method")
        if not method:
            raise WorkerError("call requires method")
        args = _validate_call_args(req.get("args"))
        with self._state_lock:
            owner = self._script_owner.get(script_id or "")
            record = self._sessions.get(owner or "")
            script_record = record.scripts.get(script_id) if record else None
        if script_record is None:
            raise WorkerError(f"unknown script: {script_id}")
        try:
            fn = getattr(script_record.script.exports_sync, method)
        except AttributeError as exc:
            raise WorkerError(f"script {script_id} exports no rpc method '{method}'") from exc
        return fn(*args)

    def _agent_call(self, req: dict[str, Any], method: str, *args: Any) -> Any:
        record = self._require_session(req.get("session"))
        agent = self._require_agent(record)
        try:
            return getattr(agent.exports_sync, method)(*args)
        except Exception as exc:
            if exc.__class__.__name__ == "RPCException":
                raise WorkerError(str(exc)) from exc
            raise

    def op_modules(self, req: dict[str, Any]) -> Any:
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        return self._agent_call(req, "modules", req.get("filter"), limit)

    def op_exports(self, req: dict[str, Any]) -> Any:
        module = req.get("module")
        if not module:
            raise WorkerError("exports requires module")
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        return self._agent_call(req, "exports", module, req.get("filter"), limit)

    def op_symbols(self, req: dict[str, Any]) -> Any:
        module = req.get("module")
        if not module:
            raise WorkerError("symbols requires module")
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        return self._agent_call(req, "symbols", module, req.get("filter"), limit)

    def op_ranges(self, req: dict[str, Any]) -> Any:
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        return self._agent_call(req, "ranges", req.get("protection"), limit)

    def op_threads(self, req: dict[str, Any]) -> Any:
        return self._agent_call(req, "threads")

    def op_resolve(self, req: dict[str, Any]) -> Any:
        spec = req.get("target")
        if not spec:
            raise WorkerError("resolve requires target")
        return self._agent_call(req, "resolve", spec)

    def op_read(self, req: dict[str, Any]) -> Any:
        spec = req.get("target")
        size = int(req.get("size") or 0)
        if not spec:
            raise WorkerError("read requires target")
        if size <= 0 or size > self._max_read_bytes:
            raise WorkerError(f"read size {size} out of bounds (1..={self._max_read_bytes})")
        return self._agent_call(req, "read", spec, size)

    def op_write(self, req: dict[str, Any]) -> Any:
        spec = req.get("target")
        data = req.get("data")
        if not spec or not data:
            raise WorkerError("write requires target and hex data")
        text_data = str(data)
        if len(text_data) > self._max_write_bytes * 4:
            raise WorkerError(f"write payload exceeds {self._max_write_bytes} byte cap")
        hex_digits = 0
        for ch in text_data:
            if ch in "0123456789abcdefABCDEF":
                hex_digits += 1
            elif ch not in " \t\r\n:":
                raise WorkerError("write payload contains non-hex characters")
        if hex_digits == 0 or hex_digits % 2 != 0:
            raise WorkerError("write payload must contain a non-empty even number of hex digits")
        if hex_digits // 2 > self._max_write_bytes:
            raise WorkerError(f"write payload exceeds {self._max_write_bytes} byte cap")
        return self._agent_call(req, "write", spec, text_data)

    def op_scan(self, req: dict[str, Any]) -> Any:
        spec = req.get("target")
        pattern = req.get("pattern")
        size = int(req.get("size") or 0)
        if not spec or not pattern:
            raise WorkerError("scan requires target and pattern")
        if size <= 0 or size > self._max_scan_bytes:
            raise WorkerError(f"scan size {size} out of bounds (1..={self._max_scan_bytes})")
        limit = max(1, min(int(req.get("limit") or HARD_MAX_LIST_LIMIT), HARD_MAX_LIST_LIMIT))
        return self._agent_call(req, "scan", spec, size, pattern, limit)

    def op_hook(self, req: dict[str, Any]) -> Any:
        spec = req.get("target")
        if not spec:
            raise WorkerError("hook requires target")
        options = {
            "nargs": req.get("nargs") or 0,
            "strings": req.get("strings") or [],
            "backtrace": bool(req.get("backtrace")),
            "retval": req.get("retval") is not False,
        }
        result = self._agent_call(req, "hook", spec, options)
        result["session"] = req.get("session")
        return result

    def op_unhook(self, req: dict[str, Any]) -> Any:
        hook_id = req.get("hook")
        if not hook_id:
            raise WorkerError("unhook requires hook")
        return self._agent_call(req, "unhook", str(hook_id))

    def op_hooks(self, req: dict[str, Any]) -> Any:
        hooks = self._agent_call(req, "hooks")
        for hook in hooks:
            hook["session"] = req.get("session")
        return hooks

    def op_eval(self, req: dict[str, Any]) -> Any:
        source = req.get("source")
        if not isinstance(source, str) or not source:
            raise WorkerError("eval requires source")
        if len(source.encode("utf-8")) > self._max_script_source_bytes:
            raise WorkerError(f"eval source exceeds {self._max_script_source_bytes} byte cap")
        return self._agent_call(req, "evaluate", source)

    def op_messages(self, req: dict[str, Any]) -> Any:
        limit = max(1, min(int(req.get("limit") or 200), self._max_buffered_messages))
        session_filter = req.get("session")
        since = int(req.get("since") or 0)
        with self._state_lock:
            selected = [
                message
                for message, _size in self._messages
                if message["seq"] > since
                and (not session_filter or message["session"] == session_filter)
            ]
            trimmed = selected[:limit]
            dropped = self._dropped
            if req.get("clear"):
                returned_sequences = {message["seq"] for message in trimmed}
                keep: list[tuple[dict[str, Any], int]] = []
                total_bytes = 0
                for entry in self._messages:
                    if entry[0]["seq"] not in returned_sequences:
                        keep.append(entry)
                        total_bytes += entry[1]
                self._messages.clear()
                self._messages.extend(keep)
                self._buffered_bytes = total_bytes
                self._dropped = 0
        return {
            "messages": trimmed,
            "returned": len(trimmed),
            "matched": len(selected),
            "dropped": dropped,
            "cursor": trimmed[-1]["seq"] if trimmed else since,
        }

    def op_shutdown(self, _req: dict[str, Any]) -> Any:
        self._cleanup_all_sessions()
        return {"shutdown": True}

    def dispatch(self, request: dict[str, Any]) -> Any:
        op = request.get("op")
        handler = getattr(self, f"op_{op}", None) if isinstance(op, str) else None
        if handler is None:
            raise WorkerError(f"unknown op: {op}")
        return handler(request)

    def _read_bounded_stdin_line(self) -> tuple[bytes | None, bool]:
        stream = sys.stdin.buffer
        raw = stream.readline(self._max_frame_bytes + 1)
        if not raw:
            return (None, False)
        if len(raw) > self._max_frame_bytes and not raw.endswith(b"\n"):
            while True:
                discard = stream.readline(65536)
                if not discard or discard.endswith(b"\n"):
                    break
            return (b"", True)
        if len(raw.rstrip(b"\r\n")) > self._max_frame_bytes:
            return (b"", True)
        return (raw, False)

    def serve(self) -> None:
        atexit.register(self._cleanup_all_sessions)

        def _handle_signal(_signum: int, _frame: Any) -> None:
            self._cleanup_all_sessions()
            raise SystemExit(0)

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle_signal)
                except (OSError, ValueError):
                    pass

        try:
            while True:
                raw_line, oversized = self._read_bounded_stdin_line()
                if raw_line is None:
                    break
                if oversized:
                    self._emit_error(
                        None, f"inbound request frame exceeded {self._max_frame_bytes} byte cap"
                    )
                    continue
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    request = json.loads(line)
                except json.JSONDecodeError as exc:
                    self._emit_error(None, f"malformed request: {exc}")
                    continue
                if not isinstance(request, dict):
                    self._emit_error(None, "request frame must be a JSON object")
                    continue
                request_id = request.get("id")
                try:
                    result = self.dispatch(request)
                    self._emit({"id": request_id, "ok": True, "result": result})
                except WorkerError as exc:
                    self._emit_error(request_id, str(exc))
                except Exception as exc:
                    self._emit_error(request_id, str(exc))
                if request.get("op") == "shutdown":
                    break
        finally:
            self._cleanup_all_sessions()


if __name__ == "__main__":
    Worker().serve()
