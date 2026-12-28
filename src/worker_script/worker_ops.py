class Worker(WorkerBase):
    def op_ping(self, _req: dict[str, Any]) -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "fridaVersion": frida.__version__,
            "pinnedDependency": PINNED_FRIDA_DEPENDENCY,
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
                raise WorkerError(
                    f"ambiguous attach target name '{req_name}' matched {len(matches)} processes"
                )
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
        program = req.get("program")
        if not program:
            raise WorkerError("spawn requires program")
        req_id = _normalize_request_id(req.get("id")) or self._next_id("spawn")
        argv = [str(item) for item in (req.get("args") or [])]
        raw_token = req.get("spawnToken")
        spawn_token = (
            str(raw_token).strip()
            if isinstance(raw_token, str) and 8 <= len(raw_token.strip()) <= 128
            else f"oms-spawn-{secrets.token_hex(16)}"
        )
        with self._state_lock:
            pending = self._pending_spawns.get(req_id)
        if pending is None:
            pending = self._register_pending_spawn(
                req_id,
                str(device_key),
                str(program),
                args=argv,
                spawn_token=spawn_token,
            )
        else:
            with pending.lock:
                pending.args = argv
                if isinstance(raw_token, str) and 8 <= len(raw_token.strip()) <= 128:
                    pending.spawn_token = raw_token.strip()

        try:
            if pending.cancelled.is_set() or self._shutting_down.is_set():
                emit_aborted = False
                with pending.lock:
                    if not pending.aborted_before_spawn:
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
                raise WorkerError("spawn cancelled before creating process")

            device = self._device(device_key)
            if (
                _normalize_device_key(str(device_key)) != "local"
                and not _device_guarantees_spawn_cleanup_identity(device)
            ):
                raise WorkerError(
                    "spawn is disabled for this non-local device because it does not guarantee "
                    "a cleanup identity before process creation"
                )
            pre_spawn_pids, pre_spawn_truncated = self._capture_pre_spawn_pids(
                device, str(program)
            )
            with pending.lock:
                pending.device = device
                pending.pre_spawn_pids = set(pre_spawn_pids)
                pending.pre_spawn_truncated = pre_spawn_truncated
                token_for_spawn = pending.spawn_token

            if pending.cancelled.is_set() or self._shutting_down.is_set():
                emit_aborted = False
                with pending.lock:
                    if not pending.aborted_before_spawn:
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
                raise WorkerError("spawn cancelled before creating process")

            # Two-phase acknowledged spawn handshake: report pre-spawn baseline + correlation
            # token and await host `spawn_commit` before ever invoking `device.spawn()`.
            self._emit(
                {
                    "event": "spawn_prepared",
                    "requestId": pending.request_id,
                    "device": str(device_key),
                    "program": str(program),
                    "spawnToken": token_for_spawn,
                    "preSpawnPids": pre_spawn_pids,
                    "preSpawnTruncated": pre_spawn_truncated,
                }
            )
            commit_wait_ms = max(
                200,
                min(int(req.get("commitTimeoutMs") or int(SPAWN_COMMIT_TIMEOUT_SECS * 1000)), 15000),
            )
            pending.commit_event.wait(timeout=commit_wait_ms / 1000.0)
            emit_aborted = False
            with pending.lock:
                if (
                    not pending.committed
                    or pending.cancelled.is_set()
                    or pending.aborted_before_spawn
                    or self._shutting_down.is_set()
                ):
                    if not pending.aborted_before_spawn:
                        pending.aborted_before_spawn = True
                        emit_aborted = True
                    aborted_reason = (
                        "spawn cancelled before host commit"
                        if pending.cancelled.is_set()
                        or pending.aborted_before_spawn
                        or self._shutting_down.is_set()
                        else "spawn aborted: host commit acknowledgment timed out"
                    )
                    should_abort_pre_spawn = True
                else:
                    pending.spawn_invoked = True
                    pending.cancellable = _create_frida_cancellable()
                    cancellable = pending.cancellable
                    aborted_reason = ""
                    should_abort_pre_spawn = False

            if should_abort_pre_spawn:
                if emit_aborted:
                    self._emit(
                        {
                            "event": "spawn_aborted",
                            "requestId": pending.request_id,
                            "phase": "before_spawn",
                        }
                    )
                raise WorkerError(aborted_reason)

            self._emit(
                {
                    "event": "spawn_invoking",
                    "requestId": pending.request_id,
                    "device": str(device_key),
                    "spawnToken": token_for_spawn,
                }
            )

            spawn_target: Any = [program, *argv] if argv else program
            kwargs: dict[str, Any] = {}
            if req.get("cwd"):
                kwargs["cwd"] = req["cwd"]
            spawn_env: dict[str, str] = {}
            if isinstance(req.get("env"), dict):
                for key, val in req["env"].items():
                    spawn_env[str(key)] = str(val)
            spawn_env[SPAWN_TOKEN_ENV_VAR] = token_for_spawn
            kwargs["env"] = spawn_env
            self._hook_output(device, device_key)
            try:
                if cancellable is not None:
                    with cancellable:
                        pid = int(device.spawn(spawn_target, stdio="pipe", **kwargs))
                else:
                    pid = int(device.spawn(spawn_target, stdio="pipe", **kwargs))
            except Exception as exc:
                is_cancel_exc = (
                    pending.cancelled.is_set()
                    or self._shutting_down.is_set()
                    or exc.__class__.__name__ == "OperationCancelledError"
                )
                if is_cancel_exc:
                    self._reconcile_unreturned_spawn(pending, wait_secs=1.0)
                    raise WorkerError(
                        f"spawn cancelled in-flight for {program!r}: {exc}"
                    ) from exc
                with pending.lock:
                    pending.aborted_before_spawn = True
                self._emit(
                    {
                        "event": "spawn_aborted",
                        "requestId": pending.request_id,
                        "phase": "spawn_failed",
                    }
                )
                raise WorkerError(f"spawn failed for {program!r}: {exc}") from exc

            pidfd = _try_open_pidfd(device_key, pid)
            identity = self._capture_process_identity(
                device, device_key, pid, fallback_name=str(program)
            )
            with pending.lock:
                pending.pid = pid
                pending.identity = identity
                pending.pidfd = pidfd

            spawn_event: dict[str, Any] = {
                "event": "spawn_created",
                "requestId": pending.request_id,
                "device": str(device_key),
                "pid": pid,
                "spawnToken": token_for_spawn,
            }
            if identity is not None:
                spawn_event["processIdentity"] = identity.to_dict()
            self._emit(spawn_event)

            if pending.cancelled.is_set() or self._shutting_down.is_set():
                self._cleanup_pending_spawn(pending)
                raise WorkerError(
                    f"spawn cancelled after creating pid {pid}; suspended target cleaned up"
                )

            if cancellable is not None:
                with cancellable:
                    session = device.attach(pid)
            else:
                session = device.attach(pid)
            with pending.lock:
                pending.session = session

            if pending.cancelled.is_set() or self._shutting_down.is_set() or pending.cleanup_started:
                self._cleanup_pending_spawn(pending)
                raise WorkerError(
                    f"spawn cancelled after attaching pid {pid}; suspended target cleaned up"
                )

            record = self._register_session(
                session, device_key, pid, str(program), identity, None, spawned=True
            )
            record.pending_resume = True
            with pending.lock:
                if (
                    pending.cancelled.is_set()
                    or self._shutting_down.is_set()
                    or pending.cleanup_started
                ):
                    should_abort_reg = True
                else:
                    record.pidfd = pending.pidfd
                    pending.pidfd = None
                    pending.record = record
                    should_abort_reg = False
            if should_abort_reg:
                record.pending_resume = False
                self._cleanup_session_record(record, "spawn cancelled")
                with self._state_lock:
                    self._sessions.pop(record.id, None)
                self._cleanup_pending_spawn(pending)
                raise WorkerError(
                    f"spawn cancelled before session registration for pid {pid}; suspended target cleaned up"
                )

            self._install_agent(record)

            with pending.lock:
                if (
                    pending.cancelled.is_set()
                    or self._shutting_down.is_set()
                    or pending.cleanup_started
                ):
                    should_abort = True
                else:
                    pending.promoted = True
                    should_abort = False
            if should_abort:
                self._cleanup_pending_spawn(pending)
                raise WorkerError(
                    f"spawn cancelled during agent installation for pid {pid}; suspended target cleaned up"
                )
            return self._session_info(record)
        except Exception as exc:
            with pending.lock:
                not_invoked = not pending.spawn_invoked and not pending.aborted_before_spawn
                if not_invoked:
                    pending.aborted_before_spawn = True
            if not_invoked:
                self._emit(
                    {
                        "event": "spawn_aborted",
                        "requestId": pending.request_id,
                        "phase": "before_spawn",
                    }
                )
            self._cleanup_pending_spawn(pending)
            if isinstance(exc, WorkerError):
                raise
            raise WorkerError(f"spawn setup failed for {program!r}: {exc}") from exc
        finally:
            pending.done.set()
            self._prune_cancelled_request(pending.request_id)
            with self._state_lock:
                self._prune_pending_spawns_locked()

    def op_spawn_commit(self, req: dict[str, Any]) -> dict[str, Any]:
        target_id = _normalize_request_id(req.get("targetId"))
        if not target_id:
            return {"committed": False, "targetId": ""}
        with self._state_lock:
            pending = self._pending_spawns.get(target_id)
            is_cancelled = target_id in self._cancelled_requests or self._shutting_down.is_set()
        if pending is None:
            return {"committed": False, "targetId": target_id}
        with pending.lock:
            if (
                is_cancelled
                or pending.cancelled.is_set()
                or pending.done.is_set()
                or pending.aborted_before_spawn
            ):
                pending.commit_event.set()
                return {"committed": False, "targetId": target_id}
            pending.committed = True
            pending.commit_event.set()
        return {"committed": True, "targetId": target_id}

    def op_cancel(self, req: dict[str, Any]) -> dict[str, Any]:
        target_id = _normalize_request_id(req.get("targetId"))
        wait_ms = max(50, min(int(req.get("waitMs") or 2000), 15000))
        if not target_id:
            return {
                "cancelled": False,
                "cleanedPids": [],
                "abortedBeforeSpawn": False,
                "stillInFlight": False,
            }
        with self._state_lock:
            pending = self._pending_spawns.get(target_id)
        self._record_cancelled_request(target_id)
        if pending is None:
            return {
                "cancelled": True,
                "targetId": target_id,
                "cleanedPids": [],
                "abortedBeforeSpawn": False,
                "stillInFlight": False,
            }

        deadline = time.monotonic() + (wait_ms / 1000.0)
        emit_aborted = False
        already_aborted = False
        with pending.lock:
            pending.cancelled.set()
            pending.commit_event.set()
            if not pending.spawn_invoked:
                if not pending.aborted_before_spawn:
                    pending.aborted_before_spawn = True
                    emit_aborted = True
                already_aborted = True
        if emit_aborted:
            self._emit(
                {
                    "event": "spawn_aborted",
                    "requestId": pending.request_id,
                    "phase": "before_spawn",
                }
            )
        pending.cancel_frida()
        reconcile_res: dict[str, Any] | None = None
        if already_aborted:
            cleaned_pid = None
        else:
            cleaned_pid = self._cleanup_pending_spawn(
                pending, wait_secs=max(0.0, deadline - time.monotonic())
            )
            if (
                cleaned_pid is None
                and not pending.done.is_set()
                and not pending.cleanup_started
                and not pending.promoted
            ):
                rem = max(0.0, deadline - time.monotonic())
                if rem > 0.0:
                    with pending.lock:
                        needs_reconcile_headroom = pending.spawn_invoked and pending.pid is None
                    wait_slice = min(rem * 0.5, 1.0) if needs_reconcile_headroom else rem
                    pending.done.wait(timeout=wait_slice)
                cleaned_pid = self._cleanup_pending_spawn(
                    pending, wait_secs=max(0.0, deadline - time.monotonic())
                )
                if cleaned_pid is None:
                    with pending.lock:
                        should_reconcile = (
                            pending.spawn_invoked
                            and pending.pid is None
                            and not pending.cleaned
                            and not pending.aborted_before_spawn
                        )
                    if should_reconcile:
                        reconcile_rem = max(0.25, deadline - time.monotonic())
                        reconcile_res = self._reconcile_unreturned_spawn(
                            pending, wait_secs=reconcile_rem
                        )
            elif (
                cleaned_pid is None
                and pending.spawn_invoked
                and pending.pid is None
                and not pending.cleaned
                and not pending.aborted_before_spawn
            ):
                reconcile_rem = max(0.25, deadline - time.monotonic())
                reconcile_res = self._reconcile_unreturned_spawn(
                    pending, wait_secs=reconcile_rem
                )

        with pending.lock:
            final_cleaned = pending.cleaned_pid
            pending_pid = pending.pid
            aborted_before_spawn = pending.aborted_before_spawn
            reconcile_status = pending.reconcile_status or (
                reconcile_res.get("status") if reconcile_res else None
            )
            reconcile_reason = pending.reconcile_reason or (
                reconcile_res.get("reason") if reconcile_res else None
            )
            suspected_pids = list(pending.suspected_pids)
            still_in_flight = (
                (
                    not pending.done.is_set()
                    and not pending.cleanup_started
                    and not pending.cleaned
                    and not pending.aborted_before_spawn
                )
                or (pending.cleanup_started and not pending.cleanup_done.is_set())
            )
        if pending.is_finished():
            self._prune_cancelled_request(target_id)
            with self._state_lock:
                self._prune_pending_spawns_locked()
        return {
            "cancelled": True,
            "targetId": target_id,
            "cleanedPids": [final_cleaned] if final_cleaned is not None else [],
            "pendingPid": pending_pid,
            "abortedBeforeSpawn": aborted_before_spawn,
            "reconcileStatus": reconcile_status,
            "reconcileReason": reconcile_reason,
            "suspectedPids": suspected_pids,
            "stillInFlight": still_in_flight,
        }

    def op_reconcile_spawn(self, req: dict[str, Any]) -> dict[str, Any]:
        device_key = str(req.get("device") or "local")
        program = str(req.get("program") or "")
        spawn_token = str(req.get("spawnToken") or "").strip()
        if not program or not spawn_token:
            raise WorkerError("reconcile_spawn requires program and spawnToken")
        args = [str(item) for item in (req.get("args") or [])]
        raw_pre = req.get("preSpawnPids") or []
        pre_spawn_pids: set[int] = set()
        if isinstance(raw_pre, list):
            for entry in raw_pre[:HARD_MAX_PRE_SPAWN_PIDS]:
                try:
                    pre_spawn_pids.add(int(entry))
                except (TypeError, ValueError):
                    pass
        pre_spawn_truncated = bool(req.get("preSpawnTruncated"))
        orig_req_id = _normalize_request_id(req.get("requestId")) or None
        return self._reconcile_unreturned_spawn_params(
            device_key=device_key,
            program=program,
            args=args,
            spawn_token=spawn_token,
            pre_spawn_pids=pre_spawn_pids,
            pre_spawn_truncated=pre_spawn_truncated,
            request_id=orig_req_id,
        )

    def op_cleanup_spawn(self, req: dict[str, Any]) -> dict[str, Any]:
        device_key = req.get("device") or "local"
        raw_pid = req.get("pid")
        if raw_pid is None or int(raw_pid) <= 0:
            raise WorkerError("cleanup_spawn requires positive pid")
        pid = int(raw_pid)
        expected = req.get("expectedIdentity")
        device = self._device(device_key)
        pinned = self._identity_from_dict(expected, pid)
        pidfd = _try_open_pidfd(device_key, pid)
        self._kill_pid_verified(
            device, device_key, pid, pinned, pidfd, verify_before_pidfd_kill=True
        )
        return {"cleaned": pid}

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
        wrapped_source = _wrap_user_rpc_script(source, self._max_rpc_result_bytes)
        script = record.session.create_script(wrapped_source, name=name)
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
        result = fn(*args)
        _check_result_bounds(result, self._max_rpc_result_bytes, "rpc")
        return result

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
        result = self._agent_call(req, "evaluate", source, self._max_rpc_result_bytes)
        _check_result_bounds(result, self._max_rpc_result_bytes, "eval")
        return result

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

    def op_shutdown(self, req: dict[str, Any]) -> Any:
        wait_ms = max(0, min(int(req.get("waitMs") or 2000), 15000))
        self._shutting_down.set()
        cleaned_pids = self._cleanup_all_pending_spawns(wait_secs=wait_ms / 1000.0)
        self._cleanup_all_sessions()
        self._shutdown_wait_completed = True
        return {"shutdown": True, "cleanedPids": cleaned_pids}

    def dispatch(self, request: dict[str, Any]) -> Any:
        op = request.get("op")
        if op not in ("ping", "cancel", "spawn_commit", "shutdown"):
            self._verify_pinned_frida_version()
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

    def _dispatch_worker_loop(self, work_queue: BoundedDispatchQueue) -> None:
        while True:
            item = work_queue.get()
            if item is None:
                return
            request_id, request, _frame_bytes = item
            req_id_str = _normalize_request_id(request_id)
            try:
                is_cancelled = (
                    self._is_cancelled_request(req_id_str) or self._shutting_down.is_set()
                )
                with self._state_lock:
                    pending = self._pending_spawns.get(req_id_str) if req_id_str else None
                if is_cancelled:
                    if pending is not None:
                        emit_aborted = False
                        with pending.lock:
                            if not pending.aborted_before_spawn:
                                pending.aborted_before_spawn = True
                                emit_aborted = True
                        pending.cancelled.set()
                        pending.commit_event.set()
                        pending.done.set()
                        if emit_aborted:
                            self._emit(
                                {
                                    "event": "spawn_aborted",
                                    "requestId": pending.request_id,
                                    "phase": "before_spawn",
                                }
                            )
                        with self._state_lock:
                            self._prune_pending_spawns_locked()
                    self._emit_error(request_id, "request cancelled before dispatch")
                    continue
                try:
                    result = self.dispatch(request)
                    self._emit({"id": request_id, "ok": True, "result": result})
                except WorkerError as exc:
                    self._emit_error(request_id, str(exc))
                except Exception as exc:
                    self._emit_error(request_id, str(exc))
            finally:
                self._complete_dispatch_request(request_id)

    def _finalize_cleanup(self) -> None:
        self._shutting_down.set()
        if getattr(self, "_shutdown_wait_completed", False):
            wait_secs = 0.0
        else:
            self._shutdown_wait_completed = True
            wait_secs = 2.0
        self._cleanup_all_pending_spawns(wait_secs=wait_secs)
        self._cleanup_all_sessions()

    def serve(self) -> None:
        atexit.register(self._finalize_cleanup)

        def _handle_signal(_signum: int, _frame: Any) -> None:
            # Never acquire non-reentrant locks inside a signal handler; raising SystemExit
            # unwinds `serve()`'s `finally:` block safely outside signal context.
            self._shutting_down.set()
            raise SystemExit(0)

        for sig_name in ("SIGTERM", "SIGINT"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle_signal)
                except (OSError, ValueError):
                    pass

        work_queue = BoundedDispatchQueue(
            self._max_dispatch_queue, self._max_dispatch_queue_bytes
        )
        worker_thread = threading.Thread(
            target=self._dispatch_worker_loop,
            args=(work_queue,),
            name="oms-frida-dispatch",
            daemon=True,
        )
        worker_thread.start()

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
                op = request.get("op")
                if op == "cancel":
                    try:
                        res = self.op_cancel(request)
                        self._emit({"id": request_id, "ok": True, "result": res})
                    except Exception as exc:
                        self._emit_error(request_id, str(exc))
                    continue
                if op == "spawn_commit":
                    try:
                        res = self.op_spawn_commit(request)
                        self._emit({"id": request_id, "ok": True, "result": res})
                    except Exception as exc:
                        self._emit_error(request_id, str(exc))
                    continue
                if op == "shutdown":
                    try:
                        res = self.op_shutdown(request)
                        self._emit({"id": request_id, "ok": True, "result": res})
                    except Exception as exc:
                        self._emit_error(request_id, str(exc))
                    break
                if not self._register_dispatch_request(request_id):
                    self._emit_error(request_id, "duplicate in-flight request id")
                    continue
                registered_spawn_id: str | None = None
                if op == "spawn":
                    norm_spawn_id = _normalize_request_id(request_id)
                    if norm_spawn_id:
                        try:
                            raw_tok = request.get("spawnToken")
                            tok = (
                                str(raw_tok).strip()
                                if isinstance(raw_tok, str) and 8 <= len(raw_tok.strip()) <= 128
                                else None
                            )
                            self._register_pending_spawn(
                                norm_spawn_id,
                                str(request.get("device") or "local"),
                                str(request.get("program") or ""),
                                args=[str(item) for item in (request.get("args") or [])],
                                spawn_token=tok,
                            )
                            registered_spawn_id = norm_spawn_id
                        except WorkerError as exc:
                            self._complete_dispatch_request(request_id)
                            self._emit(
                                {
                                    "event": "spawn_aborted",
                                    "requestId": norm_spawn_id,
                                    "phase": "before_spawn",
                                }
                            )
                            self._emit_error(request_id, str(exc))
                            continue
                try:
                    frame_bytes = len(raw_line.rstrip(b"\r\n"))
                    work_queue.put_nowait((request_id, request), frame_bytes)
                except queue.Full:
                    if registered_spawn_id is not None:
                        self._remove_pending_spawn(registered_spawn_id)
                        self._emit(
                            {
                                "event": "spawn_aborted",
                                "requestId": registered_spawn_id,
                                "phase": "before_spawn",
                            }
                        )
                    self._complete_dispatch_request(request_id)
                    self._emit_error(
                        request_id,
                        "worker dispatch queue capacity exceeded "
                        f"({self._max_dispatch_queue} requests / "
                        f"{self._max_dispatch_queue_bytes} bytes); backpressure rejected request",
                    )
        finally:
            self._shutting_down.set()
            while True:
                try:
                    queued_item = work_queue.get_nowait()
                except queue.Empty:
                    break
                if queued_item is not None:
                    q_req_id, _, _ = queued_item
                    q_id_str = _normalize_request_id(q_req_id)
                    if q_id_str:
                        with self._state_lock:
                            q_pending = self._pending_spawns.get(q_id_str)
                        if q_pending is not None:
                            with q_pending.lock:
                                q_pending.aborted_before_spawn = True
                            q_pending.cancelled.set()
                            q_pending.commit_event.set()
                            q_pending.done.set()
                    self._complete_dispatch_request(q_req_id)
            try:
                work_queue.put_nowait(None)
            except queue.Full:
                pass
            self._finalize_cleanup()


if __name__ == "__main__":
    Worker().serve()
