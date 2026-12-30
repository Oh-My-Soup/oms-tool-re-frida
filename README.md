# oms-tool-re-frida

Live process dynamic instrumentation tool for [OMS](https://github.com/Oh-My-Soup/oms-next), powered by a confined Frida stdio JSON-RPC worker.

## Actions

The tool is named `frida` and supports 27 actions:

- Discovery and inspection (read-only, `SchedulingClass::Read`, `ApprovalSeverity::Low`): `devices`, `processes`, `applications`, `sessions`, `messages`, `modules`, `exports`, `symbols`, `ranges`, `threads`, `resolve`, `read`, `scan`, `hooks`
- Invasive instrumentation and mutation (`SchedulingClass::Exec`, `ApprovalSeverity::Critical`): `attach`, `spawn`, `resume`, `kill`, `load`, `call`, `eval`, `write`, `hook`
- Session and worker teardown (`SchedulingClass::Exec`, `ApprovalSeverity::High`): `detach`, `unload`, `unhook`, `stop`

## Security Boundaries

- `#![forbid(unsafe_code)]` across library and binary crates.
- `trust_class = "confined_native"` in `oms-module.toml`.
- Fail-closed capability enforcement on every invocation: empty `granted_capabilities` or missing required handles (`workspace-root`, `frida-worker`, and `frida-exec` for non-read-only actions) returns `CapabilityDenied`.
- Session ownership fencing binds each attached or spawned Frida session (and its scripts and hooks) to the calling OMS `SessionId`, preventing cross-session interference or enumeration.
- Strict `WorkspaceBoundary` and `ConfinedRoot` confinement on workspace script files, local spawn targets, working directories, and interpreter overrides.
- Clean-environment worker spawning via `oms-confinement` (`spawn_confined_with_stdio`) with bounded NDJSON framing, message ring buffers, memory read/scan caps, and per-call RPC deadlines.
- Spawn is restricted to workspace-contained local executables through the tool API. The worker also fails closed before non-local `device.spawn()` unless the trusted Frida device binding guarantees cleanup identity before process creation.
- Pre-output redaction scrubs high-confidence secret patterns and caller-registered literals from memory dumps (both hex and ASCII views) and structured responses before returning tool output.

## Permissions

- Files: read and list the workspace, including subdirectories (`workspace-root`)
- Processes: spawn confined Frida worker (`frida-worker`) and execute invasive instrumentation (`frida-exec`), without network access by default

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test --workspace --all-features
```

## License

[MIT](LICENSE)
