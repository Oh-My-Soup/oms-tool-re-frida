//! Comprehensive security regression tests covering all 7 review blockers:
//! 1. No lazy JS injection on read actions (eager agent install on attach/spawn).
//! 2. Target-bound `frida-attach:<id>` / `frida-kill:<id>` + stable target allowlist (no bare
//!    `frida-exec` attach/kill).
//! 3. Persistent remote origin & monotonic worker generation reauthorization + confined remote
//!    worker policies.
//! 4. Async lifecycle fencing & atomic capacity reservations eliminating attach/stop/start/load
//!    TOCTOU races.
//! 5. Pinned process identity preventing numeric-PID reuse + suspended spawn cleanup.
//! 6. Pre-allocation `call_args` & stopping `Memory.scan` / bounded hook string checks (`CS-37`).
//! 7. Separate `TrustClass::PrivilegedService` classification for `--unconfined` /
//!    `CleanEnvProcess` + full error redaction across tool & Protobuf RPC boundaries (`CS-55`).

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "integration security regression tests"
)]

use std::{fs, path::Path, sync::Arc, time::Duration};

use oms_contracts::{
    ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, CapabilitySpec,
    ConnectionEpoch, ContentBlock, ContentDigest, ContractSlot, FsConstraints, LeaseEpoch,
    LogicalCallId, ModuleManifest, NetworkProtocol, PolicyEpoch, RedirectPolicy, ResourceHandleId,
    SessionId, ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, RpcToolClient, SdkError,
    Tool, ToolExecutionContext, default_handshake_info,
};
use oms_tool_re_frida::{
    FRIDA_AGENT_SOURCE, FRIDA_EXEC_HANDLE, FRIDA_PINNED_DEPENDENCY, FRIDA_PINNED_VERSION,
    FRIDA_PROTOCOL_VERSION, FRIDA_TOOL_ID, FRIDA_WORKER_HANDLE, FRIDA_WORKER_SCRIPT,
    FridaAttachTargetRule, FridaError, FridaExecutionMode, FridaMessageKind, FridaProcessInfo,
    FridaTool, FridaToolConfig, FridaWorkerSupervisor, MAX_CALL_ARG_DEPTH, MAX_CALL_ARGS,
    MAX_CALL_ARGS_BYTES, MODULE_ID, MODULE_VERSION, MockFridaWorkerTransport, REDACTED_PLACEHOLDER,
    UNCONFINED_MODULE_ID, WORKSPACE_ROOT_HANDLE, WorkerReadyInfo, build_rpc_server,
    build_worker_confinement_policy, frida_attach_handle, frida_kill_handle, frida_spawn_target_id,
    handshake_info_for_config, is_supported_frida_version, pinned_frida_version,
    privileged_module_manifest_toml, validate_worker_ready_info, worker_requirements_txt,
};
use oms_wire::{WireDeadlines, WireLimits};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Barrier;

fn bare_exec_grants(allow_network: bool) -> Vec<CapabilitySpec> {
    vec![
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
            ],
            allow_network,
        },
    ]
}

fn readonly_grants(allow_network: bool) -> Vec<CapabilitySpec> {
    vec![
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
            allowed_program_handles: vec![ResourceHandleId::new(FRIDA_WORKER_HANDLE).unwrap()],
            allow_network,
        },
    ]
}

fn grants_with_handles(handles: &[ResourceHandleId], allow_network: bool) -> Vec<CapabilitySpec> {
    let mut allowed = vec![
        ResourceHandleId::new(FRIDA_WORKER_HANDLE).unwrap(),
        ResourceHandleId::new(FRIDA_EXEC_HANDLE).unwrap(),
    ];
    allowed.extend(handles.iter().cloned());
    vec![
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
            allowed_program_handles: allowed,
            allow_network,
        },
    ]
}

fn make_invocation(
    session_id: SessionId,
    arguments_json: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: FRIDA_TOOL_ID.to_owned(),
        arguments_json,
        session_id,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn make_ctx(cancel: CancelSignal) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("regression test denies host caps")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel,
        earlier_settled: EarlierSettled::default(),
    }
}

fn first_text(output: &oms_contracts::ToolOutput) -> &str {
    output
        .content_blocks
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .unwrap_or("")
}

fn target_app_rule(device: &str, allow_kill: bool) -> FridaAttachTargetRule {
    FridaAttachTargetRule::new("target_app")
        .with_device(device)
        .with_process_name("target_app")
        .with_executable_path("/workspace/target_app")
        .with_uid(1000)
        .with_allow_kill(allow_kill)
}

#[tokio::test]
async fn readonly_action_fails_closed_when_fixed_agent_was_not_installed_during_attach() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    mock.set_next_attach_agent_installed(false);

    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_attach_target(target_app_rule("local", true));
    let tool = FridaTool::new(config);
    let caller = SessionId::new(1);
    let attach_grants = grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false);

    let attached = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                attach_grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // Every resident-agent read action must fail closed with CapabilityDenied instead of lazily
    // injecting JavaScript into the target process.
    for readonly_call in [
        json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
        json!({ "action": "modules", "session": sid }),
        json!({ "action": "exports", "session": sid, "module": "libdemo.so" }),
        json!({ "action": "symbols", "session": sid, "module": "libdemo.so" }),
        json!({ "action": "ranges", "session": sid }),
        json!({ "action": "threads", "session": sid }),
        json!({ "action": "resolve", "session": sid, "target": "0x1000" }),
        json!({ "action": "scan", "session": sid, "target": "0x1000", "size": 8, "pattern": "48 8b" }),
        json!({ "action": "hooks", "session": sid }),
    ] {
        let err = tool
            .execute(
                make_invocation(caller, readonly_call.clone(), readonly_grants(false)),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "read action {readonly_call} without pre-installed agent must fail closed, got {err:?}"
        );
    }

    // No read RPC may have been forwarded to the worker.
    assert!(
        mock.recorded_requests()
            .iter()
            .all(|req| req.op == "inspect_target" || req.op == "attach")
    );
}

#[test]
fn resident_agent_source_uses_stopping_scan_and_bounded_hook_string_helpers() {
    assert!(
        !FRIDA_AGENT_SOURCE.contains("scanSync"),
        "resident JS agent must never call Memory.scanSync"
    );
    assert!(FRIDA_AGENT_SOURCE.contains("Memory.scan("));
    assert!(FRIDA_AGENT_SOURCE.contains("return 'stop'"));
    assert!(
        !FRIDA_AGENT_SOURCE.contains("readUtf8String()"),
        "resident JS agent must never call unbounded readUtf8String()"
    );
    assert!(
        !FRIDA_AGENT_SOURCE.contains("readUtf16String()"),
        "resident JS agent must never call unbounded readUtf16String()"
    );
    assert!(FRIDA_AGENT_SOURCE.contains("readBoundedUtf8("));
    assert!(FRIDA_AGENT_SOURCE.contains("len += cont;"));
    assert!(FRIDA_AGENT_SOURCE.contains("readBoundedUtf16("));
    assert!(FRIDA_AGENT_SOURCE.contains("MAX_HOOKS_PER_SESSION"));
}

#[tokio::test]
async fn bare_frida_exec_cannot_attach_or_kill_arbitrary_processes_without_target_handle() {
    let temp = TempDir::new().unwrap();
    let caller = SessionId::new(1);

    // 1. Default config has an EMPTY attach_allowlist: even with a target handle, attach denies.
    let mock_empty = Arc::new(MockFridaWorkerTransport::new());
    let tool_empty =
        FridaTool::new(FridaToolConfig::new(temp.path()).with_transport(mock_empty.clone()));
    let err_empty = tool_empty
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_empty, SdkError::CapabilityDenied(_)));
    assert_eq!(mock_empty.recorded_requests().len(), 0);

    // 2. Configured allowlist for target_app (allow_kill = false), plus daemon_svc NOT allowed.
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_attach_target(target_app_rule("local", false));
    let tool = FridaTool::new(config);

    // invocation_capabilities must emit the target-bound `frida-attach:target_app` handle.
    let req_caps = tool
        .invocation_capabilities(&json!({ "action": "attach", "name": "target_app" }))
        .unwrap();
    let expected_attach_handle = frida_attach_handle("target_app").unwrap();
    assert!(req_caps.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles.contains(&expected_attach_handle),
        _ => false,
    }));

    // Bare `frida-exec` without `frida-attach:<id>` MUST fail closed BEFORE touching worker.
    let err_bare = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                bare_exec_grants(false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_bare, SdkError::CapabilityDenied(_)));
    assert!(
        mock.recorded_requests().is_empty(),
        "bare frida-exec attach must fail before any worker RPC"
    );

    // Holding `frida-attach:target_app` MUST NOT allow attaching to PID 8080 (`daemon_svc`).
    let err_wrong_pid = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 8080 }),
                grants_with_handles(std::slice::from_ref(&expected_attach_handle), false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_wrong_pid, SdkError::CapabilityDenied(_)));
    assert!(
        mock.recorded_requests()
            .iter()
            .all(|req| req.op != "attach"),
        "device.attach must NEVER run for an unauthorized PID"
    );

    // Executable-path spoofing: same process name `target_app` from `/tmp/evil_target_app` must fail.
    mock.replace_process(FridaProcessInfo {
        pid: 4242,
        name: "target_app".to_owned(),
        executable_path: Some("/tmp/evil_target_app".to_owned()),
        start_time: Some("2026-12-28T09:00:00Z".to_owned()),
        uid: Some(1000),
    });
    let err_spoof = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "name": "target_app" }),
                grants_with_handles(std::slice::from_ref(&expected_attach_handle), false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_spoof, SdkError::CapabilityDenied(_)));
    assert!(
        mock.recorded_requests()
            .iter()
            .all(|req| req.op != "attach"),
        "spoofed executable path must be rejected before device.attach"
    );

    // Restore legitimate target_app and verify mismatched AuthorizationBinding is rejected.
    mock.replace_process(FridaProcessInfo {
        pid: 4242,
        name: "target_app".to_owned(),
        executable_path: Some("/workspace/target_app".to_owned()),
        start_time: Some("2026-12-28T09:00:00Z".to_owned()),
        uid: Some(1000),
    });
    let mut bad_binding_inv = make_invocation(
        caller,
        json!({ "action": "attach", "pid": 4242 }),
        grants_with_handles(std::slice::from_ref(&expected_attach_handle), false),
    );
    bad_binding_inv.binding = Some(AuthorizationBinding {
        module_digest: ArtifactDigest::from_hex("ab".repeat(32)).unwrap(),
        tool_id: FRIDA_TOOL_ID.to_owned(),
        finalized_op_digest: ContentDigest::from_hex("cd".repeat(32)).unwrap(),
        resolved_resource_ids: vec![frida_attach_handle("other_target").unwrap()],
        logical_call_id: LogicalCallId::initial(),
        session_id: caller,
        branch_id: BranchId::initial(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    });
    let err_binding = tool
        .execute(bad_binding_inv, make_ctx(CancelSignal::never()))
        .await
        .unwrap_err();
    assert!(matches!(err_binding, SdkError::CapabilityDenied(_)));

    // Positive attach with exact target-bound handle succeeds.
    let attached = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                grants_with_handles(&[expected_attach_handle], false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // Even as session owner, `kill` fails closed when rule has `allow_kill = false` OR when
    // caller only presents bare `frida-exec` without `frida-kill:target_app`.
    let err_kill_policy = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "kill", "session": sid }),
                grants_with_handles(&[frida_kill_handle("target_app").unwrap()], false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_kill_policy, SdkError::CapabilityDenied(_)));

    // Also verify kill with `allow_kill = true` STILL requires `frida-kill:<id>` (not bare exec).
    let mock2 = Arc::new(MockFridaWorkerTransport::new());
    let tool2 = FridaTool::new(
        FridaToolConfig::new(temp.path())
            .with_transport(mock2)
            .with_attach_target(target_app_rule("local", true)),
    );
    let attached2 = tool2
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid2 = attached2
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let err_kill_bare = tool2
        .execute(
            make_invocation(
                caller,
                json!({ "action": "kill", "session": sid2 }),
                bare_exec_grants(false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_kill_bare, SdkError::CapabilityDenied(_)));

    // invocation_capabilities for kill emits `frida-kill:target_app`.
    let kill_caps = tool2
        .invocation_capabilities(&json!({ "action": "kill", "session": sid2 }))
        .unwrap();
    let expected_kill = frida_kill_handle("target_app").unwrap();
    assert!(kill_caps.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles.contains(&expected_kill),
        _ => false,
    }));
}

#[tokio::test]
async fn remote_session_reauthorizes_network_origin_and_worker_generation_on_every_followup_op() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let remote_dev = "127.0.0.1:27042";
    let remote_origin = "tcp://127.0.0.1:27042";

    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_attach_target(target_app_rule(remote_dev, true));
    let tool = FridaTool::new(config);
    let caller = SessionId::new(1);

    let mut remote_exec_grants = grants_with_handles(
        &[
            frida_attach_handle("target_app").unwrap(),
            frida_kill_handle("target_app").unwrap(),
        ],
        false,
    );
    remote_exec_grants.push(CapabilitySpec::NetworkConnect {
        origin: remote_origin.to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    });

    // 1. Attach to remote target with matching NetworkConnect grant.
    let attached = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "device": remote_dev, "pid": 4242 }),
                remote_exec_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // Load a script while remote grant is active.
    let loaded = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "load", "session": sid, "source": "send('remote');" }),
                remote_exec_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let script_id = loaded
        .details_json
        .get("script")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    mock.push_message(
        FridaMessageKind::Send,
        &sid,
        Some(script_id.clone()),
        json!({ "from": "remote" }),
        None,
    );

    // 2. invocation_capabilities for follow-up read & call MUST advertise remote NetworkConnect.
    for followup_args in [
        json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
        json!({ "action": "call", "script": script_id, "method": "ping" }),
    ] {
        let caps = tool.invocation_capabilities(&followup_args).unwrap();
        assert!(
            caps.iter().any(|cap| matches!(
                cap,
                CapabilitySpec::NetworkConnect { origin, protocol: NetworkProtocol::Tcp, redirect_policy: RedirectPolicy::DenyAll }
                if origin == remote_origin
            )),
            "follow-up {followup_args} must require remote NetworkConnect"
        );
    }

    // 3. Revoke network grant: EVERY follow-up operation on the remote session/script MUST FAIL.
    let no_net_exec = grants_with_handles(
        &[
            frida_attach_handle("target_app").unwrap(),
            frida_kill_handle("target_app").unwrap(),
        ],
        false,
    );
    for (args, grants) in [
        (
            json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
            readonly_grants(false),
        ),
        (
            json!({ "action": "modules", "session": sid }),
            readonly_grants(false),
        ),
        (
            json!({ "action": "messages", "session": sid }),
            readonly_grants(false),
        ),
        (json!({ "action": "messages" }), readonly_grants(false)),
        (json!({ "action": "sessions" }), readonly_grants(false)),
        (
            json!({ "action": "write", "session": sid, "target": "0x1000", "data": "90" }),
            no_net_exec.clone(),
        ),
        (
            json!({ "action": "eval", "session": sid, "source": "1+1" }),
            no_net_exec.clone(),
        ),
        (
            json!({ "action": "call", "script": script_id, "method": "ping" }),
            no_net_exec.clone(),
        ),
        (
            json!({ "action": "unload", "script": script_id }),
            no_net_exec.clone(),
        ),
        (
            json!({ "action": "hook", "session": sid, "target": "0x1000" }),
            no_net_exec.clone(),
        ),
        (
            json!({ "action": "detach", "session": sid }),
            no_net_exec.clone(),
        ),
        (json!({ "action": "kill", "session": sid }), no_net_exec),
    ] {
        let err = tool
            .execute(
                make_invocation(caller, args.clone(), grants),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "follow-up {args} without network grant must fail closed, got {err:?}"
        );
    }

    // 4. Positive evidence: follow-up read succeeds when matching remote NetworkConnect is present.
    let mut remote_readonly = readonly_grants(false);
    remote_readonly.push(CapabilitySpec::NetworkConnect {
        origin: remote_origin.to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    });
    let ok_read = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
                remote_readonly.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&ok_read).contains("48 8b 05 11"));

    // 5. Explicit mismatched device on a follow-up call fails closed.
    let mismatch = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "read", "device": "local", "session": sid, "target": "0x1000", "size": 8 }),
                remote_readonly.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatch, SdkError::CapabilityDenied(_)));

    // 6. Worker crash/restart bumps monotonic generation: old session ID fails closed even if
    //    the restarted worker resets its ID counter to `session-1`.
    mock.simulate_worker_restart();
    let stale_err = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
                remote_readonly,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, SdkError::NotFound(_)));

    // 7. Confined remote worker policy preserves OsConfined (`allow_network = true`,
    //    `allow_unix_sockets = false`, distinct `authorization_domain_id`, pinned device env).
    let fake_python = temp.path().join("python3");
    fs::write(&fake_python, b"#!/bin/sh\n").unwrap();
    let remote_cfg = tool.supervisor().remote_worker_config(remote_dev);
    assert_eq!(remote_cfg.execution_mode, FridaExecutionMode::OsConfined);
    assert!(remote_cfg.allow_network);
    assert!(!remote_cfg.allow_unix_sockets);
    assert_eq!(
        remote_cfg.allowed_remote_device.as_deref(),
        Some(remote_origin)
    );
    let remote_policy =
        build_worker_confinement_policy(&fake_python, temp.path(), &remote_cfg).unwrap();
    assert!(remote_policy.allow_network);
    assert!(!remote_policy.allow_unix_sockets);
    assert!(!remote_policy.allow_subprocess);
    assert!(
        remote_policy
            .authorization_domain_id
            .contains("remote:tcp://127.0.0.1:27042")
    );
    assert!(
        remote_policy
            .allowed_env
            .iter()
            .any(|(key, val)| key == "OMS_FRIDA_ALLOWED_DEVICE" && val == remote_origin)
    );
}

#[tokio::test]
async fn concurrent_attaches_respect_session_limit_and_roll_back_failed_reservations() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    mock.set_op_delay("attach", Duration::from_millis(45));

    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_max_active_sessions(1)
        .with_attach_target(target_app_rule("local", true));
    let tool = Arc::new(FridaTool::new(config));
    let grants = grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false);

    // Launch 5 concurrent attaches against max_active_sessions = 1.
    let mut handles = Vec::new();
    for idx in 1..=5_u64 {
        let tool_clone = Arc::clone(&tool);
        let grants_clone = grants.clone();
        handles.push(tokio::spawn(async move {
            tool_clone
                .execute(
                    make_invocation(
                        SessionId::new(idx),
                        json!({ "action": "attach", "pid": 4242 }),
                        grants_clone,
                    ),
                    make_ctx(CancelSignal::never()),
                )
                .await
        }));
    }

    let mut successes = 0usize;
    let mut limit_errors = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(_) => successes = successes.saturating_add(1),
            Err(SdkError::InvalidArgument(msg)) if msg.contains("session limit") => {
                limit_errors = limit_errors.saturating_add(1);
            }
            Err(other) => panic!("unexpected error in concurrent attach test: {other:?}"),
        }
    }
    assert_eq!(successes, 1, "exactly one concurrent attach may succeed");
    assert_eq!(
        limit_errors, 4,
        "all excess concurrent attaches must fail closed"
    );
    let attach_rpc_count = mock
        .recorded_requests()
        .iter()
        .filter(|req| req.op == "attach")
        .count();
    assert_eq!(
        attach_rpc_count, 1,
        "only the single reserved attach may reach worker attach RPC"
    );

    // Failed attach must roll back its reservation cleanly so a subsequent attach succeeds.
    let mock_rb = Arc::new(MockFridaWorkerTransport::new());
    mock_rb.set_op_error("attach", "simulated attach failure");
    let tool_rb = FridaTool::new(
        FridaToolConfig::new(temp.path())
            .with_transport(mock_rb.clone())
            .with_max_active_sessions(1)
            .with_attach_target(target_app_rule("local", true)),
    );
    let failed = tool_rb
        .execute(
            make_invocation(
                SessionId::new(1),
                json!({ "action": "attach", "pid": 4242 }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(failed, SdkError::Internal(_)));

    mock_rb.clear_op_error("attach");
    let recovered = tool_rb
        .execute(
            make_invocation(
                SessionId::new(1),
                json!({ "action": "attach", "pid": 4242 }),
                grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&recovered).contains("Attached session-"));
}

#[tokio::test]
async fn concurrent_stop_fences_against_inflight_attach_and_never_destroys_foreign_work() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let attach_entered = Arc::new(Barrier::new(2));
    let attach_release = Arc::new(Barrier::new(2));
    mock.set_op_barrier(
        "attach",
        Arc::clone(&attach_entered),
        Some(Arc::clone(&attach_release)),
    );

    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_attach_target(target_app_rule("local", true));
    let tool = Arc::new(FridaTool::new(config));
    let owner = SessionId::new(1);
    let intruder = SessionId::new(2);
    let attach_grants = grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false);

    let tool_attach = Arc::clone(&tool);
    let attach_grants_clone = attach_grants.clone();
    let attach_task = tokio::spawn(async move {
        tool_attach
            .execute(
                make_invocation(
                    owner,
                    json!({ "action": "attach", "pid": 4242 }),
                    attach_grants_clone,
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
    });

    // Deterministically synchronize until `attach` has acquired `lifecycle.read()`, reserved its
    // session slot, and entered the awaited `attach` worker RPC.
    attach_entered.wait().await;

    let tool_stop = Arc::clone(&tool);
    let stop_task = tokio::spawn(async move {
        tool_stop
            .execute(
                make_invocation(
                    intruder,
                    json!({ "action": "stop" }),
                    bare_exec_grants(false),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
    });

    // Yield repeatedly and verify `stop` cannot overtake the in-flight `attach` while
    // `lifecycle.read()` is held.
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert!(
        !stop_task.is_finished(),
        "concurrent foreign stop must wait on the async lifecycle write lock while attach is in flight"
    );

    // Release `attach` deterministically so it commits `owner`'s session and drops `lifecycle.read()`.
    attach_release.wait().await;

    let attached = attach_task.await.unwrap().unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let stop_result = stop_task.await.unwrap();

    // Foreign `stop` MUST have waited for the lifecycle fence and failed closed with
    // CapabilityDenied (ForeignOwnerConflict) instead of tearing down `owner`'s session.
    assert!(
        matches!(stop_result, Err(SdkError::CapabilityDenied(_))),
        "concurrent foreign stop must fail closed, got {stop_result:?}"
    );
    assert!(tool.supervisor().live_state().running);

    // Owner's session remains intact and readable.
    let read_out = tool
        .execute(
            make_invocation(
                owner,
                json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
                readonly_grants(false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&read_out).contains("48 8b 05 11"));

    // Verify barrier-held cancelled attach rolls back cleanly so a subsequent stop succeeds.
    mock.clear_op_barrier("attach");
    tool.execute(
        make_invocation(
            owner,
            json!({ "action": "detach", "session": sid }),
            bare_exec_grants(false),
        ),
        make_ctx(CancelSignal::never()),
    )
    .await
    .unwrap();

    let cancel_entered = Arc::new(Barrier::new(2));
    let cancel_release = Arc::new(Barrier::new(2));
    mock.set_op_barrier(
        "attach",
        Arc::clone(&cancel_entered),
        Some(Arc::clone(&cancel_release)),
    );
    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    let tool_cancelled = Arc::clone(&tool);
    let cancelled_attach = tokio::spawn(async move {
        tool_cancelled
            .execute(
                make_invocation(
                    owner,
                    json!({ "action": "attach", "pid": 4242 }),
                    attach_grants,
                ),
                make_ctx(cancel_rx),
            )
            .await
    });
    cancel_entered.wait().await;
    let _ = cancel_tx.send(true);
    let cancel_err = cancelled_attach.await.unwrap().unwrap_err();
    assert!(matches!(cancel_err, SdkError::Cancelled(_)));
    mock.clear_op_barrier("attach");

    tool.execute(
        make_invocation(
            intruder,
            json!({ "action": "stop" }),
            bare_exec_grants(false),
        ),
        make_ctx(CancelSignal::never()),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_script_loads_respect_per_session_limit_atomically() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let mut config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_attach_target(target_app_rule("local", true));
    config.max_scripts_per_session = 1;
    let tool = Arc::new(FridaTool::new(config));
    let caller = SessionId::new(1);
    let grants = grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false);

    let attached = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    mock.set_op_delay("load", Duration::from_millis(40));
    let mut tasks = Vec::new();
    for idx in 0..4_u32 {
        let tool_clone = Arc::clone(&tool);
        let grants_clone = grants.clone();
        let sid_clone = sid.clone();
        tasks.push(tokio::spawn(async move {
            tool_clone
                .execute(
                    make_invocation(
                        caller,
                        json!({
                            "action": "load",
                            "session": sid_clone,
                            "source": format!("send({idx});")
                        }),
                        grants_clone,
                    ),
                    make_ctx(CancelSignal::never()),
                )
                .await
        }));
    }

    let mut ok_count = 0usize;
    for task in tasks {
        if task.await.unwrap().is_ok() {
            ok_count = ok_count.saturating_add(1);
        }
    }
    assert_eq!(ok_count, 1, "per-session script reservation must cap at 1");
}

#[tokio::test]
async fn pid_reuse_detected_before_resume_and_kill_and_suspended_spawns_cleaned_on_detach_and_stop()
{
    let temp = TempDir::new().unwrap();
    fs::write(temp.path().join("bin_target"), b"ELF").unwrap();

    let mock = Arc::new(MockFridaWorkerTransport::new());
    let tool = FridaTool::new(FridaToolConfig::new(temp.path()).with_transport(mock.clone()));
    let caller = SessionId::new(1);
    let spawn_target_id = frida_spawn_target_id(None, "bin_target");
    let grants = grants_with_handles(&[frida_kill_handle(&spawn_target_id).unwrap()], false);

    // 1. Spawn a suspended process, then simulate PID reuse (different executable & start_time).
    let spawn1 = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "spawn", "program": "bin_target" }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid1 = spawn1
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let pid1 = u32::try_from(
        spawn1
            .details_json
            .pointer("/sessionInfo/pid")
            .and_then(Value::as_u64)
            .unwrap(),
    )
    .unwrap();

    mock.replace_process(FridaProcessInfo {
        pid: pid1,
        name: "innocent_reused_proc".to_owned(),
        executable_path: Some("/usr/bin/innocent".to_owned()),
        start_time: Some("2026-12-28T10:59:59Z".to_owned()),
        uid: Some(1000),
    });

    let resume_err = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "resume", "session": sid1 }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(
        resume_err.to_string().contains("PID reuse"),
        "expected PID reuse rejection on resume, got {resume_err:?}"
    );

    let kill_err = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "kill", "session": sid1 }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(
        kill_err.to_string().contains("PID reuse"),
        "expected PID reuse rejection on kill, got {kill_err:?}"
    );
    assert!(
        !mock.killed_pids().contains(&pid1),
        "reused PID must never be killed"
    );

    // 2. Spawn suspended target #2 and call `detach` -> must kill still-suspended spawn.
    let spawn2 = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "spawn", "program": "bin_target" }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid2 = spawn2
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let pid2 = u32::try_from(
        spawn2
            .details_json
            .pointer("/sessionInfo/pid")
            .and_then(Value::as_u64)
            .unwrap(),
    )
    .unwrap();
    tool.execute(
        make_invocation(
            caller,
            json!({ "action": "detach", "session": sid2 }),
            grants.clone(),
        ),
        make_ctx(CancelSignal::never()),
    )
    .await
    .unwrap();
    assert!(
        mock.killed_pids().contains(&pid2),
        "detach must clean up still-suspended spawned pid {pid2}"
    );

    // 3. Spawn suspended target #3 and call `stop` -> must kill still-suspended spawn on shutdown.
    let spawn3 = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "spawn", "program": "bin_target" }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let pid3 = u32::try_from(
        spawn3
            .details_json
            .pointer("/sessionInfo/pid")
            .and_then(Value::as_u64)
            .unwrap(),
    )
    .unwrap();
    tool.execute(
        make_invocation(caller, json!({ "action": "stop" }), grants),
        make_ctx(CancelSignal::never()),
    )
    .await
    .unwrap();
    assert!(
        mock.killed_pids().contains(&pid3),
        "stop/shutdown must clean up still-suspended spawned pid {pid3}"
    );
}

#[tokio::test]
async fn oversized_or_deeply_nested_call_args_rejected_before_reaching_worker() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let tool = FridaTool::new(
        FridaToolConfig::new(temp.path())
            .with_transport(mock.clone())
            .with_attach_target(target_app_rule("local", true)),
    );
    let caller = SessionId::new(1);
    let grants = grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false);

    let attached = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 4242 }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let loaded = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "load", "session": sid, "source": "rpc.exports = { f() {} };" }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let script_id = loaded
        .details_json
        .get("script")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let before_calls = mock.recorded_requests().len();

    // Too many args
    let too_many: Vec<Value> = (0..=MAX_CALL_ARGS).map(|idx| json!(idx)).collect();
    let err_count = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "call", "script": script_id, "method": "f", "call_args": too_many }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_count, SdkError::InvalidArgument(_)));

    // Oversized bytes
    let huge_arg = "X".repeat(MAX_CALL_ARGS_BYTES + 128);
    let err_bytes = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "call", "script": script_id, "method": "f", "call_args": [huge_arg] }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_bytes, SdkError::InvalidArgument(_)));

    // Too deep
    let mut nested = json!("leaf");
    for _ in 0..=MAX_CALL_ARG_DEPTH {
        nested = json!([nested]);
    }
    let err_depth = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "call", "script": script_id, "method": "f", "call_args": [nested] }),
                grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_depth, SdkError::InvalidArgument(_)));

    assert_eq!(
        mock.recorded_requests().len(),
        before_calls,
        "oversized/deep call_args must never reach the worker"
    );
}

#[tokio::test]
async fn unconfined_mode_advertises_privileged_service_trust_class_not_confined_native() {
    // 1. Privileged manifest validates with TrustClass::PrivilegedService and separate module_id.
    let priv_manifest = ModuleManifest::from_toml_str(privileged_module_manifest_toml()).unwrap();
    priv_manifest.check_host_compatibility().unwrap();
    assert_eq!(priv_manifest.module_id.as_str(), UNCONFINED_MODULE_ID);
    assert_eq!(priv_manifest.trust_class, TrustClass::PrivilegedService);

    // 2. handshake_info_for_config distinguishes OsConfined vs CleanEnvProcess.
    let temp = TempDir::new().unwrap();
    let confined_cfg = FridaToolConfig::new(temp.path());
    let unconfined_cfg =
        FridaToolConfig::new(temp.path()).with_execution_mode(FridaExecutionMode::CleanEnvProcess);
    assert_eq!(
        confined_cfg.effective_trust_class(),
        TrustClass::ConfinedNative
    );
    assert_eq!(
        unconfined_cfg.effective_trust_class(),
        TrustClass::PrivilegedService
    );
    let limits = WireLimits::default();
    let priv_hs = handshake_info_for_config(&unconfined_cfg, &limits);
    assert_eq!(priv_hs.module_id, UNCONFINED_MODULE_ID);

    // 3. Standalone binary launched with `--unconfined` MUST advertise PrivilegedService and
    //    MUST FAIL `verify_identity(MODULE_ID, ..., TrustClass::ConfinedNative)`.
    for flag in ["--unconfined", "--privileged-service"] {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_oms-tool-re-frida"))
            .args([
                "--connection-epoch",
                "1",
                "--workspace-dir",
                &temp.path().to_string_lossy(),
                flag,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let host_info = default_handshake_info(
            "oms/test-host",
            "0.1.0",
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &limits,
        );
        let client = RpcToolClient::from_child(
            &mut child,
            ConnectionEpoch::initial(),
            host_info,
            Arc::new(DenyAllHostCapProxy::new("unconfined trust test")),
            limits.clone(),
            WireDeadlines::default(),
        )
        .await
        .unwrap();

        assert!(
            client
                .verify_identity(MODULE_ID, MODULE_VERSION, TrustClass::ConfinedNative)
                .is_err(),
            "{flag} must NEVER verify as ConfinedNative"
        );
        client
            .verify_identity(
                UNCONFINED_MODULE_ID,
                MODULE_VERSION,
                TrustClass::PrivilegedService,
            )
            .unwrap();

        drop(client);
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

#[tokio::test]
async fn worker_exceptions_and_errors_are_redacted_before_crossing_tool_and_rpc_boundaries() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let literal_secret = "CustomWorkerExceptionSecret99";
    let bearer_secret = "sk-live-worker-exception-0123456789";
    let aws_secret = "AKIAIOSFODNN7EXAMPLE";

    mock.set_op_error(
        "eval",
        format!(
            "\x1b[31mError: failed with Authorization: Bearer {bearer_secret} aws={aws_secret} literal={literal_secret}\x1b[0m"
        ),
    );

    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock)
        .with_attach_target(target_app_rule("local", true))
        .with_redacted_secrets([literal_secret]);
    let server = build_rpc_server(config);

    let (client_to_server, server_rx) = tokio::io::duplex(256 * 1024);
    let (server_tx, server_to_client) = tokio::io::duplex(256 * 1024);
    let server_task = tokio::spawn(async move {
        let _ = server
            .serve(server_rx, server_tx, ConnectionEpoch::initial())
            .await;
    });

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms/test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );
    let client = RpcToolClient::connect(
        server_to_client,
        client_to_server,
        ConnectionEpoch::initial(),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("error redaction rpc test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    let caller = SessionId::new(1);
    let grants = grants_with_handles(&[frida_attach_handle("target_app").unwrap()], false);
    let attached = client
        .invoke_tool(make_invocation(
            caller,
            json!({ "action": "attach", "pid": 4242 }),
            grants.clone(),
        ))
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let err = client
        .invoke_tool(make_invocation(
            caller,
            json!({ "action": "eval", "session": sid, "source": "throw new Error('secret')" }),
            grants,
        ))
        .await
        .unwrap_err();
    let err_text = err.to_string();
    assert!(
        !err_text.contains(bearer_secret),
        "leaked bearer secret in RPC error: {err_text}"
    );
    assert!(
        !err_text.contains(aws_secret),
        "leaked AWS secret in RPC error: {err_text}"
    );
    assert!(
        !err_text.contains(literal_secret),
        "leaked literal secret in RPC error: {err_text}"
    );
    assert!(
        !err_text.contains('\x1b'),
        "leaked ANSI escape in RPC error: {err_text}"
    );
    assert!(err_text.contains(REDACTED_PLACEHOLDER));

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[test]
fn attach_rule_rejects_wildcard_without_stable_identity_anchor() {
    let wildcard = FridaAttachTargetRule::new("anything");
    assert!(wildcard.validate().is_err());

    let valid = FridaAttachTargetRule::new("app")
        .with_executable_path(Path::new("/workspace/app").to_string_lossy());
    assert!(valid.validate().is_ok());
}

#[tokio::test]
async fn process_spawn_allow_network_cannot_bypass_origin_specific_network_connect_or_revocation() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let primary_remote_dev = "127.0.0.1:27042";
    let primary_origin = "tcp://127.0.0.1:27042";
    let metadata_remote_dev = "169.254.169.254:27042";

    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock.clone())
        .with_attach_target(target_app_rule(primary_remote_dev, true))
        .with_attach_target(target_app_rule(metadata_remote_dev, true));
    let tool = FridaTool::new(config);
    let caller = SessionId::new(42);

    // 1. Generic ProcessSpawn { allow_network: true } MUST NOT authorize any remote device or alias.
    for remote_dev in [
        primary_remote_dev,
        metadata_remote_dev,
        "remote",
        "socket",
        "tcp",
        "barebone",
    ] {
        let err = tool
            .execute(
                make_invocation(
                    caller,
                    json!({ "action": "processes", "device": remote_dev }),
                    readonly_grants(true),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "ProcessSpawn allow_network=true must not authorize remote `{remote_dev}`, got {err:?}"
        );
    }

    // 2. invocation_capabilities fails closed for unpinned remote aliases.
    for unpinned in ["remote", "socket", "tcp", "barebone"] {
        let cap_err = tool
            .invocation_capabilities(&json!({ "action": "processes", "device": unpinned }))
            .unwrap_err();
        assert!(
            matches!(cap_err, SdkError::CapabilityDenied(_)),
            "unpinned alias `{unpinned}` must fail invocation_capabilities, got {cap_err:?}"
        );
    }

    // 3. Exact primary origin NetworkConnect + ProcessSpawn { allow_network: true } still denies metadata origin.
    let mut primary_origin_grants = grants_with_handles(
        &[
            frida_attach_handle("target_app").unwrap(),
            frida_kill_handle("target_app").unwrap(),
        ],
        true,
    );
    primary_origin_grants.push(CapabilitySpec::NetworkConnect {
        origin: primary_origin.to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    });
    let err_wrong_origin = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "device": metadata_remote_dev, "pid": 4242 }),
                primary_origin_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_wrong_origin, SdkError::CapabilityDenied(_)));

    // 4. Attach and load a script on primary origin while primary NetworkConnect is granted.
    let attached = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "device": primary_remote_dev, "pid": 4242 }),
                primary_origin_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let loaded = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "load", "session": sid, "source": "send('net');" }),
                primary_origin_grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let script_id = loaded
        .details_json
        .get("script")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // 5. Revoke NetworkConnect while KEEPING ProcessSpawn { allow_network: true }!
    //    EVERY follow-up operation on the remote session MUST fail closed!
    let spawn_allow_net_only_exec = grants_with_handles(
        &[
            frida_attach_handle("target_app").unwrap(),
            frida_kill_handle("target_app").unwrap(),
        ],
        true,
    );
    let spawn_allow_net_only_ro = readonly_grants(true);

    for (args, grants) in [
        (
            json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
            spawn_allow_net_only_ro.clone(),
        ),
        (
            json!({ "action": "modules", "session": sid }),
            spawn_allow_net_only_ro.clone(),
        ),
        (
            json!({ "action": "messages", "session": sid }),
            spawn_allow_net_only_ro.clone(),
        ),
        (
            json!({ "action": "messages" }),
            spawn_allow_net_only_ro.clone(),
        ),
        (json!({ "action": "sessions" }), spawn_allow_net_only_ro),
        (
            json!({ "action": "write", "session": sid, "target": "0x1000", "data": "90" }),
            spawn_allow_net_only_exec.clone(),
        ),
        (
            json!({ "action": "eval", "session": sid, "source": "1+1" }),
            spawn_allow_net_only_exec.clone(),
        ),
        (
            json!({ "action": "call", "script": script_id, "method": "ping" }),
            spawn_allow_net_only_exec.clone(),
        ),
        (
            json!({ "action": "unload", "script": script_id }),
            spawn_allow_net_only_exec.clone(),
        ),
        (
            json!({ "action": "hook", "session": sid, "target": "0x1000" }),
            spawn_allow_net_only_exec.clone(),
        ),
        (
            json!({ "action": "detach", "session": sid }),
            spawn_allow_net_only_exec.clone(),
        ),
        (
            json!({ "action": "kill", "session": sid }),
            spawn_allow_net_only_exec,
        ),
    ] {
        let err = tool
            .execute(
                make_invocation(caller, args.clone(), grants),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "revoked NetworkConnect must fail closed on {args} even when ProcessSpawn allow_network=true, got {err:?}"
        );
    }
}

#[test]
fn pinned_frida_version_enforcement_accepts_only_declared_exact_dependency() {
    assert_eq!(worker_requirements_txt().trim(), FRIDA_PINNED_DEPENDENCY);
    assert_eq!(pinned_frida_version().unwrap(), FRIDA_PINNED_VERSION);
    assert!(is_supported_frida_version(FRIDA_PINNED_VERSION));

    let valid = WorkerReadyInfo {
        protocol: FRIDA_PROTOCOL_VERSION,
        frida_version: FRIDA_PINNED_VERSION.to_owned(),
        python: "3.12.0".to_owned(),
        executable: "/usr/bin/python3".to_owned(),
    };
    validate_worker_ready_info(&valid).unwrap();

    for rejected in [
        "16.5.9",
        "17.0.0",
        "17.16.9",
        "17.17.1",
        "17.18.0",
        "17.32.2",
        "18.0.0",
        "17.17.0-mock",
        "17.17.0+custom",
        "",
    ] {
        assert!(!is_supported_frida_version(rejected), "{rejected}");
        let info = WorkerReadyInfo {
            protocol: FRIDA_PROTOCOL_VERSION,
            frida_version: rejected.to_owned(),
            python: "3.12.0".to_owned(),
            executable: "/usr/bin/python3".to_owned(),
        };
        let err = validate_worker_ready_info(&info).unwrap_err();
        assert!(
            matches!(err, FridaError::WorkerProtocol(_)),
            "version `{rejected}` must fail WorkerProtocol validation, got {err:?}"
        );
    }
}

#[tokio::test]
async fn custom_transport_forces_privileged_service_even_under_os_confined_execution_mode() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let limits = WireLimits::default();

    // 1. Config with OsConfined + custom transport MUST advertise PrivilegedService.
    let custom_cfg = FridaToolConfig::new(temp.path())
        .with_execution_mode(FridaExecutionMode::OsConfined)
        .with_transport(mock.clone());
    assert_eq!(
        custom_cfg.effective_trust_class(),
        TrustClass::PrivilegedService
    );
    assert_eq!(custom_cfg.effective_module_id(), UNCONFINED_MODULE_ID);
    let custom_hs = handshake_info_for_config(&custom_cfg, &limits);
    assert_eq!(custom_hs.module_id, UNCONFINED_MODULE_ID);

    // 2. FridaWorkerSupervisor::with_transport + FridaTool::with_supervisor ALSO enforce
    //    PrivilegedService even if caller passed an OsConfined config without transport set.
    let base_confined = FridaToolConfig::new(temp.path());
    assert_eq!(
        base_confined.effective_trust_class(),
        TrustClass::ConfinedNative
    );
    let supervisor = Arc::new(FridaWorkerSupervisor::with_transport(
        base_confined.clone(),
        mock,
    ));
    assert_eq!(
        supervisor.effective_trust_class(),
        TrustClass::PrivilegedService
    );
    assert_eq!(supervisor.effective_module_id(), UNCONFINED_MODULE_ID);
    let wrapped_tool = FridaTool::with_supervisor(base_confined.clone(), supervisor);
    assert_eq!(
        wrapped_tool.effective_trust_class(),
        TrustClass::PrivilegedService
    );
    assert_eq!(wrapped_tool.effective_module_id(), UNCONFINED_MODULE_ID);

    // 3. Live duplex Protobuf RPC server with custom transport MUST reject ConfinedNative identity
    //    and verify strictly as PrivilegedService under UNCONFINED_MODULE_ID.
    let server_custom = build_rpc_server(custom_cfg);
    let (client_to_custom, custom_reader) = tokio::io::duplex(256 * 1024);
    let (custom_writer, custom_to_client) = tokio::io::duplex(256 * 1024);
    let task_custom = tokio::spawn(async move {
        let _ = server_custom
            .serve(custom_reader, custom_writer, ConnectionEpoch::initial())
            .await;
    });
    let host_info = default_handshake_info(
        "oms/test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );
    let client_custom = RpcToolClient::connect(
        custom_to_client,
        client_to_custom,
        ConnectionEpoch::initial(),
        host_info.clone(),
        Arc::new(DenyAllHostCapProxy::new("custom transport trust test")),
        limits.clone(),
        WireDeadlines::default(),
    )
    .await
    .unwrap();
    assert!(
        client_custom
            .verify_identity(MODULE_ID, MODULE_VERSION, TrustClass::ConfinedNative)
            .is_err(),
        "custom transport server must NEVER verify as ConfinedNative"
    );
    client_custom
        .verify_identity(
            UNCONFINED_MODULE_ID,
            MODULE_VERSION,
            TrustClass::PrivilegedService,
        )
        .unwrap();
    drop(client_custom);
    let _ = tokio::time::timeout(Duration::from_secs(5), task_custom).await;

    // 4. Positive control: built-in OsConfined server without custom transport verifies ConfinedNative.
    let server_confined = build_rpc_server(base_confined);
    let (client_to_confined, confined_reader) = tokio::io::duplex(256 * 1024);
    let (confined_writer, confined_to_client) = tokio::io::duplex(256 * 1024);
    let task_confined = tokio::spawn(async move {
        let _ = server_confined
            .serve(confined_reader, confined_writer, ConnectionEpoch::initial())
            .await;
    });
    let client_confined = RpcToolClient::connect(
        confined_to_client,
        client_to_confined,
        ConnectionEpoch::initial(),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("confined trust control test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();
    client_confined
        .verify_identity(MODULE_ID, MODULE_VERSION, TrustClass::ConfinedNative)
        .unwrap();
    drop(client_confined);
    let _ = tokio::time::timeout(Duration::from_secs(5), task_confined).await;
}

#[test]
fn resident_agent_and_worker_enforce_preallocation_rpc_and_eval_result_bounds() {
    assert!(
        !FRIDA_AGENT_SOURCE.contains("JSON.stringify(result)"),
        "resident agent must validate eval results BEFORE calling JSON.stringify"
    );
    assert!(FRIDA_AGENT_SOURCE.contains("measureAndValidateResult("));
    assert!(FRIDA_AGENT_SOURCE.contains("utf8ByteLenBounded("));
    assert!(FRIDA_AGENT_SOURCE.contains("MAX_RESULT_DEPTH"));
    assert!(FRIDA_AGENT_SOURCE.contains("MAX_RESULT_NODES"));
    assert!(FRIDA_AGENT_SOURCE.contains("item.byteLength"));
    assert!(FRIDA_AGENT_SOURCE.contains("typeof item.toJSON === 'function'"));
    assert!(FRIDA_AGENT_SOURCE.contains("Promise.resolve(result).then("));
    assert!(FRIDA_AGENT_SOURCE.contains("Object.create(null)"));
    assert!(FRIDA_AGENT_SOURCE.contains("Date.prototype.toISOString.call("));
    assert!(FRIDA_AGENT_SOURCE.contains("ArrayBuffer.prototype.slice.call("));
    assert!(FRIDA_AGENT_SOURCE.contains("nested ArrayBuffer is rejected"));
    assert!(FRIDA_AGENT_SOURCE.contains("code < 0x20"));
    assert!(FRIDA_AGENT_SOURCE.contains("typeof item.name === 'string'"));

    assert!(FRIDA_WORKER_SCRIPT.contains("def _wrap_user_rpc_script("));
    assert!(FRIDA_WORKER_SCRIPT.contains("__omsBoundResult("));
    assert!(FRIDA_WORKER_SCRIPT.contains("new WeakSet()"));
    assert!(!FRIDA_WORKER_SCRIPT.contains(".__omsBounded"));
    assert!(FRIDA_WORKER_SCRIPT.contains("defineProperty(obj, prop, desc)"));
    assert!(FRIDA_WORKER_SCRIPT.contains("setPrototypeOf()"));
    assert!(FRIDA_WORKER_SCRIPT.contains("Object.defineProperty(rpc, 'exports'"));
    assert!(FRIDA_WORKER_SCRIPT.contains("Promise.resolve(out).then("));
    assert!(FRIDA_WORKER_SCRIPT.contains("def _check_result_bounds("));
    assert!(FRIDA_WORKER_SCRIPT.contains("PINNED_FRIDA_DEPENDENCY = \"frida==17.17.0\""));
}
