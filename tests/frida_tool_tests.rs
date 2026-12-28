//! Integration tests verifying all 27 Frida tool actions, fail-closed capability gating,
//! R13 read-only vs exec/critical classification, session ownership fencing, workspace path
//! confinement, CS-37 resource/frame/timeout limits, CS-55 memory dump redaction, confined stdio
//! NDJSON framing, and Protobuf RPC serving.

#![allow(
    clippy::expect_used,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "integration test helpers"
)]

use std::{collections::BTreeMap, fs, path::Path, sync::Arc, time::Duration};

use base64::Engine as _;
use oms_contracts::{
    ApprovalSeverity, BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock, ContractSlot,
    FsConstraints, LogicalCallId, ModuleManifest, ModuleTransport, MountMode, NetworkProtocol,
    RedirectPolicy, RelativeResourcePath, ResourceHandleId, SchedulingClass, SessionId,
    SpeculationClass, ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, RpcToolClient, SdkError,
    Tool, ToolExecutionContext, default_handshake_info,
};
use oms_tool_re_frida::{
    AttachProcessParams, ConfinedStdioWorkerTransport, FRIDA_CRITICAL_ACTIONS, FRIDA_EXEC_HANDLE,
    FRIDA_READONLY_ACTIONS, FRIDA_TOOL_ID, FRIDA_WORKER_HANDLE, FridaAction, FridaAttachTargetRule,
    FridaMemoryRead, FridaMessageKind, FridaTool, FridaToolConfig, FridaWorkerSupervisor,
    FridaWorkerTransport, HARD_MAX_READ_BYTES, MODULE_ID, MODULE_VERSION, MemoryRedactor,
    MockFridaWorkerTransport, REDACTED_PLACEHOLDER, StdioWorkerConfig, UNCONFINED_MODULE_ID,
    WORKSPACE_ROOT_HANDLE, build_rpc_server, build_worker_confinement_policy,
    classify_frida_action, default_sanitized_frida_env, frida_attach_handle, frida_kill_handle,
    frida_spawn_target_id, module_manifest_toml,
};
use oms_wire::{WireDeadlines, WireLimits};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::Barrier,
};

fn full_exec_grants(allow_network: bool) -> Vec<CapabilitySpec> {
    let spawn_sample_id = frida_spawn_target_id(None, "sample_target");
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
                frida_attach_handle("target_app").unwrap(),
                frida_attach_handle("daemon_svc").unwrap(),
                frida_kill_handle("target_app").unwrap(),
                frida_kill_handle(&spawn_sample_id).unwrap(),
            ],
            allow_network,
        },
    ]
}

fn fixture_attach_rules(config: FridaToolConfig) -> FridaToolConfig {
    config
        .with_attach_target(
            FridaAttachTargetRule::new("target_app")
                .with_process_name("target_app")
                .with_executable_path("/workspace/target_app")
                .with_uid(1000)
                .with_allow_kill(true),
        )
        .with_attach_target(
            FridaAttachTargetRule::new("daemon_svc")
                .with_process_name("daemon_svc")
                .with_executable_path("/usr/sbin/daemon_svc")
                .with_uid(0),
        )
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
        host_caps: Arc::new(DenyAllHostCapProxy::new("unit test denies host caps")),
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

fn make_mock_tool(workspace: &Path) -> (FridaTool, Arc<MockFridaWorkerTransport>) {
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let config = fixture_attach_rules(FridaToolConfig::new(workspace).with_transport(mock.clone()));
    let tool = FridaTool::new(config);
    (tool, mock)
}

#[test]
fn manifest_parses_and_satisfies_host_compatibility_with_confined_native_trust() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
    manifest.check_host_compatibility().unwrap();
    assert_eq!(manifest.module_id.as_str(), "oms/tool-re-frida");
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
}

#[test]
fn descriptor_advertises_all_twenty_seven_actions_and_critical_exec_defaults() {
    let temp = TempDir::new().unwrap();
    let (tool, _) = make_mock_tool(temp.path());
    let desc = tool.descriptor();

    assert_eq!(desc.tool_id, FRIDA_TOOL_ID);
    assert_eq!(desc.scheduling_class, SchedulingClass::Exec);
    assert_eq!(desc.approval_severity, ApprovalSeverity::Critical);
    assert_eq!(desc.speculation_class, SpeculationClass::None);
    assert_eq!(desc.mount_mode, MountMode::LazyXdev);
    assert_eq!(
        desc.input_schema_json.get("additionalProperties"),
        Some(&json!(false))
    );

    let enum_actions = desc
        .input_schema_json
        .pointer("/properties/action/enum")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(enum_actions.len(), 27);
    for action in FridaAction::ALL {
        assert!(
            enum_actions.contains(&json!(action.as_str())),
            "missing action {} in descriptor schema",
            action.as_str()
        );
    }

    assert_eq!(FRIDA_READONLY_ACTIONS.len(), 14);
    assert_eq!(FRIDA_CRITICAL_ACTIONS.len(), 9);
}

#[tokio::test]
async fn empty_granted_capabilities_returns_capability_denied_for_every_action() {
    let temp = TempDir::new().unwrap();
    let (tool, mock) = make_mock_tool(temp.path());

    for action in FridaAction::ALL {
        let invocation = make_invocation(
            SessionId::new(1),
            json!({ "action": action.as_str() }),
            Vec::new(),
        );
        let err = tool
            .execute(invocation, make_ctx(CancelSignal::never()))
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "action `{}` with empty grants must return CapabilityDenied, got {err:?}",
            action.as_str()
        );
    }
    assert!(
        mock.recorded_requests().is_empty(),
        "no worker request may run when capability admission denies"
    );
}

#[tokio::test]
async fn readonly_grants_authorize_inspection_and_deny_invasive_and_lifecycle_actions() {
    let temp = TempDir::new().unwrap();
    let (tool, _) = make_mock_tool(temp.path());
    let session_id = SessionId::new(1);

    // Positive evidence: read-only `devices` succeeds with read-only grants.
    let ok = tool
        .execute(
            make_invocation(
                session_id,
                json!({ "action": "devices" }),
                readonly_grants(false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&ok).contains("Local System"));

    // Every non-read-only action must fail closed with CapabilityDenied under read-only grants.
    for action in FridaAction::ALL
        .into_iter()
        .filter(|act| !act.is_read_only())
    {
        let class = classify_frida_action(action, None);
        assert_eq!(class.scheduling_class, SchedulingClass::Exec);
        if action.is_invasive_exec() {
            assert_eq!(class.approval_severity, ApprovalSeverity::Critical);
        } else {
            assert_eq!(class.approval_severity, ApprovalSeverity::High);
        }

        let err = tool
            .execute(
                make_invocation(
                    session_id,
                    json!({ "action": action.as_str() }),
                    readonly_grants(false),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "action `{}` must require frida-exec grant, got {err:?}",
            action.as_str()
        );
    }
}

#[tokio::test]
async fn remote_device_denied_without_network_capability_and_allowed_with_network_grant() {
    let temp = TempDir::new().unwrap();
    let (tool, _) = make_mock_tool(temp.path());
    let session_id = SessionId::new(1);

    let denied = tool
        .execute(
            make_invocation(
                session_id,
                json!({ "action": "processes", "device": "127.0.0.1:27042" }),
                readonly_grants(false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));

    // Generic ProcessSpawn allow_network = true MUST NOT bypass origin-specific NetworkConnect
    // for either explicit remote endpoints or unpinned remote aliases.
    for target_dev in ["remote", "127.0.0.1:27042"] {
        let bypass_denied = tool
            .execute(
                make_invocation(
                    session_id,
                    json!({ "action": "processes", "device": target_dev }),
                    readonly_grants(true),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(bypass_denied, SdkError::CapabilityDenied(_)),
            "ProcessSpawn allow_network must not authorize `{target_dev}`, got {bypass_denied:?}"
        );
    }

    // Positive evidence: allowed when an explicit origin-matching Tcp/DenyAll NetworkConnect
    // grant accompanies readonly_grants(false).
    let mut grants = readonly_grants(false);
    grants.push(CapabilitySpec::NetworkConnect {
        origin: "tcp://127.0.0.1:27042".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    });
    let allowed_via_net = tool
        .execute(
            make_invocation(
                session_id,
                json!({ "action": "processes", "device": "127.0.0.1:27042" }),
                grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&allowed_via_net).contains("target_app"));
}

#[tokio::test]
async fn all_twenty_seven_actions_succeed_end_to_end_over_mock_transport() {
    let temp = TempDir::new().unwrap();
    let target_bin = temp.path().join("sample_target");
    fs::write(&target_bin, b"ELF").unwrap();

    let (tool, mock) = make_mock_tool(temp.path());
    let caller = SessionId::new(10);
    let grants = full_exec_grants(false);
    let run = |args: Value| {
        let tool_ref = tool.clone();
        let grants_clone = grants.clone();
        async move {
            tool_ref
                .execute(
                    make_invocation(caller, args, grants_clone),
                    make_ctx(CancelSignal::never()),
                )
                .await
                .unwrap()
        }
    };

    // 1. devices
    let out = run(json!({ "action": "devices" })).await;
    assert!(first_text(&out).contains("Local System"));

    // 2. processes
    let out = run(json!({ "action": "processes", "filter": "target", "limit": 5 })).await;
    assert!(first_text(&out).contains("4242"));

    // 3. applications
    let out = run(json!({ "action": "applications", "device": "usb", "filter": "example" })).await;
    assert!(first_text(&out).contains("com.example.target"));

    // 4. attach
    let attached = run(json!({ "action": "attach", "pid": 4242 })).await;
    let sid1 = attached
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    assert!(first_text(&attached).contains(&sid1));

    // 5. spawn (local workspace-confined executable)
    let spawned = run(json!({
        "action": "spawn",
        "program": "sample_target",
        "args": ["--flag"],
        "cwd": ".",
        "env": { "DEMO_MODE": "1" }
    }))
    .await;
    let sid2 = spawned
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    assert!(first_text(&spawned).contains("suspended"));

    // 6. resume
    let resumed = run(json!({ "action": "resume", "session": sid2 })).await;
    assert!(first_text(&resumed).contains("Resumed pid"));

    // 7. sessions
    let snap = run(json!({ "action": "sessions" })).await;
    assert!(first_text(&snap).contains(&sid1));
    assert!(first_text(&snap).contains(&sid2));

    // 8. load
    let loaded = run(json!({
        "action": "load",
        "session": sid1,
        "name": "probe",
        "source": "rpc.exports = { ping() { return 'pong'; } };"
    }))
    .await;
    let script_id = loaded
        .details_json
        .get("script")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    assert!(first_text(&loaded).contains(&script_id));

    // 9. call
    let rpc_reply = run(json!({
        "action": "call",
        "script": script_id,
        "method": "ping",
        "call_args": [1, "two"]
    }))
    .await;
    assert!(first_text(&rpc_reply).contains("ping"));

    // 10. unload
    let unloaded = run(json!({ "action": "unload", "script": script_id })).await;
    assert!(first_text(&unloaded).contains("Unloaded script"));

    // 11. eval
    let evaled = run(json!({
        "action": "eval",
        "session": sid1,
        "source": "Process.enumerateModules().length"
    }))
    .await;
    assert!(first_text(&evaled).contains("Process.enumerateModules().length"));

    // 12. modules
    let mods = run(json!({ "action": "modules", "session": sid1, "filter": "demo" })).await;
    assert!(first_text(&mods).contains("libdemo.so"));

    // 13. exports
    let exps = run(json!({
        "action": "exports",
        "session": sid1,
        "module": "libdemo.so",
        "filter": "license"
    }))
    .await;
    assert!(first_text(&exps).contains("check_license"));

    // 14. symbols
    let syms = run(json!({
        "action": "symbols",
        "session": sid1,
        "module": "libdemo.so"
    }))
    .await;
    assert!(first_text(&syms).contains("internal_verify"));

    // 15. ranges
    let rngs = run(json!({
        "action": "ranges",
        "session": sid1,
        "protection": "r-x"
    }))
    .await;
    assert!(first_text(&rngs).contains("0x1000"));

    // 16. threads
    let thr = run(json!({ "action": "threads", "session": sid1 })).await;
    assert!(first_text(&thr).contains("thread 101"));

    // 17. resolve
    let res = run(json!({
        "action": "resolve",
        "session": sid1,
        "target": "libdemo.so!check_license"
    }))
    .await;
    assert!(first_text(&res).contains("0x1000"));

    // 18. read
    let rd = run(json!({
        "action": "read",
        "session": sid1,
        "target": "0x1000",
        "size": 16
    }))
    .await;
    assert!(first_text(&rd).contains("48 8b 05 11"));

    // 19. write
    let wr = run(json!({
        "action": "write",
        "session": sid1,
        "target": "0x1008",
        "data": "cc cc"
    }))
    .await;
    assert!(first_text(&wr).contains("Wrote 2 byte(s)"));
    let updated_mem = mock.get_memory(0x1000).unwrap();
    assert_eq!(&updated_mem[8..10], &[0xcc, 0xcc]);

    // 20. scan
    let sc = run(json!({
        "action": "scan",
        "session": sid1,
        "target": "0x1000",
        "size": 16,
        "pattern": "48 8b ?? ??"
    }))
    .await;
    assert!(first_text(&sc).contains("2 match(es)"));

    // 21. hook
    let hk = run(json!({
        "action": "hook",
        "session": sid1,
        "target": "libdemo.so!check_license",
        "nargs": 2,
        "strings": [0],
        "backtrace": true,
        "retval": true
    }))
    .await;
    let hook_id = hk
        .details_json
        .pointer("/hook/id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    assert!(first_text(&hk).contains("attached at 0x1000"));

    // 22. hooks
    let hks = run(json!({ "action": "hooks", "session": sid1 })).await;
    assert!(first_text(&hks).contains("check_license"));

    // 23. messages
    mock.push_message(
        FridaMessageKind::Hook,
        &sid1,
        Some("agent".to_owned()),
        json!({"hook": hook_id, "phase": "enter"}),
        None,
    );
    let drained = run(json!({
        "action": "messages",
        "session": sid1,
        "since": 0,
        "clear": true
    }))
    .await;
    assert!(first_text(&drained).contains("1 of 1 message(s)"));

    // 24. unhook
    let unhk = run(json!({
        "action": "unhook",
        "session": sid1,
        "hook": hook_id
    }))
    .await;
    assert!(first_text(&unhk).contains("Detached hook"));

    // 25. kill (on spawned sid2)
    let killed = run(json!({ "action": "kill", "session": sid2 })).await;
    assert!(first_text(&killed).contains("Killed pid"));

    // 26. detach (on attached sid1)
    let detached = run(json!({ "action": "detach", "session": sid1 })).await;
    assert!(first_text(&detached).contains("Detached"));

    // 27. stop
    let stopped = run(json!({ "action": "stop" })).await;
    assert!(first_text(&stopped).contains("Frida worker stopped"));
    assert!(!tool.supervisor().live_state().running);
}

#[tokio::test]
async fn session_ownership_fencing_blocks_foreign_session_access_enumeration_and_stop() {
    let temp = TempDir::new().unwrap();
    let (tool, mock) = make_mock_tool(temp.path());
    let owner = SessionId::new(1);
    let intruder = SessionId::new(2);
    let grants = full_exec_grants(false);

    let attached = tool
        .execute(
            make_invocation(
                owner,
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
                owner,
                json!({ "action": "load", "session": sid, "source": "send('hi');" }),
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

    mock.push_message(
        FridaMessageKind::Send,
        &sid,
        Some(script_id.clone()),
        json!({"owner_event": true}),
        None,
    );

    // Intruder cannot read, eval, write, detach, kill, drain targeted messages, call/unload script,
    // or stop the worker while owner has an active session.
    for forbidden_call in [
        json!({ "action": "read", "session": sid, "target": "0x1000", "size": 8 }),
        json!({ "action": "eval", "session": sid, "source": "1 + 1" }),
        json!({ "action": "write", "session": sid, "target": "0x1000", "data": "90" }),
        json!({ "action": "detach", "session": sid }),
        json!({ "action": "kill", "session": sid }),
        json!({ "action": "messages", "session": sid }),
        json!({ "action": "call", "script": script_id, "method": "ping" }),
        json!({ "action": "unload", "script": script_id }),
        json!({ "action": "stop" }),
    ] {
        let err = tool
            .execute(
                make_invocation(intruder, forbidden_call.clone(), grants.clone()),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "foreign call {forbidden_call} must fail closed, got {err:?}"
        );
    }

    // Intruder sees zero sessions in `sessions` snapshot.
    let intruder_snap = tool
        .execute(
            make_invocation(intruder, json!({ "action": "sessions" }), grants.clone()),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&intruder_snap).contains("No live sessions."));

    // Intruder unfiltered `messages(clear: true)` sees nothing and does NOT clear owner's buffer.
    let intruder_msgs = tool
        .execute(
            make_invocation(
                intruder,
                json!({ "action": "messages", "clear": true }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&intruder_msgs).contains("No buffered messages."));

    // Owner still drains its untouched message cleanly.
    let owner_msgs = tool
        .execute(
            make_invocation(owner, json!({ "action": "messages" }), grants),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&owner_msgs).contains("owner_event"));
}

#[tokio::test]
async fn workspace_boundary_confines_script_files_spawn_programs_cwd_and_python_override() {
    let outer = TempDir::new().unwrap();
    let workspace = outer.path().join("workspace");
    let outside = outer.path().join("outside");
    fs::create_dir_all(workspace.join("scripts")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(
        workspace.join("scripts/agent.js"),
        "send('loaded-from-workspace');",
    )
    .unwrap();
    fs::write(outside.join("secret.js"), "send('outside-secret');").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        outside.join("secret.js"),
        workspace.join("scripts/escape.js"),
    )
    .unwrap();

    let (tool, _) = make_mock_tool(&workspace);
    let caller = SessionId::new(1);
    let grants = full_exec_grants(false);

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

    // Positive evidence: workspace-contained script_file loads cleanly.
    let loaded = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "load", "session": sid, "script_file": "scripts/agent.js" }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&loaded).contains("Loaded script"));

    // Traversal, outside absolute path, tilde path, and NUL injection must all fail closed.
    let outside_abs = outside.join("secret.js").to_string_lossy().into_owned();
    for bad_path in [
        "../outside/secret.js",
        outside_abs.as_str(),
        "~/secret.js",
        "scripts/a\0b.js",
    ] {
        let err = tool
            .execute(
                make_invocation(
                    caller,
                    json!({ "action": "load", "session": sid, "script_file": bad_path }),
                    grants.clone(),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "escaping script_file `{bad_path}` must fail closed, got {err:?}"
        );
    }

    #[cfg(unix)]
    {
        let symlink_err = tool
            .execute(
                make_invocation(
                    caller,
                    json!({ "action": "load", "session": sid, "script_file": "scripts/escape.js" }),
                    grants.clone(),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(symlink_err, SdkError::CapabilityDenied(_)),
            "escaping symlink script_file must fail closed, got {symlink_err:?}"
        );
    }

    // Local spawn outside workspace or with dangerous LD_PRELOAD env fails closed.
    let bad_spawn = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "spawn", "program": "/bin/sh" }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_spawn, SdkError::CapabilityDenied(_)));

    let bad_env = tool
        .execute(
            make_invocation(
                caller,
                json!({
                    "action": "spawn",
                    "device": "usb",
                    "program": "com.example.app",
                    "env": { "LD_PRELOAD": "/tmp/evil.so" }
                }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_env, SdkError::CapabilityDenied(_)));

    // Per-call python override is denied by default.
    let bad_python = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "devices", "python": "/usr/bin/python3" }),
                grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_python, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn memory_dump_and_message_redaction_scrubs_secrets_in_hex_ascii_and_json() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let custom_secret = "custom-frida-secret-9876543210";
    let api_key = "sk-test-secret-0123456789abcdef";
    let aws_key = "AKIAIOSFODNN7EXAMPLE";
    let mem_payload = format!(
        "prefix Authorization: Bearer {api_key} aws={aws_key} custom={custom_secret} suffix"
    );
    mock.set_memory(0x2000, mem_payload.as_bytes().to_vec());

    let config = fixture_attach_rules(
        FridaToolConfig::new(temp.path())
            .with_transport(mock.clone())
            .with_redacted_secrets([custom_secret]),
    );
    let tool = FridaTool::new(config);
    let caller = SessionId::new(1);
    let grants = full_exec_grants(false);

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

    // Redacted memory read: neither text dump nor details_json hex may contain secret bytes.
    let read_out = tool
        .execute(
            make_invocation(
                caller,
                json!({
                    "action": "read",
                    "session": sid,
                    "target": "0x2000",
                    "size": mem_payload.len()
                }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();

    let dump_text = first_text(&read_out);
    assert!(dump_text.contains("redacted"));
    assert!(dump_text.contains("XX"));
    assert!(!dump_text.contains(api_key));
    assert!(!dump_text.contains(aws_key));
    assert!(!dump_text.contains(custom_secret));

    let details_hex = read_out
        .details_json
        .pointer("/read/hex")
        .and_then(Value::as_str)
        .unwrap();
    assert!(!details_hex.contains(&hex::encode(api_key)));
    assert!(!details_hex.contains(&hex::encode(aws_key)));
    assert!(!details_hex.contains(&hex::encode(custom_secret)));
    assert!(
        read_out
            .details_json
            .pointer("/read/redacted_spans")
            .and_then(Value::as_u64)
            .unwrap()
            >= 3
    );

    // Messages with secret in JSON payload + base64 binary data + ANSI escape injection.
    let encoded_secret = base64::engine::general_purpose::STANDARD.encode(api_key.as_bytes());
    mock.push_message(
        FridaMessageKind::Send,
        &sid,
        Some("script-1".to_owned()),
        json!({ "token": format!("\x1b[31m{api_key}\x1b[0m") }),
        Some(encoded_secret.clone()),
    );
    let msg_out = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "messages", "session": sid }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let msg_text = first_text(&msg_out);
    assert!(msg_text.contains(REDACTED_PLACEHOLDER));
    assert!(!msg_text.contains(api_key));
    assert!(!msg_text.contains('\x1b'));
    assert!(!msg_text.contains(&encoded_secret));

    // Eval response redaction.
    let eval_out = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "eval", "session": sid, "source": format!("'{api_key}'") }),
                grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(!first_text(&eval_out).contains(api_key));
    assert!(first_text(&eval_out).contains(REDACTED_PLACEHOLDER));
}

#[tokio::test]
async fn resource_caps_and_rpc_deadlines_enforce_bounds_timeout_and_cancellation() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    mock.set_max_buffered_messages(2);

    let config = fixture_attach_rules(
        FridaToolConfig::new(temp.path())
            .with_transport(mock.clone())
            .with_max_read_bytes(16)
            .with_max_scan_bytes(32)
            .with_max_write_bytes(8)
            .with_max_active_sessions(1)
            .with_request_timeout(Duration::from_millis(80)),
    );
    let tool = FridaTool::new(config);
    let caller = SessionId::new(1);
    let grants = full_exec_grants(false);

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

    // Active session limit = 1 rejects second attach.
    let second = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "attach", "pid": 8080 }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(second, SdkError::InvalidArgument(_)));

    // Oversized read, scan, write, and invalid hex write fail before touching worker.
    for bad_args in [
        json!({ "action": "read", "session": sid, "target": "0x1000", "size": 17 }),
        json!({ "action": "scan", "session": sid, "target": "0x1000", "size": 33, "pattern": "90" }),
        json!({ "action": "write", "session": sid, "target": "0x1000", "data": "90 90 90 90 90 90 90 90 90" }),
        json!({ "action": "write", "session": sid, "target": "0x1000", "data": "zz" }),
        json!({ "action": "hook", "session": sid, "target": "0x1000", "nargs": 9 }),
    ] {
        let err = tool
            .execute(
                make_invocation(caller, bad_args.clone(), grants.clone()),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidArgument(_)),
            "oversized/malformed call {bad_args} must fail, got {err:?}"
        );
    }

    // Ring buffer drops oldest entries beyond capacity and surfaces dropped counter.
    for idx in 1..=4_u32 {
        mock.push_message(
            FridaMessageKind::Send,
            &sid,
            None,
            json!({ "idx": idx }),
            None,
        );
    }
    let drained = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "messages", "session": sid }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert_eq!(drained.details_json.get("dropped"), Some(&json!(2)));

    // RPC deadline triggers SdkError::TimedOut.
    mock.set_op_delay("threads", Duration::from_secs(2));
    let timed_out = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "threads", "session": sid }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(timed_out, SdkError::TimedOut(_)));

    // Cooperative CancelSignal cancels an in-flight call deterministically via a barrier.
    mock.clear_op_delay("threads");
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    mock.set_op_barrier("threads", Arc::clone(&entered), Some(Arc::clone(&release)));
    let (cancel_tx, cancel_signal) = CancelSignal::channel();
    let cancel_task = tokio::spawn(async move {
        entered.wait().await;
        let _ = cancel_tx.send(true);
    });
    let cancelled = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "threads", "session": sid }),
                grants,
            ),
            make_ctx(cancel_signal),
        )
        .await
        .unwrap_err();
    cancel_task.await.unwrap();
    mock.clear_op_barrier("threads");
    assert!(matches!(cancelled, SdkError::Cancelled(_)));
}

#[tokio::test]
async fn confined_stdio_transport_speaks_ndjson_handles_events_and_enforces_frame_cap() {
    let temp = TempDir::new().unwrap();
    let (host_to_worker, worker_stdin) = tokio::io::duplex(64 * 1024);
    let (worker_stdout, host_from_worker) = tokio::io::duplex(64 * 1024);

    // Spawn a deterministic NDJSON fake worker over duplex streams.
    let worker_task = tokio::spawn(async move {
        let mut reader = BufReader::new(worker_stdin);
        let mut writer = worker_stdout;
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let id = req.get("id").and_then(Value::as_str).unwrap().to_owned();
            let op = req.get("op").and_then(Value::as_str).unwrap();
            match op {
                "ping" => {
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "result": {
                            "protocol": 1,
                            "fridaVersion": "17.17.0",
                            "python": "3.12.1",
                            "executable": "/opt/venv/bin/python"
                        }
                    });
                    writer
                        .write_all(format!("{reply}\n").as_bytes())
                        .await
                        .unwrap();
                }
                "devices" => {
                    // Push an interleaved async event before answering the RPC.
                    let event = json!({
                        "event": "message",
                        "record": {
                            "seq": 1,
                            "kind": "send",
                            "session": "session-1",
                            "payload": {"hello": "async"},
                            "timestamp": 1_700_000_000_000_u64
                        }
                    });
                    writer
                        .write_all(format!("{event}\n").as_bytes())
                        .await
                        .unwrap();
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "result": [{"id": "local", "name": "Stdio Local", "type": "local"}]
                    });
                    writer
                        .write_all(format!("{reply}\n").as_bytes())
                        .await
                        .unwrap();
                }
                "oversized" => {
                    let huge = format!(
                        "{{\"id\":\"{id}\",\"ok\":true,\"result\":\"{}\"}}\n",
                        "A".repeat(4096)
                    );
                    let _ = writer.write_all(huge.as_bytes()).await;
                }
                "shutdown" => {
                    let reply = json!({"id": id, "ok": true, "result": {"shutdown": true}});
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                    break;
                }
                _ => {
                    let reply = json!({"id": id, "ok": false, "error": "unknown op"});
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
            }
            let _ = writer.flush().await;
            line.clear();
        }
    });

    let mut stdio_cfg = StdioWorkerConfig::minimal(
        temp.path().to_path_buf(),
        "oms/tool-re-frida-test",
        default_sanitized_frida_env(temp.path()),
        2048,
    );
    stdio_cfg.max_buffered_messages = 16;
    stdio_cfg.max_buffered_event_bytes = 16 * 1024;

    let transport = Arc::new(
        ConfinedStdioWorkerTransport::from_connected_streams(
            stdio_cfg.clone(),
            host_to_worker,
            host_from_worker,
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap(),
    );

    let supervisor =
        FridaWorkerSupervisor::with_transport(FridaToolConfig::new(temp.path()), transport.clone());
    let devices = supervisor
        .devices(Duration::from_secs(5), &CancelSignal::never())
        .await
        .unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].name, "Stdio Local");

    let live = supervisor.live_state();
    assert!(live.running);
    assert_eq!(live.frida_version.as_deref(), Some("17.17.0"));
    assert_eq!(live.events_seen, 1);

    // Oversized NDJSON response frame triggers fail-closed error and retires the transport.
    let err = transport
        .request(
            "oversized",
            json!({}),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("2048")
            || matches!(err, oms_tool_re_frida::FridaError::TransportClosed(_)),
        "unexpected oversized frame error: {err:?}"
    );
    assert!(!transport.live_state().running);

    worker_task.abort();

    // Verify build_worker_confinement_policy enforces clean env, no network, no subprocess.
    let fake_python = temp.path().join("python3");
    fs::write(&fake_python, b"#!/bin/sh\n").unwrap();
    let policy = build_worker_confinement_policy(&fake_python, temp.path(), &stdio_cfg).unwrap();
    assert!(!policy.allow_network);
    assert!(!policy.allow_subprocess);
    let env_map: BTreeMap<String, String> = policy.allowed_env.into_iter().collect();
    assert_eq!(
        env_map.get("PYTHONNOUSERSITE").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        env_map.get("PYTHONUNBUFFERED").map(String::as_str),
        Some("1")
    );
    assert!(!env_map.contains_key("OPENAI_API_KEY"));
    assert!(!env_map.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert_eq!(policy.working_dir.as_deref().map(Path::is_dir), Some(true));
}

#[tokio::test]
async fn rpc_tool_server_serves_frida_over_duplex_protobuf_rpc() {
    let temp = TempDir::new().unwrap();
    let mock = Arc::new(MockFridaWorkerTransport::new());
    let config = FridaToolConfig::new(temp.path()).with_transport(mock);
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
        Arc::new(DenyAllHostCapProxy::new("rpc test denies host caps")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    // Custom injected transport MUST advertise PrivilegedService, never ConfinedNative.
    assert!(
        client
            .verify_identity(MODULE_ID, MODULE_VERSION, TrustClass::ConfinedNative)
            .is_err()
    );
    client
        .verify_identity(
            UNCONFINED_MODULE_ID,
            MODULE_VERSION,
            TrustClass::PrivilegedService,
        )
        .unwrap();
    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, FRIDA_TOOL_ID);

    // Authorized read-only call over Protobuf RPC succeeds.
    let ok_inv = make_invocation(
        SessionId::new(1),
        json!({ "action": "devices" }),
        readonly_grants(false),
    );
    let ok_out = client.invoke_tool(ok_inv).await.unwrap();
    assert!(!ok_out.is_error);
    assert!(first_text(&ok_out).contains("Local System"));

    // Empty granted_capabilities over Protobuf RPC fails closed with CapabilityDenied.
    let denied_inv = make_invocation(
        SessionId::new(1),
        json!({ "action": "attach", "pid": 4242 }),
        Vec::new(),
    );
    let denied_err = client.invoke_tool(denied_inv).await.unwrap_err();
    assert!(
        matches!(denied_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied over RPC, got {denied_err:?}"
    );

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn standalone_binary_performs_stdio_rpc_handshake_and_enforces_empty_grant_denial() {
    let temp = TempDir::new().unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_oms-tool-re-frida"))
        .args([
            "--connection-epoch",
            "1",
            "--workspace-dir",
            &temp.path().to_string_lossy(),
            "--confined",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let limits = WireLimits::default();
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
        Arc::new(DenyAllHostCapProxy::new("binary test denies host caps")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    client
        .verify_identity(MODULE_ID, MODULE_VERSION, TrustClass::ConfinedNative)
        .unwrap();
    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, FRIDA_TOOL_ID);

    let denied = client
        .invoke_tool(make_invocation(
            SessionId::new(1),
            json!({ "action": "devices" }),
            Vec::new(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));

    drop(client);
    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[tokio::test]
async fn remote_network_connect_grant_requires_tcp_deny_all_and_matching_origin() {
    let temp = TempDir::new().unwrap();
    let (tool, _) = make_mock_tool(temp.path());
    let session_id = SessionId::new(1);

    // Unrelated HTTPS grant MUST NOT authorize any remote Frida device.
    let mut https_grants = readonly_grants(false);
    https_grants.push(CapabilitySpec::NetworkConnect {
        origin: "https://docs.rs".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    });
    for remote_dev in [
        "remote",
        "socket",
        "SOCKET",
        "tcp",
        "barebone",
        "SOCKET@127.0.0.1:27042",
        "169.254.169.254:27042",
    ] {
        let err = tool
            .execute(
                make_invocation(
                    session_id,
                    json!({ "action": "processes", "device": remote_dev }),
                    https_grants.clone(),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "HTTPS grant must not authorize `{remote_dev}`, got {err:?}"
        );
    }

    // Specific TCP grant with RedirectPolicy::SameOriginOnly fails closed.
    let mut non_deny_tcp = readonly_grants(false);
    non_deny_tcp.push(CapabilitySpec::NetworkConnect {
        origin: "tcp://127.0.0.1:27042".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    });
    let err = tool
        .execute(
            make_invocation(
                session_id,
                json!({ "action": "processes", "device": "127.0.0.1:27042" }),
                non_deny_tcp,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));

    // Specific TCP DenyAll grant authorizes matching SOCKET@127.0.0.1:27042, rejects mismatched
    // metadata host and generic `"socket"` / `"remote"` aliases.
    let mut pinned_tcp = readonly_grants(false);
    pinned_tcp.push(CapabilitySpec::NetworkConnect {
        origin: "tcp://127.0.0.1:27042".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    });
    let ok = tool
        .execute(
            make_invocation(
                session_id,
                json!({ "action": "processes", "device": "SOCKET@127.0.0.1:27042" }),
                pinned_tcp.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&ok).contains("target_app"));

    // Even fully authorized exact-origin callers cannot request non-local spawn: the tool cannot
    // establish a cleanup identity before process creation.
    let mut remote_spawn_grants = full_exec_grants(false);
    remote_spawn_grants.push(CapabilitySpec::NetworkConnect {
        origin: "tcp://127.0.0.1:27042".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    });
    let remote_spawn_err = tool
        .execute(
            make_invocation(
                session_id,
                json!({
                    "action": "spawn",
                    "device": "127.0.0.1:27042",
                    "program": "com.example.target"
                }),
                remote_spawn_grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(remote_spawn_err, SdkError::InvalidArgument(_))
            && remote_spawn_err
                .to_string()
                .contains("spawn is disabled for non-local devices"),
        "non-local spawn must fail before worker dispatch, got {remote_spawn_err:?}"
    );

    for disallowed in ["169.254.169.254:27042", "socket", "remote", "barebone"] {
        let err = tool
            .execute(
                make_invocation(
                    session_id,
                    json!({ "action": "processes", "device": disallowed }),
                    pinned_tcp.clone(),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "pinned TCP grant must not authorize `{disallowed}`, got {err:?}"
        );
    }

    // Generic ProcessSpawn allow_network = true MUST NOT authorize unpinned aliases OR arbitrary
    // remote hosts without an origin-specific NetworkConnect grant.
    for denied_with_spawn_net in ["socket", "remote", "barebone", "169.254.169.254:27042"] {
        let err = tool
            .execute(
                make_invocation(
                    session_id,
                    json!({ "action": "processes", "device": denied_with_spawn_net }),
                    readonly_grants(true),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "ProcessSpawn allow_network must not authorize `{denied_with_spawn_net}`, got {err:?}"
        );
    }
}

#[tokio::test]
async fn workspace_subpath_and_fs_constraints_block_decoy_cwd_extension_depth_and_size_bypasses() {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join("bin")).unwrap();
    fs::create_dir_all(temp.path().join("restricted")).unwrap();
    fs::create_dir_all(temp.path().join("scripts/nested")).unwrap();
    fs::create_dir_all(temp.path().join("venv")).unwrap();
    fs::write(temp.path().join("bin/app"), b"ELF").unwrap();
    fs::write(temp.path().join("restricted/app"), b"ELF").unwrap();
    fs::write(temp.path().join("scripts/ok.js"), "send('ok');").unwrap();
    fs::write(temp.path().join("scripts/nested/deep.js"), "send('deep');").unwrap();
    fs::write(temp.path().join("scripts/secret.txt"), "not javascript").unwrap();
    fs::write(
        temp.path().join("scripts/too_big.js"),
        "send('this script intentionally exceeds forty bytes for max_read_bytes test');",
    )
    .unwrap();
    fs::write(temp.path().join("venv/python3"), b"#!/bin/sh\n").unwrap();

    let mock = Arc::new(MockFridaWorkerTransport::new());
    let config = FridaToolConfig::new(temp.path())
        .with_transport(mock)
        .with_allow_python_override(true);
    let tool = FridaTool::new(config);
    let caller = SessionId::new(1);

    // 1. Subpath grant limited to `bin`: cwd `restricted` and decoy `script_file` MUST fail closed.
    let bin_only_grants = vec![
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
            subpath: Some(RelativeResourcePath::parse("bin").unwrap()),
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: false,
                allowed_extensions: Vec::new(),
            },
        },
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                ResourceHandleId::new(FRIDA_WORKER_HANDLE).unwrap(),
                ResourceHandleId::new(FRIDA_EXEC_HANDLE).unwrap(),
            ],
            allow_network: false,
        },
    ];

    let cwd_denied = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "spawn", "program": "bin/app", "cwd": "restricted" }),
                bin_only_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(cwd_denied, SdkError::CapabilityDenied(_)));

    let decoy_denied = tool
        .execute(
            make_invocation(
                caller,
                json!({
                    "action": "spawn",
                    "program": "restricted/app",
                    "cwd": "bin",
                    "script_file": "bin/app"
                }),
                bin_only_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(decoy_denied, SdkError::CapabilityDenied(_)));

    // Positive evidence: spawn inside authorized `bin` for both program and cwd succeeds.
    let ok_spawn = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "spawn", "program": "bin/app", "cwd": "bin" }),
                bin_only_grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let sid = ok_spawn
        .details_json
        .get("session")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // 2. Grant limited to `scripts` with allow_subdirectories=false, allowed_extensions=[".js"],
    //    and max_read_bytes=Some(40).
    let scripts_constrained_grants = vec![
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
            subpath: Some(RelativeResourcePath::parse("scripts").unwrap()),
            constraints: FsConstraints {
                max_read_bytes: Some(40),
                allow_list_dir: true,
                allow_subdirectories: false,
                allowed_extensions: vec![".js".to_owned()],
            },
        },
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![
                ResourceHandleId::new(FRIDA_WORKER_HANDLE).unwrap(),
                ResourceHandleId::new(FRIDA_EXEC_HANDLE).unwrap(),
            ],
            allow_network: false,
        },
    ];

    let ok_load = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "load", "session": sid, "script_file": "scripts/ok.js" }),
                scripts_constrained_grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&ok_load).contains("Loaded script"));

    for blocked_file in [
        "scripts/nested/deep.js",
        "scripts/secret.txt",
        "scripts/too_big.js",
    ] {
        let err = tool
            .execute(
                make_invocation(
                    caller,
                    json!({ "action": "load", "session": sid, "script_file": blocked_file }),
                    scripts_constrained_grants.clone(),
                ),
                make_ctx(CancelSignal::never()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "constrained FsRead grant must reject `{blocked_file}`, got {err:?}"
        );
    }

    // 3. Enabled python override still obeys subpath FsRead grants.
    let py_denied = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "devices", "python": "venv/python3" }),
                scripts_constrained_grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap_err();
    assert!(matches!(py_denied, SdkError::CapabilityDenied(_)));

    let py_allowed = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "devices", "python": "venv/python3" }),
                readonly_grants(false),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    assert!(first_text(&py_allowed).contains("Local System"));
}

#[tokio::test]
async fn redactor_scrubs_sensitive_json_keys_tab_auth_headers_and_caps_malformed_hex_size() {
    let temp = TempDir::new().unwrap();
    let (tool, mock) = make_mock_tool(temp.path());
    let caller = SessionId::new(1);
    let grants = full_exec_grants(false);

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

    // Opaque values under sensitive JSON keys (nested + arrays + hyphenated) must all redact.
    mock.push_message(
        FridaMessageKind::Send,
        &sid,
        Some("script-1".to_owned()),
        json!({
            "password": "my_secret_pass_123",
            "api_key": "opaque_secret_1234",
            "api-key": "hyphen_secret_5678",
            "access_token": "tok_opaque_123456",
            "Authorization": "Token opaque_auth_9999",
            "tokens": ["opaque_arr_1111", "opaque_arr_2222"],
            "safe_label": "visible_value"
        }),
        None,
    );
    let msg_out = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "messages", "session": sid }),
                grants.clone(),
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let msg_text = first_text(&msg_out);
    let details_text = msg_out.details_json.to_string();
    for secret in [
        "my_secret_pass_123",
        "opaque_secret_1234",
        "hyphen_secret_5678",
        "tok_opaque_123456",
        "opaque_auth_9999",
        "opaque_arr_1111",
        "opaque_arr_2222",
    ] {
        assert!(!msg_text.contains(secret), "leaked `{secret}` in text");
        assert!(
            !details_text.contains(secret),
            "leaked `{secret}` in details_json"
        );
    }
    assert!(msg_text.contains("visible_value"));

    // Tab-separated Bearer/Basic and hyphenated/generic KV secrets in raw memory dumps must redact.
    let mem_text = concat!(
        "Bearer\ttab_bearer_secret_9876 ",
        "Basic\tdXNlcjpwYXNzMTIzNDU2 ",
        "api-key: hyphen_kv_secret_1234 ",
        "token=opaque_kv_token_1234 ",
        "secret=opaque_kv_secret_5678 ",
        "Authorization: Token opaque_hdr_val_9012"
    );
    mock.set_memory(0x3000, mem_text.as_bytes().to_vec());
    let read_out = tool
        .execute(
            make_invocation(
                caller,
                json!({ "action": "read", "session": sid, "target": "0x3000", "size": mem_text.len() }),
                grants,
            ),
            make_ctx(CancelSignal::never()),
        )
        .await
        .unwrap();
    let dump_text = first_text(&read_out);
    let details_hex = read_out
        .details_json
        .pointer("/read/hex")
        .and_then(Value::as_str)
        .unwrap();
    for secret in [
        "tab_bearer_secret_9876",
        "dXNlcjpwYXNzMTIzNDU2",
        "hyphen_kv_secret_1234",
        "opaque_kv_token_1234",
        "opaque_kv_secret_5678",
        "opaque_hdr_val_9012",
    ] {
        assert!(!dump_text.contains(secret), "leaked `{secret}` in hex dump");
        assert!(
            !details_hex.contains(&hex::encode(secret)),
            "leaked hex of `{secret}` in details_json"
        );
    }

    // Malformed hex with untrusted huge worker `size` must cap allocations to HARD_MAX_READ_BYTES.
    let redactor = MemoryRedactor::new();
    let huge_malformed = FridaMemoryRead {
        address: "0x4000".to_owned(),
        size: usize::MAX,
        hex: "not-valid-hex".to_owned(),
    };
    let bounded = redactor.redact_memory_read(&huge_malformed);
    assert_eq!(bounded.size, HARD_MAX_READ_BYTES);
    assert_eq!(bounded.bytes.len(), HARD_MAX_READ_BYTES);
    assert_eq!(bounded.redacted_bytes, HARD_MAX_READ_BYTES);
}

#[tokio::test]
async fn worker_retirement_and_malformed_handshake_clear_ownership_and_reap_cleanly() {
    let temp = TempDir::new().unwrap();
    let (host_to_worker, worker_stdin) = tokio::io::duplex(64 * 1024);
    let (worker_stdout, host_from_worker) = tokio::io::duplex(64 * 1024);

    let worker_task = tokio::spawn(async move {
        let mut reader = BufReader::new(worker_stdin);
        let mut writer = worker_stdout;
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let id = req.get("id").and_then(Value::as_str).unwrap().to_owned();
            let op = req.get("op").and_then(Value::as_str).unwrap();
            match op {
                "ping" => {
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "result": {
                            "protocol": 1,
                            "fridaVersion": "17.17.0",
                            "python": "3.12.1",
                            "executable": "/opt/venv/bin/python"
                        }
                    });
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
                "inspect_target" => {
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "result": [{
                            "pid": 4242,
                            "name": "target_app",
                            "executablePath": "/workspace/target_app",
                            "startTime": "2026-12-28T09:00:00Z",
                            "uid": 1000
                        }]
                    });
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
                "attach" => {
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "result": {
                            "id": "session-1",
                            "pid": 4242,
                            "name": "target_app",
                            "device": "local",
                            "scripts": [],
                            "pendingResume": false,
                            "agentInstalled": true,
                            "processIdentity": {
                                "pid": 4242,
                                "name": "target_app",
                                "executablePath": "/workspace/target_app",
                                "startTime": "2026-12-28T09:00:00Z",
                                "uid": 1000
                            }
                        }
                    });
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
                "load" => {
                    let reply = json!({
                        "id": id,
                        "ok": true,
                        "result": {
                            "id": "script-1",
                            "session": "session-1",
                            "name": "probe"
                        }
                    });
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
                "threads" => {
                    // Simulate worker crash (EOF without replying).
                    break;
                }
                _ => {
                    let reply = json!({"id": id, "ok": true, "result": {}});
                    let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
                }
            }
            let _ = writer.flush().await;
            line.clear();
        }
    });

    let mut stdio_cfg = StdioWorkerConfig::minimal(
        temp.path().to_path_buf(),
        "oms/tool-re-frida-retire-test",
        default_sanitized_frida_env(temp.path()),
        64 * 1024,
    );
    stdio_cfg.max_buffered_messages = 16;
    stdio_cfg.max_buffered_event_bytes = 16 * 1024;
    let transport = Arc::new(
        ConfinedStdioWorkerTransport::from_connected_streams(
            stdio_cfg.clone(),
            host_to_worker,
            host_from_worker,
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap(),
    );

    let config =
        fixture_attach_rules(FridaToolConfig::new(temp.path()).with_max_active_sessions(1));
    let supervisor = FridaWorkerSupervisor::with_transport(config, transport.clone());
    let owner = SessionId::new(1);
    let other = SessionId::new(2);
    let grants = full_exec_grants(false);

    let attached = supervisor
        .attach(
            owner,
            AttachProcessParams {
                device: None,
                pid: Some(4242),
                name: None,
                target_id: None,
                granted_capabilities: &grants,
                binding: None,
            },
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(attached.id, "session-1");
    let _loaded = supervisor
        .load_script(
            owner,
            "session-1",
            "send('x');",
            Some("probe"),
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap();

    // While live, foreign session cannot stop the worker.
    assert!(matches!(
        supervisor.stop_for_session(other).await,
        Err(oms_tool_re_frida::FridaError::ForeignOwnerConflict { .. })
    ));

    // Trigger worker crash during `threads`: transport retires and supervisor clears ownership.
    let crashed = supervisor
        .threads(
            owner,
            "session-1",
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        crashed,
        oms_tool_re_frida::FridaError::TransportClosed(_)
    ));
    assert!(!supervisor.live_state().running);

    // After worker retirement, foreign `stop` succeeds (no ghost ForeignOwnerConflict) and stale
    // `script-1` ownership is gone (`NotFound`, not `ForeignOwnerConflict`).
    supervisor.stop_for_session(other).await.unwrap();
    let stale_script = supervisor
        .unload_script(
            other,
            "script-1",
            Duration::from_secs(5),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        stale_script,
        oms_tool_re_frida::FridaError::NotFound(_)
    ));
    worker_task.abort();

    // Malformed `ping` handshake payload fails with WorkerProtocol and cleanly shuts down.
    let (bad_to_worker, bad_stdin) = tokio::io::duplex(8 * 1024);
    let (mut bad_stdout, bad_from_worker) = tokio::io::duplex(8 * 1024);
    let bad_worker = tokio::spawn(async move {
        let mut reader = BufReader::new(bad_stdin);
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let id = req.get("id").and_then(Value::as_str).unwrap();
            let bad_reply = json!({ "id": id, "ok": true, "result": { "unexpected": true } });
            let _ = bad_stdout
                .write_all(format!("{bad_reply}\n").as_bytes())
                .await;
            let _ = bad_stdout.flush().await;
        }
    });
    let handshake_err = ConfinedStdioWorkerTransport::from_connected_streams(
        stdio_cfg,
        bad_to_worker,
        bad_from_worker,
        Duration::from_secs(5),
        &CancelSignal::never(),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        handshake_err,
        oms_tool_re_frida::FridaError::WorkerProtocol(_)
    ));
    let _ = bad_worker.await;
}
