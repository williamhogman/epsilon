//! Deterministic simulation tests for the Phase 1 vendor-neutral compute provider seam
//! (`epsilon-compute-v1`, `[D8]`, `PR-01`, `PR-04`, `PR-08`, `PR-09`).

use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_compute::{RemoteProcessRunner, RemoteWorkspaceFs};
use epsilon_core::{
    AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BudgetedSandboxManager, Clock, CoreError,
    ModelStreamEvent, ProcessRunner, RngSource, SandboxExecTransport, SandboxProvider, WorkspaceFs,
};
use epsilon_proto::{
    AttachmentMode, ComputeBudget, CoreTool, ModelConfig, PromptMode, SandboxSalvageFormat,
    SandboxSpec, SandboxState, SessionId, ToolCall,
};
use epsilon_sim::{FakeFs, FakeModelClient, FakeSandboxProvider, SeededRng, VirtualClock};
use futures::FutureExt;

fn sample_spec(name: &str, cost: u64) -> SandboxSpec {
    SandboxSpec {
        name: name.to_owned(),
        provider: "fake-sbx".to_owned(),
        profile: Some("medium".to_owned()),
        image: Some("ubuntu:24.04".to_owned()),
        workdir: Some("/workspace".to_owned()),
        attachment: Some(AttachmentMode::RemoteExec),
        ttl_secs: Some(3600),
        idle_timeout_secs: Some(300),
        env: BTreeMap::new(),
        provider_options: serde_json::Value::Null,
        estimated_cost_cents: cost,
    }
}

#[tokio::test]
async fn sim_budget_fail_closed_rollback_vs_async_cancel_retention() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(42));
    let provider = Arc::new(FakeSandboxProvider::new(
        "fake-sbx",
        Arc::clone(&clock),
        Arc::clone(&rng),
    ));

    let mgr = BudgetedSandboxManager::new(
        Arc::clone(&provider) as Arc<dyn SandboxProvider>,
        ComputeBudget {
            max_instances: 2,
            max_spend_cents: 500,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: false,
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    // 1. Fail-closed before owner approval (`[D8]`).
    let err = mgr
        .provision(&sample_spec("box-a", 100))
        .await
        .expect_err("unapproved provision must fail closed");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(provider.provision_calls(), 0);

    // 2. Spend cap and arithmetic overflow fail closed.
    mgr.set_owner_approved(true);
    assert!(mgr.provision(&sample_spec("box-huge", 501)).await.is_err());
    assert!(
        mgr.provision(&sample_spec("box-ovf", u64::MAX))
            .await
            .is_err()
    );
    assert_eq!(provider.provision_calls(), 0);

    // 3. Definite pre-allocation rejection rolls back BOTH active_instances and spent_cents cleanly.
    provider.fail_next_provision(true);
    let err = mgr
        .provision(&sample_spec("box-fail", 200))
        .await
        .expect_err("simulated pre-allocation rejection");
    assert!(matches!(err, CoreError::InvalidState(_)));
    assert_eq!(mgr.budget().active_instances, 0);
    assert_eq!(mgr.budget().spent_cents, 0);

    // 4. Async cancellation retains reservation (fail-closed against leaked cloud sandboxes `[D8]`).
    provider.hang_next_provision(true);
    {
        let cancel_spec = sample_spec("box-cancel", 250);
        let mut fut = Box::pin(mgr.provision(&cancel_spec));
        assert!(fut.as_mut().now_or_never().is_none());
        // Drop future mid-flight -> async cancel!
    }
    assert_eq!(mgr.budget().active_instances, 1);
    assert_eq!(mgr.budget().spent_cents, 250);

    // Only 1 slot and 250 cents remain.
    assert!(mgr.provision(&sample_spec("box-over", 251)).await.is_err());
    let ok = mgr
        .provision(&sample_spec("box-ok", 250))
        .await
        .expect("fits remaining budget");
    assert_eq!(ok.state, SandboxState::Running);
    assert_eq!(mgr.budget().active_instances, 2);
    assert_eq!(mgr.budget().spent_cents, 500);

    // Instance cap reached -> fails closed without calling provider.
    let calls_before = provider.provision_calls();
    assert!(mgr.provision(&sample_spec("box-cap", 0)).await.is_err());
    assert_eq!(provider.provision_calls(), calls_before);
}

#[tokio::test]
async fn sim_pr09_dirty_workspace_salvage_refusal_and_orphan_reconciliation() {
    let clock = Arc::new(VirtualClock::new(2_000_000));
    let rng = Arc::new(SeededRng::new(77));
    let provider = Arc::new(FakeSandboxProvider::new(
        "fake-sbx",
        Arc::clone(&clock),
        Arc::clone(&rng),
    ));

    // Pre-populate an untracked orphan sandbox (as after a daemon restart).
    provider.prepopulate_orphan("sbx-orphan-01", "orphan-box", "/workspace");

    let mgr = BudgetedSandboxManager::new(
        Arc::clone(&provider) as Arc<dyn SandboxProvider>,
        ComputeBudget {
            max_instances: 2,
            max_spend_cents: 1000,
            active_instances: 0,
            spent_cents: 0,
            owner_approved: true,
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    // Reconcile counts the orphan conservatively into active_instances!
    let report = mgr.reconcile().await.expect("reconcile");
    assert_eq!(report.total_live, 1);
    assert_eq!(report.tracked_live, 0);
    assert_eq!(report.orphan_ids, vec!["sbx-orphan-01".to_owned()]);
    assert_eq!(mgr.budget().active_instances, 1);

    // Repeated reconcile calls MUST NOT double-count existing orphans.
    let report2 = mgr.reconcile().await.expect("second reconcile");
    assert_eq!(report2.orphan_ids, vec!["sbx-orphan-01".to_owned()]);
    assert_eq!(mgr.budget().active_instances, 1);

    // Provision one more sandbox (hits cap 2/2).
    let handle = mgr
        .provision(&sample_spec("dirty-box", 100))
        .await
        .expect("provision");
    assert_eq!(mgr.budget().active_instances, 2);

    // Mark dirty WITHOUT salvage artifact.
    provider.set_dirty(&handle.id, None);

    // Non-forced destroy fails closed (`PR-09`) and preserves active slot.
    let err = mgr
        .destroy(&handle.id, false)
        .await
        .expect_err("dirty destroy(force=false) must refuse");
    assert!(matches!(err, CoreError::DirtyWorkspace { .. }));
    assert_eq!(mgr.budget().active_instances, 2);

    // salvage_and_destroy also fails closed if dirty workspace returns NO artifact!
    let err = mgr
        .salvage_and_destroy(&handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect_err("dirty without artifact must fail closed");
    assert!(matches!(err, CoreError::DirtyWorkspace { .. }));
    assert_eq!(mgr.budget().active_instances, 2);

    // Malformed base64 salvage artifact MUST fail closed without calling destroy or releasing slot!
    let destroys_before = provider.destroy_calls();
    provider.set_dirty(&handle.id, Some("!!!not-valid-base64!!!".to_owned()));
    let bad_b64_err = mgr
        .salvage_and_destroy(&handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect_err("malformed base64 artifact must fail closed");
    assert!(matches!(bad_b64_err, CoreError::DirtyWorkspace { .. }));
    assert_eq!(provider.destroy_calls(), destroys_before);
    assert_eq!(mgr.budget().active_instances, 2);

    // Clean-to-dirty race: salvage reports clean, workspace becomes dirty before destroy ->
    // salvage_and_destroy MUST pass force=false so destroy fails closed and retains the slot!
    provider.arm_clean_to_dirty_race(&handle.id, None);
    let race_err = mgr
        .salvage_and_destroy(&handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect_err("clean-to-dirty race must fail closed without forcing teardown");
    assert!(matches!(race_err, CoreError::DirtyWorkspace { .. }));
    assert_eq!(mgr.budget().active_instances, 2);
    assert_eq!(
        mgr.status(&handle.id).await.expect("still running").state,
        SandboxState::Running
    );

    // Once salvage produces a valid non-empty base64 artifact, salvage_and_destroy exports it and destroys cleanly.
    provider.set_dirty(&handle.id, Some("Z2l0LWJ1bmRsZQ==".to_owned()));
    let outcome = mgr
        .salvage_and_destroy(&handle.id, SandboxSalvageFormat::GitBundle)
        .await
        .expect("salvage_and_destroy with artifact");
    assert!(outcome.destroyed);
    assert_eq!(
        outcome.salvage.expect("salvage").artifact_b64.as_deref(),
        Some("Z2l0LWJ1bmRsZQ==")
    );
    assert_eq!(mgr.budget().active_instances, 1);

    // Destroying the reconciled orphan frees the remaining slot cleanly.
    mgr.destroy("sbx-orphan-01", false)
        .await
        .expect("destroy clean orphan");
    assert_eq!(mgr.budget().active_instances, 0);
}

#[tokio::test]
async fn sim_agent_loop_isolates_state_fs_from_remote_workspace_fs_and_handles_mid_exec_crash() {
    let clock = Arc::new(VirtualClock::new(9_000_000));
    let rng = Arc::new(SeededRng::new(99));
    let host_state_fs = Arc::new(FakeFs::new());
    let provider = Arc::new(FakeSandboxProvider::new(
        "fake-sbx",
        Arc::clone(&clock),
        Arc::clone(&rng),
    ));

    let handle = provider
        .provision(&sample_spec("agent-box", 0))
        .await
        .expect("provision");

    // Put a tiny valid PNG ONLY inside the remote sandbox workspace, NOT in host_state_fs!
    let tiny_png: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    provider.seed_file(&handle.id, "/workspace/shot.png", tiny_png.clone());

    let transport: Arc<dyn SandboxExecTransport> =
        Arc::clone(&provider) as Arc<dyn SandboxExecTransport>;
    let remote_runner = Arc::new(RemoteProcessRunner::new(
        Arc::clone(&transport),
        &handle.id,
        &handle.workspace_path,
        30_000,
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&rng) as Arc<dyn RngSource>,
    ));
    let remote_fs = Arc::new(RemoteWorkspaceFs::new(
        Arc::clone(&transport),
        &handle.id,
        &handle.workspace_path,
    ));

    // Scripted model turn:
    // Turn 1: call bash ("uname -a") + view_image ("shot.png")
    // Turn 2: call bash ("will_crash") while provider crashes mid-exec (`PR-04`)
    // Turn 3: final text reply
    let model = Arc::new(FakeModelClient::new());
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "tc-bash-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: serde_json::json!({ "command": "uname -a" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "tc-img-1".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: serde_json::json!({ "path": "shot.png" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Remote sandbox verified.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let deps = AgentRuntimeDeps {
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        rng: Arc::clone(&rng) as Arc<dyn RngSource>,
        fs: Arc::clone(&host_state_fs) as Arc<dyn WorkspaceFs>,
        process: Arc::clone(&remote_runner) as Arc<dyn ProcessRunner>,
        model,
    };

    let mut cfg = AgentLoopConfig::new(
        "/host/state/sessions/proj/sess-remote.jsonl",
        "/workspace",
        "/host/state/logs",
        "/host/state/daemon.sock",
    );
    cfg.sandbox_mode = Some(AttachmentMode::RemoteExec);

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-remote")),
        "proj",
        ModelConfig::new("gemini-3.1-pro-preview"),
        Some("remote exec test".to_owned()),
    )
    .await
    .expect("create AgentLoop")
    .with_workspace_fs(Arc::clone(&remote_fs) as Arc<dyn WorkspaceFs>);

    let summary = agent
        .submit_prompt("Inspect sandbox", PromptMode::Normal)
        .await
        .expect("submit_prompt");
    assert_eq!(summary.model_turns, 2);

    // 1. Session JSONL persisted STRICTLY on host `state_fs`, NEVER inside remote sandbox!
    assert!(
        host_state_fs
            .exists("/host/state/sessions/proj/sess-remote.jsonl")
            .await
            .unwrap()
    );
    assert!(
        provider
            .inspect_file(&handle.id, "/host/state/sessions/proj/sess-remote.jsonl")
            .is_none()
    );

    // 2. `bash` ran on remote provider with `EPSILON_SANDBOX_MODE=remote_exec`.
    let execs = provider.recorded_execs();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].command, "uname -a");
    assert_eq!(
        execs[0].env.get("EPSILON_SANDBOX_MODE").map(String::as_str),
        Some("remote_exec")
    );

    // 3. `view_image` succeeded by reading `shot.png` from `RemoteWorkspaceFs` (absent from host_state_fs!).
    assert!(!host_state_fs.exists("/workspace/shot.png").await.unwrap());
    let branch = agent.tree().active_branch().expect("branch");
    let img_result = branch
        .iter()
        .find_map(|e| match &e.kind {
            epsilon_proto::EntryKind::ToolResult(tr) if tr.call_id == "tc-img-1" => Some(tr),
            _ => None,
        })
        .expect("view_image tool result");
    assert!(
        !img_result.is_error,
        "view_image error: {}",
        img_result.output
    );
    assert!(img_result.image.is_some());

    // 4. Mid-exec provider crash (`PR-04`) fails cleanly with ComputeProviderUnavailable and does not corrupt subsequent calls!
    provider.crash_next_exec(true);
    let crash = remote_runner
        .run_bash(
            epsilon_core::BashRunRequest {
                session_id: SessionId::from("sess-remote"),
                call_id: "c-crash".to_owned(),
                command: "echo boom".to_owned(),
                cwd: "/workspace".to_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect_err("mid-exec crash");
    assert!(matches!(crash, CoreError::ComputeProviderUnavailable(_)));

    // Subsequent call recovers cleanly.
    let recovered = remote_runner
        .run_bash(
            epsilon_core::BashRunRequest {
                session_id: SessionId::from("sess-remote"),
                call_id: "c-ok".to_owned(),
                command: "echo recovered".to_owned(),
                cwd: "/workspace".to_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("recovered after crash");
    assert_eq!(recovered.exit_code, Some(0));
    assert!(recovered.tail_output.contains("sim-ok:echo recovered"));
}
