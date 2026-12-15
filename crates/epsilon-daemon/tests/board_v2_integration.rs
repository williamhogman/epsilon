//! Hermetic offline integration tests for `[D75]` Structured & Threaded Board v2 with Causal
//! `OfflineSwarmSync` (ADR 0020, `PR-01`, `PR-02`, `PR-06`, `PR-08`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_bus::{Ed25519KeyPair, RendezvousServer};
use epsilon_core::{
    Clock, CoreError, CoreResult, CreateSwarmConfig, DirtyStatus, ModelClient, ModelEventStream,
    ModelRequest, ModelStreamEvent, RngSource, SalvageReport, SwarmDeps, SwarmManager,
    WorkspaceBackend, WorkspaceFs, WorkspaceHandle,
};
use epsilon_daemon::bus_bridge::{CoreEd25519Signer, CoreEd25519Verifier};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError, error_codes};
use epsilon_proto::{
    AlertSeverity, BoardEntry, BoardEntryKind, BoardPayload, BoardResolution,
    BoardResolutionStatus, BoardThreadSummary, ModelConfig, ResolvedBoardEntry, ReviewOutcome,
    RpcError, SwarmId, SyncOpKind, TokenUsage, WorkspaceMode,
};
use futures::stream;
use serde_json::json;
use tempfile::TempDir;

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct StubModelClient {
    reply: String,
}

#[async_trait]
impl ModelClient for StubModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 5,
                    total_tokens: 15,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    socket_path: PathBuf,
    model: Arc<dyn ModelClient>,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>, model_reply: &str) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_dir)
            .status()
            .expect("git init");
        assert!(status.success(), "git init must succeed");
        let socket_path = home_dir.join("daemon.sock");
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient {
            reply: model_reply.to_owned(),
        });
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::clone(&model))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();
        Self {
            _tmp: tmp,
            home_dir,
            repo_dir,
            socket_path,
            model,
            running: Some(running),
        }
    }

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown before restart");
        }
        let cfg = DaemonConfig::for_home_dir(&self.home_dir)
            .with_clock(clock)
            .with_model(Arc::clone(&self.model))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.running = Some(server.spawn());
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc")
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

#[tokio::test]
async fn legacy_v1_board_jsonl_reloads_losslessly_and_coexists_with_v2() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut node = TestNode::start(Arc::clone(&clock), "ack").await;
    let rpc = node.client().await;

    let swarm_id = "sw-legacy-v1";
    rpc.call(
        "swarm.create",
        json!({
            "swarm_id": swarm_id,
            "title": "Legacy Board Reload",
            "base_repo_path": node.repo_dir.to_string_lossy(),
        }),
    )
    .await
    .expect("create swarm");

    // Shut down daemon and write a raw legacy v1 `board.jsonl` without any v2 fields.
    if let Some(running) = node.running.take() {
        running.shutdown().await.expect("shutdown");
    }
    let board_path = node
        .home_dir
        .join("swarms")
        .join(swarm_id)
        .join("board.jsonl");
    let legacy_lines = concat!(
        r#"{"seq":1,"swarm_id":"sw-legacy-v1","from":"coordinator","mentions":["worker"],"body":"legacy hello","ts_ms":1000}"#,
        "\n",
        r#"{"seq":2,"swarm_id":"sw-legacy-v1","from":"user","mentions":[],"body":"legacy follow-up","ts_ms":2000}"#,
        "\n",
    );
    std::fs::write(&board_path, legacy_lines).expect("write legacy board.jsonl");

    // Restart daemon and verify lossless reload via both `board.tail` and `board.list`.
    node.restart(Arc::clone(&clock)).await;
    let rpc = node.client().await;

    let tail = rpc
        .call("board.tail", json!({ "swarm_id": swarm_id }))
        .await
        .expect("board.tail");
    assert_eq!(tail["last_seq"], 2);
    assert_eq!(tail["messages"].as_array().unwrap().len(), 2);
    assert_eq!(tail["messages"][0]["body"], "legacy hello");

    let list = rpc
        .call("board.list", json!({ "swarm_id": swarm_id }))
        .await
        .expect("board.list");
    let entries: Vec<ResolvedBoardEntry> =
        serde_json::from_value(list["entries"].clone()).expect("parse resolved entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].entry.kind, BoardEntryKind::Message);
    assert!(!entries[0].is_resolved);
    assert_eq!(entries[1].entry.seq, 2);

    // Append a Board v2 entry after reload and verify monotonic seq=3 and v1 lines preserved.
    let posted = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Upgrade check",
                "kind": "task_card",
                "thread_id": "thr-upgrade",
                "payload": {
                    "type": "task_card",
                    "task_id": "T-1",
                    "title": "Verify reload",
                    "acceptance": ["board.jsonl valid"]
                }
            }),
        )
        .await
        .expect("post v2 after legacy reload");
    assert_eq!(posted["entry"]["seq"], 3);
    assert_eq!(posted["entry"]["kind"], "task_card");

    // Restart once more and verify all 3 entries reload cleanly.
    node.restart(Arc::clone(&clock)).await;
    let rpc = node.client().await;
    let list_after = rpc
        .call("board.list", json!({ "swarm_id": swarm_id }))
        .await
        .expect("board.list after second restart");
    let reloaded: Vec<ResolvedBoardEntry> =
        serde_json::from_value(list_after["entries"].clone()).expect("parse reloaded");
    assert_eq!(reloaded.len(), 3);
    assert_eq!(reloaded[0].entry.kind, BoardEntryKind::Message);
    assert_eq!(reloaded[2].entry.kind, BoardEntryKind::TaskCard);
    assert_eq!(reloaded[2].entry.thread_id.as_deref(), Some("thr-upgrade"));

    node.shutdown().await;
}

#[tokio::test]
async fn all_six_entry_kinds_payload_validation_threading_filtering_and_resolution() {
    let clock = Arc::new(ManualClock::new(1_700_000_100_000));
    let node = TestNode::start(Arc::clone(&clock), "ack").await;
    let rpc = node.client().await;

    let swarm_id = "sw-board-v2-kinds";
    rpc.call(
        "swarm.create",
        json!({
            "swarm_id": swarm_id,
            "title": "Board v2 Kinds & Threading",
            "base_repo_path": node.repo_dir.to_string_lossy(),
        }),
    )
    .await
    .expect("create swarm");

    // 1. Plain Message (v1 compat)
    let m1 = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Plain untyped status update",
            }),
        )
        .await
        .expect("post plain message");
    assert_eq!(m1["message"]["seq"], 1);
    assert_eq!(m1["entry"]["seq"], 1);
    let m1_op = m1["entry"]["op_id"].as_str().unwrap().to_owned();

    // 2. DecisionRequest in thread `thr-backend`
    clock.advance(10);
    let mut alert_details = BTreeMap::new();
    alert_details.insert("component".to_owned(), "sync".to_owned());
    let d1 = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Choose workspace isolation backend",
                "kind": "decision_request",
                "thread_id": "thr-backend",
                "payload": BoardPayload::DecisionRequest {
                    question: "Choose workspace isolation backend".to_owned(),
                    options: vec!["git-worktree".to_owned(), "hyperrepo".to_owned()],
                    recommended: Some("hyperrepo".to_owned()),
                    blocking: true,
                },
            }),
        )
        .await
        .expect("post decision_request");
    let d1_op = d1["entry"]["op_id"].as_str().unwrap().to_owned();

    // 3. Handoff replying to DecisionRequest (no explicit thread_id -> inherits `thr-backend`)
    clock.advance(10);
    let _h1 = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "body": "Branch ready for backend evaluation",
                "kind": "handoff",
                "reply_to": d1_op,
                "payload": BoardPayload::Handoff {
                    branch: Some("feat/board-v2".to_owned()),
                    commit: Some("abc1234".to_owned()),
                    tree: Some("def5678".to_owned()),
                    artifacts: vec!["bench.json".to_owned()],
                    next_owner: Some("coordinator".to_owned()),
                },
            }),
        )
        .await
        .expect("post handoff");

    // 4. TaskCard in a second thread `thr-open`
    clock.advance(10);
    let _t1 = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Implement board.threads",
                "kind": "task_card",
                "thread_id": "thr-open",
                "payload": BoardPayload::TaskCard {
                    task_id: "TASK-2".to_owned(),
                    title: "Implement board.threads".to_owned(),
                    owner: Some("coordinator".to_owned()),
                    status: Some("in_progress".to_owned()),
                    acceptance: vec!["deterministic grouping".to_owned()],
                },
            }),
        )
        .await
        .expect("post task_card");

    // 5. ReviewVerdict replying to plain message m1 (turns m1 into a root thread keyed by m1_op)
    clock.advance(10);
    let _rv1 = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "body": "Looks good, no refutation",
                "kind": "review_verdict",
                "reply_to": m1_op,
                "payload": BoardPayload::ReviewVerdict {
                    outcome: ReviewOutcome::NoRefutation,
                    target_commit: Some("abc1234".to_owned()),
                    findings: vec![],
                },
            }),
        )
        .await
        .expect("post review_verdict");

    // 6. SystemAlert in `thr-open`
    clock.advance(10);
    let a1 = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Rendezvous latency spike detected",
                "kind": "system_alert",
                "thread_id": "thr-open",
                "payload": BoardPayload::SystemAlert {
                    severity: AlertSeverity::Warning,
                    code: "SYNC_LATENCY".to_owned(),
                    details: alert_details,
                },
            }),
        )
        .await
        .expect("post system_alert");
    let a1_op = a1["entry"]["op_id"].as_str().unwrap().to_owned();

    // Fail-closed PR-08 checks: mismatched kind/payload MUST be rejected without advancing seq!
    let mismatch_err = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Bad payload",
                "kind": "handoff",
                "payload": {
                    "type": "decision_request",
                    "question": "Mismatch?",
                    "options": ["a"],
                    "blocking": false
                },
            }),
        )
        .await
        .expect_err("kind/payload mismatch must fail closed");
    assert!(
        matches!(mismatch_err, RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS)
    );

    let default_kind_mismatch = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Payload without matching kind",
                "payload": {
                    "type": "system_alert",
                    "severity": "error",
                    "code": "BAD"
                },
            }),
        )
        .await
        .expect_err("default Message kind with SystemAlert payload must fail closed");
    assert!(
        matches!(default_kind_mismatch, RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS)
    );

    // Fail-closed board.resolve on non-existent op_id -> NOT_FOUND
    let not_found_err = rpc
        .call(
            "board.resolve",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "target_op_id": "op-does-not-exist",
                "status": "approved",
            }),
        )
        .await
        .expect_err("resolving missing op_id must fail with NOT_FOUND");
    assert!(
        matches!(not_found_err, RpcClientError::Rpc { code, .. } if code == error_codes::NOT_FOUND)
    );

    // Verify open system alerts are visible via `board.list` before resolution.
    let open_alerts_before = rpc
        .call(
            "board.list",
            json!({
                "swarm_id": swarm_id,
                "kind": "system_alert",
                "open_only": true,
            }),
        )
        .await
        .expect("board.list open alerts");
    assert_eq!(open_alerts_before["entries"].as_array().unwrap().len(), 1);
    assert_eq!(open_alerts_before["entries"][0]["op_id"], a1_op);

    // Filter `board.list` by kind, thread_id, and open_only.
    let decisions_list = rpc
        .call(
            "board.list",
            json!({
                "swarm_id": swarm_id,
                "kind": "decision_request",
                "open_only": true,
            }),
        )
        .await
        .expect("board.list open decisions");
    assert_eq!(decisions_list["open_decisions_count"], 1);
    assert_eq!(decisions_list["entries"].as_array().unwrap().len(), 1);
    assert_eq!(decisions_list["entries"][0]["op_id"], d1_op);

    let thread_list = rpc
        .call(
            "board.list",
            json!({
                "swarm_id": swarm_id,
                "thread_id": "thr-backend",
            }),
        )
        .await
        .expect("board.list thread");
    // Contains both d1 (explicit thread_id) and h1 (reply_to d1)
    assert_eq!(thread_list["entries"].as_array().unwrap().len(), 2);

    // Resolve d1 (`Approved`) and verify thread + open_only updates.
    clock.advance(10);
    let res = rpc
        .call(
            "board.resolve",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "target_op_id": d1_op,
                "status": "approved",
                "chosen_option": "hyperrepo",
                "rationale": "Copy-on-write snapshot isolation",
            }),
        )
        .await
        .expect("resolve decision");
    assert_eq!(res["target_op_id"], d1_op);
    assert_eq!(res["resolution"]["status"], "approved");
    assert_eq!(res["resolution"]["chosen_option"], "hyperrepo");
    let res_op_id = res["entry"]["op_id"].as_str().unwrap().to_owned();

    // Resolving a resolution op itself MUST fail closed.
    let resolve_res_err = rpc
        .call(
            "board.resolve",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "target_op_id": res_op_id,
                "status": "dismissed",
            }),
        )
        .await
        .expect_err("cannot resolve a resolution op");
    assert!(
        matches!(resolve_res_err, RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS)
    );

    // Now open decisions should be 0, and `thr-backend` should include root + reply + resolution!
    let open_after = rpc
        .call(
            "board.list",
            json!({
                "swarm_id": swarm_id,
                "kind": "decision_request",
                "open_only": true,
            }),
        )
        .await
        .expect("open decisions after resolve");
    assert_eq!(open_after["open_decisions_count"], 0);
    assert!(open_after["entries"].as_array().unwrap().is_empty());

    let all_threads_val = rpc
        .call("board.threads", json!({ "swarm_id": swarm_id }))
        .await
        .expect("board.threads");
    let all_threads: Vec<BoardThreadSummary> =
        serde_json::from_value(all_threads_val["threads"].clone()).expect("parse threads");
    assert_eq!(
        all_threads.len(),
        3,
        "expected thr-backend, thr-open, and m1_op thread"
    );

    let backend_thr = all_threads
        .iter()
        .find(|t| t.thread_id == "thr-backend")
        .expect("thr-backend present");
    assert_eq!(backend_thr.entry_count, 3);
    assert_eq!(backend_thr.open_decision_count, 0);
    assert!(backend_thr.resolved);
    assert_eq!(
        backend_thr.participants,
        vec!["coordinator".to_owned(), "user".to_owned()]
    );
    assert_eq!(
        backend_thr
            .resolution
            .as_ref()
            .and_then(|r| r.chosen_option.as_deref()),
        Some("hyperrepo")
    );

    // `board.threads { open_only: true }` excludes resolved `thr-backend`!
    let open_threads_val = rpc
        .call(
            "board.threads",
            json!({ "swarm_id": swarm_id, "open_only": true }),
        )
        .await
        .expect("board.threads open_only");
    let open_threads: Vec<BoardThreadSummary> =
        serde_json::from_value(open_threads_val["threads"].clone()).expect("parse open threads");
    assert!(open_threads.iter().all(|t| t.thread_id != "thr-backend"));
    assert!(open_threads.iter().any(|t| t.thread_id == "thr-open"));

    // Resolve the SystemAlert too and verify `board.list` marks it resolved.
    rpc.call(
        "board.resolve",
        json!({
            "swarm_id": swarm_id,
            "from": "coordinator",
            "target_op_id": a1_op,
            "status": "dismissed",
            "rationale": "Transient spike cleared",
        }),
    )
    .await
    .expect("dismiss system alert");
    let open_alerts = rpc
        .call(
            "board.list",
            json!({
                "swarm_id": swarm_id,
                "kind": "system_alert",
                "open_only": true,
            }),
        )
        .await
        .expect("open alerts after dismiss");
    assert!(open_alerts["entries"].as_array().unwrap().is_empty());

    node.shutdown().await;
}

#[tokio::test]
async fn two_daemons_sync_threaded_board_v2_decision_reply_and_resolution_converge() {
    let clock = Arc::new(ManualClock::new(1_700_000_200_000));
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rdv_url = rendezvous.base_url();

    let node_a = TestNode::start(Arc::clone(&clock), "ack-a").await;
    let node_b = TestNode::start(Arc::clone(&clock), "ack-b").await;

    let rpc_a = node_a.client().await;
    let rpc_b = node_b.client().await;

    let swarm_id = "sw-board-v2-sync";
    let key_hex = "42".repeat(32);

    for (rpc, repo) in [(&rpc_a, &node_a.repo_dir), (&rpc_b, &node_b.repo_dir)] {
        rpc.call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": "Two-Daemon Board v2 Sync",
                "base_repo_path": repo.to_string_lossy(),
            }),
        )
        .await
        .expect("create swarm");
        rpc.call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_id,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "start_supervisor": false,
            }),
        )
        .await
        .expect("configure sync");
    }

    // Daemon A posts a threaded DecisionRequest + a SystemAlert and pushes to rendezvous.
    let decision_res = rpc_a
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Approve release cut?",
                "kind": "decision_request",
                "thread_id": "thr-release",
                "payload": {
                    "type": "decision_request",
                    "question": "Approve release cut?",
                    "options": ["ship", "hold"],
                    "recommended": "ship",
                    "blocking": true
                }
            }),
        )
        .await
        .expect("daemon A posts decision_request");
    let decision_op_id = decision_res["entry"]["op_id"]
        .as_str()
        .expect("decision op_id")
        .to_owned();

    clock.advance(10);
    rpc_a
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Canary metrics green",
                "kind": "handoff",
                "thread_id": "thr-release",
                "payload": {
                    "type": "handoff",
                    "branch": "release/v2",
                    "commit": "deadbeef",
                    "artifacts": ["canary.log"]
                }
            }),
        )
        .await
        .expect("daemon A posts handoff");

    let push_a = rpc_a
        .call("swarm.sync.push", json!({ "swarm_id": swarm_id }))
        .await
        .expect("daemon A push");
    assert_eq!(push_a["pushed_count"], 2);

    // Daemon B pulls and sees full v2 fields + 1 open decision!
    let pull_b = rpc_b
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_id }))
        .await
        .expect("daemon B pull");
    assert_eq!(pull_b["applied_count"], 2);
    let pulled_entries: Vec<BoardEntry> =
        serde_json::from_value(pull_b["new_entries"].clone()).expect("parse new_entries");
    assert_eq!(pulled_entries.len(), 2);
    assert_eq!(pulled_entries[0].kind, BoardEntryKind::DecisionRequest);
    assert_eq!(pulled_entries[0].thread_id.as_deref(), Some("thr-release"));
    assert_eq!(pulled_entries[1].kind, BoardEntryKind::Handoff);

    let status_b_before = rpc_b
        .call("swarm.sync.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("status B before resolve");
    assert_eq!(status_b_before["open_decisions_count"], 1);

    // Daemon B replies in the thread AND resolves the DecisionRequest as Approved (choice: "ship").
    clock.advance(25);
    rpc_b
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "body": "Verified artifacts, approving now",
                "kind": "review_verdict",
                "reply_to": decision_op_id,
                "payload": {
                    "type": "review_verdict",
                    "outcome": "approve",
                    "target_commit": "deadbeef",
                    "findings": []
                }
            }),
        )
        .await
        .expect("daemon B posts review_verdict reply");

    clock.advance(25);
    rpc_b
        .call(
            "board.resolve",
            json!({
                "swarm_id": swarm_id,
                "from": "user",
                "target_op_id": decision_op_id,
                "status": "approved",
                "chosen_option": "ship",
                "rationale": "All checks green",
                "body": "@coordinator Approved to ship release/v2",
            }),
        )
        .await
        .expect("daemon B resolves decision");

    let push_b = rpc_b
        .call("swarm.sync.push", json!({ "swarm_id": swarm_id }))
        .await
        .expect("daemon B push");
    assert_eq!(push_b["pushed_count"], 2);

    // Daemon A pulls B's reply and causal Resolve op!
    let pull_a = rpc_a
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_id }))
        .await
        .expect("daemon A pull");
    assert_eq!(pull_a["applied_count"], 2);

    // Verify BOTH daemons converged to the exact same canonical entries, zero open decisions,
    // and identical resolved thread summary (`PR-01`, `PR-06`).
    let list_a = rpc_a
        .call(
            "board.list",
            json!({ "swarm_id": swarm_id, "canonical": true }),
        )
        .await
        .expect("daemon A canonical board.list");
    let list_b = rpc_b
        .call(
            "board.list",
            json!({ "swarm_id": swarm_id, "canonical": true }),
        )
        .await
        .expect("daemon B canonical board.list");

    assert_eq!(list_a["open_decisions_count"], 0);
    assert_eq!(list_b["open_decisions_count"], 0);

    let entries_a: Vec<ResolvedBoardEntry> =
        serde_json::from_value(list_a["entries"].clone()).expect("entries A");
    let entries_b: Vec<ResolvedBoardEntry> =
        serde_json::from_value(list_b["entries"].clone()).expect("entries B");
    assert_eq!(entries_a.len(), 4);
    assert_eq!(entries_b.len(), 4);

    // Compare every global/causal field (ignoring local `seq` which can differ per arrival order).
    for (ea, eb) in entries_a.iter().zip(entries_b.iter()) {
        assert_eq!(ea.entry.op_id, eb.entry.op_id);
        assert_eq!(ea.entry.kind, eb.entry.kind);
        assert_eq!(ea.entry.thread_id, eb.entry.thread_id);
        assert_eq!(ea.entry.reply_to, eb.entry.reply_to);
        assert_eq!(ea.entry.payload, eb.entry.payload);
        assert_eq!(ea.entry.resolves_op_id, eb.entry.resolves_op_id);
        assert_eq!(ea.entry.resolution, eb.entry.resolution);
        assert_eq!(ea.is_resolved, eb.is_resolved);
        assert_eq!(ea.effective_resolution, eb.effective_resolution);
    }

    let threads_a: Vec<BoardThreadSummary> = serde_json::from_value(
        rpc_a
            .call("board.threads", json!({ "swarm_id": swarm_id }))
            .await
            .expect("threads A")["threads"]
            .clone(),
    )
    .expect("parse threads A");
    let threads_b: Vec<BoardThreadSummary> = serde_json::from_value(
        rpc_b
            .call("board.threads", json!({ "swarm_id": swarm_id }))
            .await
            .expect("threads B")["threads"]
            .clone(),
    )
    .expect("parse threads B");

    assert_eq!(threads_a.len(), 1);
    assert_eq!(threads_b.len(), 1);
    assert_eq!(threads_a[0].thread_id, "thr-release");
    assert_eq!(threads_a[0].entry_count, 4);
    assert_eq!(threads_a[0].open_decision_count, 0);
    assert!(threads_a[0].resolved);
    assert_eq!(threads_a[0].resolution, threads_b[0].resolution);
    assert_eq!(threads_a[0].participants, threads_b[0].participants);
    assert_eq!(
        threads_a[0]
            .resolution
            .as_ref()
            .and_then(|r| r.chosen_option.as_deref()),
        Some("ship")
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn out_of_order_and_concurrent_causal_resolutions_converge_deterministically() {
    // Pure hermetic SwarmManager causal convergence test:
    // - Peer A mints a threaded `DecisionRequest` (`env_decision`).
    // - Peer B mints a `BoardResolve` (`Rejected`, choice "hold") (`env_res_b`).
    // - Peer C mints a concurrent `BoardResolve` (`Approved`, choice "ship") (`env_res_c`).
    // - Node 1 receives envelopes in order: [env_res_b, env_res_c, env_decision] (RESOLVE BEFORE TARGET!)
    // - Node 2 receives envelopes in reverse order: [env_decision, env_res_c, env_res_b]
    // Both MUST accept out-of-order causal resolves and converge to the exact same winning
    // `BoardResolution`, zero open decisions, and identical thread state (`PR-01`, `PR-06`).
    let kp_a = Ed25519KeyPair::generate();
    let kp_b = Ed25519KeyPair::generate();
    let kp_c = Ed25519KeyPair::generate();
    let verifier = CoreEd25519Verifier;

    struct MemRng(AtomicU64);
    impl RngSource for MemRng {
        fn next_u64(&self) -> u64 {
            self.0.fetch_add(1, Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct MemFs(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);
    #[async_trait]
    impl WorkspaceFs for MemFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::NotFound(path.to_owned()))
        }
        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
        }
        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.0
                .lock()
                .unwrap()
                .insert(path.to_owned(), data.to_vec());
            Ok(())
        }
        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.0.lock().unwrap();
            let entry = guard.entry(path.to_owned()).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }
        async fn exists(&self, path: &str) -> CoreResult<bool> {
            Ok(self.0.lock().unwrap().contains_key(path))
        }
        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }
        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
    }

    struct MemWorkspace;
    #[async_trait]
    impl WorkspaceBackend for MemWorkspace {
        fn name(&self) -> &'static str {
            "mem"
        }
        async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
            Ok(true)
        }
        async fn create(
            &self,
            repo_path: &str,
            name: &str,
            mode: WorkspaceMode,
        ) -> CoreResult<WorkspaceHandle> {
            Ok(WorkspaceHandle {
                name: name.to_owned(),
                path: repo_path.to_owned(),
                branch: None,
                mode,
                backend: "mem".to_owned(),
            })
        }
        async fn fork(
            &self,
            source: &WorkspaceHandle,
            new_name: &str,
        ) -> CoreResult<WorkspaceHandle> {
            Ok(WorkspaceHandle {
                name: new_name.to_owned(),
                path: source.path.clone(),
                branch: None,
                mode: WorkspaceMode::Fork,
                backend: "mem".to_owned(),
            })
        }
        async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
            Ok(DirtyStatus::default())
        }
        async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
            Ok(())
        }
        async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
            Ok(SalvageReport::default())
        }
    }

    async fn make_swarm(seed: u64, dir: &str) -> SwarmManager {
        let deps = SwarmDeps {
            clock: Arc::new(ManualClock::new(1_700_000_300_000 + seed)),
            rng: Arc::new(MemRng(AtomicU64::new(seed * 1000))),
            fs: Arc::new(MemFs::default()),
            workspace: Arc::new(MemWorkspace),
        };
        SwarmManager::create(
            deps,
            CreateSwarmConfig {
                swarm_id: Some(SwarmId::from("sw-causal-ooo")),
                title: "Causal Out-of-Order".to_owned(),
                base_repo_path: "/repo".to_owned(),
                swarm_dir: dir.to_owned(),
                coordinator_model: ModelConfig::new("test-model"),
                stall_timeout_ms: None,
                project: None,
            },
        )
        .await
        .expect("create swarm")
    }

    let mut peer_a = make_swarm(1, "/sw-a").await;
    let mut peer_b = make_swarm(2, "/sw-b").await;
    let mut peer_c = make_swarm(3, "/sw-c").await;

    // Peer A posts DecisionRequest
    let (dec_entry, env_decision, _) = peer_a
        .post_board_v2_signed(
            "coordinator",
            "Ship v2?",
            &[],
            false,
            BoardEntryKind::DecisionRequest,
            Some("thr-ooo".to_owned()),
            None,
            Some(BoardPayload::DecisionRequest {
                question: "Ship v2?".to_owned(),
                options: vec!["ship".to_owned(), "hold".to_owned()],
                recommended: Some("ship".to_owned()),
                blocking: true,
            }),
            kp_a.peer_id(),
            &CoreEd25519Signer(&kp_a),
            &verifier,
        )
        .await
        .expect("peer A post decision");
    assert!(matches!(env_decision.kind, SyncOpKind::BoardPostV2 { .. }));
    let target_op_id = dec_entry.op_id.clone().expect("decision op_id");

    // Peer B resolves concurrently (lamport_ts = 1, before even seeing env_decision!)
    let (_rb, env_res_b, _) = peer_b
        .resolve_board_entry_signed(
            "user",
            &target_op_id,
            BoardResolution {
                status: BoardResolutionStatus::Rejected,
                chosen_option: Some("hold".to_owned()),
                rationale: Some("Wait for tests".to_owned()),
                resolved_by: None,
                resolved_at_ms: None,
                resolver_op_id: None,
            },
            "Hold release",
            kp_b.peer_id(),
            &CoreEd25519Signer(&kp_b),
            &verifier,
        )
        .await
        .expect("peer B resolve");
    assert!(matches!(env_res_b.kind, SyncOpKind::BoardResolve { .. }));

    // Peer C sees env_decision first (bumping its lamport_ts to 2) and resolves Approved!
    peer_c
        .apply_remote_sync_envelope(env_decision.clone(), 1_700_000_300_100, None, &verifier)
        .await
        .expect("peer C apply decision");
    let (_rc, env_res_c, _) = peer_c
        .resolve_board_entry_signed(
            "coordinator",
            &target_op_id,
            BoardResolution {
                status: BoardResolutionStatus::Approved,
                chosen_option: Some("ship".to_owned()),
                rationale: Some("All tests green".to_owned()),
                resolved_by: None,
                resolved_at_ms: None,
                resolver_op_id: None,
            },
            "Ship release",
            kp_c.peer_id(),
            &CoreEd25519Signer(&kp_c),
            &verifier,
        )
        .await
        .expect("peer C resolve");

    let mut node_1 = make_swarm(10, "/sw-n1").await;
    let mut node_2 = make_swarm(20, "/sw-n2").await;

    // Node 1 receives BOTH resolves BEFORE the target DecisionRequest arrives!
    for env in [&env_res_b, &env_res_c, &env_decision] {
        let out = node_1
            .apply_remote_sync_envelope(env.clone(), 1_700_000_300_200, None, &verifier)
            .await
            .expect("node 1 apply");
        assert!(out.applied);
    }

    // Node 2 receives in opposite order: target first, then C, then B.
    for env in [&env_decision, &env_res_c, &env_res_b] {
        let out = node_2
            .apply_remote_sync_envelope(env.clone(), 1_700_000_300_200, None, &verifier)
            .await
            .expect("node 2 apply");
        assert!(out.applied);
    }

    // Both nodes must converge to ZERO open decisions and the exact same winning resolution (Peer C, higher lamport_ts)!
    assert!(node_1.open_decisions().is_empty());
    assert!(node_2.open_decisions().is_empty());

    let r1 = node_1.resolved_board_entries(true);
    let r2 = node_2.resolved_board_entries(true);
    assert_eq!(r1.len(), 3);
    assert_eq!(r2.len(), 3);
    for (a, b) in r1.iter().zip(r2.iter()) {
        assert_eq!(a.entry.op_id, b.entry.op_id);
        assert_eq!(a.is_resolved, b.is_resolved);
        assert_eq!(a.effective_resolution, b.effective_resolution);
    }

    let dec_r1 = r1
        .iter()
        .find(|r| r.entry.op_id.as_deref() == Some(target_op_id.as_str()))
        .expect("decision entry on node 1");
    assert!(dec_r1.is_resolved);
    let winner = dec_r1.effective_resolution.as_ref().expect("winning res");
    assert_eq!(winner.status, BoardResolutionStatus::Approved);
    assert_eq!(winner.chosen_option.as_deref(), Some("ship"));
    assert_eq!(winner.resolved_by.as_deref(), Some("coordinator"));

    let t1 = node_1.list_threads(false);
    let t2 = node_2.list_threads(false);
    assert_eq!(t1.len(), 1);
    assert_eq!(t2.len(), 1);
    assert_eq!(t1[0].thread_id, "thr-ooo");
    assert_eq!(t1[0].entry_count, 3);
    assert!(t1[0].resolved);
    assert_eq!(t1[0].resolution, t2[0].resolution);
    assert_eq!(t1[0].participants, t2[0].participants);
    assert!(node_1.list_threads(true).is_empty());
    assert!(node_2.list_threads(true).is_empty());
}
