//! Hermetic offline integration tests for Track 1 cross-swarm board routing and
//! fail-closed sender authorization (`EPS-TRIAGE-001`, `EPS-TRIAGE-003`, `PR-08`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError, error_codes};
use epsilon_proto::{RpcError, TokenUsage};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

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

struct RecordingStubModelClient {
    reply: String,
    seen_contents: Arc<StdMutex<Vec<String>>>,
    turn_notify: Arc<Notify>,
}

impl RecordingStubModelClient {
    fn new(reply: &str) -> Self {
        Self {
            reply: reply.to_owned(),
            seen_contents: Arc::new(StdMutex::new(Vec::new())),
            turn_notify: Arc::new(Notify::new()),
        }
    }

    async fn wait_for_content_containing(&self, needle: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let notified = self.turn_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let seen = self.seen_contents.lock().expect("seen lock");
                if seen.iter().any(|s| s.contains(needle)) {
                    return;
                }
            }
            tokio::time::timeout_at(deadline, notified.as_mut())
                .await
                .unwrap_or_else(|_| {
                    let seen = self.seen_contents.lock().expect("seen lock");
                    panic!("timed out waiting for model turn containing '{needle}'; seen={seen:?}");
                });
        }
    }
}

#[async_trait]
impl ModelClient for RecordingStubModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let serialized = serde_json::to_string(&req.contents).unwrap_or_default();
        self.seen_contents
            .lock()
            .expect("seen lock")
            .push(serialized);
        self.turn_notify.notify_waiters();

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
    repo_dir: PathBuf,
    socket_path: PathBuf,
    model: Arc<RecordingStubModelClient>,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>) -> Self {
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
        let model = Arc::new(RecordingStubModelClient::new("ack"));
        let model_dyn: Arc<dyn ModelClient> = model.clone();
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(model_dyn)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();

        Self {
            _tmp: tmp,
            repo_dir,
            socket_path,
            model,
            running: Some(running),
        }
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

fn extract_rpc_err(res: Result<Value, RpcClientError>) -> (i32, String) {
    match res {
        Err(RpcClientError::Rpc { code, message, .. }) => (code, message),
        other => panic!("expected Remote RpcClientError, got: {other:?}"),
    }
}

fn wake_members(val: &Value) -> Vec<String> {
    let mut members: Vec<String> = val["wake_ups"]
        .as_array()
        .expect("wake_ups array")
        .iter()
        .filter_map(|w| w["member"].as_str().map(str::to_owned))
        .collect();
    members.sort();
    members
}

#[tokio::test]
async fn cross_swarm_post_v1_v2_resolve_wakeups_and_capability_revocation() {
    let clock = Arc::new(ManualClock::new(10_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let rpc = RpcClient::connect_unix(&node.socket_path)
        .await
        .expect("connect rpc");

    for (swarm_id, title) in [("build", "Build Swarm"), ("quality", "Quality Swarm")] {
        rpc.call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": title,
                "base_repo_path": node.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("create swarm");
    }

    // 1. Cross-swarm plain v1 post: quality/coordinator -> build --to @coordinator
    clock.advance(1_000);
    let v1_res = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "quality",
                "to": ["@coordinator"],
                "body": "CROSS-V1-PROBE: verify release build",
            }),
        )
        .await
        .expect("cross-swarm v1 post");
    assert_eq!(v1_res["message"]["from"], "swarm:quality/coordinator");
    assert_eq!(v1_res["entry"]["from"], "swarm:quality/coordinator");
    assert_eq!(wake_members(&v1_res), vec!["coordinator"]);

    // Verify build's coordinator actually receives the wake-up notice carrying the canonical sender.
    node.model
        .wait_for_content_containing("CROSS-V1-PROBE")
        .await;
    {
        let seen = node.model.seen_contents.lock().expect("seen lock");
        assert!(
            seen.iter()
                .any(|s| s.contains("CROSS-V1-PROBE") && s.contains("swarm:quality/coordinator")),
            "expected wake-up notice with swarm:quality/coordinator; seen={seen:?}"
        );
    }

    // 2. Cross-swarm structured v2 post (threaded DecisionRequest)
    clock.advance(1_000);
    let v2_res = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "quality",
                "to": ["@coordinator"],
                "kind": "decision_request",
                "thread_id": "thr-cross-1",
                "body": "CROSS-V2-DECISION: approve hotfix cut?",
            }),
        )
        .await
        .expect("cross-swarm v2 post");
    assert_eq!(v2_res["entry"]["from"], "swarm:quality/coordinator");
    assert_eq!(v2_res["entry"]["thread_id"], "thr-cross-1");
    assert_eq!(wake_members(&v2_res), vec!["coordinator"]);
    let decision_op_id = v2_res["entry"]["op_id"]
        .as_str()
        .expect("decision op_id")
        .to_owned();

    // 3. Cross-swarm board.resolve
    clock.advance(1_000);
    let resolve_res = rpc
        .call(
            "board.resolve",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "quality",
                "target_op_id": decision_op_id,
                "status": "approved",
                "chosen_option": "cut-rc1",
                "rationale": "quality sign-off complete",
            }),
        )
        .await
        .expect("cross-swarm board.resolve");
    assert_eq!(resolve_res["entry"]["from"], "swarm:quality/coordinator");
    assert_eq!(
        resolve_res["resolution"]["resolved_by"],
        "swarm:quality/coordinator"
    );

    // 4. ScopedCrossSwarmActorGuard immediate revocation proof:
    //    Add worker `w-rev` in `quality`, post cross-swarm once (succeeds), kill `w-rev`,
    //    then confirm subsequent cross-swarm posts from `w-rev` fail closed!
    rpc.call(
        "swarm.add",
        json!({
            "swarm_id": "quality",
            "name": "w-rev",
            "workspace_mode": "inherit",
        }),
    )
    .await
    .expect("add w-rev to quality");

    clock.advance(1_000);
    let worker_post = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "w-rev",
                "from_swarm": "quality",
                "to": ["@coordinator"],
                "body": "worker cross-swarm probe before kill",
            }),
        )
        .await
        .expect("active quality worker cross-swarm post");
    assert_eq!(worker_post["entry"]["from"], "swarm:quality/w-rev");
    assert_eq!(wake_members(&worker_post), vec!["coordinator"]);

    rpc.call(
        "swarm.kill",
        json!({
            "swarm_id": "quality",
            "member": "w-rev",
            "force": true,
        }),
    )
    .await
    .expect("kill w-rev");

    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "w-rev",
                "from_swarm": "quality",
                "to": ["@coordinator"],
                "body": "killed worker should not post",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::INVALID_STATE);
    assert!(
        msg.contains("killed member 'w-rev'") && msg.contains("quality"),
        "unexpected error: {msg}"
    );

    node.shutdown().await;
}

#[tokio::test]
async fn same_swarm_self_echo_suppression_and_broadcast_all_semantics() {
    let clock = Arc::new(ManualClock::new(20_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let rpc = RpcClient::connect_unix(&node.socket_path)
        .await
        .expect("connect rpc");

    for swarm_id in ["build", "quality"] {
        rpc.call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": swarm_id,
                "base_repo_path": node.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("create swarm");
    }

    rpc.call(
        "swarm.add",
        json!({
            "swarm_id": "build",
            "name": "w-build",
            "workspace_mode": "inherit",
        }),
    )
    .await
    .expect("add w-build");

    // Same-swarm self-mention (from_swarm omitted) -> self-echo suppressed (`wake_ups == []`).
    let self_none = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "to": ["@coordinator"],
                "body": "same-swarm self note without from_swarm",
            }),
        )
        .await
        .expect("same-swarm post without from_swarm");
    assert_eq!(self_none["entry"]["from"], "coordinator");
    assert!(wake_members(&self_none).is_empty());

    // Same-swarm self-mention (from_swarm == target_swarm) -> still local & self-echo suppressed.
    let self_same = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "build",
                "to": ["@coordinator"],
                "body": "same-swarm self note with from_swarm=build",
            }),
        )
        .await
        .expect("same-swarm post with from_swarm=build");
    assert_eq!(self_same["entry"]["from"], "coordinator");
    assert!(wake_members(&self_same).is_empty());

    // Cross-swarm `@all` wakes BOTH `coordinator` AND `w-build`.
    let cross_all = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "quality",
                "to": ["@all"],
                "body": "cross-swarm broadcast to @all",
            }),
        )
        .await
        .expect("cross-swarm @all");
    assert_eq!(cross_all["entry"]["from"], "swarm:quality/coordinator");
    assert_eq!(wake_members(&cross_all), vec!["coordinator", "w-build"]);

    // Same-swarm `@all` from `coordinator` wakes `w-build` ONLY (sender self-echo suppressed).
    let local_all = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "to": ["@all"],
                "body": "local broadcast to @all",
            }),
        )
        .await
        .expect("local @all");
    assert_eq!(local_all["entry"]["from"], "coordinator");
    assert_eq!(wake_members(&local_all), vec!["w-build"]);

    node.shutdown().await;
}

#[tokio::test]
async fn fail_closed_solo_and_pr08_cross_swarm_rejections_persist_zero_entries() {
    let clock = Arc::new(ManualClock::new(30_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let rpc = RpcClient::connect_unix(&node.socket_path)
        .await
        .expect("connect rpc");

    for swarm_id in ["build", "quality", "archived-src"] {
        rpc.call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": swarm_id,
                "base_repo_path": node.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("create swarm");
    }

    rpc.call(
        "swarm.add",
        json!({
            "swarm_id": "quality",
            "name": "w-dead",
            "workspace_mode": "inherit",
        }),
    )
    .await
    .expect("add w-dead");
    rpc.call(
        "swarm.kill",
        json!({
            "swarm_id": "quality",
            "member": "w-dead",
            "force": true,
        }),
    )
    .await
    .expect("kill w-dead");

    rpc.call(
        "swarm.archive",
        json!({
            "swarm_id": "archived-src",
            "force": true,
        }),
    )
    .await
    .expect("archive archived-src");

    // 1. `from: "solo"` (no `from_swarm`) -> -32004 with clear solo anti-impersonation message.
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "solo",
                "to": ["@coordinator"],
                "body": "solo probe",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::NOT_FOUND);
    assert!(
        msg.contains("solo") && msg.contains("build") && msg.contains("impersonate"),
        "expected clear solo diagnostic, got: {msg}"
    );

    // 2. `from: "solo"` with `from_swarm: "quality"` -> -32004 (NOT_FOUND).
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "solo",
                "from_swarm": "quality",
                "body": "solo with from_swarm",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::NOT_FOUND);
    assert!(
        msg.contains("solo") && msg.contains("quality"),
        "unexpected error: {msg}"
    );

    // 3. Unknown local member -> -32004 (NOT_FOUND).
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "ghost-local",
                "body": "ghost local",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::NOT_FOUND);
    assert!(
        msg.contains("ghost-local") && msg.contains("build"),
        "unexpected error: {msg}"
    );

    // 4. Unknown `from_swarm` -> -32004 (NOT_FOUND).
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "nonexistent-swarm",
                "body": "unknown source swarm",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::NOT_FOUND);
    assert!(msg.contains("nonexistent-swarm"), "unexpected error: {msg}");

    // 5. Unknown member in `from_swarm` -> -32004 (NOT_FOUND).
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "ghost-remote",
                "from_swarm": "quality",
                "body": "unknown remote member",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::NOT_FOUND);
    assert!(
        msg.contains("ghost-remote") && msg.contains("quality"),
        "unexpected error: {msg}"
    );

    // 6. Killed member in `from_swarm` -> INVALID_STATE.
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "w-dead",
                "from_swarm": "quality",
                "body": "killed remote member",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::INVALID_STATE);
    assert!(
        msg.contains("w-dead") && msg.contains("quality"),
        "unexpected error: {msg}"
    );

    // 7. Archived `from_swarm` -> INVALID_STATE.
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "coordinator",
                "from_swarm": "archived-src",
                "body": "archived source swarm",
            }),
        )
        .await,
    );
    assert_eq!(code, error_codes::INVALID_STATE);
    assert!(msg.contains("archived-src"), "unexpected error: {msg}");

    // 8. Raw forged `from: "swarm:quality/coordinator"` and `" @swarm:quality/coordinator"`
    //    without `from_swarm` -> INVALID_PARAMS.
    for forged in ["swarm:quality/coordinator", " @swarm:quality/coordinator"] {
        let (code, msg) = extract_rpc_err(
            rpc.call(
                "board.post",
                json!({
                    "swarm_id": "build",
                    "from": forged,
                    "body": "forged raw qualified sender",
                }),
            )
            .await,
        );
        assert_eq!(code, RpcError::INVALID_PARAMS, "forged={forged}");
        assert!(
            msg.contains("swarm:quality/coordinator") && msg.contains("from_swarm"),
            "unexpected error for {forged}: {msg}"
        );
    }

    // 9. System actor `from: "user"` with `from_swarm: "quality"` -> INVALID_PARAMS.
    let (code, msg) = extract_rpc_err(
        rpc.call(
            "board.post",
            json!({
                "swarm_id": "build",
                "from": "user",
                "from_swarm": "quality",
                "body": "system actor with from_swarm",
            }),
        )
        .await,
    );
    assert_eq!(code, RpcError::INVALID_PARAMS);
    assert!(
        msg.contains("user") && msg.contains("from_swarm"),
        "unexpected error: {msg}"
    );

    // Confirm ZERO board entries were persisted on `build` across all 9 rejected requests!
    let tail = rpc
        .call(
            "board.tail",
            json!({
                "swarm_id": "build",
            }),
        )
        .await
        .expect("board.tail build");
    assert_eq!(tail["last_seq"], 0);
    assert_eq!(
        tail["messages"].as_array().expect("messages array").len(),
        0
    );

    node.shutdown().await;
}
