//! Deterministic reproduction & regression tests for `rpc_board_tail` stale `SwarmMention`
//! re-delivery and caller board cursor advancement (`PR-06`).

use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent};
use epsilon_daemon::state::CallerIdentity;
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{MemberState, ScopeId, SessionId, SwarmId, TokenUsage};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@epsilon.local"]);
    run(&["config", "user.name", "Epsilon Test"]);
    run(&["commit", "--allow-empty", "-q", "-m", "initial commit"]);
}

struct GatedModelClient {
    gate_substring: String,
    gate_triggered: Mutex<bool>,
    entered_notify: Arc<Notify>,
    release_notify: Arc<Notify>,
    recorded: Mutex<Vec<ModelRequest>>,
}

impl GatedModelClient {
    fn new(gate_substring: &str) -> Self {
        Self {
            gate_substring: gate_substring.to_owned(),
            gate_triggered: Mutex::new(false),
            entered_notify: Arc::new(Notify::new()),
            release_notify: Arc::new(Notify::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn request_text(req: &ModelRequest) -> String {
        let mut out = String::new();
        for msg in &req.contents {
            for part in &msg.parts {
                if let epsilon_core::ModelPart::Text { text: t, .. } = part {
                    out.push_str(t);
                    out.push('\n');
                }
            }
        }
        out
    }
}

#[async_trait]
impl ModelClient for GatedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let full_text = Self::request_text(&req);
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);

        let should_gate = {
            let mut triggered = self
                .gate_triggered
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !*triggered && full_text.contains(&self.gate_substring) {
                *triggered = true;
                true
            } else {
                false
            }
        };
        if should_gate {
            self.entered_notify.notify_waiters();
            self.release_notify.notified().await;
        }

        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "done".to_owned(),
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

async fn wait_for_condition<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn member_state(status: &Value, name: &str) -> MemberState {
    serde_json::from_value(status["roster"]["members"][name]["state"].clone())
        .expect("deserialize member state")
}

fn member_session_id(status: &Value, name: &str) -> String {
    status["roster"]["members"][name]["session_id"]
        .as_str()
        .expect("member session_id")
        .to_owned()
}

fn member_last_board_seq(status: &Value, name: &str) -> u64 {
    status["roster"]["members"][name]["last_board_seq"]
        .as_u64()
        .expect("member last_board_seq")
}

/// Repro Part A: calling `board.tail` as an authenticated swarm member mid-turn after mentions
/// were queued in `dispatch.inbox` must NOT re-deliver those already-read mentions after turn end.
#[tokio::test]
async fn repro_board_tail_prunes_already_read_swarm_mentions_in_inbox() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new("hold-worker-turn-1"));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Repro Board Tail Stale",
                "swarm_id": "repro-stale",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "repro-stale",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "brief": "hold-worker-turn-1",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    let status = client
        .call("swarm.status", json!({ "swarm_id": "repro-stale" }))
        .await
        .expect("swarm.status");
    let worker_sid = member_session_id(&status, "worker-a");
    let worker_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(worker_sid.as_str()),
        scope_id: ScopeId::from("repro-stale"),
        swarm_id: Some(SwarmId::from("repro-stale")),
        member_name: Some("worker-a".to_owned()),
        role_or_skill: "worker-a".to_owned(),
    });

    // Post 2 non-urgent mentions while worker-a is mid-turn (queued in worker-a's dispatch.inbox).
    for idx in 1..=2 {
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "repro-stale",
                    "from": "coordinator",
                    "body": format!("@worker-a huge-report-{idx}"),
                }),
            )
            .await
            .expect("board.post");
    }

    // Worker-a calls `board.tail` during Turn 1 with its authenticated caller_token and reads #1 & #2.
    let tail = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "repro-stale",
                "since_seq": 0,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect("board.tail");
    assert_eq!(tail["last_seq"], json!(2));
    assert_eq!(tail["messages"].as_array().expect("messages").len(), 2);

    // Release Turn 1 and let worker-a settle to Waiting.
    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(st) = c
                .call("swarm.status", json!({ "swarm_id": "repro-stale" }))
                .await
            else {
                return false;
            };
            member_state(&st, "worker-a") == MemberState::Waiting
        }
    })
    .await;

    let worker_reqs: Vec<_> = model
        .requests()
        .into_iter()
        .filter(|r| {
            r.system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("(agent: worker-a)"))
        })
        .collect();
    assert_eq!(
        worker_reqs.len(),
        1,
        "worker-a already read #1 and #2 via board.tail during Turn 1; expected 1 turn (no stale re-delivery), got {} turns (turn 2 text: {:?})",
        worker_reqs.len(),
        worker_reqs.get(1).map(GatedModelClient::request_text)
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Repro Part B: calling `board.tail` as an authenticated swarm member must advance that member's
/// `last_board_seq` cursor so already-read unmentioned posts are not re-delivered on the next wake-up.
#[tokio::test]
async fn repro_board_tail_advances_caller_board_cursor() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new("never-gate"));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Repro Cursor Advance",
                "swarm_id": "repro-cursor",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "repro-cursor",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");

    let status = client
        .call("swarm.status", json!({ "swarm_id": "repro-cursor" }))
        .await
        .expect("swarm.status");
    let coord_sid = member_session_id(&status, "coordinator");
    assert_eq!(member_last_board_seq(&status, "coordinator"), 0);

    let coord_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(coord_sid.as_str()),
        scope_id: ScopeId::from("repro-cursor"),
        swarm_id: Some(SwarmId::from("repro-cursor")),
        member_name: Some("coordinator".to_owned()),
        role_or_skill: "coordinator".to_owned(),
    });

    // Worker posts two unmentioned status posts (#1, #2). Neither wakes coordinator.
    for idx in 1..=2 {
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "repro-cursor",
                    "from": "worker-a",
                    "body": format!("unmentioned-huge-status-{idx}"),
                }),
            )
            .await
            .expect("board.post unmentioned");
    }

    // Coordinator reads the board via `board.tail` with its caller_token.
    let tail = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "repro-cursor",
                "since_seq": 0,
                "caller_token": coord_token,
            }),
        )
        .await
        .expect("board.tail");
    assert_eq!(tail["last_seq"], json!(2));

    let status_after_tail = client
        .call("swarm.status", json!({ "swarm_id": "repro-cursor" }))
        .await
        .expect("swarm.status after tail");
    assert_eq!(
        member_last_board_seq(&status_after_tail, "coordinator"),
        2,
        "board.tail by coordinator should advance coordinator.last_board_seq to 2"
    );

    // Worker now posts #3 mentioning @coordinator.
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "repro-cursor",
                "from": "worker-a",
                "body": "@coordinator fresh-ping-3",
            }),
        )
        .await
        .expect("board.post ping");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move {
            m.requests().iter().any(|r| {
                r.system_instruction
                    .as_deref()
                    .is_some_and(|s| s.contains("(agent: coordinator)"))
            })
        }
    })
    .await;

    let coord_reqs: Vec<_> = model
        .requests()
        .into_iter()
        .filter(|r| {
            r.system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("(agent: coordinator)"))
        })
        .collect();
    assert_eq!(coord_reqs.len(), 1);
    let text = GatedModelClient::request_text(&coord_reqs[0]);
    assert!(
        text.contains("fresh-ping-3"),
        "must deliver fresh #3: {text}"
    );
    assert!(
        !text.contains("unmentioned-huge-status-1") && !text.contains("unmentioned-huge-status-2"),
        "must NOT re-deliver already-read #1/#2 after board.tail: {text}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// PR-06 non-skipping: partial `board.tail` with `since_seq` gap and/or `limit` truncation must
/// prune ONLY the exact returned messages and NEVER drop unread earlier messages or advance
/// `last_board_seq` across a truncated/skipped gap.
#[tokio::test]
async fn board_tail_preserves_pr06_non_skipping_with_since_seq_gap_and_limit_truncation() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new("hold-partial-tail"));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "PR-06 Partial Tail",
                "swarm_id": "pr06-partial",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "pr06-partial",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "brief": "hold-partial-tail",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    let status = client
        .call("swarm.status", json!({ "swarm_id": "pr06-partial" }))
        .await
        .expect("swarm.status");
    let worker_sid = member_session_id(&status, "worker-a");
    let coord_sid = member_session_id(&status, "coordinator");
    let worker_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(worker_sid.as_str()),
        scope_id: ScopeId::from("pr06-partial"),
        swarm_id: Some(SwarmId::from("pr06-partial")),
        member_name: Some("worker-a".to_owned()),
        role_or_skill: "worker-a".to_owned(),
    });
    let coord_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(coord_sid.as_str()),
        scope_id: ScopeId::from("pr06-partial"),
        swarm_id: Some(SwarmId::from("pr06-partial")),
        member_name: Some("coordinator".to_owned()),
        role_or_skill: "coordinator".to_owned(),
    });

    // Queue 3 mentions (#1, #2, #3) while worker-a is in Turn 1.
    for idx in 1..=3 {
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "pr06-partial",
                    "from": "coordinator",
                    "body": format!("@worker-a queued-msg-{idx}"),
                }),
            )
            .await
            .expect("board.post");
    }

    // Worker-a calls `board.tail` with `since_seq: 1, limit: 1` -> ONLY #3 is returned!
    // (#1 was skipped by since_seq, #2 was dropped by limit).
    let partial = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "pr06-partial",
                "since_seq": 1,
                "limit": 1,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect("board.tail partial");
    let partial_msgs = partial["messages"].as_array().expect("messages");
    assert_eq!(partial_msgs.len(), 1);
    assert_eq!(partial_msgs[0]["seq"], json!(3));

    // Also verify `limit: 0` returns empty and never prunes or advances anything.
    let zero = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "pr06-partial",
                "since_seq": 0,
                "limit": 0,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect("board.tail limit 0");
    assert_eq!(zero["messages"].as_array().expect("messages").len(), 0);

    // Release Turn 1 -> worker-a MUST run Turn 2 with #1 and #2, and NOT #3!
    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(st) = c
                .call("swarm.status", json!({ "swarm_id": "pr06-partial" }))
                .await
            else {
                return false;
            };
            member_state(&st, "worker-a") == MemberState::Waiting
        }
    })
    .await;

    let worker_reqs: Vec<_> = model
        .requests()
        .into_iter()
        .filter(|r| {
            r.system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("(agent: worker-a)"))
        })
        .collect();
    assert_eq!(
        worker_reqs.len(),
        2,
        "unread #1 and #2 must still trigger Turn 2"
    );
    let turn2_text = GatedModelClient::request_text(&worker_reqs[1]);
    assert!(
        turn2_text.contains("queued-msg-1") && turn2_text.contains("queued-msg-2"),
        "PR-06: unread #1 and #2 must both be delivered: {turn2_text}"
    );
    assert!(
        !turn2_text.contains("queued-msg-3"),
        "already-read #3 must have been pruned from dispatch.inbox: {turn2_text}"
    );

    // Wait for coordinator (if woken by worker-a's clean completion notice) to settle, then record
    // its baseline `last_board_seq` before posting two unmentioned status posts.
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(st) = c
                .call("swarm.status", json!({ "swarm_id": "pr06-partial" }))
                .await
            else {
                return false;
            };
            member_state(&st, "coordinator") == MemberState::Waiting
        }
    })
    .await;
    let status_before_unmentioned = client
        .call("swarm.status", json!({ "swarm_id": "pr06-partial" }))
        .await
        .expect("swarm.status before unmentioned");
    let coord_cursor_before = member_last_board_seq(&status_before_unmentioned, "coordinator");

    // Post two unmentioned notes after `coord_cursor_before`.
    let mut latest_seq = coord_cursor_before;
    for idx in 1..=2 {
        let posted = client
            .call(
                "board.post",
                json!({
                    "swarm_id": "pr06-partial",
                    "from": "worker-a",
                    "body": format!("unmentioned-note-{idx}"),
                }),
            )
            .await
            .expect("board.post unmentioned");
        latest_seq = posted["message"]["seq"].as_u64().expect("posted seq");
    }
    let coord_partial = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "pr06-partial",
                "since_seq": 0,
                "limit": 1,
                "caller_token": coord_token,
            }),
        )
        .await
        .expect("coord board.tail limit 1");
    assert_eq!(
        coord_partial["messages"].as_array().expect("messages")[0]["seq"],
        json!(latest_seq)
    );
    let status_after = client
        .call("swarm.status", json!({ "swarm_id": "pr06-partial" }))
        .await
        .expect("swarm.status after coord partial");
    assert_eq!(
        member_last_board_seq(&status_after, "coordinator"),
        coord_cursor_before,
        "PR-06: limit-truncated tail must NOT advance coordinator.last_board_seq across unread unmentioned-note-1"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Mentions posted AFTER `board.tail` (while still mid-turn) must still be delivered after turn end.
#[tokio::test]
async fn board_tail_does_not_drop_new_mentions_posted_after_tail() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new("hold-after-tail"));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "After Tail Fresh Mention",
                "swarm_id": "after-tail",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "after-tail",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "brief": "hold-after-tail",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    let status = client
        .call("swarm.status", json!({ "swarm_id": "after-tail" }))
        .await
        .expect("swarm.status");
    let worker_sid = member_session_id(&status, "worker-a");
    let worker_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(worker_sid.as_str()),
        scope_id: ScopeId::from("after-tail"),
        swarm_id: Some(SwarmId::from("after-tail")),
        member_name: Some("worker-a".to_owned()),
        role_or_skill: "worker-a".to_owned(),
    });

    // Post #1 BEFORE board.tail.
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "after-tail",
                "from": "coordinator",
                "body": "@worker-a stale-before-tail-1",
            }),
        )
        .await
        .expect("post 1");

    // Worker-a tails and reads #1.
    let tail = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "after-tail",
                "since_seq": 0,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect("board.tail");
    assert_eq!(tail["last_seq"], json!(1));

    // Post #2 AFTER board.tail while worker-a is still in Turn 1.
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "after-tail",
                "from": "coordinator",
                "body": "@worker-a fresh-after-tail-2",
            }),
        )
        .await
        .expect("post 2");

    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(st) = c
                .call("swarm.status", json!({ "swarm_id": "after-tail" }))
                .await
            else {
                return false;
            };
            member_state(&st, "worker-a") == MemberState::Waiting
        }
    })
    .await;

    let worker_reqs: Vec<_> = model
        .requests()
        .into_iter()
        .filter(|r| {
            r.system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("(agent: worker-a)"))
        })
        .collect();
    assert_eq!(worker_reqs.len(), 2, "fresh #2 must still trigger Turn 2");
    let turn2_text = GatedModelClient::request_text(&worker_reqs[1]);
    assert!(
        turn2_text.contains("fresh-after-tail-2"),
        "fresh #2 posted after board.tail must be delivered: {turn2_text}"
    );
    assert!(
        !turn2_text.contains("stale-before-tail-1"),
        "stale #1 read via board.tail must not be re-delivered: {turn2_text}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Calling `board.tail` as HumanOperator (no caller_token) or as a DIFFERENT swarm member must
/// NOT advance another member's cursor or prune another member's `dispatch.inbox`.
#[tokio::test]
async fn board_tail_by_human_or_other_member_does_not_affect_target_inbox_or_cursor() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new("hold-isolation"));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Tail Isolation",
                "swarm_id": "tail-iso",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "tail-iso",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "brief": "hold-isolation",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add worker-a");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "tail-iso",
                "name": "worker-b",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add worker-b");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    let status = client
        .call("swarm.status", json!({ "swarm_id": "tail-iso" }))
        .await
        .expect("swarm.status");
    let worker_b_sid = member_session_id(&status, "worker-b");
    let worker_b_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(worker_b_sid.as_str()),
        scope_id: ScopeId::from("tail-iso"),
        swarm_id: Some(SwarmId::from("tail-iso")),
        member_name: Some("worker-b".to_owned()),
        role_or_skill: "worker-b".to_owned(),
    });

    // Queue #1 mentioning @worker-a, plus unmentioned #2 for coordinator.
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "tail-iso",
                "from": "coordinator",
                "body": "@worker-a untouched-mention-1",
            }),
        )
        .await
        .expect("post 1");
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "tail-iso",
                "from": "worker-b",
                "body": "unmentioned-note-2",
            }),
        )
        .await
        .expect("post 2");

    // HumanOperator (no caller_token) tails the board.
    client
        .call(
            "board.tail",
            json!({ "swarm_id": "tail-iso", "since_seq": 0 }),
        )
        .await
        .expect("human board.tail");

    // worker-b tails the board with worker-b's caller_token.
    client
        .call(
            "board.tail",
            json!({
                "swarm_id": "tail-iso",
                "since_seq": 0,
                "caller_token": worker_b_token,
            }),
        )
        .await
        .expect("worker-b board.tail");

    let status_after = client
        .call("swarm.status", json!({ "swarm_id": "tail-iso" }))
        .await
        .expect("swarm.status after");
    assert_eq!(
        member_last_board_seq(&status_after, "coordinator"),
        0,
        "human and worker-b tail calls must not advance coordinator.last_board_seq"
    );
    assert_eq!(
        member_last_board_seq(&status_after, "worker-b"),
        2,
        "worker-b's own tail call should advance worker-b.last_board_seq"
    );

    // Release worker-a Turn 1 -> worker-a MUST still receive #1 in Turn 2!
    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(st) = c
                .call("swarm.status", json!({ "swarm_id": "tail-iso" }))
                .await
            else {
                return false;
            };
            member_state(&st, "worker-a") == MemberState::Waiting
        }
    })
    .await;

    let worker_a_reqs: Vec<_> = model
        .requests()
        .into_iter()
        .filter(|r| {
            r.system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("(agent: worker-a)"))
        })
        .collect();
    assert_eq!(
        worker_a_reqs.len(),
        2,
        "worker-a's queued mention must NOT be pruned by human or worker-b board.tail"
    );
    let turn2_text = GatedModelClient::request_text(&worker_a_reqs[1]);
    assert!(
        turn2_text.contains("untouched-mention-1"),
        "worker-a must still receive #1: {turn2_text}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn board_read_single_entries_array_and_4mib_frame_guard_preserves_cursor() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let model = Arc::new(GatedModelClient::new("__never_gate__"));
    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model.clone())
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(cfg).await.expect("bind daemon");
    let state = server.state();
    let socket_path = home_dir.join("daemon.sock");
    let running = server.spawn();

    let client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "frame-guard",
                "title": "Frame Guard Test",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "frame-guard",
                "name": "worker-a",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");
    let st_init = client
        .call("swarm.status", json!({ "swarm_id": "frame-guard" }))
        .await
        .expect("swarm.status");
    let worker_sid = member_session_id(&st_init, "worker-a");
    let worker_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(worker_sid.as_str()),
        scope_id: ScopeId::from("frame-guard"),
        swarm_id: Some(SwarmId::from("frame-guard")),
        member_name: Some("worker-a".to_owned()),
        role_or_skill: "worker-a".to_owned(),
    });

    // Post 75 entries (~60 KiB each => ~4.5 MiB total) to exceed MAX_BOARD_READ_FRAME_BYTES.
    let big_body = "x".repeat(60 * 1024);
    for idx in 1..=75 {
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "frame-guard",
                    "from": "coordinator",
                    "kind": "message",
                    "thread_id": "thr-big",
                    "body": format!("chunk-{idx}:{big_body}"),
                }),
            )
            .await
            .expect("board.post big");
    }

    // 1. Oversized `board.read` fails closed BEFORE mutating worker-a's board_cursor!
    let read_err = client
        .call(
            "board.read",
            json!({
                "swarm_id": "frame-guard",
                "since_seq": 0,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect_err("oversized board.read must fail closed");
    assert!(
        read_err
            .to_string()
            .contains("exceeded maximum frame budget"),
        "expected frame budget error, got: {read_err}"
    );

    // 2. Oversized `board.tail` ALSO fails closed BEFORE mutating worker-a's board_cursor!
    let tail_err = client
        .call(
            "board.tail",
            json!({
                "swarm_id": "frame-guard",
                "since_seq": 0,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect_err("oversized board.tail must fail closed");
    assert!(
        tail_err
            .to_string()
            .contains("exceeded maximum frame budget"),
        "expected frame budget error, got: {tail_err}"
    );

    // Verify worker-a's last_board_seq cursor is STILL 0 (unmutated after rejected oversized reads!).
    let st_before = client
        .call("swarm.status", json!({ "swarm_id": "frame-guard" }))
        .await
        .expect("swarm.status");
    assert_eq!(
        member_last_board_seq(&st_before, "worker-a"),
        0,
        "oversized board.read / board.tail MUST NOT advance member last_board_seq"
    );

    // 3. Narrowed `board.read` with `limit: 1` succeeds, returns a SINGLE `entries` array
    //    (ZERO duplicated `messages` array) with full causal fields (`thread_id`, `op_id`),
    //    and advances worker-a's cursor cleanly.
    let read_ok = client
        .call(
            "board.read",
            json!({
                "swarm_id": "frame-guard",
                "since_seq": 74,
                "limit": 1,
                "caller_token": worker_token,
            }),
        )
        .await
        .expect("narrowed board.read");
    assert!(
        read_ok.get("messages").is_none(),
        "board.read must not serialize duplicate `messages` array"
    );
    let entries = read_ok["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["seq"], json!(75));
    assert_eq!(entries[0]["thread_id"], json!("thr-big"));
    assert!(entries[0]["op_id"].is_string());

    drop(client);
    running.shutdown().await.expect("shutdown");
}
