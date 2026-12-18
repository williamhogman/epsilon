//! Deterministic integration tests for `#309` #2:
//! 1. Auto-wake parent lead (`spawned_by`, fallback `coordinator`) on child silent completion & fault
//! 2. Transient model transport retry with exponential backoff + zero duplicate `UserMessage` +
//!    immediate abort on cancel/drain
//! 3. First-class `swarm.archive` durability/filtering/stall-suppression & hiding background
//!    `self-reflect:` / `refl_` / `is_reflector` sessions from default `session.list` & gateway
//!
//! Zero live API calls (`[D8]`); 100% generic fixtures (`[D59]`).

use std::collections::VecDeque;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    SessionTree,
};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonServer, DrainReviveManifest, DrainReviveWork,
    RpcClient, RpcClientError,
};
use epsilon_proto::{
    EntryId, EntryKind, MemberState, ModelConfig, SessionEntry, SessionId, SessionMeta, TokenUsage,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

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

fn ok_text_events(text: &str) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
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
    ]
}

type ScriptedTurnEvents = Vec<CoreResult<ModelStreamEvent>>;
type ScriptedTurnQueue = VecDeque<CoreResult<ScriptedTurnEvents>>;
type ScriptedTurnMap = Vec<(String, ScriptedTurnQueue)>;

struct ScriptedModelClient {
    entered_notify: Arc<Notify>,
    release_notify: Arc<Notify>,
    gate_substring: Option<String>,
    gate_triggered: Mutex<bool>,
    scripts: Mutex<ScriptedTurnMap>,
    recorded: Mutex<Vec<ModelRequest>>,
    turn_completed_notify: Arc<Notify>,
}

impl ScriptedModelClient {
    fn new(gate_substring: Option<&str>) -> Self {
        Self {
            entered_notify: Arc::new(Notify::new()),
            release_notify: Arc::new(Notify::new()),
            gate_substring: gate_substring.map(str::to_owned),
            gate_triggered: Mutex::new(false),
            scripts: Mutex::new(Vec::new()),
            recorded: Mutex::new(Vec::new()),
            turn_completed_notify: Arc::new(Notify::new()),
        }
    }

    fn push_script(
        &self,
        match_substring: &str,
        response: CoreResult<Vec<CoreResult<ModelStreamEvent>>>,
    ) {
        let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, queue)) = guard.iter_mut().find(|(k, _)| k == match_substring) {
            queue.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((match_substring.to_owned(), q));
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
                if let epsilon_core::ModelPart::Text { text, .. } = part {
                    out.push_str(text);
                    out.push('\n');
                }
            }
        }
        out
    }

    fn count_requests_containing(&self, needle: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| Self::request_text(r).contains(needle))
            .count()
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, request: ModelRequest) -> CoreResult<ModelEventStream> {
        let full_text = Self::request_text(&request);
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(request);

        let should_gate = self
            .gate_substring
            .as_deref()
            .is_some_and(|needle| full_text.contains(needle));
        if should_gate {
            let first = {
                let mut g = self
                    .gate_triggered
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if !*g {
                    *g = true;
                    true
                } else {
                    false
                }
            };
            if first {
                let released = self.release_notify.notified();
                self.entered_notify.notify_one();
                released.await;
            }
        }

        let scripted = {
            let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, queue) in guard.iter_mut() {
                if full_text.contains(needle.as_str()) && !queue.is_empty() {
                    found = queue.pop_front();
                    break;
                }
            }
            found
        };

        let result = scripted.unwrap_or_else(|| Ok(ok_text_events("default-ok")));
        self.turn_completed_notify.notify_waiters();
        let events = result?;
        Ok(Box::pin(stream::iter(events)))
    }
}

async fn wait_for_condition<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn member_state(status: &Value, name: &str) -> MemberState {
    serde_json::from_value(status["roster"]["members"][name]["state"].clone())
        .expect("parse MemberState")
}

// =============================================================================
// 1. Auto-Wake Parent on Child Completion & Fault (depth-1 and depth-2)
// =============================================================================

#[tokio::test]
async fn auto_wake_parent_on_silent_worker_completion_and_no_duplicate_when_mentioned() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Gate `worker-chatty` briefly so we can post `@coordinator` from `worker-chatty` during its
    // turn before it finishes, deterministically proving zero duplicate completion notices.
    let model = Arc::new(ScriptedModelClient::new(Some("chatty-brief-token")));
    model.push_script(
        "silent-brief-token",
        Ok(ok_text_events("worker-silent finished quietly")),
    );
    model.push_script(
        "daemon completion notice",
        Ok(ok_text_events("coordinator woke on completion notice")),
    );
    model.push_script(
        "chatty-brief-token",
        Ok(ok_text_events("worker-chatty posted board update")),
    );
    model.push_script(
        "chatty explicit handover",
        Ok(ok_text_events("coordinator saw chatty handover")),
    );

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(0);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Auto-Wake Swarm",
                "swarm_id": "sw-autowake",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    // (a) Spawn `worker-silent` which finishes cleanly WITHOUT posting `@coordinator`.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-autowake",
                "name": "worker-silent",
                "workspace_mode": "inherit",
                "brief": "silent-brief-token",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add worker-silent");

    // Coordinator MUST be woken automatically via `[daemon completion notice]`.
    wait_for_condition(Duration::from_secs(10), || {
        let m = model.clone();
        async move { m.count_requests_containing("[daemon completion notice]") == 1 }
    })
    .await;

    // Wait for both `worker-silent` and `coordinator` to settle to `Waiting`.
    wait_for_condition(Duration::from_secs(10), || {
        let c = RpcClient::connect_unix(running.socket_path());
        async move {
            let cli = c.await.expect("connect");
            let st = cli
                .call("swarm.status", json!({ "swarm_id": "sw-autowake" }))
                .await
                .expect("status");
            member_state(&st, "worker-silent") == MemberState::Waiting
                && member_state(&st, "coordinator") == MemberState::Waiting
        }
    })
    .await;

    let tail_a = client
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-autowake", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    let msgs_a = tail_a["messages"].as_array().expect("messages");
    assert_eq!(
        msgs_a.len(),
        1,
        "expected exactly 1 completion notice: {msgs_a:?}"
    );
    assert_eq!(msgs_a[0]["from"].as_str(), Some("system"));
    let body_a = msgs_a[0]["body"].as_str().expect("body");
    assert!(body_a.contains("[daemon completion notice]"));
    assert!(body_a.contains("@coordinator"));
    assert!(body_a.contains("worker-silent"));
    // Anti-recursion: `worker-silent` was ONLY invoked once (never woken back by the notice).
    assert_eq!(model.count_requests_containing("silent-brief-token"), 1);

    // (b) Spawn `worker-chatty` which DOES post `@coordinator` during its turn.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-autowake",
                "name": "worker-chatty",
                "workspace_mode": "inherit",
                "brief": "chatty-brief-token",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add worker-chatty");

    tokio::time::timeout(Duration::from_secs(5), model.entered_notify.notified())
        .await
        .expect("worker-chatty entered turn");

    // Simulate `worker-chatty` posting `@coordinator` mid-turn via `board.post`.
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-autowake",
                "from": "worker-chatty",
                "body": "@coordinator chatty explicit handover complete",
            }),
        )
        .await
        .expect("board.post from worker-chatty");

    model.release_notify.notify_one();

    // Wait for `worker-chatty` and `coordinator` to finish and return to `Waiting`.
    wait_for_condition(Duration::from_secs(10), || {
        let c = RpcClient::connect_unix(running.socket_path());
        let m = model.clone();
        async move {
            let cli = c.await.expect("connect");
            let st = cli
                .call("swarm.status", json!({ "swarm_id": "sw-autowake" }))
                .await
                .expect("status");
            member_state(&st, "worker-chatty") == MemberState::Waiting
                && member_state(&st, "coordinator") == MemberState::Waiting
                && m.count_requests_containing("chatty explicit handover") == 1
        }
    })
    .await;

    let tail_b = client
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-autowake", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    let msgs_b = tail_b["messages"].as_array().expect("messages");
    let completion_notices: Vec<&Value> = msgs_b
        .iter()
        .filter(|m| {
            m["body"]
                .as_str()
                .is_some_and(|b| b.contains("[daemon completion notice]"))
        })
        .collect();
    assert_eq!(
        completion_notices.len(),
        1,
        "worker-chatty already mentioned @coordinator so NO second completion notice may be posted: {msgs_b:?}"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn depth2_worker_auto_wakes_parent_lead_on_silent_completion_and_fault() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModelClient::new(None));
    model.push_script(
        "depth2-silent-work",
        Ok(ok_text_events("depth2 silent work done")),
    );
    model.push_script(
        "depth2-fault-work",
        Err(CoreError::Model(
            "Gemini API bad request (HTTP 400): INVALID_ARGUMENT: bad payload".to_owned(),
        )),
    );

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(0);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Depth2 Swarm",
                "swarm_id": "sw-depth2",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    // Depth-1 lead (`director`) spawned by `coordinator`, kept idle initially (`start: false`).
    let dir_add = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-depth2",
                "requester": "coordinator",
                "name": "director",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add director");
    let director_sid = dir_add["members"][0]["session_id"]
        .as_str()
        .expect("director sid")
        .to_owned();

    // Depth-2 child `sub-silent` spawned by `director` finishes silently.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-depth2",
                "requester": "director",
                "name": "sub-silent",
                "workspace_mode": "inherit",
                "brief": "depth2-silent-work",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add sub-silent");

    wait_for_condition(Duration::from_secs(10), || {
        let c = RpcClient::connect_unix(running.socket_path());
        async move {
            let cli = c.await.expect("connect");
            let tail = cli
                .call(
                    "board.tail",
                    json!({ "swarm_id": "sw-depth2", "since_seq": 0 }),
                )
                .await
                .expect("tail");
            tail["messages"].as_array().unwrap().iter().any(|m| {
                m["body"].as_str().is_some_and(|b| {
                    b.contains("[daemon completion notice]")
                        && b.contains("@director")
                        && b.contains("sub-silent")
                })
            })
        }
    })
    .await;

    // Depth-2 child `sub-fault` spawned by `director` hits an unrecoverable fault.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-depth2",
                "requester": "director",
                "name": "sub-fault",
                "workspace_mode": "inherit",
                "brief": "depth2-fault-work",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add sub-fault");

    wait_for_condition(Duration::from_secs(10), || {
        let c = RpcClient::connect_unix(running.socket_path());
        async move {
            let cli = c.await.expect("connect");
            let tail = cli
                .call(
                    "board.tail",
                    json!({ "swarm_id": "sw-depth2", "since_seq": 0 }),
                )
                .await
                .expect("tail");
            tail["messages"].as_array().unwrap().iter().any(|m| {
                m["body"].as_str().is_some_and(|b| {
                    b.contains("[daemon fault alert]")
                        && b.contains("@director")
                        && b.contains("sub-fault")
                })
            })
        }
    })
    .await;

    // Verify `director`'s own session received BOTH `@director` wake-up notices (completion + fault).
    wait_for_condition(Duration::from_secs(10), || {
        let c = RpcClient::connect_unix(running.socket_path());
        let dir_sid = director_sid.clone();
        async move {
            let cli = c.await.expect("connect");
            let opened = cli
                .call("session.open", json!({ "session_id": dir_sid }))
                .await
                .expect("open director");
            let entries = opened["entries"].as_array().expect("entries");
            let notices: String = entries
                .iter()
                .filter_map(|e| e["kind"]["body"].as_str())
                .collect::<Vec<_>>()
                .join("\n");
            notices.contains("[daemon completion notice]")
                && notices.contains("sub-silent")
                && notices.contains("[daemon fault alert]")
                && notices.contains("sub-fault")
        }
    })
    .await;

    // Verify neither `sub-silent` nor `sub-fault` notices were misrouted to `@coordinator`.
    let tail = client
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-depth2", "since_seq": 0 }),
        )
        .await
        .expect("tail");
    let msgs = tail["messages"].as_array().expect("messages");
    for msg in msgs {
        let body = msg["body"].as_str().unwrap_or("");
        if body.contains("sub-silent") || body.contains("sub-fault") {
            assert!(
                body.contains("@director"),
                "depth-2 child notice must address @director, got: {body}"
            );
            assert!(
                !body.contains("@coordinator"),
                "depth-2 child notice must NOT address hardcoded @coordinator, got: {body}"
            );
        }
    }

    running.shutdown().await.expect("shutdown");
}

// =============================================================================
// 2. Transient Model Transport Retry with Exponential Backoff
// =============================================================================

#[tokio::test]
async fn transient_model_retry_recovers_fails_fast_on_400_and_exhausts_on_4_transient_errors() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModelClient::new(None));

    // (a) 2 transient errors followed by success (3 total calls).
    model.push_script(
        "retry-recover-prompt",
        Err(CoreError::Model(
            "Gemini API server error (HTTP 503): UNAVAILABLE".to_owned(),
        )),
    );
    model.push_script(
        "retry-recover-prompt",
        Err(CoreError::Model(
            "OpenAI SSE stream error: unexpected EOF / stream dropped mid-stream".to_owned(),
        )),
    );
    model.push_script(
        "retry-recover-prompt",
        Ok(ok_text_events("recovered cleanly on attempt 3")),
    );

    // (b) Non-transient HTTP 400 INVALID_ARGUMENT fails immediately on attempt 1 (0 retries).
    model.push_script(
        "non-transient-400-prompt",
        Err(CoreError::Model(
            "Gemini API bad request (HTTP 400): INVALID_ARGUMENT: invalid function schema"
                .to_owned(),
        )),
    );
    // Push an extra success that MUST NEVER be reached if 400 fails fast.
    model.push_script(
        "non-transient-400-prompt",
        Ok(ok_text_events("must never retry 400")),
    );

    // (c) 4 consecutive transient errors exhaust retries (1 initial + 3 retries = 4 calls) and
    // emit `[daemon fault alert]`.
    model.push_script(
        "exhaust-retries-prompt",
        Err(CoreError::Model(
            "Gemini API server error (HTTP 503): UNAVAILABLE".to_owned(),
        )),
    );
    model.push_script(
        "exhaust-retries-prompt",
        Err(CoreError::Model(
            "Gemini API rate limited (HTTP 429): RESOURCE_EXHAUSTED".to_owned(),
        )),
    );
    model.push_script(
        "exhaust-retries-prompt",
        Err(CoreError::Model(
            "connection reset by peer mid-stream".to_owned(),
        )),
    );
    model.push_script(
        "exhaust-retries-prompt",
        Err(CoreError::Model(
            "OpenAI API server error (HTTP 504): DEADLINE_EXCEEDED".to_owned(),
        )),
    );
    // Push a 5th script that MUST NEVER be reached!
    model.push_script(
        "exhaust-retries-prompt",
        Ok(ok_text_events("must never exceed 3 retries")),
    );

    // Zero backoff in test mode so there are ZERO slow sleeps.
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(0);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Retry Swarm",
                "swarm_id": "sw-retry",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    // --- (a) 2 transient errors -> success ---
    let add_a = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-retry",
                "name": "worker-recover",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-recover");
    let sid_a = add_a["members"][0]["session_id"]
        .as_str()
        .expect("sid_a")
        .to_owned();

    let resp_a = client
        .call(
            "session.prompt",
            json!({
                "session_id": sid_a,
                "text": "retry-recover-prompt",
                "wait": true,
            }),
        )
        .await
        .expect("transient errors should recover cleanly");
    assert_eq!(resp_a["summary"]["cancelled"], json!(false));
    assert_eq!(model.count_requests_containing("retry-recover-prompt"), 3);

    // Verify ZERO duplicate `UserMessage` entries in JSONL transcript!
    let opened_a = client
        .call("session.open", json!({ "session_id": sid_a }))
        .await
        .expect("open sid_a");
    let user_msgs_a: Vec<&Value> = opened_a["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"]["type"].as_str() == Some("user_message"))
        .collect();
    assert_eq!(
        user_msgs_a.len(),
        1,
        "transient retries must NEVER duplicate UserMessage in JSONL: {user_msgs_a:?}"
    );

    // Verify ZERO `[daemon fault alert]` for `worker-recover`.
    let tail_after_a = client
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-retry", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    assert!(
        !tail_after_a["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["body"].as_str().is_some_and(
                |b| b.contains("[daemon fault alert]") && b.contains("worker-recover")
            )),
        "recovered turn must NOT emit [daemon fault alert]"
    );

    // --- (b) Non-transient HTTP 400 fails immediately on attempt 1 (zero retries) ---
    let add_b = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-retry",
                "name": "worker-400",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-400");
    let sid_b = add_b["members"][0]["session_id"]
        .as_str()
        .expect("sid_b")
        .to_owned();

    let err_b = client
        .call(
            "session.prompt",
            json!({
                "session_id": sid_b,
                "text": "non-transient-400-prompt",
                "wait": true,
            }),
        )
        .await
        .expect_err("HTTP 400 must fail immediately");
    assert!(
        err_b.to_string().contains("HTTP 400"),
        "unexpected err: {err_b}"
    );
    assert_eq!(
        model.count_requests_containing("non-transient-400-prompt"),
        1,
        "non-transient HTTP 400 must execute exactly 1 attempt (0 retries)"
    );

    // --- (c) 4 consecutive transient errors exhaust retries and emit [daemon fault alert] ---
    let add_c = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-retry",
                "name": "worker-exhaust",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-exhaust");
    let sid_c = add_c["members"][0]["session_id"]
        .as_str()
        .expect("sid_c")
        .to_owned();

    let err_c = client
        .call(
            "session.prompt",
            json!({
                "session_id": sid_c,
                "text": "exhaust-retries-prompt",
                "wait": true,
            }),
        )
        .await
        .expect_err("4 consecutive transient errors must exhaust retries");
    assert!(
        err_c.to_string().contains("504") || err_c.to_string().contains("DEADLINE_EXCEEDED"),
        "unexpected final err: {err_c}"
    );
    assert_eq!(
        model.count_requests_containing("exhaust-retries-prompt"),
        4,
        "expected exactly 4 attempts (1 initial + 3 retries)"
    );

    // Still ZERO duplicate UserMessage entries even on exhaustion.
    let opened_c = client
        .call("session.open", json!({ "session_id": sid_c }))
        .await
        .expect("open sid_c");
    let user_msgs_c: Vec<&Value> = opened_c["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"]["type"].as_str() == Some("user_message"))
        .collect();
    assert_eq!(user_msgs_c.len(), 1);

    // Exhausted retries MUST emit `[daemon fault alert]`.
    let tail_c = client
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-retry", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    assert!(
        tail_c["messages"].as_array().unwrap().iter().any(|m| {
            m["body"].as_str().is_some_and(|b| {
                b.contains("[daemon fault alert]")
                    && b.contains("@coordinator")
                    && b.contains("worker-exhaust")
            })
        }),
        "exhausted retries must emit [daemon fault alert]: {:?}",
        tail_c["messages"]
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn transient_retry_backoff_aborts_immediately_on_session_cancel() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModelClient::new(None));
    model.push_script(
        "cancel-during-backoff",
        Err(CoreError::Model(
            "Gemini API server error (HTTP 503): UNAVAILABLE".to_owned(),
        )),
    );
    model.push_script(
        "cancel-during-backoff",
        Ok(ok_text_events("should never run after cancel")),
    );

    // Configure a long 10s base backoff so we prove `session.cancel` interrupts immediately.
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(10_000);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "Cancel Backoff Test",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().expect("sid").to_owned();

    let prompt_client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect prompt client");
    let sid_for_prompt = sid.clone();
    let prompt_task = tokio::spawn(async move {
        prompt_client
            .call(
                "session.prompt",
                json!({
                    "session_id": sid_for_prompt,
                    "text": "cancel-during-backoff",
                    "wait": true,
                }),
            )
            .await
    });

    // Wait for attempt 1 to fail and enter the 10s retry backoff.
    wait_for_condition(Duration::from_secs(5), || {
        let m = model.clone();
        async move { m.count_requests_containing("cancel-during-backoff") == 1 }
    })
    .await;

    let cancel_started = Instant::now();
    client
        .call(
            "session.cancel",
            json!({ "session_id": sid, "reason": "user aborted during backoff" }),
        )
        .await
        .expect("session.cancel");

    let prompt_res = tokio::time::timeout(Duration::from_secs(2), prompt_task)
        .await
        .expect("prompt must abort immediately without waiting 10s backoff")
        .expect("join")
        .expect("cancelled turn returns ok summary");
    assert!(
        cancel_started.elapsed() < Duration::from_secs(2),
        "cancel took too long: {:?}",
        cancel_started.elapsed()
    );
    assert_eq!(prompt_res["summary"]["cancelled"], json!(true));
    assert_eq!(model.count_requests_containing("cancel-during-backoff"), 1);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn transient_retry_backoff_aborts_immediately_on_daemon_drain_without_fault_alert() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModelClient::new(None));
    model.push_script(
        "drain-during-backoff",
        Err(CoreError::Model(
            "Gemini API server error (HTTP 503): UNAVAILABLE".to_owned(),
        )),
    );
    model.push_script(
        "drain-during-backoff",
        Ok(ok_text_events("should never run after daemon.drain")),
    );

    // Long 10s base backoff proves `daemon.drain` wakes `drain_notify` and aborts backoff
    // immediately instead of sleeping or timing out.
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(10_000);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "Drain Backoff Swarm",
                "swarm_id": "sw-drain-backoff",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord sid")
        .to_owned();

    // Settle coordinator to `Waiting` first so we can verify `daemon.drain` does NOT mutate
    // coordinator back to `Working` via a spurious fault alert.
    client
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "coord settle", "wait": true }),
        )
        .await
        .expect("coord prompt");

    // Register `turn_completed_notify` eagerly with `.enable()` BEFORE spawning worker so the
    // notification from attempt 1 failing into backoff can never be missed.
    let attempt1_done = model.turn_completed_notify.notified();
    tokio::pin!(attempt1_done);
    attempt1_done.as_mut().enable();

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-drain-backoff",
                "name": "worker-backoff",
                "workspace_mode": "inherit",
                "brief": "drain-during-backoff",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    tokio::time::timeout(Duration::from_secs(5), attempt1_done)
        .await
        .expect("worker attempt 1 completed and entered retry backoff");
    assert_eq!(model.count_requests_containing("drain-during-backoff"), 1);

    let drain_started = Instant::now();
    let drain_resp = tokio::time::timeout(
        Duration::from_secs(2),
        client.call("daemon.drain", json!({ "timeout_ms": 5_000 })),
    )
    .await
    .expect("daemon.drain must abort transient retry backoff immediately without waiting 10s")
    .expect("daemon.drain ok");
    assert!(
        drain_started.elapsed() < Duration::from_secs(2),
        "daemon.drain took too long: {:?}",
        drain_started.elapsed()
    );
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(drain_resp["active_turns"], json!(0));
    assert_eq!(model.count_requests_containing("drain-during-backoff"), 1);

    // Must NOT post a spurious `[daemon fault alert]` on the board during graceful drain!
    let tail = client
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-drain-backoff", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    let msgs = tail["messages"].as_array().expect("messages");
    assert!(
        !msgs.iter().any(|m| {
            m["body"]
                .as_str()
                .is_some_and(|b| b.contains("[daemon fault alert]"))
        }),
        "daemon.drain interrupting transient backoff must NOT post spurious [daemon fault alert]: {msgs:?}"
    );

    // Coordinator must stay `Waiting` and `drain_revive.json` must have NO spurious SwarmMention.
    let status = client
        .call("swarm.status", json!({ "swarm_id": "sw-drain-backoff" }))
        .await
        .expect("swarm.status");
    assert_eq!(member_state(&status, "coordinator"), MemberState::Waiting);
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    if revive_path.exists() {
        let manifest: DrainReviveManifest =
            serde_json::from_str(&std::fs::read_to_string(&revive_path).expect("read revive"))
                .expect("parse revive");
        assert!(
            !manifest.entries.iter().any(|e| {
                e.session_id.as_str() == coord_sid
                    && e.pending_work
                        .iter()
                        .any(|w| matches!(w, DrainReviveWork::SwarmMention { .. }))
            }),
            "drain_revive.json must not contain spurious coordinator SwarmMention: {:?}",
            manifest.entries
        );
    }

    running.shutdown().await.expect("shutdown");
}

// =============================================================================
// 3. First-Class `swarm.archive` & Hide Background `self-reflect:` Sessions
// =============================================================================

#[tokio::test]
async fn swarm_archive_persists_across_restart_hides_from_lists_stops_stalls_and_guards_working() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Gate `worker-busy` in-flight so we can prove `swarm.archive` rejects without `force: true`.
    let model = Arc::new(ScriptedModelClient::new(Some("busy-archive-check")));
    model.push_script(
        "busy-archive-check",
        Ok(ok_text_events("worker-busy finished")),
    );
    let clock = Arc::new(ManualClock::new(10_000));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_clock(clock.clone())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(0);
    let running = DaemonServer::bind(cfg).await.expect("bind 1").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect 1");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "Archivable Swarm",
                "swarm_id": "sw-arch-e2e",
                "base_repo_path": repo.path().to_string_lossy(),
                "stall_timeout_ms": 50,
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord sid")
        .to_owned();

    // Create a second active swarm to confirm filtering is per-swarm.
    client
        .call(
            "swarm.create",
            json!({
                "title": "Active Swarm",
                "swarm_id": "sw-active-e2e",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create active");

    // Finish coordinator's initial state so coordinator is `Waiting`, then start `worker-busy`.
    client
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "coord ready", "wait": true }),
        )
        .await
        .expect("coord prompt");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-arch-e2e",
                "name": "worker-busy",
                "workspace_mode": "inherit",
                "brief": "busy-archive-check",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add worker-busy");

    tokio::time::timeout(Duration::from_secs(5), model.entered_notify.notified())
        .await
        .expect("worker-busy entered turn");

    // Archiving while `worker-busy` is `Working` MUST fail closed without `force: true`!
    let err = client
        .call("swarm.archive", json!({ "swarm_id": "sw-arch-e2e" }))
        .await
        .expect_err("archiving while worker is Working without force must fail");
    match err {
        RpcClientError::Rpc { code, message, .. } => {
            assert_eq!(code, epsilon_daemon::error_codes::INVALID_STATE);
            assert!(message.contains("worker-busy"), "unexpected msg: {message}");
        }
        other => panic!("expected Rpc error, got {other:?}"),
    }

    // Release `worker-busy` and wait until its `[daemon completion notice]` has woken `coordinator`
    // and both members have fully settled back to `Waiting`.
    model.release_notify.notify_one();
    wait_for_condition(Duration::from_secs(10), || {
        let c = RpcClient::connect_unix(running.socket_path());
        let m = model.clone();
        async move {
            if m.count_requests_containing("[daemon completion notice]") < 1 {
                return false;
            }
            let cli = c.await.expect("connect");
            let st = cli
                .call("swarm.status", json!({ "swarm_id": "sw-arch-e2e" }))
                .await
                .expect("status");
            member_state(&st, "worker-busy") == MemberState::Waiting
                && member_state(&st, "coordinator") == MemberState::Waiting
        }
    })
    .await;

    // Now `swarm.archive` succeeds cleanly without touching repo files (`PR-09`).
    let arch_resp = client
        .call("swarm.archive", json!({ "swarm_id": "sw-arch-e2e" }))
        .await
        .expect("swarm.archive");
    assert_eq!(arch_resp["archived"], json!(true));
    assert!(arch_resp["archived_at_ms"].as_u64().is_some());
    assert!(
        repo.path().exists(),
        "PR-09: archive must never delete repo"
    );

    // Default `swarm.list` hides archived swarm; `include_archived: true` shows it.
    let list_default = client
        .call("swarm.list", json!({}))
        .await
        .expect("swarm.list default");
    let default_ids: Vec<&str> = list_default["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert_eq!(default_ids, vec!["sw-active-e2e"]);

    let list_all = client
        .call("swarm.list", json!({ "include_archived": true }))
        .await
        .expect("swarm.list include_archived");
    let all_ids: Vec<&str> = list_all["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert_eq!(all_ids, vec!["sw-active-e2e", "sw-arch-e2e"]);

    // `mesh.gateway.snapshot` hides archived swarms by default!
    let gw_snap = client
        .call("mesh.gateway.snapshot", json!({ "refresh_remote": false }))
        .await
        .expect("mesh.gateway.snapshot");
    let gw_swarm_ids: Vec<&str> = gw_snap["nodes"][0]["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert_eq!(gw_swarm_ids, vec!["sw-active-e2e"]);

    // Stall timer MUST be stopped for archived swarm (advance deterministic ManualClock past
    // `stall_timeout_ms` and tick scheduler without any wall-clock sleep).
    clock.advance(500);
    let triggers = running.state().tick_scheduler().await;
    assert!(
        triggers.is_empty(),
        "archived swarm must NEVER fire stall triggers: {triggers:?}"
    );

    // Restart daemon and verify archived state persists durably across restart!
    running.shutdown().await.expect("shutdown");

    let cfg2 = DaemonConfig::for_home_dir(home.path())
        .with_clock(clock.clone())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(0);
    let running2 = DaemonServer::bind(cfg2).await.expect("bind 2").spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect 2");

    let list_default_2 = client2
        .call("swarm.list", json!({}))
        .await
        .expect("swarm.list after restart");
    let default_ids_2: Vec<&str> = list_default_2["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert_eq!(default_ids_2, vec!["sw-active-e2e"]);

    let list_all_2 = client2
        .call("swarm.list", json!({ "include_archived": true }))
        .await
        .expect("swarm.list include_archived after restart");
    let arch_after_restart = list_all_2["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["swarm_id"].as_str() == Some("sw-arch-e2e"))
        .expect("archived swarm persisted across restart");
    assert_eq!(arch_after_restart["archived"], json!(true));

    // Unarchive restores swarm cleanly to default `swarm.list` and `mesh.gateway.snapshot`!
    let unarch_resp = client2
        .call(
            "swarm.archive",
            json!({ "swarm_id": "sw-arch-e2e", "unarchive": true }),
        )
        .await
        .expect("swarm.archive unarchive");
    assert_eq!(unarch_resp["archived"], json!(false));
    assert!(unarch_resp["archived_at_ms"].is_null());

    let list_restored = client2
        .call("swarm.list", json!({}))
        .await
        .expect("swarm.list restored");
    let restored_ids: Vec<&str> = list_restored["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert_eq!(restored_ids, vec!["sw-active-e2e", "sw-arch-e2e"]);

    running2.shutdown().await.expect("shutdown 2");
}

fn write_persisted_session_jsonl(
    sessions_dir: &Path,
    project_key: &str,
    workspace_path: &str,
    session_id: &str,
    title: Option<&str>,
    is_reflector: bool,
) {
    let proj_dir = sessions_dir.join(project_key);
    std::fs::create_dir_all(&proj_dir).expect("mkdir proj_dir");
    let mut tree = SessionTree::new();
    let root_id = EntryId::from(format!("ent-root-{session_id}"));
    tree.append(SessionEntry {
        id: root_id.clone(),
        parent_id: None,
        ts_ms: 1_000,
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id: SessionId::from(session_id),
            project_key: project_key.to_owned(),
            workspace_path: workspace_path.to_owned(),
            title: title.map(str::to_owned),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1_000,
            head_id: Some(root_id),
            swarm_id: None,
            agent_name: None,
            is_reflector,
            direnv_mode: None,
        }),
        idempotency_key: None,
    })
    .expect("append meta");
    let path = proj_dir.join(format!("{session_id}.jsonl"));
    std::fs::write(&path, tree.to_jsonl().expect("jsonl")).expect("write jsonl");
}

#[tokio::test]
async fn background_reflector_and_legacy_self_reflect_sessions_hidden_by_default_but_accessible() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());
    let ws = repo.path().to_string_lossy().into_owned();
    let sessions_dir = home.path().join("sessions");

    // Persist 3 different background reflection / system audit session shapes on disk:
    // 1. Modern reflector with `is_reflector: true`
    write_persisted_session_jsonl(
        &sessions_dir,
        "proj-hygiene",
        &ws,
        "sess-modern-refl",
        Some("audit run"),
        true,
    );
    // 2. Session with `refl_` ID prefix (even if `is_reflector: false`)
    write_persisted_session_jsonl(
        &sessions_dir,
        "proj-hygiene",
        &ws,
        "refl_sess_abc123",
        Some("reflection job"),
        false,
    );
    // 3. Legacy pre-Wave-2 session with title starting with `"self-reflect:"` and `is_reflector: false`
    write_persisted_session_jsonl(
        &sessions_dir,
        "proj-hygiene",
        &ws,
        "sess-legacy-self-reflect",
        Some("self-reflect: post-session audit of sess-42"),
        false,
    );

    let model = Arc::new(ScriptedModelClient::new(None));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_transient_retry_base_backoff_ms(0);
    let running = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // Create 1 regular user session.
    let normal = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws,
                "title": "Normal Feature Session",
            }),
        )
        .await
        .expect("session.create normal");
    let normal_sid = normal["session_id"]
        .as_str()
        .expect("normal sid")
        .to_owned();

    // Default `session.list` hides all 3 background reflection sessions!
    let default_list = client
        .call("session.list", json!({}))
        .await
        .expect("session.list default");
    let default_sids: Vec<&str> = default_list["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["session_id"].as_str())
        .collect();
    assert_eq!(default_sids, vec![normal_sid.as_str()]);

    // `mesh.gateway.snapshot` hides all 3 background reflection sessions!
    let gw_snap = client
        .call("mesh.gateway.snapshot", json!({ "refresh_remote": false }))
        .await
        .expect("mesh.gateway.snapshot");
    let gw_sids: Vec<&str> = gw_snap["nodes"][0]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["session_id"].as_str())
        .collect();
    assert_eq!(gw_sids, vec![normal_sid.as_str()]);

    // `session.list({ include_system: true })` returns ALL 4 sessions!
    let full_list = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list include_system");
    let mut full_sids: Vec<&str> = full_list["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["session_id"].as_str())
        .collect();
    full_sids.sort_unstable();
    let mut expected_all = vec![
        normal_sid.as_str(),
        "refl_sess_abc123",
        "sess-legacy-self-reflect",
        "sess-modern-refl",
    ];
    expected_all.sort_unstable();
    assert_eq!(full_sids, expected_all);

    // Every hidden session remains directly readable via `session.open` and `session.tree`!
    for hidden_sid in [
        "sess-modern-refl",
        "refl_sess_abc123",
        "sess-legacy-self-reflect",
    ] {
        let opened = client
            .call("session.open", json!({ "session_id": hidden_sid }))
            .await
            .expect("session.open hidden reflector");
        assert_eq!(opened["session"]["session_id"], json!(hidden_sid));
        let tree = client
            .call("session.tree", json!({ "session_id": hidden_sid }))
            .await
            .expect("session.tree hidden reflector");
        assert_eq!(tree["session_id"], json!(hidden_sid));
    }

    running.shutdown().await.expect("shutdown");
}
