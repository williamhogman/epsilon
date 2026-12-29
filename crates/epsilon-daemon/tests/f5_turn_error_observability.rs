//! Deterministic zero-sleep integration tests for F5 turn-error observability:
//! preserving unrecoverable `DaemonEvent::TurnError` and P0.4 `[daemon fault alert]`
//! delivery when an overlapping control turn (`PromptMode::Steer`) runs after a failing
//! primary turn and succeeds.
//!
//! Zero live API calls (`[D8]`); zero `tokio::time::sleep` calls; 100% deterministic `Notify`
//! barriers and generic fixtures (`[D59]`).

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelMessageRole, ModelRequest,
    ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{DaemonEvent, EventScope, SessionId, SessionState, TokenUsage};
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

type ScriptedEvents = Vec<CoreResult<ModelStreamEvent>>;
type ScriptQueue = VecDeque<CoreResult<ScriptedEvents>>;

struct GateHandle {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    triggered: Mutex<bool>,
}

impl GateHandle {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            triggered: Mutex::new(false),
        })
    }
}

/// Deterministic barrier-gated model client matching scripts against the latest user turn text.
struct BarrierModelClient {
    gates: Mutex<BTreeMap<String, Arc<GateHandle>>>,
    scripts: Mutex<Vec<(String, ScriptQueue)>>,
    recorded: Mutex<Vec<ModelRequest>>,
}

impl BarrierModelClient {
    fn new() -> Self {
        Self {
            gates: Mutex::new(BTreeMap::new()),
            scripts: Mutex::new(Vec::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn add_gate(&self, needle: &str) -> Arc<GateHandle> {
        let handle = GateHandle::new();
        self.gates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(needle.to_owned(), Arc::clone(&handle));
        handle
    }

    fn push_script(&self, needle: &str, response: CoreResult<ScriptedEvents>) {
        let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, queue)) = guard.iter_mut().find(|(k, _)| k == needle) {
            queue.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((needle.to_owned(), q));
        }
    }

    fn last_user_text(req: &ModelRequest) -> String {
        for msg in req.contents.iter().rev() {
            if msg.role == ModelMessageRole::User {
                let mut out = String::new();
                for part in &msg.parts {
                    if let epsilon_core::ModelPart::Text { text, .. } = part {
                        out.push_str(text);
                        out.push('\n');
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
        String::new()
    }
}

#[async_trait]
impl ModelClient for BarrierModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let latest = Self::last_user_text(&req);
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);

        let gate_to_wait = {
            let gates = self.gates.lock().unwrap_or_else(|p| p.into_inner());
            let mut chosen = None;
            for (needle, handle) in gates.iter() {
                if latest.contains(needle.as_str()) {
                    let mut triggered = handle.triggered.lock().unwrap_or_else(|p| p.into_inner());
                    if !*triggered {
                        *triggered = true;
                        chosen = Some(Arc::clone(handle));
                        break;
                    }
                }
            }
            chosen
        };

        if let Some(gate) = gate_to_wait {
            let released = gate.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            gate.entered.notify_waiters();
            released.await;
        }

        let scripted = {
            let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, q) in guard.iter_mut() {
                if latest.contains(needle.as_str())
                    && let Some(item) = q.pop_front()
                {
                    found = Some(item);
                    break;
                }
            }
            found
        };

        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("default-ok")))),
        }
    }
}

fn replay_turn_errors(state: &epsilon_daemon::DaemonState, sid: &str) -> Vec<String> {
    let sub = state.subscribe_events(EventScope::Session(SessionId::from(sid)), Some(0));
    sub.replay_events
        .iter()
        .filter_map(|env| match &env.event {
            DaemonEvent::TurnError {
                session_id,
                message,
            } if session_id.as_str() == sid => Some(message.clone()),
            _ => None,
        })
        .collect()
}

fn replay_idle_events(state: &epsilon_daemon::DaemonState, sid: &str) -> usize {
    let sub = state.subscribe_events(EventScope::Session(SessionId::from(sid)), Some(0));
    sub.replay_events
        .iter()
        .filter(|env| {
            matches!(
                &env.event,
                DaemonEvent::SessionStateChanged {
                    session_id,
                    state: SessionState::Idle,
                } if session_id.as_str() == sid
            )
        })
        .count()
}

fn replay_retry_events(state: &epsilon_daemon::DaemonState, sid: &str) -> usize {
    let sub = state.subscribe_events(EventScope::Session(SessionId::from(sid)), Some(0));
    sub.replay_events
        .iter()
        .filter(|env| {
            matches!(
                &env.event,
                DaemonEvent::TurnRetryScheduled { session_id, .. } if session_id.as_str() == sid
            )
        })
        .count()
}

async fn board_fault_alerts(client: &RpcClient, swarm_id: &str) -> Vec<Value> {
    let tail = client
        .call(
            "board.tail",
            json!({ "swarm_id": swarm_id, "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    tail["messages"]
        .as_array()
        .expect("messages array")
        .iter()
        .filter(|m| {
            m["body"]
                .as_str()
                .is_some_and(|b| b.contains("[daemon fault alert]"))
        })
        .cloned()
        .collect()
}

/// Primary 1: Swarm worker (`swarm.add` with `start: false`) receives `session.prompt` A
/// (`wait: true`), held in-flight; overlapping Steer B (`mode: steer`, `wait: false`) is accepted;
/// Turn A fails permanently with HTTP 400 and Steer B succeeds.
///
/// Invariant: strictly 1 `DaemonEvent::TurnError` for A AND strictly 1 sanitized
/// `[daemon fault alert]` to `@coordinator` on durable Board MUST persist BEFORE waiter A returns.
#[tokio::test]
async fn primary_1_swarm_worker_turn_a_permanent_400_overlapping_steer_b_ok() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    let gate_a = model.add_gate("primary-turn-a");
    model.push_script(
        "primary-turn-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): permanent-turn-a-fault mentioning @all".to_owned(),
        )),
    );
    model.push_script("overlapping-steer-b", Ok(ok_text_events("steer-b-ok")));
    model.push_script("daemon fault alert", Ok(ok_text_events("coord-ack")));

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
                "title": "F5 Primary 1",
                "swarm_id": "f5-primary-1",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "f5-primary-1",
                "name": "checker",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add --no-start");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    let entered_a = gate_a.entered.notified();
    tokio::pin!(entered_a);
    entered_a.as_mut().enable();

    let sock = running.socket_path().to_path_buf();
    let sid_a = worker_sid.clone();
    let waiter_a = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect A");
        c.call(
            "session.prompt",
            json!({
                "session_id": sid_a,
                "text": "primary-turn-a",
                "wait": true,
            }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), entered_a)
        .await
        .expect("Turn A entered gated stream_turn");

    // Overlapping Steer B while Turn A is strictly in-flight.
    let steer_ack = client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "overlapping-steer-b",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("steer B accepted");
    assert_eq!(steer_ack["accepted"], json!(true));
    assert_eq!(steer_ack["was_running"], json!(true));

    // Release Turn A -> fails with HTTP 400 -> overlapping Steer B runs and succeeds.
    gate_a.release.notify_waiters();

    let _res_a = tokio::time::timeout(Duration::from_secs(10), waiter_a)
        .await
        .expect("waiter A completed")
        .expect("waiter A join");

    // IMMEDIATELY upon waiter A returning (zero sleep): BOTH TurnError and board fault alert MUST exist!
    let turn_errors = replay_turn_errors(&state, &worker_sid);
    assert_eq!(
        turn_errors.len(),
        1,
        "expected exactly 1 TurnError for Turn A before waiter returns, got: {turn_errors:?}"
    );
    assert!(
        turn_errors[0].contains("permanent-turn-a-fault"),
        "TurnError must preserve A's error, got: {}",
        turn_errors[0]
    );

    // Check SessionStateChanged { Idle }: 1 from A's error transition + 1 from B's clean finish,
    // NEVER a bogus 3rd duplicate Idle emitted by driver.rs after flush_session_events!
    let idle_count = replay_idle_events(&state, &worker_sid);
    assert_eq!(
        idle_count, 2,
        "expected exactly 2 Idle transitions (A error + B finish, no bogus duplicate), got: {idle_count}"
    );

    let alerts = board_fault_alerts(&client, "f5-primary-1").await;
    assert_eq!(
        alerts.len(),
        1,
        "expected exactly 1 [daemon fault alert] before waiter A returns, got: {alerts:?}"
    );
    let body = alerts[0]["body"].as_str().expect("alert body");
    assert_eq!(alerts[0]["from"].as_str(), Some("checker"));
    assert!(
        body.contains("@coordinator"),
        "alert must target @coordinator: {body}"
    );
    assert!(
        body.contains(&worker_sid),
        "alert must include worker session_id: {body}"
    );
    assert!(
        body.contains("permanent-turn-a-fault"),
        "alert must include Turn A's error summary: {body}"
    );
    assert!(
        !body.contains("@all"),
        "stray @mentions in Turn A error must be sanitized: {body}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Primary 2: `user_agent.prompt` A (`wait: true`) permanent HTTP 400 + overlapping
/// `user_agent.prompt` B (`mode: steer`, `wait: false`) succeeds.
///
/// Invariant: strictly 1 `DaemonEvent::TurnError` for A persisted BEFORE waiter A returns, and
/// 0 swarm `[daemon fault alert]` posts.
#[tokio::test]
async fn primary_2_user_agent_prompt_a_permanent_error_overlapping_steer_b_ok() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    let gate_a = model.add_gate("ua-primary-a");
    model.push_script(
        "ua-primary-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): ua-permanent-fault".to_owned(),
        )),
    );
    model.push_script("ua-steer-b", Ok(ok_text_events("ua-steer-b-ok")));

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // Create an unrelated swarm to confirm user-agent errors never leak onto swarm boards.
    client
        .call(
            "swarm.create",
            json!({
                "title": "Unrelated Swarm",
                "swarm_id": "unrelated-swarm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let init_resp = client
        .call("user_agent.init", json!({ "server_id": "local-test" }))
        .await
        .expect("user_agent.init");
    let ua_sid = init_resp["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();

    let entered_a = gate_a.entered.notified();
    tokio::pin!(entered_a);
    entered_a.as_mut().enable();

    let sock = running.socket_path().to_path_buf();
    let waiter_a = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect UA A");
        c.call(
            "user_agent.prompt",
            json!({
                "prompt": "ua-primary-a",
                "wait": true,
            }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), entered_a)
        .await
        .expect("UA Turn A entered gated stream_turn");

    let steer_ack = client
        .call(
            "user_agent.prompt",
            json!({
                "prompt": "ua-steer-b",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("UA steer B accepted");
    assert_eq!(steer_ack["accepted"], json!(true));
    assert_eq!(steer_ack["was_running"], json!(true));

    gate_a.release.notify_waiters();

    let _res_a = tokio::time::timeout(Duration::from_secs(10), waiter_a)
        .await
        .expect("UA waiter A completed")
        .expect("UA waiter A join");

    let turn_errors = replay_turn_errors(&state, &ua_sid);
    assert_eq!(
        turn_errors.len(),
        1,
        "expected exactly 1 TurnError for user_agent Turn A before waiter returns, got: {turn_errors:?}"
    );
    assert!(
        turn_errors[0].contains("ua-permanent-fault"),
        "TurnError must preserve UA Turn A's error, got: {}",
        turn_errors[0]
    );

    let alerts = board_fault_alerts(&client, "unrelated-swarm").await;
    assert_eq!(
        alerts.len(),
        0,
        "non-swarm user_agent TurnError must emit 0 swarm board alerts: {alerts:?}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Control 1: Single failing Turn A (no steer) still emits strictly 1 `TurnError` and
/// strictly 1 `[daemon fault alert]` (never duplicated!).
#[tokio::test]
async fn control_1_a_only_permanent_failure_emits_single_event_and_single_alert() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    model.push_script(
        "single-fail-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): single-turn-fault".to_owned(),
        )),
    );
    model.push_script("daemon fault alert", Ok(ok_text_events("coord-ack")));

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
                "title": "F5 Control 1",
                "swarm_id": "f5-ctrl-1",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "f5-ctrl-1",
                "name": "checker",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    let res = client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "single-fail-a",
                "wait": true,
            }),
        )
        .await;
    assert!(res.is_err(), "single failing turn must return RPC error");

    let turn_errors = replay_turn_errors(&state, &worker_sid);
    assert_eq!(
        turn_errors.len(),
        1,
        "A-only failure must emit strictly 1 TurnError, got: {turn_errors:?}"
    );
    assert!(turn_errors[0].contains("single-turn-fault"));
    assert_eq!(
        replay_idle_events(&state, &worker_sid),
        1,
        "A-only failure must emit strictly 1 Idle transition"
    );

    let alerts = board_fault_alerts(&client, "f5-ctrl-1").await;
    assert_eq!(
        alerts.len(),
        1,
        "A-only failure must emit strictly 1 [daemon fault alert], got: {alerts:?}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Control 2: Role exclusions & no recursive alerts:
/// - Coordinator permanent failure + overlapping steer -> 1 `TurnError`, 0 `[daemon fault alert]`.
/// - Reflector session (`is_reflector: true`) bound to a swarm worker name -> 1 `TurnError`,
///   0 `[daemon fault alert]`.
#[tokio::test]
async fn control_2_role_exclusions_coordinator_and_reflector_no_recursive_alerts() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    let gate_coord = model.add_gate("coord-fail-a");
    model.push_script(
        "coord-fail-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): coord-permanent-fault".to_owned(),
        )),
    );
    model.push_script("coord-steer-b", Ok(ok_text_events("coord-steer-ok")));

    let gate_refl = model.add_gate("refl-fail-a");
    model.push_script(
        "refl-fail-a",
        Err(CoreError::Model(
            "Gemini API error (HTTP 400): reflector-permanent-fault".to_owned(),
        )),
    );
    model.push_script("refl-steer-b", Ok(ok_text_events("refl-steer-ok")));

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "F5 Control 2",
                "swarm_id": "f5-ctrl-2",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord sid")
        .to_owned();

    // Add a real swarm worker so `resolve_worker_parent_target("worker-refl")` would resolve to
    // `@coordinator` if the reflector exclusion guard were absent.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "f5-ctrl-2",
                "name": "worker-refl",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add worker-refl");

    // Part A: Coordinator fails Turn A + overlapping Steer B succeeds -> TurnError emitted, 0 alerts.
    let entered_coord = gate_coord.entered.notified();
    tokio::pin!(entered_coord);
    entered_coord.as_mut().enable();

    let sock = running.socket_path().to_path_buf();
    let c_sid = coord_sid.clone();
    let coord_waiter = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect coord");
        c.call(
            "session.prompt",
            json!({ "session_id": c_sid, "text": "coord-fail-a", "wait": true }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), entered_coord)
        .await
        .expect("coord Turn A entered");

    let coord_steer = client
        .call(
            "session.prompt",
            json!({
                "session_id": coord_sid,
                "text": "coord-steer-b",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("coord steer accepted");
    assert_eq!(coord_steer["was_running"], json!(true));

    gate_coord.release.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(10), coord_waiter)
        .await
        .expect("coord waiter completed")
        .expect("coord join");

    let coord_errs = replay_turn_errors(&state, &coord_sid);
    assert_eq!(
        coord_errs.len(),
        1,
        "coordinator must emit 1 TurnError: {coord_errs:?}"
    );
    assert!(coord_errs[0].contains("coord-permanent-fault"));
    assert_eq!(
        board_fault_alerts(&client, "f5-ctrl-2").await.len(),
        0,
        "coordinator must NEVER post a swarm [daemon fault alert]"
    );

    // Part B: Reflector session attached to swarm_id + worker-refl name -> TurnError emitted, 0 alerts.
    let refl_created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "self-reflect: audit",
                "swarm_id": "f5-ctrl-2",
                "agent_name": "worker-refl",
                "is_reflector": true,
            }),
        )
        .await
        .expect("session.create reflector");
    let refl_sid = refl_created["session_id"]
        .as_str()
        .expect("refl_sid")
        .to_owned();

    let entered_refl = gate_refl.entered.notified();
    tokio::pin!(entered_refl);
    entered_refl.as_mut().enable();

    let sock2 = running.socket_path().to_path_buf();
    let r_sid = refl_sid.clone();
    let refl_waiter = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2).await.expect("connect refl");
        c.call(
            "session.prompt",
            json!({ "session_id": r_sid, "text": "refl-fail-a", "wait": true }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), entered_refl)
        .await
        .expect("reflector Turn A entered");

    let refl_steer = client
        .call(
            "session.prompt",
            json!({
                "session_id": refl_sid,
                "text": "refl-steer-b",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("refl steer accepted");
    assert_eq!(refl_steer["was_running"], json!(true));

    gate_refl.release.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(10), refl_waiter)
        .await
        .expect("refl waiter completed")
        .expect("refl join");

    let refl_errs = replay_turn_errors(&state, &refl_sid);
    assert_eq!(
        refl_errs.len(),
        1,
        "reflector must emit 1 TurnError on its session scope: {refl_errs:?}"
    );
    assert!(refl_errs[0].contains("reflector-permanent-fault"));
    assert_eq!(
        board_fault_alerts(&client, "f5-ctrl-2").await.len(),
        0,
        "reflector session must NEVER post a swarm [daemon fault alert]"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Control 3: Transient retry recovery (attempt 1 HTTP 503, attempt 2 succeeds inside
/// `finish_or_retry_transient_turn`) emits 0 `TurnError` and 0 `[daemon fault alert]`.
#[tokio::test]
async fn control_3_transient_retry_recovery_emits_zero_turn_error_and_zero_alert() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    model.push_script(
        "transient-recover",
        Err(CoreError::Model(
            "Gemini API server error (HTTP 503): transient outage".to_owned(),
        )),
    );
    model.push_script(
        "transient-recover",
        Ok(ok_text_events("recovered-on-attempt-2")),
    );

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_transient_retry_base_backoff_ms(0);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "F5 Control 3",
                "swarm_id": "f5-ctrl-3",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "f5-ctrl-3",
                "name": "checker",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker sid")
        .to_owned();

    let resp = client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "transient-recover",
                "wait": true,
            }),
        )
        .await
        .expect("transient retry recovery must succeed");
    assert_eq!(resp["accepted"], json!(true));

    assert!(
        replay_retry_events(&state, &worker_sid) >= 1,
        "expected at least 1 TurnRetryScheduled event"
    );
    assert_eq!(
        replay_turn_errors(&state, &worker_sid).len(),
        0,
        "recovered transient failure must emit 0 TurnError"
    );
    assert_eq!(
        board_fault_alerts(&client, "f5-ctrl-3").await.len(),
        0,
        "recovered transient failure must emit 0 [daemon fault alert]"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Control 4: Ordinary success (single turn ok AND overlapping A-ok -> B-steer-ok)
/// emits 0 `TurnError` and 0 `[daemon fault alert]`.
#[tokio::test]
async fn control_4_ordinary_success_single_and_overlapping_steer_zero_error_zero_alert() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    model.push_script("single-ok", Ok(ok_text_events("single-ok-reply")));
    let gate_a = model.add_gate("overlap-a-ok");
    model.push_script("overlap-a-ok", Ok(ok_text_events("a-ok-reply")));
    model.push_script("overlap-b-ok", Ok(ok_text_events("b-ok-reply")));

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
                "title": "F5 Control 4",
                "swarm_id": "f5-ctrl-4",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "f5-ctrl-4",
                "name": "checker",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker sid")
        .to_owned();

    // Single ok turn.
    client
        .call(
            "session.prompt",
            json!({ "session_id": worker_sid, "text": "single-ok", "wait": true }),
        )
        .await
        .expect("single ok");
    assert_eq!(replay_turn_errors(&state, &worker_sid).len(), 0);
    assert_eq!(board_fault_alerts(&client, "f5-ctrl-4").await.len(), 0);

    // Overlapping A-ok -> B-steer-ok.
    let entered_a = gate_a.entered.notified();
    tokio::pin!(entered_a);
    entered_a.as_mut().enable();

    let sock = running.socket_path().to_path_buf();
    let sid_a = worker_sid.clone();
    let waiter_a = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect A");
        c.call(
            "session.prompt",
            json!({ "session_id": sid_a, "text": "overlap-a-ok", "wait": true }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(10), entered_a)
        .await
        .expect("overlap A entered");

    let steer_ack = client
        .call(
            "session.prompt",
            json!({
                "session_id": worker_sid,
                "text": "overlap-b-ok",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("steer B ok");
    assert_eq!(steer_ack["was_running"], json!(true));

    gate_a.release.notify_waiters();
    tokio::time::timeout(Duration::from_secs(10), waiter_a)
        .await
        .expect("waiter A completed")
        .expect("waiter A join")
        .expect("overlap turn ok");

    assert_eq!(
        replay_turn_errors(&state, &worker_sid).len(),
        0,
        "ordinary success must emit 0 TurnError"
    );
    assert_eq!(
        board_fault_alerts(&client, "f5-ctrl-4").await.len(),
        0,
        "ordinary success must emit 0 [daemon fault alert]"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// Control 5: Drain-aborted retry AND killed worker both suppress `[daemon fault alert]`.
#[tokio::test]
async fn control_5_drain_aborted_and_killed_worker_suppress_fault_alert() {
    // Sub-case A: Drain-aborted transient retry on swarm worker -> 0 [daemon fault alert].
    {
        let home = TempDir::new().expect("home tempdir");
        let repo = TempDir::new().expect("repo tempdir");
        init_git_repo(repo.path());

        let model = Arc::new(BarrierModelClient::new());
        let gate_retry = model.add_gate("drain-transient-turn");
        model.push_script(
            "drain-transient-turn",
            Err(CoreError::Model(
                "Gemini API server error (HTTP 503): service unavailable".to_owned(),
            )),
        );

        let cfg = DaemonConfig::for_home_dir(home.path())
            .with_model(model.clone())
            .with_transient_retry_base_backoff_ms(10_000);
        let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
        let state = running.state();
        let client = RpcClient::connect_unix(running.socket_path())
            .await
            .expect("connect");

        client
            .call(
                "swarm.create",
                json!({
                    "title": "F5 Control 5A",
                    "swarm_id": "f5-ctrl-5a",
                    "base_repo_path": repo.path().to_string_lossy(),
                }),
            )
            .await
            .expect("swarm.create");

        let add_resp = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "f5-ctrl-5a",
                    "name": "checker",
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        let worker_sid = add_resp["members"][0]["session_id"]
            .as_str()
            .expect("worker sid")
            .to_owned();

        let mut sub = state.subscribe_events(
            EventScope::Session(SessionId::from(worker_sid.as_str())),
            None,
        );

        let entered = gate_retry.entered.notified();
        tokio::pin!(entered);
        entered.as_mut().enable();

        client
            .call(
                "session.prompt",
                json!({
                    "session_id": worker_sid,
                    "text": "drain-transient-turn",
                    "wait": false,
                }),
            )
            .await
            .expect("prompt accepted");

        tokio::time::timeout(Duration::from_secs(10), entered)
            .await
            .expect("attempt 1 entered");
        gate_retry.release.notify_waiters();

        // Wait deterministically for TurnRetryScheduled (proving driver is inside retry backoff).
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let env = sub.rx.recv().await.expect("event channel open");
                if matches!(env.event, DaemonEvent::TurnRetryScheduled { .. }) {
                    break;
                }
            }
        })
        .await
        .expect("TurnRetryScheduled observed");

        // Trigger daemon.drain while in retry backoff -> aborts retry cleanly with 0 alerts!
        let drain_resp = client
            .call("daemon.drain", json!({ "timeout_ms": 10_000 }))
            .await
            .expect("daemon.drain");
        assert_eq!(drain_resp["drained"], json!(true));
        assert_eq!(
            board_fault_alerts(&client, "f5-ctrl-5a").await.len(),
            0,
            "drain-aborted retry must emit 0 [daemon fault alert]"
        );

        drop(client);
        running.shutdown().await.expect("shutdown 5A");
    }

    // Sub-case B: Worker killed mid-overlap (Turn A permanently failed, Steer B gated in-flight
    // when `swarm.kill(force: true)` fires) -> 0 [daemon fault alert].
    {
        let home = TempDir::new().expect("home tempdir");
        let repo = TempDir::new().expect("repo tempdir");
        init_git_repo(repo.path());

        let model = Arc::new(BarrierModelClient::new());
        let gate_a = model.add_gate("kill-turn-a");
        let gate_b = model.add_gate("kill-steer-b");
        model.push_script(
            "kill-turn-a",
            Err(CoreError::Model(
                "Gemini API error (HTTP 400): failed-before-kill".to_owned(),
            )),
        );
        model.push_script("kill-steer-b", Ok(ok_text_events("should-cancel-on-kill")));

        let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
        let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
        let client = RpcClient::connect_unix(running.socket_path())
            .await
            .expect("connect");

        client
            .call(
                "swarm.create",
                json!({
                    "title": "F5 Control 5B",
                    "swarm_id": "f5-ctrl-5b",
                    "base_repo_path": repo.path().to_string_lossy(),
                }),
            )
            .await
            .expect("swarm.create");

        let add_resp = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "f5-ctrl-5b",
                    "name": "checker",
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        let worker_sid = add_resp["members"][0]["session_id"]
            .as_str()
            .expect("worker sid")
            .to_owned();

        let entered_a = gate_a.entered.notified();
        tokio::pin!(entered_a);
        entered_a.as_mut().enable();

        let entered_b = gate_b.entered.notified();
        tokio::pin!(entered_b);
        entered_b.as_mut().enable();

        let sock = running.socket_path().to_path_buf();
        let sid_a = worker_sid.clone();
        let waiter_a = tokio::spawn(async move {
            let c = RpcClient::connect_unix(&sock).await.expect("connect A");
            c.call(
                "session.prompt",
                json!({ "session_id": sid_a, "text": "kill-turn-a", "wait": true }),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(10), entered_a)
            .await
            .expect("Turn A entered");

        client
            .call(
                "session.prompt",
                json!({
                    "session_id": worker_sid,
                    "text": "kill-steer-b",
                    "mode": "steer",
                    "wait": false,
                }),
            )
            .await
            .expect("steer B accepted");

        // Release Turn A (fails permanently) -> control drain loop enters gated Steer B!
        gate_a.release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(10), entered_b)
            .await
            .expect("Steer B entered after Turn A failed");

        // Kill worker while Steer B is in-flight: sets `dispatch.terminating = true` and cancels Steer B.
        client
            .call(
                "swarm.kill",
                json!({
                    "swarm_id": "f5-ctrl-5b",
                    "member": "checker",
                    "force": true,
                }),
            )
            .await
            .expect("swarm.kill force");

        let _ = tokio::time::timeout(Duration::from_secs(10), waiter_a)
            .await
            .expect("waiter A completed")
            .expect("waiter A join");

        assert_eq!(
            board_fault_alerts(&client, "f5-ctrl-5b").await.len(),
            0,
            "killed/terminating worker must emit 0 [daemon fault alert]"
        );

        drop(client);
        running.shutdown().await.expect("shutdown 5B");
    }
}

/// Control 6: Overlapping A-fail -> B-steer-fail (distinct & identical errors, with `wait: true`
/// control waiter) AND unrelated queued FollowUp waiter after A-fail:
/// - Preserves A's error observability without duplicate board alert storms.
/// - Never hangs or corrupts unrelated waiters.
#[tokio::test]
async fn control_6_unrelated_control_waiter_and_a_fail_b_steer_fail() {
    // Sub-case A (isolated daemon): A-fail + B-steer-fail with distinct errors (both wait=true)
    // -> 2 TurnError events (one per failed turn), strictly 1 board fault alert.
    {
        let home = TempDir::new().expect("home tempdir");
        let repo = TempDir::new().expect("repo tempdir");
        init_git_repo(repo.path());

        let model = Arc::new(BarrierModelClient::new());
        let gate_a1 = model.add_gate("both-fail-distinct-a");
        model.push_script(
            "both-fail-distinct-a",
            Err(CoreError::Model(
                "Gemini API error (HTTP 400): distinct-a-fault".to_owned(),
            )),
        );
        model.push_script(
            "both-fail-distinct-b",
            Err(CoreError::Model(
                "Gemini API error (HTTP 403): distinct-b-fault".to_owned(),
            )),
        );
        model.push_script("daemon fault alert", Ok(ok_text_events("coord-ack")));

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
                    "title": "F5 Control 6A",
                    "swarm_id": "f5-ctrl-6a",
                    "base_repo_path": repo.path().to_string_lossy(),
                }),
            )
            .await
            .expect("swarm.create");
        let add_resp = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "f5-ctrl-6a",
                    "name": "checker-distinct",
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        let w1_sid = add_resp["members"][0]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned();

        let entered_a1 = gate_a1.entered.notified();
        tokio::pin!(entered_a1);
        entered_a1.as_mut().enable();

        let sock = running.socket_path().to_path_buf();
        let w1_a = w1_sid.clone();
        let waiter_a1 = tokio::spawn(async move {
            let c = RpcClient::connect_unix(&sock).await.expect("connect");
            c.call(
                "session.prompt",
                json!({ "session_id": w1_a, "text": "both-fail-distinct-a", "wait": true }),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), entered_a1)
            .await
            .expect("A1 entered");

        let state_b1 = Arc::clone(&state);
        let w1_b_id = w1_sid.clone();
        let (b1_enqueued_tx, b1_enqueued_rx) = tokio::sync::oneshot::channel();
        let waiter_b1 = tokio::spawn(async move {
            let fut = state_b1.handle_request(epsilon_proto::RpcRequest::new(
                101u64,
                "session.prompt",
                json!({
                    "session_id": w1_b_id,
                    "text": "both-fail-distinct-b",
                    "mode": "steer",
                    "wait": true,
                }),
            ));
            tokio::pin!(fut);
            // Poll once on an isolated daemon with zero concurrent coordinator contention:
            // `rpc_session_prompt` runs synchronously up to `done_rx.await`, which means
            // `enqueue_session_work` has ALREADY pushed Steer B1 and its `control_waiter`.
            let mut tx = Some(b1_enqueued_tx);
            std::future::poll_fn(|cx| {
                let poll = fut.as_mut().poll(cx);
                if let Some(sender) = tx.take() {
                    let _ = sender.send(());
                }
                poll
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), b1_enqueued_rx)
            .await
            .expect("B1 enqueued")
            .expect("b1_enqueued_tx");

        gate_a1.release.notify_waiters();

        let res_a1 = tokio::time::timeout(Duration::from_secs(10), waiter_a1)
            .await
            .expect("A1 finished")
            .expect("A1 join");
        let res_b1 = tokio::time::timeout(Duration::from_secs(10), waiter_b1)
            .await
            .expect("B1 finished")
            .expect("B1 join");
        assert!(res_a1.is_err(), "A1 must fail cleanly");
        assert!(res_b1.error().is_some(), "B1 waiter must fail cleanly");

        let errs_w1 = replay_turn_errors(&state, &w1_sid);
        assert!(
            errs_w1.iter().any(|e| e.contains("distinct-a-fault")),
            "A1's error must be preserved in TurnError events: {errs_w1:?}"
        );
        assert!(
            errs_w1.iter().any(|e| e.contains("distinct-b-fault")),
            "B1's distinct error must also be observed in TurnError events: {errs_w1:?}"
        );
        assert_eq!(
            errs_w1.len(),
            2,
            "two distinct failed turns must emit 2 TurnError events: {errs_w1:?}"
        );

        let alerts_w1 = board_fault_alerts(&client, "f5-ctrl-6a").await;
        assert_eq!(
            alerts_w1.len(),
            1,
            "A-fail -> B-fail must post strictly 1 board fault alert (no alert storm), got: {alerts_w1:?}"
        );
        assert!(
            alerts_w1[0]["body"]
                .as_str()
                .unwrap()
                .contains("distinct-a-fault"),
            "board alert must preserve A's fault: {:?}",
            alerts_w1[0]["body"]
        );

        drop(client);
        running.shutdown().await.expect("shutdown 6A");
    }

    // Sub-case B (isolated daemon): A-fail + B-steer-fail with IDENTICAL HTTP 400 error text
    // -> 2 TurnError events (1 per distinct failed turn), strictly 1 board fault alert.
    {
        let home = TempDir::new().expect("home tempdir");
        let repo = TempDir::new().expect("repo tempdir");
        init_git_repo(repo.path());

        let model = Arc::new(BarrierModelClient::new());
        let gate_a2 = model.add_gate("both-fail-same-a");
        model.push_script(
            "both-fail-same-a",
            Err(CoreError::Model(
                "Gemini API error (HTTP 400): identical-shared-fault".to_owned(),
            )),
        );
        model.push_script(
            "both-fail-same-b",
            Err(CoreError::Model(
                "Gemini API error (HTTP 400): identical-shared-fault".to_owned(),
            )),
        );
        model.push_script("daemon fault alert", Ok(ok_text_events("coord-ack")));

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
                    "title": "F5 Control 6B",
                    "swarm_id": "f5-ctrl-6b",
                    "base_repo_path": repo.path().to_string_lossy(),
                }),
            )
            .await
            .expect("swarm.create");
        let add_resp = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "f5-ctrl-6b",
                    "name": "checker-same",
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        let w2_sid = add_resp["members"][0]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned();

        let entered_a2 = gate_a2.entered.notified();
        tokio::pin!(entered_a2);
        entered_a2.as_mut().enable();

        let sock = running.socket_path().to_path_buf();
        let w2_a = w2_sid.clone();
        let waiter_a2 = tokio::spawn(async move {
            let c = RpcClient::connect_unix(&sock).await.expect("connect");
            c.call(
                "session.prompt",
                json!({ "session_id": w2_a, "text": "both-fail-same-a", "wait": true }),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), entered_a2)
            .await
            .expect("A2 entered");

        let state_b2 = Arc::clone(&state);
        let w2_b_id = w2_sid.clone();
        let (b2_enqueued_tx, b2_enqueued_rx) = tokio::sync::oneshot::channel();
        let waiter_b2 = tokio::spawn(async move {
            let fut = state_b2.handle_request(epsilon_proto::RpcRequest::new(
                102u64,
                "session.prompt",
                json!({
                    "session_id": w2_b_id,
                    "text": "both-fail-same-b",
                    "mode": "steer",
                    "wait": true,
                }),
            ));
            tokio::pin!(fut);
            let mut tx = Some(b2_enqueued_tx);
            std::future::poll_fn(|cx| {
                let poll = fut.as_mut().poll(cx);
                if let Some(sender) = tx.take() {
                    let _ = sender.send(());
                }
                poll
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), b2_enqueued_rx)
            .await
            .expect("B2 enqueued")
            .expect("b2_enqueued_tx");

        gate_a2.release.notify_waiters();

        let res_a2 = tokio::time::timeout(Duration::from_secs(10), waiter_a2)
            .await
            .expect("A2 finished")
            .expect("A2 join");
        let res_b2 = tokio::time::timeout(Duration::from_secs(10), waiter_b2)
            .await
            .expect("B2 finished")
            .expect("B2 join");
        assert!(res_a2.is_err());
        assert!(res_b2.error().is_some());

        let errs_w2 = replay_turn_errors(&state, &w2_sid);
        assert_eq!(
            errs_w2.len(),
            2,
            "two distinct failed turns (A and overlapping steer B) with identical error text must each emit TurnError, got: {errs_w2:?}"
        );
        assert!(
            errs_w2.iter().all(|e| e.contains("identical-shared-fault")),
            "both TurnError events must carry the shared error text: {errs_w2:?}"
        );
        let alerts_w2 = board_fault_alerts(&client, "f5-ctrl-6b").await;
        assert_eq!(
            alerts_w2.len(),
            1,
            "identical A-fail -> B-fail must still post strictly 1 board fault alert, got: {alerts_w2:?}"
        );

        drop(client);
        running.shutdown().await.expect("shutdown 6B");
    }

    // Sub-case C (isolated daemon): A-fail + unrelated queued Normal waiter C succeeding in
    // next driver iteration -> 1 TurnError (for A), 1 board alert, Prompt C succeeds cleanly
    // (`mode: "normal"` because `mode: "follow_up"` requires clean completion per `[D14]`/`QUEUE-03`).
    {
        let home = TempDir::new().expect("home tempdir");
        let repo = TempDir::new().expect("repo tempdir");
        init_git_repo(repo.path());

        let model = Arc::new(BarrierModelClient::new());
        let gate_a3 = model.add_gate("queued-followup-a");
        model.push_script(
            "queued-followup-a",
            Err(CoreError::Model(
                "Gemini API error (HTTP 400): a-failed-before-followup".to_owned(),
            )),
        );
        model.push_script(
            "queued-followup-c",
            Ok(ok_text_events("followup-c-succeeded")),
        );
        model.push_script("daemon fault alert", Ok(ok_text_events("coord-ack")));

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
                    "title": "F5 Control 6C",
                    "swarm_id": "f5-ctrl-6c",
                    "base_repo_path": repo.path().to_string_lossy(),
                }),
            )
            .await
            .expect("swarm.create");
        let add_resp = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "f5-ctrl-6c",
                    "name": "checker-followup",
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        let w3_sid = add_resp["members"][0]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned();

        let entered_a3 = gate_a3.entered.notified();
        tokio::pin!(entered_a3);
        entered_a3.as_mut().enable();

        let sock = running.socket_path().to_path_buf();
        let w3_a = w3_sid.clone();
        let waiter_a3 = tokio::spawn(async move {
            let c = RpcClient::connect_unix(&sock).await.expect("connect");
            c.call(
                "session.prompt",
                json!({ "session_id": w3_a, "text": "queued-followup-a", "wait": true }),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), entered_a3)
            .await
            .expect("A3 entered");

        let state_c = Arc::clone(&state);
        let w3_c_id = w3_sid.clone();
        let (c_enqueued_tx, c_enqueued_rx) = tokio::sync::oneshot::channel();
        let waiter_c = tokio::spawn(async move {
            let fut = state_c.handle_request(epsilon_proto::RpcRequest::new(
                103u64,
                "session.prompt",
                json!({
                    "session_id": w3_c_id,
                    "text": "queued-followup-c",
                    "mode": "normal",
                    "wait": true,
                }),
            ));
            tokio::pin!(fut);
            let mut tx = Some(c_enqueued_tx);
            std::future::poll_fn(|cx| {
                let poll = fut.as_mut().poll(cx);
                if let Some(sender) = tx.take() {
                    let _ = sender.send(());
                }
                poll
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), c_enqueued_rx)
            .await
            .expect("FollowUp C enqueued")
            .expect("c_enqueued_tx");

        gate_a3.release.notify_waiters();

        let res_a3 = tokio::time::timeout(Duration::from_secs(10), waiter_a3)
            .await
            .expect("A3 finished")
            .expect("A3 join");
        let res_c = tokio::time::timeout(Duration::from_secs(10), waiter_c)
            .await
            .expect("FollowUp C finished")
            .expect("FollowUp C join");
        assert!(res_a3.is_err(), "A3 must fail cleanly");
        assert!(
            res_c.error().is_none(),
            "unrelated queued FollowUp C waiter must succeed cleanly: {:?}",
            res_c.error()
        );

        let errs_w3 = replay_turn_errors(&state, &w3_sid);
        assert_eq!(
            errs_w3.len(),
            1,
            "FollowUp C succeeding must NOT emit extra TurnError: {errs_w3:?}"
        );
        let alerts_w3 = board_fault_alerts(&client, "f5-ctrl-6c").await;
        assert_eq!(
            alerts_w3.len(),
            1,
            "FollowUp C succeeding must NOT emit extra board alert: {alerts_w3:?}"
        );

        drop(client);
        running.shutdown().await.expect("shutdown 6C");
    }
}

/// Slice 1 (P0): Coordinator unrecoverable `TurnError` MUST NOT post a board message to
/// `@coordinator` or trigger a recursive self-wake loop, and MUST emit strictly 1 deduplicated
/// `@user` `coordinator_turn_fault` Alert Card visible in both `card.list` and `inbox.list`.
#[tokio::test]
async fn coordinator_turn_error_emits_deduplicated_user_alert_card_without_self_wake() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(BarrierModelClient::new());
    model.push_script(
        "coord-crash-1",
        Err(CoreError::Model(
            "OpenAI API error (HTTP 401): invalid_api_key".to_owned(),
        )),
    );
    model.push_script(
        "coord-crash-2",
        Err(CoreError::Model(
            "OpenAI API error (HTTP 401): invalid_api_key again".to_owned(),
        )),
    );

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "Coordinator Fault Alert Test",
                "swarm_id": "sw-coord-fault",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord sid")
        .to_owned();

    // Subscribe to Scope events BEFORE triggering so we observe CardUpserted deterministically
    // without sleeping.
    let (_ack, mut scope_rx) = client
        .subscribe(
            EventScope::Scope(epsilon_proto::ScopeId::from("sw-coord-fault")),
            Some(0),
        )
        .await
        .expect("subscribe scope");

    // 1. Trigger first coordinator unrecoverable turn error.
    let err1 = client
        .call(
            "session.prompt",
            json!({
                "session_id": coord_sid,
                "text": "coord-crash-1",
                "wait": true,
            }),
        )
        .await
        .expect_err("first coordinator turn must fail");
    assert!(
        err1.to_string().contains("invalid_api_key"),
        "unexpected err1: {err1}"
    );

    // Wait deterministically for CardUpserted event.
    let card_event = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let env = scope_rx.recv().await.expect("scope stream open");
            if let DaemonEvent::CardUpserted { card, .. } = env.event {
                return card;
            }
        }
    })
    .await
    .expect("coordinator_turn_fault CardUpserted event");

    assert_eq!(card_event.to, vec!["user".to_owned()]);
    assert_eq!(card_event.reply_to_member.as_deref(), Some("coordinator"));
    assert_eq!(
        card_event.dedup_key.as_deref(),
        Some("coordinator_fault:sw-coord-fault")
    );
    assert_eq!(
        card_event.title.as_deref(),
        Some("Coordinator faulted in swarm 'sw-coord-fault'")
    );
    match &card_event.kind {
        epsilon_proto::CardKind::Alert {
            severity,
            code,
            summary,
            details,
        } => {
            assert_eq!(*severity, epsilon_proto::AlertSeverity::Error);
            assert_eq!(code, "coordinator_turn_fault");
            assert!(
                summary.contains("invalid_api_key"),
                "summary missing error text: {summary}"
            );
            assert_eq!(
                details.get("swarm_id").map(String::as_str),
                Some("sw-coord-fault")
            );
            assert_eq!(
                details.get("member").map(String::as_str),
                Some("coordinator")
            );
            assert_eq!(
                details.get("session_id").map(String::as_str),
                Some(coord_sid.as_str())
            );
        }
        other => panic!("expected Alert card, got {other:?}"),
    }

    // Must appear in BOTH `card.list` and `inbox.list`, with ZERO `@coordinator` fault board posts
    // and ZERO coordinator self-wakes (strictly 1 model invocation).
    let cards_resp = client
        .call("card.list", json!({ "swarm_id": "sw-coord-fault" }))
        .await
        .expect("card.list");
    let cards = cards_resp["cards"].as_array().expect("cards array");
    assert_eq!(cards.len(), 1, "expected 1 open alert card: {cards:?}");

    let inbox_resp = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list");
    let inbox_open_cards = inbox_resp["open_cards"]
        .as_array()
        .expect("inbox open_cards array");
    assert!(
        inbox_open_cards.iter().any(|card| {
            card["kind"]["code"] == json!("coordinator_turn_fault")
                && card["swarm_id"] == json!("sw-coord-fault")
                && card["reply_to_member"] == json!("coordinator")
        }),
        "coordinator_turn_fault card must appear in inbox.list open_cards: {inbox_resp}"
    );
    let proj_items = inbox_resp["projection"]["items"]
        .as_array()
        .expect("inbox projection items");
    assert!(
        proj_items.iter().any(|item| {
            item["metadata"]["code"] == json!("coordinator_turn_fault")
                && item["swarm_id"] == json!("sw-coord-fault")
        }),
        "coordinator_turn_fault card must appear in inbox.list projection.items: {inbox_resp}"
    );
    assert_eq!(
        board_fault_alerts(&client, "sw-coord-fault").await.len(),
        0,
        "coordinator must NEVER post a [daemon fault alert] to @coordinator"
    );
    assert_eq!(
        model.recorded.lock().unwrap().len(),
        1,
        "coordinator must NOT self-wake after fault card"
    );

    // 2. Trigger second consecutive coordinator turn error -> MUST deduplicate to 1 open card!
    let _ = client
        .call(
            "session.prompt",
            json!({
                "session_id": coord_sid,
                "text": "coord-crash-2",
                "wait": true,
            }),
        )
        .await
        .expect_err("second coordinator turn must fail");

    let cards_after = client
        .call("card.list", json!({ "swarm_id": "sw-coord-fault" }))
        .await
        .expect("card.list after second fault");
    assert_eq!(
        cards_after["cards"].as_array().expect("cards array").len(),
        1,
        "second consecutive coordinator fault MUST deduplicate to 1 open card"
    );
    assert_eq!(
        model.recorded.lock().unwrap().len(),
        2,
        "still zero self-wake after second fault"
    );

    drop(client);
    running.shutdown().await.expect("shutdown coord fault test");
}
