//! Deterministic integration tests for graceful daemon drain & startup revival (`[D63]`) and
//! Harness P0 self-healing fixes in `state.rs` (`#57` P0.1/P0.3/P0.4/P1.3).
//!
//! Zero live API calls (`[D8]`); 100% generic fixtures (`[D59]`).

use std::collections::VecDeque;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use std::collections::BTreeMap;

use epsilon_core::{
    BashRunRequest, CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, ProcessRunner,
};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonServer, DrainReviveManifest, DrainReviveWork,
    OsProcessRunner, RpcClient, SystemClock, SystemRng,
};
use epsilon_proto::{
    CoreTool, DaemonEvent, EventScope, MemberState, SessionId, TaskId, TaskInfo, TaskState,
    TokenUsage, ToolCall,
};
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

fn tool_call_events(call_id: &str, args: Value) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: args,
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 10,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 5,
                total_tokens: 15,
            }),
            finish_reason: Some("TOOL_CALLS".to_owned()),
        }),
    ]
}

type ScriptedTurnEvents = Vec<CoreResult<ModelStreamEvent>>;
type ScriptedTurnQueue = VecDeque<CoreResult<ScriptedTurnEvents>>;
type ScriptedTurnMap = Vec<(String, ScriptedTurnQueue)>;

/// Deterministic gated model client allowing tests to hold a specific turn in-flight on a
/// `Notify` barrier without flaky sleeps.
struct GatedModelClient {
    entered_notify: Arc<Notify>,
    release_notify: Arc<Notify>,
    gate_first_turn_for_substring: Option<String>,
    gate_triggered: Mutex<bool>,
    scripted_by_substring: Mutex<ScriptedTurnMap>,
    recorded: Mutex<Vec<ModelRequest>>,
    turn_completed_notify: Arc<Notify>,
}

impl GatedModelClient {
    fn new(gate_substring: Option<&str>) -> Self {
        Self {
            entered_notify: Arc::new(Notify::new()),
            release_notify: Arc::new(Notify::new()),
            gate_first_turn_for_substring: gate_substring.map(str::to_owned),
            gate_triggered: Mutex::new(false),
            scripted_by_substring: Mutex::new(Vec::new()),
            recorded: Mutex::new(Vec::new()),
            turn_completed_notify: Arc::new(Notify::new()),
        }
    }

    fn push_script(
        &self,
        match_substring: &str,
        response: CoreResult<Vec<CoreResult<ModelStreamEvent>>>,
    ) {
        let mut guard = self
            .scripted_by_substring
            .lock()
            .unwrap_or_else(|p| p.into_inner());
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
        if let Some(sys) = &req.system_instruction {
            out.push_str(sys);
            out.push('\n');
        }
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

        let should_gate = if let Some(ref needle) = self.gate_first_turn_for_substring {
            if full_text.contains(needle) {
                let mut triggered = self
                    .gate_triggered
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if !*triggered {
                    *triggered = true;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if should_gate {
            self.entered_notify.notify_waiters();
            self.release_notify.notified().await;
        }

        let scripted = {
            let mut guard = self
                .scripted_by_substring
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, q) in guard.iter_mut() {
                if full_text.contains(needle.as_str())
                    && let Some(item) = q.pop_front()
                {
                    found = Some(item);
                    break;
                }
            }
            found
        };

        self.turn_completed_notify.notify_waiters();
        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("ack-ok")))),
        }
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
            "timed out waiting for condition after {}ms",
            timeout.as_millis()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn member_state(status: &Value, name: &str) -> MemberState {
    let raw = status["roster"]["members"][name]["state"].clone();
    serde_json::from_value(raw).expect("valid MemberState")
}

#[tokio::test]
async fn daemon_drain_pauses_new_turns_waits_for_inflight_and_persists_revive_manifest() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // 1. Start daemon #1 with a gated model client that pauses worker-1's first turn.
    let model1 = Arc::new(GatedModelClient::new(Some("worker-1-inflight-task")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon #1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect daemon #1");

    let swarm_resp = client1
        .call(
            "swarm.create",
            json!({
                "title": "Drain Swarm",
                "swarm_id": "drain-swarm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    assert_eq!(swarm_resp["roster"]["swarm_id"], json!("drain-swarm"));

    let add_resp = client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "drain-swarm",
                "name": "worker-1",
                "workspace_mode": "inherit",
                "brief": "worker-1-inflight-task", "start": true,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    // Create a solo session as well to verify non-swarm queued prompts also revive.
    let solo_resp = client1
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "solo-drain-test",
            }),
        )
        .await
        .expect("session.create");
    let solo_sid = solo_resp["session_id"]
        .as_str()
        .expect("solo session_id")
        .to_owned();

    // Wait until worker-1's in-flight turn is parked inside ModelClient::stream_turn.
    wait_for_condition(Duration::from_secs(15), || {
        let m = model1.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    let info_before = client1
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info before drain");
    assert_eq!(info_before["draining"], json!(false));
    assert_eq!(info_before["active_turns"], json!(1));
    assert_eq!(info_before["running_tasks"], json!(0));

    // Spawn `daemon.drain` concurrently while worker-1's turn is in-flight.
    let sock_for_drain = running1.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let drain_client = RpcClient::connect_unix(&sock_for_drain)
            .await
            .expect("connect drain client");
        drain_client
            .call("daemon.drain", json!({ "timeout_ms": 15_000 }))
            .await
            .expect("daemon.drain")
    });

    // Wait until daemon enters draining mode.
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client1;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["draining"].as_bool())
                == Some(true)
        }
    })
    .await;

    // While draining: board.post and session.prompt MUST still succeed and persist without
    // starting any new LLM turns!
    let post_resp = client1
        .call(
            "board.post",
            json!({
                "swarm_id": "drain-swarm",
                "from": "coordinator",
                "body": "@worker-1 drain-time-followup-work",
            }),
        )
        .await
        .expect("board.post during drain");
    assert!(post_resp["message"]["seq"].as_u64().unwrap_or(0) >= 1);

    let solo_prompt_resp = client1
        .call(
            "session.prompt",
            json!({
                "session_id": solo_sid,
                "text": "solo-drain-queued-prompt",
                "mode": "follow_up",
                "wait": false,
            }),
        )
        .await
        .expect("session.prompt during drain");
    assert_eq!(solo_prompt_resp["accepted"], json!(true));

    // Verify no extra LLM turn started during drain (still only worker-1's 1 in-flight request).
    assert_eq!(model1.requests().len(), 1);

    // Release worker-1's in-flight turn -> drain must finish cleanly!
    model1.release_notify.notify_waiters();
    let drain_resp = drain_task.await.expect("join drain task");
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(drain_resp["timed_out"], json!(false));
    assert_eq!(drain_resp["active_turns"], json!(0));
    assert_eq!(drain_resp["running_tasks"], json!(0));
    assert_eq!(drain_resp["revive_count"], json!(2));

    // Confirm still only 1 LLM turn executed on daemon #1 (queued work was NOT executed).
    assert_eq!(model1.requests().len(), 1);

    // Verify drain_revive.json exists, is 0600 on Unix, and records both sessions deterministically.
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    assert!(revive_path.exists(), "drain_revive.json must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&revive_path)
            .expect("revive metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "drain_revive.json must have 0600 permissions");
    }
    let manifest: DrainReviveManifest =
        serde_json::from_str(&std::fs::read_to_string(&revive_path).expect("read revive"))
            .expect("parse drain_revive.json");
    assert_eq!(manifest.version, 2);
    assert_eq!(manifest.entries.len(), 2);
    assert!(
        manifest
            .entries
            .iter()
            .any(|e| e.session_id.as_str() == worker_sid
                && e.swarm_id.as_ref().map(|s| s.as_str()) == Some("drain-swarm")
                && e.member.as_deref() == Some("worker-1"))
    );
    assert!(manifest.entries.iter().any(|e| {
        e.session_id.as_str() == solo_sid
            && e.queued_prompts
                .iter()
                .any(|p| p.contains("solo-drain-queued-prompt"))
    }));

    // Cleanly shut down daemon #1 and verify socket/lock cleaned up.
    drop(client1);
    let sock_path = running1.socket_path().to_path_buf();
    running1.shutdown().await.expect("shutdown daemon #1");
    assert!(
        !sock_path.exists(),
        "daemon socket must be removed before shutdown returns"
    );

    // 2. Start fresh daemon #2 on the SAME home dir -> must auto-revive BOTH pending items!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon #2")
        .spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect daemon #2");

    // Revive manifest must have been consumed and removed cleanly on startup.
    assert!(
        !revive_path.exists(),
        "drain_revive.json must be removed after startup revival"
    );

    // Wait until both revived sessions execute their queued turns on daemon #2.
    wait_for_condition(Duration::from_secs(15), || {
        let m = model2.clone();
        async move { m.requests().len() >= 2 }
    })
    .await;

    let revived_texts: Vec<String> = model2
        .requests()
        .iter()
        .map(GatedModelClient::request_text)
        .collect();
    assert!(
        revived_texts
            .iter()
            .any(|t| t.contains("drain-time-followup-work")),
        "worker-1 drain-time board follow-up must auto-revive: {revived_texts:?}"
    );
    assert!(
        revived_texts
            .iter()
            .any(|t| t.contains("solo-drain-queued-prompt")),
        "solo session drain-time prompt must auto-revive: {revived_texts:?}"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown daemon #2");

    // 3. Corrupt drain_revive.json must fail closed without crashing daemon startup.
    std::fs::write(&revive_path, "{corrupt json").expect("write corrupt revive");
    let model3 = Arc::new(GatedModelClient::new(None));
    let cfg3 = DaemonConfig::for_home_dir(home.path()).with_model(model3);
    let running3 = DaemonServer::bind(cfg3)
        .await
        .expect("daemon startup must survive corrupt drain_revive.json")
        .spawn();
    assert!(
        !revive_path.exists(),
        "corrupt drain_revive.json must be quarantined/removed"
    );
    running3.shutdown().await.expect("shutdown daemon #3");
}

#[tokio::test]
async fn daemon_drain_timeout_fails_closed_and_cancel_drain_resumes() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("hold-turn-open")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let s1 = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "s1" }),
        )
        .await
        .expect("create s1")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let s2 = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "s2" }),
        )
        .await
        .expect("create s2")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Start blocked turn on s1.
    client
        .call(
            "session.prompt",
            json!({ "session_id": s1, "text": "hold-turn-open", "wait": false }),
        )
        .await
        .expect("prompt s1");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    // Drain with short timeout -> must report timed_out: true, active_turns: 1, and stay draining!
    let drain_resp = client
        .call("daemon.drain", json!({ "timeout_ms": 80 }))
        .await
        .expect("daemon.drain timeout");
    assert_eq!(drain_resp["drained"], json!(false));
    assert_eq!(drain_resp["timed_out"], json!(true));
    assert_eq!(drain_resp["active_turns"], json!(1));
    assert_eq!(drain_resp["running_tasks"], json!(0));

    let info_draining = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info_draining["draining"], json!(true));

    // Queue work on s2 while still draining -> must NOT execute yet.
    client
        .call(
            "session.prompt",
            json!({ "session_id": s2, "text": "resume-after-cancel", "wait": false }),
        )
        .await
        .expect("prompt s2 during drain");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        model.requests().len(),
        1,
        "s2 must stay paused while draining"
    );

    // Cancel drain (supplying active drain_id) -> s2 must resume immediately and execute its queued turn!
    let drain_id = drain_resp["drain_id"].as_u64().expect("drain_id");
    let cancel_resp = client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": drain_id }),
        )
        .await
        .expect("cancel_drain");
    assert_eq!(cancel_resp["draining"], json!(false));

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { m.requests().len() >= 2 }
    })
    .await;
    assert!(
        model
            .requests()
            .iter()
            .map(GatedModelClient::request_text)
            .any(|t| t.contains("resume-after-cancel"))
    );

    // Release s1 so shutdown is completely clean.
    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0)
        }
    })
    .await;

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn p03_worker_stays_working_while_background_bash_task_runs() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let bg_gate = home.path().join("bg-release.gate");
    let model = Arc::new(GatedModelClient::new(None));
    // Turn 1: launch a background bash task held open by a deterministic gate file until we
    // have observed Running state after turn 1 completes (avoids wall-clock sleep races under fsync).
    model.push_script(
        "start-bg-job",
        Ok(tool_call_events(
            "call_bg_1",
            json!({
                "command": format!(
                    "while [ ! -f '{}' ]; do sleep 0.02; done && echo bg-task-finished",
                    bg_gate.display()
                ),
                "background": true,
            }),
        )),
    );
    model.push_script(
        "start-bg-job",
        Ok(ok_text_events(
            "background job launched; awaiting completion",
        )),
    );
    // Turn 2 (after background task exits): acknowledge completion cleanly.
    model.push_script(
        "Background task",
        Ok(ok_text_events("observed background task completion")),
    );

    let os_runner = Arc::new(OsProcessRunner::new(
        home.path().join("logs"),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    ));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_os_process(os_runner)
        .with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "BG Swarm",
                "swarm_id": "bg-swarm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "bg-swarm",
                "name": "worker-bg",
                "workspace_mode": "inherit",
                "brief": "start-bg-job", "start": true,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = SessionId::from(add_resp["members"][0]["session_id"].as_str().unwrap());

    // Wait until turn 1 has finished (2 model calls: tool_call + final reply) while the background
    // task is STILL running!
    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        let c = &client;
        async move {
            let reqs = m.requests().len();
            if reqs < 2 {
                return false;
            }
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .map(|v| v["active_turns"] == json!(0) && v["running_tasks"] == json!(1))
                .unwrap_or(false)
        }
    })
    .await;

    // P0.3 invariant: worker-bg MUST remain `MemberState::Working` while its background task runs!
    let status_during_bg = client
        .call("swarm.status", json!({ "swarm_id": "bg-swarm" }))
        .await
        .expect("swarm.status during bg task");
    assert_eq!(
        member_state(&status_during_bg, "worker-bg"),
        MemberState::Working,
        "worker with running background bash task must stay Working (P0.3)"
    );

    // Release the deterministic gate so the background task finishes cleanly.
    std::fs::write(&bg_gate, b"go").expect("release bg gate");

    // Once the background task exits and its completion turn finishes, worker-bg MUST transition
    // cleanly to `MemberState::Waiting`!
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(status) = c
                .call("swarm.status", json!({ "swarm_id": "bg-swarm" }))
                .await
            else {
                return false;
            };
            member_state(&status, "worker-bg") == MemberState::Waiting
        }
    })
    .await;

    assert!(
        model.requests().len() >= 3,
        "worker-bg must have run its task completion turn before transitioning to Waiting"
    );

    // Also verify killing a long-running background task transitions worker back to Waiting.
    model.push_script(
        "start-killable-bg",
        Ok(tool_call_events(
            "call_bg_kill",
            json!({
                "command": "sleep 30",
                "background": true,
            }),
        )),
    );
    model.push_script(
        "start-killable-bg",
        Ok(ok_text_events("launched long sleep")),
    );
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "bg-swarm",
                "from": "coordinator",
                "body": "@worker-bg start-killable-bg",
            }),
        )
        .await
        .expect("board.post killable");

    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .map(|v| v["active_turns"] == json!(0) && v["running_tasks"] == json!(1))
                .unwrap_or(false)
        }
    })
    .await;

    let tasks_resp = client
        .call("task.list", json!({ "session_id": worker_sid.as_str() }))
        .await
        .expect("task.list");
    let running_task_id = tasks_resp["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| {
            serde_json::from_value::<TaskState>(t["state"].clone()).ok() == Some(TaskState::Running)
        })
        .expect("running task")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call("task.kill", json!({ "task_id": running_task_id }))
        .await
        .expect("task.kill");

    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(status) = c
                .call("swarm.status", json!({ "swarm_id": "bg-swarm" }))
                .await
            else {
                return false;
            };
            member_state(&status, "worker-bg") == MemberState::Waiting
        }
    })
    .await;

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn p01_p13_coalesces_queued_task_completed_and_swarm_mentions() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Part A: Coalesce 4 consecutive non-urgent SwarmMention follow-ups into ONE turn!
    let model = Arc::new(GatedModelClient::new(Some("hold-worker-coalesce")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Coalesce Swarm",
                "swarm_id": "coal-swarm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "coal-swarm",
                "name": "worker-c",
                "workspace_mode": "inherit",
                "brief": "hold-worker-coalesce", "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    // Post 4 consecutive non-urgent board mentions while worker-c is busy in turn 1.
    for idx in 1..=4 {
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "coal-swarm",
                    "from": "coordinator",
                    "body": format!("@worker-c batch-msg-{idx}"),
                }),
            )
            .await
            .expect("board.post");
    }

    // Release turn 1 -> all 4 mentions must coalesce into ONE single turn (total 2 requests)!
    model.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            let Ok(status) = c
                .call("swarm.status", json!({ "swarm_id": "coal-swarm" }))
                .await
            else {
                return false;
            };
            member_state(&status, "worker-c") == MemberState::Waiting
        }
    })
    .await;

    let reqs: Vec<_> = model
        .requests()
        .into_iter()
        .filter(|r| {
            r.system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("(agent: worker-c)"))
        })
        .collect();
    assert_eq!(
        reqs.len(),
        2,
        "4 queued SwarmMention follow-ups must coalesce into 1 turn (total 2 worker-c requests), got {}",
        reqs.len()
    );
    let coalesced_text = GatedModelClient::request_text(&reqs[1]);
    let pos1 = coalesced_text.find("batch-msg-1").expect("batch-msg-1");
    let pos2 = coalesced_text.find("batch-msg-2").expect("batch-msg-2");
    let pos3 = coalesced_text.find("batch-msg-3").expect("batch-msg-3");
    let pos4 = coalesced_text.find("batch-msg-4").expect("batch-msg-4");
    assert!(
        pos1 < pos2 && pos2 < pos3 && pos3 < pos4,
        "coalesced board messages must appear in strictly ascending seq order: {coalesced_text}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown swarm daemon");

    // Part B: Coalesce 3 consecutive queued TaskCompleted notices into ONE turn!
    let home2 = TempDir::new().expect("home2 tempdir");
    let model2 = Arc::new(GatedModelClient::new(Some("hold-task-coalesce")));
    let cfg2 = DaemonConfig::for_home_dir(home2.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon 2")
        .spawn();
    let state2 = running2.state();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect 2");

    let solo_sid = SessionId::from(
        client2
            .call(
                "session.create",
                json!({
                    "workspace_path": repo.path().to_string_lossy(),
                    "title": "task-coalesce",
                }),
            )
            .await
            .expect("create solo")["session_id"]
            .as_str()
            .unwrap(),
    );

    client2
        .call(
            "session.prompt",
            json!({
                "session_id": solo_sid.as_str(),
                "text": "hold-task-coalesce",
                "wait": false,
            }),
        )
        .await
        .expect("prompt solo");

    wait_for_condition(Duration::from_secs(15), || {
        let m = model2.clone();
        async move { *m.gate_triggered.lock().unwrap_or_else(|p| p.into_inner()) }
    })
    .await;

    // Queue 3 TaskCompleted notices while turn 1 is executing.
    for idx in 1..=3 {
        let info = TaskInfo {
            id: TaskId::from(format!("task-batch-{idx}")),
            session_id: solo_sid.clone(),
            command: format!("echo job-{idx}"),
            cwd: repo.path().to_string_lossy().into_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 1_000 + idx,
            finished_at_ms: Some(2_000 + idx),
            log_path: Some(format!("/tmp/task-batch-{idx}.log")),
        };
        state2.handle_task_exited(info).await;
    }

    // Release turn 1 -> all 3 TaskCompleted notices must coalesce into ONE turn (total 2 requests)!
    model2.release_notify.notify_waiters();
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client2;
        let m = model2.clone();
        async move {
            m.requests().len() >= 2
                && c.call("daemon.info", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v["active_turns"].as_u64())
                    == Some(0)
        }
    })
    .await;

    let reqs2 = model2.requests();
    assert_eq!(
        reqs2.len(),
        2,
        "3 queued TaskCompleted notices must coalesce into 1 turn (total 2 requests), got {}",
        reqs2.len()
    );
    let batch_text = GatedModelClient::request_text(&reqs2[1]);
    assert!(
        batch_text.contains("task-batch-1"),
        "missing task-batch-1: {batch_text}"
    );
    assert!(
        batch_text.contains("task-batch-2"),
        "missing task-batch-2: {batch_text}"
    );
    assert!(
        batch_text.contains("task-batch-3"),
        "missing task-batch-3: {batch_text}"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown daemon 2");
}

#[tokio::test]
async fn p04_worker_turn_error_posts_fault_alert_to_coordinator() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(None));
    model.push_script(
        "trigger-worker-crash",
        Err(CoreError::Model(
            "simulated ENOSPC / upstream failure mentioning @all".to_owned(),
        )),
    );
    model.push_script(
        "daemon fault alert",
        Ok(ok_text_events("coordinator saw fault alert")),
    );

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let swarm_resp = client
        .call(
            "swarm.create",
            json!({
                "title": "Fault Swarm",
                "swarm_id": "fault-swarm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = swarm_resp["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord session_id")
        .to_owned();

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "fault-swarm",
                "name": "worker-err",
                "workspace_mode": "inherit",
                "brief": "trigger-worker-crash", "start": true,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_resp["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    // Wait for coordinator to be woken and finish handling the fault alert.
    wait_for_condition(Duration::from_secs(15), || {
        let m = model.clone();
        async move {
            m.requests()
                .iter()
                .map(GatedModelClient::request_text)
                .any(|t| t.contains("daemon fault alert"))
        }
    })
    .await;

    // Verify the durable board contains the fault alert mentioning @coordinator and worker-err,
    // with stray `@all` neutralized!
    let tail = client
        .call(
            "board.tail",
            json!({ "swarm_id": "fault-swarm", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    let messages = tail["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 1, "expected exactly 1 fault alert message");
    let alert_body = messages[0]["body"].as_str().expect("body");
    assert!(
        alert_body.contains("@coordinator"),
        "alert must mention @coordinator: {alert_body}"
    );
    assert!(
        alert_body.contains("worker-err"),
        "alert must name worker-err: {alert_body}"
    );
    assert!(
        alert_body.contains(&worker_sid),
        "alert must include session_id: {alert_body}"
    );
    assert!(
        alert_body.contains("simulated ENOSPC"),
        "alert must include error summary: {alert_body}"
    );
    assert!(
        !alert_body.contains("@all"),
        "stray @mentions in error text must be neutralized: {alert_body}"
    );

    // Wait for coordinator to settle back to Waiting.
    wait_for_condition(Duration::from_secs(15), || {
        let c = &client;
        async move {
            c.call("swarm.status", json!({ "swarm_id": "fault-swarm" }))
                .await
                .ok()
                .map(|s| member_state(&s, "coordinator") == MemberState::Waiting)
                .unwrap_or(false)
        }
    })
    .await;

    // Verify a TurnError on `coordinator` itself does NOT post a recursive fault alert!
    model.push_script(
        "trigger-coord-crash",
        Err(CoreError::Model("coordinator-level error".to_owned())),
    );
    let _ = client
        .call(
            "session.prompt",
            json!({
                "session_id": coord_sid,
                "text": "trigger-coord-crash",
                "wait": true,
            }),
        )
        .await;

    let tail_after = client
        .call(
            "board.tail",
            json!({ "swarm_id": "fault-swarm", "since_seq": 0 }),
        )
        .await
        .expect("board.tail after coord err");
    assert_eq!(
        tail_after["messages"].as_array().unwrap().len(),
        1,
        "coordinator TurnError must NOT recursively post another board alert"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn daemon_drain_waits_for_running_background_task() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let drain_gate = home.path().join("drain-bg-release.gate");
    let model = Arc::new(GatedModelClient::new(None));
    // Hold the background task open on a deterministic gate file until after short_drain
    // observes timed_out=true and running_tasks=1 (avoids wall-clock sleep races under fsync).
    model.push_script(
        "launch-drain-bg",
        Ok(tool_call_events(
            "call_drain_bg",
            json!({
                "command": format!(
                    "while [ ! -f '{}' ]; do sleep 0.02; done && echo drain-bg-ok",
                    drain_gate.display()
                ),
                "background": true,
            }),
        )),
    );
    model.push_script("launch-drain-bg", Ok(ok_text_events("launched bg task")));

    let os_runner = Arc::new(OsProcessRunner::new(
        home.path().join("logs"),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    ));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_os_process(os_runner)
        .with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "bg-drain-session",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "launch-drain-bg", "wait": true }),
        )
        .await
        .expect("prompt");

    // Verify turn is done (active_turns == 0) while background task is STILL running!
    let info_mid = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info_mid["active_turns"], json!(0));
    assert_eq!(info_mid["running_tasks"], json!(1));

    // Short timeout drain must report timed_out: true, running_tasks: 1!
    let short_drain = client
        .call("daemon.drain", json!({ "timeout_ms": 50 }))
        .await
        .expect("short drain");
    assert_eq!(short_drain["drained"], json!(false));
    assert_eq!(short_drain["timed_out"], json!(true));
    assert_eq!(short_drain["running_tasks"], json!(1));

    // Release the gate while longer drain waits (daemon is already in draining mode after
    // short_drain timed out); full_drain must wait for the background task to finish, NOT start
    // the completion turn during drain, and record TaskCompleted in drain_revive.json!
    let release_gate = drain_gate.clone();
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::fs::write(&release_gate, b"go").expect("release drain bg gate");
    });
    let full_drain = client
        .call("daemon.drain", json!({ "timeout_ms": 15_000 }))
        .await
        .expect("full drain");
    releaser.await.expect("releaser task");
    assert_eq!(full_drain["drained"], json!(true));
    assert_eq!(full_drain["timed_out"], json!(false));
    assert_eq!(full_drain["active_turns"], json!(0));
    assert_eq!(full_drain["running_tasks"], json!(0));
    assert_eq!(full_drain["revive_count"], json!(1));

    // Completion turn must NOT have started while draining (still only the 2 initial model calls).
    assert_eq!(model.requests().len(), 2);

    // `drain_revive.json` MUST deterministically contain `TaskCompleted` for the background task.
    let manifest: DrainReviveManifest = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
            .expect("read drain_revive.json"),
    )
    .expect("parse drain_revive.json");
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].session_id.as_str(), sid);
    assert!(
        manifest.entries[0].pending_work.iter().any(|w| matches!(
            w,
            DrainReviveWork::TaskCompleted { task, .. }
                if task.session_id.as_str() == sid
                    && matches!(task.state, TaskState::Exited { exit_code: 0 })
        )),
        "drain_revive.json must contain TaskCompleted: {:?}",
        manifest.entries[0].pending_work
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn daemon_drain_and_shutdown_never_drop_fast_background_task_exits() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(None));
    let os_runner = Arc::new(OsProcessRunner::new(
        home.path().join("logs"),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    ));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_os_process(Arc::clone(&os_runner))
        .with_model(model);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "fast-task-drain-session",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Repeatedly spawn short-lived background tasks while calling `daemon.drain` to verify the
    // atomic `pending_exit_deliveries` handoff eliminates any false-zero gap between reaping and
    // `enqueue_session_work`.
    for round in 0..5usize {
        let task = os_runner
            .spawn_background(BashRunRequest {
                session_id: SessionId::from(sid.as_str()),
                call_id: format!("call-fast-drain-{round}"),
                command: format!("sleep 0.03 && echo fast-drain-{round}"),
                cwd: repo.path().to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: true,
                direnv_mode: None,
                stdin_open: None,
            })
            .await
            .expect("spawn background task");

        let drain = client
            .call("daemon.drain", json!({ "timeout_ms": 15_000 }))
            .await
            .expect("daemon.drain");
        assert_eq!(drain["drained"], json!(true), "round {round}");
        assert_eq!(drain["running_tasks"], json!(0), "round {round}");
        assert_eq!(drain["revive_count"], json!(1), "round {round}");

        let manifest: DrainReviveManifest = serde_json::from_str(
            &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
                .expect("read drain_revive.json"),
        )
        .expect("parse drain_revive.json");
        assert!(
            manifest.entries.iter().any(|e| {
                e.session_id.as_str() == sid
                    && e.pending_work.iter().any(|w| {
                        matches!(w, DrainReviveWork::TaskCompleted { task: t, .. } if t.id == task.id)
                    })
            }),
            "round {round}: drain_revive.json missing TaskCompleted for {}: {:?}",
            task.id,
            manifest.entries
        );
    }

    // Also verify clean shutdown drains any buffered task exit into `drain_revive.json` rather
    // than aborting the task-exit supervisor before `state.shutdown()` writes the final manifest.
    let final_task = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from(sid.as_str()),
            call_id: "call-shutdown-buffered".to_owned(),
            command: "echo shutdown-buffered-ok".to_owned(),
            cwd: repo.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn final task");

    // Wait until the OS reaper marks the task Exited (exit notification is now buffered or routed),
    // then immediately trigger server shutdown while draining.
    wait_for_condition(Duration::from_secs(15), || {
        let runner = Arc::clone(&os_runner);
        let tid = final_task.id.clone();
        async move {
            runner
                .list_tasks(None)
                .into_iter()
                .find(|t| t.id == tid)
                .is_some_and(|t| t.state != TaskState::Running)
        }
    })
    .await;

    drop(client);
    running.shutdown().await.expect("clean shutdown");

    let final_manifest: DrainReviveManifest = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
            .expect("read final drain_revive.json"),
    )
    .expect("parse final drain_revive.json");
    assert!(
        final_manifest.entries.iter().any(|e| {
            e.session_id.as_str() == sid
                && e.pending_work.iter().any(|w| {
                    matches!(
                        w,
                        DrainReviveWork::TaskCompleted { task: t, .. } if t.id == final_task.id
                    )
                })
        }),
        "shutdown must flush buffered TaskCompleted for {} into drain_revive.json: {:?}",
        final_task.id,
        final_manifest.entries
    );
}

#[tokio::test]
async fn daemon_drain_waits_for_post_turn_fault_alert_and_event_flush() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("fault-during-drain")));
    model.push_script(
        "fault-during-drain",
        Err(CoreError::Model("fatal provider crash".to_owned())),
    );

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
                "title": "Drain Fault Swarm",
                "swarm_id": "drain-fault-swarm",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = "drain-fault-swarm".to_owned();
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord session_id")
        .to_owned();

    // Register notified waiter BEFORE `swarm.add` so we never miss `notify_waiters()`.
    let entered = model.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    let added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-a",
                "workspace_mode": "inherit",
                "brief": "fault-during-drain",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = added["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();

    // Wait until worker-a is deterministically inside the gated model call.
    tokio::time::timeout(Duration::from_secs(15), entered)
        .await
        .expect("worker entered gated turn");

    // Start `daemon.drain` concurrently while worker-a is in-flight.
    let drain_sock = running.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&drain_sock).await.expect("connect");
        c.call("daemon.drain", json!({ "timeout_ms": 15_000 }))
            .await
            .expect("daemon.drain")
    });

    wait_for_condition(Duration::from_secs(15), || {
        let s = Arc::clone(&state);
        async move { s.is_draining() }
    })
    .await;

    // Release the worker turn so it fails with `CoreError::Model`, triggering flush_session_events,
    // TurnError publication, P0.4 `post_worker_turn_error_alert`, and `Working -> Waiting`.
    model.release_notify.notify_waiters();

    let drain_resp = tokio::time::timeout(Duration::from_secs(20), drain_task)
        .await
        .expect("drain finished")
        .expect("drain join");
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(drain_resp["active_turns"], json!(0));

    // IMMEDIATELY upon `daemon.drain` returning (no extra wait):
    // 1. P0.4 fault alert must ALREADY be persisted on the board.
    let board = client
        .call("board.tail", json!({ "swarm_id": swarm_id }))
        .await
        .expect("board.tail");
    let messages = board["messages"].as_array().expect("messages array");
    assert!(
        messages.iter().any(|m| {
            m["from"].as_str() == Some("worker-a")
                && m["body"].as_str().is_some_and(|b| {
                    b.contains("[daemon fault alert]") && b.contains("@coordinator")
                })
        }),
        "P0.4 fault alert must be persisted before daemon.drain returns: {messages:?}"
    );

    // 2. Worker-a must ALREADY have transitioned to `Waiting`.
    let status = client
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("swarm.status");
    assert_eq!(member_state(&status, "worker-a"), MemberState::Waiting);

    // 3. Coordinator's SwarmMention from the P0.4 fault alert must ALREADY be in drain_revive.json.
    let manifest: DrainReviveManifest = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
            .expect("read drain_revive.json"),
    )
    .expect("parse drain_revive.json");
    assert!(
        manifest.entries.iter().any(|e| {
            e.session_id.as_str() == coord_sid
                && e.pending_work
                    .iter()
                    .any(|w| matches!(w, DrainReviveWork::SwarmMention { .. }))
        }),
        "coordinator SwarmMention from P0.4 alert must be persisted in drain_revive.json: {:?}",
        manifest.entries
    );

    // 4. Worker's TurnError event must ALREADY be published in EventHub.
    let sub = state.subscribe_events(
        EventScope::Session(SessionId::from(worker_sid.as_str())),
        Some(0),
    );
    assert!(
        sub.replay_events.iter().any(|env| matches!(
            &env.event,
            DaemonEvent::TurnError { session_id, message }
                if session_id.as_str() == worker_sid && message.contains("fatal provider crash")
        )),
        "TurnError event must be flushed before daemon.drain returns: {:?}",
        sub.replay_events
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn daemon_drain_preserves_popped_work_when_agent_lock_contended() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(GatedModelClient::new(Some("compact-lock-gate")));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model.clone());
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "contended-agent-lock",
            }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Seed one turn so compaction has history to summarize.
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed-history", "wait": true }),
        )
        .await
        .expect("seed prompt");

    // Hold `record.agent.lock().await` deterministically via a gated `session.compact` call.
    // Register the `Notify` waiter BEFORE spawning so we never miss `notify_waiters()`.
    let entered = model.entered_notify.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();

    let compact_sock = running.socket_path().to_path_buf();
    let compact_sid = sid.clone();
    let compact_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&compact_sock)
            .await
            .expect("connect");
        c.call(
            "session.compact",
            json!({ "session_id": compact_sid, "focus": "compact-lock-gate" }),
        )
        .await
        .expect("session.compact")
    });

    tokio::time::timeout(Duration::from_secs(15), entered)
        .await
        .expect("compact acquired agent lock and hit gate");

    // Enqueue a prompt while `record.agent` is held by compaction. `run_session_driver` pops
    // `next_work` from `dispatch.inbox` and blocks awaiting `record.agent.lock().await` with
    // `dispatch.running == true` and `dispatch.in_turn == false`.
    client
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "prompt-under-contended-lock",
                "wait": false,
            }),
        )
        .await
        .expect("enqueue prompt");

    // Yield briefly so the spawned driver reaches `record.agent.lock().await`.
    tokio::task::yield_now().await;

    // A short `daemon.drain` MUST wait for the active driver (reporting timed_out: true,
    // active_turns: 1) rather than returning early and dropping the popped work item!
    let short_drain = client
        .call("daemon.drain", json!({ "timeout_ms": 80 }))
        .await
        .expect("short drain");
    assert_eq!(short_drain["drained"], json!(false));
    assert_eq!(short_drain["timed_out"], json!(true));
    assert_eq!(short_drain["active_turns"], json!(1));

    // Now start a full drain and release compaction; the driver must acquire `record.agent`,
    // observe `is_draining() == true`, push `"prompt-under-contended-lock"` back into
    // `dispatch.inbox`, and exit so `daemon.drain` persists it into `drain_revive.json`.
    let drain_sock = running.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&drain_sock).await.expect("connect");
        c.call("daemon.drain", json!({ "timeout_ms": 15_000 }))
            .await
            .expect("full drain")
    });

    model.release_notify.notify_waiters();
    compact_task.await.expect("compact join");

    let full_drain = tokio::time::timeout(Duration::from_secs(5), drain_task)
        .await
        .expect("full drain finished")
        .expect("full drain join");
    assert_eq!(full_drain["drained"], json!(true));
    assert_eq!(full_drain["timed_out"], json!(false));
    assert_eq!(full_drain["active_turns"], json!(0));
    assert_eq!(full_drain["revive_count"], json!(1));

    // Verify the popped prompt was NOT executed while draining and IS preserved in drain_revive.json!
    assert!(
        !model
            .requests()
            .iter()
            .any(|r| GatedModelClient::request_text(r).contains("prompt-under-contended-lock")),
        "popped prompt must not execute after drain begins"
    );
    let manifest: DrainReviveManifest = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
            .expect("read drain_revive.json"),
    )
    .expect("parse drain_revive.json");
    assert_eq!(manifest.entries.len(), 1);
    assert!(
        manifest.entries[0].pending_work.iter().any(|w| matches!(
            w,
            DrainReviveWork::Prompt { text, .. } if text == "prompt-under-contended-lock"
        )),
        "popped work item must be pushed back and persisted in drain_revive.json: {:?}",
        manifest.entries[0].pending_work
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn clean_drain_worker_completion_posts_notice_and_wakes_coordinator_post_restart() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Daemon #1: coordinator completes its initial turn and settles to Waiting; worker-1's turn
    // is gated open until daemon.drain is active.
    let model1 = Arc::new(GatedModelClient::new(Some("worker-silent-drain-finish")));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon #1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect daemon #1");

    let swarm_resp = client1
        .call(
            "swarm.create",
            json!({
                "title": "Clean Drain Completion Swarm",
                "swarm_id": "sw-clean-drain-notice",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = swarm_resp["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coordinator sid")
        .to_owned();

    // Put coordinator cleanly into Waiting before spawning the worker.
    client1
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "coord-init-wait", "wait": true }),
        )
        .await
        .expect("coord init prompt");

    let worker_entered = model1.entered_notify.notified();
    tokio::pin!(worker_entered);
    worker_entered.as_mut().enable();

    client1
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-clean-drain-notice",
                "name": "worker-1",
                "workspace_mode": "inherit",
                "brief": "worker-silent-drain-finish",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    // Wait until worker-1's model turn is in-flight and gated.
    tokio::time::timeout(Duration::from_secs(10), worker_entered)
        .await
        .expect("worker-1 turn entered");

    // Start daemon.drain in a background task while worker-1 is actively running.
    let sock1 = running1.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock1)
            .await
            .expect("connect drain");
        c.call("daemon.drain", json!({ "timeout_ms": 15_000 }))
            .await
            .expect("daemon.drain")
    });

    wait_for_condition(Duration::from_secs(5), || {
        let c = &client1;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["draining"].as_bool())
                == Some(true)
        }
    })
    .await;

    // Release worker-1 so it completes cleanly WITHOUT mentioning @coordinator while draining!
    model1.release_notify.notify_waiters();
    let drain_resp = drain_task.await.expect("join drain");
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(drain_resp["active_turns"], json!(0));

    // Board MUST contain the automatic `[daemon completion notice]` addressed to @coordinator!
    let tail = client1
        .call(
            "board.tail",
            json!({ "swarm_id": "sw-clean-drain-notice", "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    let msgs = tail["messages"].as_array().expect("messages");
    assert!(
        msgs.iter().any(|m| {
            m["body"].as_str().is_some_and(|b| {
                b.contains("[daemon completion notice]") && b.contains("@coordinator")
            })
        }),
        "clean-drain worker completion MUST post [daemon completion notice]: {msgs:?}"
    );

    // `drain_revive.json` MUST contain coordinator's queued SwarmMention for post-restart wake!
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    let manifest: DrainReviveManifest =
        serde_json::from_str(&std::fs::read_to_string(&revive_path).expect("read drain_revive"))
            .expect("parse drain_revive");
    assert!(
        manifest.entries.iter().any(|e| {
            e.session_id.as_str() == coord_sid
                && e.member.as_deref() == Some("coordinator")
                && e.pending_work
                    .iter()
                    .any(|w| matches!(w, DrainReviveWork::SwarmMention { .. }))
        }),
        "coordinator wake must be persisted in drain_revive.json: {:?}",
        manifest.entries
    );

    drop(client1);
    running1.shutdown().await.expect("shutdown daemon #1");

    // Daemon #2 restarts on the same home_dir -> @coordinator MUST wake up automatically!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon #2")
        .spawn();

    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        async move {
            m.requests()
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("[daemon completion notice]"))
        }
    })
    .await;

    running2.shutdown().await.expect("shutdown daemon #2");
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_shutdown_terminates_active_foreground_and_background_bash_process_groups() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let fg_pid_file = repo.path().join("fg.pid");
    let fg_grandchild_pid_file = repo.path().join("fg_grandchild.pid");
    let bg_pid_file = repo.path().join("bg.pid");

    let fg_cmd = format!(
        "echo $$ > '{}' && (sleep 60 & echo $! > '{}' && wait)",
        fg_pid_file.display(),
        fg_grandchild_pid_file.display()
    );
    let bg_cmd = format!("echo $$ > '{}' && exec sleep 60", bg_pid_file.display());

    struct ScriptedTurnsModel {
        turns: Mutex<VecDeque<Vec<CoreResult<ModelStreamEvent>>>>,
    }

    #[async_trait]
    impl ModelClient for ScriptedTurnsModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
            let events = self.turns.lock().unwrap().pop_front().unwrap_or_else(|| {
                vec![Ok(ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("STOP".to_owned()),
                })]
            });
            Ok(Box::pin(stream::iter(events)))
        }
    }

    // Script a single model turn that starts a background task first, then blocks in foreground bash.
    let model = Arc::new(ScriptedTurnsModel {
        turns: Mutex::new(VecDeque::from(vec![
            vec![
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call_bg_sleep".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": bg_cmd, "background": true }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call_fg_sleep".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": fg_cmd, "wait_ms": 60_000 }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("STOP".to_owned()),
                }),
            ],
            vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "done".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("STOP".to_owned()),
                }),
            ],
        ])),
    });

    let os_runner = Arc::new(
        OsProcessRunner::new(
            home.path().join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_kill_grace_ms(100),
    );
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_os_process(os_runner);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let sid = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "orphan-check" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "spawn fg and bg", "wait": false }),
        )
        .await
        .expect("session.prompt");

    // Wait until all 3 PIDs (bg child, fg child, fg grandchild) are written and alive.
    let read_pid = |p: &Path| -> Option<i32> {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
    };
    wait_for_condition(Duration::from_secs(10), || {
        let fg = fg_pid_file.clone();
        let fg_gc = fg_grandchild_pid_file.clone();
        let bg = bg_pid_file.clone();
        async move {
            read_pid(&fg).is_some() && read_pid(&fg_gc).is_some() && read_pid(&bg).is_some()
        }
    })
    .await;

    let fg_pid = read_pid(&fg_pid_file).expect("fg pid");
    let fg_gc_pid = read_pid(&fg_grandchild_pid_file).expect("fg grandchild pid");
    let bg_pid = read_pid(&bg_pid_file).expect("bg pid");

    let is_alive = |pid: i32| -> bool {
        // SAFETY: signal 0 only checks process existence.
        unsafe { libc::kill(pid, 0) == 0 }
    };
    assert!(is_alive(fg_pid), "fg child must be alive before shutdown");
    assert!(
        is_alive(fg_gc_pid),
        "fg grandchild must be alive before shutdown"
    );
    assert!(is_alive(bg_pid), "bg child must be alive before shutdown");

    drop(client);
    running.shutdown().await.expect("daemon shutdown");

    // All foreground + grandchild + background processes MUST be dead (0 PID-1 orphans!).
    assert!(
        !is_alive(fg_pid),
        "foreground bash child {fg_pid} leaked as orphan after DaemonState::shutdown"
    );
    assert!(
        !is_alive(fg_gc_pid),
        "foreground bash grandchild {fg_gc_pid} leaked as orphan after DaemonState::shutdown"
    );
    assert!(
        !is_alive(bg_pid),
        "background bash child {bg_pid} leaked as orphan after DaemonState::shutdown"
    );
}

#[tokio::test]
async fn transient_retry_interrupted_by_drain_persists_run_existing_head_and_resumes_post_restart()
{
    struct FailOnceTransientModel {
        entered: Arc<Notify>,
        calls: Mutex<usize>,
    }

    #[async_trait]
    impl ModelClient for FailOnceTransientModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
            let mut n = self.calls.lock().unwrap();
            *n += 1;
            self.entered.notify_waiters();
            Err(CoreError::Model(
                "Gemini API server error (HTTP 503): service unavailable".to_owned(),
            ))
        }
    }

    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let entered = Arc::new(Notify::new());
    let model1 = Arc::new(FailOnceTransientModel {
        entered: Arc::clone(&entered),
        calls: Mutex::new(0),
    });
    let cfg1 = DaemonConfig::for_home_dir(home.path())
        .with_model(model1.clone())
        .with_transient_retry_base_backoff_ms(10_000);
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon #1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect daemon #1");

    let sid = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "f2-c7" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let attempt1_done = entered.notified();
    tokio::pin!(attempt1_done);
    attempt1_done.as_mut().enable();

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "retry-survives-drain", "wait": false }),
        )
        .await
        .expect("session.prompt");

    tokio::time::timeout(Duration::from_secs(5), attempt1_done)
        .await
        .expect("attempt 1 entered");
    let drain_resp = tokio::time::timeout(
        Duration::from_secs(3),
        client1.call("daemon.drain", json!({ "timeout_ms": 5_000 })),
    )
    .await
    .expect("drain finished promptly")
    .expect("drain ok");
    assert_eq!(drain_resp["drained"], json!(true));
    assert_eq!(drain_resp["active_turns"], json!(0));

    // F2-C7: `drain_revive.json` MUST contain `RunExistingHead` for the interrupted retry!
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    let manifest: DrainReviveManifest =
        serde_json::from_str(&std::fs::read_to_string(&revive_path).expect("read revive"))
            .expect("parse revive");
    assert!(
        manifest.entries.iter().any(|e| {
            e.session_id.as_str() == sid
                && e.pending_work
                    .iter()
                    .any(|w| matches!(w, DrainReviveWork::RunExistingHead { .. }))
        }),
        "F2-C7: interrupted retry must be persisted as RunExistingHead: {:?}",
        manifest.entries
    );

    drop(client1);
    running1.shutdown().await.expect("shutdown daemon #1");

    // Restart daemon #2 with a healthy model -> interrupted turn MUST resume automatically!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon #2")
        .spawn();

    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        async move {
            m.requests()
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("retry-survives-drain"))
        }
    })
    .await;

    running2.shutdown().await.expect("shutdown daemon #2");
}

#[tokio::test]
async fn cancel_drain_is_idempotent_and_revive_skips_stopped_members() {
    use epsilon_daemon::DrainReviveEntry;
    use epsilon_proto::SwarmId;

    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(GatedModelClient::new(None));
    let cfg1 = DaemonConfig::for_home_dir(home.path()).with_model(model1.clone());
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon #1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect daemon #1");

    // 1. cancel_drain without drain_id fails closed (`INVALID_DRAIN_ID`, F2-C7).
    let missing_id_err = client1
        .call("daemon.drain", json!({ "cancel_drain": true }))
        .await
        .expect_err("cancel_drain without drain_id must fail closed");
    assert!(
        missing_id_err.to_string().contains("INVALID_DRAIN_ID"),
        "expected INVALID_DRAIN_ID, got: {missing_id_err}"
    );

    // Enter drain, then call cancel_drain twice with matching drain_id: first cancels (`true`),
    // second is an idempotent no-op (`false`).
    let drained = client1
        .call("daemon.drain", json!({ "timeout_ms": 5_000 }))
        .await
        .expect("drain");
    assert_eq!(drained["drained"], json!(true));
    let drain_id = drained["drain_id"].as_u64().expect("drain_id");

    let cancel1 = client1
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": drain_id }),
        )
        .await
        .expect("first cancel_drain");
    assert_eq!(cancel1["cancelled"], json!(true));
    assert_eq!(cancel1["draining"], json!(false));

    let cancel2 = client1
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": drain_id }),
        )
        .await
        .expect("second cancel_drain");
    assert_eq!(cancel2["cancelled"], json!(false));
    assert_eq!(cancel2["draining"], json!(false));

    // 2. Create swarm with `worker-stopped-explicit`, `worker-stopped-legacy`, and `worker-live`.
    client1
        .call(
            "swarm.create",
            json!({
                "title": "Stopped Skip Swarm",
                "swarm_id": "sw-skip-stopped",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let mut sids = BTreeMap::new();
    for name in [
        "worker-stopped-explicit",
        "worker-stopped-legacy",
        "worker-live",
    ] {
        let resp = client1
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "sw-skip-stopped",
                    "name": name,
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        let sid = resp["members"][0]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned();
        sids.insert(name.to_owned(), sid);
    }

    drop(client1);
    running1.shutdown().await.expect("shutdown daemon #1");

    // Persist `worker-stopped-explicit` and `worker-stopped-legacy` as `Stopped` on disk so
    // disposition-preserving reload recognizes them as genuinely terminal (`LB-5`, `INV-W2`).
    let roster_path = home.path().join("swarms/sw-skip-stopped/roster.json");
    let mut roster_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&roster_path).expect("read roster"))
            .expect("parse roster");
    roster_json["members"]["worker-stopped-explicit"]["state"] = json!("stopped");
    roster_json["members"]["worker-stopped-explicit"]["disposition"] =
        json!({ "disposition": "stopped", "reason": "explicitly stopped" });
    roster_json["members"]["worker-stopped-legacy"]["state"] = json!("stopped");
    std::fs::write(
        &roster_path,
        serde_json::to_vec_pretty(&roster_json).unwrap(),
    )
    .expect("write roster");

    // Write a drain_revive.json containing:
    // - `worker-stopped-explicit` with `member_state: Some(MemberState::Stopped)` -> MUST SKIP!
    // - `worker-stopped-legacy` with `member_state: None` (persisted Stopped on disk) -> MUST SKIP!
    // - `worker-live` with `member_state: Some(MemberState::Working)` -> MUST REVIVE!
    let manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 1,
        entries: vec![
            DrainReviveEntry {
                session_id: SessionId::from(sids["worker-stopped-explicit"].clone()),
                swarm_id: Some(SwarmId::from("sw-skip-stopped")),
                member: Some("worker-stopped-explicit".to_owned()),
                member_state: Some(MemberState::Stopped),
                scope_id: None,
                mesh_replicated: false,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:1:explicit:0".to_owned(),
                    text: "must-not-run-explicit-stopped".to_owned(),
                    mode: epsilon_proto::PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
            DrainReviveEntry {
                session_id: SessionId::from(sids["worker-stopped-legacy"].clone()),
                swarm_id: Some(SwarmId::from("sw-skip-stopped")),
                member: Some("worker-stopped-legacy".to_owned()),
                member_state: None,
                scope_id: None,
                mesh_replicated: false,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:1:legacy:0".to_owned(),
                    text: "must-not-run-legacy-stopped".to_owned(),
                    mode: epsilon_proto::PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
            DrainReviveEntry {
                session_id: SessionId::from(sids["worker-live"].clone()),
                swarm_id: Some(SwarmId::from("sw-skip-stopped")),
                member: Some("worker-live".to_owned()),
                member_state: Some(MemberState::Working),
                scope_id: None,
                mesh_replicated: false,
                queued_prompts: vec![],
                pending_work: vec![DrainReviveWork::Prompt {
                    revive_op_id: "revive:1:live:0".to_owned(),
                    text: "must-run-live-worker".to_owned(),
                    mode: epsilon_proto::PromptMode::FollowUp,
                    expected_epoch: None,
                }],
            },
        ],
    };
    let revive_path = home.path().join(DRAIN_REVIVE_FILENAME);
    std::fs::write(&revive_path, serde_json::to_vec_pretty(&manifest).unwrap())
        .expect("write manifest");

    // Boot daemon #2 -> ONLY `worker-live` may revive; both stopped members MUST stay Stopped!
    let model2 = Arc::new(GatedModelClient::new(None));
    let cfg2 = DaemonConfig::for_home_dir(home.path()).with_model(model2.clone());
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon #2")
        .spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect daemon #2");

    wait_for_condition(Duration::from_secs(10), || {
        let m = model2.clone();
        async move {
            m.requests()
                .iter()
                .any(|r| GatedModelClient::request_text(r).contains("must-run-live-worker"))
        }
    })
    .await;

    // Wait until live worker finishes and check that zero requests ran for stopped members.
    wait_for_condition(Duration::from_secs(5), || {
        let c = &client2;
        async move {
            c.call("daemon.info", json!({}))
                .await
                .ok()
                .and_then(|v| v["active_turns"].as_u64())
                == Some(0)
        }
    })
    .await;

    let all_texts: Vec<String> = model2
        .requests()
        .iter()
        .map(GatedModelClient::request_text)
        .collect();
    assert!(
        !all_texts
            .iter()
            .any(|t| t.contains("must-not-run-explicit-stopped")),
        "explicit MemberState::Stopped agent was resurrected: {all_texts:?}"
    );
    assert!(
        !all_texts
            .iter()
            .any(|t| t.contains("must-not-run-legacy-stopped")),
        "legacy MemberState::Stopped agent was resurrected: {all_texts:?}"
    );

    let status = client2
        .call("swarm.status", json!({ "swarm_id": "sw-skip-stopped" }))
        .await
        .expect("swarm.status");
    assert_eq!(
        status["roster"]["members"]["worker-stopped-explicit"]["state"],
        json!("stopped")
    );
    assert_eq!(
        status["roster"]["members"]["worker-stopped-legacy"]["state"],
        json!("stopped")
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown daemon #2");
}

#[tokio::test]
async fn session_cancel_on_hung_model_stream_returns_promptly_and_unblocks_swarm_kill() {
    struct ForeverHungModel {
        entered: Arc<Notify>,
    }

    #[async_trait]
    impl ModelClient for ForeverHungModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
            self.entered.notify_waiters();
            futures::future::pending::<CoreResult<ModelEventStream>>().await
        }
    }

    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let entered = Arc::new(Notify::new());
    let model = Arc::new(ForeverHungModel {
        entered: Arc::clone(&entered),
    });
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "title": "Hung Cancel Swarm",
                "swarm_id": "sw-hung-cancel",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    entered_wait.as_mut().enable();

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-hung-cancel",
                "name": "worker-hung",
                "workspace_mode": "inherit",
                "brief": "hang forever on model stream",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add");

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("worker-hung entered hung stream_turn");

    // `swarm.kill` cancels the hung model stream and acquires `record.agent.lock()` — previously
    // deadlocked forever; now MUST complete promptly!
    let kill_started = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(2),
        client.call(
            "swarm.kill",
            json!({ "swarm_id": "sw-hung-cancel", "member": "worker-hung", "force": true }),
        ),
    )
    .await
    .expect("swarm.kill must NOT deadlock on hung model stream")
    .expect("swarm.kill ok");
    assert!(
        kill_started.elapsed() < Duration::from_secs(1),
        "swarm.kill took too long: {:?}",
        kill_started.elapsed()
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn session_cancel_and_swarm_kill_unblock_hung_session_compact() {
    struct HungCompactModel {
        compact_entered: Arc<Notify>,
    }

    #[async_trait]
    impl ModelClient for HungCompactModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let is_compact = req
                .system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("compaction summary"));
            if is_compact {
                self.compact_entered.notify_waiters();
                return futures::future::pending::<CoreResult<ModelEventStream>>().await;
            }
            Ok(Box::pin(stream::iter(vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "ok".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }

    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let compact_entered = Arc::new(Notify::new());
    let model = Arc::new(HungCompactModel {
        compact_entered: Arc::clone(&compact_entered),
    });
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(model);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // 1. Solo session: hung `session.compact` must be unblocked promptly by `session.cancel`.
    let sid = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "hung-compact-solo" }),
        )
        .await
        .expect("session.create")["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "seed history", "wait": true }),
        )
        .await
        .expect("seed prompt");

    let entered1 = compact_entered.notified();
    tokio::pin!(entered1);
    entered1.as_mut().enable();

    let sock1 = running.socket_path().to_path_buf();
    let sid_clone = sid.clone();
    let compact_task1 = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock1).await.expect("connect");
        c.call("session.compact", json!({ "session_id": sid_clone }))
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), entered1)
        .await
        .expect("solo session.compact entered hung model stream");

    let cancel_started = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(3),
        client.call(
            "session.cancel",
            json!({ "session_id": sid, "reason": "abort hung compact" }),
        ),
    )
    .await
    .expect("session.cancel must not deadlock on hung session.compact")
    .expect("session.cancel ok");

    let compact_res1 = tokio::time::timeout(Duration::from_secs(3), compact_task1)
        .await
        .expect("hung session.compact must return promptly after session.cancel")
        .expect("join compact task");
    assert!(
        compact_res1.is_err(),
        "cancelled compaction must return error, got {compact_res1:?}"
    );
    assert!(
        cancel_started.elapsed() < Duration::from_secs(4),
        "session.cancel on hung compact took too long: {:?}",
        cancel_started.elapsed()
    );

    // 2. Swarm worker: hung `session.compact` must be unblocked promptly by `swarm.kill`.
    client
        .call(
            "swarm.create",
            json!({
                "title": "Hung Compact Swarm",
                "swarm_id": "sw-hung-compact",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let worker_sid = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-hung-compact",
                "name": "worker-compact",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add")["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    client
        .call(
            "session.prompt",
            json!({ "session_id": worker_sid, "text": "seed worker history", "wait": true }),
        )
        .await
        .expect("seed worker prompt");

    let entered2 = compact_entered.notified();
    tokio::pin!(entered2);
    entered2.as_mut().enable();

    let sock2 = running.socket_path().to_path_buf();
    let wsid_clone = worker_sid.clone();
    let compact_task2 = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2).await.expect("connect");
        c.call("session.compact", json!({ "session_id": wsid_clone }))
            .await
    });

    tokio::time::timeout(Duration::from_secs(5), entered2)
        .await
        .expect("worker session.compact entered hung model stream");

    let kill_started = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(3),
        client.call(
            "swarm.kill",
            json!({ "swarm_id": "sw-hung-compact", "member": "worker-compact", "force": true }),
        ),
    )
    .await
    .expect("swarm.kill must not deadlock on hung session.compact")
    .expect("swarm.kill ok");

    let compact_res2 = tokio::time::timeout(Duration::from_secs(3), compact_task2)
        .await
        .expect("worker session.compact must return promptly after swarm.kill")
        .expect("join worker compact task");
    assert!(
        compact_res2.is_err(),
        "killed compaction must return error, got {compact_res2:?}"
    );
    // Must complete strictly faster than `SWARM_KILL_AGENT_LOCK_TIMEOUT` (5s), proving
    // cancellation unblocked `session.compact` rather than hitting the lock-wait timeout.
    assert!(
        kill_started.elapsed() < Duration::from_secs(4),
        "swarm.kill on hung compact took too long: {:?}",
        kill_started.elapsed()
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}
