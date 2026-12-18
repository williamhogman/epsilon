//! Deterministic integration tests for `--ephemeral` auto-retire (`PR-09`) and event-driven
//! `events.subscribe` swarm wait transitions (zero busy-polling, zero live API calls `[D8]`).

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    CoreTool, DaemonEvent, EventScope, MemberState, SwarmId, SwarmRoster, TokenUsage, ToolCall,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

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

fn bash_tool_call_events(call_id: &str, command: &str) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": command }),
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

type ScriptedEvents = Vec<CoreResult<ModelStreamEvent>>;

struct TurnGate {
    entered_tx: watch::Sender<bool>,
    release_rx: watch::Receiver<bool>,
    triggered: bool,
}

struct GateHandle {
    entered_rx: watch::Receiver<bool>,
    release_tx: watch::Sender<bool>,
}

impl GateHandle {
    async fn wait_entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(10), self.entered_rx.wait_for(|&v| v))
            .await
            .expect("timed out waiting for gated turn to enter")
            .expect("gate entered watch closed");
    }

    fn release(&self) {
        self.release_tx.send_replace(true);
    }
}

struct ScriptedGateModelClient {
    gates: Mutex<BTreeMap<String, TurnGate>>,
    scripts: Mutex<Vec<(String, VecDeque<CoreResult<ScriptedEvents>>)>>,
}

impl ScriptedGateModelClient {
    fn new() -> Self {
        Self {
            gates: Mutex::new(BTreeMap::new()),
            scripts: Mutex::new(Vec::new()),
        }
    }

    fn add_gate(&self, needle: &str) -> GateHandle {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        self.gates.lock().unwrap_or_else(|p| p.into_inner()).insert(
            needle.to_owned(),
            TurnGate {
                entered_tx,
                release_rx,
                triggered: false,
            },
        );
        GateHandle {
            entered_rx,
            release_tx,
        }
    }

    fn push_script(&self, needle: &str, response: CoreResult<ScriptedEvents>) {
        let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, q)) = guard.iter_mut().find(|(k, _)| k == needle) {
            q.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((needle.to_owned(), q));
        }
    }

    fn request_text(req: &ModelRequest) -> String {
        let mut out = String::new();
        if let Some(sys) = &req.system_instruction {
            out.push_str(sys);
            out.push('\n');
        }
        for msg in &req.contents {
            for part in &msg.parts {
                if let ModelPart::Text { text, .. } = part {
                    out.push_str(text);
                    out.push('\n');
                }
            }
        }
        out
    }
}

#[async_trait]
impl ModelClient for ScriptedGateModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let full_text = Self::request_text(&req);

        let gate_rx = {
            let mut gates = self.gates.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, gate) in gates.iter_mut() {
                if !gate.triggered && full_text.contains(needle.as_str()) {
                    gate.triggered = true;
                    gate.entered_tx.send_replace(true);
                    found = Some(gate.release_rx.clone());
                    break;
                }
            }
            found
        };

        if let Some(mut release_rx) = gate_rx {
            let _ = release_rx.wait_for(|&v| v).await;
        }

        let scripted = {
            let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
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

        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("done")))),
        }
    }
}

async fn start_daemon(
    model: Arc<ScriptedGateModelClient>,
) -> (
    TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    epsilon_daemon::RunningDaemon,
    RpcClient,
) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model)
        .with_enable_iroh_inbound_supervisor(false);
    let socket_path = config.socket_path.clone();
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let running = server.spawn();
    let client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect rpc client");
    (tmp, home_dir, repo_dir, running, client)
}

async fn fetch_roster(client: &RpcClient, swarm_id: &str) -> SwarmRoster {
    let val = client
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("swarm.status");
    serde_json::from_value(val["roster"].clone()).expect("parse SwarmRoster")
}

#[tokio::test]
async fn ephemeral_inherit_worker_auto_retires_cleanly_and_stays_waiting_on_turn_error() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut clean_gate = model.add_gate("CLEAN_EPHEMERAL_BRIEF");
    let mut fault_gate = model.add_gate("FAULT_EPHEMERAL_BRIEF");
    model.push_script(
        "CLEAN_EPHEMERAL_BRIEF",
        Ok(ok_text_events("ephemeral clean result")),
    );
    model.push_script(
        "FAULT_EPHEMERAL_BRIEF",
        Err(CoreError::Model("simulated provider 503".to_owned())),
    );

    let (_tmp, home_dir, repo_dir, running, client) = start_daemon(Arc::clone(&model)).await;

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-eph",
                "title": "Ephemeral Test",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");

    // Subscribe BEFORE spawning so zero transitions can race past.
    let (_ack, mut rx) = client
        .subscribe(EventScope::Swarm(SwarmId::from("sw-eph")), None)
        .await
        .expect("subscribe swarm");

    // 1. Spawn an `--ephemeral` worker in Inherit mode and verify it stays Working while gated.
    let added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-eph",
                "name": "w-clean",
                "workspace_mode": "inherit",
                "ephemeral": true,
                "brief": "CLEAN_EPHEMERAL_BRIEF",
            }),
        )
        .await
        .expect("swarm.add w-clean");
    assert_eq!(added["members"][0]["ephemeral"], json!(true));
    assert_eq!(added["members"][0]["state"], json!("working"));

    clean_gate.wait_entered().await;
    let mid_roster = fetch_roster(&client, "sw-eph").await;
    assert_eq!(mid_roster.members["w-clean"].state, MemberState::Working);
    assert!(mid_roster.members["w-clean"].ephemeral);

    // Release gate -> expect reactive `MemberStateChanged(Killed)` with ZERO polling!
    clean_gate.release();
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = rx.recv().await {
            if let DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } = env.event
                && swarm_id.as_str() == "sw-eph"
                && member == "w-clean"
                && state == MemberState::Killed
            {
                return;
            }
        }
        panic!("event stream closed before w-clean auto-retired");
    })
    .await
    .expect("timed out waiting for w-clean MemberStateChanged(Killed)");

    let after_clean = fetch_roster(&client, "sw-eph").await;
    assert_eq!(after_clean.members["w-clean"].state, MemberState::Killed);
    assert!(after_clean.members["w-clean"].ephemeral);

    // Verify roster.json on disk persisted `ephemeral: true` and `state: killed`.
    let roster_path = home_dir.join("swarms").join("sw-eph").join("roster.json");
    let disk_roster: SwarmRoster =
        serde_json::from_str(&std::fs::read_to_string(&roster_path).expect("read roster.json"))
            .expect("parse disk roster");
    assert_eq!(disk_roster.members["w-clean"].state, MemberState::Killed);
    assert!(disk_roster.members["w-clean"].ephemeral);

    // 2. Spawn an `--ephemeral` worker that hits a TurnError -> MUST stay Waiting (NOT Killed!).
    let fault_added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-eph",
                "name": "w-fault",
                "workspace_mode": "inherit",
                "ephemeral": true,
                "brief": "FAULT_EPHEMERAL_BRIEF",
            }),
        )
        .await
        .expect("swarm.add w-fault");
    let fault_sid = fault_added["members"][0]["session_id"]
        .as_str()
        .expect("fault session_id")
        .to_owned();

    // Also subscribe to w-fault's session scope to observe TurnError cleanly.
    client
        .call(
            "events.subscribe",
            json!({ "scope": EventScope::Session(fault_sid.clone().into()) }),
        )
        .await
        .expect("subscribe w-fault session");

    fault_gate.wait_entered().await;
    fault_gate.release();

    let mut saw_turn_error = false;
    let mut saw_waiting = false;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = rx.recv().await {
            match env.event {
                DaemonEvent::TurnError {
                    session_id,
                    message,
                } if session_id.as_str() == fault_sid => {
                    assert!(
                        message.contains("simulated provider 503"),
                        "unexpected TurnError message: {message}"
                    );
                    saw_turn_error = true;
                }
                DaemonEvent::MemberStateChanged {
                    swarm_id,
                    member,
                    state,
                } if swarm_id.as_str() == "sw-eph" && member == "w-fault" => {
                    assert_ne!(
                        state,
                        MemberState::Killed,
                        "faulted ephemeral worker must NOT be auto-retired"
                    );
                    if state == MemberState::Waiting {
                        saw_waiting = true;
                    }
                }
                _ => {}
            }
            if saw_turn_error && saw_waiting {
                return;
            }
        }
        panic!("event stream closed before w-fault settled to Waiting with TurnError");
    })
    .await
    .expect("timed out waiting for w-fault TurnError + Waiting");

    let after_fault = fetch_roster(&client, "sw-eph").await;
    assert_eq!(after_fault.members["w-fault"].state, MemberState::Waiting);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn ephemeral_worktree_dirty_file_protected_by_pr09_and_clean_worktree_retires() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut dirty_gate = model.add_gate("DIRTY_WORKTREE_BRIEF");
    model.push_script(
        "DIRTY_WORKTREE_BRIEF",
        Ok(bash_tool_call_events(
            "call-dirty-1",
            "printf 'precious uncommitted work' > dirty.txt",
        )),
    );
    model.push_script(
        "DIRTY_WORKTREE_BRIEF",
        Ok(ok_text_events("wrote dirty.txt")),
    );

    let mut clean_wt_gate = model.add_gate("CLEAN_WORKTREE_BRIEF");
    model.push_script(
        "CLEAN_WORKTREE_BRIEF",
        Ok(ok_text_events("no changes made")),
    );

    let (_tmp, _home_dir, repo_dir, running, client) = start_daemon(Arc::clone(&model)).await;

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-pr09",
                "title": "PR-09 Ephemeral Worktree",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");

    let (_ack, mut rx) = client
        .subscribe(EventScope::Swarm(SwarmId::from("sw-pr09")), None)
        .await
        .expect("subscribe swarm");

    // 1. Ephemeral worker in Worktree mode that dirties its worktree -> MUST stay Waiting!
    let dirty_added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-pr09",
                "name": "w-dirty",
                "workspace_mode": "worktree",
                "ephemeral": true,
                "brief": "DIRTY_WORKTREE_BRIEF",
            }),
        )
        .await
        .expect("swarm.add w-dirty");
    let dirty_ws = Path::new(
        dirty_added["members"][0]["workspace_path"]
            .as_str()
            .expect("workspace_path"),
    )
    .to_path_buf();

    dirty_gate.wait_entered().await;
    dirty_gate.release();

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = rx.recv().await {
            if let DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } = env.event
                && swarm_id.as_str() == "sw-pr09"
                && member == "w-dirty"
            {
                assert_ne!(
                    state,
                    MemberState::Killed,
                    "PR-09 violation: dirty ephemeral worktree was auto-retired!"
                );
                if state == MemberState::Waiting {
                    return;
                }
            }
        }
        panic!("stream closed before w-dirty transitioned to Waiting");
    })
    .await
    .expect("timed out waiting for w-dirty to stay Waiting");

    // Worktree and dirty file MUST remain 100% intact!
    let dirty_file = dirty_ws.join("dirty.txt");
    assert!(dirty_ws.exists(), "dirty worktree directory must survive");
    assert_eq!(
        std::fs::read_to_string(&dirty_file).expect("read dirty.txt"),
        "precious uncommitted work"
    );
    let roster_after_dirty = fetch_roster(&client, "sw-pr09").await;
    assert_eq!(
        roster_after_dirty.members["w-dirty"].state,
        MemberState::Waiting
    );

    // 2. Ephemeral worker in Worktree mode with a CLEAN worktree -> auto-retires cleanly to Killed!
    let clean_added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-pr09",
                "name": "w-clean-wt",
                "workspace_mode": "worktree",
                "ephemeral": true,
                "brief": "CLEAN_WORKTREE_BRIEF",
            }),
        )
        .await
        .expect("swarm.add w-clean-wt");
    let clean_ws = Path::new(
        clean_added["members"][0]["workspace_path"]
            .as_str()
            .expect("clean workspace_path"),
    )
    .to_path_buf();
    assert!(clean_ws.exists(), "clean worktree must exist while running");

    clean_wt_gate.wait_entered().await;
    clean_wt_gate.release();

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = rx.recv().await {
            if let DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } = env.event
                && swarm_id.as_str() == "sw-pr09"
                && member == "w-clean-wt"
                && state == MemberState::Killed
            {
                return;
            }
        }
        panic!("stream closed before w-clean-wt auto-retired");
    })
    .await
    .expect("timed out waiting for w-clean-wt auto-retire");

    let roster_after_clean = fetch_roster(&client, "sw-pr09").await;
    assert_eq!(
        roster_after_clean.members["w-clean-wt"].state,
        MemberState::Killed
    );
    assert!(
        !clean_ws.exists(),
        "clean worktree directory should be removed after auto-retire"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn ephemeral_rejects_persistent_conflict_and_preserves_lead_with_live_descendant() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut lead_gate = model.add_gate("EPHEMERAL_LEAD_BRIEF");
    model.push_script("EPHEMERAL_LEAD_BRIEF", Ok(ok_text_events("lead finished")));

    let (_tmp, _home_dir, repo_dir, running, client) = start_daemon(Arc::clone(&model)).await;

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-rules",
                "title": "Ephemeral Invariants",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");

    // 1. `--ephemeral` + `--persistent` MUST fail closed with INVALID_PARAMS.
    let err = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-rules",
                "name": "bad-worker",
                "ephemeral": true,
                "persistent_mode": true,
            }),
        )
        .await
        .expect_err("ephemeral + persistent_mode must fail closed");
    assert!(
        err.to_string().contains("mutually exclusive"),
        "unexpected error: {err}"
    );

    // 2. Ephemeral lead with a live non-killed descendant MUST NOT auto-retire while child lives.
    let (_ack, mut rx) = client
        .subscribe(EventScope::Swarm(SwarmId::from("sw-rules")), None)
        .await
        .expect("subscribe swarm");

    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-rules",
                "name": "lead",
                "workspace_mode": "inherit",
                "ephemeral": true,
                "brief": "EPHEMERAL_LEAD_BRIEF",
            }),
        )
        .await
        .expect("swarm.add lead");

    lead_gate.wait_entered().await;

    // Spawn a live child owned by `lead` before `lead` finishes its turn.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-rules",
                "requester": "lead",
                "name": "child",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add child under lead");

    lead_gate.release();

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = rx.recv().await {
            if let DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } = env.event
                && swarm_id.as_str() == "sw-rules"
                && member == "lead"
            {
                assert_ne!(
                    state,
                    MemberState::Killed,
                    "ephemeral lead with live descendant must NOT auto-retire"
                );
                if state == MemberState::Waiting {
                    return;
                }
            }
        }
        panic!("stream closed before lead settled to Waiting");
    })
    .await
    .expect("timed out waiting for lead to settle to Waiting");

    let roster = fetch_roster(&client, "sw-rules").await;
    assert_eq!(roster.members["lead"].state, MemberState::Waiting);
    assert_eq!(roster.members["child"].state, MemberState::Waiting);

    // Trying to toggle `persistent_mode: true` on ephemeral `lead` via `swarm.model` fails closed.
    let model_err = client
        .call(
            "swarm.model",
            json!({
                "swarm_id": "sw-rules",
                "member": "lead",
                "persistent_mode": true,
            }),
        )
        .await
        .expect_err("swarm.model persistent_mode on ephemeral worker must fail closed");
    assert!(
        model_err.to_string().contains("ephemeral"),
        "unexpected model_err: {model_err}"
    );

    // MUST-3: `session.set_model` and `session.set_tools` MUST also reject `persistent_mode: true`
    // fail-closed for an `--ephemeral` swarm worker session!
    let lead_sid = roster.members["lead"].session_id.as_str().to_owned();

    let set_model_flag_err = client
        .call(
            "session.set_model",
            json!({
                "session_id": lead_sid,
                "persistent_mode": true,
            }),
        )
        .await
        .expect_err("session.set_model persistent_mode=true on ephemeral worker must fail closed");
    assert!(
        set_model_flag_err.to_string().contains("ephemeral"),
        "unexpected set_model_flag_err: {set_model_flag_err}"
    );

    let set_model_cfg_err = client
        .call(
            "session.set_model",
            json!({
                "session_id": lead_sid,
                "model": {
                    "model": "gemini-4-neon",
                    "persistent_mode": true,
                },
            }),
        )
        .await
        .expect_err(
            "session.set_model with ModelConfig.persistent_mode=true on ephemeral worker must fail closed",
        );
    assert!(
        set_model_cfg_err.to_string().contains("ephemeral"),
        "unexpected set_model_cfg_err: {set_model_cfg_err}"
    );

    let set_tools_err = client
        .call(
            "session.set_tools",
            json!({
                "session_id": lead_sid,
                "persistent_mode": true,
            }),
        )
        .await
        .expect_err("session.set_tools persistent_mode=true on ephemeral worker must fail closed");
    assert!(
        set_tools_err.to_string().contains("ephemeral"),
        "unexpected set_tools_err: {set_tools_err}"
    );

    // Non-persistent tool toggle on the ephemeral worker session still succeeds cleanly.
    let tools_ok = client
        .call(
            "session.set_tools",
            json!({
                "session_id": lead_sid,
                "google_search": true,
            }),
        )
        .await
        .expect("non-persistent session.set_tools on ephemeral worker should succeed");
    assert_eq!(tools_ok["model"]["google_search"], json!(true));
    assert_eq!(tools_ok["model"]["persistent_mode"], json!(false));

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn reactive_swarm_events_deliver_working_to_waiting_without_polling() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut gate = model.add_gate("REACTIVE_WORKER_BRIEF");
    model.push_script("REACTIVE_WORKER_BRIEF", Ok(ok_text_events("completed")));

    let (_tmp, _home_dir, repo_dir, running, client) = start_daemon(Arc::clone(&model)).await;
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-react",
                "title": "Reactive Wait",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");

    let (_ack, mut rx) = client
        .subscribe(EventScope::Swarm(SwarmId::from("sw-react")), None)
        .await
        .expect("subscribe");

    let added: Value = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-react",
                "name": "worker-1",
                "brief": "REACTIVE_WORKER_BRIEF",
            }),
        )
        .await
        .expect("swarm.add");
    assert_eq!(added["members"][0]["state"], json!("working"));

    gate.wait_entered().await;
    gate.release();

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = rx.recv().await {
            if let DaemonEvent::MemberStateChanged {
                swarm_id,
                member,
                state,
            } = env.event
                && swarm_id.as_str() == "sw-react"
                && member == "worker-1"
                && state == MemberState::Waiting
            {
                return;
            }
        }
        panic!("stream closed before worker-1 settled");
    })
    .await
    .expect("timed out waiting for worker-1 MemberStateChanged(Waiting)");

    running.shutdown().await.expect("shutdown");
}
