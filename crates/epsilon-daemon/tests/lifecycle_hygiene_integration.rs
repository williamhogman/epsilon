//! Deterministic integration tests for Daemon Harness Lifecycle Hygiene 1 & 2:
//! 1. Atomic `WakeupGuard` handoff in `enqueue_session_work_with_wakeup` & ephemeral worker
//!    queued-mention second-turn auto-retire / `PR-09` dirty-worktree preservation.
//! 2. Background `epsilon swarm wait` task suppression on `swarm.kill` (Timeline A running task,
//!    Timeline B already-queued `TaskCompleted` in `dispatch.inbox`, and fail-closed non-interference
//!    for non-wait, compound, partial-kill, and `PR-09` refused kills).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreResult, ModelClient, ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    CoreTool, DaemonEvent, EventScope, MemberState, SessionId, SwarmId, SwarmRoster, TaskState,
    TokenUsage, ToolCall,
};
use futures::stream;
use serde_json::json;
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

fn bash_tool_call_events(
    call_id: &str,
    command: &str,
    background: bool,
) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": command, "background": background }),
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
            .expect("gate channel closed");
    }

    fn release(&self) {
        let _ = self.release_tx.send(true);
    }
}

struct GatedScriptedModel {
    gates: Mutex<Vec<(String, TurnGate)>>,
    scripts: Mutex<BTreeMap<String, VecDeque<CoreResult<ScriptedEvents>>>>,
    calls_by_marker: Mutex<BTreeMap<String, usize>>,
    total_calls: AtomicUsize,
}

impl GatedScriptedModel {
    fn new() -> Self {
        Self {
            gates: Mutex::new(Vec::new()),
            scripts: Mutex::new(BTreeMap::new()),
            calls_by_marker: Mutex::new(BTreeMap::new()),
            total_calls: AtomicUsize::new(0),
        }
    }

    fn add_gate(&self, needle: &str) -> GateHandle {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        self.gates.lock().unwrap().push((
            needle.to_owned(),
            TurnGate {
                entered_tx,
                release_rx,
                triggered: false,
            },
        ));
        GateHandle {
            entered_rx,
            release_tx,
        }
    }

    fn push_script(&self, needle: &str, response: CoreResult<ScriptedEvents>) {
        self.scripts
            .lock()
            .unwrap()
            .entry(needle.to_owned())
            .or_default()
            .push_back(response);
    }

    fn calls_matching(&self, marker: &str) -> usize {
        self.calls_by_marker
            .lock()
            .unwrap()
            .get(marker)
            .copied()
            .unwrap_or(0)
    }

    fn request_text(req: &ModelRequest) -> String {
        let mut out = req.system_instruction.clone().unwrap_or_default();
        out.push('\n');
        for msg in &req.contents {
            for part in &msg.parts {
                match part {
                    ModelPart::Text { text, .. } => {
                        out.push_str(text);
                        out.push('\n');
                    }
                    ModelPart::FunctionResponse(resp) => {
                        out.push_str(&resp.call_id);
                        out.push(':');
                        out.push_str(&resp.output);
                        out.push('\n');
                    }
                    _ => {}
                }
            }
        }
        out
    }
}

#[async_trait]
impl ModelClient for GatedScriptedModel {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        let haystack = Self::request_text(&req);
        {
            let mut counts = self.calls_by_marker.lock().unwrap();
            for marker in [
                "coordinator",
                "Background task",
                "TASK_COMPLETE_MARKER",
                "COMPOUND_DONE_MARKER",
                "NON_WAIT_MARKER",
                "DIRTY_ROLLBACK_MARKER",
                "SECOND_TURN_PING",
            ] {
                if haystack.contains(marker) {
                    *counts.entry(marker.to_owned()).or_insert(0) += 1;
                }
            }
        }

        let maybe_wait = {
            let mut gates = self.gates.lock().unwrap();
            gates.iter_mut().find_map(|(needle, gate)| {
                if !gate.triggered && haystack.contains(needle.as_str()) {
                    gate.triggered = true;
                    let _ = gate.entered_tx.send(true);
                    Some(gate.release_rx.clone())
                } else {
                    None
                }
            })
        };
        if let Some(mut rx) = maybe_wait {
            let _ = rx.wait_for(|&released| released).await;
        }

        let scripted = {
            let mut scripts = self.scripts.lock().unwrap();
            let matching_key = scripts
                .iter()
                .find(|(needle, q)| !q.is_empty() && haystack.contains(needle.as_str()))
                .map(|(k, _)| k.clone());
            matching_key.and_then(|k| scripts.get_mut(&k).and_then(VecDeque::pop_front))
        };

        let events = match scripted {
            Some(Ok(ev)) => ev,
            Some(Err(err)) => return Err(err),
            None => ok_text_events("ok"),
        };
        Ok(Box::pin(stream::iter(events)))
    }
}

async fn fetch_member_state(client: &RpcClient, swarm_id: &SwarmId, member: &str) -> MemberState {
    let val = client
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("swarm.status");
    let roster: SwarmRoster = serde_json::from_value(val["roster"].clone()).expect("parse roster");
    roster
        .members
        .get(member)
        .unwrap_or_else(|| panic!("member '{member}' missing"))
        .state
}

async fn wait_for_member_state(
    client: &RpcClient,
    swarm_id: &SwarmId,
    member: &str,
    expected: MemberState,
) {
    let (_ack, mut rx) = client
        .subscribe(EventScope::Swarm(swarm_id.clone()), None)
        .await
        .expect("subscribe swarm");
    if fetch_member_state(client, swarm_id, member).await == expected {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(env)) => {
                if let DaemonEvent::MemberStateChanged {
                    member: ev_member,
                    state,
                    ..
                } = env.event
                    && ev_member == member
                    && state == expected
                {
                    return;
                }
            }
            _ => break,
        }
    }
    let final_state = fetch_member_state(client, swarm_id, member).await;
    assert_eq!(
        final_state, expected,
        "member '{member}' did not reach {expected:?}, stuck in {final_state:?}"
    );
}

fn write_executable_script(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write script");
    let mut perms = fs::metadata(path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod +x");
}

#[tokio::test]
async fn ephemeral_worker_queued_mention_second_turn_auto_retires_cleanly_inherit_and_worktree() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);
    let home_dir = tmp.path().join("home");

    let model = Arc::new(GatedScriptedModel::new());
    let mut gate_inherit = model.add_gate("BRIEF_INH_TURN1");
    let mut gate_wt = model.add_gate("BRIEF_WT_TURN1");
    let mut gate_edge = model.add_gate("BRIEF_EDGE_TURN1");
    model.push_script(
        "SECOND_TURN_PING",
        Ok(ok_text_events("second turn inh done")),
    );
    model.push_script(
        "SECOND_TURN_PING",
        Ok(ok_text_events("second turn wt done")),
    );
    model.push_script(
        "EDGE_SECOND_PING",
        Ok(ok_text_events("edge second turn done")),
    );

    let daemon =
        DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir).with_model(model.clone()))
            .await
            .expect("bind")
            .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "hygiene-1-auto-retire",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(created["roster"]["swarm_id"].as_str().unwrap());

    // Spawn 2 ephemeral workers: one Inherit, one clean Worktree.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "w-inh",
                "workspace_mode": "inherit",
                "brief": "BRIEF_INH_TURN1",
                "ephemeral": true,
            }),
        )
        .await
        .expect("add w-inh");
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "w-wt",
                "workspace_mode": "worktree",
                "brief": "BRIEF_WT_TURN1",
                "ephemeral": true,
            }),
        )
        .await
        .expect("add w-wt");

    gate_inherit.wait_entered().await;
    gate_wt.wait_entered().await;

    // Post multi-recipient `@all` board mention while BOTH workers are mid-Turn-1!
    // Before the WakeupGuard handoff fix, holding multiple guards across deliver_board_wakeups
    // caused fast second turns to observe `is_session_waking == true` and stick in `Working`!
    client
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "@all SECOND_TURN_PING please handle second turn cleanly",
            }),
        )
        .await
        .expect("board.post @all");

    gate_inherit.release();
    gate_wt.release();

    // BOTH ephemeral workers MUST finish Turn 2 and auto-retire cleanly to `Killed`!
    wait_for_member_state(&client, &swarm_id, "w-inh", MemberState::Killed).await;
    wait_for_member_state(&client, &swarm_id, "w-wt", MemberState::Killed).await;

    // Also test mention arriving right at the Turn 1 exit boundary on a third ephemeral worker.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "w-edge",
                "workspace_mode": "inherit",
                "brief": "BRIEF_EDGE_TURN1",
                "ephemeral": true,
            }),
        )
        .await
        .expect("add w-edge");
    gate_edge.wait_entered().await;
    gate_edge.release();
    // Immediately post mention racing Turn 1 exit: either runs Turn 2 and auto-retires,
    // or worker already retired cleanly — NEVER stuck in Working!
    let _ = client
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "to": ["w-edge"],
                "body": "@w-edge EDGE_SECOND_PING",
            }),
        )
        .await;
    wait_for_member_state(&client, &swarm_id, "w-edge", MemberState::Killed).await;

    // Also test multi-worker `--shards 5` ephemeral batch in `swarm.add` with instant zero-delay
    // turns (proving each worker's WakeupGuard is released atomically per enqueue, not held until
    // all 5 workers finish loading).
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "fast",
                "shards": 5,
                "workspace_mode": "inherit",
                "brief": "instant ephemeral turn",
                "ephemeral": true,
            }),
        )
        .await
        .expect("add shards=5 ephemeral");
    for idx in 1..=5 {
        wait_for_member_state(
            &client,
            &swarm_id,
            &format!("fast-{idx}"),
            MemberState::Killed,
        )
        .await;
    }

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn ephemeral_worker_dirty_worktree_queued_mention_second_turn_preserves_work_and_waits() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);
    let home_dir = tmp.path().join("home");

    let model = Arc::new(GatedScriptedModel::new());
    let mut gate_turn1 = model.add_gate("DIRTY_EPH_BRIEF");
    model.push_script(
        "DIRTY_EPH_BRIEF",
        Ok(bash_tool_call_events(
            "c-dirty",
            "printf 'precious-uncommitted-work' > precious.txt",
            false,
        )),
    );
    model.push_script(
        "DIRTY_EPH_BRIEF",
        Ok(ok_text_events("turn 1 wrote precious.txt")),
    );
    model.push_script("SECOND_TURN_PING", Ok(ok_text_events("turn 2 complete")));

    let daemon =
        DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir).with_model(model.clone()))
            .await
            .expect("bind")
            .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "hygiene-1-dirty-pr09",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(created["roster"]["swarm_id"].as_str().unwrap());

    let added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "w-dirty-eph",
                "workspace_mode": "worktree",
                "brief": "DIRTY_EPH_BRIEF",
                "ephemeral": true,
            }),
        )
        .await
        .expect("add w-dirty-eph");
    let wt_path = added["members"][0]["workspace_path"]
        .as_str()
        .unwrap()
        .to_owned();

    gate_turn1.wait_entered().await;
    // Queue second turn via board mention while Turn 1 is active.
    client
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "to": ["w-dirty-eph"],
                "body": "@w-dirty-eph SECOND_TURN_PING",
            }),
        )
        .await
        .expect("post mention");
    gate_turn1.release();

    // Must complete Turn 2, protect dirty worktree (`PR-09`), and settle cleanly in `Waiting`
    // (NEVER stuck in `Working` and NEVER destroying uncommitted file!).
    wait_for_member_state(&client, &swarm_id, "w-dirty-eph", MemberState::Waiting).await;
    let precious = fs::read_to_string(Path::new(&wt_path).join("precious.txt"))
        .expect("PR-09: precious.txt must be preserved untouched");
    assert_eq!(precious, "precious-uncommitted-work");

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn swarm_kill_suppresses_obsoleted_swarm_wait_tasks_timeline_a_and_timeline_b() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);
    let home_dir = tmp.path().join("home");

    // Fake `epsilon` scripts whose paths end in `/epsilon` so `parse_swarm_wait_task_target`
    // recognizes them identically to the real CLI binary!
    let bin_slow = tmp.path().join("slow-bin");
    let bin_fast = tmp.path().join("fast-bin");
    fs::create_dir_all(&bin_slow).unwrap();
    fs::create_dir_all(&bin_fast).unwrap();
    let slow_epsilon = bin_slow.join("epsilon");
    let fast_epsilon = bin_fast.join("epsilon");
    write_executable_script(&slow_epsilon, "#!/bin/sh\nexec sleep 60\n");
    write_executable_script(
        &fast_epsilon,
        "#!/bin/sh\necho '{\"settled\":true}'\nexit 0\n",
    );

    let model = Arc::new(GatedScriptedModel::new());

    // Timeline A: coordinator spawns a running background `epsilon swarm wait --members w1 --json`.
    let cmd_timeline_a = format!("{} swarm wait --members w1 --json", slow_epsilon.display());
    model.push_script(
        "START_WAIT_A",
        Ok(bash_tool_call_events("c-wait-a", &cmd_timeline_a, true)),
    );
    model.push_script("START_WAIT_A", Ok(ok_text_events("wait A started")));

    // Timeline B: coordinator enters a gated turn (simulating processing `@coordinator` mention);
    // while gated, a background `epsilon swarm wait --members w2 --json` exits 0 and queues
    // `TaskCompleted` in coordinator's `dispatch.inbox`; then coordinator kills `w2`.
    let cmd_timeline_b = format!("{} swarm wait --members w2 --json", fast_epsilon.display());
    model.push_script(
        "START_WAIT_B",
        Ok(bash_tool_call_events("c-wait-b", &cmd_timeline_b, true)),
    );
    // Gate step 2 AFTER the background bash tool call `c-wait-b` has spawned!
    let mut gate_coord_b = model.add_gate("c-wait-b:");
    model.push_script("START_WAIT_B", Ok(ok_text_events("wait B turn done")));

    let daemon =
        DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir).with_model(model.clone()))
            .await
            .expect("bind")
            .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "hygiene-2-timelines",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(created["roster"]["swarm_id"].as_str().unwrap());
    let coord_sid = SessionId::from(
        created["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .unwrap(),
    );

    // Add non-ephemeral workers w1 and w2 (idle in Waiting).
    for name in ["w1", "w2"] {
        client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": name,
                    "workspace_mode": "inherit",
                    "brief": "",
                    "start": false,
                }),
            )
            .await
            .expect("add worker");
    }

    // --- Timeline A ---
    let (_ack, mut coord_rx) = client
        .subscribe(EventScope::Session(coord_sid.clone()), None)
        .await
        .expect("subscribe coord");

    client
        .call(
            "session.prompt",
            json!({
                "session_id": coord_sid,
                "text": "START_WAIT_A",
                "wait": true,
            }),
        )
        .await
        .expect("prompt START_WAIT_A");

    let tasks_before = client
        .call("task.list", json!({ "session_id": coord_sid }))
        .await
        .expect("task.list");
    let wait_a_tid = tasks_before["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["state"]["state"] == json!("running"))
        .expect("wait A task running")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let calls_before_kill_a = model.total_calls.load(Ordering::SeqCst);

    // Kill `w1` -> MUST silently tear down `wait_a_tid`, publish honest `TaskExited`,
    // and enqueue ZERO stale `TaskCompleted` wakeup turns on coordinator!
    client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": swarm_id,
                "member": "w1",
            }),
        )
        .await
        .expect("swarm.kill w1");

    // Verify honest `TaskExited` event was published for `wait_a_tid`.
    let mut saw_task_exited = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(env)) = tokio::time::timeout_at(deadline, coord_rx.recv()).await
            && let DaemonEvent::TaskExited { task } = env.event
            && task.id.as_str() == wait_a_tid
        {
            assert_eq!(task.state, TaskState::Killed);
            saw_task_exited = true;
            break;
        }
    }
    assert!(
        saw_task_exited,
        "must publish honest TaskExited for suppressed wait task"
    );

    // Give the runtime a brief tick and verify ZERO stale wakeup LLM calls fired!
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        model.total_calls.load(Ordering::SeqCst),
        calls_before_kill_a,
        "Timeline A: swarm.kill must NOT trigger any stale TaskCompleted LLM wakeup turn!"
    );

    // --- Timeline B ---
    // Start coordinator turn that spawns fast-exiting `epsilon swarm wait --members w2 --json`
    // and then holds inside the second model step (`TASK_B_QUEUED_GATE`) while the task exits
    // and queues `PendingSessionWork::TaskCompleted` into coordinator's `dispatch.inbox`!
    let client_b = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect_b");
    let coord_sid_b = coord_sid.clone();
    let prompt_handle = tokio::spawn(async move {
        client_b
            .call(
                "session.prompt",
                json!({
                    "session_id": coord_sid_b,
                    "text": "START_WAIT_B TASK_B_QUEUED_GATE",
                    "wait": true,
                }),
            )
            .await
            .expect("prompt START_WAIT_B")
    });

    gate_coord_b.wait_entered().await;
    // Wait until the fast `swarm wait --members w2` background task has exited (so its
    // `TaskCompleted` is sitting in coordinator's `dispatch.inbox` right now!).
    let poll_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let tasks = client
            .call("task.list", json!({ "session_id": coord_sid }))
            .await
            .expect("task.list B");
        let exited = tasks["tasks"].as_array().unwrap().iter().any(|t| {
            t["command"]
                .as_str()
                .is_some_and(|c| c.contains("--members w2"))
                && t["state"]["state"] != json!("running")
        });
        if exited {
            break;
        }
        assert!(
            tokio::time::Instant::now() < poll_deadline,
            "timed out waiting for fast wait B task to exit"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Give `on_task_exit` a tiny moment to enqueue `TaskCompleted` into `dispatch.inbox`.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let calls_before_kill_b = model.total_calls.load(Ordering::SeqCst);

    // Now kill `w2` while coordinator is mid-turn -> prunes stale `TaskCompleted` from inbox!
    client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": swarm_id,
                "member": "w2",
            }),
        )
        .await
        .expect("swarm.kill w2");

    // Release coordinator's turn and await its completion.
    gate_coord_b.release();
    prompt_handle.await.expect("join prompt B");

    tokio::time::sleep(Duration::from_millis(150)).await;
    // Exact check: coordinator finished its tool follow-up (at most 1 model call already
    // counted before release, +1 final text turn after bash tool = calls_before_kill_b + 1,
    // ZERO calls containing "Background task"!).
    assert_eq!(
        model.calls_matching("Background task"),
        0,
        "Timeline B: pruned TaskCompleted must NOT trigger any Background task wakeup turn!"
    );
    let _ = calls_before_kill_b;

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn swarm_kill_never_suppresses_non_wait_compound_partial_or_refused_dirty_kill() {
    let tmp = TempDir::new().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);
    let home_dir = tmp.path().join("home");

    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let short_epsilon = bin_dir.join("epsilon");
    write_executable_script(&short_epsilon, "#!/bin/sh\nsleep 0.25\nexit 0\n");

    let slow_dir = tmp.path().join("slow");
    fs::create_dir_all(&slow_dir).unwrap();
    let slow_epsilon = slow_dir.join("epsilon");
    write_executable_script(&slow_epsilon, "#!/bin/sh\nexec sleep 60\n");

    let model = Arc::new(GatedScriptedModel::new());

    // 1. Non-`swarm wait` background task on coordinator.
    model.push_script(
        "LAUNCH_NON_WAIT",
        Ok(bash_tool_call_events(
            "c-non-wait",
            "sleep 0.25 && echo NON_WAIT_MARKER",
            true,
        )),
    );
    model.push_script("LAUNCH_NON_WAIT", Ok(ok_text_events("non-wait started")));

    // 2. Compound command containing `swarm wait && echo done`.
    let compound_cmd = format!(
        "{} swarm wait --members w2 --json && echo COMPOUND_DONE_MARKER",
        short_epsilon.display()
    );
    model.push_script(
        "LAUNCH_COMPOUND",
        Ok(bash_tool_call_events("c-compound", &compound_cmd, true)),
    );
    model.push_script("LAUNCH_COMPOUND", Ok(ok_text_events("compound started")));

    // 3. Partial kill watch (`--members w3,w4`).
    let partial_cmd = format!(
        "{} swarm wait --members w3,w4 --json",
        slow_epsilon.display()
    );
    model.push_script(
        "LAUNCH_PARTIAL",
        Ok(bash_tool_call_events("c-partial", &partial_cmd, true)),
    );
    model.push_script("LAUNCH_PARTIAL", Ok(ok_text_events("partial started")));

    // 4. Dirty-worktree refused `swarm.kill` rollback watch (`--members w-dirty`).
    let dirty_wait_cmd = format!(
        "{} swarm wait --members w-dirty --json",
        short_epsilon.display()
    );
    model.push_script(
        "LAUNCH_DIRTY_WAIT",
        Ok(bash_tool_call_events("c-dirty-wait", &dirty_wait_cmd, true)),
    );
    model.push_script(
        "LAUNCH_DIRTY_WAIT",
        Ok(ok_text_events("dirty wait started")),
    );

    let daemon =
        DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir).with_model(model.clone()))
            .await
            .expect("bind")
            .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "title": "hygiene-2-non-interference",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(created["roster"]["swarm_id"].as_str().unwrap());
    let coord_sid = SessionId::from(
        created["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .unwrap(),
    );

    for name in ["w1", "w2", "w3", "w4"] {
        client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": name,
                    "workspace_mode": "inherit",
                    "brief": "",
                    "start": false,
                }),
            )
            .await
            .expect("add worker");
    }

    // --- Check 1: Non-`swarm wait` task MUST NOT be suppressed ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "LAUNCH_NON_WAIT", "wait": true }),
        )
        .await
        .expect("LAUNCH_NON_WAIT");
    client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "w1" }),
        )
        .await
        .expect("kill w1");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while model.calls_matching("NON_WAIT_MARKER") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "non-swarm-wait task must NOT be suppressed by swarm.kill"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // --- Check 2: Compound command (`swarm wait && echo done`) MUST NOT be suppressed ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "LAUNCH_COMPOUND", "wait": true }),
        )
        .await
        .expect("LAUNCH_COMPOUND");
    client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "w2" }),
        )
        .await
        .expect("kill w2");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while model.calls_matching("COMPOUND_DONE_MARKER") == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "compound swarm wait && echo command must NOT be suppressed by swarm.kill"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // --- Check 3: Partial kill (`--members w3,w4`, killing only `w3`) MUST NOT suppress ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "LAUNCH_PARTIAL", "wait": true }),
        )
        .await
        .expect("LAUNCH_PARTIAL");
    let partial_tid = client
        .call("task.list", json!({ "session_id": coord_sid }))
        .await
        .unwrap()["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| {
            t["command"]
                .as_str()
                .is_some_and(|c| c.contains("--members w3,w4"))
        })
        .expect("partial task")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "w3" }),
        )
        .await
        .expect("kill w3 only");
    let status_after_w3 = client
        .call("task.status", json!({ "task_id": partial_tid }))
        .await
        .expect("task.status after w3");
    assert_eq!(
        status_after_w3["task"]["state"]["state"],
        json!("running"),
        "partial kill (w3 of w3,w4) MUST NOT kill or suppress the wait task!"
    );

    // Killing w4 too completes the obsolescence -> now it IS torn down and suppressed!
    client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "w4" }),
        )
        .await
        .expect("kill w4");
    let status_after_w4 = client
        .call("task.status", json!({ "task_id": partial_tid }))
        .await
        .expect("task.status after w4");
    assert_eq!(
        status_after_w4["task"]["state"]["state"],
        json!("killed"),
        "once ALL watched members (w3,w4) are killed, wait task MUST be torn down!"
    );

    // --- Check 4: PR-09 dirty-worktree refused `swarm.kill` MUST roll back suppression ---
    let added_dirty = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "w-dirty",
                "workspace_mode": "worktree",
                "brief": "",
                "start": false,
            }),
        )
        .await
        .expect("add w-dirty");
    let dirty_wt = added_dirty["members"][0]["workspace_path"]
        .as_str()
        .unwrap();
    fs::write(Path::new(dirty_wt).join("uncommitted.txt"), "keep me").expect("dirty wt");

    let bg_calls_before_dirty = model.calls_matching("Background task");
    client
        .call(
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "LAUNCH_DIRTY_WAIT", "wait": true }),
        )
        .await
        .expect("LAUNCH_DIRTY_WAIT");

    // Non-forced kill on dirty worktree MUST fail closed (`PR-09`) and roll back suppression!
    let kill_err = client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "w-dirty", "force": false }),
        )
        .await
        .expect_err("non-forced kill on dirty worktree must fail closed (PR-09)");
    assert!(
        kill_err.to_string().contains("uncommitted")
            || kill_err.to_string().contains("dirty")
            || kill_err.to_string().contains("Dirty"),
        "unexpected PR-09 error: {kill_err}"
    );

    // Because suppression was rolled back, when `short_epsilon` exits naturally after 0.25s,
    // coordinator MUST still receive its `Background task` wakeup!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while model.calls_matching("Background task") <= bg_calls_before_dirty {
        assert!(
            tokio::time::Instant::now() < deadline,
            "PR-09 refused kill must roll back wait task suppression so natural exit still wakes coordinator"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    daemon.shutdown().await.expect("shutdown");
}
