//! End-to-end integration tests for `epsilon-daemon` covering `PR-03`, `PR-05`, `PR-06`,
//! `PR-08`, `PR-09`, and `PR-10` across real OS seams and deterministic fake seams.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, McpClient, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, SalvageReport, SessionTree, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::{
    DaemonConfig, DaemonError, DaemonServer, OsProcessRunner, RpcClient, RpcClientError,
    SystemClock, SystemRng, error_codes, serve_stream,
};
use epsilon_proto::{
    CoreTool, DaemonEvent, EntryKind, EventEnvelope, EventScope, McpCallResult, McpServerHealth,
    McpServerInfo, McpToolInfo, McpTransportKind, MemberState, ModelConfig, PromptMode, RpcError,
    ServerFrame, SessionId, SessionState, SwarmId, TaskState, TokenUsage, ToolCall, WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

// -----------------------------------------------------------------------------
// Scripted Fake Seams for Integration Tests
// -----------------------------------------------------------------------------

type ScriptedTurn = Vec<CoreResult<ModelStreamEvent>>;

struct ScriptedModelClient {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    recorded_requests: Mutex<Vec<ModelRequest>>,
}

impl ScriptedModelClient {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
            recorded_requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.recorded_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.recorded_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);
        let events = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| {
                vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "default-ok".to_owned(),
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
            });
        Ok(Box::pin(stream::iter(events)))
    }
}

fn text_turn(text: &str) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 12,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 6,
                total_tokens: 18,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

fn bash_tool_turn(call_id: &str, args: Value) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: args,
            thought_signature: Some("sig-test".to_owned()),
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 20,
                cached_tokens: 0,
                thought_tokens: 4,
                output_tokens: 8,
                total_tokens: 32,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

struct FakeWorkspaceBackend {
    dirty_workers: Mutex<BTreeMap<String, DirtyStatus>>,
    removed: Mutex<Vec<(String, bool)>>,
}

impl FakeWorkspaceBackend {
    fn new() -> Self {
        Self {
            dirty_workers: Mutex::new(BTreeMap::new()),
            removed: Mutex::new(Vec::new()),
        }
    }

    fn set_dirty(&self, worker: &str, files: Vec<&str>) {
        let mut guard = self.dirty_workers.lock().unwrap();
        guard.insert(
            worker.to_owned(),
            DirtyStatus {
                is_dirty: !files.is_empty(),
                uncommitted_files: files.into_iter().map(str::to_owned).collect(),
                unmerged_commits: 0,
            },
        );
    }

    fn removed_list(&self) -> Vec<(String, bool)> {
        self.removed.lock().unwrap().clone()
    }
}

#[async_trait]
impl WorkspaceBackend for FakeWorkspaceBackend {
    fn name(&self) -> &'static str {
        "fake"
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
        let path = if mode == WorkspaceMode::Inherit {
            repo_path.to_owned()
        } else {
            format!("{repo_path}/.worktrees/{name}")
        };
        Ok(WorkspaceHandle {
            name: name.to_owned(),
            path,
            branch: if mode == WorkspaceMode::Inherit {
                None
            } else {
                Some(format!("swarm/{name}"))
            },
            mode,
            backend: "fake".to_owned(),
        })
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        Ok(WorkspaceHandle {
            name: new_name.to_owned(),
            path: format!("{}-fork-{new_name}", source.path),
            branch: Some(format!("swarm/{new_name}")),
            mode: WorkspaceMode::Fork,
            backend: "fake".to_owned(),
        })
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        let guard = self.dirty_workers.lock().unwrap();
        Ok(guard.get(&handle.name).cloned().unwrap_or_default())
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.removed
            .lock()
            .unwrap()
            .push((handle.name.clone(), force));
        Ok(())
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Ok(SalvageReport::default())
    }
}

struct FakeMcpClient {
    restarts: Mutex<Vec<String>>,
}

impl FakeMcpClient {
    fn new() -> Self {
        Self {
            restarts: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl McpClient for FakeMcpClient {
    async fn list_servers(&self) -> CoreResult<Vec<McpServerInfo>> {
        Ok(vec![McpServerInfo {
            name: "docs".to_owned(),
            description: "Documentation search server".to_owned(),
            transport: McpTransportKind::Stdio,
            health: McpServerHealth::Healthy,
        }])
    }

    async fn list_tools(&self, server: &str, filter: Option<&str>) -> CoreResult<Vec<McpToolInfo>> {
        if server != "docs" {
            return Err(CoreError::Mcp(format!("unknown MCP server '{server}'")));
        }
        let mut tools = vec![
            McpToolInfo {
                server: "docs".to_owned(),
                name: "search".to_owned(),
                description: "Search docs".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
            McpToolInfo {
                server: "docs".to_owned(),
                name: "fetch".to_owned(),
                description: "Fetch page".to_owned(),
                input_schema: json!({ "type": "object" }),
            },
        ];
        if let Some(f) = filter {
            tools.retain(|t| t.name.contains(f));
        }
        Ok(tools)
    }

    async fn call_tool(
        &self,
        server: &str,
        tool: &str,
        arguments: Value,
    ) -> CoreResult<McpCallResult> {
        if server != "docs" {
            return Err(CoreError::Mcp(format!("unknown MCP server '{server}'")));
        }
        Ok(McpCallResult {
            server: server.to_owned(),
            tool: tool.to_owned(),
            content: json!({ "echo": arguments }),
            is_error: false,
        })
    }

    async fn restart_server(&self, server: &str) -> CoreResult<McpServerInfo> {
        if server != "docs" {
            return Err(CoreError::Mcp(format!("unknown MCP server '{server}'")));
        }
        self.restarts.lock().unwrap().push(server.to_owned());
        Ok(McpServerInfo {
            name: "docs".to_owned(),
            description: "Documentation search server".to_owned(),
            transport: McpTransportKind::Stdio,
            health: McpServerHealth::Healthy,
        })
    }
}

async fn recv_until<F>(
    rx: &mut mpsc::UnboundedReceiver<EventEnvelope>,
    timeout: Duration,
    mut pred: F,
) -> Vec<EventEnvelope>
where
    F: FnMut(&EventEnvelope) -> bool,
{
    let mut collected = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for expected event; collected={collected:#?}");
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(env)) => {
                let matched = pred(&env);
                collected.push(env);
                if matched {
                    return collected;
                }
            }
            Ok(None) => panic!("event stream closed early; collected={collected:#?}"),
            Err(_) => panic!("timed out waiting for expected event; collected={collected:#?}"),
        }
    }
}

// -----------------------------------------------------------------------------
// 1. Loopback Unix Socket + Permissions (0600/0700) + Real Bash + Background Wake-Up + JSONL
// -----------------------------------------------------------------------------

#[tokio::test]
async fn unix_socket_permissions_real_bash_streaming_bg_wakeup_and_jsonl_persistence() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("epsilon-home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("workspace dir");

    let model = Arc::new(ScriptedModelClient::new(vec![
        // Turn 1: foreground `bash` echoing hello + checking EPSILON_SOCK env injection.
        bash_tool_turn(
            "call-fg-1",
            json!({ "command": "echo hello && test -n \"$EPSILON_SOCK\" && echo sock_ok" }),
        ),
        // Turn 2: background `bash` task that finishes after 100ms and prints bg_done.
        bash_tool_turn(
            "call-bg-1",
            json!({ "command": "sleep 0.1 && echo bg_done", "background": true }),
        ),
        // Turn 3: model settles while waiting for background task completion.
        text_turn("Started background job; waiting for wake-up."),
        // Turn 4: model woken reactively by TaskCompleted SystemNotice!
        text_turn("Observed background completion!"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    // Verify owner-only Unix permissions: home_dir = 0700, daemon.sock = 0600 ([D36]).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let home_mode = std::fs::metadata(&home_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(home_mode, 0o700, "home_dir must be 0700");
        let sock_mode = std::fs::metadata(daemon.socket_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600, "daemon.sock must be 0600");
    }

    // Second bind on the same live socket must fail closed with AlreadyRunning.
    let dup_cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model.clone());
    let dup_err = DaemonServer::bind(dup_cfg)
        .await
        .err()
        .expect("dup bind must fail");
    assert!(
        matches!(dup_err, DaemonError::AlreadyRunning { .. }),
        "expected AlreadyRunning, got {dup_err:?}"
    );

    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect unix");

    let ping = client.call("daemon.ping", json!({})).await.expect("ping");
    assert_eq!(ping["ok"], json!(true));

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": workspace_dir.to_string_lossy(),
                "title": "Real Bash E2E",
            }),
        )
        .await
        .expect("session.create");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    let (_ack, mut events) = client
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("subscribe");

    let prompt_ack = client
        .call(
            "session.prompt",
            json!({
                "session_id": session_id,
                "text": "Run hello and a background job",
                "mode": "normal",
            }),
        )
        .await
        .expect("session.prompt");
    assert_eq!(prompt_ack["accepted"], json!(true));

    // Wait until reactive wake-up turn completes with "Observed background completion!".
    let collected = recv_until(&mut events, Duration::from_secs(10), |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("Observed background completion!")
        )
    })
    .await;

    // Wait briefly for TurnCompleted + Idle.
    let tail = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let all_events: Vec<EventEnvelope> = collected.into_iter().chain(tail).collect();

    // Verify live BashOutputChunk streaming for foreground echo hello + sock_ok.
    let streamed_stdout: String = all_events
        .iter()
        .filter_map(|e| match &e.event {
            DaemonEvent::BashOutputChunk { chunk, .. } => Some(chunk.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        streamed_stdout.contains("hello") && streamed_stdout.contains("sock_ok"),
        "expected live BashOutputChunk with hello and sock_ok, got: {streamed_stdout:?}"
    );

    // Verify TaskExited reactive notification arrived with exit_code 0 and log containing bg_done.
    let exited_task = all_events
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } => Some(task.clone()),
            _ => None,
        })
        .expect("expected DaemonEvent::TaskExited");
    assert_eq!(exited_task.state, TaskState::Exited { exit_code: 0 });
    let log_path = exited_task.log_path.as_deref().expect("task log path");
    let bg_log = std::fs::read_to_string(log_path).expect("read bg log");
    assert!(
        bg_log.contains("bg_done"),
        "expected bg_done in task log, got: {bg_log:?}"
    );

    // Verify task.list and task.status over RPC.
    let tasks_resp = client
        .call("task.list", json!({ "session_id": session_id }))
        .await
        .expect("task.list");
    assert_eq!(tasks_resp["tasks"].as_array().unwrap().len(), 1);
    let task_status = client
        .call("task.status", json!({ "task_id": exited_task.id }))
        .await
        .expect("task.status");
    assert_eq!(task_status["task"]["state"]["state"], json!("exited"));

    // Verify durable JSONL session tree persisted cleanly on disk (PR-02).
    let raw_jsonl = std::fs::read_to_string(&session_path).expect("read session jsonl");
    let tree = SessionTree::from_jsonl(&raw_jsonl).expect("parse persisted session tree");
    assert!(tree.len() >= 6, "expected full turn entries in JSONL tree");
    let has_task_notice = tree.entry_ids().iter().any(|id| {
        matches!(
            tree.get(id).map(|e| &e.kind),
            Some(EntryKind::SystemNotice { .. })
        )
    });
    assert!(
        has_task_notice,
        "expected durable SystemNotice for TaskCompleted"
    );

    // Verify session.open, session.tree, session.set_model, session.switch_branch, session.compact.
    let tree_resp = client
        .call("session.tree", json!({ "session_id": session_id }))
        .await
        .expect("session.tree");
    let root_id = tree_resp["entries"][0]["id"].as_str().unwrap().to_owned();

    let model_resp = client
        .call(
            "session.set_model",
            json!({ "session_id": session_id, "model": "gemini-2.5-flash" }),
        )
        .await
        .expect("session.set_model");
    assert_eq!(model_resp["model"]["model"], json!("gemini-2.5-flash"));

    let compact_resp = client
        .call(
            "session.compact",
            json!({ "session_id": session_id, "focus": "keep test status" }),
        )
        .await
        .expect("session.compact");
    assert_eq!(compact_resp["entry"]["kind"]["type"], json!("compaction"));

    let switch_resp = client
        .call(
            "session.switch_branch",
            json!({ "session_id": session_id, "target_id": root_id }),
        )
        .await
        .expect("session.switch_branch");
    assert_eq!(switch_resp["new_head_id"], json!(root_id));

    daemon.shutdown().await.expect("daemon shutdown");
}

// -----------------------------------------------------------------------------
// 2. Process-Group Cancellation: Zero Leaked Grandchildren (ADR 0003, PR-03)
// -----------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn cancel_foreground_kills_entire_process_group_with_zero_leaked_grandchildren() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("epsilon-home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("workspace dir");
    let pid_file = workspace_dir.join("grandchild.pid");

    let cmd = format!(
        "sleep 60 & echo $! > '{}' ; wait",
        pid_file.to_string_lossy()
    );
    let model = Arc::new(ScriptedModelClient::new(vec![bash_tool_turn(
        "call-long",
        json!({ "command": cmd }),
    )]));

    let os_runner = Arc::new(
        OsProcessRunner::new(
            home_dir.join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_kill_grace_ms(150),
    );

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model)
        .with_os_process(os_runner);
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect unix");

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());

    let (_ack, mut events) = client
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("subscribe");

    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "spawn long job" }),
        )
        .await
        .expect("prompt");

    // Wait for grandchild PID file to appear.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let grandchild_pid: i32 = loop {
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<i32>()
        {
            break pid;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for grandchild PID file"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // Cancel foreground turn via RPC.
    let cancel_ack = client
        .call(
            "session.cancel",
            json!({ "session_id": session_id, "reason": "user abort" }),
        )
        .await
        .expect("session.cancel");
    assert_eq!(cancel_ack["cancelled"], json!(true));
    assert_eq!(cancel_ack["foreground_process_cancelled"], json!(true));

    // Wait for session to settle back to Idle.
    let _ = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // Verify grandchild process is completely dead (ESRCH).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
    assert!(
        !alive,
        "grandchild pid {grandchild_pid} leaked after foreground cancellation!"
    );

    daemon.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// 3. Disconnect & Reconnect Replay + Ring Overflow Snapshot Catch-Up (PR-05)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn disconnect_reconnect_replays_exact_missed_events_and_handles_ring_overflow() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("epsilon-home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("workspace dir");

    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("turn-one-reply"),
        text_turn("turn-two-reply"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model)
        .with_event_ring_capacity(64);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();

    let client1 = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect client1");
    let created = client1
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("create");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());

    let (_ack, mut rx1) = client1
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("sub1");

    client1
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "first turn", "wait": true }),
        )
        .await
        .expect("turn 1");

    let first_events = recv_until(&mut rx1, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let last_seen_seq = first_events.last().unwrap().seq;

    // Disconnect client1 completely while a second client drives turn 2.
    drop(rx1);
    drop(client1);

    let client2 = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect client2");
    client2
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "second turn", "wait": true }),
        )
        .await
        .expect("turn 2");

    // Reconnect client1 with `after_seq = last_seen_seq`.
    let client1_reconnected = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("reconnect client1");
    let (ack, mut rx_reconnected) = client1_reconnected
        .subscribe(EventScope::Session(session_id.clone()), Some(last_seen_seq))
        .await
        .expect("resubscribe");

    assert_eq!(ack["snapshot_required"], json!(false));
    let replayed_count = ack["replayed"].as_u64().unwrap() as usize;
    assert!(replayed_count > 0, "expected missed events to be replayed");

    let mut replayed = Vec::with_capacity(replayed_count);
    for _ in 0..replayed_count {
        let env = tokio::time::timeout(Duration::from_secs(5), rx_reconnected.recv())
            .await
            .expect("replay timeout")
            .expect("replay env");
        replayed.push(env);
    }

    // Verify strictly ascending seqs > last_seen_seq with zero duplicates and full turn 2 text!
    let mut prev = last_seen_seq;
    let mut saw_turn_two = false;
    for env in &replayed {
        assert!(
            env.seq > prev,
            "expected strictly monotonic seq > {prev}, got {}",
            env.seq
        );
        prev = env.seq;
        if let DaemonEvent::TurnTextDelta { delta, .. } = &env.event
            && delta.contains("turn-two-reply")
        {
            saw_turn_two = true;
        }
    }
    assert!(saw_turn_two, "missed turn-two-reply during replay!");

    daemon.shutdown().await.expect("shutdown");

    // Part B: Ring overflow -> SnapshotCatchUp.
    let tmp_small = TempDir::new().expect("tempdir small");
    let small_home = tmp_small.path().join("home");
    let small_cfg = DaemonConfig::for_home_dir(&small_home)
        .with_model(Arc::new(ScriptedModelClient::new(vec![
            text_turn("overflow-1"),
            text_turn("overflow-2"),
        ])))
        .with_event_ring_capacity(3);
    let small_daemon = DaemonServer::bind(small_cfg)
        .await
        .expect("bind small")
        .spawn();
    let c = RpcClient::connect_unix(small_daemon.socket_path())
        .await
        .expect("connect small");
    let created_s = c
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("create small");
    let sid_s = SessionId::from(created_s["session_id"].as_str().unwrap());

    c.call(
        "session.prompt",
        json!({ "session_id": sid_s, "text": "emit many events", "wait": true }),
    )
    .await
    .expect("turn small");

    let (overflow_ack, mut rx_overflow) = c
        .subscribe(EventScope::Session(sid_s.clone()), Some(0))
        .await
        .expect("subscribe overflow");
    assert_eq!(overflow_ack["snapshot_required"], json!(true));

    let first = tokio::time::timeout(Duration::from_secs(5), rx_overflow.recv())
        .await
        .expect("catchup timeout")
        .expect("catchup frame");
    match first.event {
        DaemonEvent::SnapshotCatchUp {
            scope,
            latest_seq,
            snapshot,
        } => {
            assert_eq!(scope, EventScope::Session(sid_s));
            assert!(latest_seq >= 4);
            assert_eq!(snapshot["found"], json!(true));
            assert!(snapshot["entries"].as_array().unwrap().len() >= 2);
        }
        other => panic!("expected SnapshotCatchUp, got {other:?}"),
    }

    small_daemon.shutdown().await.expect("shutdown small");
}

// -----------------------------------------------------------------------------
// 4. Multi-Client Attach: Detaching Client 1 Does NOT Stop Remote Turns (PR-05)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn multi_client_attach_and_detach_preserves_remote_turn_execution() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("workspace dir");

    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_tool_turn(
            "call-detach-1",
            json!({ "command": "sleep 0.15 && echo still_running_after_detach" }),
        ),
        text_turn("remote-turn-finished"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();

    let client1 = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("client1");
    let client2 = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("client2");

    let created = client1
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("create");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());

    let (_ack1, mut rx1) = client1
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("sub1");
    let (_ack2, mut rx2) = client2
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("sub2");

    // Client 1 starts the turn, observes TurnStarted, and immediately detaches!
    client1
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run after I leave" }),
        )
        .await
        .expect("prompt");

    let _ = recv_until(&mut rx1, Duration::from_secs(5), |env| {
        matches!(&env.event, DaemonEvent::TurnStarted { .. })
    })
    .await;
    drop(rx1);
    drop(client1);

    // Client 2 remains attached and observes the bash output and final completion uninterrupted!
    let evs = recv_until(&mut rx2, Duration::from_secs(10), |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("remote-turn-finished")
        )
    })
    .await;

    let saw_stdout = evs.iter().any(|e| {
        matches!(
            &e.event,
            DaemonEvent::BashOutputChunk { chunk, .. } if chunk.contains("still_running_after_detach")
        )
    });
    assert!(
        saw_stdout,
        "client2 should observe bash stdout after client1 detached"
    );

    daemon.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// 5. Swarm + Schedule + MCP RPC Dispatch, PR-09 Dirty Worktree Guard, PR-08 Fail-Closed
// -----------------------------------------------------------------------------

#[tokio::test]
async fn swarm_schedule_mcp_rpc_dirty_worktree_refusal_and_malformed_frames() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("workspace dir");

    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("worker-brief-ack"),
        text_turn("worker-mention-ack"),
        text_turn("schedule-wakeup-ack"),
    ]));
    let fake_ws = Arc::new(FakeWorkspaceBackend::new());
    let fake_mcp = Arc::new(FakeMcpClient::new());

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model)
        .with_workspace(fake_ws.clone())
        .with_mcp(fake_mcp)
        .with_scheduler_tick_ms(25);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();

    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // --- MCP RPCs ---
    let servers = client
        .call("mcp.servers", json!({}))
        .await
        .expect("mcp.servers");
    assert_eq!(servers["servers"][0]["name"], json!("docs"));

    let tools = client
        .call("mcp.tools", json!({ "server": "docs", "filter": "search" }))
        .await
        .expect("mcp.tools");
    assert_eq!(tools["tools"].as_array().unwrap().len(), 1);
    assert_eq!(tools["tools"][0]["name"], json!("search"));

    let call_res = client
        .call(
            "mcp.call",
            json!({ "server": "docs", "tool": "search", "arguments": { "q": "rpc" } }),
        )
        .await
        .expect("mcp.call");
    assert_eq!(call_res["result"]["content"]["echo"]["q"], json!("rpc"));

    let restart_res = client
        .call("mcp.restart", json!({ "server": "docs" }))
        .await
        .expect("mcp.restart");
    assert_eq!(restart_res["server"]["health"]["status"], json!("healthy"));

    // --- Swarm + Board + PR-09 Dirty Worktree Refusal ---
    let swarm_resp = client
        .call(
            "swarm.create",
            json!({
                "title": "M1 Swarm",
                "base_repo_path": workspace_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(swarm_resp["roster"]["swarm_id"].as_str().unwrap());

    let swarms_list = client
        .call("swarm.list", json!({}))
        .await
        .expect("swarm.list");
    assert_eq!(swarms_list["swarms"].as_array().unwrap().len(), 1);

    let (_ack, mut swarm_events) = client
        .subscribe(EventScope::Swarm(swarm_id.clone()), Some(0))
        .await
        .expect("sub swarm");

    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-a",
                "workspace_mode": "worktree",
                "brief": "Implement parser tests",
            }),
        )
        .await
        .expect("swarm.add");
    assert_eq!(add_resp["members"][0]["name"], json!("worker-a"));
    let worker_session_id = SessionId::from(add_resp["members"][0]["session_id"].as_str().unwrap());

    // Wait for worker-a to finish its brief and transition to Waiting.
    let _ = recv_until(&mut swarm_events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::MemberStateChanged { member, state: MemberState::Waiting, .. }
            if member == "worker-a"
        )
    })
    .await;

    // Update worker-a's model via `swarm.model`.
    let model_resp = client
        .call(
            "swarm.model",
            json!({
                "swarm_id": swarm_id,
                "member": "worker-a",
                "model": ModelConfig::new("gemini-2.5-flash"),
            }),
        )
        .await
        .expect("swarm.model");
    assert_eq!(
        model_resp["member"]["model"]["model"],
        json!("gemini-2.5-flash")
    );

    // Post `@worker-a` on the board and verify wake-up + board.tail (PR-06).
    let post_resp = client
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Hey @worker-a please verify edge cases",
            }),
        )
        .await
        .expect("board.post");
    assert_eq!(post_resp["message"]["seq"], json!(1));
    assert_eq!(post_resp["wake_ups"][0]["member"], json!("worker-a"));

    let tail_resp = client
        .call(
            "board.tail",
            json!({ "swarm_id": swarm_id, "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    assert_eq!(tail_resp["messages"].as_array().unwrap().len(), 1);

    // Mark worker-a's worktree dirty -> `swarm.kill` without `force: true` MUST fail closed (PR-09)!
    fake_ws.set_dirty("worker-a", vec!["src/lib.rs"]);
    let kill_err = client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "worker-a" }),
        )
        .await
        .expect_err("dirty worktree kill without force must fail");
    match kill_err {
        RpcClientError::Rpc { code, message, .. } => {
            assert_eq!(code, error_codes::DIRTY_WORKSPACE);
            assert!(message.contains("dirty workspace"), "msg={message}");
        }
        other => panic!("expected DIRTY_WORKSPACE RPC error, got {other:?}"),
    }
    assert!(fake_ws.removed_list().is_empty());

    // Now force-kill -> succeeds and removes worktree!
    let kill_ok = client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "worker-a", "force": true }),
        )
        .await
        .expect("force kill must succeed");
    assert_eq!(kill_ok["member"]["state"], json!("killed"));
    assert_eq!(fake_ws.removed_list(), vec![("worker-a".to_owned(), true)]);

    let status_resp = client
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("swarm.status");
    assert_eq!(
        status_resp["roster"]["members"]["worker-a"]["state"],
        json!("killed")
    );

    // --- Schedule RPCs (Once + Cron + reactive trigger) ---
    let (_sub_ack, mut sess_events) = client
        .subscribe(EventScope::Session(worker_session_id.clone()), Some(0))
        .await
        .expect("sub worker session");

    let sched_once = client
        .call(
            "schedule.create",
            json!({
                "session_id": worker_session_id,
                "kind": "once",
                "duration_ms": 40,
                "prompt": "Check build status",
            }),
        )
        .await
        .expect("schedule.create once");
    let once_id = sched_once["schedule"]["id"].as_str().unwrap().to_owned();

    let sched_cron = client
        .call(
            "schedule.create",
            json!({
                "session_id": worker_session_id,
                "kind": "cron",
                "expression": "*/5 * * * *",
                "prompt": "Periodic audit",
                "max_runs": 2,
            }),
        )
        .await
        .expect("schedule.create cron");
    let cron_id = sched_cron["schedule"]["id"].as_str().unwrap().to_owned();

    let list_sched = client
        .call("schedule.list", json!({ "session_id": worker_session_id }))
        .await
        .expect("schedule.list");
    assert_eq!(list_sched["schedules"].as_array().unwrap().len(), 2);

    let cancel_cron = client
        .call("schedule.cancel", json!({ "schedule_id": cron_id }))
        .await
        .expect("schedule.cancel");
    assert_eq!(cancel_cron["schedule"]["active"], json!(false));

    // Wait for the 40ms Once timer to fire reactively through the daemon scheduler tick loop!
    let _ = recv_until(&mut sess_events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::ScheduleFired { schedule_id, .. } if schedule_id.as_str() == once_id
        )
    })
    .await;

    // --- PR-08 Fail-Closed Malformed JSON-RPC Frames & Unknown Method over Raw Unix Socket ---
    let raw_stream = UnixStream::connect(daemon.socket_path())
        .await
        .expect("raw unix connect");
    let (r, mut w) = raw_stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();

    // 1. Corrupt JSON -> PARSE_ERROR (-32700)
    w.write_all(b"{corrupt json\n").await.unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let f1: ServerFrame = serde_json::from_str(line.trim()).expect("parse err frame");
    let ServerFrame::Response(r1) = f1 else {
        panic!("expected response");
    };
    assert_eq!(r1.error().unwrap().code, RpcError::PARSE_ERROR);

    // 2. Unknown field on RpcRequest -> INVALID_REQUEST (-32600), preserving id=7
    w.write_all(b"{\"id\":7,\"method\":\"daemon.ping\",\"extra\":1}\n")
        .await
        .unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let f2: ServerFrame = serde_json::from_str(line.trim()).expect("invalid req frame");
    let ServerFrame::Response(r2) = f2 else {
        panic!("expected response");
    };
    assert_eq!(r2.id, 7u64.into());
    assert_eq!(r2.error().unwrap().code, RpcError::INVALID_REQUEST);

    // 3. Unknown method -> METHOD_NOT_FOUND (-32601)
    let unknown_err = client
        .call("does.not.exist", json!({}))
        .await
        .expect_err("unknown method must fail");
    assert!(matches!(
        unknown_err,
        RpcClientError::Rpc { code, .. } if code == RpcError::METHOD_NOT_FOUND
    ));

    // 4. Invalid params (unknown field) -> INVALID_PARAMS (-32602)
    let bad_params_err = client
        .call(
            "session.create",
            json!({ "workspace_path": "/tmp", "unknown_field": true }),
        )
        .await
        .expect_err("unknown param must fail");
    assert!(matches!(
        bad_params_err,
        RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS
    ));

    // Connection remains healthy after malformed frames.
    w.write_all(b"{\"id\":99,\"method\":\"daemon.ping\",\"params\":{}}\n")
        .await
        .unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let f3: ServerFrame = serde_json::from_str(line.trim()).expect("ping frame");
    let ServerFrame::Response(r3) = f3 else {
        panic!("expected response");
    };
    assert_eq!(r3.id, 99u64.into());
    assert_eq!(r3.result().unwrap()["ok"], json!(true));

    daemon.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// 6. `serve_stream` / `connect_io` Stdio-Bridge Equivalence (epsilon attach --stdio, PR-05)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn serve_stream_and_connect_io_stdio_bridge_equivalence() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("workspace dir");

    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_tool_turn("call-stdio-1", json!({ "command": "echo stdio_bridge_ok" })),
        text_turn("stdio-complete"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();

    // Simulate `ssh -T <host> epsilon attach --stdio` via in-memory bidirectional duplex pipes.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server_io);
    let (client_read, client_write) = tokio::io::split(client_io);

    let state = daemon.state();
    let bridge_task = tokio::spawn(async move {
        serve_stream(state, server_read, server_write)
            .await
            .expect("serve_stream")
    });

    let stdio_client = RpcClient::connect_io(client_read, client_write);

    let info = stdio_client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info over stdio");
    assert_eq!(
        info["socket_path"],
        json!(daemon.socket_path().to_string_lossy())
    );

    let created = stdio_client
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("session.create over stdio");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());

    let (_ack, mut events) = stdio_client
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("subscribe over stdio");

    let prompt_res = stdio_client
        .call(
            "session.prompt",
            json!({
                "session_id": session_id,
                "text": "run over stdio",
                "mode": PromptMode::Normal,
                "wait": true,
            }),
        )
        .await
        .expect("prompt over stdio");
    assert_eq!(prompt_res["summary"]["tool_calls_executed"], json!(1));
    assert_eq!(prompt_res["summary"]["model_turns"], json!(2));

    let evs = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("stdio-complete")
        )
    })
    .await;
    assert!(evs.iter().any(|e| {
        matches!(
            &e.event,
            DaemonEvent::BashOutputChunk { chunk, .. } if chunk.contains("stdio_bridge_ok")
        )
    }));

    // Verify Unix socket client sees the exact same session created over stdio!
    let unix_client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("unix client");
    let listed = unix_client
        .call("session.list", json!({}))
        .await
        .expect("session.list");
    assert_eq!(listed["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(listed["sessions"][0]["session_id"], json!(session_id));

    // Verify only the strictly two core tools were exposed to the model (PR-03).
    let reqs = model.requests();
    assert!(!reqs.is_empty());
    for req in reqs {
        let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["bash", "view_image"]);
    }

    drop(events);
    drop(stdio_client);
    let _ = tokio::time::timeout(Duration::from_secs(5), bridge_task)
        .await
        .expect("bridge task exit");
    daemon.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// 7. Auto-Backgrounding (`wait_ms`), `task.input`, `task.kill`, & Stale Socket Recovery
// -----------------------------------------------------------------------------

#[tokio::test]
async fn auto_background_task_input_kill_and_stale_socket_cleanup() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&home_dir).expect("home");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    // Leave behind a stale unconnectable Unix socket file to verify stale-socket cleanup.
    let stale_sock = home_dir.join("daemon.sock");
    {
        let _listener = std::os::unix::net::UnixListener::bind(&stale_sock).expect("bind stale");
    }
    assert!(
        stale_sock.exists(),
        "stale socket file should exist before bind"
    );

    let model = Arc::new(ScriptedModelClient::new(vec![
        // Turn 1: foreground command exceeding wait_ms=40 auto-backgrounds and waits on stdin.
        bash_tool_turn(
            "call-wait-bg",
            json!({
                "command": "read -r line && echo \"got:$line\"",
                "wait_ms": 40,
            }),
        ),
        // Turn 2: settle after background handoff.
        text_turn("Waiting for stdin task"),
        // Turn 3: woken up after task.input causes task to exit!
        text_turn("Stdin task completed"),
        // Turn 4: background sleep task to be killed via `task.kill`.
        bash_tool_turn(
            "call-kill-bg",
            json!({
                "command": "sleep 60",
                "background": true,
            }),
        ),
        text_turn("Started sleep task"),
        text_turn("Sleep task killed"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg)
        .await
        .expect("bind should clean stale socket")
        .spawn();

    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");
    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("create");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());

    let (_ack, mut events) = client
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("subscribe");

    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run interactive command" }),
        )
        .await
        .expect("prompt");

    // Wait for ToolCompleted with auto-backgrounded task_id.
    let tool_evs = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::ToolCompleted { result, .. } if result.task_id.is_some()
        )
    })
    .await;
    let stdin_task_id = tool_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } => result.task_id.clone(),
            _ => None,
        })
        .expect("auto-backgrounded task_id");

    // Send input to the backgrounded task via `task.input`!
    client
        .call(
            "task.input",
            json!({ "task_id": stdin_task_id, "input": "hello-from-rpc\n" }),
        )
        .await
        .expect("task.input");

    // Wait for TaskExited + reactive model wake-up.
    let exit_evs = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("Stdin task completed")
        )
    })
    .await;
    let exited_info = exit_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } if task.id == stdin_task_id => Some(task.clone()),
            _ => None,
        })
        .expect("TaskExited for stdin task");
    assert_eq!(exited_info.state, TaskState::Exited { exit_code: 0 });
    let log_content =
        std::fs::read_to_string(exited_info.log_path.as_deref().unwrap()).expect("read log");
    assert!(
        log_content.contains("got:hello-from-rpc"),
        "expected piped stdin output in log, got: {log_content:?}"
    );

    // Wait for Idle before starting the second background task.
    let _ = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // Now spawn a long-running background task and kill it via `task.kill`.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "spawn sleep 60" }),
        )
        .await
        .expect("prompt 2");

    let bg_evs = recv_until(&mut events, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::ToolCompleted { result, .. } if result.task_id.is_some()
        )
    })
    .await;
    let sleep_task_id = bg_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } => result.task_id.clone(),
            _ => None,
        })
        .expect("sleep task_id");

    let kill_ack = client
        .call("task.kill", json!({ "task_id": sleep_task_id }))
        .await
        .expect("task.kill");
    assert_eq!(kill_ack["killed"], json!(true));

    let status = client
        .call("task.status", json!({ "task_id": sleep_task_id }))
        .await
        .expect("task.status");
    assert_eq!(status["task"]["state"]["state"], json!("killed"));

    daemon.shutdown().await.expect("shutdown");
}

// -----------------------------------------------------------------------------
// 8. Multi-Workspace Isolation & Crash/Restart Session Reload (PR-02, [D36])
// -----------------------------------------------------------------------------

#[tokio::test]
async fn multi_workspace_sessions_persist_and_reload_across_daemon_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    std::fs::create_dir_all(&repo_a).expect("repo-a");
    std::fs::create_dir_all(&repo_b).expect("repo-b");

    // Daemon instance 1 creates sessions in two separate workspaces and completes a turn.
    let cfg1 =
        DaemonConfig::for_home_dir(&home_dir).with_model(Arc::new(ScriptedModelClient::new(vec![
            text_turn("persisted-answer-a"),
        ])));
    let daemon1 = DaemonServer::bind(cfg1).await.expect("bind1").spawn();
    let client1 = RpcClient::connect_unix(daemon1.socket_path())
        .await
        .expect("connect1");

    let sa = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo_a.to_string_lossy(), "title": "Project A" }),
        )
        .await
        .expect("create a");
    let sid_a = SessionId::from(sa["session_id"].as_str().unwrap());
    let key_a = sa["project_key"].as_str().unwrap().to_owned();

    let sb = client1
        .call(
            "session.create",
            json!({ "workspace_path": repo_b.to_string_lossy(), "title": "Project B" }),
        )
        .await
        .expect("create b");
    let sid_b = SessionId::from(sb["session_id"].as_str().unwrap());
    let key_b = sb["project_key"].as_str().unwrap().to_owned();
    assert_ne!(
        key_a, key_b,
        "distinct workspaces must hash to distinct project keys"
    );

    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid_a, "text": "remember this", "wait": true }),
        )
        .await
        .expect("prompt a");

    let filtered_a = client1
        .call(
            "session.list",
            json!({ "workspace_path": repo_a.to_string_lossy() }),
        )
        .await
        .expect("list a");
    assert_eq!(filtered_a["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(filtered_a["sessions"][0]["session_id"], json!(sid_a));

    drop(client1);
    daemon1.shutdown().await.expect("shutdown 1");

    // Daemon instance 2 starts fresh against the same home_dir and reloads persisted sessions.
    let cfg2 =
        DaemonConfig::for_home_dir(&home_dir).with_model(Arc::new(ScriptedModelClient::new(vec![
            text_turn("post-restart-answer"),
        ])));
    let daemon2 = DaemonServer::bind(cfg2).await.expect("bind2").spawn();
    let client2 = RpcClient::connect_unix(daemon2.socket_path())
        .await
        .expect("connect2");

    let all = client2
        .call("session.list", json!({}))
        .await
        .expect("list after restart");
    assert_eq!(all["sessions"].as_array().unwrap().len(), 2);

    let opened_a = client2
        .call("session.open", json!({ "session_id": sid_a }))
        .await
        .expect("open a after restart");
    let entries_a = opened_a["entries"].as_array().unwrap();
    assert_eq!(
        entries_a.len(),
        3,
        "SessionMeta + UserMessage + AssistantTurn"
    );
    assert_eq!(
        entries_a[2]["kind"]["parts"][0]["text"],
        json!("persisted-answer-a")
    );

    let opened_b = client2
        .call("session.open", json!({ "session_id": sid_b }))
        .await
        .expect("open b after restart");
    assert_eq!(opened_b["entries"].as_array().unwrap().len(), 1);

    daemon2.shutdown().await.expect("shutdown 2");
}
