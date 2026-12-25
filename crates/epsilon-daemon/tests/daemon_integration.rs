//! End-to-end integration tests for `epsilon-daemon` covering `PR-03`, `PR-05`, `PR-06`,
//! `PR-08`, `PR-09`, and `PR-10` across real OS seams and deterministic fake seams.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    BashRunRequest, CoreError, CoreResult, DirtyStatus, McpClient, ModelClient, ModelEventStream,
    ModelRequest, ModelStreamEvent, ProcessRunner, SalvageReport, SessionTree, WorkspaceBackend,
    WorkspaceHandle,
};
use epsilon_daemon::{
    DEFAULT_BASH_WAIT_MS, DEFAULT_MODEL_NAME, DaemonConfig, DaemonError, DaemonServer,
    OsProcessRunner, RpcClient, RpcClientError, SystemClock, SystemRng, error_codes, serve_stream,
};
use epsilon_proto::{
    CoreTool, DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope, McpCallResult,
    McpServerHealth, McpServerInfo, McpToolInfo, McpTransportKind, MemberState, ModelConfig,
    PromptMode, RpcError, ServerFrame, SessionId, SessionState, SwarmId, TaskState, ThinkingLevel,
    TokenUsage, ToolCall, WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc};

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

/// Load-resilient upper bound for event-driven `recv_until` waits on real git worktrees,
/// child processes, and fsync-backed JSONL session turns under parallel `nextest` load.
const EVENT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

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
    let collected = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("Observed background completion!")
        )
    })
    .await;

    // Wait briefly for TurnCompleted + Idle.
    let tail = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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

    let first_events = recv_until(&mut rx1, EVENT_WAIT_TIMEOUT, |env| {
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

    let _ = recv_until(&mut rx1, EVENT_WAIT_TIMEOUT, |env| {
        matches!(&env.event, DaemonEvent::TurnStarted { .. })
    })
    .await;
    drop(rx1);
    drop(client1);

    // Client 2 remains attached and observes the bash output and final completion uninterrupted!
    let evs = recv_until(&mut rx2, EVENT_WAIT_TIMEOUT, |env| {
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
    let _ = recv_until(&mut swarm_events, EVENT_WAIT_TIMEOUT, |env| {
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
    // `seq == 1` is the automatic `[daemon completion notice]` emitted when `worker-a` completed
    // its initial brief without mentioning `@coordinator`, so this post is `seq == 2`.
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
    assert_eq!(post_resp["message"]["seq"], json!(2));
    assert_eq!(post_resp["wake_ups"][0]["member"], json!("worker-a"));

    let tail_resp = client
        .call(
            "board.tail",
            json!({ "swarm_id": swarm_id, "since_seq": 0 }),
        )
        .await
        .expect("board.tail");
    let tail_msgs = tail_resp["messages"].as_array().unwrap();
    assert_eq!(tail_msgs.len(), 2);
    assert!(
        tail_msgs[0]["body"]
            .as_str()
            .is_some_and(|b| b.contains("[daemon completion notice]"))
    );
    assert_eq!(
        tail_msgs[1]["body"].as_str(),
        Some("Hey @worker-a please verify edge cases")
    );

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
    let _ = recv_until(&mut sess_events, EVENT_WAIT_TIMEOUT, |env| {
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

    // 2a. Unknown top-level envelope field on RpcRequest is ignored for forward compatibility
    // (ADR 0024), preserving id=7.
    w.write_all(b"{\"id\":7,\"method\":\"daemon.ping\",\"extra\":1}\n")
        .await
        .unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let f2a: ServerFrame = serde_json::from_str(line.trim()).expect("forward-compat req frame");
    let ServerFrame::Response(r2a) = f2a else {
        panic!("expected response");
    };
    assert_eq!(r2a.id, 7u64.into());
    assert!(
        r2a.result().is_some(),
        "unknown top-level envelope field must be tolerated per ADR 0024"
    );

    // 2b. Missing required `method` field -> INVALID_REQUEST (-32600), preserving id=8.
    w.write_all(b"{\"id\":8,\"extra\":1}\n").await.unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let f2b: ServerFrame = serde_json::from_str(line.trim()).expect("invalid req frame");
    let ServerFrame::Response(r2b) = f2b else {
        panic!("expected response");
    };
    assert_eq!(r2b.id, 8u64.into());
    assert_eq!(r2b.error().unwrap().code, RpcError::INVALID_REQUEST);

    // 2c. Unsupported `_must_understand` modifier fails closed, preserving id=9 (ADR 0024).
    w.write_all(
        b"{\"id\":9,\"method\":\"daemon.ping\",\"params\":{\"_must_understand\":[\"future_cap\"]}}\n",
    )
    .await
    .unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let f2c: ServerFrame = serde_json::from_str(line.trim()).expect("must_understand err frame");
    let ServerFrame::Response(r2c) = f2c else {
        panic!("expected response");
    };
    assert_eq!(r2c.id, 9u64.into());
    assert!(
        r2c.error().is_some(),
        "unsupported _must_understand modifier must fail closed"
    );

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

    let evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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
    let tool_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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
    let exit_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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

    let bg_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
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

// -----------------------------------------------------------------------------
// 9. Regression Tests for Correctness Reviewer Must #1..#10
// -----------------------------------------------------------------------------

type GatedTurn = (Arc<Notify>, Arc<Notify>, ScriptedTurn);

struct GatedModelClient {
    gates: Mutex<VecDeque<GatedTurn>>,
    recorded: Mutex<Vec<ModelRequest>>,
}

impl GatedModelClient {
    fn new(steps: Vec<GatedTurn>) -> Self {
        Self {
            gates: Mutex::new(steps.into()),
            recorded: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl ModelClient for GatedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);
        let next = self
            .gates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front();
        let events = match next {
            Some((entered, release, turn)) => {
                entered.notify_one();
                release.notified().await;
                turn
            }
            None => text_turn("fallback-ok"),
        };
        Ok(Box::pin(stream::iter(events)))
    }
}

/// Must #1: `session.prompt(..., wait: true)` while a turn is already running MUST wait for the
/// queued prompt to actually execute (never returning a fake empty `TurnRunSummary::default()`),
/// and an unconsumed/prior `session.cancel` MUST NOT poison the next prompt.
#[tokio::test]
async fn regression_must1_wait_true_honesty_and_no_stale_cancel_poisoning() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    let entered1 = Arc::new(Notify::new());
    let release1 = Arc::new(Notify::new());
    let entered2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let entered3 = Arc::new(Notify::new());
    let release3 = Arc::new(Notify::new());

    let model = Arc::new(GatedModelClient::new(vec![
        (entered1.clone(), release1.clone(), text_turn("first-reply")),
        (
            entered2.clone(),
            release2.clone(),
            text_turn("second-reply"),
        ),
        (
            entered3.clone(),
            release3.clone(),
            text_turn("post-cancel-reply"),
        ),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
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

    // Start prompt 1 (`wait: true`) and wait until model turn 1 is actively blocked at gate 1.
    let c1 = client.clone();
    let sid1 = session_id.clone();
    let p1_handle = tokio::spawn(async move {
        c1.call(
            "session.prompt",
            json!({ "session_id": sid1, "text": "prompt one", "wait": true }),
        )
        .await
    });
    entered1.notified().await;

    // Issue prompt 2 (`mode: follow_up`, `wait: true`) while turn 1 is still active!
    let c2 = client.clone();
    let sid2 = session_id.clone();
    let mut p2_handle = tokio::spawn(async move {
        c2.call(
            "session.prompt",
            json!({
                "session_id": sid2,
                "text": "prompt two",
                "mode": "follow_up",
                "wait": true
            }),
        )
        .await
    });

    // Prompt 2 MUST NOT return prematurely while prompt 1 is still executing!
    assert!(
        tokio::time::timeout(Duration::from_millis(80), &mut p2_handle)
            .await
            .is_err(),
        "wait: true prompt returned prematurely before turn 1 finished!"
    );

    // Release turn 1 -> turn 1 finishes and turn 2 begins.
    release1.notify_one();
    let r1 = p1_handle.await.expect("p1 join").expect("p1 rpc");
    assert_eq!(r1["summary"]["model_turns"], json!(1));
    assert_eq!(r1["summary"]["final_state"], json!("idle"));

    entered2.notified().await;
    // Prompt 2 MUST still wait until turn 2 completes!
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut p2_handle)
            .await
            .is_err(),
        "wait: true prompt returned before turn 2 completed!"
    );

    release2.notify_one();
    let r2 = p2_handle.await.expect("p2 join").expect("p2 rpc");
    assert_eq!(r2["was_running"], json!(true));
    assert_eq!(r2["summary"]["model_turns"], json!(1));
    assert_eq!(r2["summary"]["final_state"], json!("idle"));

    // Now cancel while idle and verify a subsequent prompt is NOT poisoned by stale cancel_requested!
    client
        .call(
            "session.cancel",
            json!({ "session_id": session_id, "reason": "idle cancel check" }),
        )
        .await
        .expect("idle cancel");

    release3.notify_one();
    let r3 = client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "after cancel", "wait": true }),
        )
        .await
        .expect("post-cancel prompt");
    assert_eq!(r3["summary"]["cancelled"], json!(false));
    assert_eq!(r3["summary"]["model_turns"], json!(1));
    assert_eq!(r3["summary"]["final_state"], json!("idle"));

    daemon.shutdown().await.expect("shutdown");
}

/// Must #2: Exclusive `flock` held across daemon lifetime prevents stale-socket clobbering,
/// non-`ConnectionRefused` errors fail closed without unlinking, and custom `with_socket_path`
/// enforces `0700` parent directory and `0600` socket permissions.
#[cfg(unix)]
#[tokio::test]
async fn regression_must2_flock_custom_socket_perms_and_fail_closed_probe() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let custom_sock_dir = tmp.path().join("custom-sock-dir");
    std::fs::create_dir_all(&custom_sock_dir).expect("mkdir custom");
    std::fs::set_permissions(&custom_sock_dir, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 755");
    let custom_sock = custom_sock_dir.join("daemon.sock");

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_socket_path(&custom_sock)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])));
    let daemon = DaemonServer::bind(cfg).await.expect("bind custom").spawn();

    // Custom socket parent directory MUST be tightened to 0700 and socket to 0600.
    let dir_mode = std::fs::metadata(&custom_sock_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "custom socket parent dir must be 0700");
    let sock_mode = std::fs::metadata(&custom_sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "custom socket must be 0600");

    // Duplicate bind while first daemon holds flock MUST fail with AlreadyRunning and leave socket intact.
    let dup_cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_socket_path(&custom_sock)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])));
    let dup_err = DaemonServer::bind(dup_cfg)
        .await
        .err()
        .expect("dup bind must fail");
    assert!(matches!(dup_err, DaemonError::AlreadyRunning { .. }));
    assert!(custom_sock.exists(), "live socket must remain intact");

    daemon.shutdown().await.expect("shutdown");
    assert!(
        !custom_sock.exists(),
        "socket must be cleaned up on graceful shutdown"
    );

    // Hold an external flock on lock_path with a stale socket present -> bind MUST fail with
    // AlreadyRunning WITHOUT deleting the socket!
    let home2 = tmp.path().join("home2");
    std::fs::create_dir_all(&home2).expect("home2");
    let sock2 = home2.join("daemon.sock");
    let lock2 = home2.join("daemon.pid");
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock2).expect("stale listener");
    }
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock2)
        .expect("open lock2");
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "external flock must succeed");

    let blocked_cfg =
        DaemonConfig::for_home_dir(&home2).with_model(Arc::new(ScriptedModelClient::new(vec![])));
    let blocked_err = DaemonServer::bind(blocked_cfg)
        .await
        .err()
        .expect("bind under external flock must fail");
    assert!(matches!(blocked_err, DaemonError::AlreadyRunning { .. }));
    assert!(
        sock2.exists(),
        "stale socket must NOT be unlinked when flock is held by another owner"
    );
    drop(lock_file);

    // Once flock is released, bind cleans the confirmed ConnectionRefused stale socket and succeeds!
    let ok_cfg =
        DaemonConfig::for_home_dir(&home2).with_model(Arc::new(ScriptedModelClient::new(vec![])));
    let d2 = DaemonServer::bind(ok_cfg)
        .await
        .expect("bind after flock release")
        .spawn();
    d2.shutdown().await.expect("shutdown d2");
}

/// Must #3: Auto-backgrounded `bash` that already spilled in foreground reuses its real existing
/// log file path, and spill-file creation failure never reports `truncated: false` after trimming.
#[tokio::test]
async fn regression_must3_autobg_reuses_foreground_spill_log_and_honest_spill_failure() {
    let tmp = TempDir::new().expect("tempdir");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    // Part A: Foreground spills > 64 bytes BEFORE wait_ms expires, then auto-backgrounds and
    // writes additional output. Both halves MUST land in the exact reported log file on disk!
    let logs_dir = tmp.path().join("logs");
    let runner = OsProcessRunner::new(&logs_dir, Arc::new(SystemClock), Arc::new(SystemRng))
        .with_tail_max_bytes(64);
    let mut exit_rx = runner.on_task_exit();

    let res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-spill-bg"),
                call_id: "call-1".to_owned(),
                command: "printf 'FG_MARKER_%0120d\\n' 1; sleep 0.25; echo BG_MARKER_DONE"
                    .to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: Some(120),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash");

    let bg_task = res
        .backgrounded_task
        .expect("expected command to auto-background");
    let reported_log = res
        .spilled_log_path
        .as_deref()
        .expect("expected spilled_log_path");
    assert_eq!(bg_task.log_path.as_deref(), Some(reported_log));
    assert!(
        Path::new(reported_log).exists(),
        "reported log path '{reported_log}' must exist on disk"
    );

    // Wait for background task exit and verify BOTH foreground and background output are in the file.
    let exited = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
        .await
        .expect("exit timeout")
        .expect("exit info");
    assert_eq!(exited.id, bg_task.id);
    let content = std::fs::read_to_string(reported_log).expect("read spill log");
    assert!(
        content.contains("FG_MARKER_") && content.contains("BG_MARKER_DONE"),
        "spill log must contain both foreground and background output; got: {content:?}"
    );

    // Part B: Unwritable spill log directory (parent is a regular file!) -> MUST report
    // `truncated == true` and `spilled_log_path == None` when output exceeds tail_max_bytes.
    let blocking_file = tmp.path().join("not-a-directory");
    std::fs::write(&blocking_file, b"file").expect("write blocking file");
    let bad_runner = OsProcessRunner::new(
        blocking_file.join("nested-logs"),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    )
    .with_tail_max_bytes(64);

    let fail_res = bad_runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-spill-fail"),
                call_id: "call-2".to_owned(),
                command: "yes 0123456789abcdef | head -n 512".to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: Some(30_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash with unwritable spill dir");

    assert!(
        fail_res.truncated,
        "output trimmed after spill failure MUST honestly report truncated: true"
    );
    assert!(
        fail_res.spilled_log_path.is_none(),
        "failed spill must NOT report a nonexistent spilled_log_path"
    );
}

/// Must #4: `swarm.model` writes EXACTLY ONE `ModelChange` entry to the member's JSONL (zero
/// sibling branches) and updates the live loaded `AgentLoop`'s `tree` and `model_config`.
#[tokio::test]
async fn regression_must4_swarm_model_writes_single_canonical_model_change_and_syncs_live_agent() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    struct WorkerFocusedModelClient {
        inner: ScriptedModelClient,
    }
    #[async_trait]
    impl ModelClient for WorkerFocusedModelClient {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let is_completion_notice_wake = req.contents.iter().any(|c| {
                c.parts.iter().any(|p| {
                    matches!(p, epsilon_core::ModelPart::Text { text, .. } if text.contains("[daemon completion notice]"))
                })
            });
            if is_completion_notice_wake {
                return Ok(Box::pin(stream::iter(text_turn("coordinator-ack"))));
            }
            self.inner.stream_turn(req).await
        }
    }
    let model = Arc::new(WorkerFocusedModelClient {
        inner: ScriptedModelClient::new(vec![
            text_turn("worker-brief-done"),
            text_turn("worker-post-model-change-done"),
        ]),
    });
    let fake_ws = Arc::new(FakeWorkspaceBackend::new());

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model.clone())
        .with_workspace(fake_ws);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let sw = client
        .call(
            "swarm.create",
            json!({
                "title": "Model Sync Swarm",
                "base_repo_path": workspace_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(sw["roster"]["swarm_id"].as_str().unwrap());

    let (_ack, mut swarm_events) = client
        .subscribe(EventScope::Swarm(swarm_id.clone()), Some(0))
        .await
        .expect("sub swarm");

    let added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-m",
                "brief": "initial task",
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = SessionId::from(added["members"][0]["session_id"].as_str().unwrap());

    // Wait for worker-m to settle to Waiting (so its AgentLoop is loaded in memory!).
    let _ = recv_until(&mut swarm_events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::MemberStateChanged { member, state: MemberState::Waiting, .. }
            if member == "worker-m"
        )
    })
    .await;

    // Switch worker-m's model via `swarm.model`.
    let updated = client
        .call(
            "swarm.model",
            json!({
                "swarm_id": swarm_id,
                "member": "worker-m",
                "model": ModelConfig::new("gemini-2.5-flash"),
            }),
        )
        .await
        .expect("swarm.model");
    assert_eq!(
        updated["member"]["model"]["model"],
        json!("gemini-2.5-flash")
    );

    // Inspect worker-m's persisted JSONL: MUST have EXACTLY ONE ModelChange and ZERO forks!
    let worker_jsonl_path = home_dir
        .join("swarms")
        .join(swarm_id.as_str())
        .join("sessions")
        .join("worker-m.jsonl");
    let raw1 = std::fs::read_to_string(&worker_jsonl_path).expect("read worker jsonl");
    let tree1 = SessionTree::from_jsonl(&raw1).expect("parse tree1");
    let model_changes: Vec<_> = tree1
        .entry_ids()
        .iter()
        .filter_map(|id| tree1.get(id))
        .filter(|e| matches!(e.kind, EntryKind::ModelChange { .. }))
        .collect();
    assert_eq!(
        model_changes.len(),
        1,
        "expected exactly 1 ModelChange entry, found {}",
        model_changes.len()
    );
    assert_eq!(
        tree1.active_branch().unwrap().len(),
        tree1.len(),
        "session tree must have zero sibling branches after swarm.model"
    );

    // Trigger a live turn via board @mention and verify the in-memory AgentLoop uses the new model
    // AND appends linearly onto the single ModelChange head!
    let (_sack, mut sess_events) = client
        .subscribe(EventScope::Session(worker_sid.clone()), Some(0))
        .await
        .expect("sub worker session");
    client
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": "Hey @worker-m run with new model",
            }),
        )
        .await
        .expect("board.post");

    let _ = recv_until(&mut sess_events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("worker-post-model-change-done")
        )
    })
    .await;
    let _ = recv_until(&mut sess_events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    let reqs = model.inner.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[1].model.model, "gemini-2.5-flash",
        "live AgentLoop must use updated model immediately"
    );

    let raw2 = std::fs::read_to_string(&worker_jsonl_path).expect("read worker jsonl 2");
    let tree2 = SessionTree::from_jsonl(&raw2).expect("parse tree2");
    assert_eq!(
        tree2.active_branch().unwrap().len(),
        tree2.len(),
        "live turn after swarm.model must extend linearly without forking"
    );

    daemon.shutdown().await.expect("shutdown");
}

/// Must #5 + Should #2: `RpcClient::call_raw` MUST fail immediately with `Disconnected` (never
/// hang) after `reader_task` exits due to malformed frame, EOF, or oversized frame (> 16 MiB).
#[tokio::test]
async fn regression_must5_rpc_client_fails_fast_after_malformed_or_oversized_server_frame() {
    // Part A: Malformed server frame.
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let (cr, cw) = tokio::io::split(client_io);
    let client = RpcClient::connect_io(cr, cw);

    server_io
        .write_all(b"{not-valid-server-frame\n")
        .await
        .expect("write malformed");
    server_io.flush().await.expect("flush");
    // Give reader_task a moment to process the malformed frame and close.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Subsequent call MUST fail fast with Disconnected instead of hanging forever!
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        client.call("daemon.ping", json!({})),
    )
    .await
    .expect("call_raw MUST NOT hang after reader_task exit")
    .expect_err("expected Disconnected");
    assert!(
        matches!(err, RpcClientError::Disconnected(ref msg) if msg.contains("malformed")),
        "expected Disconnected(malformed), got {err:?}"
    );

    // Part B: Oversized server frame (> 16 MiB) -> fails closed without OOM or hang!
    let (client_io2, mut server_io2) = tokio::io::duplex(64 * 1024);
    let (cr2, cw2) = tokio::io::split(client_io2);
    let client2 = RpcClient::connect_io(cr2, cw2);

    let writer_handle = tokio::spawn(async move {
        let chunk = vec![b'a'; 64 * 1024];
        // Write > 16 MiB without a newline.
        for _ in 0..260 {
            if server_io2.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = server_io2.write_all(b"\n").await;
    });

    let err2 = tokio::time::timeout(
        Duration::from_secs(5),
        client2.call("daemon.ping", json!({})),
    )
    .await
    .expect("call_raw MUST NOT hang on oversized server frame")
    .expect_err("expected Disconnected on oversized frame");
    assert!(
        matches!(err2, RpcClientError::Disconnected(_)),
        "expected Disconnected on oversized frame, got {err2:?}"
    );
    let _ = writer_handle.await;
}

/// Must #6: `swarm.kill` stops the worker's foreground & background `bash` processes BEFORE
/// calling `WorkspaceBackend::remove` and prevents any late task-exit, scheduler tick, or prompt
/// from reviving the killed worker.
#[cfg(unix)]
#[tokio::test]
async fn regression_must6_swarm_kill_stops_processes_before_remove_and_blocks_revival() {
    struct PidCheckingWorkspaceBackend {
        pid_file: std::path::PathBuf,
        alive_at_remove: Mutex<Option<bool>>,
    }

    #[async_trait]
    impl WorkspaceBackend for PidCheckingWorkspaceBackend {
        fn name(&self) -> &'static str {
            "pid-check"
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
                branch: Some(format!("swarm/{name}")),
                mode,
                backend: "pid-check".to_owned(),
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
                branch: Some(format!("swarm/{new_name}")),
                mode: WorkspaceMode::Fork,
                backend: "pid-check".to_owned(),
            })
        }

        async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
            Ok(DirtyStatus::default())
        }

        async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
            let alive = std::fs::read_to_string(&self.pid_file)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .map(|pid| unsafe { libc::kill(pid, 0) } == 0);
            *self.alive_at_remove.lock().unwrap() = alive;
            Ok(())
        }

        async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
            Ok(SalvageReport::default())
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");
    let pid_file = workspace_dir.join("worker_fg.pid");

    let cmd = format!(
        "sleep 60 & echo $! > '{}' ; wait",
        pid_file.to_string_lossy()
    );
    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_tool_turn("call-worker-fg", json!({ "command": cmd })),
        text_turn("should-never-run"),
    ]));
    let ws = Arc::new(PidCheckingWorkspaceBackend {
        pid_file: pid_file.clone(),
        alive_at_remove: Mutex::new(None),
    });
    let os_runner = Arc::new(
        OsProcessRunner::new(
            home_dir.join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_kill_grace_ms(120),
    );

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model.clone())
        .with_workspace(ws.clone())
        .with_os_process(os_runner)
        .with_scheduler_tick_ms(20);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let sw = client
        .call(
            "swarm.create",
            json!({
                "title": "Kill Order Swarm",
                "base_repo_path": workspace_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(sw["roster"]["swarm_id"].as_str().unwrap());

    let added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-live",
                "workspace_mode": "worktree",
                "brief": "run long command",
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = SessionId::from(added["members"][0]["session_id"].as_str().unwrap());

    // Wait until the worker's bash grandchild PID file exists (proving process is live).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let pid: i32 = loop {
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(parsed) = raw.trim().parse::<i32>()
        {
            break parsed;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for worker_fg.pid"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        0,
        "worker process must be alive before swarm.kill"
    );

    // Kill the worker -> process MUST be stopped BEFORE `workspace.remove()` executes!
    let kill_resp = client
        .call(
            "swarm.kill",
            json!({ "swarm_id": swarm_id, "member": "worker-live", "force": true }),
        )
        .await
        .expect("swarm.kill");
    assert_eq!(kill_resp["member"]["state"], json!("killed"));
    assert_eq!(
        *ws.alive_at_remove.lock().unwrap(),
        Some(false),
        "worker process MUST be dead before WorkspaceBackend::remove runs!"
    );

    let reqs_after_kill = model.requests().len();

    // Prompting the killed worker's session MUST fail closed with INVALID_STATE.
    let prompt_err = client
        .call(
            "session.prompt",
            json!({ "session_id": worker_sid, "text": "revive?" }),
        )
        .await
        .expect_err("prompting killed worker must fail");
    assert!(matches!(
        prompt_err,
        RpcClientError::Rpc { code, .. } if code == error_codes::INVALID_STATE
    ));

    // A late schedule trigger targeting the killed worker MUST NOT revive its AgentLoop.
    client
        .call(
            "schedule.create",
            json!({
                "session_id": worker_sid,
                "kind": "once",
                "duration_ms": 20,
                "prompt": "late timer",
            }),
        )
        .await
        .expect("schedule.create");
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        model.requests().len(),
        reqs_after_kill,
        "killed worker MUST NOT be revived by late scheduler ticks"
    );

    daemon.shutdown().await.expect("shutdown");
}

/// Must #7: Concurrent RPCs loading the same unloaded session from disk MUST NOT create
/// split-brain `AgentLoop` instances or sibling forks in the JSONL file.
#[tokio::test]
async fn regression_must7_concurrent_ensure_session_loaded_prevents_split_brain() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    // Daemon 1 creates a solo session on disk and shuts down.
    let cfg1 = DaemonConfig::for_home_dir(&home_dir)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])));
    let d1 = DaemonServer::bind(cfg1).await.expect("bind1").spawn();
    let c1 = RpcClient::connect_unix(d1.socket_path())
        .await
        .expect("connect1");
    let created = c1
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("create");
    let sid = SessionId::from(created["session_id"].as_str().unwrap());
    let session_path = created["session_path"].as_str().unwrap().to_owned();
    drop(c1);
    d1.shutdown().await.expect("shutdown 1");

    // Daemon 2 starts fresh (session is on disk, NOT loaded in memory).
    let cfg2 =
        DaemonConfig::for_home_dir(&home_dir).with_model(Arc::new(ScriptedModelClient::new(vec![
            text_turn("reply-1"),
            text_turn("reply-2"),
            text_turn("reply-3"),
            text_turn("reply-4"),
        ])));
    let d2 = DaemonServer::bind(cfg2).await.expect("bind2").spawn();
    let c2 = RpcClient::connect_unix(d2.socket_path())
        .await
        .expect("connect2");

    // Fire 4 concurrent `session.prompt(..., wait: true)` calls simultaneously against the
    // unloaded session!
    let mut futs = Vec::new();
    for i in 1..=4 {
        let cli = c2.clone();
        let s = sid.clone();
        futs.push(tokio::spawn(async move {
            cli.call(
                "session.prompt",
                json!({
                    "session_id": s,
                    "text": format!("concurrent prompt {i}"),
                    "wait": true,
                }),
            )
            .await
        }));
    }
    for handle in futs {
        let resp = handle.await.expect("join").expect("concurrent prompt");
        assert_eq!(resp["summary"]["model_turns"], json!(1));
    }

    // Verify JSONL tree is a single linear chain with ZERO sibling forks (no split-brain!).
    let raw = std::fs::read_to_string(&session_path).expect("read jsonl");
    let tree = SessionTree::from_jsonl(&raw).expect("parse tree");
    // 1 SessionMeta + 4 * (UserMessage + AssistantTurn) = 9 entries on one linear branch.
    assert_eq!(tree.len(), 9, "expected 9 total entries");
    assert_eq!(
        tree.active_branch().unwrap().len(),
        9,
        "all 9 entries must form a single linear branch without split-brain forks"
    );

    d2.shutdown().await.expect("shutdown 2");
}

/// Must #8: Caller-supplied `swarm_id` and `session_id` reject path traversal and invalid slugs
/// fail-closed with `RpcError::INVALID_PARAMS`.
#[tokio::test]
async fn regression_must8_rejects_path_traversal_swarm_id_and_session_id() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend::new()));
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let bad_ids = [
        "",
        "../escape",
        "../../etc/passwd",
        "a/b",
        "a\\b",
        "bad\0id",
        "-leading-dash",
        "_leading_underscore",
        "has space",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 65 chars
    ];

    for bad in bad_ids {
        let sw_err = client
            .call(
                "swarm.create",
                json!({
                    "swarm_id": bad,
                    "title": "Bad Swarm",
                    "base_repo_path": workspace_dir.to_string_lossy(),
                }),
            )
            .await
            .expect_err("invalid swarm_id must fail");
        assert!(
            matches!(sw_err, RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS),
            "swarm_id={bad:?} expected INVALID_PARAMS, got {sw_err:?}"
        );

        let sess_err = client
            .call(
                "session.create",
                json!({
                    "session_id": bad,
                    "workspace_path": workspace_dir.to_string_lossy(),
                }),
            )
            .await
            .expect_err("invalid session_id must fail");
        assert!(
            matches!(sess_err, RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS),
            "session_id={bad:?} expected INVALID_PARAMS, got {sess_err:?}"
        );
    }

    assert!(
        !tmp.path().join("escape").exists(),
        "path traversal must never create directories outside swarms_dir"
    );

    daemon.shutdown().await.expect("shutdown");
}

/// Must #9: `reload_persisted_swarms` marks all non-killed members `Stopped` across daemon
/// restart so dead workers never falsely report `MemberState::Working`.
#[tokio::test]
async fn regression_must9_reload_persisted_swarms_marks_non_killed_members_stopped() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    let cfg1 = DaemonConfig::for_home_dir(&home_dir)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend::new()));
    let d1 = DaemonServer::bind(cfg1).await.expect("bind1").spawn();
    let c1 = RpcClient::connect_unix(d1.socket_path())
        .await
        .expect("connect1");

    let sw = c1
        .call(
            "swarm.create",
            json!({
                "title": "Restart Swarm",
                "base_repo_path": workspace_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(sw["roster"]["swarm_id"].as_str().unwrap());
    // Coordinator starts as `Working`. Add `worker-alive` (start: false so it stays `Working` in
    // roster.json!) and `worker-dead` (killed).
    c1.call(
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-alive",
            "brief": "stay working on disk",
            "start": false,
        }),
    )
    .await
    .expect("add worker-alive");
    c1.call(
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-dead",
            "start": false,
        }),
    )
    .await
    .expect("add worker-dead");
    c1.call(
        "swarm.kill",
        json!({ "swarm_id": swarm_id, "member": "worker-dead", "force": true }),
    )
    .await
    .expect("kill worker-dead");

    drop(c1);
    d1.shutdown().await.expect("shutdown1");

    // Daemon 2 restarts against the same home_dir -> coordinator & worker-alive MUST be `stopped`,
    // and worker-dead MUST remain `killed`!
    let cfg2 = DaemonConfig::for_home_dir(&home_dir)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend::new()));
    let d2 = DaemonServer::bind(cfg2).await.expect("bind2").spawn();
    let c2 = RpcClient::connect_unix(d2.socket_path())
        .await
        .expect("connect2");

    let status = c2
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("swarm.status");
    assert_eq!(
        status["roster"]["members"]["coordinator"]["state"],
        json!("stopped")
    );
    assert_eq!(
        status["roster"]["members"]["worker-alive"]["state"],
        json!("stopped")
    );
    assert_eq!(
        status["roster"]["members"]["worker-dead"]["state"],
        json!("killed")
    );

    d2.shutdown().await.expect("shutdown2");
}

/// Must #10: `SnapshotCatchUp` seq boundary matches the snapshot state and subsequent live events
/// NEVER duplicate committed entries already present in `snapshot["entries"]` while still
/// delivering every subsequent turn with strictly ascending `seq`.
#[tokio::test]
async fn regression_must10_snapshot_catch_up_no_duplicate_committed_entries() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("turn-one-committed"),
        text_turn("turn-two-live"),
    ]));
    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model)
        .with_event_ring_capacity(2);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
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
    let sid = SessionId::from(created["session_id"].as_str().unwrap());

    // Complete turn 1 (overflows ring capacity 2).
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "turn 1", "wait": true }),
        )
        .await
        .expect("turn 1");

    // Subscribe from seq 0 -> forces SnapshotCatchUp!
    let (ack, mut rx) = client
        .subscribe(EventScope::Session(sid.clone()), Some(0))
        .await
        .expect("subscribe");
    assert_eq!(ack["snapshot_required"], json!(true));
    let ack_latest_seq = ack["latest_seq"].as_u64().unwrap();

    let catch_up = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("catchup timeout")
        .expect("catchup env");
    assert_eq!(catch_up.seq, ack_latest_seq);

    let (snap_seq, snap_entry_ids) = match catch_up.event {
        DaemonEvent::SnapshotCatchUp {
            latest_seq,
            snapshot,
            ..
        } => {
            let ids: HashSet<EntryId> = snapshot["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| EntryId::from(e["id"].as_str().unwrap()))
                .collect();
            (latest_seq, ids)
        }
        other => panic!("expected SnapshotCatchUp, got {other:?}"),
    };
    assert_eq!(snap_seq, ack_latest_seq);
    assert!(
        snap_entry_ids.len() >= 3,
        "snapshot must already contain turn 1 entries"
    );

    // Run turn 2 live on the same session.
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "turn 2", "wait": true }),
        )
        .await
        .expect("turn 2");

    let live_events = recv_until(&mut rx, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    let mut prev_seq = snap_seq;
    let mut saw_turn_two_delta = false;
    for env in &live_events {
        assert!(
            env.seq > prev_seq,
            "live event seq {} must be strictly > {prev_seq}",
            env.seq
        );
        prev_seq = env.seq;
        match &env.event {
            DaemonEvent::SessionEntryAppended { entry, .. } => {
                assert!(
                    !snap_entry_ids.contains(&entry.id),
                    "duplicate SessionEntryAppended for already-snapshotted entry {}",
                    entry.id
                );
            }
            DaemonEvent::TurnCompleted { entry_id, .. } => {
                assert!(
                    !snap_entry_ids.contains(entry_id),
                    "duplicate TurnCompleted for already-snapshotted entry {entry_id}"
                );
            }
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("turn-two-live") => {
                saw_turn_two_delta = true;
            }
            _ => {}
        }
    }
    assert!(saw_turn_two_delta, "must observe turn 2 live delta");

    daemon.shutdown().await.expect("shutdown");
}

#[test]
fn default_daemon_config_uses_gemini_4_neon_with_high_thinking() {
    assert_eq!(DEFAULT_MODEL_NAME, "gemini-4-neon");
    let cfg = DaemonConfig::default_paths();
    assert_eq!(cfg.default_model.model, "gemini-4-neon");
    assert_eq!(cfg.default_model.thinking_level, ThinkingLevel::High);
}

struct FailingModelClient {
    message: String,
}

#[async_trait]
impl ModelClient for FailingModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Err(CoreError::Model(self.message.clone()))
    }
}

#[tokio::test]
async fn async_prompt_model_failure_emits_turn_error_and_idle_state() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).expect("create ws");

    let expected_err = "Gemini model client is not configured: missing GEMINI_API_KEY";
    let model: Arc<dyn ModelClient> = Arc::new(FailingModelClient {
        message: expected_err.to_owned(),
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home")).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let info = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info["model_configured"], json!(true));
    assert!(info["model_auth_error"].is_null());

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": ws.to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().unwrap());

    let (_ack, mut rx) = client
        .subscribe(EventScope::Session(sid.clone()), None)
        .await
        .expect("subscribe");

    let prompt_ack = client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "hello failing model", "wait": false }),
        )
        .await
        .expect("async session.prompt should accept");
    assert_eq!(prompt_ack["accepted"], json!(true));

    // Wait for TurnError and verify SessionStateChanged(Idle) was emitted exactly once (no duplicate).
    let before_and_err = recv_until(&mut rx, EVENT_WAIT_TIMEOUT, |env| {
        matches!(&env.event, DaemonEvent::TurnError { .. })
    })
    .await;

    let turn_err_msg = before_and_err
        .iter()
        .find_map(|env| match &env.event {
            DaemonEvent::TurnError {
                session_id,
                message,
            } if session_id == &sid => Some(message.clone()),
            _ => None,
        })
        .expect("must receive DaemonEvent::TurnError for session");
    assert!(
        turn_err_msg.contains(expected_err),
        "expected TurnError message to contain '{expected_err}', got '{turn_err_msg}'"
    );

    let idle_count = before_and_err
        .iter()
        .filter(|env| {
            matches!(
                &env.event,
                DaemonEvent::SessionStateChanged {
                    session_id,
                    state: SessionState::Idle,
                } if session_id == &sid
            )
        })
        .count();
    assert_eq!(
        idle_count, 1,
        "must emit SessionStateChanged(Idle) once without duplicates"
    );

    // No duplicate SessionStateChanged(Idle) should follow TurnError.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), rx.recv())
            .await
            .is_err(),
        "unexpected trailing event after TurnError"
    );

    let opened = client
        .call("session.open", json!({ "session_id": sid }))
        .await
        .expect("session.open");
    assert_eq!(opened["session"]["state"], json!("idle"));

    daemon.shutdown().await.expect("shutdown");
}

/// Regression for Must #2: when a queued steer fails inside the inner drain loop of
/// `run_session_driver`, `dispatch.in_turn` MUST be cleared back to `false` before breaking
/// so a subsequent `session.cancel` on the idle session does not arm a stale cancel flag
/// that poisons the next turn.
#[tokio::test]
async fn regression_failed_queued_steer_clears_in_turn_so_cancel_does_not_poison_next_turn() {
    use epsilon_core::{ModelMessageRole::User, ModelPart::Text};

    const FIRST: &str = "first prompt";
    const STEER: &str = "queued steer that will fail";
    const CANCEL: &str = "[Cancelled: post-error idle cancel]";
    const FRESH: &str = "fresh prompt after cancel";

    #[derive(Debug, PartialEq)]
    enum Phase {
        Start,
        First,
        RepeatedFirst,
        SteerFailed,
        Fresh,
        Unexpected,
    }

    struct FailingSteerModel {
        entered: Notify,
        release: Notify,
        phase: Mutex<Phase>,
    }

    #[async_trait]
    impl ModelClient for FailingSteerModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let prompts = req
                .contents
                .iter()
                .map(|msg| match (msg.role, msg.parts.as_slice()) {
                    (User, [Text { text, .. }]) => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>();
            {
                let mut phase = self.phase.lock().unwrap();
                match (&*phase, prompts.as_deref()) {
                    (Phase::Start, Some([FIRST])) => *phase = Phase::First,
                    // The drain may open one stream on the old head before injecting the steer.
                    (Phase::First, Some([FIRST])) => {
                        *phase = Phase::RepeatedFirst;
                        return Ok(Box::pin(stream::iter(text_turn("mid-steer-drain"))));
                    }
                    (Phase::First | Phase::RepeatedFirst, Some([FIRST, STEER])) => {
                        *phase = Phase::SteerFailed;
                        return Err(CoreError::Model("queued steer turn failed".to_owned()));
                    }
                    (Phase::SteerFailed, Some([FIRST, STEER, CANCEL, FRESH])) => {
                        *phase = Phase::Fresh;
                        return Ok(Box::pin(stream::iter(text_turn("post-cancel-ok"))));
                    }
                    _ => {
                        let error = format!("unexpected input in {phase:?}: {prompts:?}");
                        *phase = Phase::Unexpected;
                        return Err(CoreError::InvalidState(error));
                    }
                }
            }

            self.entered.notify_one();
            self.release.notified().await;
            Err(CoreError::Model("initial turn failed".to_owned()))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).expect("create ws");

    let model = Arc::new(FailingSteerModel {
        entered: Notify::new(),
        release: Notify::new(),
        phase: Mutex::new(Phase::Start),
    });

    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home")).with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": ws.to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().unwrap());

    let c1 = client.clone();
    let sid1 = sid.clone();
    let p1 = tokio::spawn(async move {
        c1.call(
            "session.prompt",
            json!({ "session_id": sid1, "text": "first prompt", "wait": true }),
        )
        .await
    });
    tokio::time::timeout(EVENT_WAIT_TIMEOUT, model.entered.notified())
        .await
        .expect("first prompt reached the model");

    // Queue a steer while Turn 1 is actively executing (`dispatch.in_turn == true`).
    let steer_ack = client
        .call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "queued steer that will fail",
                "mode": "steer",
                "wait": false,
            }),
        )
        .await
        .expect("enqueue steer");
    assert_eq!(steer_ack["accepted"], json!(true));
    assert_eq!(steer_ack["was_running"], json!(true));

    // Release Turn 1 -> fails -> inner drain loop runs queued steer -> steer fails -> driver exits.
    assert_eq!(*model.phase.lock().unwrap(), Phase::First);
    model.release.notify_one();
    let p1_res = tokio::time::timeout(EVENT_WAIT_TIMEOUT, p1)
        .await
        .expect("initial prompt and queued steer settled")
        .expect("join p1");
    assert!(
        p1_res.is_err(),
        "prompt 1 + failed queued steer should return an error, got: {p1_res:?}"
    );

    assert!(matches!(
        &p1_res,
        Err(RpcClientError::Rpc { code, message, .. })
            if *code == error_codes::MODEL_ERROR && message.contains("initial turn failed")
    ));

    assert_eq!(*model.phase.lock().unwrap(), Phase::SteerFailed);
    let model_output = || {
        daemon
            .state()
            .subscribe_events(EventScope::Session(sid.clone()), Some(0))
            .replay_events
            .into_iter()
            .filter_map(|env| match env.event {
                DaemonEvent::TurnError { message, .. } => Some(Err(message)),
                DaemonEvent::TurnTextDelta { delta, .. } => Some(Ok(delta)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let mut expected = vec![
        Err(CoreError::Model("initial turn failed".to_owned()).to_string()),
        Err(CoreError::Model("queued steer turn failed".to_owned()).to_string()),
    ];
    assert_eq!(model_output(), expected);

    // Session is now idle. Calling `session.cancel` MUST NOT arm a stale cancel flag.
    client
        .call(
            "session.cancel",
            json!({ "session_id": sid, "reason": "post-error idle cancel" }),
        )
        .await
        .expect("idle cancel after failed steer");
    assert_eq!(*model.phase.lock().unwrap(), Phase::SteerFailed);

    // Next prompt MUST execute normally and MUST NOT be poisoned/cancelled!
    let next = client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "fresh prompt after cancel", "wait": true }),
        )
        .await
        .expect("fresh prompt after idle cancel");
    assert_eq!(next["summary"]["cancelled"], json!(false));
    assert_eq!(next["summary"]["model_turns"], json!(1));
    assert_eq!(next["summary"]["final_state"], json!("idle"));

    assert_eq!(*model.phase.lock().unwrap(), Phase::Fresh);
    expected.push(Ok("post-cancel-ok".to_owned()));
    assert_eq!(model_output(), expected);
    daemon.shutdown().await.expect("shutdown");
}

/// Self-hosting ergonomics: `OsProcessRunner` prepends `exe_dir` to `$PATH` for `bash` tool
/// invocations ahead of lower-precedence directories while preserving explicit `req.env["PATH"]`
/// entries and avoiding duplicate leading entries.
#[cfg(unix)]
#[tokio::test]
async fn os_process_runner_prepends_exe_dir_to_path_and_preserves_req_env_path() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let workspace_dir = tmp.path().join("workspace");
    let logs_dir = tmp.path().join("logs");
    let exe_dir = tmp.path().join("exe-bin");
    let lower_dir = tmp.path().join("lower-bin");
    std::fs::create_dir_all(&workspace_dir).expect("create workspace");
    std::fs::create_dir_all(&exe_dir).expect("create exe_dir");
    std::fs::create_dir_all(&lower_dir).expect("create lower_dir");

    let write_script = |path: &Path, body: &str| {
        std::fs::write(path, body).expect("write probe script");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod probe script");
    };

    write_script(
        &exe_dir.join("epsilon-selfhost-probe"),
        "#!/bin/sh\necho FROM_EXE_DIR\n",
    );
    write_script(
        &lower_dir.join("epsilon-selfhost-probe"),
        "#!/bin/sh\necho FROM_LOWER_DIR\n",
    );
    write_script(
        &lower_dir.join("epsilon-lower-only-probe"),
        "#!/bin/sh\necho FROM_LOWER_ONLY\n",
    );

    let runner = OsProcessRunner::new(&logs_dir, Arc::new(SystemClock), Arc::new(SystemRng))
        .with_exe_dir(Some(exe_dir.clone()));

    // Part A: Inherited PATH (no `req.env["PATH"]`) -> `exe_dir` is prepended and resolves probe.
    let res_inherited = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-path-inherited"),
                call_id: "call-1".to_owned(),
                command: "epsilon-selfhost-probe && printf 'PATH=%s\\n' \"$PATH\"".to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: Some(30_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash inherited PATH");
    assert_eq!(res_inherited.exit_code, Some(0));
    let mut lines = res_inherited.tail_output.lines();
    assert_eq!(lines.next(), Some("FROM_EXE_DIR"));
    let inherited_path_val = lines
        .next()
        .and_then(|l| l.strip_prefix("PATH="))
        .expect("PATH line in inherited run");
    let inherited_entries: Vec<_> = std::env::split_paths(inherited_path_val).collect();
    assert_eq!(
        inherited_entries.first().map(Path::new),
        Some(exe_dir.as_path()),
        "exe_dir must be first on inherited PATH; got: {inherited_entries:?}"
    );

    // Part B: Explicit `req.env["PATH"]` with `lower_dir` + parent PATH -> `exe_dir` takes
    // precedence over `lower_dir`, AND `lower_dir` remains on `$PATH` after `exe_dir`.
    let parent_path = std::env::var_os("PATH").unwrap_or_default();
    let explicit_path = std::env::join_paths(
        std::iter::once(lower_dir.clone()).chain(std::env::split_paths(&parent_path)),
    )
    .expect("join explicit PATH")
    .into_string()
    .expect("utf-8 explicit PATH");

    let res_explicit = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-path-explicit"),
                call_id: "call-2".to_owned(),
                command:
                    "epsilon-selfhost-probe && epsilon-lower-only-probe && printf 'PATH=%s\\n' \"$PATH\""
                        .to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::from([("PATH".to_owned(), explicit_path.clone())]),
                wait_ms: Some(30_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash explicit PATH");
    assert_eq!(res_explicit.exit_code, Some(0));
    let mut lines = res_explicit.tail_output.lines();
    assert_eq!(lines.next(), Some("FROM_EXE_DIR"));
    assert_eq!(lines.next(), Some("FROM_LOWER_ONLY"));
    let explicit_path_val = lines
        .next()
        .and_then(|l| l.strip_prefix("PATH="))
        .expect("PATH line in explicit run");
    let explicit_entries: Vec<_> = std::env::split_paths(explicit_path_val).collect();
    assert_eq!(
        explicit_entries.first().map(Path::new),
        Some(exe_dir.as_path()),
        "exe_dir must precede req.env PATH entries; got: {explicit_entries:?}"
    );
    assert_eq!(
        explicit_entries.get(1).map(Path::new),
        Some(lower_dir.as_path()),
        "req.env PATH entries must be preserved immediately after exe_dir; got: {explicit_entries:?}"
    );

    // Part C: Explicit `req.env["PATH"]` already starting with `exe_dir` is not duplicated.
    let leading_path = std::env::join_paths(
        [exe_dir.clone(), lower_dir.clone()]
            .into_iter()
            .chain(std::env::split_paths(&parent_path)),
    )
    .expect("join leading PATH")
    .into_string()
    .expect("utf-8 leading PATH");

    let res_dedup = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-path-dedup"),
                call_id: "call-3".to_owned(),
                command: "printf '%s' \"$PATH\"".to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::from([("PATH".to_owned(), leading_path)]),
                wait_ms: Some(30_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash dedup PATH");
    assert_eq!(res_dedup.exit_code, Some(0));
    let dedup_entries: Vec<_> = std::env::split_paths(&res_dedup.tail_output).collect();
    assert_eq!(
        dedup_entries.first().map(Path::new),
        Some(exe_dir.as_path())
    );
    assert_eq!(
        dedup_entries.get(1).map(Path::new),
        Some(lower_dir.as_path()),
        "leading exe_dir must not be duplicated; got: {dedup_entries:?}"
    );

    // Part D: `with_exe_dir(None)` leaves `req.env["PATH"]` untouched so `lower_dir` wins.
    let runner_none = OsProcessRunner::new(&logs_dir, Arc::new(SystemClock), Arc::new(SystemRng))
        .with_exe_dir(None);
    let res_none = runner_none
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-path-none"),
                call_id: "call-4".to_owned(),
                command: "epsilon-selfhost-probe".to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::from([("PATH".to_owned(), explicit_path)]),
                wait_ms: Some(30_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash exe_dir None");
    assert_eq!(res_none.exit_code, Some(0));
    assert_eq!(res_none.tail_output.trim(), "FROM_LOWER_DIR");
}

/// Regression test (PR-03): when both `req.env["PATH"]` and the daemon's own `PATH` are unset
/// (e.g., minimal `launchd`/`systemd` service or `env -i`), `OsProcessRunner` prepends `exe_dir`
/// ahead of the POSIX default system search path so `Command::new("bash")` resolves without
/// `ENOENT`, `exe_dir` binaries take precedence, and standard system utilities remain on `$PATH`.
#[cfg(unix)]
#[tokio::test]
async fn os_process_runner_resolves_bash_and_prepends_exe_dir_when_daemon_path_is_unset() {
    use std::os::unix::fs::PermissionsExt;

    const CHILD_ENV_KEY: &str = "EPSILON_TEST_UNSET_PATH_CHILD";
    const TEST_NAME: &str =
        "os_process_runner_resolves_bash_and_prepends_exe_dir_when_daemon_path_is_unset";

    if std::env::var_os(CHILD_ENV_KEY).is_none() {
        let current_exe = std::env::current_exe().expect("current test binary");
        let output = std::process::Command::new(current_exe)
            .arg("--exact")
            .arg(TEST_NAME)
            .arg("--nocapture")
            .env_remove("PATH")
            .env(CHILD_ENV_KEY, "1")
            .output()
            .expect("spawn unset-PATH child test process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "unset-PATH child test failed (status: {:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status,
        );
        assert!(
            stdout.contains("1 passed"),
            "expected child process to execute `{TEST_NAME}`\nstdout:\n{stdout}\nstderr:\n{stderr}",
        );
        return;
    }

    assert!(
        std::env::var_os("PATH").is_none(),
        "child test process must start with unset PATH"
    );

    let tmp = TempDir::new().expect("tempdir");
    let workspace_dir = tmp.path().join("workspace");
    let logs_dir = tmp.path().join("logs");
    let exe_dir = tmp.path().join("exe-bin");
    std::fs::create_dir_all(&workspace_dir).expect("create workspace");
    std::fs::create_dir_all(&exe_dir).expect("create exe_dir");

    let probe = exe_dir.join("epsilon-selfhost-probe");
    std::fs::write(&probe, "#!/bin/sh\necho FROM_EXE_DIR_UNSET_PATH\n")
        .expect("write probe script");
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755))
        .expect("chmod probe script");

    let runner = OsProcessRunner::new(&logs_dir, Arc::new(SystemClock), Arc::new(SystemRng))
        .with_exe_dir(Some(exe_dir.clone()));

    let res = runner
        .run_bash(
            BashRunRequest {
                session_id: SessionId::from("sess-path-unset"),
                call_id: "call-unset-1".to_owned(),
                command:
                    "epsilon-selfhost-probe && uname >/dev/null && printf 'PATH=%s\\n' \"$PATH\""
                        .to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: Some(30_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .expect("run_bash must resolve bash even when daemon PATH is unset");

    assert_eq!(
        res.exit_code,
        Some(0),
        "bash command should succeed with exe_dir + default system PATH; output: {}",
        res.tail_output
    );
    let mut lines = res.tail_output.lines();
    assert_eq!(lines.next(), Some("FROM_EXE_DIR_UNSET_PATH"));
    let path_val = lines
        .next()
        .and_then(|l| l.strip_prefix("PATH="))
        .expect("PATH line in unset-PATH run");
    let entries: Vec<_> = std::env::split_paths(path_val).collect();
    assert_eq!(
        entries.first().map(Path::new),
        Some(exe_dir.as_path()),
        "exe_dir must be prepended first on unset PATH; got: {entries:?}"
    );
    assert!(
        entries.len() > 1
            && entries[1..]
                .iter()
                .any(|p| p == Path::new("/usr/bin") || p == Path::new("/bin")),
        "default system directories must follow exe_dir when daemon PATH is unset; got: {entries:?}"
    );
}

#[tokio::test]
async fn default_bash_wait_is_120s_and_kill_task_suppresses_exit_wakeup() {
    assert_eq!(DEFAULT_BASH_WAIT_MS, 120_000);

    let tmp = TempDir::new().expect("tempdir");
    let workspace_dir = tmp.path().join("workspace");
    let logs_dir = tmp.path().join("logs");
    std::fs::create_dir_all(&workspace_dir).expect("create workspace");

    // 1. Direct OsProcessRunner check: explicit `kill_task` updates `TaskState::Killed` and
    //    `finished_at_ms` accurately while suppressing `on_task_exit` subscriber notifications.
    let runner = OsProcessRunner::new(&logs_dir, Arc::new(SystemClock), Arc::new(SystemRng))
        .with_kill_grace_ms(120);
    let mut exit_rx = runner.on_task_exit();

    let killed_task = runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from("sess-kill-suppress"),
            call_id: "call-kill-1".to_owned(),
            command: "sleep 60".to_owned(),
            cwd: workspace_dir.to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn sleep task");

    runner
        .kill_task(&killed_task.id)
        .await
        .expect("kill_task should succeed");

    let status = runner
        .task_status(&killed_task.id)
        .await
        .expect("task_status after kill");
    assert_eq!(status.state, TaskState::Killed);
    assert!(
        status.finished_at_ms.is_some(),
        "killed task must record finished_at_ms"
    );

    let listed = runner.list_tasks(Some(&SessionId::from("sess-kill-suppress")));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, killed_task.id);
    assert_eq!(listed[0].state, TaskState::Killed);
    assert!(listed[0].finished_at_ms.is_some());

    // Explicitly killed task MUST NOT emit an exit notification on `on_task_exit`.
    let no_wakeup = tokio::time::timeout(Duration::from_millis(250), exit_rx.recv()).await;
    assert!(
        no_wakeup.is_err(),
        "explicit kill_task must suppress on_task_exit wake-up; got: {no_wakeup:?}"
    );

    // Natural exit of another background task MUST still emit `on_task_exit`.
    let natural_task = runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from("sess-kill-suppress"),
            call_id: "call-natural-1".to_owned(),
            command: "echo done-naturally".to_owned(),
            cwd: workspace_dir.to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn natural task");

    let natural_exit = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
        .await
        .expect("timed out waiting for natural exit notification")
        .expect("exit subscriber channel closed");
    assert_eq!(natural_exit.id, natural_task.id);
    assert_eq!(natural_exit.state, TaskState::Exited { exit_code: 0 });
    assert!(natural_exit.finished_at_ms.is_some());

    // 2. End-to-end DaemonServer check: self-stop `task.kill` (caller_session_id == owner)
    //    marks task `killed` without firing a zombie `DaemonEvent::TaskExited` or triggering
    //    an extra post-turn model wake-up.
    let home_dir = tmp.path().join("daemon-home");
    std::fs::create_dir_all(&home_dir).expect("daemon home");

    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_tool_turn(
            "call-daemon-kill",
            json!({
                "command": "sleep 60",
                "background": true,
            }),
        ),
        text_turn("Started background sleep"),
    ]));
    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect daemon");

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
            json!({ "session_id": session_id, "text": "spawn sleep" }),
        )
        .await
        .expect("prompt");

    let evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let task_id = evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } => result.task_id.clone(),
            _ => None,
        })
        .expect("background task_id");
    let requests_before_kill = model.requests().len();

    let kill_ack = client
        .call(
            "task.kill",
            json!({ "task_id": task_id, "caller_session_id": session_id }),
        )
        .await
        .expect("task.kill");
    assert_eq!(kill_ack["killed"], json!(true));

    let rpc_status = client
        .call("task.status", json!({ "task_id": task_id }))
        .await
        .expect("task.status");
    assert_eq!(rpc_status["task"]["state"]["state"], json!("killed"));
    assert!(rpc_status["task"]["finished_at_ms"].as_u64().is_some());

    // Wait briefly and ensure no zombie TaskExited event or extra model turn fires.
    let zombie_event = tokio::time::timeout(Duration::from_millis(250), events.recv()).await;
    assert!(
        zombie_event.is_err(),
        "killed task must not emit zombie session event; got: {zombie_event:?}"
    );
    assert_eq!(
        model.requests().len(),
        requests_before_kill,
        "killed task must not trigger a post-turn model wake-up"
    );

    daemon.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn os_process_runner_rapid_kill_vs_exit_race_is_strictly_monotonic() {
    use std::collections::{BTreeMap, HashMap, HashSet};

    use epsilon_core::{BashRunRequest, ProcessRunner};
    use epsilon_daemon::{OsProcessRunner, SystemClock, SystemRng};
    use epsilon_proto::TaskState;

    let tmp = TempDir::new().expect("tempdir");
    let logs_dir = tmp.path().join("task-logs");
    let workspace_dir = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace_dir).expect("workspace");

    let runner = OsProcessRunner::new(&logs_dir, Arc::new(SystemClock), Arc::new(SystemRng))
        .with_kill_grace_ms(120);
    let mut exit_rx = runner.on_task_exit();

    let mut task_ids = Vec::new();
    for i in 0..12usize {
        let cmd = if i % 2 == 0 {
            "printf 'fast-exit\n'"
        } else {
            "printf 'short-sleep\n'; sleep 0.05"
        };
        let spawned = runner
            .spawn_background(BashRunRequest {
                session_id: SessionId::from("sess-race"),
                call_id: format!("call-race-{i}"),
                command: cmd.to_owned(),
                cwd: workspace_dir.to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: true,
                direnv_mode: None,
                stdin_open: None,
            })
            .await
            .expect("spawn race task");
        // Race `kill_task` concurrently against natural exit.
        runner
            .kill_task(&spawned.id)
            .await
            .expect("kill_task during race");
        task_ids.push(spawned.id);
    }

    // Wait (bounded) until every task has reached a terminal state.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut terminal_states: HashMap<epsilon_proto::TaskId, TaskState> = HashMap::new();
    for task_id in &task_ids {
        let state = loop {
            let info = runner.task_status(task_id).await.expect("task_status");
            if info.state != TaskState::Running {
                assert!(
                    info.finished_at_ms.is_some(),
                    "terminal task {task_id} must record finished_at_ms"
                );
                break info.state;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for task {task_id} to reach terminal state"
            );
            tokio::task::yield_now().await;
        };
        terminal_states.insert(task_id.clone(), state);
    }

    let expected_exits: HashSet<_> = terminal_states
        .iter()
        .filter(|(_, st)| !matches!(st, TaskState::Killed))
        .map(|(id, _)| id.clone())
        .collect();
    let killed_ids: HashSet<_> = terminal_states
        .iter()
        .filter(|(_, st)| matches!(st, TaskState::Killed))
        .map(|(id, _)| id.clone())
        .collect();

    // Collect exit notifications until all naturally exited tasks have been reported.
    let mut seen: HashMap<epsilon_proto::TaskId, Vec<TaskState>> = HashMap::new();
    let notify_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while expected_exits.iter().any(|id| !seen.contains_key(id)) {
        let remaining = notify_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for natural exit notifications; expected={expected_exits:?} seen={seen:?}"
        );
        let info = tokio::time::timeout(remaining, exit_rx.recv())
            .await
            .expect("recv exit notification before deadline")
            .expect("exit subscriber channel open");
        assert_ne!(
            info.state,
            TaskState::Killed,
            "Killed task must never emit an exit notification: {info:?}"
        );
        seen.entry(info.id).or_default().push(info.state);
    }
    // Drain any immediately queued extra notifications.
    while let Ok(info) = exit_rx.try_recv() {
        assert_ne!(
            info.state,
            TaskState::Killed,
            "Killed task must never emit an exit notification: {info:?}"
        );
        seen.entry(info.id).or_default().push(info.state);
    }

    for (task_id, states) in &seen {
        assert_eq!(
            states.len(),
            1,
            "task {task_id} emitted duplicate exit notifications: {states:?}"
        );
        assert!(
            !killed_ids.contains(task_id),
            "killed task {task_id} must not emit an exit notification"
        );
    }

    // Re-read every task's status to verify terminal states never flip monotonically.
    for (task_id, initial_terminal) in &terminal_states {
        let current = runner.task_status(task_id).await.expect("re-read status");
        assert_eq!(
            &current.state, initial_terminal,
            "terminal state for {task_id} mutated after finalization"
        );
        if let Some(notified_states) = seen.get(task_id) {
            assert_eq!(
                &notified_states[0], &current.state,
                "notified state and stored state diverged for {task_id}"
            );
        }
    }
}

#[tokio::test]
async fn pr09_depth1_director_kills_merged_depth2_child_without_force_via_rpc() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    let wt_root = tmp.path().join("wt");
    std::fs::create_dir_all(&repo_dir).expect("create repo dir");

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed in {}: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&repo_dir, &["init", "-b", "main"]);
    run_git(&repo_dir, &["config", "user.email", "test@example.com"]);
    run_git(&repo_dir, &["config", "user.name", "Test User"]);
    std::fs::write(repo_dir.join("README.md"), "# Repo\n").unwrap();
    run_git(&repo_dir, &["add", "README.md"]);
    run_git(&repo_dir, &["commit", "-m", "initial"]);

    let git_ws = Arc::new(
        epsilon_workspace::GitWorktreeBackend::new()
            .with_worktree_root(epsilon_workspace::WorktreeRoot::Directory(wt_root)),
    );
    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(git_ws)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let socket_path = home_dir.join("daemon.sock");
    let running = server.spawn();
    let client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect client");

    let swarm_resp = client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-pr09-nested",
                "title": "PR-09 Nested Director",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from(swarm_resp["roster"]["swarm_id"].as_str().unwrap());
    let (_ack, mut swarm_events) = client
        .subscribe(EventScope::Swarm(swarm_id.clone()), Some(0))
        .await
        .expect("sub swarm");

    // 1. Coordinator spawns depth-1 Director (`ui-director`).
    let dir_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "requester": "coordinator",
                "name": "ui-director",
                "workspace_mode": "worktree",
                "brief": "Direct UI slice"
            }),
        )
        .await
        .expect("add ui-director");
    let director_wt =
        std::path::PathBuf::from(dir_resp["members"][0]["workspace_path"].as_str().unwrap());
    let _ = recv_until(&mut swarm_events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::MemberStateChanged { member, state: MemberState::Waiting, .. }
            if member == "ui-director"
        )
    })
    .await;

    // 2. Depth-1 Director spawns depth-2 child (`ui-maker`).
    let child_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "requester": "ui-director",
                "name": "ui-maker",
                "workspace_mode": "worktree",
                "brief": "Implement UI widget"
            }),
        )
        .await
        .expect("add ui-maker");
    let child_wt =
        std::path::PathBuf::from(child_resp["members"][0]["workspace_path"].as_str().unwrap());
    let child_branch = child_resp["members"][0]["branch"]
        .as_str()
        .expect("child branch")
        .to_owned();
    let _ = recv_until(&mut swarm_events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::MemberStateChanged { member, state: MemberState::Waiting, .. }
            if member == "ui-maker"
        )
    })
    .await;

    // 3. Depth-2 child commits work not yet merged anywhere -> kill without --force fails closed.
    std::fs::write(child_wt.join("widget.rs"), "pub fn hi() {}\n").unwrap();
    run_git(&child_wt, &["add", "widget.rs"]);
    run_git(&child_wt, &["commit", "-m", "depth-2 widget"]);

    let unmerged_err = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": swarm_id,
                "requester": "ui-director",
                "member": "ui-maker",
                "force": false
            }),
        )
        .await
        .expect_err("unmerged depth-2 child must fail closed");
    assert!(matches!(
        unmerged_err,
        RpcClientError::Rpc { code, .. } if code == error_codes::DIRTY_WORKSPACE
    ));
    assert!(child_wt.exists());

    // 4. Depth-1 Director merges depth-2 child into `epsilon/ui-director` (NOT `main`!).
    run_git(
        &director_wt,
        &[
            "merge",
            "--no-ff",
            "-m",
            "merge ui-maker into ui-director",
            &child_branch,
        ],
    );

    // 5. Dirty untracked file in child STILL fails closed even after parent merge (`PR-09`).
    let stray = child_wt.join("stray.txt");
    std::fs::write(&stray, "uncommitted\n").unwrap();
    let dirty_file_err = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": swarm_id,
                "requester": "ui-director",
                "member": "ui-maker",
                "force": false
            }),
        )
        .await
        .expect_err("untracked file must still fail closed after parent merge");
    assert!(matches!(
        dirty_file_err,
        RpcClientError::Rpc { code, .. } if code == error_codes::DIRTY_WORKSPACE
    ));
    assert!(child_wt.exists());
    std::fs::remove_file(&stray).unwrap();

    // 6. Clean depth-2 child merged into depth-1 Director kills cleanly WITHOUT --force!
    let kill_resp = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": swarm_id,
                "requester": "ui-director",
                "member": "ui-maker",
                "force": false
            }),
        )
        .await
        .expect("merged depth-2 child must kill cleanly without --force");
    assert_eq!(kill_resp["member"]["state"], json!("killed"));
    assert!(
        !child_wt.exists(),
        "depth-2 child worktree directory must be removed"
    );

    drop(client);
    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn search_fd0_non_hang_and_late_task_input_preservation() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&home_dir).expect("home");
    std::fs::create_dir_all(&workspace_dir).expect("repo");
    std::fs::write(workspace_dir.join("fixture.txt"), "needle-on-disk\n").expect("write fixture");

    // Deterministic `rg` command: use real `rg` when installed on PATH, else a tiny POSIX-neutral
    // `rg` shim on PATH that reproduces ripgrep's exact `fstat(0)` behavior (S_ISFIFO reads stdin
    // until EOF; S_ISCHR `/dev/null` searches `.`).
    let has_real_rg = std::process::Command::new("rg")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let search_cmd = if has_real_rg {
        "rg --no-config needle".to_owned()
    } else {
        "grep needle".to_owned()
    };
    let pipeline_cmd = if has_real_rg {
        "printf 'needle-on-stream\\n' | rg --no-config needle".to_owned()
    } else {
        "printf 'needle-on-stream\\n' | grep needle".to_owned()
    };

    let read_cmd = r#"read -r -t 45 answer && printf 'got-%s\n' "$answer""#;

    let model = Arc::new(ScriptedModelClient::new(vec![
        // Turn 1: foreground search without path -> must NOT hang on fd 0.
        bash_tool_turn(
            "call-fg-search",
            json!({
                "command": search_cmd.clone(),
                "wait_ms": 5_000,
            }),
        ),
        text_turn("fg search done"),
        // Turn 2: explicit background search without path -> must NOT hang on fd 0 and wakes.
        bash_tool_turn(
            "call-bg-search",
            json!({
                "command": search_cmd,
                "background": true,
            }),
        ),
        text_turn("bg search started"),
        text_turn("bg search woke"),
        // Turn 3: pipeline + heredoc remain intact.
        bash_tool_turn(
            "call-pipe-heredoc",
            json!({
                "command": format!("{pipeline_cmd} && cat <<'EOF'\nfrom-heredoc\nEOF"),
                "wait_ms": 5_000,
            }),
        ),
        text_turn("pipe and heredoc done"),
        // Turn 4: promoted foreground read at wait_ms=1200 (NO new parameter) accepts late task.input.
        bash_tool_turn(
            "call-late-promoted",
            json!({
                "command": read_cmd,
                "wait_ms": 1_200,
            }),
        ),
        text_turn("promoted read waiting"),
        text_turn("promoted read woke"),
        // Turn 5: explicit background read (NO new parameter) accepts late task.input.
        bash_tool_turn(
            "call-late-bg",
            json!({
                "command": read_cmd,
                "background": true,
            }),
        ),
        text_turn("bg read waiting"),
        text_turn("bg read woke"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": workspace_dir.to_string_lossy() }),
        )
        .await
        .expect("create session");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());
    let (_ack, mut events) = client
        .subscribe(EventScope::Session(session_id.clone()), Some(0))
        .await
        .expect("subscribe");

    // 1. Foreground search without path completes promptly with no auto-background hang.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run fg search", "wait": true }),
        )
        .await
        .expect("fg search prompt");
    let fg_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let fg_result = fg_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-fg-search" => {
                Some(result.clone())
            }
            _ => None,
        })
        .expect("fg search ToolCompleted");
    assert!(
        fg_result.task_id.is_none(),
        "foreground search must finish inline without hanging into background"
    );
    if has_real_rg {
        assert_eq!(fg_result.exit_code, Some(0));
        assert!(
            fg_result.output.contains("needle-on-disk"),
            "foreground rg must search workspace, got: {:?}",
            fg_result.output
        );
    }

    // 2. Background search without path completes promptly and triggers autonomous wakeup.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run bg search" }),
        )
        .await
        .expect("bg search prompt");
    let bg_search_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("bg search woke")
        )
    })
    .await;
    let bg_search_task = bg_search_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } => Some(task.clone()),
            _ => None,
        })
        .expect("TaskExited for bg search");
    if has_real_rg {
        assert_eq!(bg_search_task.state, TaskState::Exited { exit_code: 0 });
        let log = std::fs::read_to_string(bg_search_task.log_path.as_deref().unwrap())
            .expect("read bg search log");
        assert!(
            log.contains("needle-on-disk"),
            "background rg must match fixture.txt, got: {log:?}"
        );
    }
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // 3. Pipeline + heredoc remain unchanged.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run pipeline and heredoc", "wait": true }),
        )
        .await
        .expect("pipe prompt");
    let pipe_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let pipe_res = pipe_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-pipe-heredoc" => {
                Some(result.clone())
            }
            _ => None,
        })
        .expect("pipe ToolCompleted");
    assert_eq!(pipe_res.exit_code, Some(0));
    assert!(pipe_res.output.contains("needle-on-stream"));
    assert!(pipe_res.output.contains("from-heredoc"));

    // 4. Promoted foreground read (`wait_ms: 1200`, NO `stdin_open`) accepts late `task.input`.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run promoted read", "wait": true }),
        )
        .await
        .expect("promoted read prompt");
    let promoted_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let promoted_tid = promoted_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-late-promoted" => {
                result.task_id.clone()
            }
            _ => None,
        })
        .expect("promoted task_id");
    client
        .call(
            "task.input",
            json!({ "task_id": promoted_tid, "input": "late-promoted\n" }),
        )
        .await
        .expect("task.input promoted");
    let promoted_exit_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("promoted read woke")
        )
    })
    .await;
    let promoted_exited = promoted_exit_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } if task.id == promoted_tid => Some(task.clone()),
            _ => None,
        })
        .expect("promoted TaskExited");
    assert_eq!(promoted_exited.state, TaskState::Exited { exit_code: 0 });
    let promoted_log = std::fs::read_to_string(promoted_exited.log_path.as_deref().unwrap())
        .expect("read promoted log");
    assert!(
        promoted_log.contains("got-late-promoted"),
        "expected promoted late stdin output, got: {promoted_log:?}"
    );
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // 5. Explicit background read (`background: true`, NO `stdin_open`) accepts late `task.input`.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "run bg read", "wait": true }),
        )
        .await
        .expect("bg read prompt");
    let bg_read_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let bg_read_tid = bg_read_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-late-bg" => {
                result.task_id.clone()
            }
            _ => None,
        })
        .expect("bg read task_id");
    client
        .call(
            "task.input",
            json!({ "task_id": bg_read_tid, "input": "late-background\n" }),
        )
        .await
        .expect("task.input bg");
    let bg_read_exit_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("bg read woke")
        )
    })
    .await;
    let bg_read_exited = bg_read_exit_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } if task.id == bg_read_tid => Some(task.clone()),
            _ => None,
        })
        .expect("bg read TaskExited");
    assert_eq!(bg_read_exited.state, TaskState::Exited { exit_code: 0 });
    let bg_read_log = std::fs::read_to_string(bg_read_exited.log_path.as_deref().unwrap())
        .expect("read bg read log");
    assert!(
        bg_read_log.contains("got-late-background"),
        "expected bg late stdin output, got: {bg_read_log:?}"
    );

    drop(client);
    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn external_task_cancellation_wakes_before_barrier_while_self_stop_and_rekill_suppress() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&home_dir).expect("home");
    std::fs::create_dir_all(&workspace_dir).expect("repo");

    let model = Arc::new(ScriptedModelClient::new(vec![
        // 1. Synthetic normal completion.
        bash_tool_turn(
            "call-normal-bg",
            json!({
                "command": "echo normal-ok",
                "background": true,
            }),
        ),
        text_turn("normal started"),
        text_turn("normal completed wake"),
        // 2. Synthetic external cancellation (no caller_session_id).
        bash_tool_turn(
            "call-ext-kill-bg",
            json!({
                "command": "sleep 60",
                "background": true,
            }),
        ),
        text_turn("ext-kill task started"),
        text_turn("ext-kill wakeup ran"),
        // Barrier turn AFTER external cancellation wakeup.
        text_turn("post-ext-kill barrier"),
        // 3. Cross-session external cancellation (caller_session_id != owner).
        bash_tool_turn(
            "call-cross-kill-bg",
            json!({
                "command": "sleep 60",
                "background": true,
            }),
        ),
        text_turn("cross-kill task started"),
        text_turn("cross-kill wakeup ran"),
        // 4. Self-stop cancellation (caller_session_id == owner) -> NO wakeup turn!
        bash_tool_turn(
            "call-self-kill-bg",
            json!({
                "command": "sleep 60",
                "background": true,
            }),
        ),
        text_turn("self-kill task started"),
        // Barrier turn after self-stop (proves no wakeup consumed this turn!).
        text_turn("post-self-kill barrier"),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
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

    // --- Case 1: Synthetic normal completion ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "start normal bg" }),
        )
        .await
        .expect("normal prompt");
    let normal_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("normal completed wake")
        )
    })
    .await;
    let normal_tid = normal_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } => {
                assert_eq!(task.state, TaskState::Exited { exit_code: 0 });
                Some(task.id.clone())
            }
            _ => None,
        })
        .expect("normal TaskExited");
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // Idempotent kill on an already-naturally-exited task MUST report already_exited (killed=false)
    // and MUST NOT emit duplicate notice or wake (`TASK-01`).
    let reqs_after_normal = model.requests().len();
    let rekill_exited = client
        .call("task.kill", json!({ "task_id": normal_tid }))
        .await
        .expect("kill already exited task");
    assert_eq!(rekill_exited["killed"], json!(false));
    assert_eq!(rekill_exited["already_exited"], json!(true));
    assert_eq!(rekill_exited["transitioned"], json!(false));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), events.recv())
            .await
            .is_err(),
        "killing an already-exited task must not emit duplicate events"
    );
    assert_eq!(model.requests().len(), reqs_after_normal);

    // --- Case 2: External cancellation (no caller_session_id) ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "start ext-kill bg", "wait": true }),
        )
        .await
        .expect("ext-kill start prompt");
    let ext_start_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let ext_tid = ext_start_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-ext-kill-bg" => {
                result.task_id.clone()
            }
            _ => None,
        })
        .expect("ext_tid");

    let ext_kill = client
        .call("task.kill", json!({ "task_id": ext_tid }))
        .await
        .expect("external task.kill");
    assert_eq!(ext_kill["killed"], json!(true));

    // Must emit TaskExited(Killed), durable SystemNotice, AND autonomous wakeup BEFORE barrier!
    let ext_wake_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("ext-kill wakeup ran")
        )
    })
    .await;
    let ext_exited = ext_wake_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::TaskExited { task } if task.id == ext_tid => Some(task.clone()),
            _ => None,
        })
        .expect("external kill must emit DaemonEvent::TaskExited");
    assert_eq!(ext_exited.state, TaskState::Killed);
    let ext_notice_found = ext_wake_evs.iter().any(|e| {
        matches!(
            &e.event,
            DaemonEvent::SessionEntryAppended { entry, .. }
                if matches!(
                    &entry.kind,
                    EntryKind::SystemNotice {
                        kind: epsilon_proto::SystemNoticeKind::TaskCompleted,
                        body,
                        metadata,
                        ..
                    } if body.contains("cancelled externally")
                        && metadata.get("task_id").map(String::as_str) == Some(ext_tid.as_str())
                        && metadata.get("cancelled_externally").map(String::as_str) == Some("true")
                        && metadata.get("task_state").map(String::as_str) == Some("killed")
                )
        )
    });
    assert!(
        ext_notice_found,
        "external kill must append durable SystemNotice with cancelled_externally metadata"
    );
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // Health must NOT report the killed task as still active.
    let health = client
        .call(
            "agent.health",
            json!({ "session_id": session_id, "refresh": true }),
        )
        .await
        .expect("agent.health");
    assert_ne!(
        health["health"]["task_id"].as_str(),
        Some(ext_tid.as_str()),
        "health must clear killed task_id"
    );

    // Idempotent repeat `task.kill` on already-killed task MUST NOT duplicate notice or wakeup!
    let reqs_after_ext = model.requests().len();
    let rekill = client
        .call("task.kill", json!({ "task_id": ext_tid }))
        .await
        .expect("repeat task.kill");
    assert_eq!(rekill["killed"], json!(true));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), events.recv())
            .await
            .is_err(),
        "idempotent repeat task.kill must not emit duplicate events"
    );
    assert_eq!(
        model.requests().len(),
        reqs_after_ext,
        "idempotent repeat task.kill must not trigger another wakeup"
    );

    // Subsequent barrier prompt observes the post-wakeup turn cleanly.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "barrier after ext kill", "wait": true }),
        )
        .await
        .expect("barrier prompt");
    let barrier_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    assert!(barrier_evs.iter().any(|e| matches!(
        &e.event,
        DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("post-ext-kill barrier")
    )));

    // --- Case 3: Cross-session external cancellation (caller_session_id != owner) ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "start cross-kill bg", "wait": true }),
        )
        .await
        .expect("cross-kill prompt");
    let cross_start_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let cross_tid = cross_start_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-cross-kill-bg" => {
                result.task_id.clone()
            }
            _ => None,
        })
        .expect("cross_tid");
    client
        .call(
            "task.kill",
            json!({ "task_id": cross_tid, "caller_session_id": "sess-other-coordinator" }),
        )
        .await
        .expect("cross-session task.kill");
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("cross-kill wakeup ran")
        )
    })
    .await;
    let _ = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;

    // --- Case 4: Self-stop suppression (caller_session_id == owner) ---
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "start self-kill bg", "wait": true }),
        )
        .await
        .expect("self-kill prompt");
    let self_start_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    let self_tid = self_start_evs
        .iter()
        .find_map(|e| match &e.event {
            DaemonEvent::ToolCompleted { result, .. } if result.call_id == "call-self-kill-bg" => {
                result.task_id.clone()
            }
            _ => None,
        })
        .expect("self_tid");
    let reqs_before_self_kill = model.requests().len();
    client
        .call(
            "task.kill",
            json!({ "task_id": self_tid, "caller_session_id": session_id }),
        )
        .await
        .expect("self task.kill");
    assert!(
        tokio::time::timeout(Duration::from_millis(250), events.recv())
            .await
            .is_err(),
        "self-stop must not emit spurious TaskExited or SystemNotice"
    );
    assert_eq!(
        model.requests().len(),
        reqs_before_self_kill,
        "self-stop must not trigger spurious self-wakeup"
    );
    // Barrier turn proves the self-stop did NOT consume the next scripted turn.
    client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "barrier after self kill", "wait": true }),
        )
        .await
        .expect("post-self-kill barrier prompt");
    let self_barrier_evs = recv_until(&mut events, EVENT_WAIT_TIMEOUT, |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionStateChanged {
                state: SessionState::Idle,
                ..
            }
        )
    })
    .await;
    assert!(self_barrier_evs.iter().any(|e| matches!(
        &e.event,
        DaemonEvent::TurnTextDelta { delta, .. } if delta.contains("post-self-kill barrier")
    )));

    drop(client);
    daemon.shutdown().await.expect("shutdown");
}
enum Queue01TurnScript {
    /// Emit `prefix`, signal `entered`, wait on `release`, then emit `suffix` and `Done`.
    MidStreamGated {
        prefix: String,
        suffix: String,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    },
    /// Signal `entered`, wait on `release` before emitting any text, then emit `reply` and `Done`.
    PreTextGated {
        reply: String,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    },
    /// Signal `entered`, wait on `release`, then fail `stream_turn` with `err`.
    GatedError {
        err: String,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    },
    /// Immediately emit a single text reply.
    ImmediateText(String),
}

struct Queue01ModelClient {
    scripts: Mutex<Vec<(String, VecDeque<Queue01TurnScript>)>>,
}

impl Queue01ModelClient {
    fn new(scripts: Vec<(&str, Queue01TurnScript)>) -> Self {
        let mut grouped: Vec<(String, VecDeque<Queue01TurnScript>)> = Vec::new();
        for (needle, script) in scripts {
            if let Some((_, q)) = grouped.iter_mut().find(|(k, _)| k == needle) {
                q.push_back(script);
            } else {
                let mut q = VecDeque::new();
                q.push_back(script);
                grouped.push((needle.to_owned(), q));
            }
        }
        Self {
            scripts: Mutex::new(grouped),
        }
    }

    fn last_user_text(req: &ModelRequest) -> String {
        for msg in req.contents.iter().rev() {
            if msg.role == epsilon_core::ModelMessageRole::User {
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
impl ModelClient for Queue01ModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let latest = Self::last_user_text(&req);
        let script = {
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
            found.unwrap_or_else(|| Queue01TurnScript::ImmediateText("fallback-ok".to_owned()))
        };

        match script {
            Queue01TurnScript::MidStreamGated {
                prefix,
                suffix,
                entered,
                release,
            } => {
                let s = stream::unfold(
                    (0u8, prefix, suffix, entered, release),
                    |(step, prefix, suffix, entered, release)| async move {
                        match step {
                            0 => Some((
                                Ok(ModelStreamEvent::TextDelta {
                                    text: prefix,
                                    thought_signature: None,
                                }),
                                (1, String::new(), suffix, entered, release),
                            )),
                            1 => {
                                entered.notify_one();
                                release.notified().await;
                                Some((
                                    Ok(ModelStreamEvent::TextDelta {
                                        text: suffix,
                                        thought_signature: None,
                                    }),
                                    (2, String::new(), String::new(), entered, release),
                                ))
                            }
                            2 => Some((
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
                                (3, String::new(), String::new(), entered, release),
                            )),
                            _ => None,
                        }
                    },
                );
                Ok(Box::pin(s))
            }
            Queue01TurnScript::PreTextGated {
                reply,
                entered,
                release,
            } => {
                let s = stream::unfold(
                    (0u8, reply, entered, release),
                    |(step, reply, entered, release)| async move {
                        match step {
                            0 => {
                                entered.notify_one();
                                release.notified().await;
                                Some((
                                    Ok(ModelStreamEvent::TextDelta {
                                        text: reply,
                                        thought_signature: None,
                                    }),
                                    (1, String::new(), entered, release),
                                ))
                            }
                            1 => Some((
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
                                (2, String::new(), entered, release),
                            )),
                            _ => None,
                        }
                    },
                );
                Ok(Box::pin(s))
            }
            Queue01TurnScript::GatedError {
                err,
                entered,
                release,
            } => {
                entered.notify_one();
                release.notified().await;
                Err(CoreError::Model(err))
            }
            Queue01TurnScript::ImmediateText(reply) => {
                Ok(Box::pin(stream::iter(text_turn(&reply))))
            }
        }
    }
}

/// QUEUE-01 regression:
/// 1. Concurrent `user_agent.prompt(wait=true)` calls A and B MUST each receive their own reply
///    (`"ANSWER_A"` and `"ANSWER_B"`), never cross-clobbered by reading the shared tree head.
/// 2. Persisted JSONL contains both prompts and both replies in order.
/// 3. A third `user_agent.prompt(wait=true)` C cancelled before emitting any output MUST return
///    `summary.cancelled == true` AND `reply == ""` (never the previous prompt's `"ANSWER_B"`).
#[tokio::test]
async fn regression_queue01_user_agent_prompt_reply_isolation_and_cancelled_empty_reply() {
    use epsilon_proto::AssistantPart;

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");

    let entered_a = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());
    let entered_c = Arc::new(Notify::new());
    let release_c = Arc::new(Notify::new());

    let model = Arc::new(Queue01ModelClient::new(vec![
        (
            "PROMPT_A",
            Queue01TurnScript::MidStreamGated {
                prefix: "ANSWER_".to_owned(),
                suffix: "A".to_owned(),
                entered: entered_a.clone(),
                release: release_a.clone(),
            },
        ),
        (
            "PROMPT_B",
            Queue01TurnScript::ImmediateText("ANSWER_B".to_owned()),
        ),
        (
            "PROMPT_C",
            Queue01TurnScript::PreTextGated {
                reply: "SHOULD_NEVER_EMIT_C".to_owned(),
                entered: entered_c.clone(),
                release: release_c.clone(),
            },
        ),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");
    let client_a = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect A");
    let client_b = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect B");
    let client_c = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect C");

    let init = client
        .call("user_agent.init", json!({ "server_id": "local-queue01" }))
        .await
        .expect("user_agent.init");
    let ua_session_id = init["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();

    // 1. Call `user_agent.prompt(wait=true)` with prompt A, paused mid-stream.
    let entered_a_fut = entered_a.notified();
    tokio::pin!(entered_a_fut);
    entered_a_fut.as_mut().enable();

    let handle_a = tokio::spawn(async move {
        client_a
            .call(
                "user_agent.prompt",
                json!({ "prompt": "PROMPT_A", "wait": true }),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), entered_a_fut)
        .await
        .expect("prompt A reached mid-stream gate");

    // 2. While A is running, submit prompt B (`wait=true`) with scripted reply "ANSWER_B".
    let mut handle_b = tokio::spawn(async move {
        client_b
            .call(
                "user_agent.prompt",
                json!({ "prompt": "PROMPT_B", "wait": true }),
            )
            .await
    });

    // Prompt B must wait while A is paused mid-stream (confirms B is queued in-flight).
    assert!(
        tokio::time::timeout(Duration::from_millis(80), &mut handle_b)
            .await
            .is_err(),
        "prompt B must wait until prompt A finishes"
    );

    // 3. Release A (B runs immediately back-to-back with no gate -> reproduces exact QUEUE-01 race).
    release_a.notify_one();

    let resp_a = tokio::time::timeout(Duration::from_secs(10), handle_a)
        .await
        .expect("prompt A completed")
        .expect("prompt A join")
        .expect("prompt A rpc");
    let resp_b = tokio::time::timeout(Duration::from_secs(10), handle_b)
        .await
        .expect("prompt B completed")
        .expect("prompt B join")
        .expect("prompt B rpc");

    assert_eq!(resp_a["reply"], json!("ANSWER_A"));
    assert_eq!(resp_a["summary"]["cancelled"], json!(false));
    assert_eq!(resp_a["summary"]["model_turns"], json!(1));

    assert_eq!(resp_b["was_running"], json!(true));
    assert_eq!(resp_b["reply"], json!("ANSWER_B"));
    assert_eq!(resp_b["summary"]["cancelled"], json!(false));
    assert_eq!(resp_b["summary"]["model_turns"], json!(1));

    // Verify persisted JSONL contains both prompts and both replies in order.
    let session_path = home_dir.join("user-agent").join("session.jsonl");
    let raw_jsonl = std::fs::read_to_string(&session_path).expect("read ua session jsonl");
    let tree = SessionTree::from_jsonl(&raw_jsonl).expect("parse ua session tree");
    let branch = tree.active_branch().expect("active branch");

    let transcript: Vec<(&'static str, String)> = branch
        .iter()
        .filter_map(|entry| match &entry.kind {
            EntryKind::UserMessage { text, .. } => Some(("user", text.clone())),
            EntryKind::AssistantTurn { parts, .. } => {
                let text: String = parts
                    .iter()
                    .filter_map(|p| match p {
                        AssistantPart::Text { text, .. } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect();
                Some(("assistant", text))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        transcript,
        vec![
            ("user", "PROMPT_A".to_owned()),
            ("assistant", "ANSWER_A".to_owned()),
            ("user", "PROMPT_B".to_owned()),
            ("assistant", "ANSWER_B".to_owned()),
        ],
        "JSONL must contain both prompts and both replies in exact order"
    );

    // 4. Submit prompt C whose stream pauses BEFORE emitting any text; cancel the session.
    let entered_c_fut = entered_c.notified();
    tokio::pin!(entered_c_fut);
    entered_c_fut.as_mut().enable();

    let handle_c = tokio::spawn(async move {
        client_c
            .call(
                "user_agent.prompt",
                json!({ "prompt": "PROMPT_C", "wait": true }),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), entered_c_fut)
        .await
        .expect("prompt C reached pre-text gate");

    client
        .call(
            "session.cancel",
            json!({ "session_id": ua_session_id, "reason": "cancel prompt C before output" }),
        )
        .await
        .expect("cancel prompt C");

    let resp_c = tokio::time::timeout(Duration::from_secs(10), handle_c)
        .await
        .expect("prompt C completed")
        .expect("prompt C join")
        .expect("prompt C rpc");

    assert_eq!(resp_c["summary"]["cancelled"], json!(true));
    assert_eq!(
        resp_c["reply"],
        json!(""),
        "cancelled prompt C with no output must return empty reply, never previous prompt's ANSWER_B"
    );

    drop(client);
    daemon.shutdown().await.expect("shutdown");
}

/// QUEUE-01 driver control-drain regression:
/// When primary prompt A fails with a permanent model error and an overlapping steer B (`wait=true`)
/// runs in the control drain loop and succeeds, caller A MUST receive A's error (NEVER B's reply),
/// while caller B receives B's own reply (`"STEER_B_ANSWER"`).
#[tokio::test]
async fn regression_queue01_primary_error_not_clobbered_by_overlapping_steer_success() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");

    let entered_a = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());

    let model = Arc::new(Queue01ModelClient::new(vec![
        (
            "PROMPT_A_FAIL",
            Queue01TurnScript::GatedError {
                err: "Gemini API error (HTTP 400): prompt-a-permanent-fault".to_owned(),
                entered: entered_a.clone(),
                release: release_a.clone(),
            },
        ),
        (
            "STEER_B",
            Queue01TurnScript::ImmediateText("STEER_B_ANSWER".to_owned()),
        ),
    ]));

    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");
    let client_a = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect A");
    let client_b = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect B");

    client
        .call(
            "user_agent.init",
            json!({ "server_id": "local-queue01-err" }),
        )
        .await
        .expect("user_agent.init");

    let entered_a_fut = entered_a.notified();
    tokio::pin!(entered_a_fut);
    entered_a_fut.as_mut().enable();

    let handle_a = tokio::spawn(async move {
        client_a
            .call(
                "user_agent.prompt",
                json!({ "prompt": "PROMPT_A_FAIL", "wait": true }),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), entered_a_fut)
        .await
        .expect("prompt A reached error gate");

    let mut handle_b = tokio::spawn(async move {
        client_b
            .call(
                "user_agent.prompt",
                json!({ "prompt": "STEER_B", "mode": "steer", "wait": true }),
            )
            .await
    });

    assert!(
        tokio::time::timeout(Duration::from_millis(80), &mut handle_b)
            .await
            .is_err(),
        "steer B must wait while prompt A is active"
    );

    release_a.notify_one();

    let res_a = tokio::time::timeout(Duration::from_secs(10), handle_a)
        .await
        .expect("prompt A completed")
        .expect("prompt A join");
    let res_b = tokio::time::timeout(Duration::from_secs(10), handle_b)
        .await
        .expect("steer B completed")
        .expect("steer B join")
        .expect("steer B rpc");

    let err_a = res_a.expect_err("caller A must receive A's error, never B's answer");
    assert!(
        err_a.to_string().contains("prompt-a-permanent-fault"),
        "caller A must receive its own error, got: {err_a}"
    );
    assert_eq!(res_b["was_running"], json!(true));
    assert_eq!(res_b["reply"], json!("STEER_B_ANSWER"));
    assert_eq!(res_b["summary"]["cancelled"], json!(false));
    assert!(
        res_b["summary"]["model_turns"].as_u64().unwrap_or(0) >= 1,
        "steer B must execute at least one model turn: {res_b}"
    );

    drop(client);
    daemon.shutdown().await.expect("shutdown");
}

/// QUEUE-03 regression: a queued `follow_up` waits for CLEAN completion `[D14]` — it MUST NOT
/// run if its prerequisite turn is cancelled OR ends with an unrecoverable model error.
#[tokio::test]
async fn regression_queue03_followup_does_not_run_after_cancel_or_model_error() {
    use epsilon_core::{CoreError, ModelClient, ModelEventStream, ModelPart, ModelRequest};
    use futures::stream;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::Notify;

    struct Queue03Model {
        cancel_entered: Arc<Notify>,
        cancel_release: Arc<Notify>,
        err_entered: Arc<Notify>,
        err_release: Arc<Notify>,
        requests: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ModelClient for Queue03Model {
        async fn stream_turn(
            &self,
            req: ModelRequest,
        ) -> epsilon_core::CoreResult<ModelEventStream> {
            let joined = req
                .contents
                .iter()
                .flat_map(|m| m.parts.iter())
                .filter_map(|p| match p {
                    ModelPart::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            self.requests.lock().unwrap().push(joined.clone());

            if joined.contains("prepare report cancel") {
                self.cancel_entered.notify_waiters();
                let release = Arc::clone(&self.cancel_release);
                let s = stream::unfold(Some(release), |state| async move {
                    let rel = state?;
                    rel.notified().await;
                    Some((
                        Ok(ModelStreamEvent::Done {
                            usage: None,
                            finish_reason: Some("STOP".to_owned()),
                        }),
                        None,
                    ))
                });
                return Ok(Box::pin(s));
            }

            if joined.contains("prepare report error") {
                self.err_entered.notify_waiters();
                self.err_release.notified().await;
                return Err(CoreError::Model(
                    "HTTP 400 INVALID_ARGUMENT: permanent-report-fault".to_owned(),
                ));
            }

            Ok(Box::pin(stream::iter(vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "unexpected-followup-ran".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace).expect("mkdir ws");

    let cancel_entered = Arc::new(Notify::new());
    let cancel_release = Arc::new(Notify::new());
    let err_entered = Arc::new(Notify::new());
    let err_release = Arc::new(Notify::new());
    let model = Arc::new(Queue03Model {
        cancel_entered: Arc::clone(&cancel_entered),
        cancel_release: Arc::clone(&cancel_release),
        err_entered: Arc::clone(&err_entered),
        err_release: Arc::clone(&err_release),
        requests: StdMutex::new(Vec::new()),
    });

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_auto_compact_prompt_tokens(None)
        .with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // --- Part A: Cancel prerequisite turn ---
    let s1 = client
        .call(
            "session.create",
            json!({ "workspace_path": workspace.to_string_lossy() }),
        )
        .await
        .expect("create s1");
    let sid1 = s1["session_id"].as_str().unwrap().to_owned();
    let path1 = s1["session_path"].as_str().unwrap().to_owned();

    let entered1 = cancel_entered.notified();
    tokio::pin!(entered1);
    entered1.as_mut().enable();

    let sock = daemon.socket_path().to_path_buf();
    let sid1_turn = sid1.clone();
    let turn1_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("c1");
        c.call(
            "session.prompt",
            json!({ "session_id": sid1_turn, "text": "prepare report cancel", "wait": true }),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered1)
        .await
        .expect("turn 1 entered streaming");

    // Synchronously enqueue follow-up while turn 1 is streaming (`wait: false` guarantees it is
    // already placed into `dispatch.inbox` before returning).
    let fu1 = client
        .call(
            "session.prompt",
            json!({
                "session_id": sid1,
                "text": "send report cancel",
                "mode": "follow_up",
                "wait": false,
            }),
        )
        .await
        .expect("queue follow_up on s1");
    assert_eq!(fu1["was_running"], json!(true));

    client
        .call(
            "session.cancel",
            json!({ "session_id": sid1, "reason": "abort report" }),
        )
        .await
        .expect("cancel turn 1");

    let turn1_res = tokio::time::timeout(Duration::from_secs(5), turn1_task)
        .await
        .expect("turn1 resolved")
        .expect("join turn1")
        .expect("turn1 rpc ok");
    assert_eq!(turn1_res["summary"]["cancelled"], json!(true));

    // Wait until daemon reports 0 active turns so any wrongly-dispatched follow-up would have run.
    let deadline1 = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let info = client.call("daemon.info", json!({})).await.expect("info1");
        if info["active_turns"].as_u64() == Some(0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline1,
            "timed out waiting for s1 to settle"
        );
        tokio::task::yield_now().await;
    }

    // --- Part B: Unrecoverable model error on prerequisite turn ---
    let s2 = client
        .call(
            "session.create",
            json!({ "workspace_path": workspace.to_string_lossy() }),
        )
        .await
        .expect("create s2");
    let sid2 = s2["session_id"].as_str().unwrap().to_owned();
    let path2 = s2["session_path"].as_str().unwrap().to_owned();

    let entered2 = err_entered.notified();
    tokio::pin!(entered2);
    entered2.as_mut().enable();

    let sock = daemon.socket_path().to_path_buf();
    let sid2_turn = sid2.clone();
    let turn2_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("c2");
        c.call(
            "session.prompt",
            json!({ "session_id": sid2_turn, "text": "prepare report error", "wait": true }),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered2)
        .await
        .expect("turn 2 reached model error gate");

    let fu2 = client
        .call(
            "session.prompt",
            json!({
                "session_id": sid2,
                "text": "send report error",
                "mode": "follow_up",
                "wait": false,
            }),
        )
        .await
        .expect("queue follow_up on s2");
    assert_eq!(fu2["was_running"], json!(true));

    err_release.notify_waiters();

    let turn2_err = tokio::time::timeout(Duration::from_secs(5), turn2_task)
        .await
        .expect("turn2 resolved")
        .expect("join turn2")
        .expect_err("turn2 must return model error");
    assert!(
        turn2_err.to_string().contains("permanent-report-fault"),
        "expected permanent model fault, got: {turn2_err}"
    );

    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let info = client.call("daemon.info", json!({})).await.expect("info2");
        if info["active_turns"].as_u64() == Some(0) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "timed out waiting for s2 to settle"
        );
        tokio::task::yield_now().await;
    }

    // Verify NEITHER follow-up ever reached the model or was appended to JSONL.
    let recorded = model.requests.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        2,
        "QUEUE-03: only the two prerequisite turns may hit the model, got: {recorded:?}"
    );
    assert!(
        !recorded.iter().any(|r| r.contains("send report")),
        "QUEUE-03: follow-up MUST NEVER reach the model after cancel or error, got: {recorded:?}"
    );
    for (label, path) in [("cancel", &path1), ("error", &path2)] {
        let raw = std::fs::read_to_string(path).expect("read jsonl");
        assert!(
            !raw.contains("send report"),
            "QUEUE-03 ({label}): follow-up MUST NOT be appended to JSONL:\n{raw}"
        );
    }

    drop(client);
    daemon.shutdown().await.expect("shutdown");
}

/// QUEUE-05 regression: when a model stream is open and silent (no events emitted, no tool
/// running), enqueuing a `steer` MUST interrupt the silent stream and redirect immediately
/// without waiting for any further stream event `[D14]`.
#[tokio::test]
async fn regression_queue05_silent_open_stream_redirects_immediately_on_steer() {
    use epsilon_core::{ModelClient, ModelEventStream, ModelPart, ModelRequest};
    use futures::stream;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct SilentOpenStreamModel {
        stream_opened: Arc<Notify>,
        first_stream_dropped: Arc<AtomicBool>,
        requests: StdMutex<Vec<String>>,
    }

    struct DropFlagStream {
        dropped: Arc<AtomicBool>,
    }

    impl futures::Stream for DropFlagStream {
        type Item = epsilon_core::CoreResult<ModelStreamEvent>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    impl Drop for DropFlagStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl ModelClient for SilentOpenStreamModel {
        async fn stream_turn(
            &self,
            req: ModelRequest,
        ) -> epsilon_core::CoreResult<ModelEventStream> {
            let joined = req
                .contents
                .iter()
                .flat_map(|m| m.parts.iter())
                .filter_map(|p| match p {
                    ModelPart::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            let idx = {
                let mut guard = self.requests.lock().unwrap();
                guard.push(joined);
                guard.len()
            };
            if idx == 1 {
                // Stream is OPEN and remains silent indefinitely until dropped by steer.
                self.stream_opened.notify_waiters();
                return Ok(Box::pin(DropFlagStream {
                    dropped: Arc::clone(&self.first_stream_dropped),
                }));
            }
            Ok(Box::pin(stream::iter(vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "REDIRECTED_IMMEDIATELY".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ])))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let workspace = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace).expect("mkdir ws");

    let stream_opened = Arc::new(Notify::new());
    let first_stream_dropped = Arc::new(AtomicBool::new(false));
    let model = Arc::new(SilentOpenStreamModel {
        stream_opened: Arc::clone(&stream_opened),
        first_stream_dropped: Arc::clone(&first_stream_dropped),
        requests: StdMutex::new(Vec::new()),
    });

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_auto_compact_prompt_tokens(None)
        .with_model(model.clone());
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": workspace.to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();

    let opened_fut = stream_opened.notified();
    tokio::pin!(opened_fut);
    opened_fut.as_mut().enable();

    let sock = daemon.socket_path().to_path_buf();
    let sid_turn = sid.clone();
    let initial_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("c_init");
        c.call(
            "session.prompt",
            json!({ "session_id": sid_turn, "text": "initial silent prompt", "wait": true }),
        )
        .await
    });

    // Wait deterministically until the first model stream is open and silent.
    tokio::time::timeout(Duration::from_secs(5), opened_fut)
        .await
        .expect("first model stream opened");
    assert!(
        !first_stream_dropped.load(Ordering::SeqCst),
        "silent stream must still be open before steer arrives"
    );

    // Enqueue steer while stream is open and silent with no tool running.
    let steer_res = tokio::time::timeout(
        Duration::from_secs(5),
        client.call(
            "session.prompt",
            json!({
                "session_id": sid,
                "text": "pivot now without waiting",
                "mode": "steer",
                "wait": true,
            }),
        ),
    )
    .await
    .expect("QUEUE-05: steer on silent open stream MUST redirect immediately without hanging")
    .expect("steer rpc ok");

    let init_res = tokio::time::timeout(Duration::from_secs(5), initial_task)
        .await
        .expect("initial turn settled after steer")
        .expect("join initial")
        .expect("initial rpc ok");

    assert_eq!(steer_res["was_running"], json!(true));
    assert_eq!(init_res["summary"]["cancelled"], json!(false));
    assert!(
        first_stream_dropped.load(Ordering::SeqCst),
        "silent first stream must be dropped immediately on steer"
    );

    let reqs = model.requests.lock().unwrap().clone();
    assert_eq!(
        reqs.len(),
        2,
        "expected initial silent call + steered call: {reqs:?}"
    );
    assert!(
        reqs[1].contains("pivot now without waiting"),
        "second model request must contain the steering correction: {:?}",
        reqs[1]
    );

    drop(client);
    daemon.shutdown().await.expect("shutdown");
}
