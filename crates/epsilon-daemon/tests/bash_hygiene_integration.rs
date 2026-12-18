//! End-to-end daemon integration tests for bash hygiene, per-session private `TMPDIR` isolation &
//! cleanup, POSIX signal exit fail-closed semantics (`128 + sig`, `is_error = true`), and bounded
//! `TaskCompleted` command echo.

#![cfg(unix)]

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    CoreTool, DaemonEvent, EntryKind, EventScope, SessionEntry, SessionId, SessionState,
    SystemNoticeKind, TokenUsage, ToolCall, ToolResult, WorkspaceMode,
};
use futures::stream;
use serde_json::json;
use tempfile::TempDir;
use tokio::process::Command;

type ScriptedTurn = Vec<CoreResult<ModelStreamEvent>>;

/// Scripted `ModelClient` that dispatches turns by `EPSILON_SESSION` / system prompt or shared
/// FIFO queue so multi-worker swarm tests and single-session tests run deterministically.
struct ScriptedModelClient {
    default_turns: Mutex<VecDeque<ScriptedTurn>>,
    per_agent_turns: Mutex<BTreeMap<String, VecDeque<ScriptedTurn>>>,
}

impl ScriptedModelClient {
    fn from_turns(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            default_turns: Mutex::new(turns.into()),
            per_agent_turns: Mutex::new(BTreeMap::new()),
        }
    }

    fn from_agent_turns(map: BTreeMap<String, Vec<ScriptedTurn>>) -> Self {
        let converted = map
            .into_iter()
            .map(|(k, v)| (k, VecDeque::from(v)))
            .collect();
        Self {
            default_turns: Mutex::new(VecDeque::new()),
            per_agent_turns: Mutex::new(converted),
        }
    }

    fn done_turn(text: &str) -> ScriptedTurn {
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

    fn bash_turn(call_id: &str, command: &str, extra_args: serde_json::Value) -> ScriptedTurn {
        let mut args = json!({ "command": command });
        if let (Some(obj), Some(extra)) = (args.as_object_mut(), extra_args.as_object()) {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
        vec![
            Ok(ModelStreamEvent::ToolCall(ToolCall {
                id: call_id.to_owned(),
                tool: CoreTool::Bash,
                arguments: args,
                thought_signature: None,
            })),
            Ok(ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            }),
        ]
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let mut chosen = None;
        {
            let mut per_agent = self
                .per_agent_turns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for (agent_marker, queue) in per_agent.iter_mut() {
                if req
                    .system_instruction
                    .as_deref()
                    .is_some_and(|s| s.contains(agent_marker))
                    && let Some(turn) = queue.pop_front()
                {
                    chosen = Some(turn);
                    break;
                }
            }
        }
        let events = chosen
            .or_else(|| {
                self.default_turns
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pop_front()
            })
            .unwrap_or_else(|| Self::done_turn("done"));
        Ok(Box::pin(stream::iter(events)))
    }
}

async fn init_git_repo(root: &Path) {
    std::fs::create_dir_all(root).expect("mkdir repo");
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.com"][..],
    ] {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .await
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
    }
    std::fs::write(root.join("README.md"), "# test repo\n").expect("write README");
    for args in [&["add", "README.md"][..], &["commit", "-m", "initial"][..]] {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .await
            .expect("git");
        assert!(out.status.success(), "git {args:?} failed");
    }
}

async fn prompt_and_wait_turn_finished(client: &RpcClient, session_id: &str, text: &str) {
    let sid = SessionId::from(session_id);
    let (_ack, mut events) = client
        .subscribe(EventScope::Session(sid.clone()), None)
        .await
        .expect("subscribe session");
    let _ = client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": text }),
        )
        .await
        .expect("session.prompt");

    let wait_res = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = events.recv().await {
            if matches!(
                env.event,
                DaemonEvent::SessionStateChanged {
                    ref session_id,
                    state: SessionState::Idle,
                    ..
                } if session_id == &sid
            ) {
                return;
            }
        }
        panic!("event stream closed before Idle for {sid}");
    })
    .await;
    wait_res.expect("timed out waiting for Idle");
}

async fn fetch_session_entries(client: &RpcClient, session_id: &str) -> Vec<SessionEntry> {
    let val = client
        .call("session.tree", json!({ "session_id": session_id }))
        .await
        .expect("session.tree");
    serde_json::from_value(val["entries"].clone()).expect("deserialize session.tree entries")
}

fn collect_tool_results(entries: &[SessionEntry]) -> Vec<ToolResult> {
    entries
        .iter()
        .filter_map(|entry| match &entry.kind {
            EntryKind::ToolResult(res) => Some(res.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn sibling_sessions_get_isolated_private_tmpdirs_and_cleanup_on_swarm_kill() {
    let temp = TempDir::new().expect("tempdir");
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("repo");
    init_git_repo(&repo_dir).await;

    let mut per_agent = BTreeMap::new();
    per_agent.insert(
        "worker-a".to_owned(),
        vec![
            ScriptedModelClient::bash_turn(
                "call-a",
                "printf 'alpha-value' > \"$TMPDIR/shared.tmp\" && printf '%s|%s|%s' \"$TMPDIR\" \"$(cat \"$TMPDIR/shared.tmp\")\" \"$EPSILON_WORKSPACE_PATH\"",
                json!({}),
            ),
            ScriptedModelClient::done_turn("worker-a complete"),
        ],
    );
    per_agent.insert(
        "worker-b".to_owned(),
        vec![
            ScriptedModelClient::bash_turn(
                "call-b",
                "printf 'beta-value' > \"$TMPDIR/shared.tmp\" && printf '%s|%s|%s' \"$TMPDIR\" \"$(cat \"$TMPDIR/shared.tmp\")\" \"$EPSILON_WORKSPACE_PATH\"",
                json!({}),
            ),
            ScriptedModelClient::done_turn("worker-b complete"),
        ],
    );

    let model = Arc::new(ScriptedModelClient::from_agent_turns(per_agent));
    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect unix");

    let swarm_val = client
        .call(
            "swarm.create",
            json!({
                "title": "tmp-iso-swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = swarm_val["roster"]["swarm_id"]
        .as_str()
        .expect("swarm id")
        .to_owned();

    let w_a = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-a",
                "workspace_mode": WorkspaceMode::Worktree,
            }),
        )
        .await
        .expect("add worker-a");
    let sid_a = w_a["members"][0]["session_id"]
        .as_str()
        .expect("worker-a session_id")
        .to_owned();

    let w_b = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-b",
                "workspace_mode": WorkspaceMode::Worktree,
            }),
        )
        .await
        .expect("add worker-b");
    let sid_b = w_b["members"][0]["session_id"]
        .as_str()
        .expect("worker-b session_id")
        .to_owned();

    prompt_and_wait_turn_finished(&client, &sid_a, "write tmp a").await;
    prompt_and_wait_turn_finished(&client, &sid_b, "write tmp b").await;

    let entries_a = fetch_session_entries(&client, &sid_a).await;
    let entries_b = fetch_session_entries(&client, &sid_b).await;
    let res_a = collect_tool_results(&entries_a);
    let res_b = collect_tool_results(&entries_b);
    assert_eq!(res_a.len(), 1);
    assert_eq!(res_b.len(), 1);
    assert!(!res_a[0].is_error, "worker-a error: {:?}", res_a[0].output);
    assert!(!res_b[0].is_error, "worker-b error: {:?}", res_b[0].output);

    let parts_a: Vec<&str> = res_a[0].output.split('|').collect();
    let parts_b: Vec<&str> = res_b[0].output.split('|').collect();
    assert_eq!(
        parts_a.len(),
        3,
        "unexpected output A: {:?}",
        res_a[0].output
    );
    assert_eq!(
        parts_b.len(),
        3,
        "unexpected output B: {:?}",
        res_b[0].output
    );

    let tmp_a = home_dir.join("tmp").join(&sid_a);
    let tmp_b = home_dir.join("tmp").join(&sid_b);
    assert_eq!(parts_a[0], tmp_a.to_string_lossy());
    assert_eq!(parts_b[0], tmp_b.to_string_lossy());
    assert_ne!(tmp_a, tmp_b);
    assert_eq!(parts_a[1], "alpha-value");
    assert_eq!(parts_b[1], "beta-value");
    assert!(std::fs::read_to_string(tmp_a.join("shared.tmp")).unwrap() == "alpha-value");
    assert!(std::fs::read_to_string(tmp_b.join("shared.tmp")).unwrap() == "beta-value");
    assert!(!parts_a[2].is_empty() && parts_a[2] != parts_b[2]);

    // Killing worker-a cleans up worker-a's private TMPDIR while preserving worker-b's.
    let _ = client
        .call(
            "swarm.kill",
            json!({
                "swarm_id": swarm_id,
                "member": "worker-a",
                "requester": "coordinator",
                "force": false,
            }),
        )
        .await
        .expect("swarm.kill worker-a");

    assert!(
        !tmp_a.exists(),
        "killed worker-a private TMPDIR '{}' must be cleaned up",
        tmp_a.display()
    );
    assert!(
        tmp_b.join("shared.tmp").exists(),
        "live sibling worker-b private TMPDIR must remain untouched"
    );

    daemon.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn foreground_bash_killed_by_sigkill_returns_exit_code_137_and_is_error_true() {
    let temp = TempDir::new().expect("tempdir");
    let home_dir = temp.path().join("home");
    let work_dir = temp.path().join("work");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");

    let model = Arc::new(ScriptedModelClient::from_turns(vec![
        ScriptedModelClient::bash_turn("call-sigkill", "echo about_to_die; kill -9 $$", json!({})),
        ScriptedModelClient::done_turn("saw sigkill error"),
    ]));
    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect unix");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": work_dir.to_string_lossy(),
                "title": "sigkill-test",
            }),
        )
        .await
        .expect("session.create");
    let session_id = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    prompt_and_wait_turn_finished(&client, &session_id, "run sigkill command").await;

    let entries = fetch_session_entries(&client, &session_id).await;
    let results = collect_tool_results(&entries);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].exit_code, Some(137));
    assert!(
        results[0].is_error,
        "SIGKILL must NEVER report is_error=false! result={:?}",
        results[0]
    );
    assert!(
        results[0]
            .output
            .contains("[process terminated by signal 9 (SIGKILL); exit_code=137]"),
        "expected SIGKILL diagnostic footer in output: {:?}",
        results[0].output
    );

    daemon.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn background_task_with_10kb_heredoc_emits_bounded_task_completed_notice() {
    let temp = TempDir::new().expect("tempdir");
    let home_dir = temp.path().join("home");
    let work_dir = temp.path().join("work");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");

    let heredoc_body = "payload_line_0123456789abcdef\n".repeat(400);
    let big_command = format!("cat <<'EOF' > /dev/null\n{heredoc_body}EOF\necho bg_heredoc_done");
    assert!(
        big_command.len() > 10_000,
        "command must exceed 10 KB, got {}",
        big_command.len()
    );

    let model = Arc::new(ScriptedModelClient::from_turns(vec![
        ScriptedModelClient::bash_turn(
            "call-bg-heredoc",
            &big_command,
            json!({ "background": true }),
        ),
        ScriptedModelClient::done_turn("spawned background heredoc task"),
        ScriptedModelClient::done_turn("acknowledged task completion"),
    ]));
    let cfg = DaemonConfig::for_home_dir(&home_dir).with_model(model);
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect unix");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": work_dir.to_string_lossy(),
                "title": "heredoc-test",
            }),
        )
        .await
        .expect("session.create");
    let session_id = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();

    let sid = SessionId::from(session_id.as_str());
    let (_ack, mut events) = client
        .subscribe(EventScope::Session(sid.clone()), None)
        .await
        .expect("subscribe session");

    let _ = client
        .call(
            "session.prompt",
            json!({ "session_id": session_id, "text": "spawn 10kb heredoc task" }),
        )
        .await
        .expect("session.prompt");

    // Wait reactively for the `SystemNoticeKind::TaskCompleted` entry appended event.
    let found_notice = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(env) = events.recv().await {
            if let DaemonEvent::SessionEntryAppended { entry, .. } = env.event
                && let EntryKind::SystemNotice {
                    kind: SystemNoticeKind::TaskCompleted,
                    body,
                    metadata,
                    ..
                } = entry.kind
            {
                return (body, metadata);
            }
        }
        panic!("event stream closed before TaskCompleted notice");
    })
    .await
    .expect("timed out waiting for TaskCompleted notice");

    let (body, metadata) = found_notice;
    let cmd_echo = metadata
        .get("command")
        .expect("TaskCompleted metadata must contain bounded command");
    assert!(
        cmd_echo.len() < 400,
        "command echo must be < 400 chars (NOT 10 KB!), got {} chars",
        cmd_echo.len()
    );
    assert!(
        body.len() < 600,
        "TaskCompleted body must be concise (NOT 10 KB!), got {} chars",
        body.len()
    );
    assert!(
        cmd_echo.contains("bytes total)"),
        "truncated command echo must include total byte count: {cmd_echo:?}"
    );
    assert!(
        !cmd_echo.contains('\n'),
        "command echo must be single-line: {cmd_echo:?}"
    );

    daemon.shutdown().await.expect("shutdown daemon");
}
