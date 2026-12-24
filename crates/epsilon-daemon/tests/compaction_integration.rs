//! Deterministic integration tests for `#192` P0 #2 & P2 #8:
//! - Idle lossless `session.compact` (synthesized summary + explicit summary + `keep_recent`)
//! - Deferred self-call safe `session.compact` while a turn is active (zero deadlock!)
//! - Between-turn lossless auto-compaction triggered at `auto_compact_prompt_tokens` (`ADR 0004`, `PR-02`)
//! - `swarm.add` `--workspace-dir` validation and `--workspace inherit` override
//!
//! Zero live API calls (`[D8]`).

use std::collections::VecDeque;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use std::collections::HashSet;

use epsilon_core::{
    AgentLoop, AgentLoopConfig, AgentRuntimeDeps, CoreError, CoreResult,
    MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES, ModelClient, ModelEventStream, ModelMessageRole,
    ModelPart, ModelRequest, ModelStreamEvent, SessionTree, has_orphaned_tool_result,
    parse_jsonl_bytes_with_tail_quarantine,
};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonServer, OsProcessRunner, OsWorkspaceFs, RpcClient,
    SystemClock, SystemRng,
};
use epsilon_proto::{
    AssistantPart, CoreTool, DaemonEvent, EntryKind, EventEnvelope, EventScope, SessionEntry,
    TokenUsage, ToolCall,
};
use futures::stream;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::{Notify, broadcast};

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).expect("mkdir repo");
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.email", "test@epsilon.local"],
        vec!["config", "user.name", "Epsilon Test"],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git init/config");
        assert!(out.status.success(), "git failed: {out:?}");
    }
    std::fs::write(dir.join("README.md"), "# test\n").expect("write README");
    for args in [vec!["add", "."], vec!["commit", "-m", "init"]] {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git commit");
        assert!(out.status.success(), "git commit failed: {out:?}");
    }
}

struct ScriptedTurn {
    events: Vec<ModelStreamEvent>,
    gate: Option<(Arc<Notify>, Arc<Notify>)>,
}

struct ScriptedModel {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    recorded_requests: Mutex<Vec<ModelRequest>>,
}

impl ScriptedModel {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(turns.into_iter().collect()),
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
impl ModelClient for ScriptedModel {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.recorded_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);
        let turn = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| ScriptedTurn {
                events: vec![
                    ModelStreamEvent::TextDelta {
                        text: "default-reply".to_owned(),
                        thought_signature: None,
                    },
                    ModelStreamEvent::Done {
                        finish_reason: Some("STOP".to_owned()),
                        usage: Some(TokenUsage {
                            prompt_tokens: 100,
                            output_tokens: 20,
                            total_tokens: 120,
                            ..TokenUsage::default()
                        }),
                    },
                ],
                gate: None,
            });

        if let Some((entered, release)) = turn.gate {
            let release_wait = release.notified();
            tokio::pin!(release_wait);
            release_wait.as_mut().enable();
            entered.notify_waiters();
            release_wait.await;
        }

        let items: Vec<CoreResult<ModelStreamEvent>> = turn.events.into_iter().map(Ok).collect();
        Ok(Box::pin(stream::iter(items)))
    }
}

fn text_turn(reply: &str, prompt_tokens: u64) -> ScriptedTurn {
    ScriptedTurn {
        events: vec![
            ModelStreamEvent::TextDelta {
                text: reply.to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::Done {
                finish_reason: Some("STOP".to_owned()),
                usage: Some(TokenUsage {
                    prompt_tokens,
                    output_tokens: 30,
                    total_tokens: prompt_tokens + 30,
                    ..TokenUsage::default()
                }),
            },
        ],
        gate: None,
    }
}

async fn recv_until<F>(
    rx: &mut broadcast::Receiver<EventEnvelope>,
    timeout: Duration,
    mut pred: F,
) -> EventEnvelope
where
    F: FnMut(&EventEnvelope) -> bool,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Ok(env) if pred(&env) => return env,
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(err) => panic!("event stream closed unexpectedly: {err}"),
            }
        }
    })
    .await
    .expect("timed out waiting for expected DaemonEvent")
}

#[tokio::test]
async fn session_compact_idle_synthesizes_lossless_summary_and_preserves_recent_entries() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("alpha-reply-one", 200),
        text_turn("beta-reply-two", 300),
        text_turn("gamma-reply-three", 400),
        text_turn("post-compact-reply", 250),
        text_turn("fifth-reply-before-explicit", 260),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "idle-compact-test",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for prompt in ["first-goal", "second-milestone", "third-recent"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": prompt, "wait": true }),
            )
            .await
            .expect("session.prompt");
    }

    let raw_before = std::fs::read_to_string(&session_path).expect("read jsonl before");
    let tree_before = SessionTree::from_jsonl(&raw_before).expect("parse before");
    // SessionMeta + 3 * (UserMessage + AssistantTurn) = 7 entries
    assert_eq!(tree_before.len(), 7);
    assert_eq!(tree_before.project_context().unwrap().len(), 7);

    // Compact with synthesized summary (summary omitted) and keep_recent = 2.
    let compact_resp = client
        .call(
            "session.compact",
            json!({
                "session_id": sid,
                "keep_recent": 2,
                "focus": "preserve architecture goals",
            }),
        )
        .await
        .expect("session.compact");
    assert_eq!(compact_resp["deferred"], json!(false));
    assert_eq!(
        compact_resp["compaction"]["kind"]["type"],
        json!("compaction")
    );
    assert_eq!(compact_resp["entry"]["kind"]["type"], json!("compaction"));
    let summary_text = compact_resp["compaction"]["kind"]["summary"]
        .as_str()
        .expect("compaction summary");
    assert!(
        summary_text.contains("preserve architecture goals"),
        "expected focus in synthesized summary: {summary_text}"
    );
    assert!(
        summary_text.contains("first-goal") && summary_text.contains("second-milestone"),
        "expected earlier compacted turns in synthesized summary: {summary_text}"
    );

    // Raw JSONL MUST remain 100% lossless (7 original + 1 compaction = 8 lines, PR-02),
    // while projected context shrinks from 7 -> 3 ([Compaction, third-recent, gamma-reply-three]).
    let raw_after = std::fs::read_to_string(&session_path).expect("read jsonl after");
    assert!(
        raw_after.starts_with(&raw_before),
        "raw JSONL must be strictly append-only (PR-02)"
    );
    let tree_after = SessionTree::from_jsonl(&raw_after).expect("parse after");
    assert_eq!(tree_after.len(), 8);
    let projected = tree_after.project_context().expect("project_context");
    assert_eq!(projected.len(), 3);
    assert!(matches!(projected[0].kind, EntryKind::Compaction { .. }));
    assert!(matches!(
        &projected[1].kind,
        EntryKind::UserMessage { text, .. } if text == "third-recent"
    ));

    // Next turn sees the compaction summary and recent turn, NOT the compacted first turn verbatim.
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "fourth-after-compact", "wait": true }),
        )
        .await
        .expect("fourth prompt");

    let reqs = model.requests();
    let last_req = reqs.last().expect("fourth request");
    let last_texts: Vec<&str> = last_req
        .contents
        .iter()
        .flat_map(|m| m.parts.iter())
        .filter_map(|p| match p {
            ModelPart::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        last_texts
            .iter()
            .any(|t| t.contains("[Compaction Summary]")),
        "expected projected compaction summary in follow-up model request: {last_texts:?}"
    );
    assert!(
        last_texts.contains(&"third-recent"),
        "expected kept recent entry verbatim in follow-up model request: {last_texts:?}"
    );

    // Run one additional turn so strictly more than `keep_recent = 2` new entries exist since c1.
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "fifth-before-explicit", "wait": true }),
        )
        .await
        .expect("fifth prompt");

    // Explicit summary compaction on idle session.
    let explicit_resp = client
        .call(
            "session.compact",
            json!({
                "session_id": sid,
                "keep_recent": 2,
                "summary": "Custom operator checkpoint summary",
            }),
        )
        .await
        .expect("explicit summary compact");
    assert_eq!(explicit_resp["deferred"], json!(false));
    assert_eq!(
        explicit_resp["compaction"]["kind"]["summary"],
        json!("Custom operator checkpoint summary")
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn session_compact_defers_without_deadlock_while_turn_is_active() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("seed-one", 100),
        text_turn("seed-two", 100),
        ScriptedTurn {
            events: vec![
                ModelStreamEvent::TextDelta {
                    text: "gated-active-turn-done".to_owned(),
                    thought_signature: None,
                },
                ModelStreamEvent::Done {
                    finish_reason: Some("STOP".to_owned()),
                    usage: Some(TokenUsage {
                        prompt_tokens: 150,
                        output_tokens: 25,
                        total_tokens: 175,
                        ..TokenUsage::default()
                    }),
                },
            ],
            gate: Some((Arc::clone(&entered), Arc::clone(&release))),
        },
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "deferred-compact-test",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for p in ["seed-p1", "seed-p2"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": p, "wait": true }),
            )
            .await
            .expect("seed prompt");
    }

    let mut sub = running
        .state()
        .events()
        .subscribe(EventScope::Session(sid.clone().into()), Some(0));

    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    entered_wait.as_mut().enable();

    // Start an active turn (non-blocking).
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "active-turn", "wait": false }),
        )
        .await
        .expect("enqueue active turn");

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("active turn entered model stream");

    // While the turn holds `record.agent` and `dispatch.in_turn == true`, calling `session.compact`
    // MUST return immediately with `deferred: true` (zero deadlock!).
    let deferred_resp = tokio::time::timeout(
        Duration::from_secs(2),
        client.call(
            "session.compact",
            json!({
                "session_id": sid,
                "keep_recent": 2,
                "focus": "deferred-self-call-focus",
            }),
        ),
    )
    .await
    .expect("session.compact must not deadlock while turn is active")
    .expect("session.compact RPC ok");
    assert_eq!(deferred_resp["session_id"], json!(sid));
    assert_eq!(deferred_resp["deferred"], json!(true));

    // Release the active turn and verify the deferred compaction executes right after it yields.
    release.notify_waiters();

    let compaction_ev = recv_until(&mut sub.rx, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionEntryAppended { entry, .. }
                if matches!(entry.kind, EntryKind::Compaction { .. })
        )
    })
    .await;

    let DaemonEvent::SessionEntryAppended { entry, .. } = compaction_ev.event else {
        unreachable!();
    };
    let EntryKind::Compaction { summary, .. } = entry.kind else {
        unreachable!();
    };
    assert!(
        summary.contains("deferred-self-call-focus"),
        "expected deferred focus in compaction summary: {summary}"
    );

    let raw = std::fs::read_to_string(&session_path).expect("read jsonl");
    let tree = SessionTree::from_jsonl(&raw).expect("parse tree");
    // SessionMeta + 3 turns (6 entries) + 1 deferred Compaction = 8 entries
    assert_eq!(tree.len(), 8);
    let projected = tree.project_context().expect("projected");
    assert_eq!(projected.len(), 3);
    assert!(matches!(projected[0].kind, EntryKind::Compaction { .. }));

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn between_turn_auto_compaction_triggers_at_threshold_losslessly() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("turn-1-under-threshold", 400),
        text_turn("turn-2-under-threshold", 700),
        text_turn("turn-3-over-threshold", 1_200),
        text_turn("turn-4-after-auto-compact", 300),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_auto_compact_prompt_tokens(Some(1_000))
        .with_auto_compact_keep_recent(2);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "auto-compact-test",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    // Turns 1 & 2 are below threshold (400, 700 < 1000): NO auto-compaction yet.
    for prompt in ["turn-1-prompt", "turn-2-prompt"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": prompt, "wait": true }),
            )
            .await
            .expect("under-threshold prompt");
    }
    let raw_before = std::fs::read_to_string(&session_path).expect("read before");
    let tree_before = SessionTree::from_jsonl(&raw_before).expect("parse before");
    assert_eq!(tree_before.len(), 5);
    assert!(
        !tree_before.entry_ids().iter().any(|id| matches!(
            tree_before.get(id).map(|e| &e.kind),
            Some(EntryKind::Compaction { .. })
        )),
        "auto-compaction must NOT trigger below prompt_tokens threshold"
    );

    let mut sub = running
        .state()
        .events()
        .subscribe(EventScope::Session(sid.clone().into()), Some(0));

    // Turn 3 reports prompt_tokens = 1200 >= 1000 -> auto-compaction triggers cleanly!
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "turn-3-prompt", "wait": true }),
        )
        .await
        .expect("over-threshold prompt");

    let compact_ev = recv_until(&mut sub.rx, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionEntryAppended { entry, .. }
                if matches!(entry.kind, EntryKind::Compaction { .. })
        )
    })
    .await;
    assert!(matches!(
        compact_ev.event,
        DaemonEvent::SessionEntryAppended { .. }
    ));

    // Raw JSONL is 100% lossless (7 original + 1 auto-compaction = 8), while projected context
    // shrunk from 7 -> 3 ([Compaction, turn-3-prompt, turn-3-over-threshold]).
    let raw_after = std::fs::read_to_string(&session_path).expect("read after");
    assert!(raw_after.starts_with(&raw_before));
    let tree_after = SessionTree::from_jsonl(&raw_after).expect("parse after");
    assert_eq!(tree_after.len(), 8);
    let projected = tree_after.project_context().expect("project_context");
    assert_eq!(projected.len(), 3);
    assert!(matches!(projected[0].kind, EntryKind::Compaction { .. }));
    assert!(matches!(
        &projected[1].kind,
        EntryKind::UserMessage { text, .. } if text == "turn-3-prompt"
    ));

    // Turn 4 receives the shrunk projected context with `[Compaction Summary]`.
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "turn-4-prompt", "wait": true }),
        )
        .await
        .expect("turn 4 prompt");
    let reqs = model.requests();
    let req4 = reqs.last().expect("req4");
    let req4_texts: Vec<&str> = req4
        .contents
        .iter()
        .flat_map(|m| m.parts.iter())
        .filter_map(|p| match p {
            ModelPart::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        req4_texts
            .iter()
            .any(|t| t.contains("[Compaction Summary]")),
        "turn 4 must project auto-compaction summary: {req4_texts:?}"
    );
    assert!(
        !req4_texts.contains(&"turn-1-prompt"),
        "turn 4 must not replay raw compacted turn-1-prompt: {req4_texts:?}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn swarm_add_workspace_dir_validates_and_runs_worker_in_target_dir() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Create an existing target worktree/directory separate from the base repo root.
    let target_dir = TempDir::new().expect("target dir");
    let canonical_target = std::fs::canonicalize(target_dir.path()).expect("canonicalize target");
    let marker_file = target_dir.path().join("not-a-dir.txt");
    std::fs::write(&marker_file, "file").expect("write file");

    let model = Arc::new(ScriptedModel::new(vec![
        ScriptedTurn {
            events: vec![
                ModelStreamEvent::ToolCall(ToolCall {
                    id: "call-pwd".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "pwd" }),
                    thought_signature: None,
                }),
                ModelStreamEvent::Done {
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ],
            gate: None,
        },
        text_turn("checked-pwd", 120),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let swarm_resp = client
        .call(
            "swarm.create",
            json!({
                "title": "Workspace Dir Test",
                "base_repo_path": repo.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = swarm_resp["roster"]["swarm_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Reject workspace_dir with non-inherit workspace_mode.
    let err_mode = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "bad-mode",
                "workspace_mode": "worktree",
                "workspace_dir": target_dir.path().to_string_lossy(),
                "start": false,
            }),
        )
        .await
        .expect_err("workspace_dir with worktree mode must fail");
    assert!(
        err_mode.to_string().contains("inherit"),
        "expected inherit error, got: {err_mode}"
    );

    // Reject nonexistent directory.
    let missing = target_dir.path().join("does-not-exist");
    let err_missing = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "bad-missing",
                "workspace_mode": "inherit",
                "workspace_dir": missing.to_string_lossy(),
                "start": false,
            }),
        )
        .await
        .expect_err("nonexistent workspace_dir must fail");
    assert!(
        err_missing.to_string().contains("does not exist"),
        "expected missing dir error, got: {err_missing}"
    );

    // Reject regular file path.
    let err_file = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "bad-file",
                "workspace_mode": "inherit",
                "workspace_dir": marker_file.to_string_lossy(),
                "start": false,
            }),
        )
        .await
        .expect_err("file workspace_dir must fail");
    assert!(
        err_file.to_string().contains("not a directory"),
        "expected not-a-dir error, got: {err_file}"
    );

    // Valid `--workspace inherit --workspace-dir <existing_dir>` succeeds and runs bash in target_dir!
    let add_resp = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "fixer",
                "workspace_mode": "inherit",
                "workspace_dir": target_dir.path().to_string_lossy(),
                "brief": "check your working directory",
                "start": true,
            }),
        )
        .await
        .expect("swarm.add with valid workspace_dir");
    let member = &add_resp["members"][0];
    assert_eq!(
        member["workspace_path"].as_str().unwrap(),
        canonical_target.to_string_lossy()
    );
    let fixer_sid = member["session_id"].as_str().unwrap().to_owned();

    // Wait for fixer's turn to execute `pwd` and verify tool output contains canonical_target.
    let mut sub = running
        .state()
        .events()
        .subscribe(EventScope::Session(fixer_sid.clone().into()), Some(0));
    let tool_ev = if let Some(ev) = sub
        .replay_events
        .into_iter()
        .find(|env| matches!(&env.event, DaemonEvent::ToolCompleted { .. }))
    {
        ev
    } else {
        recv_until(&mut sub.rx, Duration::from_secs(5), |env| {
            matches!(&env.event, DaemonEvent::ToolCompleted { .. })
        })
        .await
    };
    let DaemonEvent::ToolCompleted { result, .. } = tool_ev.event else {
        unreachable!();
    };
    let pwd_out = std::fs::canonicalize(result.output.trim()).expect("canonicalize pwd output");
    assert_eq!(
        pwd_out, canonical_target,
        "fixer bash tool must execute directly inside --workspace-dir"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

fn assert_no_orphaned_tool_results_in_context(projected: &[&SessionEntry]) {
    let mut seen_call_ids: HashSet<&str> = HashSet::new();
    for entry in projected {
        match &entry.kind {
            EntryKind::AssistantTurn { parts, .. } => {
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        seen_call_ids.insert(call.id.as_str());
                    }
                }
            }
            EntryKind::ToolCall(call) => {
                seen_call_ids.insert(call.id.as_str());
            }
            EntryKind::ToolResult(res) => {
                assert!(
                    seen_call_ids.contains(res.call_id.as_str()),
                    "orphaned EntryKind::ToolResult for call_id '{}' in project_context()",
                    res.call_id
                );
            }
            _ => {}
        }
    }
}

fn assert_no_orphaned_tool_responses_in_request(req: &ModelRequest) {
    let mut seen_call_ids: HashSet<&str> = HashSet::new();
    let mut saw_compaction = false;
    for msg in &req.contents {
        for part in &msg.parts {
            match part {
                ModelPart::Text { text, .. } if text.contains("[Compaction Summary]") => {
                    saw_compaction = true;
                }
                ModelPart::FunctionCall(call) => {
                    seen_call_ids.insert(call.id.as_str());
                }
                ModelPart::FunctionResponse(res) => {
                    assert!(
                        seen_call_ids.contains(res.call_id.as_str()),
                        "orphaned Tool(FunctionResponse) for call_id '{}' after compaction={saw_compaction} in ModelRequest: {:?}",
                        res.call_id,
                        req.contents
                    );
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_compaction,
        "expected [Compaction Summary] in projected ModelRequest: {:?}",
        req.contents
    );
    // Also verify no Tool role message ever directly follows [Compaction Summary] without a Model(FunctionCall).
    if let Some(compact_idx) = req.contents.iter().position(|m| {
        m.parts.iter().any(
            |p| matches!(p, ModelPart::Text { text, .. } if text.contains("[Compaction Summary]")),
        )
    }) && let Some(next_msg) = req.contents.get(compact_idx + 1)
    {
        assert_ne!(
            next_msg.role,
            ModelMessageRole::Tool,
            "ModelRequest must never emit an orphaned Tool(FunctionResponse) right after [Compaction Summary]"
        );
    }
}

#[tokio::test]
async fn compaction_never_orphans_tool_result_single_and_multi_tool_batch() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // Scripted turns across 3 sessions:
    // Session A (single tool call, keep_recent = 2 lands directly between ToolCall & ToolResult):
    //   1. text_turn("s1-turn1")
    //   2. tool call c-single -> ToolResult -> text_turn("s1-turn2-done")
    //   3. follow-up text_turn("s1-turn3-after-compact")
    // Session B (multi-tool batch of 3 calls, keep_recent = 2 lands mid-batch between TR2 & TR3):
    //   4. text_turn("s2-turn1")
    //   5. 3 tool calls (c-m1, c-m2, c-m3) -> 3 ToolResults -> text_turn("s2-turn2-done")
    //   6. follow-up text_turn("s2-turn3-after-compact")
    // Session C (multi-tool batch of 3 calls, keep_recent = 4 lands directly between Asst(3 calls) & TR1):
    //   7. text_turn("s3-turn1")
    //   8. 3 tool calls (c-b1, c-b2, c-b3) -> 3 ToolResults -> text_turn("s3-turn2-done")
    //   9. follow-up text_turn("s3-turn3-after-compact")
    let bash_call = |id: &str, cmd: &str| {
        ModelStreamEvent::ToolCall(ToolCall {
            id: id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": cmd }),
            thought_signature: None,
        })
    };
    let model = Arc::new(ScriptedModel::new(vec![
        // Session A
        text_turn("s1-turn1", 100),
        ScriptedTurn {
            events: vec![
                bash_call("c-single", "echo single-tool-ok"),
                ModelStreamEvent::Done {
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ],
            gate: None,
        },
        text_turn("s1-turn2-done", 150),
        text_turn("s1-turn3-after-compact", 120),
        // Session B
        text_turn("s2-turn1", 100),
        ScriptedTurn {
            events: vec![
                bash_call("c-m1", "echo batch-1"),
                bash_call("c-m2", "echo batch-2"),
                bash_call("c-m3", "echo batch-3"),
                ModelStreamEvent::Done {
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ],
            gate: None,
        },
        text_turn("s2-turn2-done", 180),
        text_turn("s2-turn3-after-compact", 130),
        // Session C
        text_turn("s3-turn1", 100),
        ScriptedTurn {
            events: vec![
                bash_call("c-b1", "echo b-1"),
                bash_call("c-b2", "echo b-2"),
                bash_call("c-b3", "echo b-3"),
                ModelStreamEvent::Done {
                    finish_reason: Some("TOOL_CALLS".to_owned()),
                    usage: None,
                },
            ],
            gate: None,
        },
        text_turn("s3-turn2-done", 180),
        text_turn("s3-turn3-after-compact", 130),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // --- Subtest A: Single tool call, keep_recent = 2 lands between AssistantTurn(ToolCall) and ToolResult ---
    let created_a = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "single-tool-boundary" }),
        )
        .await
        .expect("create A");
    let sid_a = created_a["session_id"].as_str().unwrap().to_owned();
    let path_a = created_a["session_path"].as_str().unwrap().to_owned();
    for p in ["a-turn-1", "a-turn-2-run-tool"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid_a, "text": p, "wait": true }),
            )
            .await
            .expect("prompt A");
    }
    // Branch is: [0:Meta, 1:U1, 2:A1, 3:U2, 4:Asst(ToolCall c-single), 5:TR(c-single), 6:Asst(done)]
    // keep_recent = 2 => naive replaces_idx = 4, kept_start = 5 (ToolResult)!
    // Must step back to replaces_idx = 3 (U2) so [Asst(ToolCall), TR, Asst(done)] remain intact!
    let compact_a = client
        .call(
            "session.compact",
            json!({ "session_id": sid_a, "keep_recent": 2 }),
        )
        .await
        .expect("compact A");
    assert_eq!(compact_a["compacted"], json!(true));
    let tree_a = SessionTree::from_jsonl(&std::fs::read_to_string(&path_a).unwrap()).unwrap();
    let proj_a = tree_a.project_context().unwrap();
    assert_no_orphaned_tool_results_in_context(&proj_a);
    assert_eq!(
        proj_a.len(),
        4,
        "expected [Compaction, Asst(ToolCall), TR, Asst(done)]"
    );
    assert!(matches!(proj_a[0].kind, EntryKind::Compaction { .. }));
    assert!(matches!(proj_a[1].kind, EntryKind::AssistantTurn { .. }));
    assert!(matches!(proj_a[2].kind, EntryKind::ToolResult(_)));
    assert!(matches!(proj_a[3].kind, EntryKind::AssistantTurn { .. }));

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_a, "text": "a-turn-3-verify-request", "wait": true }),
        )
        .await
        .expect("prompt A3");
    assert_no_orphaned_tool_responses_in_request(model.requests().last().expect("req A3"));

    // --- Subtest B: Multi-tool batch (3 calls), keep_recent = 2 lands mid-ToolResult run ---
    let created_b = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "multi-tool-mid" }),
        )
        .await
        .expect("create B");
    let sid_b = created_b["session_id"].as_str().unwrap().to_owned();
    let path_b = created_b["session_path"].as_str().unwrap().to_owned();
    for p in ["b-turn-1", "b-turn-2-run-3-tools"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid_b, "text": p, "wait": true }),
            )
            .await
            .expect("prompt B");
    }
    // Branch: [0:Meta, 1:U1, 2:A1, 3:U2, 4:Asst(3 calls), 5:TR1, 6:TR2, 7:TR3, 8:Asst(done)]
    // keep_recent = 2 => naive replaces_idx = 6 (TR2), kept_start = 7 (TR3)!
    // Must step back to replaces_idx = 3 (U2) preserving Asst(3 calls) + TR1 + TR2 + TR3 + Asst(done)!
    let compact_b = client
        .call(
            "session.compact",
            json!({ "session_id": sid_b, "keep_recent": 2 }),
        )
        .await
        .expect("compact B");
    assert_eq!(compact_b["compacted"], json!(true));
    let tree_b = SessionTree::from_jsonl(&std::fs::read_to_string(&path_b).unwrap()).unwrap();
    let proj_b = tree_b.project_context().unwrap();
    assert_no_orphaned_tool_results_in_context(&proj_b);
    assert_eq!(
        proj_b.len(),
        6,
        "expected [Compaction, Asst(3 calls), TR1, TR2, TR3, Asst(done)]"
    );
    assert!(matches!(proj_b[1].kind, EntryKind::AssistantTurn { .. }));
    assert!(matches!(proj_b[2].kind, EntryKind::ToolResult(_)));
    assert!(matches!(proj_b[3].kind, EntryKind::ToolResult(_)));
    assert!(matches!(proj_b[4].kind, EntryKind::ToolResult(_)));

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_b, "text": "b-turn-3-verify-request", "wait": true }),
        )
        .await
        .expect("prompt B3");
    assert_no_orphaned_tool_responses_in_request(model.requests().last().expect("req B3"));

    // --- Subtest C: Multi-tool batch (3 calls), keep_recent = 4 lands directly between Asst(3 calls) & TR1 ---
    let created_c = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "multi-tool-exact-split" }),
        )
        .await
        .expect("create C");
    let sid_c = created_c["session_id"].as_str().unwrap().to_owned();
    let path_c = created_c["session_path"].as_str().unwrap().to_owned();
    for p in ["c-turn-1", "c-turn-2-run-3-tools"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid_c, "text": p, "wait": true }),
            )
            .await
            .expect("prompt C");
    }
    let compact_c = client
        .call(
            "session.compact",
            json!({ "session_id": sid_c, "keep_recent": 4 }),
        )
        .await
        .expect("compact C");
    assert_eq!(compact_c["compacted"], json!(true));
    let tree_c = SessionTree::from_jsonl(&std::fs::read_to_string(&path_c).unwrap()).unwrap();
    let proj_c = tree_c.project_context().unwrap();
    assert_no_orphaned_tool_results_in_context(&proj_c);
    assert_eq!(
        proj_c.len(),
        6,
        "expected [Compaction, Asst(3 calls), TR1, TR2, TR3, Asst(done)]"
    );

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_c, "text": "c-turn-3-verify-request", "wait": true }),
        )
        .await
        .expect("prompt C3");
    assert_no_orphaned_tool_responses_in_request(model.requests().last().expect("req C3"));

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn daemon_drain_waits_for_idle_compact_and_persists_deferred_compact_revive() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let compact_entered = Arc::new(Notify::new());
    let compact_release = Arc::new(Notify::new());

    let model = Arc::new(ScriptedModel::new(vec![
        // Session 1 seed turn
        text_turn("s1-seed-reply", 100),
        // Session 2 seed turns (2 turns so keep_recent = 2 compacts cleanly on revive)
        text_turn("s2-seed-1", 100),
        text_turn("s2-seed-2", 100),
        // Gated LLM compaction call for Session 1 (idle focus-only compact)
        ScriptedTurn {
            events: vec![
                ModelStreamEvent::TextDelta {
                    text: "gated-idle-compact-summary".to_owned(),
                    thought_signature: None,
                },
                ModelStreamEvent::Done {
                    finish_reason: Some("STOP".to_owned()),
                    usage: Some(TokenUsage {
                        prompt_tokens: 120,
                        output_tokens: 20,
                        total_tokens: 140,
                        ..TokenUsage::default()
                    }),
                },
            ],
            gate: Some((Arc::clone(&compact_entered), Arc::clone(&compact_release))),
        },
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let s1 = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "drain-idle-compact" }),
        )
        .await
        .expect("create s1");
    let sid1 = s1["session_id"].as_str().unwrap().to_owned();
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid1, "text": "s1-seed", "wait": true }),
        )
        .await
        .expect("seed s1");

    let s2 = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "drain-revive-compact" }),
        )
        .await
        .expect("create s2");
    let sid2 = s2["session_id"].as_str().unwrap().to_owned();
    let path2 = s2["session_path"].as_str().unwrap().to_owned();
    for p in ["s2-turn-1", "s2-turn-2"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid2, "text": p, "wait": true }),
            )
            .await
            .expect("seed s2");
    }

    // Start an idle compaction on Session 1 (gated inside the model stream).
    // `rpc_session_compact` MUST hold `SessionDriverGuard` via `begin_driver()`.
    let entered_wait = compact_entered.notified();
    tokio::pin!(entered_wait);
    entered_wait.as_mut().enable();

    let sock = running.socket_path().to_path_buf();
    let sid1_bg = sid1.clone();
    let compact_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock).await.expect("connect bg");
        c.call(
            "session.compact",
            json!({ "session_id": sid1_bg, "focus": "gated-idle-compact" }),
        )
        .await
        .expect("idle compact ok")
    });

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("idle compact entered gated model stream");

    // `daemon.drain` MUST observe `active_turns == 1` and wait cleanly for the in-flight idle compact!
    let short_drain = client
        .call("daemon.drain", json!({ "timeout_ms": 80 }))
        .await
        .expect("short drain");
    assert_eq!(short_drain["drained"], json!(false));
    assert_eq!(short_drain["timed_out"], json!(true));
    assert_eq!(short_drain["active_turns"], json!(1));

    // While draining is active, calling `session.compact` on Session 2 defers onto `dispatch.inbox`.
    let deferred_s2 = client
        .call(
            "session.compact",
            json!({
                "session_id": sid2,
                "keep_recent": 2,
                "focus": "revived-after-drain",
            }),
        )
        .await
        .expect("deferred compact while draining");
    assert_eq!(deferred_s2["deferred"], json!(true));

    // Release Session 1's idle compact and run a full drain: must complete cleanly and persist
    // Session 2's `DrainReviveWork::Compact` in `drain_revive.json`.
    let sock2 = running.socket_path().to_path_buf();
    let drain_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2)
            .await
            .expect("connect drain");
        c.call("daemon.drain", json!({ "timeout_ms": 5000 }))
            .await
            .expect("full drain")
    });
    compact_release.notify_waiters();
    compact_task.await.expect("join compact_task");

    let full_drain = tokio::time::timeout(Duration::from_secs(5), drain_task)
        .await
        .expect("full drain finished")
        .expect("join drain_task");
    assert_eq!(full_drain["drained"], json!(true));
    assert_eq!(full_drain["active_turns"], json!(0));
    assert_eq!(full_drain["revive_count"], json!(1));

    let revive_raw = std::fs::read_to_string(home.path().join(DRAIN_REVIVE_FILENAME))
        .expect("drain_revive.json must exist");
    let revive_json: serde_json::Value =
        serde_json::from_str(&revive_raw).expect("parse drain_revive.json");
    assert_eq!(revive_json["entries"][0]["session_id"], json!(sid2));
    assert_eq!(
        revive_json["entries"][0]["pending_work"][0]["kind"],
        json!("compact")
    );
    assert_eq!(
        revive_json["entries"][0]["pending_work"][0]["focus"],
        json!("revived-after-drain")
    );

    // Cancel drain and verify the deferred compaction resumes and appends its Compaction node!
    let mut sub = running
        .state()
        .events()
        .subscribe(EventScope::Session(sid2.clone().into()), Some(0));
    let drain_id = full_drain["drain_id"].as_u64().expect("drain_id");
    client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": drain_id }),
        )
        .await
        .expect("cancel drain");
    let compact_ev = recv_until(&mut sub.rx, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionEntryAppended { entry, .. }
                if matches!(entry.kind, EntryKind::Compaction { .. })
        )
    })
    .await;
    assert!(matches!(
        compact_ev.event,
        DaemonEvent::SessionEntryAppended { .. }
    ));
    let tree2 = SessionTree::from_jsonl(&std::fs::read_to_string(&path2).unwrap()).unwrap();
    assert!(tree2.entry_ids().iter().any(|id| matches!(
        tree2.get(id).map(|e| &e.kind),
        Some(EntryKind::Compaction { summary, .. }) if summary.contains("revived-after-drain")
    )));

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn manual_double_compact_preserves_kept_entries_without_wiping() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("reply-1", 100),
        text_turn("reply-2", 150),
        text_turn("reply-3", 200),
        text_turn("reply-4", 250),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "double-compact" }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for p in ["turn-1", "turn-2", "turn-3", "turn-4"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": p, "wait": true }),
            )
            .await
            .expect("prompt");
    }

    // First manual compact with keep_recent = 4: compacts Meta+turn1+turn2, keeps turn3+turn4 (4 entries).
    let first = client
        .call(
            "session.compact",
            json!({ "session_id": sid, "keep_recent": 4 }),
        )
        .await
        .expect("first compact");
    assert_eq!(first["deferred"], json!(false));
    assert_eq!(first["compacted"], json!(true));

    let raw_after_first = std::fs::read_to_string(&session_path).expect("read after first");
    let tree_after_first = SessionTree::from_jsonl(&raw_after_first).expect("parse after first");
    assert_eq!(tree_after_first.len(), 10);
    let proj_first = tree_after_first.project_context().unwrap();
    assert_eq!(proj_first.len(), 5, "expected [Compaction, U3, A3, U4, A4]");

    // Immediately call manual compact AGAIN with keep_recent = 4: MUST be a clean no-op that
    // preserves all 4 kept verbatim entries instead of wiping them to 0!
    let second = client
        .call(
            "session.compact",
            json!({ "session_id": sid, "keep_recent": 4 }),
        )
        .await
        .expect("second compact");
    assert_eq!(second["deferred"], json!(false));
    assert_eq!(second["compacted"], json!(false));
    assert_eq!(second["noop"], json!(true));

    let raw_after_second = std::fs::read_to_string(&session_path).expect("read after second");
    assert_eq!(
        raw_after_second, raw_after_first,
        "double compact with no new entries must not append a destructive compaction node"
    );
    let tree_after_second = SessionTree::from_jsonl(&raw_after_second).expect("parse after second");
    let proj_second = tree_after_second.project_context().unwrap();
    assert_eq!(
        proj_second.len(),
        5,
        "all 4 kept verbatim entries must remain preserved after double compact"
    );
    assert!(matches!(
        &proj_second[1].kind,
        EntryKind::UserMessage { text, .. } if text == "turn-3"
    ));
    assert!(matches!(
        &proj_second[3].kind,
        EntryKind::UserMessage { text, .. } if text == "turn-4"
    ));

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn auto_compaction_consecutive_high_token_turns_do_not_wipe_kept_entries() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    // 13 low-token turns (26 entries + Meta = 27) followed by 2 consecutive high-token turns.
    let mut turns = Vec::new();
    for i in 1..=13 {
        turns.push(text_turn(&format!("low-reply-{i}"), 400));
    }
    turns.push(text_turn("high-reply-14", 1_500));
    turns.push(text_turn("high-reply-15", 1_600));

    let model = Arc::new(ScriptedModel::new(turns));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(Some(1_000))
        .with_auto_compact_keep_recent(24);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({ "workspace_path": repo.path().to_string_lossy(), "title": "auto-compact-consecutive" }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for i in 1..=13 {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": format!("low-prompt-{i}"), "wait": true }),
            )
            .await
            .expect("low prompt");
    }

    // Turn 14 exceeds threshold (1500 >= 1000) with 28 entries after Meta (> 24):
    // triggers auto-compaction c1 preserving 24 verbatim entries!
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "high-prompt-14", "wait": true }),
        )
        .await
        .expect("turn 14");

    let tree_14 =
        SessionTree::from_jsonl(&std::fs::read_to_string(&session_path).unwrap()).unwrap();
    // Meta(1) + 14*2(28) + c1(1) = 30
    assert_eq!(tree_14.len(), 30);
    let proj_14 = tree_14.project_context().unwrap();
    assert_eq!(proj_14.len(), 25, "expected [c1] + 24 verbatim entries");

    // Turn 15 ALSO exceeds threshold (1600 >= 1000), adding only 2 entries after c1 (2 <= 24):
    // auto-compaction MUST NOT fire a second destructive compaction that wipes the 24 kept entries!
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "high-prompt-15", "wait": true }),
        )
        .await
        .expect("turn 15");

    let tree_15 =
        SessionTree::from_jsonl(&std::fs::read_to_string(&session_path).unwrap()).unwrap();
    // Meta(1) + 15*2(30) + c1(1) = 32 (still ONLY 1 compaction node!)
    let compaction_count = tree_15
        .entry_ids()
        .iter()
        .filter(|id| {
            matches!(
                tree_15.get(id).map(|e| &e.kind),
                Some(EntryKind::Compaction { .. })
            )
        })
        .count();
    assert_eq!(
        compaction_count, 1,
        "second consecutive high-token turn must not append a destructive re-compaction"
    );
    assert_eq!(tree_15.len(), 32);
    let proj_15 = tree_15.project_context().unwrap();
    assert_eq!(
        proj_15.len(),
        27,
        "all 24 kept entries from turn 14 + turn 15's 2 entries must remain intact"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// TREE-01 regression: switching branch without a `BranchSummary` must persist durably so cold
/// reopen (`SessionTree::from_jsonl`, `AgentLoop::load`, and restarted daemon `session.open`)
/// restores the selected earlier head and never revives abandoned turns.
#[tokio::test]
async fn regression_tree01_branch_switch_without_summary_survives_cold_restart() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model1 = Arc::new(ScriptedModel::new(vec![
        text_turn("turn-1-reply", 100),
        text_turn("turn-2-abandoned-reply", 150),
    ]));
    let cfg1 = DaemonConfig::for_home_dir(home.path())
        .with_model(model1)
        .with_auto_compact_prompt_tokens(None);
    let running1 = DaemonServer::bind(cfg1)
        .await
        .expect("bind daemon 1")
        .spawn();
    let client1 = RpcClient::connect_unix(running1.socket_path())
        .await
        .expect("connect 1");

    let created = client1
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "tree01-cold-restart",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    // Complete turn 1 and capture its head_id.
    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "turn-1-prompt", "wait": true }),
        )
        .await
        .expect("turn 1");
    let open_after_t1 = client1
        .call("session.open", json!({ "session_id": sid }))
        .await
        .expect("open after turn 1");
    let turn1_head_id = open_after_t1["session"]["head_id"]
        .as_str()
        .expect("turn 1 head_id")
        .to_owned();

    // Complete turn 2 (which will be abandoned).
    client1
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "turn-2-abandoned-prompt", "wait": true }),
        )
        .await
        .expect("turn 2");

    // Switch back to turn 1 head WITHOUT a branch summary and WITHOUT appending another entry.
    let switch_resp = client1
        .call(
            "session.switch_branch",
            json!({
                "session_id": sid,
                "target_id": turn1_head_id,
            }),
        )
        .await
        .expect("session.switch_branch");
    assert_eq!(switch_resp["new_head_id"], json!(turn1_head_id));

    // Shut down daemon 1 cleanly before any further append.
    drop(client1);
    running1.shutdown().await.expect("shutdown 1");

    // 1. Verify raw SessionTree::from_jsonl + parse_jsonl_bytes_with_tail_quarantine.
    let raw = std::fs::read_to_string(&session_path).expect("read jsonl");
    let parsed_tree = SessionTree::from_jsonl(&raw).expect("SessionTree::from_jsonl");
    assert_eq!(
        parsed_tree.head_id().map(|id| id.as_str()),
        Some(turn1_head_id.as_str()),
        "SessionTree::from_jsonl must restore switched head"
    );
    let parsed_branch = parsed_tree.active_branch().expect("active_branch");
    assert_eq!(
        parsed_branch.len(),
        3,
        "Meta + turn1 user + turn1 assistant"
    );
    assert!(
        !parsed_branch.iter().any(|e| matches!(
            &e.kind,
            EntryKind::UserMessage { text, .. } if text == "turn-2-abandoned-prompt"
        )),
        "abandoned turn 2 must NOT appear on active branch after reload"
    );

    let report = parse_jsonl_bytes_with_tail_quarantine(raw.as_bytes()).expect("tail quarantine");
    assert_eq!(
        report.tree.head_id().map(|id| id.as_str()),
        Some(turn1_head_id.as_str())
    );
    assert!(report.quarantined_tail.is_none());

    // Negative check: corrupt branch_head targeting nonexistent ID must fail closed.
    let corrupt_raw =
        format!("{raw}{{\"type\":\"branch_head\",\"head_id\":\"ent-nonexistent\"}}\n");
    assert!(
        SessionTree::from_jsonl(&corrupt_raw).is_err(),
        "nonexistent branch_head must fail closed in from_jsonl"
    );
    assert!(
        parse_jsonl_bytes_with_tail_quarantine(corrupt_raw.as_bytes()).is_err(),
        "nonexistent branch_head must fail closed in parse_jsonl_bytes_with_tail_quarantine"
    );

    // 2. Verify AgentLoop::load restores the selected head before any further append.
    let model2 = Arc::new(ScriptedModel::new(vec![text_turn(
        "turn-3-fresh-branch",
        120,
    )]));
    let clock: Arc<dyn epsilon_core::Clock> = Arc::new(SystemClock);
    let rng: Arc<dyn epsilon_core::RngSource> = Arc::new(SystemRng);
    let deps = AgentRuntimeDeps {
        clock: Arc::clone(&clock),
        rng: Arc::clone(&rng),
        fs: Arc::new(OsWorkspaceFs::new()),
        process: Arc::new(OsProcessRunner::new(home.path().join("logs"), clock, rng)),
        model: model2.clone(),
    };
    let loop_cfg = AgentLoopConfig::new(
        &session_path,
        repo.path().to_string_lossy().as_ref(),
        home.path().join("logs").to_string_lossy().as_ref(),
        home.path().join("daemon.sock").to_string_lossy().as_ref(),
    );
    let loaded_agent = AgentLoop::load(deps, loop_cfg)
        .await
        .expect("AgentLoop::load");
    assert_eq!(
        loaded_agent.tree().head_id().map(|id| id.as_str()),
        Some(turn1_head_id.as_str()),
        "AgentLoop::load must restore switched head"
    );

    // 3. Cold-open with a restarted daemon `session.open` BEFORE appending any entry.
    let cfg2 = DaemonConfig::for_home_dir(home.path())
        .with_model(model2)
        .with_auto_compact_prompt_tokens(None);
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon 2")
        .spawn();
    let client2 = RpcClient::connect_unix(running2.socket_path())
        .await
        .expect("connect 2");
    let reopened = client2
        .call("session.open", json!({ "session_id": sid }))
        .await
        .expect("cold session.open");
    assert_eq!(reopened["session"]["head_id"], json!(turn1_head_id));
    let active_branch = reopened["active_branch"]
        .as_array()
        .expect("active_branch array");
    assert_eq!(active_branch.len(), 3);
    let active_json = serde_json::to_string(active_branch).unwrap();
    assert!(
        !active_json.contains("turn-2-abandoned"),
        "cold-opened active_branch must not revive abandoned turn 2: {active_json}"
    );

    drop(client2);
    running2.shutdown().await.expect("shutdown 2");
}

/// TREE-02 regression: a saved `next_before_id` pagination cursor from an abandoned branch MUST
/// be rejected instead of returning abandoned entries labeled `active_branch`.
#[tokio::test]
async fn regression_tree02_stale_pagination_cursor_from_abandoned_branch_rejected() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("branch-a-reply-1", 100),
        text_turn("branch-a-reply-2", 120),
        text_turn("branch-a-reply-3", 140),
        text_turn("branch-b-reply-1", 110),
    ]));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "tree02-stale-cursor",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();

    // Build branch A: turn 1 -> turn 2 -> turn 3.
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "branch-a-1", "wait": true }),
        )
        .await
        .expect("turn 1");
    let open_t1 = client
        .call("session.open", json!({ "session_id": sid }))
        .await
        .expect("open t1");
    let branch_point_id = open_t1["session"]["head_id"]
        .as_str()
        .expect("branch point")
        .to_owned();

    for prompt in ["branch-a-2", "branch-a-3"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": prompt, "wait": true }),
            )
            .await
            .expect("branch A prompt");
    }

    // Page `session.open` on branch A to capture `next_before_id` pointing into branch A.
    let page1 = client
        .call(
            "session.open",
            json!({ "session_id": sid, "tail_limit": 2 }),
        )
        .await
        .expect("paged open");
    assert_eq!(page1["has_more"], json!(true));
    let stale_cursor = page1["next_before_id"]
        .as_str()
        .expect("next_before_id")
        .to_owned();

    // Switch back to turn 1 and append a different turn (branch B).
    client
        .call(
            "session.switch_branch",
            json!({ "session_id": sid, "target_id": branch_point_id }),
        )
        .await
        .expect("switch_branch");
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "branch-b-1", "wait": true }),
        )
        .await
        .expect("branch B prompt");

    // Requesting the previous page with the stale cursor from abandoned branch A MUST fail closed.
    let stale_err = client
        .call(
            "session.open",
            json!({
                "session_id": sid,
                "tail_limit": 2,
                "before_entry_id": stale_cursor,
            }),
        )
        .await
        .expect_err("stale pagination cursor from abandoned branch must be rejected");
    assert!(
        stale_err.to_string().contains("not on the active branch"),
        "expected clear active-branch cursor rejection, got: {stale_err}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// COMPACT-01 regression: an explicitly incomplete (`MAX_TOKENS`) idle model-backed compaction
/// summary MUST fail closed without appending a `Compaction` entry so full context is preserved.
#[tokio::test]
async fn regression_compact01_max_tokens_compaction_summary_fails_closed_preserving_context() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("prior-answer-1-keep-me", 150),
        text_turn("prior-answer-2-keep-me", 200),
        // Idle model-backed `/compact` returns truncated fragment with finish_reason=MAX_TOKENS.
        ScriptedTurn {
            events: vec![
                ModelStreamEvent::TextDelta {
                    text: "Goals: par".to_owned(),
                    thought_signature: None,
                },
                ModelStreamEvent::Done {
                    usage: Some(TokenUsage {
                        prompt_tokens: 220,
                        output_tokens: 4,
                        total_tokens: 224,
                        ..TokenUsage::default()
                    }),
                    finish_reason: Some("MAX_TOKENS".to_owned()),
                },
            ],
            gate: None,
        },
        text_turn("after-failed-compact-reply", 250),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "compact01-max-tokens",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for prompt in ["prior-question-1-unique", "prior-question-2-unique"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": prompt, "wait": true }),
            )
            .await
            .expect("prior prompt");
    }

    // Idle model-backed `/compact` (no summary, no keep_recent) MUST fail on MAX_TOKENS.
    let compact_err = client
        .call("session.compact", json!({ "session_id": sid }))
        .await
        .expect_err("MAX_TOKENS compaction must fail closed");
    assert!(
        compact_err.to_string().contains("MAX_TOKENS"),
        "expected MAX_TOKENS reason in error, got: {compact_err}"
    );

    // Zero Compaction entries may exist in session.jsonl.
    let tree_after_err =
        SessionTree::from_jsonl(&std::fs::read_to_string(&session_path).unwrap()).unwrap();
    assert!(
        !tree_after_err.entry_ids().iter().any(|id| matches!(
            tree_after_err.get(id).map(|e| &e.kind),
            Some(EntryKind::Compaction { .. })
        )),
        "failed MAX_TOKENS compaction must NOT append EntryKind::Compaction"
    );

    // Next model request MUST still contain the full previous conversation, NOT "Goals: par".
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "follow-up-after-failed-compact", "wait": true }),
        )
        .await
        .expect("next prompt after failed compact");

    let reqs = model.requests();
    let last_req = reqs.last().expect("recorded last request");
    let rendered: String = last_req
        .contents
        .iter()
        .flat_map(|m| m.parts.iter())
        .filter_map(|p| match p {
            ModelPart::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        rendered.contains("prior-question-1-unique")
            && rendered.contains("prior-answer-1-keep-me")
            && rendered.contains("prior-question-2-unique")
            && rendered.contains("prior-answer-2-keep-me"),
        "full prior conversation must be preserved after MAX_TOKENS compaction failure: {rendered}"
    );
    assert!(
        !rendered.contains("Goals: par"),
        "truncated MAX_TOKENS fragment must never replace model context: {rendered}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// COMPACT-02 regression: when a tool-call response inside a turn reports usage at or above
/// `auto_compact_prompt_tokens`, auto-compaction MUST trigger BEFORE the next model request inside
/// the tool loop (keeping the active tool-call/tool-result pair intact) so the next request is
/// compacted instead of overflowing.
#[tokio::test]
async fn regression_compact02_auto_compaction_triggers_inside_tool_loop_before_next_request() {
    struct ToolLoopOverflowModel {
        step: Mutex<usize>,
        recorded: Mutex<Vec<ModelRequest>>,
    }

    #[async_trait]
    impl ModelClient for ToolLoopOverflowModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            self.recorded
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(req.clone());
            let step = {
                let mut guard = self.step.lock().unwrap_or_else(|p| p.into_inner());
                let cur = *guard;
                *guard += 1;
                cur
            };

            let events = match step {
                // Turns 1..=3 build history under threshold (6 entries + Meta = 7).
                0..=2 => vec![
                    ModelStreamEvent::TextDelta {
                        text: format!("seed-reply-{step}"),
                        thought_signature: None,
                    },
                    ModelStreamEvent::Done {
                        finish_reason: Some("STOP".to_owned()),
                        usage: Some(TokenUsage {
                            prompt_tokens: 400 + (step as u64) * 100,
                            output_tokens: 20,
                            total_tokens: 420 + (step as u64) * 100,
                            ..TokenUsage::default()
                        }),
                    },
                ],
                // Turn 4, iteration 1: emits a bash tool call AND reports usage >= threshold (1,000).
                3 => vec![
                    ModelStreamEvent::ToolCall(ToolCall {
                        id: "tc-compact02".to_owned(),
                        tool: CoreTool::Bash,
                        arguments: json!({ "command": "echo tool-loop-ok" }),
                        thought_signature: None,
                    }),
                    ModelStreamEvent::Done {
                        finish_reason: Some("TOOL_CALLS".to_owned()),
                        usage: Some(TokenUsage {
                            prompt_tokens: 1_200,
                            output_tokens: 40,
                            total_tokens: 1_240,
                            ..TokenUsage::default()
                        }),
                    },
                ],
                // Turn 4, iteration 2 (post-tool): REJECT any uncompacted oversized request!
                4 => {
                    let starts_with_compaction = req.contents.first().is_some_and(|m| {
                        m.parts.iter().any(|p| matches!(
                            p,
                            ModelPart::Text { text, .. } if text.starts_with("[Compaction Summary]")
                        ))
                    });
                    if !starts_with_compaction || req.contents.len() > 4 {
                        return Err(CoreError::Model(format!(
                            "context overflow: uncompacted request had {} messages",
                            req.contents.len()
                        )));
                    }
                    // Active tool call + matching tool result MUST remain paired!
                    let has_call = req.contents.iter().any(|m| {
                        m.role == ModelMessageRole::Model
                            && m.parts.iter().any(|p| {
                                matches!(p, ModelPart::FunctionCall(c) if c.id == "tc-compact02")
                            })
                    });
                    let has_resp = req.contents.iter().any(|m| {
                        m.role == ModelMessageRole::Tool
                            && m.parts.iter().any(|p| {
                                matches!(p, ModelPart::FunctionResponse(r) if r.call_id == "tc-compact02")
                            })
                    });
                    if !has_call || !has_resp {
                        return Err(CoreError::Model(
                            "active tool call/result pair was not preserved after auto-compaction"
                                .to_owned(),
                        ));
                    }
                    vec![
                        ModelStreamEvent::TextDelta {
                            text: "tool-loop-compacted-success".to_owned(),
                            thought_signature: None,
                        },
                        ModelStreamEvent::Done {
                            finish_reason: Some("STOP".to_owned()),
                            usage: Some(TokenUsage {
                                prompt_tokens: 350,
                                output_tokens: 25,
                                total_tokens: 375,
                                ..TokenUsage::default()
                            }),
                        },
                    ]
                }
                _ => vec![
                    ModelStreamEvent::TextDelta {
                        text: "unexpected-extra-turn".to_owned(),
                        thought_signature: None,
                    },
                    ModelStreamEvent::Done {
                        finish_reason: Some("STOP".to_owned()),
                        usage: None,
                    },
                ],
            };

            let items: Vec<CoreResult<ModelStreamEvent>> = events.into_iter().map(Ok).collect();
            Ok(Box::pin(stream::iter(items)))
        }
    }

    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ToolLoopOverflowModel {
        step: Mutex::new(0),
        recorded: Mutex::new(Vec::new()),
    });
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_auto_compact_prompt_tokens(Some(1_000))
        .with_auto_compact_keep_recent(2);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "compact02-tool-loop",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for i in 1..=3 {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": format!("seed-prompt-{i}"), "wait": true }),
            )
            .await
            .expect("seed prompt");
    }

    // Turn 4 triggers tool call at threshold -> auto-compaction MUST run BEFORE the post-tool
    // model request so the tool round-trip succeeds without hitting context overflow!
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "run-bash-and-finish", "wait": true }),
        )
        .await
        .expect("tool loop turn must succeed via in-turn auto-compaction");

    let tree = SessionTree::from_jsonl(&std::fs::read_to_string(&session_path).unwrap()).unwrap();
    let compaction_count = tree
        .entry_ids()
        .iter()
        .filter(|id| {
            matches!(
                tree.get(id).map(|e| &e.kind),
                Some(EntryKind::Compaction { .. })
            )
        })
        .count();
    assert_eq!(
        compaction_count, 1,
        "expected exactly one durable Compaction node appended inside the tool loop"
    );

    let projected = tree.project_context().expect("project_context");
    assert!(
        !has_orphaned_tool_result(&projected),
        "projected context after in-turn auto-compaction must never contain orphaned ToolResult"
    );
    assert!(
        projected.iter().any(|e| matches!(
            &e.kind,
            EntryKind::AssistantTurn { parts, .. }
                if parts.iter().any(|p| matches!(p, AssistantPart::Text { text, .. } if text == "tool-loop-compacted-success"))
        )),
        "post-tool compacted model turn must have completed cleanly"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// COMPACT-03 regression: calling `session.compact` with `focus` and NO `summary`/`keep_recent`
/// while a turn is active on a short branch (< 16 entries) MUST defer and then execute the
/// model-backed compaction once the turn finishes (NOT turn into a silent keep_recent=16 no-op).
#[tokio::test]
async fn regression_compact03_deferred_model_backed_compact_executes_after_busy_turn() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let model = Arc::new(ScriptedModel::new(vec![
        // Turn 1: gated busy turn on a short branch (SessionMeta + 2 entries = 3 entries < 16!).
        ScriptedTurn {
            events: vec![
                ModelStreamEvent::TextDelta {
                    text: "busy-turn-complete".to_owned(),
                    thought_signature: None,
                },
                ModelStreamEvent::Done {
                    finish_reason: Some("STOP".to_owned()),
                    usage: Some(TokenUsage {
                        prompt_tokens: 120,
                        output_tokens: 20,
                        total_tokens: 140,
                        ..TokenUsage::default()
                    }),
                },
            ],
            gate: Some((Arc::clone(&entered), Arc::clone(&release))),
        },
        // Turn 2: deferred model-backed compaction response!
        text_turn("Model-backed summary: preserved key decisions.", 140),
    ]));

    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model.clone())
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "compact03-deferred-model-backed",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    let mut sub = running
        .state()
        .events()
        .subscribe(EventScope::Session(sid.clone().into()), Some(0));

    let entered_wait = entered.notified();
    tokio::pin!(entered_wait);
    entered_wait.as_mut().enable();

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "short-branch-busy-prompt", "wait": false }),
        )
        .await
        .expect("enqueue busy prompt");

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("busy turn entered model stream");

    // Request `/compact decisions` with NO `summary` and NO `keep_recent` while busy!
    let deferred_resp = client
        .call(
            "session.compact",
            json!({
                "session_id": sid,
                "focus": "decisions",
            }),
        )
        .await
        .expect("deferred compact RPC");
    assert_eq!(deferred_resp["deferred"], json!(true));

    // Release the busy turn and verify deferred model-backed compaction runs and appends a node.
    release.notify_waiters();

    let compaction_ev = recv_until(&mut sub.rx, Duration::from_secs(5), |env| {
        matches!(
            &env.event,
            DaemonEvent::SessionEntryAppended { entry, .. }
                if matches!(entry.kind, EntryKind::Compaction { .. })
        )
    })
    .await;
    let DaemonEvent::SessionEntryAppended { entry, .. } = compaction_ev.event else {
        unreachable!();
    };
    let EntryKind::Compaction { summary, .. } = entry.kind else {
        unreachable!();
    };
    assert_eq!(summary, "Model-backed summary: preserved key decisions.");

    // Verify the model received the compaction request with the requested focus.
    let reqs = model.requests();
    assert_eq!(
        reqs.len(),
        2,
        "expected busy turn + deferred model-backed compact"
    );
    assert!(
        reqs[1]
            .system_instruction
            .as_deref()
            .is_some_and(|s| s.contains("decisions")),
        "deferred model-backed compact must forward focus='decisions': {:?}",
        reqs[1].system_instruction
    );

    let tree = SessionTree::from_jsonl(&std::fs::read_to_string(&session_path).unwrap()).unwrap();
    // Meta + User + Assistant + Compaction = 4 entries.
    assert_eq!(tree.len(), 4);

    drop(client);
    running.shutdown().await.expect("shutdown");
}

/// COMPACT-04 regression: recompacting a prior summary ending with `"keep flag OFF"` under
/// `focus = "flag decision"` MUST preserve `"keep flag OFF"` both when the prior summary is
/// 1,015 bytes (spare capacity) AND when it exceeds 6,000 bytes (focus-aware excerpting).
#[tokio::test]
async fn regression_compact04_recompaction_preserves_focus_decision_in_prior_summary() {
    let home = TempDir::new().expect("home tempdir");
    let repo = TempDir::new().expect("repo tempdir");
    init_git_repo(repo.path());

    let model = Arc::new(ScriptedModel::new(vec![
        text_turn("turn-1-reply", 100),
        text_turn("turn-2-reply", 120),
        text_turn("turn-3-reply", 140),
        text_turn("turn-4-reply", 160),
    ]));
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_model(model)
        .with_auto_compact_prompt_tokens(None);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect");

    // (a) Exact 1,015-byte prior summary ending with "keep flag OFF", + 1 turn, keep_recent=1,
    //     focus="flag decision".
    let created_a = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "compact04-1015-bytes",
            }),
        )
        .await
        .expect("session.create a");
    let sid_a = created_a["session_id"].as_str().unwrap().to_owned();
    let path_a = created_a["session_path"].as_str().unwrap().to_owned();

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_a, "text": "seed-turn-a", "wait": true }),
        )
        .await
        .expect("seed turn a");

    let tail = "keep flag OFF";
    let mut prior_1015 = String::from("Prior compaction notes: ");
    while prior_1015.len() + tail.len() < 1_015 {
        prior_1015.push_str("background context item; ");
    }
    prior_1015.truncate(1_015 - tail.len());
    prior_1015.push_str(tail);
    assert_eq!(prior_1015.len(), 1_015);

    client
        .call(
            "session.compact",
            json!({
                "session_id": sid_a,
                "summary": prior_1015,
                "keep_recent": 1,
            }),
        )
        .await
        .expect("initial compact a");

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_a, "text": "follow-up-turn-a", "wait": true }),
        )
        .await
        .expect("follow-up turn a");

    client
        .call(
            "session.compact",
            json!({
                "session_id": sid_a,
                "keep_recent": 1,
                "focus": "flag decision",
            }),
        )
        .await
        .expect("recompact a");

    let tree_a = SessionTree::from_jsonl(&std::fs::read_to_string(&path_a).unwrap()).unwrap();
    let latest_a = tree_a
        .active_branch()
        .unwrap()
        .into_iter()
        .rev()
        .find_map(|e| match &e.kind {
            EntryKind::Compaction { summary, .. } => Some(summary.as_str()),
            _ => None,
        })
        .expect("recompaction entry a");
    assert!(
        latest_a.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES,
        "summary a exceeded cap: {}",
        latest_a.len()
    );
    assert!(
        latest_a.contains("keep flag OFF"),
        "1,015-byte prior summary decision must survive recompaction: {latest_a}"
    );

    // (b) Oversized (>6,000-byte) prior summary ending with "keep flag OFF", + 1 turn,
    //     keep_recent=1, focus="flag decision".
    let created_b = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.path().to_string_lossy(),
                "title": "compact04-oversized",
            }),
        )
        .await
        .expect("session.create b");
    let sid_b = created_b["session_id"].as_str().unwrap().to_owned();
    let path_b = created_b["session_path"].as_str().unwrap().to_owned();

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_b, "text": "seed-turn-b", "wait": true }),
        )
        .await
        .expect("seed turn b");

    let mut prior_big = String::from("PRIOR_BIG_ANCHOR: ");
    while prior_big.len() < 7_200 {
        prior_big.push_str("verbose historical context entry; ");
    }
    prior_big.push_str("Final flag decision: keep flag OFF");
    assert!(prior_big.len() > MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES);

    client
        .call(
            "session.compact",
            json!({
                "session_id": sid_b,
                "summary": prior_big,
                "keep_recent": 1,
            }),
        )
        .await
        .expect("initial compact b");

    client
        .call(
            "session.prompt",
            json!({ "session_id": sid_b, "text": "follow-up-turn-b", "wait": true }),
        )
        .await
        .expect("follow-up turn b");

    client
        .call(
            "session.compact",
            json!({
                "session_id": sid_b,
                "keep_recent": 1,
                "focus": "flag decision",
            }),
        )
        .await
        .expect("recompact b");

    let tree_b = SessionTree::from_jsonl(&std::fs::read_to_string(&path_b).unwrap()).unwrap();
    let latest_b = tree_b
        .active_branch()
        .unwrap()
        .into_iter()
        .rev()
        .find_map(|e| match &e.kind {
            EntryKind::Compaction { summary, .. } => Some(summary.as_str()),
            _ => None,
        })
        .expect("recompaction entry b");
    assert!(
        latest_b.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES,
        "summary b exceeded cap: {}",
        latest_b.len()
    );
    assert!(
        latest_b.contains("PRIOR_BIG_ANCHOR"),
        "head anchor must survive oversized focus recompaction: {latest_b}"
    );
    assert!(
        latest_b.contains("keep flag OFF"),
        "oversized (>6,000-byte) prior summary decision must survive focus recompaction: {latest_b}"
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}
