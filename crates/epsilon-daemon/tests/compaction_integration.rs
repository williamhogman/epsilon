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
use epsilon_core::{
    CoreResult, ModelClient, ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent,
    SessionTree,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    CoreTool, DaemonEvent, EntryKind, EventEnvelope, EventScope, TokenUsage, ToolCall,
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
