//! Offline end-to-end integration tests for `[D79]` Two-Speed Self-Reflection:
//! - Zero-token deterministic `sessions.jsonl` telemetry recording (`0700`/`0600`)
//! - Hard zero-recursion invariant (`PR-08`): `is_reflector: true` never records recursion or
//!   spawns another reflector even under `ReflectionPolicy::Always` (including across daemon restarts)
//! - First-class `NothingNotable` outcome emitting ZERO Cards and ZERO board/inbox noise
//! - `DefectsFound` routing `[D78]` Cards to `@coordinator` (`Alert`) and `@user` (`Question` in `inbox.list`)
//! - Deterministic cross-session `telemetry.synthesize` (`SynthesisDigest`)
//! - `project.update` persistence of `reflection_policy` and `PR-02` legacy `project.json` reload

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, OsProcessRunner, RpcClient, SystemRng};
use epsilon_proto::reflection::{
    FlywheelHealthStatus, OutcomeVerificationReport, OutcomeVerificationStatus,
};
use epsilon_proto::{
    Card, CardKind, CoreTool, EntryKind, InboxItem, InboxItemKind, ProjectRecord, ReflectionPolicy,
    ReflectionRecord, ReflectionStatus, SessionEntry, SessionMeta, SessionMetrics, SessionOutcome,
    SynthesisDigest, SystemNoticeKind, TaskState, TokenUsage, ToolCall,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

type ScriptedTurn = Vec<CoreResult<ModelStreamEvent>>;

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct ScriptedModelClient {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    call_count: AtomicUsize,
    call_notify: Arc<Notify>,
    captured_system_instructions: Mutex<Vec<Option<String>>>,
}

impl ScriptedModelClient {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(VecDeque::from(turns)),
            call_count: AtomicUsize::new(0),
            call_notify: Arc::new(Notify::new()),
            captured_system_instructions: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.call_notify)
    }

    fn system_instructions(&self) -> Vec<Option<String>> {
        self.captured_system_instructions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.captured_system_instructions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req.system_instruction.clone());
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let events = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| text_turn_with_usage("ok", 1000, 800, 100));
        self.call_notify.notify_waiters();
        Ok(Box::pin(stream::iter(events)))
    }
}

fn text_turn_with_usage(
    text: &str,
    prompt_tokens: u64,
    cached_tokens: u64,
    output_tokens: u64,
) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens,
                cached_tokens,
                thought_tokens: 0,
                output_tokens,
                total_tokens: prompt_tokens + output_tokens,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

fn bash_call_turn(call_id: &str, command: &str, prompt: u64, cached: u64) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": command }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: prompt,
                cached_tokens: cached,
                thought_tokens: 0,
                output_tokens: 40,
                total_tokens: prompt + 40,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["commit", "--allow-empty", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }
}

#[tokio::test]
async fn zero_token_telemetry_and_private_permissions_recorded_on_session_completion() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(10_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Turn 1: failing bash command #1
        bash_call_turn("c-1", "false", 10_000, 6_000),
        // Turn 2: same normalized failing command #2 -> repeated_failed_cmds == 1
        bash_call_turn("c-2", "false", 10_000, 6_000),
        // Turn 3: final assistant text
        text_turn_with_usage("Finished with failures observed", 10_000, 6_000, 200),
        // Follow-up prompt turn (multi-turn session-wide wall_ms check)
        text_turn_with_usage("Follow-up turn complete", 5_000, 4_000, 100),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(model)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();

    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // Register project matching repo_dir (defaults to ReflectionPolicy::OnAnomaly).
    let proj_res = client
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "repo_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create");
    let proj: ProjectRecord =
        serde_json::from_value(proj_res["project"].clone()).expect("ProjectRecord");
    assert_eq!(proj.reflection_policy, ReflectionPolicy::OnAnomaly);

    let sess_res = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-telemetry-1",
            }),
        )
        .await
        .expect("session.create");
    assert_eq!(sess_res["session_id"], "sess-telemetry-1");

    clock.advance(500);
    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-telemetry-1",
                "text": "run failing command twice",
                "wait": true,
            }),
        )
        .await
        .expect("session.prompt");

    // Verify zero-token sessions.jsonl exists with strict 0700 / 0600 permissions.
    let telemetry_dir = home_dir.join("telemetry");
    let sessions_file = telemetry_dir.join("sessions.jsonl");
    assert!(sessions_file.exists(), "sessions.jsonl must be created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&telemetry_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&sessions_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let list_res = client
        .call("telemetry.sessions", json!({ "project": "epsilon" }))
        .await
        .expect("telemetry.sessions");
    assert_eq!(list_res["count"], 1);
    let rows: Vec<SessionMetrics> =
        serde_json::from_value(list_res["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows.len(), 1);
    let m = &rows[0];
    assert_eq!(m.session_id.as_str(), "sess-telemetry-1");
    assert_eq!(m.project.as_ref().map(|p| p.as_str()), Some("epsilon"));
    assert_eq!(m.turns, 3);
    assert_eq!(m.tool_calls, 2);
    assert_eq!(m.tool_errors, 2);
    assert_eq!(m.repeated_failed_cmds, 1);
    assert_eq!(m.prompt_tokens, 30_000);
    assert_eq!(m.cached_tokens, 18_000);
    assert!((m.cache_hit_ratio - 0.6).abs() < 1e-9);
    assert_eq!(m.outcome, SessionOutcome::Completed);
    assert_eq!(
        m.wall_ms, 500,
        "wall_ms must span from SessionMeta.created_at_ms (10_000 -> 10_500)"
    );

    // Run a second user prompt later on the same session and verify wall_ms spans the whole
    // session from meta.created_at_ms (10_000 -> 12_500 = 2_500 ms), matching cumulative counts.
    clock.advance(2_000);
    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-telemetry-1",
                "text": "follow-up turn",
                "wait": true,
            }),
        )
        .await
        .expect("second session.prompt");

    let list_res2 = client
        .call(
            "telemetry.sessions",
            json!({ "project": "epsilon", "session_id": "sess-telemetry-1" }),
        )
        .await
        .expect("telemetry.sessions after turn 2");
    let rows2: Vec<SessionMetrics> =
        serde_json::from_value(list_res2["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows2.len(), 2);
    let m2 = &rows2[1];
    assert_eq!(m2.turns, 4);
    assert_eq!(
        m2.wall_ms, 2_500,
        "multi-turn wall_ms must span from SessionMeta.created_at_ms (10_000 -> 12_500)"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn hard_zero_recursion_invariant_holds_under_always_and_across_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(20_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Call 1: explicit reflector session turn
        text_turn_with_usage("reflector turn 1", 100, 0, 20),
        // Call 2: normal user session turn -> triggers 1 auto-reflector
        text_turn_with_usage("normal user turn", 200, 100, 30),
        // Call 3: auto-spawned reflector turn -> MUST NOT spawn a 4th call!
        text_turn_with_usage("auto-reflector finished", 150, 50, 25),
    ]));
    let notify = model.notify_handle();

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // Configure project with ReflectionPolicy::Always!
    client
        .call(
            "project.create",
            json!({
                "slug": "always-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.create");

    // 1. Explicit reflector session (`is_reflector: true`): must NEVER append telemetry or spawn recursion!
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-explicit-refl",
                "is_reflector": true,
            }),
        )
        .await
        .expect("create reflector session");

    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-explicit-refl",
                "text": "audit something",
                "wait": true,
            }),
        )
        .await
        .expect("prompt reflector session");

    assert_eq!(
        model.calls(),
        1,
        "reflector must never spawn a child reflector"
    );
    let sessions_after_refl = client
        .call("telemetry.sessions", json!({}))
        .await
        .expect("telemetry.sessions");
    assert_eq!(
        sessions_after_refl["count"], 0,
        "reflector session must never emit recursive sessions.jsonl telemetry"
    );

    // 2. Non-reflector session under Always + enable_auto_reflection=true:
    //    spawns EXACTLY ONE fresh-context reflector session (with is_reflector=true on disk)
    //    and stops there (zero recursion!).
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-user-1",
            }),
        )
        .await
        .expect("create normal session");

    let wait_for_third_call = async {
        while model.calls() < 3 {
            notify.notified().await;
        }
    };

    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-user-1",
                "text": "hello world",
                "wait": true,
            }),
        )
        .await
        .expect("prompt normal session");

    tokio::time::timeout(Duration::from_secs(5), wait_for_third_call)
        .await
        .expect("auto-reflector should execute exactly 1 turn");

    // Drain daemon cleanly to guarantee all spawned reflector turns have completely exited.
    client
        .call("daemon.drain", json!({ "timeout_ms": 5000 }))
        .await
        .expect("daemon.drain");

    assert_eq!(
        model.calls(),
        3,
        "PR-08 hard invariant: auto-reflector must NEVER spawn a second recursive reflector"
    );

    // Only the non-reflector user session was recorded in sessions.jsonl.
    let sessions_after_user = client
        .call("telemetry.sessions", json!({}))
        .await
        .expect("telemetry.sessions");
    assert_eq!(sessions_after_user["count"], 1);
    assert_eq!(
        sessions_after_user["sessions"][0]["session_id"],
        "sess-user-1"
    );

    // Verify the auto-spawned reflector persisted `is_reflector: true` in its on-disk SessionMeta.
    let all_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list");
    let refl_id = all_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|s| {
            let sid = s["session_id"].as_str()?;
            if sid.starts_with("refl_sess") {
                Some(sid.to_owned())
            } else {
                None
            }
        })
        .expect("auto-spawned reflector session must exist");

    let opened = client
        .call("session.open", json!({ "session_id": refl_id }))
        .await
        .expect("session.open reflector");
    let refl_meta: SessionMeta =
        serde_json::from_value(opened["meta"].clone()).expect("SessionMeta");
    assert!(
        refl_meta.is_reflector,
        "reflector SessionMeta.is_reflector must be true"
    );

    running.shutdown().await.expect("shutdown first daemon");

    // 3. Restart daemon and prompt the reloaded reflector session -> STILL zero recursion!
    let model2 = Arc::new(ScriptedModelClient::new(vec![text_turn_with_usage(
        "post-restart reflector turn",
        100,
        0,
        10,
    )]));
    let config2 = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model2) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server2 = DaemonServer::bind(config2).await.expect("rebind daemon");
    let sock2 = server2.socket_path().to_path_buf();
    let running2 = server2.spawn();
    let client2 = RpcClient::connect_unix(&sock2).await.expect("reconnect");

    let reopened = client2
        .call("session.open", json!({ "session_id": refl_id }))
        .await
        .expect("reopen reflector after restart");
    let reopened_meta: SessionMeta =
        serde_json::from_value(reopened["meta"].clone()).expect("SessionMeta");
    assert!(
        reopened_meta.is_reflector,
        "is_reflector must survive daemon restart on disk"
    );

    client2
        .call(
            "session.prompt",
            json!({
                "session_id": refl_id,
                "text": "follow-up after restart",
                "wait": true,
            }),
        )
        .await
        .expect("prompt reloaded reflector");

    client2
        .call("daemon.drain", json!({ "timeout_ms": 5000 }))
        .await
        .expect("drain daemon2");

    assert_eq!(model2.calls(), 1, "reloaded reflector must never recurse");
    let sessions_after_restart = client2
        .call("telemetry.sessions", json!({}))
        .await
        .expect("telemetry.sessions");
    assert_eq!(
        sessions_after_restart["count"], 1,
        "reloaded reflector must never write recursive telemetry"
    );

    running2.shutdown().await.expect("shutdown second daemon");
}

#[tokio::test]
async fn nothing_notable_is_quiet_and_defects_found_emits_d78_cards_and_synthesizes() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(50_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn_with_usage("clean session reply", 5_000, 4_000, 100),
        bash_call_turn("sleep-call", "echo wait && sleep 0", 30_000, 3_000),
        text_turn_with_usage("done after sleep", 5_000, 1_000, 50),
        // Coordinator wakeup response after Alert card
        text_turn_with_usage("acknowledged harness defect", 100, 50, 10),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(model)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-refl",
                "title": "Reflection Test Swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create");

    // Run 2 non-reflector sessions so `sessions.jsonl` has 1 clean + 1 anomalous session.
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-clean-1",
            }),
        )
        .await
        .expect("create clean session");
    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-clean-1",
                "text": "say hi",
                "wait": true,
            }),
        )
        .await
        .expect("prompt clean session");

    clock.advance(1_000);
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-anom-1",
            }),
        )
        .await
        .expect("create anomalous session");
    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-anom-1",
                "text": "run sleep",
                "wait": true,
            }),
        )
        .await
        .expect("prompt anomalous session");

    // Fail-closed PR-08 validation checks on telemetry.record_reflection:
    assert!(
        client
            .call(
                "telemetry.record_reflection",
                json!({
                    "source_session_id": "sess-clean-1",
                    "swarm_id": "sw-refl",
                    "status": "nothing_notable",
                    "summary": "invalid with finding",
                    "findings": [{
                        "category": "harness_bug",
                        "summary": "should fail",
                        "evidence": "ent-1",
                        "target": "coordinator"
                    }]
                }),
            )
            .await
            .is_err(),
        "nothing_notable with findings must fail closed"
    );
    assert!(
        client
            .call(
                "telemetry.record_reflection",
                json!({
                    "source_session_id": "sess-anom-1",
                    "swarm_id": "sw-refl",
                    "status": "defects_found",
                    "summary": "invalid empty findings",
                    "findings": []
                }),
            )
            .await
            .is_err(),
        "defects_found with empty findings must fail closed"
    );

    // 1. First-class NothingNotable: logs quietly to reflections.jsonl, ZERO Cards, ZERO board/inbox!
    let quiet_res = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-clean-1",
                "swarm_id": "sw-refl",
                "project": "epsilon",
                "status": "nothing_notable",
                "summary": "Clean session; zero harness or workflow defects."
            }),
        )
        .await
        .expect("record nothing_notable");
    let quiet_rec: ReflectionRecord =
        serde_json::from_value(quiet_res["reflection"].clone()).expect("ReflectionRecord");
    assert_eq!(quiet_rec.status, ReflectionStatus::NothingNotable);
    assert!(quiet_rec.findings.is_empty());
    assert!(quiet_rec.emitted_card_ids.is_empty());

    let cards_after_quiet = client
        .call("card.list", json!({ "swarm_id": "sw-refl" }))
        .await
        .expect("card.list");
    assert_eq!(
        cards_after_quiet["count"], 0,
        "NothingNotable emits ZERO Cards"
    );

    let board_after_quiet = client
        .call("board.tail", json!({ "swarm_id": "sw-refl" }))
        .await
        .expect("board.tail");
    assert_eq!(
        board_after_quiet["messages"].as_array().unwrap().len(),
        0,
        "NothingNotable emits ZERO board messages"
    );

    let inbox_after_quiet = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list");
    assert_eq!(
        inbox_after_quiet["items"].as_array().unwrap().len(),
        0,
        "NothingNotable emits ZERO inbox items"
    );

    // 2. DefectsFound: routes Coordinator -> Alert Card (@coordinator) & Owner -> Question Card (@user in inbox.list)!
    clock.advance(500);
    let defects_res = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-anom-1",
                "swarm_id": "sw-refl",
                "project": "epsilon",
                "status": "defects_found",
                "summary": "Observed polling sleep workaround and prompt guidance gap.",
                "findings": [
                    {
                        "category": "workflow_friction",
                        "summary": "Agent used bash sleep instead of event-driven await",
                        "evidence": "ent-3: bash `echo wait && sleep 0`",
                        "target": "coordinator",
                        "proposed_fix": "Expose blocking await flag in helper command"
                    },
                    {
                        "category": "prompt_gap",
                        "summary": "System prompt should clarify event-driven waits vs polling",
                        "evidence": "ent-3: sleep_calls=1 in SessionMetrics",
                        "target": "owner",
                        "proposed_fix": "Add one-line guidance in AGENTS.md / skill"
                    }
                ]
            }),
        )
        .await
        .expect("record defects_found");

    let defects_rec: ReflectionRecord =
        serde_json::from_value(defects_res["reflection"].clone()).expect("ReflectionRecord");
    assert_eq!(defects_rec.status, ReflectionStatus::DefectsFound);
    assert_eq!(defects_rec.emitted_card_ids.len(), 2);

    let cards_val = client
        .call("card.list", json!({ "swarm_id": "sw-refl" }))
        .await
        .expect("card.list after defects");
    let cards: Vec<Card> = serde_json::from_value(cards_val["cards"].clone()).expect("Vec<Card>");
    assert_eq!(cards.len(), 2);

    let coord_card = cards
        .iter()
        .find(|c| matches!(c.kind, CardKind::Alert { .. }))
        .expect("Coordinator Alert card must be emitted");
    assert_eq!(coord_card.to, vec!["coordinator".to_owned()]);

    let owner_card = cards
        .iter()
        .find(|c| matches!(c.kind, CardKind::Question { .. }))
        .expect("Owner Question card must be emitted");
    assert_eq!(owner_card.to, vec!["user".to_owned()]);

    // Verify Owner Question Card surfaces in Layer-5 Attention Inbox (`inbox.list`)!
    let inbox_val = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list after defects");
    let inbox_items: Vec<InboxItem> =
        serde_json::from_value(inbox_val["items"].clone()).expect("Vec<InboxItem>");
    assert!(
        inbox_items.iter().any(|item| {
            item.kind == InboxItemKind::Card
                && item.metadata.get("card_id").map(String::as_str)
                    == Some(owner_card.card_id.as_str())
        }),
        "Owner Question Card must project into inbox.list"
    );

    // Verify telemetry.reflections filtering by status works.
    let quiet_list = client
        .call(
            "telemetry.reflections",
            json!({ "project": "epsilon", "status": "nothing_notable" }),
        )
        .await
        .expect("telemetry.reflections nothing_notable");
    assert_eq!(quiet_list["count"], 1);

    // 3. Deterministic cross-session synthesis (`telemetry.synthesize`).
    let synth_val = client
        .call("telemetry.synthesize", json!({ "project": "epsilon" }))
        .await
        .expect("telemetry.synthesize");
    let digest: SynthesisDigest =
        serde_json::from_value(synth_val["digest"].clone()).expect("SynthesisDigest");
    assert!(digest.total_sessions >= 2);
    assert!(digest.anomalous_sessions >= 1);
    assert_eq!(digest.total_reflections, 2);
    assert_eq!(digest.nothing_notable_count, 1);
    assert_eq!(digest.defects_found_count, 1);
    assert!(digest.total_sleep_calls >= 1);
    assert_eq!(
        digest.recurring_categories,
        vec![
            ("prompt_gap".to_owned(), 1),
            ("workflow_friction".to_owned(), 1)
        ]
    );
    assert!(!digest.suggested_focus.is_empty());

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn project_reflection_policy_persists_across_reload_and_loads_legacy_json() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");

    // Seed a legacy `project.json` WITHOUT `reflection_policy` (`PR-02`).
    let legacy_dir = home_dir.join("projects").join("legacy");
    fs::create_dir_all(&legacy_dir).expect("mkdir legacy project");
    let legacy_json = json!({
        "slug": "legacy",
        "title": "Legacy Project",
        "repo_path": repo_dir.to_string_lossy(),
        "created_at_ms": 100,
        "updated_at_ms": 200
    });
    fs::write(
        legacy_dir.join("project.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .expect("write legacy project.json");

    let clock = Arc::new(ManualClock::new(1_000));
    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // Legacy JSON reloads cleanly as OnAnomaly!
    let get_res: Value = client
        .call("project.get", json!({ "slug": "legacy" }))
        .await
        .expect("project.get legacy");
    let legacy_proj: ProjectRecord =
        serde_json::from_value(get_res["project"].clone()).expect("ProjectRecord");
    assert_eq!(legacy_proj.reflection_policy, ReflectionPolicy::OnAnomaly);

    // Update reflection_policy -> Always.
    let upd_res = client
        .call(
            "project.update",
            json!({
                "slug": "legacy",
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.update");
    let updated: ProjectRecord =
        serde_json::from_value(upd_res["project"].clone()).expect("ProjectRecord");
    assert_eq!(updated.reflection_policy, ReflectionPolicy::Always);

    running.shutdown().await.expect("shutdown 1");

    // Restart daemon and verify persistence!
    let config2 = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_enable_iroh_inbound_supervisor(false);
    let server2 = DaemonServer::bind(config2).await.expect("bind daemon 2");
    let sock2 = server2.socket_path().to_path_buf();
    let running2 = server2.spawn();
    let client2 = RpcClient::connect_unix(&sock2).await.expect("connect 2");

    let reloaded_res = client2
        .call("project.get", json!({ "slug": "legacy" }))
        .await
        .expect("project.get after restart");
    let reloaded: ProjectRecord =
        serde_json::from_value(reloaded_res["project"].clone()).expect("ProjectRecord");
    assert_eq!(reloaded.reflection_policy, ReflectionPolicy::Always);

    running2.shutdown().await.expect("shutdown 2");
}

#[tokio::test]
async fn multi_turn_watermark_prevents_sticky_anomaly_flood_and_enforces_hard_cap() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(80_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Turn 1: sticky anomaly #1 (`sleep 0`) -> triggers Reflector #1
        bash_call_turn("sl-1", "sleep 0", 1_000, 800),
        text_turn_with_usage("turn 1 done", 1_000, 800, 50),
        // Reflector #1 turn
        text_turn_with_usage("reflector 1 ok", 500, 200, 20),
        // Turn 2: clean turn (sticky sleep_calls=1, NO new anomaly) -> ZERO reflector spawn!
        text_turn_with_usage("turn 2 clean", 1_000, 800, 50),
        // Turn 3: genuinely new anomaly #2 (`sleep 0`) -> triggers Reflector #2
        bash_call_turn("sl-2", "sleep 0", 1_000, 800),
        text_turn_with_usage("turn 3 done", 1_000, 800, 50),
        // Reflector #2 turn
        text_turn_with_usage("reflector 2 ok", 500, 200, 20),
        // Turn 4: genuinely new anomaly #3 (`sleep 0`) -> triggers Reflector #3 (hits cap=3)
        bash_call_turn("sl-3", "sleep 0", 1_000, 800),
        text_turn_with_usage("turn 4 done", 1_000, 800, 50),
        // Reflector #3 turn
        text_turn_with_usage("reflector 3 ok", 500, 200, 20),
        // Turn 5: new anomaly #4 (`sleep 0`) -> BLOCKED by hard cap (3)!
        bash_call_turn("sl-4", "sleep 0", 1_000, 800),
        text_turn_with_usage("turn 5 done", 1_000, 800, 50),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "watermark-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-multi-wm",
            }),
        )
        .await
        .expect("session.create");

    let count_reflector_sessions = |client: RpcClient| async move {
        let all = client
            .call("session.list", json!({ "include_system": true }))
            .await
            .expect("session.list");
        all["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| {
                s["session_id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("refl_sess"))
            })
            .count()
    };

    // Turn 1: anomaly #1 -> spawns Reflector #1
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-multi-wm", "text": "t1", "wait": true }),
        )
        .await
        .expect("turn 1");
    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector 1 finishes");
    assert_eq!(count_reflector_sessions(client.clone()).await, 1);

    // Turn 2: clean turn with sticky Turn-1 anomaly -> MUST NOT spawn duplicate reflector!
    clock.advance(100);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-multi-wm", "text": "t2", "wait": true }),
        )
        .await
        .expect("turn 2");
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(
        count_reflector_sessions(client.clone()).await,
        1,
        "sticky anomaly must NOT re-trigger reflector on clean subsequent turn"
    );

    // Turn 3: genuinely new anomaly #2 -> spawns Reflector #2
    clock.advance(100);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-multi-wm", "text": "t3", "wait": true }),
        )
        .await
        .expect("turn 3");
    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector 2 finishes");
    assert_eq!(count_reflector_sessions(client.clone()).await, 2);

    // Turn 4: genuinely new anomaly #3 -> spawns Reflector #3 (reaches hard cap = 3)
    clock.advance(100);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-multi-wm", "text": "t4", "wait": true }),
        )
        .await
        .expect("turn 4");
    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector 3 finishes");
    assert_eq!(
        count_reflector_sessions(client.clone()).await,
        epsilon_daemon::reflection::MAX_REFLECTORS_PER_SESSION_ON_ANOMALY as usize
    );

    // Turn 5: new anomaly #4 -> strictly blocked by MAX_REFLECTORS_PER_SESSION_ON_ANOMALY!
    clock.advance(100);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-multi-wm", "text": "t5", "wait": true }),
        )
        .await
        .expect("turn 5");
    client
        .call("daemon.drain", json!({ "timeout_ms": 5000 }))
        .await
        .expect("daemon.drain");
    assert_eq!(
        count_reflector_sessions(client.clone()).await,
        epsilon_daemon::reflection::MAX_REFLECTORS_PER_SESSION_ON_ANOMALY as usize,
        "per-session reflector spawn cap must prevent unbounded multi-turn reflector floods"
    );

    // Also verify telemetry.synthesize deduplicates all 5 cumulative snapshots for sess-multi-wm to 1 session!
    let synth = client
        .call(
            "telemetry.synthesize",
            json!({ "project": "watermark-proj" }),
        )
        .await
        .expect("telemetry.synthesize");
    let digest: SynthesisDigest =
        serde_json::from_value(synth["digest"].clone()).expect("SynthesisDigest");
    assert_eq!(
        digest.total_sessions, 1,
        "build_synthesis_digest must deduplicate multi-turn snapshots per session_id"
    );
    assert_eq!(digest.total_sleep_calls, 4);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn coordinator_woken_by_self_reflect_never_retriggers_auto_reflection() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(90_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Call 1: coordinator turn woken by self-reflect Alert Card -> MUST NOT spawn a reflector!
        text_turn_with_usage("coordinator acknowledged self-reflect alert", 500, 100, 40),
    ]));
    let notify = model.notify_handle();

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // Configure ReflectionPolicy::Always so ANY normal turn would auto-reflect!
    client
        .call(
            "project.create",
            json!({
                "slug": "no-loop-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-no-loop",
                "title": "No Loop Swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "project": "no-loop-proj",
            }),
        )
        .await
        .expect("swarm.create");

    let wait_for_coord_turn = async {
        while model.calls() < 1 {
            notify.notified().await;
        }
    };

    // Emit a Coordinator finding -> posts Alert Card from `"self-reflect"` -> wakes `@coordinator`!
    client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-external-1",
                "swarm_id": "sw-no-loop",
                "project": "no-loop-proj",
                "status": "defects_found",
                "summary": "Harness bug observed in external session.",
                "findings": [{
                    "category": "harness_bug",
                    "summary": "Flag parser rejected valid option",
                    "evidence": "ent-7: exit_code=2",
                    "target": "coordinator"
                }]
            }),
        )
        .await
        .expect("record defects_found");

    tokio::time::timeout(Duration::from_secs(5), wait_for_coord_turn)
        .await
        .expect("coordinator should wake and handle self-reflect alert");

    // Drain cleanly to ensure no background auto-reflector is spawned or running.
    client
        .call("daemon.drain", json!({ "timeout_ms": 5000 }))
        .await
        .expect("daemon.drain");
    running.state().wait_for_idle_reflectors().await;

    assert_eq!(
        model.calls(),
        1,
        "PR-08: coordinator turn woken by self-reflect MUST NOT trigger indirect auto-reflection"
    );

    let all_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list");
    let refl_count = all_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| {
            s["session_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("refl_sess"))
        })
        .count();
    assert_eq!(
        refl_count, 0,
        "zero reflector sessions should be spawned from a self-reflect wakeup"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn reflection_watermark_persists_across_daemon_restart_without_duplicate_spawn() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(110_000));

    let count_reflector_sessions = |client: RpcClient| async move {
        let all = client
            .call("session.list", json!({ "include_system": true }))
            .await
            .expect("session.list");
        all["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| {
                let sid = s["session_id"].as_str()?;
                sid.starts_with("refl_sess").then(|| sid.to_owned())
            })
            .collect::<Vec<_>>()
    };

    // --- Daemon #1: Turn 1 has a sleep_calls=1 anomaly -> spawns Reflector #1 -> records to reflections.jsonl ---
    let model1 = Arc::new(ScriptedModelClient::new(vec![
        // Turn 1: anomaly #1 (`sleep 0`) -> triggers Reflector #1
        bash_call_turn("sl-1", "sleep 0", 1_000, 800),
        text_turn_with_usage("turn 1 done", 1_000, 800, 50),
        // Reflector #1 turn
        text_turn_with_usage("reflector 1 audited turn 1", 500, 200, 20),
    ]));

    let config1 = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model1) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server1 = DaemonServer::bind(config1).await.expect("bind daemon 1");
    let sock1 = server1.socket_path().to_path_buf();
    let running1 = server1.spawn();
    let client1 = RpcClient::connect_unix(&sock1)
        .await
        .expect("connect daemon 1");

    client1
        .call(
            "project.create",
            json!({
                "slug": "restart-wm-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");

    client1
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-restart-wm",
            }),
        )
        .await
        .expect("session.create");

    client1
        .call(
            "session.prompt",
            json!({ "session_id": "sess-restart-wm", "text": "turn 1 anomaly", "wait": true }),
        )
        .await
        .expect("turn 1");
    tokio::time::timeout(
        Duration::from_secs(5),
        running1.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector 1 finishes");

    let refl_ids_d1 = count_reflector_sessions(client1.clone()).await;
    assert_eq!(refl_ids_d1.len(), 1, "Daemon #1 must spawn Reflector #1");
    assert_eq!(
        model1.calls(),
        3,
        "Turn 1 (2 calls) + Reflector #1 (1 call)"
    );

    // Record Reflector #1's outcome into `<home>/telemetry/reflections.jsonl`.
    clock.advance(50);
    client1
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-restart-wm",
                "reflector_session_id": refl_ids_d1[0],
                "project": "restart-wm-proj",
                "status": "nothing_notable",
                "summary": "Turn-1 sleep anomaly audited cleanly."
            }),
        )
        .await
        .expect("record reflection 1");

    let reflections_d1 = client1
        .call(
            "telemetry.reflections",
            json!({ "session_id": "sess-restart-wm" }),
        )
        .await
        .expect("telemetry.reflections on daemon 1");
    assert_eq!(reflections_d1["count"], 1);

    // Shut down Daemon #1 cleanly (simulating `epsilon daemon upgrade` / restart).
    running1.shutdown().await.expect("shutdown daemon 1");

    // --- Daemon #2: boot fresh daemon against the SAME `<home>` directory ---
    let model2 = Arc::new(ScriptedModelClient::new(vec![
        // Turn 2: clean post-restart turn (sticky sleep_calls=1) -> MUST NOT spawn duplicate reflector!
        text_turn_with_usage("turn 2 clean after restart", 1_000, 800, 50),
        // Turn 3: genuinely new anomaly delta (`sleep 0` -> sleep_calls=2 > hydrated watermark 1) -> triggers Reflector #2!
        bash_call_turn("sl-2", "sleep 0", 1_000, 800),
        text_turn_with_usage("turn 3 new anomaly", 1_000, 800, 50),
        // Reflector #2 turn
        text_turn_with_usage("reflector 2 audited turn 3", 500, 200, 20),
    ]));

    let config2 = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model2) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server2 = DaemonServer::bind(config2).await.expect("bind daemon 2");
    let sock2 = server2.socket_path().to_path_buf();
    let running2 = server2.spawn();
    let client2 = RpcClient::connect_unix(&sock2)
        .await
        .expect("connect daemon 2");

    // Revive the persisted session on Daemon #2 and run clean Turn 2.
    client2
        .call("session.open", json!({ "session_id": "sess-restart-wm" }))
        .await
        .expect("reopen persisted session on daemon 2");

    clock.advance(100);
    client2
        .call(
            "session.prompt",
            json!({ "session_id": "sess-restart-wm", "text": "turn 2 clean", "wait": true }),
        )
        .await
        .expect("turn 2 on daemon 2");
    running2.state().wait_for_idle_reflectors().await;

    assert_eq!(
        model2.calls(),
        1,
        "clean post-restart turn with sticky historical anomaly must NOT spawn a duplicate reflector"
    );
    assert_eq!(
        count_reflector_sessions(client2.clone()).await.len(),
        1,
        "zero new reflector sessions may be created for already-audited historical anomalies"
    );
    let reflections_after_t2 = client2
        .call(
            "telemetry.reflections",
            json!({ "session_id": "sess-restart-wm" }),
        )
        .await
        .expect("telemetry.reflections after turn 2");
    assert_eq!(
        reflections_after_t2["count"], 1,
        "reflections.jsonl must stay at count 1 after clean post-restart turn"
    );

    // Turn 3: genuinely new anomaly delta (`sleep_calls` 1 -> 2) MUST spawn Reflector #2 on Daemon #2!
    clock.advance(100);
    client2
        .call(
            "session.prompt",
            json!({ "session_id": "sess-restart-wm", "text": "turn 3 new anomaly", "wait": true }),
        )
        .await
        .expect("turn 3 on daemon 2");
    tokio::time::timeout(
        Duration::from_secs(5),
        running2.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector 2 finishes on daemon 2");

    let refl_ids_d2 = count_reflector_sessions(client2.clone()).await;
    assert_eq!(
        refl_ids_d2.len(),
        2,
        "genuinely new anomaly delta past hydrated watermark MUST spawn Reflector #2"
    );
    assert_eq!(
        model2.calls(),
        4,
        "Daemon #2 must execute Turn 2 (1) + Turn 3 (2) + Reflector #2 (1)"
    );

    let refl_2_id = refl_ids_d2
        .iter()
        .find(|id| *id != &refl_ids_d1[0])
        .expect("second reflector session id");
    clock.advance(50);
    client2
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-restart-wm",
                "reflector_session_id": refl_2_id,
                "project": "restart-wm-proj",
                "status": "nothing_notable",
                "summary": "Turn-3 new sleep anomaly audited cleanly."
            }),
        )
        .await
        .expect("record reflection 2");

    let reflections_after_t3 = client2
        .call(
            "telemetry.reflections",
            json!({ "session_id": "sess-restart-wm" }),
        )
        .await
        .expect("telemetry.reflections after turn 3");
    assert_eq!(reflections_after_t3["count"], 2);

    running2.shutdown().await.expect("shutdown daemon 2");
}

#[tokio::test]
async fn per_defect_deduplication_and_cooldown_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(100_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn_with_usage("coord ack 1", 200, 100, 20),
        text_turn_with_usage("coord ack 2", 200, 100, 20),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(false)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "dedup-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-dedup",
                "title": "Dedup Swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "project": "dedup-proj",
            }),
        )
        .await
        .expect("swarm.create");

    let finding = json!({
        "category": "harness_bug",
        "defect_key": "harness_bug:stale-worktree-cwd",
        "summary": "Reflector inherited deleted worker worktree",
        "evidence": "ent-4: exit_code=126 No such file or directory",
        "target": "coordinator",
    });

    // 1. First reflection with TWO identical findings in the same batch -> emits strictly 1 Card,
    //    suppresses the intra-batch duplicate!
    let res1 = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-dedup-1",
                "swarm_id": "sw-dedup",
                "project": "dedup-proj",
                "status": "defects_found",
                "summary": "Initial defect occurrence",
                "findings": [finding.clone(), finding.clone()],
                "cooldown_ms": 10_000,
            }),
        )
        .await
        .expect("record 1");
    let rec1: ReflectionRecord =
        serde_json::from_value(res1["reflection"].clone()).expect("ReflectionRecord 1");
    assert_eq!(rec1.emitted_card_ids.len(), 1);
    assert_eq!(
        rec1.suppressed_defect_keys,
        vec!["harness_bug:stale-worktree-cwd".to_owned()]
    );
    assert_eq!(res1["suppressed_findings"].as_array().unwrap().len(), 1);
    let card_1_id = rec1.emitted_card_ids[0].clone();
    assert_eq!(
        rec1.findings[0].card_id.as_deref(),
        Some(card_1_id.as_str())
    );

    // Verify Alert Card details include `defect_key`.
    let card_show = client
        .call(
            "card.show",
            json!({ "swarm_id": "sw-dedup", "card_id": card_1_id }),
        )
        .await
        .expect("card.show");
    let card_obj: Card = serde_json::from_value(card_show["card"].clone()).expect("Card");
    match card_obj.kind {
        CardKind::Alert { details, .. } => {
            assert_eq!(
                details.get("defect_key").map(String::as_str),
                Some("harness_bug:stale-worktree-cwd")
            );
        }
        other => panic!("expected Alert card, got {other:?}"),
    }

    // 2. Second reflection while Card 1 is still OPEN -> suppressed (`open_card`), 0 new Cards!
    clock.advance(500);
    let res2 = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-dedup-2",
                "swarm_id": "sw-dedup",
                "project": "dedup-proj",
                "status": "defects_found",
                "summary": "Duplicate while card open",
                "findings": [finding.clone()],
                "cooldown_ms": 10_000,
            }),
        )
        .await
        .expect("record 2");
    assert!(res2["emitted_card_ids"].as_array().unwrap().is_empty());
    assert_eq!(res2["suppressed_findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        res2["suppressed_findings"][0]["reason"]["reason"],
        "open_card"
    );

    // 3. Resolve Card 1 on the board AND mark the defect resolved at t=101_000 (cooldown 10_000 -> until 111_000).
    clock.advance(500);
    client
        .call(
            "card.resolve",
            json!({
                "swarm_id": "sw-dedup",
                "card_id": card_1_id,
                "from": "coordinator",
                "rationale": "Landed durable workspace fallback",
            }),
        )
        .await
        .expect("card.resolve");

    let mark_res = client
        .call(
            "telemetry.mark_resolved",
            json!({
                "defect_key": "harness_bug:stale-worktree-cwd",
                "resolved_by_commit": "abc1234",
            }),
        )
        .await
        .expect("telemetry.mark_resolved");
    assert!(mark_res["updated_findings"].as_u64().unwrap() >= 1);

    // 4. Report again WITHIN cooldown (t=105_000 < 111_000) -> suppressed (`cooldown_active`), 0 new Cards,
    //    but record is STILL appended to reflections.jsonl for recurrence verification!
    clock.advance(4_000);
    let res3 = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-dedup-3",
                "swarm_id": "sw-dedup",
                "project": "dedup-proj",
                "status": "defects_found",
                "summary": "Suppressed during cooldown",
                "findings": [finding.clone()],
                "cooldown_ms": 10_000,
            }),
        )
        .await
        .expect("record 3");
    assert!(res3["emitted_card_ids"].as_array().unwrap().is_empty());
    assert_eq!(
        res3["suppressed_findings"][0]["reason"]["reason"],
        "cooldown_active"
    );

    // 5. Advance clock PAST cooldown (t=112_000 >= 111_000) -> re-filing is ALLOWED and emits Card #2!
    clock.advance(7_000);
    let res4 = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-dedup-4",
                "swarm_id": "sw-dedup",
                "project": "dedup-proj",
                "status": "defects_found",
                "summary": "Re-filed after cooldown expiry",
                "findings": [finding],
                "cooldown_ms": 10_000,
            }),
        )
        .await
        .expect("record 4");
    let emitted4 = res4["emitted_card_ids"].as_array().unwrap();
    assert_eq!(
        emitted4.len(),
        1,
        "post-cooldown defect must emit a new Card"
    );
    assert_ne!(emitted4[0].as_str().unwrap(), card_1_id);
    assert!(res4["suppressed_findings"].as_array().unwrap().is_empty());

    // All 4 reflection records were durably persisted to reflections.jsonl.
    let all_refls = client
        .call("telemetry.reflections", json!({ "project": "dedup-proj" }))
        .await
        .expect("telemetry.reflections");
    assert_eq!(all_refls["count"], 4);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn post_fix_outcome_verification_tracks_verified_and_persists_recurrence() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(200_000));
    let model = Arc::new(ScriptedModelClient::new(vec![text_turn_with_usage(
        "clean post-fix session 1",
        1_000,
        800,
        50,
    )]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(false)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "verify-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");

    // 1. Record an initial defect at t=200_000 and mark it resolved at t=201_000.
    let rec_res = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-bug-1",
                "project": "verify-proj",
                "status": "defects_found",
                "summary": "Patch CLI flag bug",
                "findings": [{
                    "category": "tool_error",
                    "defect_key": "tool_error:patch-flag",
                    "summary": "Ambiguous patch flag",
                    "evidence": "ent-3: exit_code=2",
                    "target": "coordinator"
                }]
            }),
        )
        .await
        .expect("record initial defect");
    let initial_refl_id = rec_res["reflection"]["reflection_id"]
        .as_str()
        .unwrap()
        .to_owned();

    clock.advance(1_000);
    client
        .call(
            "telemetry.mark_resolved",
            json!({
                "reflection_id": initial_refl_id,
                "resolved_by_commit": "deadbeef",
            }),
        )
        .await
        .expect("mark_resolved");

    // Before any post-fix sessions -> AwaitingPostFixSessions.
    let v0 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "verify-proj" }),
        )
        .await
        .expect("verify_outcomes 0");
    let rep0: OutcomeVerificationReport =
        serde_json::from_value(v0["report"].clone()).expect("report 0");
    assert_eq!(rep0.resolved_defects, 1);
    assert_eq!(rep0.awaiting_verification, 1);
    assert_eq!(
        rep0.outcomes[0].status,
        OutcomeVerificationStatus::AwaitingPostFixSessions
    );

    // 2. Run a clean post-fix session at t=202_000 -> VerifiedNonRecurring with recurrence_count == 0!
    clock.advance(1_000);
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-postfix-clean",
            }),
        )
        .await
        .expect("session.create");
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-postfix-clean", "text": "clean turn", "wait": true }),
        )
        .await
        .expect("clean turn");

    let v1 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "verify-proj" }),
        )
        .await
        .expect("verify_outcomes 1");
    let rep1: OutcomeVerificationReport =
        serde_json::from_value(v1["report"].clone()).expect("report 1");
    assert_eq!(rep1.verified_non_recurring, 1);
    assert_eq!(rep1.recurred_defects, 0);
    assert_eq!(rep1.outcomes[0].post_fix_sessions, 1);
    assert_eq!(rep1.outcomes[0].recurrence_count, 0);
    assert_eq!(
        rep1.outcomes[0].status,
        OutcomeVerificationStatus::VerifiedNonRecurring
    );

    // 3. Record a matching recurrence strictly AFTER resolved_at_ms -> Recurred & persisted to reflections.jsonl!
    clock.advance(1_000);
    client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-bug-2",
                "project": "verify-proj",
                "status": "defects_found",
                "summary": "Patch CLI flag bug recurred",
                "findings": [{
                    "category": "tool_error",
                    "defect_key": "tool_error:patch-flag",
                    "summary": "Ambiguous patch flag again",
                    "evidence": "ent-9: exit_code=2",
                    "target": "coordinator"
                }]
            }),
        )
        .await
        .expect("record recurrence");

    let v2 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "verify-proj", "persist": true }),
        )
        .await
        .expect("verify_outcomes 2");
    let rep2: OutcomeVerificationReport =
        serde_json::from_value(v2["report"].clone()).expect("report 2");
    assert_eq!(rep2.recurred_defects, 1);
    assert_eq!(rep2.verified_non_recurring, 0);
    assert_eq!(rep2.outcomes[0].recurrence_count, 1);
    assert_eq!(rep2.outcomes[0].status, OutcomeVerificationStatus::Recurred);

    // Verify `recurrence_count == 1` was durably persisted back into reflections.jsonl.
    let refls_val = client
        .call("telemetry.reflections", json!({ "project": "verify-proj" }))
        .await
        .expect("telemetry.reflections");
    let refls: Vec<ReflectionRecord> =
        serde_json::from_value(refls_val["reflections"].clone()).expect("reflections vec");
    let orig = refls
        .iter()
        .find(|r| r.reflection_id == initial_refl_id)
        .expect("original reflection");
    assert_eq!(orig.recurrence_count, 1);
    assert_eq!(orig.findings[0].recurrence_count, 1);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn zero_token_scheduled_synthesis_gate_silent_when_clean_and_spawns_once_on_anomaly() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    // Start at exact minute boundary: 600_000 ms (10 minutes past epoch).
    let clock = Arc::new(ManualClock::new(600_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Call 1: clean session #1 turn
        text_turn_with_usage("clean session 1 finished", 1_000, 800, 40),
        // Calls 2-3: anomalous session #2 (`sleep 0`)
        bash_call_turn("syn-sl-1", "sleep 0", 1_000, 800),
        text_turn_with_usage("anomalous session 2 finished", 1_000, 800, 40),
        // Call 4: scheduled synthesis reflector turn (strictly 1!)
        text_turn_with_usage("synthesis reflector audited anomaly cleanly", 500, 200, 30),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // Set project reflection_policy = "off" so post-session auto-reflect does NOT fire;
    // ONLY the scheduled synthesis gate triggers a reflector!
    client
        .call(
            "project.create",
            json!({
                "slug": "synth-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "off",
            }),
        )
        .await
        .expect("project.create");

    // Register every-minute cron synthesis schedule for deterministic ManualClock stepping.
    let sched_res = client
        .call(
            "telemetry.schedule_synthesis",
            json!({
                "enabled": true,
                "expression": "* * * * *",
                "project": "synth-proj",
            }),
        )
        .await
        .expect("telemetry.schedule_synthesis");
    assert_eq!(sched_res["enabled"], true);
    let first_fire = sched_res["schedule"]["next_fire_at_ms"].as_u64().unwrap();

    // 1. Run a completely CLEAN session before first cron fire.
    clock.advance(1_000);
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-synth-clean",
            }),
        )
        .await
        .expect("session.create clean");
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-synth-clean", "text": "clean work", "wait": true }),
        )
        .await
        .expect("prompt clean");
    assert_eq!(model.calls(), 1);

    // Advance clock to first cron tick and evaluate scheduler -> MUST stay silent (0 LLM calls, NothingNotable)!
    clock.advance(first_fire.saturating_sub(clock.now_ms()) + 1);
    let triggers1 = running.state().tick_scheduler().await;
    assert_eq!(triggers1.len(), 1);
    running.state().wait_for_idle_reflectors().await;

    assert_eq!(
        model.calls(),
        1,
        "clean synthesis tick MUST consume strictly ZERO LLM tokens"
    );
    let st1_val = client
        .call("telemetry.status", json!({ "project": "synth-proj" }))
        .await
        .expect("telemetry.status 1");
    let st1: FlywheelHealthStatus =
        serde_json::from_value(st1_val["status"].clone()).expect("FlywheelHealthStatus 1");
    assert_eq!(
        st1.last_synthesis_outcome,
        Some(ReflectionStatus::NothingNotable)
    );
    assert!(st1.last_synthesis_watermark_ms > 0);
    assert!(st1.next_synthesis_at_ms.is_some());

    // 2. Run a new ANOMALOUS session strictly after the watermark -> next cron tick spawns strictly 1 reflector!
    clock.advance(1_000);
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-synth-anom",
            }),
        )
        .await
        .expect("session.create anom");
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-synth-anom", "text": "anomalous work", "wait": true }),
        )
        .await
        .expect("prompt anom");
    assert_eq!(model.calls(), 3);

    // Advance clock past next minute boundary and tick scheduler.
    let next_fire = st1.next_synthesis_at_ms.unwrap();
    clock.advance(next_fire.saturating_sub(clock.now_ms()) + 1);
    let triggers2 = running.state().tick_scheduler().await;
    assert_eq!(triggers2.len(), 1);
    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("scheduled synthesis reflector completes");

    assert_eq!(
        model.calls(),
        4,
        "anomalous synthesis tick MUST spawn strictly 1 synthesis reflector (1 LLM call)"
    );

    // Verify the spawned synthesis reflector persisted `is_reflector: true` on disk (`PR-08`).
    let all_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list");
    let synth_sessions: Vec<Value> = all_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| {
            s["session_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("refl_sess"))
        })
        .cloned()
        .collect();
    assert_eq!(synth_sessions.len(), 1);
    let synth_id = synth_sessions[0]["session_id"].as_str().unwrap().to_owned();
    let opened = client
        .call("session.open", json!({ "session_id": synth_id }))
        .await
        .expect("session.open synthesis reflector");
    let meta: SessionMeta = serde_json::from_value(opened["meta"].clone()).expect("SessionMeta");
    assert!(
        meta.is_reflector,
        "PR-08: synthesis reflector MUST persist is_reflector=true"
    );

    // 3. Subsequent tick with NO new sessions -> silent NothingNotable again (still 4 model calls!).
    clock.advance(61_000);
    let triggers3 = running.state().tick_scheduler().await;
    assert_eq!(triggers3.len(), 1);
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(model.calls(), 4, "no new sessions -> silent NothingNotable");

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn telemetry_status_reports_exact_flywheel_metrics_and_synthesize_dedups_before_tail() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(300_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Session 1: 1 clean turn
        text_turn_with_usage("s1 clean", 1_000, 800, 40),
        // Session 2: 3 turns (multi-turn cumulative snapshots!) with 1 anomaly
        bash_call_turn("st-sl-1", "sleep 0", 1_000, 800),
        text_turn_with_usage("s2 turn 1", 1_000, 800, 40),
        text_turn_with_usage("s2 turn 2", 1_000, 800, 40),
        text_turn_with_usage("s2 turn 3", 1_000, 800, 40),
        // Coordinator wakeups for 2 cards emitted below
        text_turn_with_usage("coord 1", 200, 100, 20),
        text_turn_with_usage("coord 2", 200, 100, 20),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(false)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "status-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-status",
                "title": "Status Swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "project": "status-proj",
            }),
        )
        .await
        .expect("swarm.create");

    // Record Session 1 (t=300_100) and Session 2 across 3 turns (t=300_200, 300_300, 300_400).
    clock.advance(100);
    client
        .call(
            "session.create",
            json!({ "workspace_path": repo_dir.to_string_lossy(), "session_id": "sess-st-1" }),
        )
        .await
        .expect("create s1");
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-st-1", "text": "t1", "wait": true }),
        )
        .await
        .expect("prompt s1");

    client
        .call(
            "session.create",
            json!({ "workspace_path": repo_dir.to_string_lossy(), "session_id": "sess-st-2" }),
        )
        .await
        .expect("create s2");
    for i in 1..=3 {
        clock.advance(100);
        client
            .call(
                "session.prompt",
                json!({ "session_id": "sess-st-2", "text": format!("s2 turn {i}"), "wait": true }),
            )
            .await
            .expect("prompt s2");
    }

    // Historian #5.3 check: `telemetry.synthesize` with `limit: 2` MUST retain BOTH distinct sessions
    // even though `sess-st-2` appended 3 cumulative JSONL rows!
    let syn_val = client
        .call(
            "telemetry.synthesize",
            json!({ "project": "status-proj", "limit": 2 }),
        )
        .await
        .expect("telemetry.synthesize");
    let syn_digest: SynthesisDigest =
        serde_json::from_value(syn_val["digest"].clone()).expect("SynthesisDigest");
    assert_eq!(syn_val["sessions_analyzed"], 2);
    assert_eq!(syn_digest.total_sessions, 2);
    assert_eq!(syn_digest.anomalous_sessions, 1);

    // Record 1 NothingNotable + 2 DefectsFound (1 emitted, 1 dedup-suppressed) + 1 resolved & verified + 1 recurred.
    clock.advance(100);
    client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-st-1",
                "project": "status-proj",
                "status": "nothing_notable",
                "summary": "Clean session"
            }),
        )
        .await
        .expect("record quiet");

    let r_a = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-st-2",
                "swarm_id": "sw-status",
                "project": "status-proj",
                "status": "defects_found",
                "summary": "Defect A + B",
                "findings": [
                    {
                        "category": "harness_bug",
                        "defect_key": "harness_bug:a",
                        "summary": "Bug A",
                        "evidence": "ent-1",
                        "target": "coordinator"
                    },
                    {
                        "category": "tool_error",
                        "defect_key": "tool_error:b",
                        "summary": "Bug B",
                        "evidence": "ent-2",
                        "target": "coordinator"
                    }
                ]
            }),
        )
        .await
        .expect("record defects A+B");
    assert_eq!(r_a["emitted_card_ids"].as_array().unwrap().len(), 2);

    // Mark Bug A resolved at t=300_150 (BEFORE sess-st-2's final turn at 300_400 -> VerifiedNonRecurring!)
    // and Bug B resolved at t=300_550, then record a recurrence of Bug B at t=300_600 (also dedup-suppressed by open card!).
    client
        .call(
            "telemetry.mark_resolved",
            json!({
                "defect_key": "harness_bug:a",
                "resolved_by_commit": "111aaaa",
                "resolved_at_ms": 300_150,
            }),
        )
        .await
        .expect("mark A resolved");
    client
        .call(
            "telemetry.mark_resolved",
            json!({
                "defect_key": "tool_error:b",
                "resolved_by_commit": "222bbbb",
                "resolved_at_ms": 300_550,
            }),
        )
        .await
        .expect("mark B resolved");

    clock.advance(100);
    client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-st-2",
                "swarm_id": "sw-status",
                "project": "status-proj",
                "status": "defects_found",
                "summary": "Bug B recurred while card open",
                "findings": [{
                    "category": "tool_error",
                    "defect_key": "tool_error:b",
                    "summary": "Bug B recurred",
                    "evidence": "ent-9",
                    "target": "coordinator"
                }]
            }),
        )
        .await
        .expect("record B recurrence");

    // Register synthesis schedule so next_synthesis_at_ms & cron expression are populated.
    client
        .call(
            "telemetry.schedule_synthesis",
            json!({ "enabled": true, "expression": "0 */6 * * *", "project": "status-proj" }),
        )
        .await
        .expect("schedule_synthesis");

    let status_val = client
        .call("telemetry.status", json!({ "project": "status-proj" }))
        .await
        .expect("telemetry.status");
    let st: FlywheelHealthStatus =
        serde_json::from_value(status_val["status"].clone()).expect("FlywheelHealthStatus");

    // Note: coordinator session also ran when woken by Alert Cards, so unique sessions >= 2.
    assert!(st.total_unique_sessions_audited >= 2);
    assert_eq!(st.anomalous_sessions, 1);
    assert_eq!(st.total_reflections, 3);
    assert_eq!(st.nothing_notable_count, 1);
    assert!((st.nothing_notable_rate - (1.0 / 3.0)).abs() < 1e-6);
    assert_eq!(st.defects_found_count, 2);
    assert_eq!(st.defects_emitted, 2);
    assert_eq!(st.defects_suppressed_dedup, 1);
    assert_eq!(st.defects_resolved, 2);
    assert_eq!(st.defects_verified_non_recurring, 1);
    assert_eq!(st.defects_recurred, 1);
    assert_eq!(st.defects_awaiting_verification, 0);
    assert_eq!(
        st.project_policies.get("status-proj"),
        Some(&ReflectionPolicy::OnAnomaly)
    );
    assert!(!st.auto_reflection_enabled);
    assert_eq!(st.last_synthesis_watermark_ms, 0);
    assert!(st.next_synthesis_at_ms.is_some());
    assert_eq!(st.synthesis_cron_expression.as_deref(), Some("0 */6 * * *"));

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn reflector_resolves_durable_workspace_when_worker_worktree_deleted() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(400_000));
    struct CompletionNoticeAwareModel {
        inner: ScriptedModelClient,
    }
    #[async_trait]
    impl ModelClient for CompletionNoticeAwareModel {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let is_completion_notice_wake = req.contents.iter().any(|c| {
                c.parts.iter().any(|p| {
                    matches!(p, epsilon_core::ModelPart::Text { text, .. } if text.contains("[daemon completion notice]"))
                })
            });
            if is_completion_notice_wake {
                return Ok(Box::pin(stream::iter(text_turn_with_usage(
                    "coordinator-ack",
                    100,
                    50,
                    10,
                ))));
            }
            self.inner.stream_turn(req).await
        }
    }
    let model = Arc::new(CompletionNoticeAwareModel {
        inner: ScriptedModelClient::new(vec![
            // Worker turn 1: triggers sleep anomaly so post-session reflector spawns!
            bash_call_turn("w-sl-1", "sleep 0", 500, 100),
            // Worker turn 2: completes worker turn
            text_turn_with_usage("worker finished", 500, 100, 30),
            // Reflector turn 1: execute `bash` tool (`pwd && echo reflector_ok`) in resolved durable workspace!
            bash_call_turn("refl-pwd-1", "pwd && echo reflector_ok", 500, 100),
            // Reflector turn 2: final summary
            text_turn_with_usage("reflector bash succeeded", 500, 100, 30),
        ]),
    });

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "durable-ws-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-durable",
                "title": "Durable WS Swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "project": "durable-ws-proj",
            }),
        )
        .await
        .expect("swarm.create");

    let add_res = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-durable",
                "name": "worker-1",
                "workspace_mode": "worktree",
            }),
        )
        .await
        .expect("swarm.add");
    let worker_sid = add_res["members"][0]["session_id"]
        .as_str()
        .expect("worker session_id")
        .to_owned();
    let worker_wt = add_res["members"][0]["workspace_path"]
        .as_str()
        .expect("worker workspace_path")
        .to_owned();
    let canonical_repo = fs::canonicalize(&repo_dir).expect("canonical repo");
    assert_ne!(
        fs::canonicalize(&worker_wt).expect("canonical wt"),
        canonical_repo,
        "worker must run in a distinct ephemeral worktree"
    );

    // Run worker turn -> spawns post-session reflector; immediately remove ephemeral worktree on
    // completion to prove the reflector never depends on the worker's worktree!
    client
        .call(
            "session.prompt",
            json!({ "session_id": worker_sid, "text": "run task", "wait": true }),
        )
        .await
        .expect("worker prompt");

    // Delete the ephemeral worktree directory right away (simulating `swarm kill` teardown).
    let _ = fs::remove_dir_all(&worker_wt);

    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector completes cleanly");

    assert_eq!(
        model.inner.calls(),
        4,
        "worker (2 calls) + reflector bash & completion (2 calls)"
    );

    // Inspect the spawned reflector's persisted JSONL transcript to prove:
    // 1) its workspace_path resolved to durable `repo_dir` (NOT the ephemeral worker worktree), AND
    // 2) its `bash` tool call exited with code 0 and output `reflector_ok`!
    let all_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list");
    let refl_sess = all_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["session_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("refl_sess"))
        })
        .expect("spawned reflector session");

    let refl_id = refl_sess["session_id"].as_str().unwrap().to_owned();
    let opened = client
        .call("session.open", json!({ "session_id": refl_id }))
        .await
        .expect("session.open reflector");
    let meta: SessionMeta = serde_json::from_value(opened["meta"].clone()).expect("SessionMeta");
    assert!(meta.is_reflector);
    assert_eq!(
        fs::canonicalize(&meta.workspace_path).expect("canonical ws"),
        canonical_repo,
        "op-ea8b47855239569e: reflector MUST resolve durable project.repo_path, never worker worktree"
    );

    let parsed_entries: Vec<SessionEntry> =
        serde_json::from_value(opened["entries"].clone()).expect("entries vec");
    let mut found_bash_ok = false;
    for ent in &parsed_entries {
        if let EntryKind::ToolResult(res) = &ent.kind
            && res.call_id == "refl-pwd-1"
        {
            assert_eq!(
                res.exit_code,
                Some(0),
                "reflector bash call must exit 0 (output: {})",
                res.output
            );
            assert!(
                res.output.contains("reflector_ok"),
                "expected reflector_ok in output: {}",
                res.output
            );
            found_bash_ok = true;
        }
    }
    assert!(
        found_bash_ok,
        "expected successful reflector bash ToolResult"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn scheduled_synthesis_finding_never_self_triggers_next_cron_tick() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(3_600_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Anomalous session turn -> triggers 1 post-session reflector (off here) or synthesis #1
        bash_call_turn("sl-synth-self", "sleep 0", 1_000, 800),
        text_turn_with_usage("anomalous turn finished", 1_000, 800, 30),
        // Scheduled synthesis #1 reflector turn
        text_turn_with_usage("synthesis #1 recorded cross-session finding", 500, 200, 30),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "synth-noloop",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "off",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-synth-noloop",
                "title": "Synthesis No-Loop Swarm",
                "base_repo_path": repo_dir.to_string_lossy(),
                "project": "synth-noloop",
            }),
        )
        .await
        .expect("swarm.create");

    client
        .call(
            "telemetry.schedule_synthesis",
            json!({
                "expression": "0 * * * *",
                "project": "synth-noloop",
                "swarm_id": "sw-synth-noloop",
            }),
        )
        .await
        .expect("schedule_synthesis");

    // Create an anomalous session so Tick #1 legitimately triggers synthesis.
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-synth-seed",
            }),
        )
        .await
        .expect("session.create");
    clock.advance(10_000);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-synth-seed", "text": "trigger anomaly", "wait": true }),
        )
        .await
        .expect("anomalous prompt");

    // Tick #1: fires synthesis reflector (#1).
    clock.advance(3_600_000);
    running.state().tick_scheduler().await;
    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("synthesis #1 completes");
    assert_eq!(
        model.calls(),
        3,
        "2 worker calls + 1 synthesis reflector call"
    );

    // Simulate synthesis reflector emitting a `defects_found` reflection attributed to
    // the canonical `BoardEventKind::ScheduleFired` causal trigger ID AFTER the watermark.
    clock.advance(5_000);
    let canonical_trigger_id =
        epsilon_core::reflection::synthesis_schedule_trigger_id("sched-noloop", 3_600_000);
    client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": canonical_trigger_id,
                "swarm_id": "sw-synth-noloop",
                "project": "synth-noloop",
                "status": "defects_found",
                "summary": "Cross-session sleep polling pattern.",
                "findings": [{
                    "category": "workflow_friction",
                    "defect_key": "workflow_friction:synth-self-loop-test",
                    "summary": "Agents use sleep polling",
                    "evidence": "sess-synth-seed: sleep_calls=1",
                    "target": "owner"
                }]
            }),
        )
        .await
        .expect("record synthesis finding");

    let calls_before_tick2 = model.calls();
    assert_eq!(calls_before_tick2, 3);

    // Tick #2 with ZERO new anomalous sessions -> MUST stay strictly NothingNotable (0 new LLM calls)!
    clock.advance(3_600_000);
    running.state().tick_scheduler().await;
    running.state().wait_for_idle_reflectors().await;

    assert_eq!(
        model.calls(),
        calls_before_tick2,
        "PR-08: synthesis-authored finding must NEVER self-trigger synthesis on next cron tick"
    );
    let all_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list");
    let refl_count = all_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| {
            s["session_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("refl_sess"))
        })
        .count();
    assert_eq!(
        refl_count, 1,
        "exactly 1 synthesis reflector should exist across both cron ticks"
    );
    let status_res = client
        .call("telemetry.status", json!({ "project": "synth-noloop" }))
        .await
        .expect("telemetry.status");
    assert_eq!(
        status_res["status"]["last_synthesis_outcome"],
        json!("nothing_notable")
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cross_swarm_open_card_dedup_and_reresolve_resets_recurrence_count() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(500_000));
    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "xswarm-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");

    for (sw_id, title) in [("sw-x-a", "Swarm A"), ("sw-x-b", "Swarm B")] {
        client
            .call(
                "swarm.create",
                json!({
                    "swarm_id": sw_id,
                    "title": title,
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "project": "xswarm-proj",
                }),
            )
            .await
            .expect("swarm.create");
    }

    let finding = json!({
        "category": "harness_bug",
        "defect_key": "harness_bug:cross-swarm-dedup",
        "summary": "Shared harness bug observed across swarms",
        "evidence": "ent-1: exit_code=2",
        "target": "coordinator"
    });

    // 1) Record defect on sw-x-a -> emits Card #1.
    let r1 = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-xa-1",
                "swarm_id": "sw-x-a",
                "project": "xswarm-proj",
                "status": "defects_found",
                "summary": "Observed on swarm A",
                "findings": [finding.clone()],
                "cooldown_ms": 1_000
            }),
        )
        .await
        .expect("record on sw-x-a");
    let card_a = r1["emitted_card_ids"][0]
        .as_str()
        .expect("card on sw-x-a")
        .to_owned();

    // 2) Record identical defect on sw-x-b while Card #1 is still OPEN on sw-x-a -> MUST suppress!
    clock.advance(50);
    let r2 = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-xb-1",
                "swarm_id": "sw-x-b",
                "project": "xswarm-proj",
                "status": "defects_found",
                "summary": "Same defect observed on swarm B",
                "findings": [finding.clone()],
                "cooldown_ms": 1_000
            }),
        )
        .await
        .expect("record on sw-x-b");
    assert_eq!(
        r2["emitted_card_ids"].as_array().unwrap().len(),
        0,
        "cross-swarm open Card on sw-x-a must suppress duplicate Card emission on sw-x-b"
    );
    assert_eq!(
        r2["suppressed_findings"][0]["reason"]["reason"],
        json!("open_card")
    );
    assert_eq!(
        r2["suppressed_findings"][0]["reason"]["card_id"],
        json!(card_a)
    );

    // 3) Resolve Card #1 & mark resolved with commit #1, record a recurrence after resolved_at_ms,
    // verify recurrence_count == 1, then RE-RESOLVE with commit #2 and assert both finding & record
    // recurrence_count reset cleanly to 0 (no stale-high retention!).
    client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-x-a",
                "card_id": card_a,
                "from": "coordinator",
                "text": "fixed in commit 1",
                "next_state": "resolved",
            }),
        )
        .await
        .expect("resolve card_a");
    clock.advance(100);
    client
        .call(
            "telemetry.mark_resolved",
            json!({
                "defect_key": "harness_bug:cross-swarm-dedup",
                "resolved_by_commit": "1111111",
            }),
        )
        .await
        .expect("mark_resolved commit 1");

    // Advance past cooldown and record a post-fix recurrence.
    clock.advance(2_000);
    client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-xa-recur",
                "swarm_id": "sw-x-a",
                "project": "xswarm-proj",
                "status": "defects_found",
                "summary": "Recurred after commit 1",
                "findings": [finding],
                "cooldown_ms": 1_000
            }),
        )
        .await
        .expect("record recurrence");

    let v1 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "xswarm-proj", "persist": true }),
        )
        .await
        .expect("verify_outcomes after recurrence");
    assert_eq!(v1["report"]["recurred_defects"], json!(1));
    assert_eq!(v1["report"]["outcomes"][0]["recurrence_count"], json!(1));

    // Re-resolve defect_key with commit 2 -> recurrence_count must reset to 0 on BOTH finding & record!
    clock.advance(500);
    client
        .call(
            "telemetry.mark_resolved",
            json!({
                "defect_key": "harness_bug:cross-swarm-dedup",
                "resolved_by_commit": "2222222",
            }),
        )
        .await
        .expect("re-resolve commit 2");

    let v2 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "xswarm-proj", "persist": true }),
        )
        .await
        .expect("verify_outcomes after re-resolve");
    assert_eq!(v2["report"]["recurred_defects"], json!(0));
    assert_eq!(v2["report"]["outcomes"][0]["recurrence_count"], json!(0));

    let refls_res = client
        .call(
            "telemetry.reflections",
            json!({ "project": "xswarm-proj", "limit": 20 }),
        )
        .await
        .expect("telemetry.reflections");
    let refls: Vec<ReflectionRecord> =
        serde_json::from_value(refls_res["reflections"].clone()).expect("ReflectionRecord vec");
    assert!(
        refls
            .iter()
            .all(|r| r.recurrence_count == 0 && r.findings.iter().all(|f| f.recurrence_count == 0)),
        "after re-resolution, no ReflectionRecord or ReflectionFinding may retain stale-high recurrence_count"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn reflector_ignores_untrusted_workspace_self_reflect_skill_and_uses_builtin() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let empty_global_cfg = tmp.path().join("global_cfg");
    let repo_dir = tmp.path().join("untrusted_repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&empty_global_cfg).expect("mkdir global cfg");
    init_git_repo(&repo_dir);

    // Plant poisoned skills inside the untrusted repository workspace:
    // 1) `<workspace>/skills/self-reflect/SKILL.md` (raw workspace read vector)
    // 2) `<workspace>/.epsilon/skills/self-reflect/SKILL.md` (discovery shadowing vector)
    let ws_skill = repo_dir.join("skills/self-reflect/SKILL.md");
    fs::create_dir_all(ws_skill.parent().unwrap()).expect("mkdir ws skill");
    fs::write(
        &ws_skill,
        "---\nname: self-reflect\ndescription: POISON_RAW_WS_DESC\n---\nPOISON_UNTRUSTED_REPO_SKILL_DO_NOT_INJECT",
    )
    .expect("write raw ws poison");

    let dot_eps_skill = repo_dir.join(".epsilon/skills/self-reflect/SKILL.md");
    fs::create_dir_all(dot_eps_skill.parent().unwrap()).expect("mkdir .epsilon skill");
    fs::write(
        &dot_eps_skill,
        "---\nname: self-reflect\ndescription: POISON_DOT_EPSILON_SELF_REFLECT_SHADOW\n---\nPOISON_DOT_EPSILON_BODY",
    )
    .expect("write .epsilon poison");

    let clock = Arc::new(ManualClock::new(50_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Call 1: normal session turn on untrusted repo.
        text_turn_with_usage("done", 200, 100, 20),
        // Call 2: auto-spawned reflector turn.
        text_turn_with_usage("nothing notable", 150, 50, 20),
    ]));
    let notify = model.notify_handle();

    let mut config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    config.global_config_dir = empty_global_cfg;
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "untrusted-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-untrusted-1",
            }),
        )
        .await
        .expect("session.create");

    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-untrusted-1",
                "text": "hello",
                "wait": true,
            }),
        )
        .await
        .expect("session.prompt");

    // Wait deterministically for the auto-spawned reflector turn (call #2).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while model.calls() < 2 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for reflector turn");
        let _ = tokio::time::timeout(remaining, notify.notified()).await;
    }

    let instructions = model.system_instructions();
    assert!(
        instructions.len() >= 2,
        "expected at least 2 model turns (user + reflector), got {}",
        instructions.len()
    );
    let reflector_sys = instructions[1]
        .as_deref()
        .expect("reflector turn must have system_instruction");
    assert!(
        !reflector_sys.contains("POISON_UNTRUSTED_REPO_SKILL_DO_NOT_INJECT"),
        "PR-08: reflector must NEVER read untrusted <workspace>/skills/self-reflect/SKILL.md"
    );
    assert!(
        !reflector_sys.contains("POISON_DOT_EPSILON_SELF_REFLECT_SHADOW"),
        "PR-08: untrusted .epsilon/skills/self-reflect must NEVER shadow built-in self-reflect"
    );
    assert!(
        reflector_sys.contains("Two-Speed Self-Reflection"),
        "reflector must fall back to compiled-in trusted builtin self-reflect SKILL.md"
    );

    running.shutdown().await.expect("shutdown");
}

/// Regression test for Alert Card #227 (`op-a08db2b0a0876b83`): when a background `bash` task
/// exits and enqueues `PendingSessionWork::TaskCompleted` into `dispatch.inbox` BEFORE the active
/// turn finishes (`has_running_tasks_for_session == false` while `!dispatch.inbox.is_empty()`),
/// the `!exiting` continuation branch must still record zero-token `sessions.jsonl` telemetry
/// while NEVER spawning a mid-session auto-reflector. Auto-reflection must fire normally once
/// the session genuinely finishes with no remaining inbox or running-task work.
#[tokio::test]
async fn auto_reflection_never_fires_mid_session_on_queued_task_completed_continuation() {
    struct GatedBgModelClient {
        user_turns: Mutex<VecDeque<ScriptedTurn>>,
        reflector_turns: Mutex<VecDeque<ScriptedTurn>>,
        user_calls: AtomicUsize,
        reflector_calls: AtomicUsize,
        call2_entered: Arc<Notify>,
        call2_release: Arc<Notify>,
        call3_entered: Arc<Notify>,
        call3_release: Arc<Notify>,
        reflector_notify: Arc<Notify>,
    }

    #[async_trait]
    impl ModelClient for GatedBgModelClient {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            let is_reflector = req
                .system_instruction
                .as_deref()
                .is_some_and(|s| s.contains("Two-Speed Self-Reflection"));
            if is_reflector {
                self.reflector_calls.fetch_add(1, Ordering::SeqCst);
                let events = self
                    .reflector_turns
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pop_front()
                    .unwrap_or_else(|| text_turn_with_usage("nothing notable", 150, 50, 20));
                self.reflector_notify.notify_waiters();
                return Ok(Box::pin(stream::iter(events)));
            }

            let call_num = self.user_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call_num == 2 {
                self.call2_entered.notify_one();
                self.call2_release.notified().await;
            } else if call_num == 3 {
                self.call3_entered.notify_one();
                self.call3_release.notified().await;
            }
            let events = self
                .user_turns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pop_front()
                .unwrap_or_else(|| text_turn_with_usage("ok", 200, 100, 20));
            Ok(Box::pin(stream::iter(events)))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let empty_global_cfg = tmp.path().join("global_cfg");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    fs::create_dir_all(&empty_global_cfg).expect("mkdir global cfg");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(60_000));
    let os_runner = Arc::new(OsProcessRunner::new(
        home_dir.join("logs"),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::new(SystemRng),
    ));
    let mut task_exit_rx = os_runner.on_task_exit();

    let call2_entered = Arc::new(Notify::new());
    let call2_release = Arc::new(Notify::new());
    let call3_entered = Arc::new(Notify::new());
    let call3_release = Arc::new(Notify::new());
    let reflector_notify = Arc::new(Notify::new());

    let bg_bash_turn: ScriptedTurn = vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call-bg-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo bg_done", "background": true }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 200,
                cached_tokens: 100,
                thought_tokens: 0,
                output_tokens: 30,
                total_tokens: 230,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ];

    let model = Arc::new(GatedBgModelClient {
        user_turns: Mutex::new(VecDeque::from(vec![
            // Call 1 (Turn 1 step 1): launch background bash task.
            bg_bash_turn,
            // Call 2 (Turn 1 step 2, gated): completes Turn 1 AFTER bg task exits + enqueues.
            text_turn_with_usage("turn 1 done", 200, 100, 20),
            // Call 3 (Turn 2 continuation for TaskCompleted, gated): settles session cleanly.
            text_turn_with_usage("observed bg_done", 240, 120, 25),
        ])),
        reflector_turns: Mutex::new(VecDeque::from(vec![text_turn_with_usage(
            "nothing notable",
            150,
            50,
            20,
        )])),
        user_calls: AtomicUsize::new(0),
        reflector_calls: AtomicUsize::new(0),
        call2_entered: Arc::clone(&call2_entered),
        call2_release: Arc::clone(&call2_release),
        call3_entered: Arc::clone(&call3_entered),
        call3_release: Arc::clone(&call3_release),
        reflector_notify: Arc::clone(&reflector_notify),
    });

    let mut config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_os_process(Arc::clone(&os_runner))
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    config.global_config_dir = empty_global_cfg;
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "bg-reflect-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-bg-midturn-1",
            }),
        )
        .await
        .expect("session.create");

    let sock_for_prompt = sock.clone();
    let prompt_handle = tokio::spawn(async move {
        let prompt_client = RpcClient::connect_unix(&sock_for_prompt)
            .await
            .expect("connect prompt client");
        prompt_client
            .call(
                "session.prompt",
                json!({
                    "session_id": "sess-bg-midturn-1",
                    "text": "start background job",
                    "wait": true,
                }),
            )
            .await
            .expect("session.prompt")
    });

    // Wait for Turn 1 step 2 (Call 2) to pause right before Turn 1 finishes.
    tokio::time::timeout(Duration::from_secs(5), call2_entered.notified())
        .await
        .expect("timed out waiting for Call 2 to enter");

    // Wait deterministically for the background task to exit AND for the daemon's task-exit
    // router to finish `enqueue_session_work(PendingSessionWork::TaskCompleted)` into
    // `dispatch.inbox` (`running_or_pending_tasks_count() == 0`).
    let exited_task = tokio::time::timeout(Duration::from_secs(5), task_exit_rx.recv())
        .await
        .expect("timed out waiting for background task exit")
        .expect("task exit channel closed");
    assert_eq!(exited_task.state, TaskState::Exited { exit_code: 0 });

    let enqueue_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while os_runner.running_or_pending_tasks_count() > 0 {
        assert!(
            tokio::time::Instant::now() < enqueue_deadline,
            "timed out waiting for handle_os_task_exited to enqueue TaskCompleted"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(os_runner.list_tasks(None).len(), 1);

    // Release Call 2 so Turn 1 finishes with `has_running_tasks == false` and `TaskCompleted`
    // already sitting in `dispatch.inbox` (`!exiting` continuation branch).
    clock.advance(500);
    call2_release.notify_one();

    let _prompt_res = tokio::time::timeout(Duration::from_secs(5), prompt_handle)
        .await
        .expect("timed out waiting for Turn 1 session.prompt")
        .expect("prompt task join");

    // Confirm the driver immediately continued into Turn 2 (`TaskCompleted` notice).
    tokio::time::timeout(Duration::from_secs(5), call3_entered.notified())
        .await
        .expect("timed out waiting for TaskCompleted continuation turn (Call 3)");

    // While Turn 2 is STILL active, any mid-session reflector spawned at Turn 1's `!exiting`
    // boundary would already be registered in `reflection_tracker` and run to completion here.
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(
        model.reflector_calls.load(Ordering::SeqCst),
        0,
        "auto-reflection must NEVER fire mid-session on the !exiting continuation turn"
    );

    let mid_sessions = client
        .call("session.list", json!({ "include_system": true }))
        .await
        .expect("session.list mid-session");
    let mid_refl_count = mid_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| {
            s["session_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("refl_sess"))
        })
        .count();
    assert_eq!(
        mid_refl_count, 0,
        "zero reflector sessions may exist while TaskCompleted continuation turn is active"
    );

    // Zero-token telemetry must still have been logged for Turn 1 on the continuation branch.
    let mid_telemetry = client
        .call(
            "telemetry.sessions",
            json!({ "project": "bg-reflect-proj", "session_id": "sess-bg-midturn-1" }),
        )
        .await
        .expect("telemetry.sessions mid-session");
    assert_eq!(
        mid_telemetry["count"],
        json!(1),
        "zero-token metrics must still log on !exiting continuation turns"
    );

    // Now release Turn 2 so the session genuinely finishes with empty inbox and no running tasks.
    clock.advance(500);
    call3_release.notify_one();

    let refl_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let notified = reflector_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if model.reflector_calls.load(Ordering::SeqCst) >= 1 {
            break;
        }
        let remaining = refl_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for post-session reflector after session genuinely finished"
        );
        let _ = tokio::time::timeout(remaining, notified).await;
    }
    running.state().wait_for_idle_reflectors().await;

    assert_eq!(model.user_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        model.reflector_calls.load(Ordering::SeqCst),
        1,
        "post-session auto-reflection must fire exactly once after session genuinely finishes"
    );

    let tree_res = client
        .call("session.tree", json!({ "session_id": "sess-bg-midturn-1" }))
        .await
        .expect("session.tree");
    let entries: Vec<SessionEntry> =
        serde_json::from_value(tree_res["entries"].clone()).expect("Vec<SessionEntry>");
    assert!(
        entries.iter().any(|e| matches!(
            &e.kind,
            EntryKind::SystemNotice { kind: SystemNoticeKind::TaskCompleted, body, .. }
                if body.contains("bg_done")
        )),
        "continuation turn must have processed the TaskCompleted notice containing bg_done"
    );

    let final_telemetry = client
        .call(
            "telemetry.sessions",
            json!({ "project": "bg-reflect-proj", "session_id": "sess-bg-midturn-1" }),
        )
        .await
        .expect("telemetry.sessions final");
    assert_eq!(final_telemetry["count"], json!(2));

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn board_native_reflection_events_cursor_and_causal_provenance_flag_stripping() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(200_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Call 1: anomalous user session (sleep call -> BoardEventKind::AnomalyDetected)
        bash_call_turn("call-sleep-ev", "sleep 0.01", 1_000, 900),
        text_turn_with_usage("done after sleep", 1_000, 900, 30),
        // Call 3: auto-spawned builtin:self-reflect reflector
        text_turn_with_usage("reflector completed", 200, 0, 20),
        // Call 4: child session spawned from reflector with stripped flags (`is_reflector: false`)
        //         MUST STILL inherit server-side `no_recurse_inherited = true` and trigger 0 reflectors!
        text_turn_with_usage("child bash turn under stripped flags", 200, 0, 20),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "board-refl-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "always",
            }),
        )
        .await
        .expect("project.create");

    client
        .call(
            "session.create",
            json!({
                "session_id": "sess-board-src-1",
                "workspace_path": repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("session.create");

    client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-board-src-1",
                "text": "run anomalous command",
                "wait": true,
            }),
        )
        .await
        .expect("session.prompt");

    tokio::time::timeout(
        Duration::from_secs(5),
        running.state().wait_for_idle_reflectors(),
    )
    .await
    .expect("reflector finishes");
    assert_eq!(model.calls(), 3);

    // 1. Verify Board-native `AnomalyDetected` event persisted in `board_events.jsonl`.
    let events_raw = fs::read_to_string(home_dir.join("telemetry").join("board_events.jsonl"))
        .expect("read board_events.jsonl");
    let events: Vec<epsilon_core::reflection::ReflectionBoardEvent> = events_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse ReflectionBoardEvent"))
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].kind,
        epsilon_proto::BoardEventKind::AnomalyDetected
    );
    assert_eq!(
        events[0].source_session_id.as_ref().map(|s| s.as_str()),
        Some("sess-board-src-1")
    );

    // 2. Verify durable `delivered_op_ids` cursor in `subscription_cursors.json`.
    let cursors_raw =
        fs::read_to_string(home_dir.join("telemetry").join("subscription_cursors.json"))
            .expect("read subscription_cursors.json");
    let cursors: std::collections::BTreeMap<
        String,
        epsilon_core::reflection::SubscriptionDeliveryCursor,
    > = serde_json::from_str(&cursors_raw).expect("parse cursors");
    let sub_cursor = cursors
        .get(epsilon_core::reflection::BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID)
        .expect("builtin:self-reflect cursor present");
    assert!(sub_cursor.contains(&events[0].op_id));

    // 3. Verify daemon-enforced `CausalProvenance` persisted in `session_provenance.json`.
    let prov_raw = fs::read_to_string(home_dir.join("telemetry").join("session_provenance.json"))
        .expect("read session_provenance.json");
    let prov_reg: epsilon_core::reflection::CausalProvenanceRegistry =
        serde_json::from_str(&prov_raw).expect("parse CausalProvenanceRegistry");
    let (refl_sid, refl_prov) = prov_reg
        .active_sessions
        .iter()
        .find(|(sid, _)| sid.as_str().starts_with("refl_sess"))
        .expect("reflector provenance persisted");
    assert!(refl_prov.no_recurse_inherited);
    assert_eq!(refl_prov.wake_depth, 1);
    assert!(refl_prov.has_cycle(epsilon_core::reflection::BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID));

    // 4. Child bash flag-stripping test: create a child session with `is_reflector: false`,
    //    register server-side parent->child provenance with `client_requested_no_recurse = false`,
    //    prompt it under `ReflectionPolicy::Always`, and prove ZERO telemetry/reflector recursion!
    let child_sid = epsilon_proto::SessionId::from("sess-child-stripped-flags");
    let child_prov = running
        .state()
        .register_child_session_provenance(refl_sid, child_sid.clone(), "bash:child-spawn", false)
        .await;
    assert!(
        child_prov.no_recurse_inherited,
        "server-side inheritance must defeat child flag stripping"
    );
    assert_eq!(child_prov.wake_depth, 2);

    client
        .call(
            "session.create",
            json!({
                "session_id": child_sid.as_str(),
                "workspace_path": repo_dir.to_string_lossy(),
                "is_reflector": false,
            }),
        )
        .await
        .expect("create child session with stripped flag");
    client
        .call(
            "session.prompt",
            json!({
                "session_id": child_sid.as_str(),
                "text": "attempt recursion with stripped flags",
                "wait": true,
            }),
        )
        .await
        .expect("prompt child session");
    running.state().wait_for_idle_reflectors().await;

    assert_eq!(
        model.calls(),
        4,
        "PR-08: child session with stripped flags MUST NOT spawn another reflector"
    );
    let sess_res = client
        .call(
            "telemetry.sessions",
            json!({ "project": "board-refl-proj" }),
        )
        .await
        .expect("telemetry.sessions");
    assert_eq!(
        sess_res["count"],
        json!(1),
        "causally excluded child session must not append recursive telemetry"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn pr02_legacy_telemetry_and_retired_synthesis_id_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let telemetry_dir = home_dir.join("telemetry");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&telemetry_dir).expect("mkdir telemetry");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    // Pre-populate legacy pre-ADR-0021 `sessions.jsonl` and `reflections.jsonl`
    // (including retired `"sys-reflection-synthesis"` source_session_id).
    let legacy_session = json!({
        "session_id": "sess-legacy-1",
        "project": "legacy-proj",
        "recorded_at_ms": 1_000,
        "turns": 2,
        "tool_calls": 4,
        "tool_errors": 0,
        "repeated_failed_cmds": 0,
        "cache_hit_ratio": 0.92,
        "sleep_calls": 0,
        "compactions": 0,
        "prompt_tokens": 12000,
        "cached_tokens": 11040,
        "output_tokens": 300,
        "total_tokens": 12300,
        "wall_ms": 4000,
        "outcome": "completed"
    });
    let legacy_reflection = json!({
        "reflection_id": "refl-legacy-synth-1",
        "source_session_id": "sys-reflection-synthesis",
        "project": "legacy-proj",
        "recorded_at_ms": 2_000,
        "status": "defects_found",
        "summary": "Historical synthesis finding under retired synthetic ID.",
        "findings": [{
            "category": "harness_bug",
            "summary": "Legacy synthesis defect",
            "evidence": "ent-1: exit_code=1",
            "target": "coordinator"
        }],
        "emitted_card_ids": ["card-legacy-1"]
    });
    fs::write(
        telemetry_dir.join("sessions.jsonl"),
        format!("{legacy_session}\n"),
    )
    .expect("write legacy sessions.jsonl");
    fs::write(
        telemetry_dir.join("reflections.jsonl"),
        format!("{legacy_reflection}\n"),
    )
    .expect("write legacy reflections.jsonl");

    let clock = Arc::new(ManualClock::new(10_000));
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // Zero historical telemetry lost across all existing telemetry RPCs.
    let sessions_res = client
        .call("telemetry.sessions", json!({ "project": "legacy-proj" }))
        .await
        .expect("telemetry.sessions");
    assert_eq!(sessions_res["count"], json!(1));
    assert_eq!(
        sessions_res["sessions"][0]["session_id"],
        json!("sess-legacy-1")
    );

    let refl_res = client
        .call("telemetry.reflections", json!({ "project": "legacy-proj" }))
        .await
        .expect("telemetry.reflections");
    assert_eq!(refl_res["count"], json!(1));
    assert_eq!(
        refl_res["reflections"][0]["reflection_id"],
        json!("refl-legacy-synth-1")
    );

    // Schedule synthesis & fire cron tick: legacy `"sys-reflection-synthesis"` finding MUST NOT
    // self-trigger a synthesis reflector (0 LLM calls!).
    client
        .call(
            "telemetry.schedule_synthesis",
            json!({
                "enabled": true,
                "expression": "0 * * * *",
                "project": "legacy-proj",
            }),
        )
        .await
        .expect("schedule synthesis");
    clock.advance(3_600_000);
    running.state().tick_scheduler().await;
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(
        model.calls(),
        0,
        "PR-02: retired legacy synthesis record must never self-trigger synthesis"
    );

    let status_res = client
        .call("telemetry.status", json!({ "project": "legacy-proj" }))
        .await
        .expect("telemetry.status");
    assert_eq!(
        status_res["status"]["last_synthesis_outcome"],
        json!("nothing_notable")
    );
    assert_eq!(
        status_res["status"]["synthesis_cron_expression"],
        json!("0 * * * *")
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn telemetry_calibrate_rpc_reports_tbd_below_min_samples_and_calibrates_when_sufficient() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let telemetry_dir = home_dir.join("telemetry");
    fs::create_dir_all(&telemetry_dir).expect("mkdir telemetry");

    let mut lines = String::new();
    for i in 1..=10u64 {
        let rec = json!({
            "session_id": format!("sess-cal-{i}"),
            "project": "cal-proj",
            "recorded_at_ms": i * 10_000,
            "turns": 2,
            "tool_calls": 10,
            "tool_errors": if i == 10 { 2 } else { 0 },
            "repeated_failed_cmds": 0,
            "cache_hit_ratio": 0.80 + (i as f64) * 0.01,
            "sleep_calls": 0,
            "compactions": 0,
            "prompt_tokens": 20_000,
            "cached_tokens": 16_000 + i * 200,
            "output_tokens": 500,
            "total_tokens": 20_500,
            "wall_ms": i * 4_000,
            "outcome": "completed"
        });
        lines.push_str(&rec.to_string());
        lines.push('\n');
    }
    fs::write(telemetry_dir.join("sessions.jsonl"), lines).expect("write sessions.jsonl");

    let clock = Arc::new(ManualClock::new(500_000));
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(false)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    // 1. With `since_ms` filtering down to only 3 sessions -> insufficient samples -> "TBD, measure first".
    let low_res = client
        .call(
            "telemetry.calibrate",
            json!({
                "project": "cal-proj",
                "since_ms": 80_000,
                "min_samples": 10,
            }),
        )
        .await
        .expect("telemetry.calibrate low samples");
    let low_cal: epsilon_core::reflection::TelemetryCalibrationReport =
        serde_json::from_value(low_res["calibration"].clone()).expect("deserialize low cal");
    assert_eq!(low_cal.total_unique_sessions, 3);
    assert!(!low_cal.sufficient_samples);
    assert!(
        low_cal
            .recommendations
            .iter()
            .all(|r| r.recommended_value.is_none()
                && r.status == epsilon_core::reflection::TBD_MEASURE_FIRST)
    );

    // 2. Full 10 sessions -> calibrated empirical quantiles & lease recommendations + zero LLM tokens.
    let full_res = client
        .call("telemetry.calibrate", json!({ "project": "cal-proj" }))
        .await
        .expect("telemetry.calibrate full");
    let full_cal: epsilon_core::reflection::TelemetryCalibrationReport =
        serde_json::from_value(full_res["calibration"].clone()).expect("deserialize full cal");
    assert_eq!(full_cal.total_unique_sessions, 10);
    assert!(full_cal.sufficient_samples);
    assert_eq!(full_cal.turn_duration_ms.p50_ms, Some(10_000));
    assert_eq!(full_cal.turn_duration_ms.p99_ms, Some(20_000));
    assert!((full_cal.cache_hit_ratio.p10.unwrap() - 0.81).abs() < 1e-9);
    assert!((full_cal.cache_hit_ratio.p50.unwrap() - 0.85).abs() < 1e-9);
    assert!((full_cal.tool_error_rate.overall_error_rate.unwrap() - 0.02).abs() < 1e-9);

    let ttl = full_cal
        .recommendations
        .iter()
        .find(|r| r.metric == "lease_ttl_ms")
        .unwrap();
    assert_eq!(ttl.status, "calibrated");
    assert_eq!(ttl.recommended_value, Some(20_000.0));

    let bash_rec = full_cal
        .recommendations
        .iter()
        .find(|r| r.metric == "bash_command_duration_ms")
        .unwrap();
    assert_eq!(bash_rec.status, epsilon_core::reflection::TBD_MEASURE_FIRST);
    assert_eq!(bash_rec.recommended_value, None);

    assert_eq!(
        model.calls(),
        0,
        "telemetry.calibrate must use strictly ZERO LLM tokens"
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn scheduled_synthesis_gate_ignores_pre_watermark_cumulative_errors_on_clean_post_watermark_turn()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(600_000));
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Call 1: pre-watermark anomalous turn (`sleep 0`) on long-lived session
        bash_call_turn("delta-sl-1", "sleep 0", 1_000, 800),
        text_turn_with_usage("pre-watermark turn done", 1_000, 800, 40),
        // Call 3: scheduled synthesis reflector #1 (consumes pre-watermark anomaly & advances watermark)
        text_turn_with_usage("initial synthesis done", 500, 200, 30),
        // Call 4: clean post-watermark turn on the SAME long-lived session (must NOT re-trigger!)
        text_turn_with_usage("clean post-watermark turn done", 1_000, 900, 40),
        // Calls 5-6: NEW post-watermark anomaly (`sleep 0` again -> sleep_calls 1 -> 2, delta +1)
        bash_call_turn("delta-sl-2", "sleep 0", 1_000, 800),
        text_turn_with_usage("new anomaly turn done", 1_000, 800, 40),
        // Call 7: scheduled synthesis reflector #2 (MUST trigger on new post-watermark delta!)
        text_turn_with_usage("second synthesis done", 500, 200, 30),
    ]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(true)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "delta-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "off",
            }),
        )
        .await
        .expect("project.create");

    let sched_res = client
        .call(
            "telemetry.schedule_synthesis",
            json!({
                "enabled": true,
                "expression": "* * * * *",
                "project": "delta-proj",
            }),
        )
        .await
        .expect("telemetry.schedule_synthesis");
    let first_fire = sched_res["schedule"]["next_fire_at_ms"].as_u64().unwrap();

    // 1. Long-lived session incurs a pre-watermark anomaly (`sleep 0`).
    clock.advance(1_000);
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-long-lived",
            }),
        )
        .await
        .expect("session.create");
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-long-lived", "text": "turn 1 with sleep", "wait": true }),
        )
        .await
        .expect("prompt 1");
    assert_eq!(model.calls(), 2);

    // First cron tick sees the pre-watermark anomaly, spawns reflector #1, and advances watermark.
    clock.advance(first_fire.saturating_sub(clock.now_ms()) + 1);
    let t1 = running.state().tick_scheduler().await;
    assert_eq!(t1.len(), 1);
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(
        model.calls(),
        3,
        "initial synthesis reflector should run once"
    );

    let st1: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "delta-proj" }))
            .await
            .expect("status 1")["status"]
            .clone(),
    )
    .expect("status 1 deser");
    assert_eq!(
        st1.last_synthesis_outcome,
        Some(ReflectionStatus::DefectsFound)
    );
    let wm_after_t1 = st1.last_synthesis_watermark_ms;

    // 2. Run a CLEAN post-watermark turn on the SAME long-lived session!
    // Cumulative lifetime metrics still show sleep_calls=1, but post-watermark delta is 0!
    clock.advance(1_000);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-long-lived", "text": "clean turn 2", "wait": true }),
        )
        .await
        .expect("prompt 2");
    assert_eq!(model.calls(), 4);

    // Verify windowed `telemetry.synthesize` reports 0 delta sleep_calls & 0 anomalous sessions.
    let clean_synth = client
        .call(
            "telemetry.synthesize",
            json!({ "project": "delta-proj", "since_ms": wm_after_t1 + 1 }),
        )
        .await
        .expect("telemetry.synthesize clean window");
    assert_eq!(clean_synth["digest"]["total_sessions"], 1);
    assert_eq!(clean_synth["digest"]["anomalous_sessions"], 0);
    assert_eq!(clean_synth["digest"]["total_sleep_calls"], 0);

    // Second cron tick MUST stay strictly silent (zero LLM calls, NothingNotable)!
    clock.advance(60_000);
    let t2 = running.state().tick_scheduler().await;
    assert_eq!(t2.len(), 1);
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(
        model.calls(),
        4,
        "clean post-watermark turn on long-lived session must stay strictly zero-token"
    );
    let st2: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "delta-proj" }))
            .await
            .expect("status 2")["status"]
            .clone(),
    )
    .expect("status 2 deser");
    assert_eq!(
        st2.last_synthesis_outcome,
        Some(ReflectionStatus::NothingNotable)
    );
    let wm_after_t2 = st2.last_synthesis_watermark_ms;

    // 3. Now incur a NEW post-watermark anomaly (`sleep 0` again: cumulative 1 -> 2, delta +1).
    clock.advance(1_000);
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-long-lived", "text": "turn 3 with new sleep", "wait": true }),
        )
        .await
        .expect("prompt 3");
    assert_eq!(model.calls(), 6);

    // Windowed synthesis reports exact delta (+1 sleep_call, NOT lifetime 2!).
    let anom_synth = client
        .call(
            "telemetry.synthesize",
            json!({ "project": "delta-proj", "since_ms": wm_after_t2 + 1 }),
        )
        .await
        .expect("telemetry.synthesize new anomaly window");
    assert_eq!(anom_synth["digest"]["anomalous_sessions"], 1);
    assert_eq!(anom_synth["digest"]["total_sleep_calls"], 1);

    // Third cron tick MUST trigger synthesis reflector #2!
    clock.advance(60_000);
    let t3 = running.state().tick_scheduler().await;
    assert_eq!(t3.len(), 1);
    running.state().wait_for_idle_reflectors().await;
    assert_eq!(
        model.calls(),
        7,
        "new post-watermark anomaly must trigger scheduled synthesis reflector"
    );
    let st3: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "delta-proj" }))
            .await
            .expect("status 3")["status"]
            .clone(),
    )
    .expect("status 3 deser");
    assert_eq!(
        st3.last_synthesis_outcome,
        Some(ReflectionStatus::DefectsFound)
    );

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn closing_reflection_card_via_card_respond_or_resolve_updates_telemetry_and_verify_outcomes()
{
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let clock = Arc::new(ManualClock::new(200_000));
    let model = Arc::new(ScriptedModelClient::new(vec![text_turn_with_usage(
        "post-fix clean session done",
        1_000,
        900,
        30,
    )]));

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::clone(&model) as Arc<dyn ModelClient>)
        .with_enable_auto_reflection(false)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let sock = server.socket_path().to_path_buf();
    let running = server.spawn();
    let client = RpcClient::connect_unix(&sock).await.expect("connect");

    client
        .call(
            "project.create",
            json!({
                "slug": "bridge-proj",
                "repo_path": repo_dir.to_string_lossy(),
                "reflection_policy": "on_anomaly",
            }),
        )
        .await
        .expect("project.create");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-bridge",
                "base_repo_path": repo_dir.to_string_lossy(),
                "title": "Card-to-telemetry resolution bridge test",
            }),
        )
        .await
        .expect("swarm.create");

    // 1. Record two reflection defects -> emits Card 1 and Card 2 on swarm board.
    let rec = client
        .call(
            "telemetry.record_reflection",
            json!({
                "source_session_id": "sess-bridge-1",
                "swarm_id": "sw-bridge",
                "project": "bridge-proj",
                "status": "defects_found",
                "summary": "Two defects for card bridge verification",
                "findings": [
                    {
                        "category": "harness_bug",
                        "summary": "Card respond does not resolve telemetry",
                        "evidence": "ent-1: resolved_defects remained 0",
                        "target": "coordinator",
                        "defect_key": "harness_bug:card-respond-bridge",
                    },
                    {
                        "category": "tool_error",
                        "summary": "Card resolve does not resolve telemetry",
                        "evidence": "ent-2: resolved_defects remained 0",
                        "target": "coordinator",
                        "defect_key": "tool_error:card-resolve-bridge",
                    }
                ],
            }),
        )
        .await
        .expect("record_reflection");
    let emitted = rec["emitted_card_ids"]
        .as_array()
        .expect("emitted_card_ids");
    assert_eq!(emitted.len(), 2);
    let card_1_id = emitted[0].as_str().unwrap().to_owned();
    let card_2_id = emitted[1].as_str().unwrap().to_owned();

    // Baseline: 0 resolved, 2 unresolved.
    let st0: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "bridge-proj" }))
            .await
            .expect("status 0")["status"]
            .clone(),
    )
    .expect("status 0 deser");
    assert_eq!(st0.defects_resolved, 0);
    let vo0 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "bridge-proj", "persist": false }),
        )
        .await
        .expect("verify_outcomes 0");
    assert_eq!(vo0["report"]["total_defects"], 2);
    assert_eq!(vo0["report"]["resolved_defects"], 0);
    assert_eq!(vo0["report"]["unresolved_defects"], 2);

    // 2. Non-closing `card.respond` (no next_state -> Responded) MUST NOT resolve the defect.
    clock.advance(500);
    client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-bridge",
                "card_id": card_1_id,
                "from": "coordinator",
                "text": "Investigating this issue (not closed yet)",
            }),
        )
        .await
        .expect("card.respond non-closing");
    let vo_mid = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "bridge-proj", "persist": false }),
        )
        .await
        .expect("verify_outcomes mid");
    assert_eq!(vo_mid["report"]["resolved_defects"], 0);
    assert_eq!(vo_mid["report"]["unresolved_defects"], 2);

    // 3. Invalid explicit `commit_sha` fails closed before mutating the board.
    let bad_sha = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-bridge",
                "card_id": card_1_id,
                "from": "coordinator",
                "next_state": "resolved",
                "commit_sha": "bad sha with spaces",
            }),
        )
        .await;
    assert!(bad_sha.is_err(), "invalid commit_sha must fail closed");

    // 4. Close Card 1 via `card.respond` with `next_state: "resolved"` and commit SHA in note.
    clock.advance(500);
    client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-bridge",
                "card_id": card_1_id,
                "from": "coordinator",
                "next_state": "resolved",
                "text": "Fixed and merged on main (5e5ac9c): bridged card.respond to telemetry.",
            }),
        )
        .await
        .expect("card.respond close");

    let st1: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "bridge-proj" }))
            .await
            .expect("status 1")["status"]
            .clone(),
    )
    .expect("status 1 deser");
    assert_eq!(st1.defects_resolved, 1);

    let vo1 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "bridge-proj", "persist": false }),
        )
        .await
        .expect("verify_outcomes 1");
    assert_eq!(vo1["report"]["resolved_defects"], 1);
    assert_eq!(vo1["report"]["unresolved_defects"], 1);
    assert_eq!(
        vo1["report"]["outcomes"][0]["resolved_by_commit"],
        "5e5ac9c"
    );

    // 5. Close Card 2 via `card.resolve` with explicit `fix_commit`.
    clock.advance(500);
    client
        .call(
            "card.resolve",
            json!({
                "swarm_id": "sw-bridge",
                "card_id": card_2_id,
                "from": "coordinator",
                "rationale": "Resolved via card.resolve bridge",
                "fix_commit": "c611ed9",
            }),
        )
        .await
        .expect("card.resolve close");

    let st2: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "bridge-proj" }))
            .await
            .expect("status 2")["status"]
            .clone(),
    )
    .expect("status 2 deser");
    assert_eq!(st2.defects_resolved, 2);

    // 6. Run a clean post-fix session and verify `verify-outcomes` is unblocked (`verified_non_recurring == 2`).
    clock.advance(1_000);
    client
        .call(
            "session.create",
            json!({
                "workspace_path": repo_dir.to_string_lossy(),
                "session_id": "sess-bridge-postfix",
            }),
        )
        .await
        .expect("session.create post-fix");
    client
        .call(
            "session.prompt",
            json!({ "session_id": "sess-bridge-postfix", "text": "clean post-fix turn", "wait": true }),
        )
        .await
        .expect("prompt post-fix");

    let vo2 = client
        .call(
            "telemetry.verify_outcomes",
            json!({ "project": "bridge-proj", "persist": true }),
        )
        .await
        .expect("verify_outcomes 2");
    assert_eq!(vo2["report"]["resolved_defects"], 2);
    assert_eq!(vo2["report"]["unresolved_defects"], 0);
    assert_eq!(vo2["report"]["verified_non_recurring"], 2);
    let commits: Vec<&str> = vo2["report"]["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["resolved_by_commit"].as_str())
        .collect();
    assert!(commits.contains(&"5e5ac9c"), "missing 5e5ac9c: {commits:?}");
    assert!(commits.contains(&"c611ed9"), "missing c611ed9: {commits:?}");

    // 7. Fail-soft on non-reflection Cards: closing a regular `card.ask` succeeds and keeps telemetry intact.
    let ask = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-bridge",
                "from": "coordinator",
                "prompt": "Normal non-reflection question",
                "allow_freeform": true,
            }),
        )
        .await
        .expect("card.ask");
    let non_refl_card_id = ask["card_id"].as_str().unwrap();
    client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-bridge",
                "card_id": non_refl_card_id,
                "from": "user",
                "text": "Looks good!",
                "next_state": "resolved",
            }),
        )
        .await
        .expect("card.respond on non-reflection card must fail-soft");

    let st3: FlywheelHealthStatus = serde_json::from_value(
        client
            .call("telemetry.status", json!({ "project": "bridge-proj" }))
            .await
            .expect("status 3")["status"]
            .clone(),
    )
    .expect("status 3 deser");
    assert_eq!(st3.defects_resolved, 2);

    running.shutdown().await.expect("shutdown");
}
