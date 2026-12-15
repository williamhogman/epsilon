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
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    Card, CardKind, CoreTool, InboxItem, InboxItemKind, ProjectRecord, ReflectionPolicy,
    ReflectionRecord, ReflectionStatus, SessionMeta, SessionMetrics, SessionOutcome,
    SynthesisDigest, TokenUsage, ToolCall,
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
}

impl ScriptedModelClient {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(VecDeque::from(turns)),
            call_count: AtomicUsize::new(0),
            call_notify: Arc::new(Notify::new()),
        }
    }

    fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn notify_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.call_notify)
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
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
        .call("session.list", json!({}))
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
            .call("session.list", json!({}))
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
        .call("session.list", json!({}))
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
            .call("session.list", json!({}))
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
