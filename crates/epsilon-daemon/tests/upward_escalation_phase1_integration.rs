//! End-to-end integration tests for Phase 1 Upward Escalation, Failure Reporting & Delivery Honesty:
//! 1. Two-tier deterministic swarm stall escalation (coordinator-first wake -> 2nd-tier deduplicated
//!    `@user` Alert Card), INV-W6 exemptions (open `@user` Question/Approval & human/budget blocks),
//!    non-rearming of self-generated Board meta-cards / triage ops, and crash/restart durability
//!    both BEFORE and BETWEEN durable Card append and `scheduler.json` persistence.
//! 2. Honest `CardResponse` delivery (`delivery_status`, `resumed_targets`) and `reply_to_member`
//!    routing across swarm members (live + killed) and non-swarm `user-agent` scope.
//! 3. `ProjectIsolationMode::Sealed` fail-closed cross-boundary enforcement (`card.promote`,
//!    `cos.ask`, `agent.handoff`) + `project_sealed = "true"` positive hint on `inbox.list`.
//! 4. `user-agent` `TokenBudgetHook` preservation (zero new default caps, fail-closed + 1
//!    deduplicated `@user` Alert Card when configured budget is exceeded), `schedule.create`
//!    forbidding agent callers targeting `user-agent` while preserving `HumanOperator`, and
//!    terminal failure escalation Cards for orphaned workers.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreError, CoreResult, DirtyStatus, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, RngSource, SalvageReport, SchedulerTrigger, USER_AGENT_SCOPE_ID,
    WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::state::CallerIdentity;
use epsilon_daemon::{DaemonConfig, DaemonState, error_codes};
use epsilon_proto::{
    AgentDisposition, BlockReason, Card, CardAnswerDeliveryStatus, CardChoice, CardKind,
    InboxProjectionSnapshot, RpcError, RpcId, RpcOutcome, RpcRequest, ScopeId, SessionId,
    TokenUsage, WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;

type ScriptedTurn = Vec<CoreResult<ModelStreamEvent>>;

struct TestClock(AtomicU64);

impl TestClock {
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct TestRng(AtomicU64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(AtomicU64::new(seed))
    }
}

impl RngSource for TestRng {
    fn next_u64(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

struct ScriptedModelClient {
    turns: Mutex<VecDeque<ScriptedTurn>>,
}

impl ScriptedModelClient {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
        }
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| text_turn("acknowledged", 5, 5, 10));
        Ok(Box::pin(stream::iter(events)))
    }
}

fn text_turn(
    text: &str,
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            finish_reason: Some("STOP".to_owned()),
            usage: Some(TokenUsage {
                prompt_tokens,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens,
                total_tokens,
            }),
        }),
    ]
}

fn error_turn(msg: &str) -> ScriptedTurn {
    vec![Err(CoreError::Model(msg.to_owned()))]
}

struct FakeWorkspaceBackend;

#[async_trait]
impl WorkspaceBackend for FakeWorkspaceBackend {
    fn name(&self) -> &'static str {
        "fake"
    }

    async fn detect(&self, _base_path: &str) -> CoreResult<bool> {
        Ok(true)
    }

    async fn create(
        &self,
        base_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        Ok(WorkspaceHandle {
            name: name.to_owned(),
            mode,
            path: base_path.to_owned(),
            branch: None,
            backend: "fake".to_owned(),
        })
    }

    async fn fork(&self, source: &WorkspaceHandle, name: &str) -> CoreResult<WorkspaceHandle> {
        self.create(&source.path, name, WorkspaceMode::Fork).await
    }

    async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        Ok(DirtyStatus::default())
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Ok(SalvageReport {
            patch_path: None,
            preserved_files: Vec::new(),
            notes: String::new(),
        })
    }

    async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
        Ok(())
    }
}

async fn build_state(
    home_dir: &Path,
    model: Arc<dyn ModelClient>,
    clock: Arc<TestClock>,
    rng: Arc<TestRng>,
) -> Arc<DaemonState> {
    let cfg = DaemonConfig::for_home_dir(home_dir)
        .with_clock(clock)
        .with_rng(rng)
        .with_model(model)
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state, _rx) = DaemonState::initialize(cfg)
        .await
        .expect("DaemonState::initialize");
    state
}

async fn rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Ok(result) => result,
        RpcOutcome::Err(error) => {
            panic!(
                "RPC '{method}' unexpectedly failed: {} ({})",
                error.message, error.code
            );
        }
    }
}

async fn rpc_err(state: &Arc<DaemonState>, method: &str, params: Value) -> RpcError {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Err(error) => error,
        RpcOutcome::Ok(result) => {
            panic!("RPC '{method}' unexpectedly succeeded: {result}");
        }
    }
}

async fn wait_for_member_waiting(
    state: &Arc<DaemonState>,
    swarm_id: &str,
    member_name: &str,
    session_id: &str,
    min_entries: usize,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let status = rpc_ok(state, "swarm.status", json!({ "swarm_id": swarm_id })).await;
        let member_state = status["roster"]["members"][member_name]["state"].as_str();
        let opened = rpc_ok(state, "session.open", json!({ "session_id": session_id })).await;
        let entry_count = opened["entries"].as_array().map_or(0, Vec::len);
        if member_state == Some("waiting") && entry_count >= min_entries {
            tokio::time::sleep(Duration::from_millis(25)).await;
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for '{member_name}' in '{swarm_id}' to settle Waiting with >= {min_entries} entries (state={member_state:?}, entries={entry_count})"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn list_cards(state: &Arc<DaemonState>, scope_id: &str) -> Vec<Card> {
    let res = rpc_ok(state, "card.list", json!({ "scope_id": scope_id })).await;
    serde_json::from_value(res["cards"].clone()).expect("decode cards")
}

#[tokio::test]
async fn two_tier_stall_escalation_exemptions_non_rearming_and_crash_restart() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(1_000_000));
    let rng = Arc::new(TestRng::new(100));
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("still checking", 5, 5, 10),
        text_turn("still checking 2", 5, 5, 10),
        text_turn("still checking 3", 5, 5, 10),
        text_turn("still checking 4", 5, 5, 10),
    ]));
    let state = build_state(&home, model.clone(), clock.clone(), rng.clone()).await;

    // 1. Create a swarm with 1 idle worker + coordinator both Waiting.
    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-stall-e2e",
            "title": "Stall E2E",
            "base_repo_path": ws.to_string_lossy(),
            "stall_timeout_ms": 10_000,
        }),
    )
    .await;
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-stall-e2e",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;

    // --- (b1) Exemption: open @user Question Card prevents false-positive stall ---
    let q_posted = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-stall-e2e",
            "from": "coordinator",
            "to": ["user"],
            "title": "Need owner choice",
            "kind": CardKind::Question {
                prompt: "Pick deployment target?".to_owned(),
                choices: vec![
                    CardChoice { id: "staging".to_owned(), label: "Staging".to_owned(), description: None },
                    CardChoice { id: "prod".to_owned(), label: "Prod".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let q_card_id = q_posted["card"]["card_id"].as_str().unwrap().to_owned();

    // Advance far past 3x stall_timeout_ms -> MUST NOT false-positive!
    for _ in 0..4 {
        clock.advance(10_000);
        let triggers = state.tick_scheduler().await;
        assert!(
            triggers.is_empty(),
            "swarm waiting on open @user Question Card MUST NOT stall-escalate, got: {triggers:?}"
        );
    }

    // Resolve Question Card so swarm resumes.
    rpc_ok(
        &state,
        "card.respond",
        json!({
            "swarm_id": "sw-stall-e2e",
            "card_id": q_card_id,
            "from": "user",
            "selected_choices": ["staging"],
            "next_state": "resolved",
        }),
    )
    .await;
    wait_for_member_waiting(&state, "sw-stall-e2e", "coordinator", &coord_sid, 2).await;

    // --- (a0) Negative: unstarted idle worker with ZERO unresolved work does NOT escalate ---
    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-idle-no-work",
            "title": "Idle No Work",
            "base_repo_path": ws.to_string_lossy(),
            "stall_timeout_ms": 10_000,
        }),
    )
    .await;
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-idle-no-work",
            "requester": "coordinator",
            "name": "worker-idle",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;

    // --- (a) Real 2-tier stall escalation through DaemonState ---
    // 1st timeout_ms -> coordinator-first SwarmStallCheck (real coordinator wake!).
    clock.advance(10_000);
    let t1 = state.tick_scheduler().await;
    assert!(
        t1.iter().any(|t| matches!(
            t,
            SchedulerTrigger::SwarmStallCheck { swarm_id, .. } if swarm_id.as_str() == "sw-stall-e2e"
        )),
        "expected SwarmStallCheck for sw-stall-e2e, got {t1:?}"
    );

    // Coordinator wakes up, runs a turn without advancing work, and returns to Waiting.
    wait_for_member_waiting(&state, "sw-stall-e2e", "coordinator", &coord_sid, 4).await;

    // No @user stall Alert Card yet after 1st tier!
    let stall_cards_before: Vec<Card> = list_cards(&state, "sw-stall-e2e")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "swarm_stall_unrecovered")
        })
        .collect();
    assert!(stall_cards_before.is_empty());

    // 2nd timeout_ms -> SwarmStallEscalation fires ONLY for sw-stall-e2e (genuine unresolved work),
    // and NEVER for sw-idle-no-work (unstarted idle worker with zero evidence of unresolved work)!
    clock.advance(10_000);
    let t2 = state.tick_scheduler().await;
    assert!(
        !t2.iter().any(|t| matches!(
            t,
            SchedulerTrigger::SwarmStallEscalation { swarm_id, .. } if swarm_id.as_str() == "sw-idle-no-work"
        )),
        "unstarted idle worker with zero unresolved work MUST NOT emit SwarmStallEscalation, got {t2:?}"
    );
    assert_eq!(t2.len(), 1);
    let expected_waiting_since = match &t2[0] {
        SchedulerTrigger::SwarmStallEscalation {
            swarm_id,
            waiting_since_ms,
            ..
        } if swarm_id.as_str() == "sw-stall-e2e" => *waiting_since_ms,
        other => panic!("expected SwarmStallEscalation for sw-stall-e2e, got {other:?}"),
    };

    let stall_cards_after: Vec<Card> = list_cards(&state, "sw-stall-e2e")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "swarm_stall_unrecovered")
        })
        .collect();
    assert_eq!(stall_cards_after.len(), 1);
    let esc_card = &stall_cards_after[0];
    assert_eq!(
        esc_card.dedup_key.as_deref(),
        Some(format!("stall:sw-stall-e2e:{expected_waiting_since}").as_str())
    );
    assert_eq!(esc_card.reply_to_member.as_deref(), Some("coordinator"));

    // --- (c) Self-generated events (BoardEvent / CardTriageOp snooze/unsnooze) MUST NOT re-arm ---
    rpc_ok(
        &state,
        "card.triage",
        json!({
            "swarm_id": "sw-stall-e2e",
            "card_id": esc_card.card_id,
            "actor": "user",
            "snoozed_until_ms": clock.now_ms() + 60_000,
        }),
    )
    .await;
    rpc_ok(
        &state,
        "card.triage",
        json!({
            "swarm_id": "sw-stall-e2e",
            "card_id": esc_card.card_id,
            "actor": "user",
        }),
    )
    .await;

    for _ in 0..4 {
        clock.advance(10_000);
        let again = state.tick_scheduler().await;
        assert!(
            again.is_empty(),
            "self-generated events/triage MUST NOT clear or re-arm stall alerts, got: {again:?}"
        );
    }

    // --- (d1) Crash/restart BETWEEN durable Card append and scheduler.json save ---
    let sched_path = home.join("scheduler.json");
    let raw_sched = std::fs::read_to_string(&sched_path).unwrap();
    let mut sched_json: Value = serde_json::from_str(&raw_sched).unwrap();
    for mon in sched_json["stall_monitors"].as_array_mut().unwrap() {
        if mon["swarm_id"].as_str() == Some("sw-stall-e2e") {
            mon["escalated_to_user"] = json!(false);
        }
    }
    std::fs::write(
        &sched_path,
        serde_json::to_string_pretty(&sched_json).unwrap(),
    )
    .unwrap();
    drop(state);

    // Reload DaemonState from disk and tick!
    let state_reloaded = build_state(&home, model.clone(), clock.clone(), rng.clone()).await;
    let recovered = state_reloaded.tick_scheduler().await;
    assert_eq!(recovered.len(), 1);
    assert!(matches!(
        recovered[0],
        SchedulerTrigger::SwarmStallEscalation { .. }
    ));

    // MUST still have EXACTLY 1 canonical escalation Card (dedup_key prevented any duplicate!).
    let stall_cards_reloaded: Vec<Card> = list_cards(&state_reloaded, "sw-stall-e2e")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "swarm_stall_unrecovered")
        })
        .collect();
    assert_eq!(
        stall_cards_reloaded.len(),
        1,
        "restart between Card append and scheduler save MUST NOT duplicate the Card"
    );
    // And scheduler.json is now durably latched -> next tick emits ZERO triggers.
    clock.advance(10_000);
    assert!(state_reloaded.tick_scheduler().await.is_empty());

    // --- (d2) Crash/restart BEFORE durable Card append ---
    let created2 = rpc_ok(
        &state_reloaded,
        "swarm.create",
        json!({
            "swarm_id": "sw-stall-crash-before",
            "title": "Crash Before Card",
            "base_repo_path": ws.to_string_lossy(),
            "stall_timeout_ms": 5_000,
        }),
    )
    .await;
    let coord_sid2 = created2["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rpc_ok(
        &state_reloaded,
        "swarm.add",
        json!({
            "swarm_id": "sw-stall-crash-before",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;
    // Post genuine unresolved work on sw-stall-crash-before so 2nd-tier escalation is eligible.
    rpc_ok(
        &state_reloaded,
        "board.post",
        json!({
            "swarm_id": "sw-stall-crash-before",
            "from": "coordinator",
            "body": "Tracking unresolved work item #1",
        }),
    )
    .await;
    clock.advance(5_000);
    let t2_first = state_reloaded.tick_scheduler().await;
    assert_eq!(t2_first.len(), 1);
    assert!(matches!(
        t2_first[0],
        SchedulerTrigger::SwarmStallCheck { .. }
    ));
    wait_for_member_waiting(
        &state_reloaded,
        "sw-stall-crash-before",
        "coordinator",
        &coord_sid2,
        2,
    )
    .await;
    drop(state_reloaded);

    // Advance past 2nd timeout across a restart (no Card appended before crash!).
    clock.advance(5_000);
    let state_after_crash = build_state(&home, model.clone(), clock.clone(), rng.clone()).await;
    let retry_after_crash = state_after_crash.tick_scheduler().await;
    assert_eq!(retry_after_crash.len(), 1);
    assert!(matches!(
        retry_after_crash[0],
        SchedulerTrigger::SwarmStallEscalation { .. }
    ));
    let crash_before_cards: Vec<Card> = list_cards(&state_after_crash, "sw-stall-crash-before")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "swarm_stall_unrecovered")
        })
        .collect();
    assert_eq!(
        crash_before_cards.len(),
        1,
        "crash before Card append MUST recover cleanly and append 1 canonical Card"
    );
    clock.advance(5_000);
    assert!(state_after_crash.tick_scheduler().await.is_empty());

    // --- (b2) Exemption: Blocked(BudgetCap) disposition exempts even an in-flight escalation ---
    rpc_ok(
        &state_after_crash,
        "swarm.create",
        json!({
            "swarm_id": "sw-stall-blocked",
            "title": "Blocked Exemption",
            "base_repo_path": ws.to_string_lossy(),
            "stall_timeout_ms": 5_000,
        }),
    )
    .await;
    rpc_ok(
        &state_after_crash,
        "swarm.add",
        json!({
            "swarm_id": "sw-stall-blocked",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;
    drop(state_after_crash);
    let blocked_roster_path = home
        .join("swarms")
        .join("sw-stall-blocked")
        .join("roster.json");
    {
        let mut roster: Value =
            serde_json::from_str(&std::fs::read_to_string(&blocked_roster_path).unwrap()).unwrap();
        roster["members"]["coordinator"]["disposition"] =
            serde_json::to_value(AgentDisposition::Blocked {
                reason: BlockReason::BudgetCap,
            })
            .unwrap();
        std::fs::write(
            &blocked_roster_path,
            serde_json::to_string_pretty(&roster).unwrap(),
        )
        .unwrap();
    }
    let state_blocked = build_state(&home, model, clock.clone(), rng).await;
    for _ in 0..3 {
        clock.advance(5_000);
        assert!(
            state_blocked.tick_scheduler().await.is_empty(),
            "swarm with Blocked(BudgetCap) member MUST NOT false-positive stall-escalate"
        );
    }
}

#[tokio::test]
async fn card_response_honest_delivery_status_reply_to_member_and_user_agent_scope() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(2_000_000));
    let rng = Arc::new(TestRng::new(200));
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("worker received reply", 5, 5, 10),
        text_turn("user-agent received reply", 5, 5, 10),
    ]));
    let state = build_state(&home, model, clock, rng).await;

    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-delivery",
            "title": "Delivery Honesty",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    let added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-delivery",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;
    let worker_sid = added["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Post Card with `reply_to_member = "worker-1"` (from coordinator) -> reply routes to worker-1!
    let posted = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-delivery",
            "from": "coordinator",
            "to": ["user"],
            "reply_to_member": "worker-1",
            "title": "Clarify worker-1",
            "kind": CardKind::Question {
                prompt: "Proceed with option A?".to_owned(),
                choices: vec![
                    CardChoice { id: "yes".to_owned(), label: "Yes".to_owned(), description: None },
                    CardChoice { id: "no".to_owned(), label: "No".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let card_id = posted["card"]["card_id"].as_str().unwrap().to_owned();

    let resp = rpc_ok(
        &state,
        "card.respond",
        json!({
            "swarm_id": "sw-delivery",
            "card_id": card_id,
            "from": "user",
            "selected_choices": ["yes"],
            "next_state": "resolved",
        }),
    )
    .await;
    assert_eq!(resp["delivery_status"].as_str(), Some("resumed"));
    assert_eq!(resp["resumed_targets"], json!(["worker-1"]));
    let projected_card: Card = serde_json::from_value(resp["card"].clone()).unwrap();
    assert_eq!(
        projected_card.responses[0].delivery_status,
        Some(CardAnswerDeliveryStatus::Resumed)
    );
    assert_eq!(
        projected_card.responses[0].resumed_targets,
        vec!["worker-1".to_owned()]
    );
    wait_for_member_waiting(&state, "sw-delivery", "worker-1", &worker_sid, 2).await;

    // 2. Kill worker-1, post another card with `reply_to_member = "worker-1"` -> TargetUnavailable!
    rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-delivery",
            "member": "worker-1",
            "force": true,
        }),
    )
    .await;
    let posted2 = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-delivery",
            "from": "coordinator",
            "to": ["user"],
            "reply_to_member": "worker-1",
            "title": "Dead target",
            "kind": CardKind::Question {
                prompt: "Answer dead worker?".to_owned(),
                choices: vec![
                    CardChoice { id: "ok".to_owned(), label: "OK".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let card_id2 = posted2["card"]["card_id"].as_str().unwrap().to_owned();
    // When worker-1 is killed but coordinator is still live, fallback honestly resumes coordinator!
    let resp2 = rpc_ok(
        &state,
        "card.respond",
        json!({
            "swarm_id": "sw-delivery",
            "card_id": card_id2,
            "from": "user",
            "selected_choices": ["ok"],
            "next_state": "resolved",
        }),
    )
    .await;
    assert_eq!(resp2["delivery_status"].as_str(), Some("resumed"));
    assert_eq!(resp2["resumed_targets"], json!(["coordinator"]));

    // 3. Non-swarm `user-agent` scope Card -> card.respond delivers directly to user-agent session!
    rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-test" }),
    )
    .await;
    let ua_card = rpc_ok(
        &state,
        "card.post",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "from": "chief-of-staff",
            "to": ["user"],
            "title": "User-agent question",
            "kind": CardKind::Question {
                prompt: "Confirm preference?".to_owned(),
                choices: vec![
                    CardChoice { id: "confirm".to_owned(), label: "Confirm".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let ua_card_id = ua_card["card"]["card_id"].as_str().unwrap().to_owned();
    let ua_resp = rpc_ok(
        &state,
        "card.respond",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "card_id": ua_card_id,
            "from": "user",
            "selected_choices": ["confirm"],
            "next_state": "resolved",
        }),
    )
    .await;
    assert_eq!(ua_resp["delivery_status"].as_str(), Some("resumed"));
    assert_eq!(ua_resp["resumed_targets"], json!(["user-agent"]));

    // 4. Remote proxy member (`host_peer: Some(...)`) regression (`#11`):
    //    - NEVER claim local `Resumed` for a remote proxy member!
    //    - When local coordinator is live -> falls back to actually-delivered local coordinator (`Resumed ["coordinator"]`).
    //    - When no eligible local target exists (coordinator killed) -> stays honestly visible in Inbox as `Recorded` (`resumed_targets: []`)!
    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-remote-proxy",
            "title": "Remote Proxy Delivery",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-remote-proxy",
            "requester": "coordinator",
            "name": "worker-remote",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;
    drop(state);

    let remote_roster_path = home
        .join("swarms")
        .join("sw-remote-proxy")
        .join("roster.json");
    {
        let mut roster: Value =
            serde_json::from_str(&std::fs::read_to_string(&remote_roster_path).unwrap()).unwrap();
        roster["members"]["worker-remote"]["host_peer"] =
            json!("1111111111111111111111111111111111111111111111111111111111111111");
        std::fs::write(
            &remote_roster_path,
            serde_json::to_string_pretty(&roster).unwrap(),
        )
        .unwrap();
    }
    let state = build_state(
        &home,
        Arc::new(ScriptedModelClient::new(vec![text_turn(
            "coordinator fallback received",
            5,
            5,
            10,
        )])),
        Arc::new(TestClock::new(2_500_000)),
        Arc::new(TestRng::new(250)),
    )
    .await;

    let remote_card1 = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-remote-proxy",
            "from": "coordinator",
            "to": ["user"],
            "reply_to_member": "worker-remote",
            "title": "Remote proxy with live coordinator",
            "kind": CardKind::Question {
                prompt: "Approve remote step?".to_owned(),
                choices: vec![CardChoice {
                    id: "yes".to_owned(),
                    label: "Yes".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let remote_card1_id = remote_card1["card"]["card_id"].as_str().unwrap().to_owned();
    let remote_resp1 = rpc_ok(
        &state,
        "card.respond",
        json!({
            "swarm_id": "sw-remote-proxy",
            "card_id": remote_card1_id,
            "from": "user",
            "selected_choices": ["yes"],
            "next_state": "resolved",
        }),
    )
    .await;
    assert_eq!(remote_resp1["delivery_status"].as_str(), Some("resumed"));
    assert_eq!(remote_resp1["resumed_targets"], json!(["coordinator"]));
    // Wait for the resumed local coordinator turn to finish before mutating persisted roster on disk.
    let remote_status = rpc_ok(
        &state,
        "swarm.status",
        json!({ "swarm_id": "sw-remote-proxy" }),
    )
    .await;
    let remote_coord_sid = remote_status["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    wait_for_member_waiting(
        &state,
        "sw-remote-proxy",
        "coordinator",
        &remote_coord_sid,
        2,
    )
    .await;

    // Now mark coordinator as killed in persisted roster (simulating unreachable/terminated
    // coordinator) so ONLY the remote proxy (`host_peer.is_some()`) is non-killed, then reload!
    drop(state);
    {
        let mut roster: Value =
            serde_json::from_str(&std::fs::read_to_string(&remote_roster_path).unwrap()).unwrap();
        roster["members"]["coordinator"]["state"] = json!("killed");
        std::fs::write(
            &remote_roster_path,
            serde_json::to_string_pretty(&roster).unwrap(),
        )
        .unwrap();
    }
    let state = build_state(
        &home,
        Arc::new(ScriptedModelClient::new(vec![])),
        Arc::new(TestClock::new(2_600_000)),
        Arc::new(TestRng::new(260)),
    )
    .await;
    let remote_card2 = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-remote-proxy",
            "from": "user",
            "to": ["user"],
            "reply_to_member": "worker-remote",
            "title": "Remote proxy with zero local recipients",
            "kind": CardKind::Question {
                prompt: "Unreachable remote proxy?".to_owned(),
                choices: vec![CardChoice {
                    id: "yes".to_owned(),
                    label: "Yes".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let remote_card2_id = remote_card2["card"]["card_id"].as_str().unwrap().to_owned();
    let remote_resp2 = rpc_ok(
        &state,
        "card.respond",
        json!({
            "swarm_id": "sw-remote-proxy",
            "card_id": remote_card2_id,
            "from": "user",
            "selected_choices": ["yes"],
            "next_state": "resolved",
        }),
    )
    .await;
    assert_eq!(remote_resp2["delivery_status"].as_str(), Some("recorded"));
    assert_eq!(remote_resp2["resumed_targets"], json!([]));
    // Verify the unresumed item remains HONESTLY VISIBLE in Inbox with `answer_delivery_status = "recorded"`!
    let inbox_val = rpc_ok(&state, "inbox.list", json!({})).await;
    let inbox: InboxProjectionSnapshot =
        serde_json::from_value(inbox_val["projection"].clone()).unwrap();
    let recorded_item = inbox
        .items
        .iter()
        .find(|i| i.card_id.as_deref() == Some(remote_card2_id.as_str()))
        .expect("unresumed remote-proxy response MUST stay visible in Inbox");
    assert_eq!(
        recorded_item
            .metadata
            .get("answer_delivery_status")
            .map(String::as_str),
        Some("recorded")
    );
}

#[tokio::test]
async fn project_sealed_boundary_enforced_fail_closed_and_positive_inbox_hint() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(3_000_000));
    let rng = Arc::new(TestRng::new(300));
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let state = build_state(&home, model, clock, rng).await;

    // Create one Sealed project and one standard (Federated) project.
    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "vault",
            "title": "Vault Sealed",
            "repo_path": ws.to_string_lossy(),
            "inherit_global_mcp": false,
            "cos": {
                "enabled": false,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
            },
        }),
    )
    .await;
    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "open-proj",
            "title": "Open Project",
            "repo_path": ws.to_string_lossy(),
            "cos": {
                "enabled": false,
                "boundary": "standard",
            },
        }),
    )
    .await;

    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-vault",
            "title": "Vault Swarm",
            "project": "vault",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-open",
            "title": "Open Swarm",
            "project": "open-proj",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;

    let vault_card = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-vault",
            "from": "coordinator",
            "to": ["user"],
            "title": "Vault Question",
            "kind": CardKind::Question {
                prompt: "Sensitive decision?".to_owned(),
                choices: vec![
                    CardChoice { id: "a".to_owned(), label: "A".to_owned(), description: None },
                    CardChoice { id: "b".to_owned(), label: "B".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: false,
            }
        }),
    )
    .await;
    let vault_card_id = vault_card["card"]["card_id"].as_str().unwrap().to_owned();

    let open_card = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-open",
            "from": "coordinator",
            "to": ["user"],
            "title": "Open Question",
            "kind": CardKind::Question {
                prompt: "Normal decision?".to_owned(),
                choices: vec![
                    CardChoice { id: "x".to_owned(), label: "X".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: false,
            }
        }),
    )
    .await;
    let open_card_id = open_card["card"]["card_id"].as_str().unwrap().to_owned();

    // 1. inbox.list tags `project_sealed = "true"` strictly as a positive hint on sealed project cards.
    let inbox_val = rpc_ok(&state, "inbox.list", json!({})).await;
    let inbox: InboxProjectionSnapshot =
        serde_json::from_value(inbox_val["projection"].clone()).unwrap();
    let vault_item = inbox
        .items
        .iter()
        .find(|i| i.card_id.as_deref() == Some(vault_card_id.as_str()))
        .expect("vault card in inbox");
    assert_eq!(
        vault_item
            .metadata
            .get("project_sealed")
            .map(String::as_str),
        Some("true")
    );
    let open_item = inbox
        .items
        .iter()
        .find(|i| i.card_id.as_deref() == Some(open_card_id.as_str()))
        .expect("open card in inbox");
    assert!(!open_item.metadata.contains_key("project_sealed"));

    // 2. card.promote across sealed boundary (out of vault OR into vault) fails closed!
    let promote_out = rpc_err(
        &state,
        "card.promote",
        json!({
            "source_scope_id": "sw-vault",
            "card_id": vault_card_id,
            "target_scope_id": "sw-open",
            "from": "user",
        }),
    )
    .await;
    assert_eq!(promote_out.code, error_codes::INVALID_STATE);

    let promote_in = rpc_err(
        &state,
        "card.promote",
        json!({
            "source_scope_id": "sw-open",
            "card_id": open_card_id,
            "target_scope_id": "sw-vault",
            "from": "user",
        }),
    )
    .await;
    assert_eq!(promote_in.code, error_codes::INVALID_STATE);

    // 3. cos.prompt from Global CoS targeting a Sealed project fails closed!
    rpc_ok(&state, "cos.enable", json!({ "project": "vault" })).await;
    let ua_init = rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-sealed" }),
    )
    .await;
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let global_cos_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let ask_err = rpc_err(
        &state,
        "cos.prompt",
        json!({
            "cos_id": "cos.vault",
            "prompt": "Summarize secrets",
            "caller_token": global_cos_token,
        }),
    )
    .await;
    assert!(
        matches!(
            ask_err.code,
            error_codes::SECURITY_DENIED | error_codes::INVALID_STATE | error_codes::NOT_FOUND
        ),
        "cos.prompt targeting Sealed project must fail closed, got: {ask_err:?}"
    );

    // 4. inbox.list called by an Agent caller (Global CoS) MUST NOT leak any Sealed project card
    //    or Sealed project counts!
    let agent_inbox_val = rpc_ok(
        &state,
        "inbox.list",
        json!({ "caller_token": global_cos_token }),
    )
    .await;
    let agent_inbox: InboxProjectionSnapshot =
        serde_json::from_value(agent_inbox_val["projection"].clone()).unwrap();
    assert!(
        !agent_inbox
            .items
            .iter()
            .any(|i| i.card_id.as_deref() == Some(vault_card_id.as_str())),
        "Sealed project card MUST NOT leak into Agent caller inbox.list"
    );
    assert!(
        agent_inbox
            .items
            .iter()
            .any(|i| i.card_id.as_deref() == Some(open_card_id.as_str())),
        "Standard project card should remain visible to Global CoS inbox.list"
    );
}

#[tokio::test]
async fn user_agent_budget_hook_schedule_policy_and_orphaned_worker_escalation() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(4_000_000));
    let rng = Arc::new(TestRng::new(400));
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("hello owner", 60, 40, 100),
        error_turn("provider 503 outage"),
    ]));
    let state = build_state(&home, model.clone(), clock.clone(), rng.clone()).await;

    // 1. Initialize user-agent with ZERO new default caps -> existing owner prompt succeeds cleanly!
    let ua = rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-test" }),
    )
    .await;
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();
    let ok_prompt = rpc_ok(
        &state,
        "user_agent.prompt",
        json!({ "prompt": "Say hello", "wait": true }),
    )
    .await;
    assert!(ok_prompt["session_id"].as_str().is_some());

    // 2. schedule.create rejects agent callers targeting user-agent, preserves HumanOperator!
    let agent_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let sched_denied = rpc_err(
        &state,
        "schedule.create",
        json!({
            "session_id": ua_sid,
            "kind": "once",
            "duration_ms": 60_000,
            "prompt": "autonomous briefing",
            "caller_token": agent_token,
        }),
    )
    .await;
    assert_eq!(sched_denied.code, error_codes::SECURITY_DENIED);

    let sched_owner = rpc_ok(
        &state,
        "schedule.create",
        json!({
            "session_id": ua_sid,
            "kind": "once",
            "duration_ms": 60_000,
            "prompt": "owner-created reminder",
        }),
    )
    .await;
    assert!(sched_owner["schedule"]["id"].as_str().is_some());

    // 3. Existing configured ScopePolicy.token_budget on `user-agent` is enforced fail-closed
    //    AND emits 1 deduplicated @user Alert Card (`user_agent_token_budget_exhausted`).
    drop(state);
    let scopes_path = epsilon_core::ScopeStore::store_path(&home.to_string_lossy());
    {
        let mut scopes_json: Value =
            serde_json::from_str(&std::fs::read_to_string(&scopes_path).unwrap()).unwrap();
        scopes_json["scopes"][USER_AGENT_SCOPE_ID]["policy"]["token_budget"] = json!({
            "max_total_tokens": 100,
            "spent_total_tokens": 100,
            "spent_prompt_tokens": 60,
            "spent_output_tokens": 40,
        });
        std::fs::write(
            &scopes_path,
            serde_json::to_string_pretty(&scopes_json).unwrap(),
        )
        .unwrap();
    }
    let state = build_state(&home, model, clock, rng).await;

    let blocked1 = rpc_err(
        &state,
        "user_agent.prompt",
        json!({ "prompt": "exceeds budget 1", "wait": true }),
    )
    .await;
    assert!(
        matches!(
            blocked1.code,
            error_codes::INVALID_STATE | error_codes::MODEL_ERROR
        ),
        "exceeded user-agent budget must fail closed, got: {blocked1:?}"
    );
    let blocked2 = rpc_err(
        &state,
        "user_agent.prompt",
        json!({ "prompt": "exceeds budget 2", "wait": true }),
    )
    .await;
    assert!(
        matches!(
            blocked2.code,
            error_codes::INVALID_STATE | error_codes::MODEL_ERROR
        ),
        "repeated exceeded user-agent budget must fail closed, got: {blocked2:?}"
    );

    let ua_budget_alerts: Vec<Card> = list_cards(&state, USER_AGENT_SCOPE_ID)
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "user_agent_token_budget_exhausted")
        })
        .collect();
    assert_eq!(
        ua_budget_alerts.len(),
        1,
        "repeated budget blocks MUST emit exactly 1 deduplicated @user Alert Card"
    );

    // 4. Orphaned worker (live coordinator killed) hitting TurnOutcome::Error emits 1 deduplicated
    //    @user Alert Card (`worker_orphaned_fault`) instead of vanishing silently!
    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-orphan",
            "title": "Orphaned Worker",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    let worker = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-orphan",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;
    let worker_sid = worker["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Mark coordinator killed in persisted roster (simulating unreachable/dead coordinator) so
    // worker-1 has NO live parent/coordinator to receive its fault alert, then reload!
    drop(state);
    let orphan_roster_path = home.join("swarms").join("sw-orphan").join("roster.json");
    {
        let mut roster: Value =
            serde_json::from_str(&std::fs::read_to_string(&orphan_roster_path).unwrap()).unwrap();
        roster["members"]["coordinator"]["state"] = json!("killed");
        std::fs::write(
            &orphan_roster_path,
            serde_json::to_string_pretty(&roster).unwrap(),
        )
        .unwrap();
    }
    let state = build_state(
        &home,
        Arc::new(ScriptedModelClient::new(vec![error_turn(
            "fatal invalid model request",
        )])),
        Arc::new(TestClock::new(4_100_000)),
        Arc::new(TestRng::new(410)),
    )
    .await;
    // Trigger worker-1 turn which hits scripted non-transient model error.
    rpc_ok(
        &state,
        "session.prompt",
        json!({
            "session_id": worker_sid,
            "text": "do work",
        }),
    )
    .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let alerts: Vec<Card> = list_cards(&state, "sw-orphan")
            .await
            .into_iter()
            .filter(|c| {
                matches!(&c.kind, CardKind::Alert { code, .. } if code == "worker_orphaned_fault")
            })
            .collect();
        if !alerts.is_empty() {
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].reply_to_member.as_deref(), Some("worker-1"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for worker_orphaned_fault @user Alert Card"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn scoped_dedup_isolation_prevents_suppression_across_kind_audience_and_caller() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(5_000_000));
    let rng = Arc::new(TestRng::new(500));
    let model = Arc::new(ScriptedModelClient::new(vec![error_turn(
        "fatal coordinator auth failure",
    )]));
    let state = build_state(&home, model, clock, rng).await;

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-dedup",
            "title": "Scoped Dedup Isolation",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-dedup",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;

    // 1. Adversarial/accidental caller squatting on the exact daemon escalation dedup_key
    //    `blocker:sw-dedup:<coord_sid>:rewind_budget_exhausted` MUST NOT suppress the real
    //    daemon `"system"` Alert Card!
    let squatted_key = format!("blocker:sw-dedup:{coord_sid}:rewind_budget_exhausted");
    rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-dedup",
            "from": "worker-1",
            "to": ["user"],
            "dedup_key": squatted_key,
            "title": "Squatted alert",
            "kind": CardKind::Alert {
                severity: epsilon_proto::AlertSeverity::Info,
                code: "hard_blocker_needs_owner".to_owned(),
                summary: "worker squatted key".to_owned(),
                details: std::collections::BTreeMap::new(),
            }
        }),
    )
    .await;

    // Trigger real daemon hard-blocker escalation -> system Alert with the exact squatted key.
    rpc_ok(
        &state,
        "agent.set_disposition",
        json!({
            "session_id": coord_sid,
            "disposition": AgentDisposition::Blocked {
                reason: BlockReason::RewindBudgetExhausted,
            },
        }),
    )
    .await;

    let cards = list_cards(&state, "sw-dedup").await;
    let system_alerts: Vec<&Card> = cards
        .iter()
        .filter(|c| {
            c.from == epsilon_core::SYSTEM_ACTOR_NAME
                && c.dedup_key.as_deref() == Some(squatted_key.as_str())
        })
        .collect();
    assert_eq!(
        system_alerts.len(),
        1,
        "ordinary caller squatted dedup_key MUST NOT suppress daemon system Alert"
    );

    // 2. Same caller + same dedup_key, DIFFERENT recipient audience (`coordinator` vs `user`):
    //    coordinator-only Alert MUST NOT suppress `@user`-directed Alert!
    let c_coord = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-dedup",
            "from": "coordinator",
            "to": ["coordinator"],
            "dedup_key": "incident-42",
            "title": "Internal alert",
            "kind": CardKind::Alert {
                severity: epsilon_proto::AlertSeverity::Warning,
                code: "check_failed".to_owned(),
                summary: "internal".to_owned(),
                details: std::collections::BTreeMap::new(),
            }
        }),
    )
    .await;
    let c_user_alert = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-dedup",
            "from": "coordinator",
            "to": ["user"],
            "dedup_key": "incident-42",
            "title": "Owner alert",
            "kind": CardKind::Alert {
                severity: epsilon_proto::AlertSeverity::Warning,
                code: "check_failed".to_owned(),
                summary: "owner alert".to_owned(),
                details: std::collections::BTreeMap::new(),
            }
        }),
    )
    .await;
    assert_ne!(c_coord["card_id"], c_user_alert["card_id"]);
    assert_ne!(c_user_alert["deduplicated"], json!(true));

    // 3. Same caller + same audience (`user`) + same dedup_key, DIFFERENT CardKind (`Alert` vs
    //    `Question`): Alert MUST NOT suppress an owner-directed Question!
    let c_user_question = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-dedup",
            "from": "coordinator",
            "to": ["user"],
            "dedup_key": "incident-42",
            "title": "Owner question",
            "kind": CardKind::Question {
                prompt: "How should we proceed on incident 42?".to_owned(),
                choices: vec![CardChoice {
                    id: "retry".to_owned(),
                    label: "Retry".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    assert_ne!(c_user_alert["card_id"], c_user_question["card_id"]);
    assert_ne!(c_user_question["deduplicated"], json!(true));

    // 4. Legitimate exact duplicate (same caller + same kind + same audience + same dedup_key)
    //    IS deduplicated idempotently!
    let c_user_question_dup = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-dedup",
            "from": "coordinator",
            "to": ["user"],
            "dedup_key": "incident-42",
            "title": "Owner question retry",
            "kind": CardKind::Question {
                prompt: "How should we proceed on incident 42?".to_owned(),
                choices: vec![CardChoice {
                    id: "retry".to_owned(),
                    label: "Retry".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    assert_eq!(c_user_question_dup["card_id"], c_user_question["card_id"]);
    assert_eq!(c_user_question_dup["deduplicated"], json!(true));

    // 5. Same scoped isolation holds on non-swarm Scope Boards (`user-agent`) too!
    rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-dedup" }),
    )
    .await;
    let sc_alert = rpc_ok(
        &state,
        "card.post",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "from": "chief-of-staff",
            "to": ["user"],
            "dedup_key": "scope-inc-1",
            "title": "Scope alert",
            "kind": CardKind::Alert {
                severity: epsilon_proto::AlertSeverity::Warning,
                code: "scope_warn".to_owned(),
                summary: "warn".to_owned(),
                details: std::collections::BTreeMap::new(),
            }
        }),
    )
    .await;
    let sc_q = rpc_ok(
        &state,
        "card.post",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "from": "chief-of-staff",
            "to": ["user"],
            "dedup_key": "scope-inc-1",
            "title": "Scope question",
            "kind": CardKind::Question {
                prompt: "Confirm scope action?".to_owned(),
                choices: vec![CardChoice {
                    id: "yes".to_owned(),
                    label: "Yes".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    assert_ne!(sc_alert["card_id"], sc_q["card_id"]);
    assert_ne!(sc_q["deduplicated"], json!(true));
    let sc_q_dup = rpc_ok(
        &state,
        "card.post",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "from": "chief-of-staff",
            "to": ["user"],
            "dedup_key": "scope-inc-1",
            "title": "Scope question dup",
            "kind": CardKind::Question {
                prompt: "Confirm scope action?".to_owned(),
                choices: vec![CardChoice {
                    id: "yes".to_owned(),
                    label: "Yes".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    assert_eq!(sc_q_dup["card_id"], sc_q["card_id"]);
    assert_eq!(sc_q_dup["deduplicated"], json!(true));
}

#[tokio::test]
async fn production_hard_blocker_coordinator_fault_and_explicit_bounded_exhaustion_cards() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(6_000_000));
    let rng = Arc::new(TestRng::new(600));
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let state = build_state(&home, model, clock, rng).await;

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-prod-esc",
            "title": "Production Escalation Paths",
            "base_repo_path": ws.to_string_lossy(),
        }),
    )
    .await;
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Real production path: `agent.set_disposition` transitioning coordinator into structured
    //    hard blocker `Blocked(RewindBudgetExhausted)` emits 1 canonical deduplicated `@user` Alert
    //    Card (idempotent across repeated calls).
    for _ in 0..2 {
        rpc_ok(
            &state,
            "agent.set_disposition",
            json!({
                "session_id": coord_sid,
                "disposition": AgentDisposition::Blocked {
                    reason: BlockReason::RewindBudgetExhausted,
                },
            }),
        )
        .await;
    }
    let blocker_alerts: Vec<Card> = list_cards(&state, "sw-prod-esc")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "hard_blocker_needs_owner")
        })
        .collect();
    assert_eq!(
        blocker_alerts.len(),
        1,
        "repeated hard-blocker disposition updates MUST yield exactly 1 canonical @user Alert Card"
    );

    // 3. Explicit authorized Card path for bounded verification/review exhaustion (not inferred
    //    from prose): calling `card.post` with `to: ["user"]` and an explicit incident `dedup_key`
    //    idempotently produces 1 canonical visible `@user` Inbox item.
    let ex1 = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-prod-esc",
            "from": "coordinator",
            "to": ["user"],
            "dedup_key": "verify_exhausted:sw-prod-esc:slice-1",
            "title": "Bounded maker fix rounds exhausted (3/3)",
            "kind": CardKind::Question {
                prompt: "3/3 maker fix rounds exhausted on slice-1. Approve root-cause option?".to_owned(),
                choices: vec![
                    CardChoice { id: "option_a".to_owned(), label: "Option A".to_owned(), description: None },
                    CardChoice { id: "pause".to_owned(), label: "Pause slice".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let ex2 = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-prod-esc",
            "from": "coordinator",
            "to": ["user"],
            "dedup_key": "verify_exhausted:sw-prod-esc:slice-1",
            "title": "Bounded maker fix rounds exhausted (3/3)",
            "kind": CardKind::Question {
                prompt: "3/3 maker fix rounds exhausted on slice-1. Approve root-cause option?".to_owned(),
                choices: vec![
                    CardChoice { id: "option_a".to_owned(), label: "Option A".to_owned(), description: None },
                    CardChoice { id: "pause".to_owned(), label: "Pause slice".to_owned(), description: None },
                ],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    assert_eq!(ex1["card_id"], ex2["card_id"]);
    assert_eq!(ex2["deduplicated"], json!(true));

    // Verify canonical incident items are visibly projected in Attention Inbox!
    let inbox_val = rpc_ok(&state, "inbox.list", json!({})).await;
    let inbox: InboxProjectionSnapshot =
        serde_json::from_value(inbox_val["projection"].clone()).unwrap();
    let visible_ids: Vec<&str> = inbox
        .items
        .iter()
        .filter_map(|i| i.card_id.as_deref())
        .collect();
    assert!(visible_ids.contains(&blocker_alerts[0].card_id.as_str()));
    assert!(visible_ids.contains(&ex1["card_id"].as_str().unwrap()));
}

#[tokio::test]
async fn two_peer_remote_inbox_enforces_pre_count_sealed_and_unclassified_containment_for_agents() {
    let tmp_a = TempDir::new().unwrap();
    let home_a = tmp_a.path().join("home");
    let ws_a = tmp_a.path().join("ws");
    std::fs::create_dir_all(&home_a).unwrap();
    std::fs::create_dir_all(&ws_a).unwrap();

    let tmp_b = TempDir::new().unwrap();
    let home_b = tmp_b.path().join("home");
    let ws_b = tmp_b.path().join("ws");
    std::fs::create_dir_all(&home_b).unwrap();
    std::fs::create_dir_all(&ws_b).unwrap();

    let clock = Arc::new(TestClock::new(7_000_000));

    let cfg_a = DaemonConfig::for_home_dir(&home_a)
        .with_clock(clock.clone())
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let server_a = epsilon_daemon::DaemonServer::bind(cfg_a)
        .await
        .expect("bind daemon A");
    let state_a = server_a.state().clone();
    let running_a = server_a.spawn();

    let cfg_b = DaemonConfig::for_home_dir(&home_b)
        .with_clock(clock.clone())
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let server_b = epsilon_daemon::DaemonServer::bind(cfg_b)
        .await
        .expect("bind daemon B");
    let state_b = server_b.state().clone();
    let running_b = server_b.spawn();

    let init_a = rpc_ok(&state_a, "mesh.init", json!({ "label": "node-a" })).await;
    let peer_b_id = rpc_ok(&state_b, "mesh.bus.id", json!({})).await["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let inv = rpc_ok(
        &state_a,
        "mesh.invite",
        json!({
            "peer_id": peer_b_id,
            "label": "node-b",
            "trust_tier": "dev_server",
            "can_enroll_ephemeral": false,
            "ttl_ms": 3_600_000,
        }),
    )
    .await;
    let joined_b = rpc_ok(&state_b, "mesh.join", json!({ "token": inv["token"] })).await;
    rpc_ok(
        &state_a,
        "mesh.pair",
        json!({
            "cert": inv["token"]["issued_cert"],
            "direct_addrs": joined_b["bound_addrs"],
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "mesh.pair",
        json!({
            "cert": init_a["node_cert"],
            "direct_addrs": init_a["bound_addrs"],
        }),
    )
    .await;

    // On remote peer B: create 1 Sealed project (`vault-remote`), 1 Standard project
    // (`open-remote`), and 1 unclassified swarm (no project!).
    rpc_ok(
        &state_b,
        "project.create",
        json!({
            "slug": "vault-remote",
            "title": "Remote Vault",
            "repo_path": ws_b.to_string_lossy(),
            "inherit_global_mcp": false,
            "cos": {
                "enabled": false,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
            },
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "project.create",
        json!({
            "slug": "open-remote",
            "title": "Remote Open",
            "repo_path": ws_b.to_string_lossy(),
            "cos": {
                "enabled": false,
                "boundary": "standard",
            },
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "swarm.create",
        json!({
            "swarm_id": "sw-vault-remote",
            "title": "Vault Remote Swarm",
            "project": "vault-remote",
            "base_repo_path": ws_b.to_string_lossy(),
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "swarm.create",
        json!({
            "swarm_id": "sw-open-remote",
            "title": "Open Remote Swarm",
            "project": "open-remote",
            "base_repo_path": ws_b.to_string_lossy(),
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "swarm.create",
        json!({
            "swarm_id": "sw-unclassified-remote",
            "title": "Unclassified Remote Swarm",
            "base_repo_path": ws_b.to_string_lossy(),
        }),
    )
    .await;

    let vault_q = rpc_ok(
        &state_b,
        "card.post",
        json!({
            "swarm_id": "sw-vault-remote",
            "from": "coordinator",
            "to": ["user"],
            "title": "TOP SECRET VAULT QUESTION",
            "kind": CardKind::Question {
                prompt: "Approve secret vault action?".to_owned(),
                choices: vec![CardChoice { id: "yes".to_owned(), label: "Yes".to_owned(), description: None }],
                multi_select: false,
                allow_freeform: false,
            }
        }),
    )
    .await;
    let vault_card_id = vault_q["card"]["card_id"].as_str().unwrap().to_owned();

    let open_q = rpc_ok(
        &state_b,
        "card.post",
        json!({
            "swarm_id": "sw-open-remote",
            "from": "coordinator",
            "to": ["user"],
            "title": "STANDARD OPEN QUESTION",
            "kind": CardKind::Question {
                prompt: "Approve standard rollout?".to_owned(),
                choices: vec![CardChoice { id: "go".to_owned(), label: "Go".to_owned(), description: None }],
                multi_select: false,
                allow_freeform: false,
            }
        }),
    )
    .await;
    let open_card_id = open_q["card"]["card_id"].as_str().unwrap().to_owned();

    let unclass_q = rpc_ok(
        &state_b,
        "card.post",
        json!({
            "swarm_id": "sw-unclassified-remote",
            "from": "coordinator",
            "to": ["user"],
            "title": "UNCLASSIFIED SWARM QUESTION",
            "kind": CardKind::Question {
                prompt: "Unclassified question?".to_owned(),
                choices: vec![CardChoice { id: "ok".to_owned(), label: "OK".to_owned(), description: None }],
                multi_select: false,
                allow_freeform: false,
            }
        }),
    )
    .await;
    let unclass_card_id = unclass_q["card"]["card_id"].as_str().unwrap().to_owned();

    // Seed a pending ApprovalRecord on the remote Sealed project `vault-remote` as well to prove
    // raw approvals + `pending_count` + `remote_nodes[].item_count` are ALL contained for agents!
    let approvals_path_b = home_b.join("mesh").join("approvals.jsonl");
    let sealed_approval_id = "apr-remote-vault-secret";
    let req = epsilon_proto::RemoteDispatchRequest {
        dispatch_id: "disp-vault-secret-1".to_owned(),
        requester_peer: epsilon_proto::PeerId::parse(&peer_b_id).unwrap(),
        target_peer: epsilon_proto::PeerId::parse(&peer_b_id).unwrap(),
        swarm_id: epsilon_proto::SwarmId::from("sw-vault-remote"),
        project: epsilon_proto::ProjectSlug::parse("vault-remote").unwrap(),
        op: epsilon_proto::RemoteDispatchOp::KillMember {
            swarm_id: epsilon_proto::SwarmId::from("sw-vault-remote"),
            member_name: "secret-vault-worker".to_owned(),
            force: false,
            recursive: false,
        },
        issued_at_ms: 7_000_000,
        expires_at_ms: 9_000_000,
        payload_sha256_hex: "00".repeat(32),
        signature_hex: "00".repeat(64),
    };
    let approval_rec = epsilon_proto::ApprovalRecord {
        approval_id: sealed_approval_id.to_owned(),
        dispatch_id: req.dispatch_id.clone(),
        requester_peer: req.requester_peer.clone(),
        requester_label: "dev-box".to_owned(),
        requester_tier: epsilon_proto::NodeTrustTier::DevServer,
        swarm_id: req.swarm_id.clone(),
        project: req.project.clone(),
        op_summary: "kill member secret-vault-worker".to_owned(),
        payload_sha256_hex: req.payload_sha256_hex.clone(),
        request: req,
        status: epsilon_proto::ApprovalStatus::Pending,
        created_at_ms: 7_000_000,
        expires_at_ms: 9_000_000,
        decided_at_ms: None,
        decided_by: None,
    };
    let mut entry = serde_json::to_value(&approval_rec).unwrap();
    entry["kind"] = json!("enqueued");
    std::fs::create_dir_all(approvals_path_b.parent().unwrap()).unwrap();
    std::fs::write(&approvals_path_b, format!("{}\n", entry)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&approvals_path_b, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    // 1. HumanOperator on node A sees ALL 4 remote items (3 cards + 1 Sealed approval),
    //    exact remote_nodes[].item_count == 4, and pending_count == 1!
    let human_inbox = rpc_ok(
        &state_a,
        "inbox.list",
        json!({ "include_remote": true, "remote_timeout_ms": 5_000 }),
    )
    .await;
    assert_eq!(
        human_inbox["remote_nodes"][0]["ok"],
        json!(true),
        "remote_nodes: {}",
        human_inbox["remote_nodes"]
    );
    assert_eq!(human_inbox["remote_nodes"][0]["item_count"], json!(4));
    assert_eq!(human_inbox["pending_count"], json!(1));
    let human_str = human_inbox.to_string();
    assert!(human_str.contains("TOP SECRET VAULT QUESTION"));
    assert!(human_str.contains("secret-vault-worker"));
    assert!(human_str.contains(sealed_approval_id));
    assert!(human_str.contains("STANDARD OPEN QUESTION"));
    assert!(human_str.contains("UNCLASSIFIED SWARM QUESTION"));

    // 2. Global CoS (`user-agent`) on node A:
    //    - Sees POSITIVE authorized `Standard` remote item (`STANDARD OPEN QUESTION`)!
    //    - OMITS `Sealed` (`TOP SECRET VAULT QUESTION`) AND unclassified (`UNCLASSIFIED SWARM
    //      QUESTION`) titles, IDs, open_cards, items, metadata, AND pre-filter counts
    //      (`remote_nodes[0].item_count == 1`, `open_cards_count == 1`)!
    let ua_a = rpc_ok(&state_a, "user_agent.init", json!({ "server_id": "srv-a" })).await;
    let ua_sid_a = ua_a["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let global_cos_token = state_a.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid_a.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let gcos_inbox = rpc_ok(
        &state_a,
        "inbox.list",
        json!({
            "include_remote": true,
            "remote_timeout_ms": 5_000,
            "caller_token": global_cos_token,
        }),
    )
    .await;
    assert_eq!(gcos_inbox["remote_nodes"][0]["ok"], json!(true));
    assert_eq!(
        gcos_inbox["remote_nodes"][0]["item_count"],
        json!(1),
        "Global CoS remote_nodes[].item_count MUST reflect post-containment count (1 Standard only), got: {gcos_inbox}"
    );
    assert_eq!(gcos_inbox["open_cards_count"], json!(1));
    assert_eq!(gcos_inbox["pending_count"], json!(0));
    assert_eq!(
        gcos_inbox["verified_standard_projects"],
        json!(["open-remote"]),
        "verified_standard_projects must contain ONLY positively verified visible Standard projects"
    );
    let gcos_proj_items = gcos_inbox["projection"]["items"].as_array().unwrap();
    assert_eq!(gcos_proj_items.len(), 1);
    assert!(
        gcos_proj_items[0]["metadata"]
            .get("project_sealed")
            .is_none(),
        "project_sealed must remain ABSENT on Standard items"
    );
    let gcos_str = gcos_inbox.to_string();
    assert!(gcos_str.contains("STANDARD OPEN QUESTION"));
    assert!(gcos_str.contains(&open_card_id));
    assert!(!gcos_str.contains("TOP SECRET VAULT QUESTION"));
    assert!(!gcos_str.contains("secret-vault-worker"));
    assert!(!gcos_str.contains(sealed_approval_id));
    assert!(!gcos_str.contains(&vault_card_id));
    assert!(!gcos_str.contains("vault-remote"));
    assert!(!gcos_str.contains("UNCLASSIFIED SWARM QUESTION"));
    assert!(!gcos_str.contains(&unclass_card_id));

    // 3. Ordinary Agent on node A (unrelated local swarm):
    //    - OMITS ALL remote Sealed, other-project Standard, and unclassified items AND counts
    //      (`remote_nodes[0].item_count == 0`, `open_cards_count == 0`, `pending_count == 0`)!
    let local_sw = rpc_ok(
        &state_a,
        "swarm.create",
        json!({
            "swarm_id": "sw-local-agent",
            "title": "Local Agent Swarm",
            "base_repo_path": ws_a.to_string_lossy(),
        }),
    )
    .await;
    let local_coord_sid = local_sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ordinary_agent_token = state_a.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(local_coord_sid.as_str()),
        scope_id: ScopeId::new("sw-local-agent").unwrap(),
        swarm_id: Some(epsilon_proto::SwarmId::from("sw-local-agent")),
        member_name: Some("coordinator".to_owned()),
        role_or_skill: "coordinator".to_owned(),
    });
    let agent_inbox = rpc_ok(
        &state_a,
        "inbox.list",
        json!({
            "include_remote": true,
            "remote_timeout_ms": 5_000,
            "caller_token": ordinary_agent_token,
        }),
    )
    .await;
    assert_eq!(agent_inbox["remote_nodes"][0]["ok"], json!(true));
    assert_eq!(agent_inbox["remote_nodes"][0]["item_count"], json!(0));
    assert_eq!(agent_inbox["open_cards_count"], json!(0));
    assert_eq!(agent_inbox["pending_count"], json!(0));
    let agent_str = agent_inbox.to_string();
    assert!(!agent_str.contains("TOP SECRET VAULT QUESTION"));
    assert!(!agent_str.contains("secret-vault-worker"));
    assert!(!agent_str.contains(sealed_approval_id));
    assert!(!agent_str.contains("STANDARD OPEN QUESTION"));
    assert!(!agent_str.contains("UNCLASSIFIED SWARM QUESTION"));
    assert!(!agent_str.contains(&vault_card_id));
    assert!(!agent_str.contains(&open_card_id));
    assert!(!agent_str.contains(&unclass_card_id));

    let _ = running_a.shutdown().await;
    let _ = running_b.shutdown().await;
}

/// Regression test for ADR 0015 Review Must-Fix #1 & #2 (`#59` / `#60`):
/// - BOTH Global CoS (`user-agent`) AND ordinary swarm-worker `CallerKind::Agent` calls to remote
///   `inbox.triage` (with `recommendation` and without) MUST fail closed with `INVALID_STATE`
///   BEFORE local `card_triage.jsonl` persistence or remote forwarding.
/// - BOTH Global CoS (`user-agent`) AND ordinary swarm-worker `CallerKind::Agent` calls to remote
///   `inbox.respond` MUST fail closed with `INVALID_STATE` BEFORE remote forwarding.
/// - `HumanOperator` (no `caller_token`) remote `inbox.triage` and remote `inbox.respond` MUST
///   continue to succeed cleanly.
#[tokio::test]
async fn remote_inbox_triage_and_respond_reject_all_agent_callers_while_preserving_human_operator()
{
    let tmp = TempDir::new().unwrap();
    let home_a = tmp.path().join("home-a");
    let home_b = tmp.path().join("home-b");
    let ws_a = tmp.path().join("ws-a");
    let ws_b = tmp.path().join("ws-b");
    std::fs::create_dir_all(&home_a).unwrap();
    std::fs::create_dir_all(&home_b).unwrap();
    std::fs::create_dir_all(&ws_a).unwrap();
    std::fs::create_dir_all(&ws_b).unwrap();

    let clock = Arc::new(TestClock::new(8_000_000));
    let cfg_a = DaemonConfig::for_home_dir(&home_a)
        .with_clock(clock.clone())
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let server_a = epsilon_daemon::DaemonServer::bind(cfg_a)
        .await
        .expect("bind daemon A");
    let state_a = server_a.state().clone();
    let running_a = server_a.spawn();

    let cfg_b = DaemonConfig::for_home_dir(&home_b)
        .with_clock(clock.clone())
        .with_model(Arc::new(ScriptedModelClient::new(vec![])))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let server_b = epsilon_daemon::DaemonServer::bind(cfg_b)
        .await
        .expect("bind daemon B");
    let state_b = server_b.state().clone();
    let running_b = server_b.spawn();

    let init_a = rpc_ok(&state_a, "mesh.init", json!({ "label": "node-a" })).await;
    let peer_b_id = rpc_ok(&state_b, "mesh.bus.id", json!({})).await["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let inv = rpc_ok(
        &state_a,
        "mesh.invite",
        json!({
            "peer_id": peer_b_id,
            "label": "node-b",
            "trust_tier": "dev_server",
            "can_enroll_ephemeral": false,
            "ttl_ms": 3_600_000,
        }),
    )
    .await;
    let joined_b = rpc_ok(&state_b, "mesh.join", json!({ "token": inv["token"] })).await;
    rpc_ok(
        &state_a,
        "mesh.pair",
        json!({
            "cert": inv["token"]["issued_cert"],
            "direct_addrs": joined_b["bound_addrs"],
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "mesh.pair",
        json!({
            "cert": init_a["node_cert"],
            "direct_addrs": init_a["bound_addrs"],
        }),
    )
    .await;

    // Create a Sealed project + swarm + open @user Question Card on remote peer B, and snooze it
    // on peer B so any unauthorized remote unsnooze would be immediately detectable!
    rpc_ok(
        &state_b,
        "project.create",
        json!({
            "slug": "vault-b",
            "title": "Remote Sealed Vault",
            "repo_path": ws_b.to_string_lossy(),
            "inherit_global_mcp": false,
            "cos": {
                "enabled": false,
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
            },
        }),
    )
    .await;
    rpc_ok(
        &state_b,
        "swarm.create",
        json!({
            "swarm_id": "sw-vault-b",
            "title": "Remote Sealed Swarm",
            "project": "vault-b",
            "base_repo_path": ws_b.to_string_lossy(),
        }),
    )
    .await;
    let posted = rpc_ok(
        &state_b,
        "card.post",
        json!({
            "swarm_id": "sw-vault-b",
            "from": "coordinator",
            "to": ["user"],
            "title": "Remote Sealed Question",
            "kind": CardKind::Question {
                prompt: "Approve sealed remote operation?".to_owned(),
                choices: vec![CardChoice {
                    id: "yes".to_owned(),
                    label: "Yes".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            }
        }),
    )
    .await;
    let remote_card_id = posted["card"]["card_id"].as_str().unwrap().to_owned();

    // Snooze the remote card on peer B as HumanOperator so we can assert agents cannot unsnooze it.
    rpc_ok(
        &state_b,
        "inbox.triage",
        json!({
            "card_id": remote_card_id,
            "snoozed_until_ms": 9_000_000u64,
            "wake_on_activity": false,
        }),
    )
    .await;

    // Mint Global CoS (`user-agent`) token and ordinary swarm-worker token on node A.
    let ua = rpc_ok(
        &state_a,
        "user_agent.init",
        json!({ "server_id": "node-a" }),
    )
    .await;
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();
    let global_cos_token = state_a.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });

    let local_sw = rpc_ok(
        &state_a,
        "swarm.create",
        json!({
            "swarm_id": "sw-worker-a",
            "title": "Local Worker Swarm",
            "base_repo_path": ws_a.to_string_lossy(),
        }),
    )
    .await;
    let local_coord_sid = local_sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let worker_token = state_a.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(local_coord_sid.as_str()),
        scope_id: ScopeId::new("sw-worker-a").unwrap(),
        swarm_id: Some(epsilon_proto::SwarmId::from("sw-worker-a")),
        member_name: Some("worker-1".to_owned()),
        role_or_skill: "worker".to_owned(),
    });

    let local_triage_path_a = home_a.join("card_triage.jsonl");

    // 1. Remote `inbox.triage` (both WITH recommendation and WITHOUT recommendation / unsnooze)
    //    MUST fail closed with INVALID_STATE for BOTH Global CoS and ordinary swarm workers
    //    BEFORE writing local card_triage.jsonl or forwarding to peer B!
    for (label, tok) in [
        ("global_cos", &global_cos_token),
        ("swarm_worker", &worker_token),
    ] {
        let err_rec = rpc_err(
            &state_a,
            "inbox.triage",
            json!({
                "peer_id": peer_b_id,
                "card_id": remote_card_id,
                "recommendation": "Unauthorized remote recommendation",
                "caller_token": tok,
            }),
        )
        .await;
        assert_eq!(
            err_rec.code,
            error_codes::INVALID_STATE,
            "{label} remote inbox.triage(recommendation) must fail closed with INVALID_STATE: {err_rec:?}"
        );

        let err_unsnooze = rpc_err(
            &state_a,
            "inbox.triage",
            json!({
                "peer_id": peer_b_id,
                "card_id": remote_card_id,
                "snoozed_until_ms": Value::Null,
                "caller_token": tok,
            }),
        )
        .await;
        assert_eq!(
            err_unsnooze.code,
            error_codes::INVALID_STATE,
            "{label} remote inbox.triage(unsnooze) must fail closed with INVALID_STATE: {err_unsnooze:?}"
        );

        // 2. Remote `inbox.respond` MUST fail closed with INVALID_STATE for BOTH Global CoS and
        //    ordinary swarm workers BEFORE remote forwarding!
        let err_resp = rpc_err(
            &state_a,
            "inbox.respond",
            json!({
                "peer_id": peer_b_id,
                "swarm_id": "sw-vault-b",
                "card_id": remote_card_id,
                "text": "Unauthorized agent remote answer",
                "caller_token": tok,
            }),
        )
        .await;
        assert_eq!(
            err_resp.code,
            error_codes::INVALID_STATE,
            "{label} remote inbox.respond must fail closed with INVALID_STATE: {err_resp:?}"
        );
    }

    // Verify ZERO local card_triage.jsonl writes occurred on node A.
    let triage_a_contents = std::fs::read_to_string(&local_triage_path_a).unwrap_or_default();
    assert!(
        triage_a_contents.trim().is_empty(),
        "rejected remote agent triage must NOT persist anything to local card_triage.jsonl: {triage_a_contents}"
    );

    // Verify remote card on peer B is STILL Snoozed and Open with ZERO responses!
    let inbox_b_before = rpc_ok(
        &state_b,
        "inbox.list",
        json!({ "include_remote": false, "include_snoozed": true }),
    )
    .await;
    let b_items = inbox_b_before["projection"]["items"]
        .as_array()
        .expect("peer B projection items");
    let b_item = b_items
        .iter()
        .find(|it| it["card_id"] == json!(remote_card_id))
        .expect("remote card present on peer B");
    assert_eq!(
        b_item["tier"],
        json!("snoozed"),
        "agent remote triage must NOT have unsnoozed peer B card: {b_item}"
    );
    let b_cards = list_cards(&state_b, "sw-vault-b").await;
    let b_card = b_cards
        .iter()
        .find(|c| c.card_id == remote_card_id)
        .expect("card on peer B");
    assert_eq!(b_card.state, epsilon_proto::CardLifecycleState::Open);
    assert!(
        b_card.responses.is_empty(),
        "agent remote inbox.respond must NOT have appended any response on peer B"
    );

    // 3. HumanOperator (no caller_token) remote `inbox.triage` (unsnooze) AND remote `inbox.respond`
    //    MUST still succeed cleanly!
    clock.advance(1_000);
    rpc_ok(
        &state_a,
        "inbox.triage",
        json!({
            "peer_id": peer_b_id,
            "card_id": remote_card_id,
            "snoozed_until_ms": Value::Null,
        }),
    )
    .await;
    let inbox_b_unsnoozed = rpc_ok(
        &state_b,
        "inbox.list",
        json!({ "include_remote": false, "include_snoozed": true }),
    )
    .await;
    let b_item_after_triage = inbox_b_unsnoozed["projection"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["card_id"] == json!(remote_card_id))
        .expect("remote card present after human unsnooze");
    assert_eq!(
        b_item_after_triage["tier"],
        json!("questions"),
        "HumanOperator remote inbox.triage must unsnooze remote card cleanly: {b_item_after_triage}"
    );

    rpc_ok(
        &state_a,
        "inbox.respond",
        json!({
            "peer_id": peer_b_id,
            "swarm_id": "sw-vault-b",
            "card_id": remote_card_id,
            "selected_choices": ["yes"],
            "text": "Approved by owner remotely",
        }),
    )
    .await;
    let b_cards_after = list_cards(&state_b, "sw-vault-b").await;
    let b_card_after = b_cards_after
        .iter()
        .find(|c| c.card_id == remote_card_id)
        .expect("card on peer B after human respond");
    assert_eq!(b_card_after.responses.len(), 1);
    assert_eq!(b_card_after.responses[0].from, "user");

    let _ = running_a.shutdown().await;
    let _ = running_b.shutdown().await;
}

/// Regression test for ADR 0015 Review Must-Fix #3 (`#59` / `#60`):
/// When `SwarmStallCheck` fires and the coordinator session is killed/unavailable:
/// - A swarm with only unstarted/idle workers (`!has_unresolved_work_for_escalation()`) MUST emit
///   ZERO `@user` escalation Alert Cards.
/// - A swarm with genuine unresolved work MUST still emit 1 canonical deduplicated `@user`
///   `swarm_stall_unrecovered` Alert Card.
#[tokio::test]
async fn stall_check_with_unavailable_coordinator_requires_unresolved_work_before_escalating() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(9_000_000));
    let rng = Arc::new(TestRng::new(901));

    // Setup two swarms on state1:
    // 1. `sw-idle-dead-coord`: unstarted idle worker, ZERO unresolved work.
    // 2. `sw-work-dead-coord`: worker + real unresolved work on the Board.
    {
        let model1 = Arc::new(ScriptedModelClient::new(vec![text_turn(
            "started work",
            5,
            5,
            10,
        )]));
        let state1 = build_state(&home, model1, clock.clone(), rng.clone()).await;

        for sw_id in ["sw-idle-dead-coord", "sw-work-dead-coord"] {
            rpc_ok(
                &state1,
                "swarm.create",
                json!({
                    "swarm_id": sw_id,
                    "title": sw_id,
                    "base_repo_path": ws.to_string_lossy(),
                    "stall_timeout_ms": 10_000,
                }),
            )
            .await;
            rpc_ok(
                &state1,
                "swarm.add",
                json!({
                    "swarm_id": sw_id,
                    "requester": "coordinator",
                    "name": "worker-seed",
                    "workspace_mode": "inherit",
                    "start": false,
                }),
            )
            .await;
        }
        // Post genuine unresolved work on `sw-work-dead-coord` while leaving
        // `sw-idle-dead-coord` completely free of unresolved work.
        rpc_ok(
            &state1,
            "board.post",
            json!({
                "swarm_id": "sw-work-dead-coord",
                "from": "coordinator",
                "body": "Implement slice 1 and report back",
            }),
        )
        .await;
    }

    // Mark coordinator Killed and tag the identical unstarted Waiting worker with a remote
    // `host_peer` in roster.json for both swarms (matching existing test fixtures so
    // `reload_recover_dispositions_with_reviving` preserves the worker's `Waiting` state across
    // reload while `DaemonState::initialize` marks the coordinator session killed).
    let remote_peer = "b".repeat(64);
    for sw_id in ["sw-idle-dead-coord", "sw-work-dead-coord"] {
        let roster_path = home.join("swarms").join(sw_id).join("roster.json");
        let mut roster: Value =
            serde_json::from_str(&std::fs::read_to_string(&roster_path).unwrap()).unwrap();
        roster["members"]["coordinator"]["state"] = json!("killed");
        roster["members"]["worker-seed"]["host_peer"] = json!(remote_peer);
        std::fs::write(&roster_path, serde_json::to_string_pretty(&roster).unwrap()).unwrap();
    }

    // Restart DaemonState and advance clock past 1x stall_timeout_ms so `SwarmStallCheck` fires
    // into its `coordinator_record.is_none()` branch for both swarms!
    let state2 = build_state(
        &home,
        Arc::new(ScriptedModelClient::new(vec![])),
        clock.clone(),
        rng.clone(),
    )
    .await;

    clock.advance(10_000);
    let triggers = state2.tick_scheduler().await;
    assert!(
        triggers
            .iter()
            .any(|t| matches!(t, SchedulerTrigger::SwarmStallCheck { swarm_id, .. } if swarm_id.as_str() == "sw-idle-dead-coord")),
        "expected SwarmStallCheck to fire for sw-idle-dead-coord, got: {triggers:?}"
    );
    assert!(
        triggers
            .iter()
            .any(|t| matches!(t, SchedulerTrigger::SwarmStallCheck { swarm_id, .. } if swarm_id.as_str() == "sw-work-dead-coord")),
        "expected SwarmStallCheck to fire for sw-work-dead-coord, got: {triggers:?}"
    );

    // 1. Idle unstarted worker + killed coordinator -> ZERO @user Alert Cards!
    let idle_alerts: Vec<Card> = list_cards(&state2, "sw-idle-dead-coord")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "swarm_stall_unrecovered")
        })
        .collect();
    assert!(
        idle_alerts.is_empty(),
        "SwarmStallCheck with unavailable coordinator and NO unresolved work must emit ZERO @user Alert Cards, got: {idle_alerts:?}"
    );

    // 2. Real unresolved work + killed coordinator -> exactly 1 canonical deduplicated @user Alert Card
    //    emitted directly by the `SwarmStallCheck` `coordinator_unavailable` branch!
    let work_alerts: Vec<Card> = list_cards(&state2, "sw-work-dead-coord")
        .await
        .into_iter()
        .filter(|c| {
            matches!(&c.kind, CardKind::Alert { code, .. } if code == "swarm_stall_unrecovered")
        })
        .collect();
    assert_eq!(
        work_alerts.len(),
        1,
        "SwarmStallCheck with unavailable coordinator and real unresolved work must emit exactly 1 canonical @user Alert Card, got: {work_alerts:?}"
    );
    assert_eq!(work_alerts[0].to, vec!["user".to_owned()]);
    match &work_alerts[0].kind {
        CardKind::Alert { details, .. } => {
            assert_eq!(
                details.get("reason").map(String::as_str),
                Some("coordinator_unavailable"),
                "card must come from SwarmStallCheck coordinator_unavailable branch: {details:?}"
            );
        }
        other => panic!("expected Alert card, got {other:?}"),
    }
}

#[tokio::test]
async fn project_cos_card_rpcs_anti_oracle_matches_not_found_across_nonexistent_and_sealed_scopes()
{
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let clock = Arc::new(TestClock::new(6_000_000));
    let rng = Arc::new(TestRng::new(600));
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let state = build_state(&home, model, clock, rng).await;

    // Create Standard projects `alpha` and `beta`, plus Sealed project `sealed-x`.
    for (slug, boundary, repl) in [
        ("alpha", "standard", "mesh_wide"),
        ("beta", "standard", "mesh_wide"),
        ("sealed-x", "sealed", "owner_devices_only"),
    ] {
        rpc_ok(
            &state,
            "project.create",
            json!({
                "slug": slug,
                "title": format!("Project {slug}"),
                "repo_path": ws.to_string_lossy(),
                "inherit_global_mcp": false,
                "cos": {
                    "enabled": false,
                    "boundary": boundary,
                    "replication_scope": repl,
                },
            }),
        )
        .await;
    }

    let cos_alpha_res = rpc_ok(&state, "cos.enable", json!({ "project": "alpha" })).await;
    let cos_alpha_sid = cos_alpha_res["cos"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rpc_ok(&state, "cos.enable", json!({ "project": "beta" })).await;
    rpc_ok(&state, "cos.enable", json!({ "project": "sealed-x" })).await;
    let ua_res = rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-anti-oracle" }),
    )
    .await;
    let ua_sid = ua_res["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Create swarms in alpha, beta, and sealed-x.
    for (sw, proj) in [
        ("sw-alpha", "alpha"),
        ("sw-beta", "beta"),
        ("sw-sealed", "sealed-x"),
    ] {
        rpc_ok(
            &state,
            "swarm.create",
            json!({
                "swarm_id": sw,
                "title": format!("Swarm {sw}"),
                "project": proj,
                "base_repo_path": ws.to_string_lossy(),
            }),
        )
        .await;
    }

    let handoff = |summary: &str| CardKind::Handoff {
        summary: summary.to_owned(),
        branch: None,
        commit: None,
        tree: None,
        checks: Vec::new(),
    };

    // Seed cards in `sw-sealed`, `cos.sealed-x`, and `sw-beta`.
    let sealed_sw_card = rpc_ok(
        &state,
        "card.post",
        json!({
            "swarm_id": "sw-sealed",
            "from": "coordinator",
            "to": ["user"],
            "title": "Secret swarm card",
            "kind": handoff("Secret"),
        }),
    )
    .await;
    let sealed_sw_card_id = sealed_sw_card["card"]["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let sealed_scope_card = rpc_ok(
        &state,
        "card.post",
        json!({
            "scope_id": "cos.sealed-x",
            "from": "user",
            "to": ["user"],
            "title": "Secret CoS card",
            "kind": handoff("Secret CoS"),
        }),
    )
    .await;
    let sealed_scope_card_id = sealed_scope_card["card"]["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cos_alpha_tok = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(cos_alpha_sid.as_str()),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let global_cos_tok = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.as_str()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let worker_alpha_tok = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from("sess-alpha-worker"),
        scope_id: ScopeId::from("sw-alpha"),
        swarm_id: Some(epsilon_proto::SwarmId::from("sw-alpha")),
        member_name: Some("worker-1".to_owned()),
        role_or_skill: "worker".to_owned(),
    });

    // 1. `cos.alpha` anti-oracle across `swarm_id`: nonexistent `sw-ghost` vs Sealed `sw-sealed`
    //    MUST return exact `-32004` (`NOT_FOUND`) with byte-identical message template!
    for (label, ghost_err, sealed_err) in [
        (
            "card.list(swarm_id)",
            rpc_err(
                &state,
                "card.list",
                json!({ "swarm_id": "sw-ghost", "caller_token": cos_alpha_tok }),
            )
            .await,
            rpc_err(
                &state,
                "card.list",
                json!({ "swarm_id": "sw-sealed", "caller_token": cos_alpha_tok }),
            )
            .await,
        ),
        (
            "card.show(swarm_id)",
            rpc_err(
                &state,
                "card.show",
                json!({
                    "swarm_id": "sw-ghost",
                    "card_id": sealed_sw_card_id,
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
            rpc_err(
                &state,
                "card.show",
                json!({
                    "swarm_id": "sw-sealed",
                    "card_id": sealed_sw_card_id,
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
        ),
        (
            "card.post(swarm_id)",
            rpc_err(
                &state,
                "card.post",
                json!({
                    "swarm_id": "sw-ghost",
                    "from": "cos/alpha",
                    "kind": handoff("probe"),
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
            rpc_err(
                &state,
                "card.post",
                json!({
                    "swarm_id": "sw-sealed",
                    "from": "cos/alpha",
                    "kind": handoff("probe"),
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
        ),
    ] {
        assert_eq!(
            ghost_err.code,
            error_codes::NOT_FOUND,
            "{label} nonexistent swarm must return NOT_FOUND: {ghost_err:?}"
        );
        assert_eq!(
            sealed_err.code,
            error_codes::NOT_FOUND,
            "{label} sealed swarm must return NOT_FOUND: {sealed_err:?}"
        );
        assert_eq!(
            ghost_err.message.replace("sw-ghost", "<SW>"),
            sealed_err.message.replace("sw-sealed", "<SW>"),
            "{label} nonexistent vs sealed swarm messages must match byte-for-byte"
        );
    }

    // 2. `cos.alpha` anti-oracle across `scope_id`: nonexistent `scope-ghost` vs Sealed `cos.sealed-x`
    //    MUST return exact `-32004` (`NOT_FOUND`) with byte-identical message template across ALL 4 RPCs!
    for (label, ghost_err, sealed_err) in [
        (
            "card.list(scope_id)",
            rpc_err(
                &state,
                "card.list",
                json!({ "scope_id": "scope-ghost", "caller_token": cos_alpha_tok }),
            )
            .await,
            rpc_err(
                &state,
                "card.list",
                json!({ "scope_id": "cos.sealed-x", "caller_token": cos_alpha_tok }),
            )
            .await,
        ),
        (
            "card.show(scope_id)",
            rpc_err(
                &state,
                "card.show",
                json!({
                    "scope_id": "scope-ghost",
                    "card_id": sealed_scope_card_id,
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
            rpc_err(
                &state,
                "card.show",
                json!({
                    "scope_id": "cos.sealed-x",
                    "card_id": sealed_scope_card_id,
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
        ),
        (
            "card.post(scope_id)",
            rpc_err(
                &state,
                "card.post",
                json!({
                    "scope_id": "scope-ghost",
                    "from": "cos/alpha",
                    "kind": handoff("probe"),
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
            rpc_err(
                &state,
                "card.post",
                json!({
                    "scope_id": "cos.sealed-x",
                    "from": "cos/alpha",
                    "kind": handoff("probe"),
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
        ),
        (
            "card.cite(scope_id)",
            rpc_err(
                &state,
                "card.cite",
                json!({
                    "session_id": cos_alpha_sid,
                    "scope_id": "scope-ghost",
                    "card_id": sealed_scope_card_id,
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
            rpc_err(
                &state,
                "card.cite",
                json!({
                    "session_id": cos_alpha_sid,
                    "scope_id": "cos.sealed-x",
                    "card_id": sealed_scope_card_id,
                    "caller_token": cos_alpha_tok,
                }),
            )
            .await,
        ),
    ] {
        assert_eq!(
            ghost_err.code,
            error_codes::NOT_FOUND,
            "{label} nonexistent scope must return NOT_FOUND: {ghost_err:?}"
        );
        assert_eq!(
            sealed_err.code,
            error_codes::NOT_FOUND,
            "{label} sealed scope must return NOT_FOUND: {sealed_err:?}"
        );
        assert_eq!(
            ghost_err.message.replace("scope-ghost", "<SC>"),
            sealed_err.message.replace("cos.sealed-x", "<SC>"),
            "{label} nonexistent vs sealed scope messages must match byte-for-byte"
        );
    }

    // 3. Existing non-Sealed cross-project/global scopes (`mesh`, `user-agent`, `sw-beta`, `cos.beta`)
    //    MUST still return `INVALID_STATE` (`-32010`) for `cos.alpha`.
    for known_scope in ["mesh", USER_AGENT_SCOPE_ID, "sw-beta", "cos.beta"] {
        let list_err = rpc_err(
            &state,
            "card.list",
            json!({ "scope_id": known_scope, "caller_token": cos_alpha_tok }),
        )
        .await;
        assert_eq!(
            list_err.code,
            error_codes::INVALID_STATE,
            "card.list({known_scope}) by cos.alpha must return INVALID_STATE: {list_err:?}"
        );
        let show_err = rpc_err(
            &state,
            "card.show",
            json!({
                "scope_id": known_scope,
                "card_id": "crd-any",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert_eq!(
            show_err.code,
            error_codes::INVALID_STATE,
            "card.show({known_scope}) by cos.alpha must return INVALID_STATE: {show_err:?}"
        );
        let post_err = rpc_err(
            &state,
            "card.post",
            json!({
                "scope_id": known_scope,
                "from": "cos/alpha",
                "kind": handoff("cross"),
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert_eq!(
            post_err.code,
            error_codes::INVALID_STATE,
            "card.post({known_scope}) by cos.alpha must return INVALID_STATE: {post_err:?}"
        );
        let cite_err = rpc_err(
            &state,
            "card.cite",
            json!({
                "session_id": cos_alpha_sid,
                "scope_id": known_scope,
                "card_id": "crd-any",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert_eq!(
            cite_err.code,
            error_codes::INVALID_STATE,
            "card.cite({known_scope}) by cos.alpha must return INVALID_STATE: {cite_err:?}"
        );
    }

    // 4. Non-Project-CoS agents (`user-agent`, worker in `sw-alpha`) also get uniform Sealed
    //    `NOT_FOUND` across `card.show`, `card.post`, `card.cite`, and `card.list(swarm_id)`.
    for (actor, tok) in [
        ("chief-of-staff", &global_cos_tok),
        ("worker-1", &worker_alpha_tok),
    ] {
        let show_sealed = rpc_err(
            &state,
            "card.show",
            json!({
                "swarm_id": "sw-sealed",
                "card_id": sealed_sw_card_id,
                "caller_token": tok,
            }),
        )
        .await;
        assert_eq!(
            show_sealed.code,
            error_codes::NOT_FOUND,
            "{actor} card.show on sealed swarm must return NOT_FOUND"
        );
        let show_ghost = rpc_err(
            &state,
            "card.show",
            json!({
                "swarm_id": "sw-ghost",
                "card_id": sealed_sw_card_id,
                "caller_token": tok,
            }),
        )
        .await;
        assert_eq!(
            show_ghost.message.replace("sw-ghost", "<SW>"),
            show_sealed.message.replace("sw-sealed", "<SW>"),
            "{actor} card.show nonexistent vs sealed swarm must match byte-for-byte"
        );

        let cite_sealed = rpc_err(
            &state,
            "card.cite",
            json!({
                "session_id": ua_sid,
                "scope_id": "cos.sealed-x",
                "card_id": sealed_scope_card_id,
                "caller_token": tok,
            }),
        )
        .await;
        assert_eq!(
            cite_sealed.code,
            error_codes::NOT_FOUND,
            "{actor} card.cite on sealed scope must return NOT_FOUND"
        );
    }
}

#[tokio::test]
async fn fenced_user_agent_home_card_respond_stays_recorded_with_zero_session_writes() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let clock = Arc::new(TestClock::new(7_000_000));
    let rng = Arc::new(TestRng::new(700));
    // Even if a scripted turn were ready, a fenced user-agent home MUST NEVER run or write to it.
    let model = Arc::new(ScriptedModelClient::new(vec![text_turn(
        "MUST_NOT_EXECUTE_ON_FENCED_HOME",
        10,
        5,
        15,
    )]));
    let state = build_state(&home, model, clock.clone(), rng).await;

    let mesh_init = rpc_ok(&state, "mesh.init", json!({ "label": "old-home" })).await;
    let local_peer = mesh_init["peer_id"]
        .as_str()
        .expect("local mesh peer_id")
        .to_owned();
    let remote_peer = epsilon_crypto::Ed25519KeyPair::generate().peer_id();
    assert_ne!(local_peer, remote_peer.as_str());

    // Enroll `remote_peer` as a trusted DevServer peer so `user_agent.migrate` accepts it.
    let inv = rpc_ok(
        &state,
        "mesh.invite",
        json!({
            "peer_id": remote_peer.as_str(),
            "label": "new-home",
            "trust_tier": "dev_server",
            "can_enroll_ephemeral": false,
            "ttl_ms": 3_600_000,
        }),
    )
    .await;
    rpc_ok(
        &state,
        "mesh.pair",
        json!({
            "cert": inv["token"]["issued_cert"],
            "direct_addrs": [],
        }),
    )
    .await;

    // Initialize local `user-agent` pinned to this daemon's 64-hex Ed25519 PeerId.
    let init_res = rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": local_peer }),
    )
    .await;
    assert_eq!(init_res["user_agent"]["epoch"], 1);

    // Post an @user question card on the `user-agent` scope from `chief-of-staff`.
    let posted = rpc_ok(
        &state,
        "card.post",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "from": "chief-of-staff",
            "to": ["user"],
            "title": "Pre-migration question",
            "kind": CardKind::Question {
                prompt: "Approve rollout?".to_owned(),
                choices: vec![CardChoice {
                    id: "yes".to_owned(),
                    label: "Yes".to_owned(),
                    description: None,
                }],
                multi_select: false,
                allow_freeform: true,
            },
        }),
    )
    .await;
    let card_id = posted["card"]["card_id"].as_str().unwrap().to_owned();

    // Migrate `user-agent` away to `remote_peer` (epoch 1 -> 2), fencing this local daemon.
    clock.advance(500);
    let mig = rpc_ok(
        &state,
        "user_agent.migrate",
        json!({
            "expected_epoch": 1,
            "server_id": remote_peer.as_str(),
        }),
    )
    .await;
    assert_eq!(mig["user_agent"]["epoch"], 2);

    // Sanity check: direct `user_agent.prompt` on fenced old home fails closed.
    let prompt_err = rpc_err(
        &state,
        "user_agent.prompt",
        json!({ "prompt": "should fail closed on fenced home" }),
    )
    .await;
    assert_eq!(prompt_err.code, error_codes::INVALID_STATE);

    // Snapshot `user-agent/session.jsonl` bytes (if present) prior to `card.respond`.
    let session_jsonl_path = home.join("user-agent").join("session.jsonl");
    let before_bytes = std::fs::read(&session_jsonl_path).ok();

    // Owner responds to the card on the fenced old home: MUST record the response on the Board
    // with honest `delivery_status == "recorded"` and perform ZERO writes to `session.jsonl`!
    let resp = rpc_ok(
        &state,
        "card.respond",
        json!({
            "scope_id": USER_AGENT_SCOPE_ID,
            "card_id": card_id,
            "from": "user",
            "selected_choices": ["yes"],
            "text": "Proceed on new home",
        }),
    )
    .await;
    assert_eq!(
        resp["delivery_status"],
        json!("recorded"),
        "owner card.respond on fenced user-agent home must honestly report 'recorded' (not 'resumed'): {resp}"
    );
    assert!(
        resp["resumed_session_id"].is_null(),
        "fenced user-agent home must not report a resumed_session_id: {resp}"
    );

    let after_bytes = std::fs::read(&session_jsonl_path).ok();
    assert_eq!(
        before_bytes, after_bytes,
        "fenced user-agent home must perform ZERO writes to user-agent/session.jsonl during card.respond"
    );
}
