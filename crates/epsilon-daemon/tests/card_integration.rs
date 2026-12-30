//! End-to-end integration tests for `[D78]` First-Class Extensible `Card` Primitive on the
//! Causal Board, Layer-5 Attention Inbox open-card projection, streaming zero-poll
//! `events.subscribe` await, and 2-daemon `OfflineSwarmSync` causal convergence (ADR 0020).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use epsilon_bus::{Ed25519KeyPair, Ed25519KeyPairExt, RendezvousServer};
use epsilon_core::{
    Clock, LocalApprovalScope, sign_approval_card_response, sign_mobile_approval_decision,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, OsWorkspaceFs, RpcClient};
use epsilon_proto::{
    AlertSeverity, ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, BoardEntry,
    BoardEntryKind, BoardPayload, Card, CardKind, CardLifecycleState, CardPayload, DaemonEvent,
    EventScope, InboxItem, InboxItemKind, MAX_CARD_DATA_JSON_BYTES, NodeTrustTier, PeerId,
    ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, ReviewOutcome,
    SignedMobileApprovalDecision, SwarmId, WorkspaceMode,
};
use serde_json::{Value, json};
use tempfile::TempDir;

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

fn init_git_repo(dir: &std::path::Path) {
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

struct StubTestModel;

#[async_trait::async_trait]
impl epsilon_core::ModelClient for StubTestModel {
    async fn stream_turn(
        &self,
        _req: epsilon_core::ModelRequest,
    ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
        Ok(Box::pin(futures::stream::iter(vec![Ok(
            epsilon_core::ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        )])))
    }
}

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    workspace_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let workspace_dir = tmp.path().join("repo");
        fs::create_dir_all(&workspace_dir).expect("create repo dir");
        init_git_repo(&workspace_dir);
        let socket_path = home_dir.join("daemon.sock");
        let config = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(config).await.expect("bind daemon");
        let running = server.spawn();
        Self {
            _tmp: tmp,
            home_dir,
            workspace_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect client")
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

async fn create_swarm(client: &RpcClient, swarm_id: &str, repo: &std::path::Path) {
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": format!("Swarm {swarm_id}"),
                "base_repo_path": repo.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");
}

#[tokio::test]
async fn card_lifecycle_all_kinds_nesting_and_fail_closed_validation() {
    let clock = Arc::new(ManualClock::new(10_000));
    let node = TestNode::start(clock.clone()).await;
    let client = node.client().await;
    create_swarm(&client, "sw-cards", &node.workspace_dir).await;

    // 1. Base case: `card.ask` Question with single-select choices + allow_freeform=false.
    let ask_res = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "title": "Workspace backend",
                "prompt": "Pick default backend?",
                "choices": [
                    { "id": "git", "label": "Git worktree" },
                    { "id": "hr", "label": "Hyperrepo", "description": "CoW mounts" }
                ],
                "multi_select": false,
                "allow_freeform": false
            }),
        )
        .await
        .expect("card.ask");
    let q_id = ask_res["card_id"].as_str().expect("card_id").to_owned();
    let q_card: Card = serde_json::from_value(ask_res["card"].clone()).expect("Card");
    assert_eq!(q_card.state, CardLifecycleState::Open);
    assert_eq!(q_card.to, vec!["user".to_owned()]);

    // Fail-closed PR-08: reject unknown choice, >1 choice on single-select, and freeform text.
    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-cards",
                    "card_id": q_id,
                    "from": "user",
                    "selected_choices": ["bogus"]
                }),
            )
            .await
            .is_err()
    );
    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-cards",
                    "card_id": q_id,
                    "from": "user",
                    "selected_choices": ["git", "hr"]
                }),
            )
            .await
            .is_err()
    );
    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-cards",
                    "card_id": q_id,
                    "from": "user",
                    "text": "freeform disallowed"
                }),
            )
            .await
            .is_err()
    );

    // Valid response transitions Open -> Responded.
    let resp = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-cards",
                "card_id": q_id,
                "from": "user",
                "selected_choices": ["hr"]
            }),
        )
        .await
        .expect("card.respond");
    let after_resp: Card = serde_json::from_value(resp["card"].clone()).expect("Card");
    assert_eq!(after_resp.state, CardLifecycleState::Responded);
    assert_eq!(after_resp.responses.len(), 1);
    assert_eq!(after_resp.responses[0].selected_choices, vec!["hr"]);

    // Causal resolve transitions Responded -> Resolved; further responses fail closed.
    let res = client
        .call(
            "card.resolve",
            json!({
                "swarm_id": "sw-cards",
                "card_id": q_id,
                "from": "coordinator",
                "chosen_option": "hr",
                "rationale": "User picked hyperrepo"
            }),
        )
        .await
        .expect("card.resolve");
    let resolved: Card = serde_json::from_value(res["card"].clone()).expect("Card");
    assert_eq!(resolved.state, CardLifecycleState::Resolved);
    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-cards",
                    "card_id": q_id,
                    "from": "user",
                    "selected_choices": ["git"]
                }),
            )
            .await
            .is_err()
    );

    // 2. Parent Handoff card nesting child Review, Artifact, Alert, Custom, and Approval cards.
    let handoff = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "title": "Slice handoff",
                "kind": CardKind::Handoff {
                    branch: Some("epsilon/primitives-director".to_owned()),
                    commit: Some("abc1234".to_owned()),
                    tree: Some("def5678".to_owned()),
                    checks: vec!["verify full PASS".to_owned()],
                    summary: "All checks green".to_owned(),
                }
            }),
        )
        .await
        .expect("handoff card");
    let handoff_id = handoff["card_id"].as_str().unwrap().to_owned();

    let review = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "parent_card_id": handoff_id,
                "kind": CardKind::Review {
                    target_card_id: handoff_id.clone(),
                    verdict: ReviewOutcome::NoRefutation,
                    findings: vec![],
                }
            }),
        )
        .await
        .expect("review card");
    assert_eq!(
        review["card"]["parent_card_id"].as_str(),
        Some(handoff_id.as_str())
    );

    client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "parent_card_id": handoff_id,
                "kind": CardKind::Artifact {
                    title: "Diff preview".to_owned(),
                    media_type: "text/x-diff".to_owned(),
                    path: Some("docs/adr/0020.md".to_owned()),
                    preview: Some("+ADR 0020".to_owned()),
                    reference: None,
                    files: Vec::new(),
                    source_session_id: None,
                    source_entry_id: None,
                    pinned: false,
                }
            }),
        )
        .await
        .expect("artifact card");

    client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "kind": CardKind::Alert {
                    severity: AlertSeverity::Warning,
                    code: "budget.soft".to_owned(),
                    summary: "80% token budget used".to_owned(),
                    details: BTreeMap::from([("project".to_owned(), "epsilon".to_owned())]),
                }
            }),
        )
        .await
        .expect("alert card");

    // Custom card valid + PR-08 oversized data_json rejected fail-closed.
    client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "kind": CardKind::Custom {
                    type_tag: "deploy.plan".to_owned(),
                    schema_version: 1,
                    body_md: "Ready to deploy".to_owned(),
                    actions: vec!["proceed".to_owned(), "abort".to_owned()],
                    data_json: Some(json!({ "env": "staging" })),
                }
            }),
        )
        .await
        .expect("custom card");

    assert!(
        client
            .call(
                "card.post",
                json!({
                    "swarm_id": "sw-cards",
                    "from": "coordinator",
                    "kind": CardKind::Custom {
                        type_tag: "deploy.plan".to_owned(),
                        schema_version: 1,
                        body_md: "Huge".to_owned(),
                        actions: vec![],
                        data_json: Some(json!({ "blob": "x".repeat(MAX_CARD_DATA_JSON_BYTES + 128) })),
                    }
                }),
            )
            .await
            .is_err(),
        "oversized custom card data_json must fail closed (PR-08)"
    );

    // Verify `card.show` returns nested children of `handoff_id`.
    let shown = client
        .call(
            "card.show",
            json!({ "swarm_id": "sw-cards", "card_id": handoff_id }),
        )
        .await
        .expect("card.show");
    let children: Vec<Card> = serde_json::from_value(shown["children"].clone()).expect("children");
    assert_eq!(children.len(), 2);

    // 3. Cancellation and deterministic Expiry via ManualClock.
    let cancel_target = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "prompt": "Cancel me?"
            }),
        )
        .await
        .expect("ask cancel_target");
    let cancel_id = cancel_target["card_id"].as_str().unwrap().to_owned();
    let cancelled = client
        .call(
            "card.cancel",
            json!({
                "swarm_id": "sw-cards",
                "card_id": cancel_id,
                "from": "coordinator",
                "rationale": "no longer needed"
            }),
        )
        .await
        .expect("card.cancel");
    assert_eq!(cancelled["card"]["state"].as_str(), Some("cancelled"));

    let exp_card = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "prompt": "Expires soon?",
                "expires_at_ms": 15_000
            }),
        )
        .await
        .expect("ask expiring");
    let exp_id = exp_card["card_id"].as_str().unwrap().to_owned();
    clock.advance(6_000);
    let shown_exp = client
        .call("card.show", json!({ "card_id": exp_id }))
        .await
        .expect("show expired");
    assert_eq!(shown_exp["card"]["state"].as_str(), Some("expired"));

    // Approval card rejects bad sha256 AND unbacked approval_id fail-closed on BOTH card.post
    // and board.post ([D68]/[D70]).
    assert!(
        client
            .call(
                "card.post",
                json!({
                    "swarm_id": "sw-cards",
                    "from": "coordinator",
                    "kind": CardKind::Approval {
                        approval_id: "appr-1".to_owned(),
                        dispatch_id: "disp-1".to_owned(),
                        payload_sha256: "not-a-sha256".to_owned(),
                        target_peer_id: None,
                        expires_at_ms: 99_000,
                        summary: "Bad sha".to_owned(),
                    }
                }),
            )
            .await
            .is_err()
    );
    let unbacked_appr = CardKind::Approval {
        approval_id: "appr-unbacked".to_owned(),
        dispatch_id: "disp-unbacked".to_owned(),
        payload_sha256: "ab".repeat(32),
        target_peer_id: None,
        expires_at_ms: 99_000,
        summary: "Forged approval?".to_owned(),
    };
    assert!(
        client
            .call(
                "card.post",
                json!({
                    "swarm_id": "sw-cards",
                    "from": "coordinator",
                    "kind": unbacked_appr,
                }),
            )
            .await
            .is_err(),
        "unbacked Approval card must fail closed on card.post"
    );
    assert!(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-cards",
                    "from": "coordinator",
                    "kind": "card",
                    "body": "forged via board.post",
                    "payload": BoardPayload::Card(Box::new(CardPayload {
                        title: Some("Forged".to_owned()),
                        parent_card_id: None,
                        to: vec!["user".to_owned()],
                        expires_at_ms: None,
                        dedup_key: None,
                        reply_to_member: None,
                        kind: unbacked_appr,
                    })),
                }),
            )
            .await
            .is_err(),
        "unbacked Approval card must fail closed on board.post"
    );

    node.shutdown().await;
}

#[tokio::test]
async fn attention_inbox_projects_open_user_cards_and_board_decisions_end_to_end() {
    let clock = Arc::new(ManualClock::new(20_000));
    let node = TestNode::start(clock).await;
    let client = node.client().await;
    create_swarm(&client, "sw-inbox", &node.workspace_dir).await;

    // Post an Open Question Card addressed to @user AND an open Board v2 DecisionRequest.
    let card_res = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-inbox",
                "from": "coordinator",
                "title": "Release gate",
                "prompt": "Ship v1 now?",
                "choices": [{ "id": "yes", "label": "Yes" }, { "id": "no", "label": "Hold" }]
            }),
        )
        .await
        .expect("card.ask");
    let card_id = card_res["card_id"].as_str().unwrap().to_owned();

    let dec_res = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-inbox",
                "from": "coordinator",
                "kind": "decision_request",
                "body": "Pick cache TTL?",
                "payload": {
                    "type": "decision_request",
                    "question": "Pick cache TTL?",
                    "options": ["5m", "15m"],
                    "blocking": true
                }
            }),
        )
        .await
        .expect("board.post decision_request");
    let dec_op_id = dec_res["entry"]["op_id"].as_str().unwrap().to_owned();

    let inbox = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list");
    assert_eq!(inbox["pending_count"].as_u64(), Some(0));
    // Under W1-3 unified ScopeSyncLog, DecisionRequest is upcasted to CardKind::Question,
    // so both the Question card and the upcasted DecisionRequest appear in open_cards (2 total)
    // without double-counting in `items`.
    assert_eq!(inbox["open_cards_count"].as_u64(), Some(2));
    assert_eq!(inbox["open_decisions_count"].as_u64(), Some(2));
    let items: Vec<InboxItem> = serde_json::from_value(inbox["items"].clone()).expect("items");
    assert_eq!(items.len(), 2);
    assert!(
        items.iter().any(|i| i.kind == InboxItemKind::Card
            && i.target_op_id.as_deref() == Some(card_id.as_str()))
    );
    assert!(
        items.iter().any(|i| i.kind == InboxItemKind::Card
            && i.target_op_id.as_deref() == Some(dec_op_id.as_str()))
    );

    // Kind filter works for `card`.
    let card_only = client
        .call("inbox.list", json!({ "kind": "card" }))
        .await
        .expect("inbox.list kind=card");
    let filtered: Vec<InboxItem> =
        serde_json::from_value(card_only["items"].clone()).expect("filtered items");
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().all(|i| i.kind == InboxItemKind::Card));

    // Respond to the card & resolve the decision -> both clear cleanly from inbox.list!
    client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-inbox",
                "card_id": card_id,
                "from": "user",
                "selected_choices": ["yes"]
            }),
        )
        .await
        .expect("card.respond");
    client
        .call(
            "board.resolve",
            json!({
                "swarm_id": "sw-inbox",
                "from": "coordinator",
                "target_op_id": dec_op_id,
                "status": "approved",
                "chosen_option": "15m"
            }),
        )
        .await
        .expect("board.resolve");

    let inbox_after = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list after");
    assert_eq!(inbox_after["open_cards_count"].as_u64(), Some(0));
    assert_eq!(inbox_after["open_decisions_count"].as_u64(), Some(0));
    assert_eq!(inbox_after["items"].as_array().unwrap().len(), 0);

    node.shutdown().await;
}

#[tokio::test]
async fn card_events_subscribe_await_wakes_without_polling_and_supports_bounded_timeout() {
    let clock = Arc::new(ManualClock::new(30_000));
    let node = TestNode::start(clock).await;
    let waiter = node.client().await;
    let responder = node.client().await;
    create_swarm(&waiter, "sw-await", &node.workspace_dir).await;

    let asked = waiter
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-await",
                "from": "coordinator",
                "prompt": "Continue?"
            }),
        )
        .await
        .expect("card.ask");
    let card_id = asked["card_id"].as_str().unwrap().to_owned();

    // Subscribe atomically BEFORE responder replies.
    let (_ack, mut rx) = waiter
        .subscribe(EventScope::Swarm(SwarmId::from("sw-await")), None)
        .await
        .expect("events.subscribe");

    let card_id_clone = card_id.clone();
    let reply_task = tokio::spawn(async move {
        responder
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-await",
                    "card_id": card_id_clone,
                    "from": "user",
                    "text": "Proceed!"
                }),
            )
            .await
            .expect("card.respond");
    });

    // Receive live BoardPosted event without any polling loop.
    let got_response = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let env = rx.recv().await.expect("event stream open");
            if matches!(env.event, DaemonEvent::BoardPosted { .. }) {
                let shown = waiter
                    .call(
                        "card.show",
                        json!({ "swarm_id": "sw-await", "card_id": card_id }),
                    )
                    .await
                    .expect("card.show");
                let card: Card = serde_json::from_value(shown["card"].clone()).expect("Card");
                if !card.responses.is_empty() {
                    return card;
                }
            }
        }
    })
    .await
    .expect("woke promptly via events.subscribe");
    reply_task.await.expect("reply task");

    assert_eq!(got_response.state, CardLifecycleState::Responded);
    assert_eq!(got_response.responses[0].text.as_deref(), Some("Proceed!"));

    node.shutdown().await;
}

#[tokio::test]
async fn two_daemon_offline_swarm_sync_converges_card_and_card_response() {
    let rv_server = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rv_url = rv_server.base_url();

    let clock_a = Arc::new(ManualClock::new(40_000));
    let clock_b = Arc::new(ManualClock::new(40_100));
    let node_a = TestNode::start(clock_a).await;
    let node_b = TestNode::start(clock_b).await;
    let client_a = node_a.client().await;
    let client_b = node_b.client().await;

    create_swarm(&client_a, "sw-sync-cards", &node_a.workspace_dir).await;
    create_swarm(&client_b, "sw-sync-cards", &node_b.workspace_dir).await;

    let swarm_key_hex = "42".repeat(32);
    for c in [&client_a, &client_b] {
        c.call(
            "swarm.sync.configure",
            json!({
                "swarm_id": "sw-sync-cards",
                "rendezvous_url": rv_url,
                "key_hex": swarm_key_hex,
                "poll_interval_ms": 60_000
            }),
        )
        .await
        .expect("configure sync");
    }

    // Node A posts a Question Card and pushes.
    let posted = client_a
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-sync-cards",
                "from": "coordinator",
                "title": "Cross-node question",
                "prompt": "Approve sync?",
                "choices": [{ "id": "ok", "label": "OK" }]
            }),
        )
        .await
        .expect("node A card.ask");
    let card_id = posted["card_id"].as_str().unwrap().to_owned();

    client_a
        .call("swarm.sync.push", json!({ "swarm_id": "sw-sync-cards" }))
        .await
        .expect("push A");

    // Node B pulls, sees Open card in inbox, responds, and pushes back.
    client_b
        .call("swarm.sync.pull", json!({ "swarm_id": "sw-sync-cards" }))
        .await
        .expect("pull B");
    let inbox_b = client_b
        .call("inbox.list", json!({ "kind": "card" }))
        .await
        .expect("inbox B");
    assert_eq!(inbox_b["open_cards_count"].as_u64(), Some(1));

    client_b
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-sync-cards",
                "card_id": card_id,
                "from": "user",
                "selected_choices": ["ok"],
                "text": "Synced approval!"
            }),
        )
        .await
        .expect("node B card.respond");
    client_b
        .call("swarm.sync.push", json!({ "swarm_id": "sw-sync-cards" }))
        .await
        .expect("push B");

    // Node A pulls and converges identically with Node B!
    client_a
        .call("swarm.sync.pull", json!({ "swarm_id": "sw-sync-cards" }))
        .await
        .expect("pull A");

    let card_a: Card = serde_json::from_value(
        client_a
            .call(
                "card.show",
                json!({ "swarm_id": "sw-sync-cards", "card_id": card_id }),
            )
            .await
            .expect("show A")["card"]
            .clone(),
    )
    .expect("Card A");
    let card_b: Card = serde_json::from_value(
        client_b
            .call(
                "card.show",
                json!({ "swarm_id": "sw-sync-cards", "card_id": card_id }),
            )
            .await
            .expect("show B")["card"]
            .clone(),
    )
    .expect("Card B");

    assert_eq!(card_a.state, CardLifecycleState::Responded);
    assert_eq!(card_b.state, CardLifecycleState::Responded);
    assert_eq!(card_a.responses.len(), 1);
    assert_eq!(card_a.responses, card_b.responses);
    assert_eq!(card_a.responses[0].selected_choices, vec!["ok"]);
    assert_eq!(
        card_a.responses[0].text.as_deref(),
        Some("Synced approval!")
    );

    // Ensure no legacy BoardMessage deserialization errors occurred either.
    let tail_a: Value = client_a
        .call("board.tail", json!({ "swarm_id": "sw-sync-cards" }))
        .await
        .expect("board.tail A");
    assert_eq!(tail_a["messages"].as_array().unwrap().len(), 2);

    node_a.shutdown().await;
    node_b.shutdown().await;
    rv_server.shutdown().await;
}

async fn write_approval_store_record(home_dir: &std::path::Path, record: &ApprovalRecord) {
    let scopes_dir = home_dir
        .join("scopes")
        .join(epsilon_proto::LOCAL_APPROVALS_SCOPE_ID);
    fs::create_dir_all(&scopes_dir).expect("create local approvals scope dir");
    let path = scopes_dir.join("sync.jsonl");
    let os_fs = OsWorkspaceFs::new();
    let mut store = if path.exists() {
        LocalApprovalScope::load(&os_fs, path.to_str().unwrap())
            .await
            .expect("load existing local approvals")
    } else {
        LocalApprovalScope::new(path.to_str().unwrap())
    };
    store
        .enqueue_pending(
            &os_fs,
            record.approval_id.clone(),
            record.requester_label.clone(),
            record.requester_tier,
            record.request.clone(),
            record.created_at_ms,
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
        )
        .await
        .expect("enqueue_pending");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

fn make_pending_approval(
    approval_id: &str,
    dispatch_id: &str,
    swarm_id: &str,
    payload_sha256: &str,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> ApprovalRecord {
    let requester_peer = PeerId::from("a".repeat(64));
    let target_peer = PeerId::from("b".repeat(64));
    let sw = SwarmId::from(swarm_id);
    let proj = ProjectSlug::from("epsilon");
    let request = RemoteDispatchRequest {
        dispatch_id: dispatch_id.to_owned(),
        requester_peer: requester_peer.clone(),
        target_peer,
        swarm_id: sw.clone(),
        project: proj.clone(),
        op: RemoteDispatchOp::SpawnMember {
            swarm_id: sw.clone(),
            project: proj.clone(),
            member_name: "remote-worker".to_owned(),
            brief: "build".to_owned(),
            model: None,
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        },
        issued_at_ms: created_at_ms,
        expires_at_ms,
        payload_sha256_hex: payload_sha256.to_owned(),
        signature_hex: "1".repeat(128),
    };
    ApprovalRecord {
        approval_id: approval_id.to_owned(),
        dispatch_id: dispatch_id.to_owned(),
        requester_peer,
        requester_label: "dev-server".to_owned(),
        requester_tier: NodeTrustTier::DevServer,
        swarm_id: sw,
        project: proj,
        op_summary: "spawn remote-worker".to_owned(),
        payload_sha256_hex: payload_sha256.to_owned(),
        request,
        status: ApprovalStatus::Pending,
        created_at_ms,
        expires_at_ms,
        decided_at_ms: None,
        decided_by: None,
    }
}

#[tokio::test]
async fn approval_card_rejects_invalid_payloads_before_deciding_or_acknowledging() {
    use epsilon_daemon::RpcClientError;
    use epsilon_proto::{MAX_CARD_BODY_BYTES, MAX_CARD_CHOICES, RpcError};

    let clock = Arc::new(ManualClock::new(50_000));
    let node = TestNode::start(clock.clone()).await;
    let client = node.client().await;
    let swarm_id = "sw-appr-validation";
    create_swarm(&client, swarm_id, &node.workspace_dir).await;
    let init = client
        .call("mesh.init", json!({ "label": "owner-node" }))
        .await
        .expect("mesh.init");
    let local_peer = PeerId::from(init["peer_id"].as_str().unwrap());
    let mesh_dir = node.home_dir.join("mesh");
    let owner_key = Ed25519KeyPair::load_from_file(&mesh_dir.join("ca.key")).unwrap();
    let mut record = make_pending_approval(
        "appr-validation",
        "disp-validation",
        swarm_id,
        &"cd".repeat(32),
        clock.now_ms(),
        70_000,
    );
    record.request.target_peer = local_peer.clone();
    write_approval_store_record(&node.home_dir, &record).await;
    let posted = client
        .call(
            "card.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "kind": CardKind::Approval {
                    approval_id: record.approval_id.clone(),
                    dispatch_id: record.dispatch_id.clone(),
                    payload_sha256: record.payload_sha256_hex.clone(),
                    target_peer_id: Some(local_peer.clone()),
                    expires_at_ms: record.expires_at_ms,
                    summary: "Approve build".to_owned(),
                },
            }),
        )
        .await
        .expect("post backed approval");
    let card_id = posted["card_id"].as_str().unwrap();
    let detached = sign_approval_card_response(
        &record.swarm_id,
        card_id,
        &record.approval_id,
        &record.dispatch_id,
        &record.payload_sha256_hex,
        "deny",
        Some(&local_peer),
        &owner_key,
    );
    let signed = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: record.approval_id.clone(),
            dispatch_id: record.dispatch_id.clone(),
            payload_sha256_hex: record.payload_sha256_hex.clone(),
            target_peer_id: local_peer,
            decision: ApprovalDecisionKind::Deny,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: record.expires_at_ms,
            owner_public_key_hex: owner_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_key,
    )
    .expect("sign mobile denial");

    let approvals = node
        .home_dir
        .join("scopes")
        .join(epsilon_proto::LOCAL_APPROVALS_SCOPE_ID)
        .join("sync.jsonl");
    let dedup = mesh_dir.join("dispatch_dedup.jsonl");
    let board = node
        .home_dir
        .join("swarms")
        .join(swarm_id)
        .join("sync.jsonl");
    let pending = fs::read(&approvals).unwrap();
    let open = fs::read(&board).unwrap();
    let invalid_fields = [
        ("text", json!("x".repeat(MAX_CARD_BODY_BYTES + 1))),
        (
            "data_json",
            json!({"blob": "x".repeat(MAX_CARD_DATA_JSON_BYTES)}),
        ),
        (
            "selected_choices",
            json!(
                (0..=MAX_CARD_CHOICES)
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
            ),
        ),
    ];
    for mut decision in [
        json!({"action": "deny"}),
        json!({"action": "approve_once"}),
        json!({"action": "approve_swarm"}),
        json!({
            "action": "deny",
            "owner_pubkey_hex": owner_key.public_key_hex(),
            "owner_signature_hex": detached,
        }),
        json!({"signed_decision": signed}),
    ] {
        decision["card_id"] = json!(card_id);
        decision["swarm_id"] = json!(swarm_id);
        decision["from"] = json!("user");
        for &(field, ref invalid) in &invalid_fields {
            let mut params = decision.clone();
            params[field] = invalid.clone();
            let err = client.call("card.respond", params).await.unwrap_err();
            assert!(
                matches!(&err, RpcClientError::Rpc { code: RpcError::INVALID_PARAMS, message, .. }
                    if message.contains(field)),
                "unexpected {field} error: {err}"
            );
            assert!(
                fs::read(&approvals).unwrap() == pending,
                "approval log changed"
            );
            assert!(!dedup.try_exists().unwrap(), "dispatch acknowledged");
            assert!(fs::read(&board).unwrap() == open, "Board changed");
        }
    }

    // Retry the same Card. Validate after deduplication and the Approval lifecycle override.
    let decided = client
        .call(
            "card.respond",
            json!({
                "swarm_id": swarm_id,
                "card_id": card_id,
                "from": "user",
                "action": "deny",
                "next_state": "open",
                "selected_choices": vec!["same"; MAX_CARD_CHOICES + 1],
            }),
        )
        .await
        .expect("valid response after rejected attempts");
    assert_eq!(decided["card"]["state"], "resolved");
    assert_eq!(decided["card"]["responses"].as_array().unwrap().len(), 1);
    assert_eq!(decided["response"]["action"], "deny");
    assert_eq!(decided["response"]["selected_choices"], json!(["same"]));
    let store = LocalApprovalScope::load(&OsWorkspaceFs::new(), approvals.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(
        store.get(&record.approval_id).unwrap().status,
        ApprovalStatus::Denied
    );
    assert!(dedup.try_exists().unwrap());
    node.shutdown().await;
}

#[tokio::test]
async fn approval_card_enforces_receiver_store_anti_spoofing_ttl_and_inbox_isolation() {
    let clock = Arc::new(ManualClock::new(50_000));
    let node = TestNode::start(clock.clone()).await;
    let client = node.client().await;
    create_swarm(&client, "sw-appr-sec", &node.workspace_dir).await;

    let real_sha = "cd".repeat(32);
    let record = make_pending_approval(
        "appr-real-1",
        "disp-real-1",
        "sw-appr-sec",
        &real_sha,
        50_000,
        70_000,
    );
    write_approval_store_record(&node.home_dir, &record).await;

    // 1. Mismatched dispatch_id, mismatched sha256, extended inner TTL, and extended outer TTL
    //    must ALL fail closed on both card.post and board.post!
    for bad_kind in [
        CardKind::Approval {
            approval_id: "appr-real-1".to_owned(),
            dispatch_id: "disp-WRONG".to_owned(),
            payload_sha256: real_sha.clone(),
            target_peer_id: None,
            expires_at_ms: 70_000,
            summary: "Bad dispatch".to_owned(),
        },
        CardKind::Approval {
            approval_id: "appr-real-1".to_owned(),
            dispatch_id: "disp-real-1".to_owned(),
            payload_sha256: "ef".repeat(32),
            target_peer_id: None,
            expires_at_ms: 70_000,
            summary: "Bad sha".to_owned(),
        },
        CardKind::Approval {
            approval_id: "appr-real-1".to_owned(),
            dispatch_id: "disp-real-1".to_owned(),
            payload_sha256: real_sha.clone(),
            target_peer_id: None,
            expires_at_ms: 99_000,
            summary: "Extended inner TTL".to_owned(),
        },
    ] {
        assert!(
            client
                .call(
                    "card.post",
                    json!({
                        "swarm_id": "sw-appr-sec",
                        "from": "coordinator",
                        "kind": bad_kind,
                    }),
                )
                .await
                .is_err()
        );
        assert!(
            client
                .call(
                    "board.post",
                    json!({
                        "swarm_id": "sw-appr-sec",
                        "from": "coordinator",
                        "kind": "card",
                        "body": "spoof",
                        "payload": BoardPayload::Card(Box::new(CardPayload {
                            title: None,
                            parent_card_id: None,
                            to: vec!["user".to_owned()],
                            expires_at_ms: None,
                            dedup_key: None,
                            reply_to_member: None,
                            kind: bad_kind,
                        })),
                    }),
                )
                .await
                .is_err()
        );
    }

    // Outer expires_at_ms > approval expires_at_ms must also fail closed.
    assert!(
        client
            .call(
                "card.post",
                json!({
                    "swarm_id": "sw-appr-sec",
                    "from": "coordinator",
                    "expires_at_ms": 99_000,
                    "kind": CardKind::Approval {
                        approval_id: "appr-real-1".to_owned(),
                        dispatch_id: "disp-real-1".to_owned(),
                        payload_sha256: real_sha.clone(),
                        target_peer_id: None,
                        expires_at_ms: 70_000,
                        summary: "Extended outer TTL".to_owned(),
                    },
                }),
            )
            .await
            .is_err()
    );

    // 2. Valid backed Approval card posts cleanly, does NOT leak into inbox.list `open_cards`
    //    (authoritative Layer-4 `approvals` surfaces it once), and rejects non-`user` responder.
    let posted = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-appr-sec",
                "from": "coordinator",
                "kind": CardKind::Approval {
                    approval_id: "appr-real-1".to_owned(),
                    dispatch_id: "disp-real-1".to_owned(),
                    payload_sha256: real_sha.clone(),
                    target_peer_id: None,
                    expires_at_ms: 70_000,
                    summary: "Approve remote build".to_owned(),
                },
            }),
        )
        .await
        .expect("backed approval card posts");
    let appr_card_id = posted["card_id"].as_str().unwrap().to_owned();

    let inbox = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list");
    assert_eq!(inbox["pending_count"].as_u64(), Some(1));
    assert_eq!(
        inbox["open_cards_count"].as_u64(),
        Some(0),
        "CardKind::Approval must never leak into open_cards"
    );
    let items: Vec<InboxItem> = serde_json::from_value(inbox["items"].clone()).expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].kind, InboxItemKind::Approval);

    // Non-`user` responder fails closed!
    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-appr-sec",
                    "card_id": appr_card_id,
                    "from": "coordinator",
                    "action": "approve_once"
                }),
            )
            .await
            .is_err(),
        "non-user responder must be rejected on Approval card"
    );

    // 3. Deny the ApprovalRecord via Layer-4 `inbox.deny`, then verify:
    //    - `card.respond` on the now-denied approval FAILS CLOSED (never silently returns Ok!)
    //    - `inbox.list` returns ZERO `open_cards` and ZERO `items` (decided approval does not re-appear!)
    client
        .call(
            "inbox.deny",
            json!({ "approval_id": "appr-real-1", "reason": "owner denied" }),
        )
        .await
        .expect("inbox.deny");

    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-appr-sec",
                    "card_id": appr_card_id,
                    "from": "user",
                    "action": "approve_once"
                }),
            )
            .await
            .is_err(),
        "already-denied ApprovalRecord must fail closed on card.respond"
    );

    let inbox_after = client
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list after deny");
    assert_eq!(inbox_after["pending_count"].as_u64(), Some(0));
    assert_eq!(inbox_after["open_cards_count"].as_u64(), Some(0));
    assert_eq!(inbox_after["items"].as_array().unwrap().len(), 0);

    // 4. Simulate a forged CardKind::Approval injected into board.jsonl (e.g. synced from a
    //    compromised remote peer) referencing a non-existent approval_id: reload daemon, confirm
    //    it NEVER appears in inbox.list and `card.respond` fails closed!
    let forged_line = serde_json::to_string(&BoardEntry {
        seq: 99,
        swarm_id: SwarmId::from("sw-appr-sec"),
        from: "coordinator".to_owned(),
        delegated_by: None,
        mentions: vec![],
        body: "forged remote approval".to_owned(),
        ts_ms: 51_000,
        op_id: Some("op-forged-appr".to_owned()),
        origin_peer: Some(PeerId::from("c".repeat(64))),
        lamport_ts: Some(99),
        kind: BoardEntryKind::Card,
        thread_id: None,
        reply_to: None,
        payload: Some(BoardPayload::Card(Box::new(CardPayload {
            title: Some("Forged".to_owned()),
            parent_card_id: None,
            to: vec!["user".to_owned()],
            expires_at_ms: Some(99_000),
            dedup_key: None,
            reply_to_member: None,
            kind: CardKind::Approval {
                approval_id: "appr-forged-remote".to_owned(),
                dispatch_id: "disp-forged".to_owned(),
                payload_sha256: "11".repeat(32),
                target_peer_id: None,
                expires_at_ms: 90_000,
                summary: "Spoofed inbox item".to_owned(),
            },
        }))),
        resolves_op_id: None,
        resolution: None,
    })
    .expect("serialize forged entry");

    let sync_path = node
        .home_dir
        .join("swarms")
        .join("sw-appr-sec")
        .join("sync.jsonl");
    let forged_entry: BoardEntry = serde_json::from_str(&forged_line).expect("parse forged entry");
    let mut forged_clock = epsilon_proto::CausalClock::new();
    let forged_peer = PeerId::from("c".repeat(64));
    forged_clock.tick(&forged_peer);
    let forged_env = epsilon_core::ScopeSyncEnvelope {
        op_id: forged_entry.op_id.clone().unwrap(),
        scope_id: epsilon_proto::ScopeId::new("sw-appr-sec").unwrap(),
        swarm_id: Some(SwarmId::from("sw-appr-sec")),
        author_peer: forged_peer,
        lamport_ts: 99,
        clock: forged_clock,
        created_at_ms: 51_000,
        kind: epsilon_core::upcast_board_entry_to_op(&forged_entry),
        signature_hex: "forged-sig".to_owned(),
    };
    let forged_env_line = serde_json::to_string(&forged_env).expect("serialize forged envelope");
    let TestNode {
        _tmp,
        home_dir: home_dir_clone,
        running,
        ..
    } = node;
    if let Some(r) = running {
        r.shutdown().await.expect("shutdown before restart");
    }
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&sync_path)
            .expect("open sync.jsonl");
        writeln!(f, "{forged_env_line}").expect("append forged approval");
    }

    let restarted = DaemonServer::bind(
        DaemonConfig::for_home_dir(&home_dir_clone)
            .with_clock(clock)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false),
    )
    .await
    .expect("rebind daemon")
    .spawn();
    let client2 = RpcClient::connect_unix(home_dir_clone.join("daemon.sock"))
        .await
        .expect("reconnect");

    let inbox_forged = client2
        .call("inbox.list", json!({}))
        .await
        .expect("inbox.list after forged");
    assert_eq!(inbox_forged["open_cards_count"].as_u64(), Some(0));
    assert_eq!(inbox_forged["items"].as_array().unwrap().len(), 0);
    assert!(
        client2
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-appr-sec",
                    "card_id": "op-forged-appr",
                    "from": "user",
                    "action": "approve_once"
                }),
            )
            .await
            .is_err(),
        "remotely forged unbacked Approval card must fail closed on card.respond"
    );

    restarted.shutdown().await.expect("shutdown restarted");
}

#[tokio::test]
async fn card_lifecycle_monotonic_rejects_regression_to_open_or_expired() {
    let clock = Arc::new(ManualClock::new(60_000));
    let node = TestNode::start(clock).await;
    let client = node.client().await;
    create_swarm(&client, "sw-mono", &node.workspace_dir).await;

    let asked = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-mono",
                "from": "coordinator",
                "prompt": "Pick?"
            }),
        )
        .await
        .expect("card.ask");
    let card_id = asked["card_id"].as_str().unwrap().to_owned();

    // Advance Open -> Responded.
    let first = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-mono",
                "card_id": card_id,
                "from": "user",
                "text": "initial answer"
            }),
        )
        .await
        .expect("first respond");
    assert_eq!(first["card"]["state"].as_str(), Some("responded"));

    // Attempt regression to `open` or synthetic `expired` -> MUST fail closed!
    for forbidden in ["open", "expired"] {
        assert!(
            client
                .call(
                    "card.respond",
                    json!({
                        "swarm_id": "sw-mono",
                        "card_id": card_id,
                        "from": "user",
                        "text": "attempt regression",
                        "next_state": forbidden
                    }),
                )
                .await
                .is_err(),
            "card.respond next_state='{forbidden}' must fail closed"
        );
    }

    let shown = client
        .call(
            "card.show",
            json!({ "swarm_id": "sw-mono", "card_id": card_id }),
        )
        .await
        .expect("card.show");
    assert_eq!(shown["card"]["state"].as_str(), Some("responded"));

    node.shutdown().await;
}

#[tokio::test]
async fn delegated_by_provenance_persists_syncs_and_enforces_anti_impersonation() {
    let clock = Arc::new(ManualClock::new(70_000));
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind rendezvous");
    let rendezvous_url = rendezvous.base_url();

    let mut node_a = TestNode::start(Arc::clone(&clock)).await;
    let node_b = TestNode::start(Arc::clone(&clock)).await;
    let client_a = node_a.client().await;
    let client_b = node_b.client().await;

    create_swarm(&client_a, "sw-cos-prov", &node_a.workspace_dir).await;
    create_swarm(&client_b, "sw-cos-prov", &node_b.workspace_dir).await;

    for client in [&client_a, &client_b] {
        client
            .call(
                "swarm.sync.configure",
                json!({
                    "swarm_id": "sw-cos-prov",
                    "rendezvous_url": rendezvous_url,
                    "key_hex": "42".repeat(32),
                    "poll_interval_ms": 60_000,
                }),
            )
            .await
            .expect("configure sync");
    }

    // 1. Valid non-impersonating delegated posts: from="chief-of-staff", delegated_by="user".
    let bp = client_a
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-cos-prov",
                "from": "chief-of-staff",
                "delegated_by": "user",
                "to": ["@coordinator"],
                "body": "Owner approved slice A; please dispatch."
            }),
        )
        .await
        .expect("delegated board.post");
    assert_eq!(bp["entry"]["from"].as_str(), Some("chief-of-staff"));
    assert_eq!(bp["entry"]["delegated_by"].as_str(), Some("user"));
    assert_eq!(bp["message"]["delegated_by"].as_str(), Some("user"));

    let asked = client_a
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-cos-prov",
                "from": "chief-of-staff",
                "delegated_by": "@user",
                "to": ["coordinator"],
                "title": "Slice confirmation",
                "prompt": "Confirm readiness for slice B?",
                "choices": [{ "id": "ready", "label": "Ready" }]
            }),
        )
        .await
        .expect("delegated card.ask");
    let ask_card_id = asked["card_id"].as_str().unwrap().to_owned();
    assert_eq!(asked["card"]["from"].as_str(), Some("chief-of-staff"));
    assert_eq!(asked["card"]["delegated_by"].as_str(), Some("user"));
    assert_eq!(asked["entry"]["delegated_by"].as_str(), Some("user"));

    let posted = client_a
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cos-prov",
                "from": "chief-of-staff",
                "delegated_by": "user",
                "kind": {
                    "card_kind": "handoff",
                    "summary": "Briefing synthesized for owner review."
                }
            }),
        )
        .await
        .expect("delegated card.post");
    let handoff_card_id = posted["card_id"].as_str().unwrap().to_owned();
    assert_eq!(posted["card"]["delegated_by"].as_str(), Some("user"));

    let responded = client_a
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-cos-prov",
                "card_id": ask_card_id,
                "from": "chief-of-staff",
                "delegated_by": "user",
                "selected_choices": ["ready"],
                "text": "Owner confirmed."
            }),
        )
        .await
        .expect("delegated card.respond");
    assert_eq!(
        responded["card"]["responses"][0]["from"].as_str(),
        Some("chief-of-staff")
    );
    assert_eq!(
        responded["card"]["responses"][0]["delegated_by"].as_str(),
        Some("user")
    );
    assert_eq!(responded["entry"]["delegated_by"].as_str(), Some("user"));

    // 2. Hard anti-impersonation (`PR-08`): from="user" + delegated_by=Some(...) MUST fail closed
    //    across board.post, card.ask, card.post, and card.respond!
    let forged_board = client_a
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-cos-prov",
                "from": "user",
                "delegated_by": "chief-of-staff",
                "body": "forged user"
            }),
        )
        .await
        .expect_err("forged board.post from: user + delegated_by must fail");
    assert!(
        forged_board.to_string().contains("cannot be forged"),
        "unexpected error: {forged_board}"
    );

    assert!(
        client_a
            .call(
                "card.ask",
                json!({
                    "swarm_id": "sw-cos-prov",
                    "from": "user",
                    "delegated_by": "chief-of-staff",
                    "prompt": "forged ask"
                }),
            )
            .await
            .is_err(),
        "forged card.ask from: user + delegated_by must fail"
    );

    assert!(
        client_a
            .call(
                "card.post",
                json!({
                    "swarm_id": "sw-cos-prov",
                    "from": "user",
                    "delegated_by": "chief-of-staff",
                    "kind": {
                        "card_kind": "handoff",
                        "summary": "forged handoff"
                    }
                }),
            )
            .await
            .is_err(),
        "forged card.post from: user + delegated_by must fail"
    );

    assert!(
        client_a
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-cos-prov",
                    "card_id": handoff_card_id,
                    "from": "user",
                    "delegated_by": "chief-of-staff",
                    "text": "forged response"
                }),
            )
            .await
            .is_err(),
        "forged card.respond from: user + delegated_by must fail"
    );

    // Self-delegation MUST fail closed.
    assert!(
        client_a
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-cos-prov",
                    "from": "chief-of-staff",
                    "delegated_by": "chief-of-staff",
                    "body": "self delegated"
                }),
            )
            .await
            .is_err(),
        "self-delegation on board.post must fail"
    );
    assert!(
        client_a
            .call(
                "card.ask",
                json!({
                    "swarm_id": "sw-cos-prov",
                    "from": "chief-of-staff",
                    "delegated_by": "chief-of-staff",
                    "prompt": "self delegated"
                }),
            )
            .await
            .is_err(),
        "self-delegation on card.ask must fail"
    );

    // 3. Replicate via OfflineSwarmSync and verify `delegated_by` survives signature verification
    //    and causal projection on peer B!
    client_a
        .call("swarm.sync.push", json!({ "swarm_id": "sw-cos-prov" }))
        .await
        .expect("push from A");
    client_b
        .call("swarm.sync.pull", json!({ "swarm_id": "sw-cos-prov" }))
        .await
        .expect("pull on B");

    let synced_card = client_b
        .call(
            "card.show",
            json!({ "swarm_id": "sw-cos-prov", "card_id": ask_card_id }),
        )
        .await
        .expect("card.show on B");
    assert_eq!(synced_card["card"]["from"].as_str(), Some("chief-of-staff"));
    assert_eq!(synced_card["card"]["delegated_by"].as_str(), Some("user"));
    assert_eq!(
        synced_card["card"]["responses"][0]["delegated_by"].as_str(),
        Some("user")
    );

    let synced_board = client_b
        .call("board.tail", json!({ "swarm_id": "sw-cos-prov" }))
        .await
        .expect("board.tail on B");
    let synced_msgs = synced_board["messages"].as_array().unwrap();
    assert!(
        synced_msgs
            .iter()
            .any(|m| m["from"] == "chief-of-staff" && m["delegated_by"] == "user"),
        "synced board.tail must preserve delegated_by: {synced_msgs:?}"
    );

    // 4. Restart node A and verify JSONL reload preserves `delegated_by` losslessly (`PR-06`).
    drop(client_a);
    if let Some(running) = node_a.running.take() {
        running.shutdown().await.expect("shutdown node A");
    }
    let config_a2 = DaemonConfig::for_home_dir(&node_a.home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::new(StubTestModel))
        .with_enable_iroh_inbound_supervisor(false);
    let server_a2 = DaemonServer::bind(config_a2).await.expect("rebind node A");
    node_a.running = Some(server_a2.spawn());
    let client_a2 = node_a.client().await;

    let reloaded_card = client_a2
        .call(
            "card.show",
            json!({ "swarm_id": "sw-cos-prov", "card_id": ask_card_id }),
        )
        .await
        .expect("reloaded card.show");
    assert_eq!(reloaded_card["card"]["delegated_by"].as_str(), Some("user"));
    assert_eq!(
        reloaded_card["card"]["responses"][0]["delegated_by"].as_str(),
        Some("user")
    );
    let reloaded_tail = client_a2
        .call("board.tail", json!({ "swarm_id": "sw-cos-prov" }))
        .await
        .expect("reloaded board.tail");
    assert!(
        reloaded_tail["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["from"] == "chief-of-staff" && m["delegated_by"] == "user")
    );

    drop(client_a2);
    drop(client_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
    rendezvous.shutdown().await;
}

#[tokio::test]
async fn card_respond_prose_mentions_do_not_wake_workers_rpc_integration() {
    let clock = Arc::new(ManualClock::new(1_735_000_000_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;

    create_swarm(&client, "sw-card-245", &node.workspace_dir).await;
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-card-245",
                "requester": "coordinator",
                "name": "worker-1",
                "workspace_mode": "inherit",
                "brief": "stand by"
            }),
        )
        .await
        .expect("add worker-1");

    // Coordinator asks user a Question card.
    let ask_res = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-card-245",
                "from": "coordinator",
                "to": ["user"],
                "title": "Board catch-up policy",
                "prompt": "Choose catch-up option",
                "choices": [
                    { "id": "option-a", "label": "Option A" }
                ],
                "allow_freeform": true
            }),
        )
        .await
        .expect("card.ask");
    let card_id = ask_res["card"]["card_id"].as_str().unwrap().to_owned();

    // User responds with prose mentioning `@all` and `@worker-1` (Card #245).
    let resp = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-card-245",
                "card_id": card_id,
                "from": "user",
                "selected_choices": ["option-a"],
                "text": "Option (A): scope catch-up instead of waking @all or @worker-1"
            }),
        )
        .await
        .expect("card.respond");

    let resp_mentions: Vec<&str> = resp["entry"]["mentions"]
        .as_array()
        .expect("mentions array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        resp_mentions,
        vec!["coordinator"],
        "CardResponse mentions must derive strictly from explicit recipients, never prose @all/@worker-1"
    );

    let wake_ups = resp["wake_ups"].as_array().expect("wake_ups array");
    let woken_members: Vec<&str> = wake_ups
        .iter()
        .filter_map(|w| w["member"].as_str())
        .collect();
    assert!(
        !woken_members.contains(&"worker-1"),
        "worker-1 must NOT be woken by @all/@worker-1 in CardResponse prose: {woken_members:?}"
    );
    assert_eq!(woken_members, vec!["coordinator"]);

    drop(client);
    node.shutdown().await;
}

#[tokio::test]
async fn card_triage_rpc_snooze_unsnooze_persistence_and_wake_on_activity() {
    let clock = Arc::new(ManualClock::new(100_000));
    let node = TestNode::start(clock.clone()).await;
    let client = node.client().await;
    create_swarm(&client, "sw-triage-rpc", &node.workspace_dir).await;

    let asked = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-triage-rpc",
                "from": "coordinator",
                "title": "Deploy window",
                "prompt": "Deploy tonight?",
                "choices": [{ "id": "yes", "label": "Yes" }, { "id": "no", "label": "No" }],
                "thread_id": "thr-deploy",
            }),
        )
        .await
        .expect("card.ask");
    let card_id = asked["card_id"].as_str().unwrap().to_owned();

    // Snooze via `card.triage` (default wake_on_activity = true).
    clock.advance(1_000);
    let snoozed = client
        .call(
            "card.triage",
            json!({
                "swarm_id": "sw-triage-rpc",
                "card_id": card_id,
                "actor": "user",
                "snoozed_until_ms": 200_000,
            }),
        )
        .await
        .expect("card.triage snooze");
    assert_eq!(snoozed["triage"]["is_snoozed"], json!(true));
    assert_eq!(snoozed["triage"]["snoozed_until_ms"], json!(200_000));
    assert_eq!(snoozed["triage"]["wake_on_activity"], json!(true));

    // Verify `card.list` snoozed_only / exclude_snoozed filters and `card.show` triage field.
    let only_snoozed = client
        .call(
            "card.list",
            json!({ "swarm_id": "sw-triage-rpc", "snoozed_only": true }),
        )
        .await
        .expect("card.list snoozed_only");
    assert_eq!(only_snoozed["count"], json!(1));
    assert_eq!(only_snoozed["triage"][&card_id]["is_snoozed"], json!(true));

    let without_snoozed = client
        .call(
            "card.list",
            json!({ "swarm_id": "sw-triage-rpc", "exclude_snoozed": true }),
        )
        .await
        .expect("card.list exclude_snoozed");
    assert_eq!(without_snoozed["count"], json!(0));

    // Restart daemon and verify durable snooze survives reload!
    let TestNode {
        _tmp,
        home_dir,
        running,
        ..
    } = node;
    drop(client);
    if let Some(r) = running {
        r.shutdown().await.expect("shutdown before reload");
    }
    let restarted = DaemonServer::bind(
        DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock.clone())
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false),
    )
    .await
    .expect("rebind")
    .spawn();
    let client2 = RpcClient::connect_unix(home_dir.join("daemon.sock"))
        .await
        .expect("reconnect");

    let shown = client2
        .call(
            "card.show",
            json!({ "swarm_id": "sw-triage-rpc", "card_id": card_id }),
        )
        .await
        .expect("card.show after restart");
    assert_eq!(shown["triage"]["is_snoozed"], json!(true));

    // Follow-up Message referencing the card automatically wakes it!
    clock.advance(2_000);
    client2
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-triage-rpc",
                "from": "coordinator",
                "body": "CI finished green; ready whenever you are",
                "reply_to": card_id,
            }),
        )
        .await
        .expect("follow-up board.post");

    let woken = client2
        .call(
            "card.show",
            json!({ "swarm_id": "sw-triage-rpc", "card_id": card_id }),
        )
        .await
        .expect("card.show after activity");
    assert_eq!(woken["triage"]["is_snoozed"], json!(false));
    assert_eq!(woken["triage"]["woken_by_activity"], json!(true));

    // Re-snooze and explicitly unsnooze with `snoozed_until_ms: null`.
    clock.advance(1_000);
    client2
        .call(
            "card.triage",
            json!({
                "swarm_id": "sw-triage-rpc",
                "card_id": card_id,
                "from": "chief-of-staff",
                "delegated_by": "user",
                "snoozed_until_ms": 250_000,
                "wake_on_activity": false,
            }),
        )
        .await
        .expect("delegated re-snooze");
    clock.advance(1_000);
    let unsnoozed = client2
        .call(
            "card.triage",
            json!({
                "swarm_id": "sw-triage-rpc",
                "card_id": card_id,
                "actor": "user",
                "snoozed_until_ms": null,
            }),
        )
        .await
        .expect("explicit unsnooze");
    assert_eq!(unsnoozed["triage"]["is_snoozed"], json!(false));
    assert!(unsnoozed["triage"]["snoozed_until_ms"].is_null());

    drop(client2);
    restarted.shutdown().await.expect("shutdown restarted");
}

#[tokio::test]
async fn delegated_by_validation_on_board_resolve_card_resolve_and_card_cancel() {
    let clock = Arc::new(ManualClock::new(200_000));
    let node = TestNode::start(clock).await;
    let client = node.client().await;
    create_swarm(&client, "sw-del-res", &node.workspace_dir).await;

    let c1 = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-del-res",
                "from": "coordinator",
                "prompt": "Resolve me",
            }),
        )
        .await
        .expect("card 1");
    let c1_id = c1["card_id"].as_str().unwrap().to_owned();

    let c2 = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-del-res",
                "from": "coordinator",
                "prompt": "Cancel me",
            }),
        )
        .await
        .expect("card 2");
    let c2_id = c2["card_id"].as_str().unwrap().to_owned();

    let dec = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-del-res",
                "from": "coordinator",
                "kind": "decision_request",
                "body": "Pick option",
                "payload": {
                    "type": "decision_request",
                    "question": "Pick option",
                    "options": ["a", "b"],
                    "blocking": true,
                },
            }),
        )
        .await
        .expect("decision");
    let dec_id = dec["entry"]["op_id"].as_str().unwrap().to_owned();

    // Fail closed on empty delegated_by, self-delegation, and user impersonation.
    for (method, target_field, target_val) in [
        ("card.resolve", "card_id", c1_id.as_str()),
        ("card.cancel", "card_id", c2_id.as_str()),
        ("board.resolve", "target_op_id", dec_id.as_str()),
    ] {
        for (from, del) in [
            ("chief-of-staff", "   "),
            ("chief-of-staff", "chief-of-staff"),
            ("user", "chief-of-staff"),
        ] {
            assert!(
                client
                    .call(
                        method,
                        json!({
                            "swarm_id": "sw-del-res",
                            target_field: target_val,
                            "from": from,
                            "delegated_by": del,
                        }),
                    )
                    .await
                    .is_err(),
                "{method} must reject from={from} delegated_by={del:?}"
            );
        }
    }

    // Valid delegated transitions succeed and record `delegated_by: "user"` on entry.
    let r1 = client
        .call(
            "card.resolve",
            json!({
                "swarm_id": "sw-del-res",
                "card_id": c1_id,
                "from": "chief-of-staff",
                "delegated_by": "user",
                "rationale": "Owner approved",
            }),
        )
        .await
        .expect("delegated card.resolve");
    assert_eq!(r1["entry"]["from"], json!("chief-of-staff"));
    assert_eq!(r1["entry"]["delegated_by"], json!("user"));
    assert_eq!(r1["card"]["state"], json!("resolved"));

    let r2 = client
        .call(
            "card.cancel",
            json!({
                "swarm_id": "sw-del-res",
                "card_id": c2_id,
                "from": "chief-of-staff",
                "delegated_by": "user",
                "rationale": "No longer needed",
            }),
        )
        .await
        .expect("delegated card.cancel");
    assert_eq!(r2["entry"]["delegated_by"], json!("user"));
    assert_eq!(r2["card"]["state"], json!("cancelled"));

    let r3 = client
        .call(
            "board.resolve",
            json!({
                "swarm_id": "sw-del-res",
                "target_op_id": dec_id,
                "from": "chief-of-staff",
                "delegated_by": "user",
                "status": "approved",
                "chosen_option": "a",
            }),
        )
        .await
        .expect("delegated board.resolve");
    assert_eq!(r3["entry"]["delegated_by"], json!("user"));

    drop(client);
    node.shutdown().await;
}

#[tokio::test]
async fn canonical_five_kind_board_list_upcasting_and_typed_board_events() {
    let clock = Arc::new(ManualClock::new(300_000));
    let node = TestNode::start(clock).await;
    let client = node.client().await;
    create_swarm(&client, "sw-5kind", &node.workspace_dir).await;

    // Post legacy DecisionRequest + TaskCard + typed ScheduleFired Board Event.
    let dec = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-5kind",
                "from": "coordinator",
                "kind": "decision_request",
                "body": "Legacy decision",
                "payload": {
                    "type": "decision_request",
                    "question": "Legacy decision",
                    "options": ["x", "y"],
                    "blocking": false,
                },
            }),
        )
        .await
        .expect("legacy decision");
    let dec_id = dec["entry"]["op_id"].as_str().unwrap().to_owned();

    let ev = client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-5kind",
                "from": "system",
                "body": "Hourly synthesis fired",
                "event_kind": "schedule_fired",
                "event_details": { "schedule_id": "sched-99" },
            }),
        )
        .await
        .expect("typed board event");
    assert_eq!(ev["canonical_kind"], json!("event"));

    // Filter by canonical_kind = "event" returns only the typed Board Event.
    let events_list = client
        .call(
            "board.list",
            json!({ "swarm_id": "sw-5kind", "canonical_kind": "event" }),
        )
        .await
        .expect("board.list event");
    assert_eq!(events_list["entries"].as_array().unwrap().len(), 1);

    // Filter by canonical_kind = "card" with upcast = true upcasts legacy DecisionRequest to Card!
    let upcast_cards = client
        .call(
            "board.list",
            json!({ "swarm_id": "sw-5kind", "canonical_kind": "card", "upcast": true }),
        )
        .await
        .expect("board.list upcast cards");
    assert_eq!(upcast_cards["entries"].as_array().unwrap().len(), 1);
    assert_eq!(upcast_cards["entries"][0]["kind"], json!("card"));
    assert_eq!(
        upcast_cards["entries"][0]["payload"]["kind"]["card_kind"],
        json!("question")
    );

    // `card.show` seamlessly projects the upcasted legacy entry as a Card, and internal events do
    // NOT appear in `card.list`!
    let shown = client
        .call(
            "card.show",
            json!({ "swarm_id": "sw-5kind", "card_id": dec_id }),
        )
        .await
        .expect("card.show legacy decision");
    assert_eq!(shown["card"]["kind"]["card_kind"], json!("question"));

    let listed = client
        .call("card.list", json!({ "swarm_id": "sw-5kind" }))
        .await
        .expect("card.list");
    assert_eq!(listed["count"], json!(1));

    drop(client);
    node.shutdown().await;
}

#[tokio::test]
async fn approval_card_accepts_ed25519_owner_signed_card_respond_and_rejects_untrusted_key() {
    let clock = Arc::new(ManualClock::new(400_000));
    let node = TestNode::start(clock.clone()).await;
    let client = node.client().await;
    create_swarm(&client, "sw-appr-ed", &node.workspace_dir).await;

    // Initialize Personal Mesh so the daemon has a real Root CA Ed25519 owner key!
    client
        .call("mesh.init", json!({ "label": "owner-node" }))
        .await
        .expect("mesh.init");
    let bus_id_res = client
        .call("mesh.bus.id", json!({}))
        .await
        .expect("mesh.bus.id");
    let local_peer = PeerId::from(bus_id_res["peer_id"].as_str().unwrap().to_owned());

    let owner_ca_key = Ed25519KeyPair::load_from_file(&node.home_dir.join("mesh").join("ca.key"))
        .expect("load mesh ca.key");
    let untrusted_key = Ed25519KeyPair::generate();

    // Test 1: Detached Ed25519 owner signature on `card.respond` (deny action avoids remote peer
    // spawn execution while exercising full approval store + signature verification!).
    let sha1 = "aa".repeat(32);
    let rec1 = make_pending_approval(
        "appr-ed-1",
        "disp-ed-1",
        "sw-appr-ed",
        &sha1,
        400_000,
        460_000,
    );
    write_approval_store_record(&node.home_dir, &rec1).await;

    // Wrong target_peer_id must fail closed on card.post!
    assert!(
        client
            .call(
                "card.post",
                json!({
                    "swarm_id": "sw-appr-ed",
                    "from": "coordinator",
                    "kind": CardKind::Approval {
                        approval_id: "appr-ed-1".to_owned(),
                        dispatch_id: "disp-ed-1".to_owned(),
                        payload_sha256: sha1.clone(),
                        target_peer_id: Some(PeerId::from("f".repeat(64))),
                        expires_at_ms: 460_000,
                        summary: "Wrong peer".to_owned(),
                    },
                }),
            )
            .await
            .is_err()
    );

    let posted1 = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-appr-ed",
                "from": "coordinator",
                "kind": CardKind::Approval {
                    approval_id: "appr-ed-1".to_owned(),
                    dispatch_id: "disp-ed-1".to_owned(),
                    payload_sha256: sha1.clone(),
                    target_peer_id: Some(local_peer.clone()),
                    expires_at_ms: 460_000,
                    summary: "Approve build 1".to_owned(),
                },
            }),
        )
        .await
        .expect("post approval card 1");
    let card1_id = posted1["card_id"].as_str().unwrap().to_owned();

    // Untrusted Ed25519 key MUST fail closed!
    let bad_sig = sign_approval_card_response(
        &SwarmId::from("sw-appr-ed"),
        &card1_id,
        "appr-ed-1",
        "disp-ed-1",
        &sha1,
        "deny",
        Some(&local_peer),
        &untrusted_key,
    );
    assert!(
        client
            .call(
                "card.respond",
                json!({
                    "swarm_id": "sw-appr-ed",
                    "card_id": card1_id,
                    "from": "user",
                    "action": "deny",
                    "owner_pubkey_hex": untrusted_key.public_key_hex(),
                    "owner_signature_hex": bad_sig,
                }),
            )
            .await
            .is_err(),
        "untrusted Ed25519 key must be rejected fail-closed"
    );

    // Valid Personal Mesh Root CA Ed25519 signature succeeds!
    let good_sig = sign_approval_card_response(
        &SwarmId::from("sw-appr-ed"),
        &card1_id,
        "appr-ed-1",
        "disp-ed-1",
        &sha1,
        "deny",
        Some(&local_peer),
        &owner_ca_key,
    );
    let decided1 = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-appr-ed",
                "card_id": card1_id,
                "from": "user",
                "action": "deny",
                "text": "owner signed deny",
                "owner_pubkey_hex": owner_ca_key.public_key_hex(),
                "owner_signature_hex": good_sig,
            }),
        )
        .await
        .expect("owner-signed detached CardResponse succeeds");
    assert_eq!(decided1["card"]["state"], json!("resolved"));

    // Test 2: Full `SignedMobileApprovalDecision` envelope via `card.respond`.
    let sha2 = "bb".repeat(32);
    let rec2 = make_pending_approval(
        "appr-ed-2",
        "disp-ed-2",
        "sw-appr-ed",
        &sha2,
        400_000,
        460_000,
    );
    write_approval_store_record(&node.home_dir, &rec2).await;
    let posted2 = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-appr-ed",
                "from": "coordinator",
                "kind": CardKind::Approval {
                    approval_id: "appr-ed-2".to_owned(),
                    dispatch_id: "disp-ed-2".to_owned(),
                    payload_sha256: sha2.clone(),
                    target_peer_id: Some(local_peer.clone()),
                    expires_at_ms: 460_000,
                    summary: "Approve build 2".to_owned(),
                },
            }),
        )
        .await
        .expect("post approval card 2");
    let card2_id = posted2["card_id"].as_str().unwrap().to_owned();

    let signed_dec = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: "appr-ed-2".to_owned(),
            dispatch_id: "disp-ed-2".to_owned(),
            payload_sha256_hex: sha2,
            target_peer_id: local_peer,
            decision: ApprovalDecisionKind::Deny,
            reason: Some("signed mobile deny via card.respond".to_owned()),
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 30_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign mobile decision");

    let decided2 = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-appr-ed",
                "card_id": card2_id,
                "from": "user",
                "signed_decision": signed_dec,
            }),
        )
        .await
        .expect("SignedMobileApprovalDecision via card.respond succeeds");
    assert_eq!(decided2["card"]["state"], json!("resolved"));
    assert_eq!(decided2["response"]["action"], json!("deny"));

    drop(client);
    node.shutdown().await;
}

#[tokio::test]
async fn scheduler_tick_emits_typed_schedule_fired_and_stall_detected_board_events() {
    let clock = Arc::new(ManualClock::new(500_000));
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).expect("create repo");
    init_git_repo(&repo_dir);

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(clock.clone())
        .with_model(Arc::new(StubTestModel))
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(config).await.expect("bind");
    let state = server.state();
    let running = server.spawn();
    let client = RpcClient::connect_unix(home_dir.join("daemon.sock"))
        .await
        .expect("connect");

    let created = client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-sched-ev",
                "title": "SchedEv",
                "base_repo_path": repo_dir.to_str().unwrap(),
                "stall_timeout_ms": 5_000,
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Schedule a one-shot timer on the coordinator session.
    client
        .call(
            "schedule.create",
            json!({
                "session_id": coord_sid,
                "kind": "once",
                "duration_ms": 2_000,
                "prompt": "check progress",
            }),
        )
        .await
        .expect("schedule.create");

    // Advance clock past schedule due time and tick scheduler -> emits typed ScheduleFired event!
    clock.advance(2_500);
    let fired = state.tick_scheduler().await;
    assert_eq!(fired.len(), 1);

    let events_after_sched = client
        .call(
            "board.list",
            json!({ "swarm_id": "sw-sched-ev", "canonical_kind": "event" }),
        )
        .await
        .expect("board.list events");
    let arr = events_after_sched["entries"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr[0]["payload"]["kind"]["data_json"]["event_kind"],
        json!("schedule_fired")
    );

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn card_01_03_05_06_non_swarm_inbox_qualified_ids_triage_and_dedup() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    init_git_repo(&repo);

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::new(StubTestModel))
        .with_enable_iroh_inbound_supervisor(false);
    let socket = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(&socket).await.expect("connect");

    // 1. CARD-01: Post a Question in standalone non-Swarm Scope `demo` (no Swarm `demo` exists).
    let posted = client
        .call(
            "card.post",
            json!({
                "scope_id": "demo",
                "from": "author",
                "to": ["@user"],
                "title": "Decision",
                "kind": {
                    "card_kind": "question",
                    "prompt": "Proceed?",
                    "choices": [
                        { "id": "red", "label": "Red" },
                        { "id": "blue", "label": "Blue" },
                        { "id": "green", "label": "Green" }
                    ],
                    "multi_select": true,
                    "allow_freeform": true
                }
            }),
        )
        .await
        .expect("card.post standalone scope");
    let card_id = posted["card_id"].as_str().expect("card_id").to_owned();
    let qualified_id = format!("card:demo:{card_id}");

    // CARD-01: Standalone scoped Question MUST appear in `inbox.list`.
    let inbox = client
        .call("inbox.list", json!({ "include_remote": false }))
        .await
        .expect("inbox.list");
    let proj_items = inbox["projection"]["items"]
        .as_array()
        .expect("projection items");
    assert!(
        proj_items
            .iter()
            .any(|item| item["id"] == json!(qualified_id) && item["card_id"] == json!(card_id)),
        "standalone scoped Question must appear in inbox.list with qualified id '{qualified_id}': {inbox}"
    );

    // CARD-03: `card.show` accepts qualified `card:demo:<id>` emitted by `inbox.list`.
    let shown_qual = client
        .call("card.show", json!({ "card_id": qualified_id }))
        .await
        .expect("card.show qualified id");
    assert_eq!(shown_qual["card"]["card_id"], json!(card_id));

    // CARD-05: Snoozing a missing card ID fails closed with NOT_FOUND.
    let missing_err = client
        .call(
            "inbox.triage",
            json!({
                "card_id": "card-does-not-exist",
                "snoozed_until_ms": clock.now_ms() + 60_000,
            }),
        )
        .await
        .expect_err("snoozing missing card must error");
    assert!(
        missing_err.to_string().contains("not found"),
        "expected not found error, got: {missing_err}"
    );

    // CARD-05: Snoozing an existing Question with a past deadline MUST return `snoozed: false`
    // and leave the Question active in Tier 1 (`questions == 1`, `snoozed == 0`).
    let past_snooze = client
        .call(
            "inbox.triage",
            json!({
                "card_id": qualified_id,
                "snoozed_until_ms": clock.now_ms() - 5_000,
            }),
        )
        .await
        .expect("past snooze rpc");
    assert_eq!(past_snooze["snoozed"], json!(false));
    let inbox_after_past = client
        .call("inbox.list", json!({ "include_remote": false }))
        .await
        .expect("inbox.list after past snooze");
    assert_eq!(
        inbox_after_past["projection"]["counts"]["questions"],
        json!(1)
    );
    assert_eq!(
        inbox_after_past["projection"]["counts"]["snoozed"],
        json!(0)
    );

    // CARD-05: Snoozing with a future deadline returns `snoozed: true` and hides it into Snoozed.
    let future_snooze = client
        .call(
            "inbox.triage",
            json!({
                "card_id": qualified_id,
                "snoozed_until_ms": clock.now_ms() + 60_000,
            }),
        )
        .await
        .expect("future snooze rpc");
    assert_eq!(future_snooze["snoozed"], json!(true));
    let inbox_after_future = client
        .call(
            "inbox.list",
            json!({ "include_remote": false, "include_snoozed": true }),
        )
        .await
        .expect("inbox.list after future snooze");
    assert_eq!(
        inbox_after_future["projection"]["counts"]["questions"],
        json!(0)
    );
    assert_eq!(
        inbox_after_future["projection"]["counts"]["snoozed"],
        json!(1)
    );

    // CARD-01 + CARD-03 + CARD-06: Respond to standalone Question WITHOUT `swarm_id` using
    // qualified `card:demo:<id>` AND duplicate multi-select choices `["red", "red", "blue", "red"]`.
    let resp = client
        .call(
            "card.respond",
            json!({
                "card_id": qualified_id,
                "from": "user",
                "selected_choices": ["red", "red", "blue", "red"],
                "text": "yes",
            }),
        )
        .await
        .expect("card.respond standalone with qualified id");
    assert_eq!(resp["card"]["state"], json!("responded"));
    assert_eq!(
        resp["response"]["selected_choices"],
        json!(["red", "blue"]),
        "duplicate choices must be deduplicated preserving order in card.respond"
    );

    let shown_after = client
        .call("card.show", json!({ "card_id": card_id }))
        .await
        .expect("card.show after respond");
    assert_eq!(
        shown_after["card"]["responses"][0]["selected_choices"],
        json!(["red", "blue"]),
        "duplicate choices must be deduplicated in persisted card.show"
    );

    // Also verify `inbox.respond` works for a standalone non-Swarm card without `swarm_id`.
    let posted2 = client
        .call(
            "card.post",
            json!({
                "scope_id": "demo",
                "from": "author",
                "to": ["@user"],
                "title": "Second Decision",
                "kind": {
                    "card_kind": "question",
                    "prompt": "Ship?",
                    "choices": [],
                    "multi_select": false,
                    "allow_freeform": true
                }
            }),
        )
        .await
        .expect("card.post second standalone");
    let card_id2 = posted2["card_id"].as_str().expect("card_id2").to_owned();
    let inbox_resp = client
        .call(
            "inbox.respond",
            json!({
                "card_id": card_id2,
                "from": "user",
                "text": "ship it",
            }),
        )
        .await
        .expect("inbox.respond standalone without swarm_id");
    assert_eq!(inbox_resp["card"]["state"], json!("responded"));

    drop(client);
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn w1_3_fix_round1_must4_inbox_triage_routes_to_owning_scope_wakes_on_activity_and_unsnoozes_cross_rpc()
 {
    let clock = Arc::new(ManualClock::new(1_770_500_000_000));
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .expect("git init")
            .success()
    );

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_model(Arc::new(StubTestModel))
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(cfg).await.expect("bind");
    let socket = home.join("daemon.sock");
    let running = server.spawn();
    let client = RpcClient::connect_unix(&socket).await.expect("connect");

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-triage-fix",
                "title": "Triage Fix",
                "base_repo_path": repo.to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");

    // (a) Post Question Card #1 on local swarm -> snooze via `inbox.triage` -> verify snoozed
    //     -> post causal activity (`card.respond`) -> verify automatic wake out of `snoozed`!
    let c1 = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-triage-fix",
                "from": "coordinator",
                "to": ["user"],
                "prompt": "Wake on activity test?",
                "choices": [{"id": "yes", "label": "Yes"}],
            }),
        )
        .await
        .expect("card.ask c1");
    let c1_id = c1["card_id"].as_str().expect("c1_id").to_owned();

    let snooze_until = clock.now_ms() + 3_600_000;
    client
        .call(
            "inbox.triage",
            json!({
                "card_id": c1_id,
                "snoozed_until_ms": snooze_until,
                "wake_on_activity": true,
            }),
        )
        .await
        .expect("inbox.triage snooze c1");

    let inbox_snoozed = client
        .call(
            "inbox.list",
            json!({ "pending_only": true, "include_snoozed": true }),
        )
        .await
        .expect("inbox.list snoozed");
    let find_tier = |resp: &serde_json::Value, cid: &str| -> Option<String> {
        resp["projection"]["items"].as_array().and_then(|arr| {
            arr.iter()
                .find(|i| i["card_id"].as_str() == Some(cid))
                .and_then(|i| i["tier"].as_str().map(str::to_owned))
        })
    };
    assert_eq!(
        find_tier(&inbox_snoozed, &c1_id).as_deref(),
        Some("snoozed"),
        "c1 snoozed via inbox.triage must appear in snoozed tier"
    );

    // Advance clock and append a causal reply referencing c1 -> MUST automatically wake c1!
    clock.advance(5_000);
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-triage-fix",
                "from": "coordinator",
                "reply_to": c1_id,
                "body": "New update on this question!",
            }),
        )
        .await
        .expect("causal reply on c1");

    let inbox_woken = client
        .call(
            "inbox.list",
            json!({ "pending_only": true, "include_snoozed": true }),
        )
        .await
        .expect("inbox.list woken");
    assert_ne!(
        find_tier(&inbox_woken, &c1_id).as_deref(),
        Some("snoozed"),
        "c1 snoozed via inbox.triage MUST automatically wake on causal reply activity"
    );

    // (b) Cross-RPC snooze/unsnooze parity on BOTH swarm card and standalone non-swarm scope card:
    //     snooze via `card.triage` -> unsnooze via `inbox.triage`, and vice versa!
    let c2 = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-triage-fix",
                "from": "coordinator",
                "to": ["user"],
                "prompt": "Cross RPC parity swarm card?",
            }),
        )
        .await
        .expect("card.ask c2");
    let c2_id = c2["card_id"].as_str().expect("c2_id").to_owned();

    let c3 = client
        .call(
            "card.post",
            json!({
                "scope_id": "standalone-triage-scope",
                "from": "coordinator",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Cross RPC parity standalone scope card?",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect("card.post c3");
    let c3_id = c3["card_id"].as_str().expect("c3_id").to_owned();

    for (cid, scope_param_key, scope_param_val) in [
        (&c2_id, "swarm_id", "sw-triage-fix"),
        (&c3_id, "scope_id", "standalone-triage-scope"),
    ] {
        // 1. Snooze via `card.triage` -> unsnooze via `inbox.triage`
        clock.advance(1_000);
        let until = clock.now_ms() + 3_600_000;
        client
            .call(
                "card.triage",
                json!({
                    scope_param_key: scope_param_val,
                    "card_id": cid,
                    "actor": "user",
                    "snoozed_until_ms": until,
                    "wake_on_activity": true,
                }),
            )
            .await
            .expect("card.triage snooze");
        let after_snz = client
            .call(
                "inbox.list",
                json!({ "pending_only": true, "include_snoozed": true }),
            )
            .await
            .expect("inbox.list");
        assert_eq!(find_tier(&after_snz, cid).as_deref(), Some("snoozed"));

        clock.advance(1_000);
        client
            .call(
                "inbox.triage",
                json!({
                    "card_id": cid,
                    "snoozed_until_ms": null,
                }),
            )
            .await
            .expect("inbox.triage unsnooze");
        let after_unsnz = client
            .call(
                "inbox.list",
                json!({ "pending_only": true, "include_snoozed": true }),
            )
            .await
            .expect("inbox.list");
        assert_ne!(
            find_tier(&after_unsnz, cid).as_deref(),
            Some("snoozed"),
            "unsnoozing {cid} via inbox.triage after card.triage snooze must take effect immediately"
        );

        // 2. Reverse: snooze via `inbox.triage` -> unsnooze via `card.triage`
        clock.advance(1_000);
        let until2 = clock.now_ms() + 3_600_000;
        client
            .call(
                "inbox.triage",
                json!({
                    "card_id": cid,
                    "snoozed_until_ms": until2,
                    "wake_on_activity": true,
                }),
            )
            .await
            .expect("inbox.triage snooze 2");
        let after_snz2 = client
            .call(
                "inbox.list",
                json!({ "pending_only": true, "include_snoozed": true }),
            )
            .await
            .expect("inbox.list");
        assert_eq!(find_tier(&after_snz2, cid).as_deref(), Some("snoozed"));

        clock.advance(1_000);
        client
            .call(
                "card.triage",
                json!({
                    scope_param_key: scope_param_val,
                    "card_id": cid,
                    "actor": "user",
                    "snoozed_until_ms": null,
                }),
            )
            .await
            .expect("card.triage unsnooze 2");
        let after_unsnz2 = client
            .call(
                "inbox.list",
                json!({ "pending_only": true, "include_snoozed": true }),
            )
            .await
            .expect("inbox.list");
        assert_ne!(
            find_tier(&after_unsnz2, cid).as_deref(),
            Some("snoozed"),
            "unsnoozing {cid} via card.triage after inbox.triage snooze must take effect immediately"
        );
    }

    drop(client);
    running.shutdown().await.expect("shutdown");
}

struct LocalApprovalTestSigner;
impl epsilon_core::SignatureSigner for LocalApprovalTestSigner {
    fn public_key_hex(&self) -> String {
        "local-approval-test-peer".to_owned()
    }
    fn sign(&self, _payload: &[u8]) -> String {
        "sig-local-approval-test".to_owned()
    }
}
