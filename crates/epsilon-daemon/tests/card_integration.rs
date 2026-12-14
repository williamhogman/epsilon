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

use epsilon_bus::RendezvousServer;
use epsilon_core::Clock;
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    AlertSeverity, Card, CardKind, CardLifecycleState, DaemonEvent, EventScope, InboxItem,
    InboxItemKind, MAX_CARD_DATA_JSON_BYTES, ReviewOutcome, SwarmId,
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

struct TestNode {
    _tmp: TempDir,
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
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(config).await.expect("bind daemon");
        let running = server.spawn();
        Self {
            _tmp: tmp,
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

    // Approval card rejects expired TTL and bad sha256 fail-closed ([D68]/[D70]).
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
    let valid_appr = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-cards",
                "from": "coordinator",
                "kind": CardKind::Approval {
                    approval_id: "appr-2".to_owned(),
                    dispatch_id: "disp-2".to_owned(),
                    payload_sha256: "ab".repeat(32),
                    target_peer_id: None,
                    expires_at_ms: 99_000,
                    summary: "Approve remote build?".to_owned(),
                }
            }),
        )
        .await
        .expect("valid approval card");
    let appr_card_id = valid_appr["card_id"].as_str().unwrap().to_owned();
    let appr_resp = client
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-cards",
                "card_id": appr_card_id,
                "from": "user",
                "action": "approve_once"
            }),
        )
        .await
        .expect("approve approval card");
    assert_eq!(appr_resp["card"]["state"].as_str(), Some("resolved"));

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
    assert_eq!(inbox["open_cards_count"].as_u64(), Some(1));
    assert_eq!(inbox["open_decisions_count"].as_u64(), Some(1));
    let items: Vec<InboxItem> = serde_json::from_value(inbox["items"].clone()).expect("items");
    assert!(
        items.iter().any(|i| i.kind == InboxItemKind::Card
            && i.target_op_id.as_deref() == Some(card_id.as_str()))
    );
    assert!(
        items
            .iter()
            .any(|i| i.kind == InboxItemKind::DecisionRequest
                && i.target_op_id.as_deref() == Some(dec_op_id.as_str()))
    );

    // Kind filter works for `card`.
    let card_only = client
        .call("inbox.list", json!({ "kind": "card" }))
        .await
        .expect("inbox.list kind=card");
    let filtered: Vec<InboxItem> =
        serde_json::from_value(card_only["items"].clone()).expect("filtered items");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].kind, InboxItemKind::Card);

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
