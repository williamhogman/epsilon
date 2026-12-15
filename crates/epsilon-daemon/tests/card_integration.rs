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
use epsilon_core::{ApprovalQueueStore, Clock};
use epsilon_daemon::{DaemonConfig, DaemonServer, OsWorkspaceFs, RpcClient};
use epsilon_proto::{
    AlertSeverity, ApprovalRecord, ApprovalStatus, BoardEntry, BoardEntryKind, BoardPayload, Card,
    CardKind, CardLifecycleState, CardPayload, DaemonEvent, EventScope, InboxItem, InboxItemKind,
    MAX_CARD_DATA_JSON_BYTES, NodeTrustTier, PeerId, ProjectSlug, RemoteDispatchOp,
    RemoteDispatchRequest, ReviewOutcome, SwarmId, WorkspaceMode,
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

async fn write_approval_store_record(home_dir: &std::path::Path, record: &ApprovalRecord) {
    let mesh_dir = home_dir.join("mesh");
    fs::create_dir_all(&mesh_dir).expect("create mesh dir");
    let path = mesh_dir.join("approvals.jsonl");
    let mut store = ApprovalQueueStore::new(path.to_str().unwrap());
    let os_fs = OsWorkspaceFs::new();
    store
        .enqueue_pending(
            &os_fs,
            record.approval_id.clone(),
            record.requester_label.clone(),
            record.requester_tier,
            record.request.clone(),
            record.created_at_ms,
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

    let board_path = node
        .home_dir
        .join("swarms")
        .join("sw-appr-sec")
        .join("board.jsonl");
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
            .open(&board_path)
            .expect("open board.jsonl");
        writeln!(f, "{forged_line}").expect("append forged approval");
    }

    let restarted = DaemonServer::bind(
        DaemonConfig::for_home_dir(&home_dir_clone)
            .with_clock(clock)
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
