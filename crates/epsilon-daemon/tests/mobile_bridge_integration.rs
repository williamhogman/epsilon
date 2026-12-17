//! Hermetic loopback end-to-end integration tests for the Daemon-Side Encrypted Mobile-RPC
//! Rendezvous Bridge (`#267`, `[D49]`, `[D52]`, `[D59]`, `[D70]`, `[D81]`, `[D83]`, `PR-08`,
//! ADR 0016, ADR 0019, ADR 0021).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_bus::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519KeyPairExt, RendezvousClient, RendezvousServer,
    SwarmKey, open_rendezvous_envelope, seal_rendezvous_envelope,
};
use epsilon_core::{
    BusTransport, Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    sign_mobile_approval_decision,
};
use epsilon_daemon::{
    DEFAULT_MOBILE_RELAY_KEY_FILENAME, DEFAULT_MOBILE_RELAY_URL_FILENAME, DaemonConfig,
    DaemonServer, MOBILE_BRIDGE_CONFIG_FILENAME, MOBILE_BRIDGE_CURSOR_FILENAME, RpcClient,
    RunningDaemon,
};
use epsilon_proto::{
    ALPN_DISPATCH, ApprovalDecisionKind, ApprovalRecord, CardKind, DispatchAck, DispatchAckStatus,
    MobileRendezvousMessage, NodeCapabilities, PeerId, RpcId, RpcRequest, ServerFrame,
    SignedMobileApprovalDecision, SignedNodeCert, SwarmId, TokenUsage,
};
use futures::stream;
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
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct CountingStubModel {
    reply: String,
    calls: Arc<AtomicU64>,
}

#[async_trait]
impl ModelClient for CountingStubModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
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
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    socket_path: PathBuf,
    model_calls: Arc<AtomicU64>,
    running: Option<RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>, model_reply: &str) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");

        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@epsilon.local"],
            vec!["config", "user.name", "Epsilon Test"],
        ] {
            let status = std::process::Command::new("git")
                .args(&args)
                .current_dir(&repo_dir)
                .status()
                .expect("git setup");
            assert!(status.success(), "git {args:?} must succeed");
        }
        std::fs::write(repo_dir.join("README.md"), "# epsilon bridge test\n").expect("write");
        for args in [
            vec!["add", "README.md"],
            vec!["commit", "-q", "-m", "initial commit"],
        ] {
            let status = std::process::Command::new("git")
                .args(&args)
                .current_dir(&repo_dir)
                .status()
                .expect("git commit");
            assert!(status.success(), "git {args:?} must succeed");
        }

        let socket_path = home_dir.join("daemon.sock");
        let model_calls = Arc::new(AtomicU64::new(0));
        let model: Arc<dyn ModelClient> = Arc::new(CountingStubModel {
            reply: model_reply.to_owned(),
            calls: Arc::clone(&model_calls),
        });
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(model)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();

        Self {
            _tmp: tmp,
            home_dir,
            repo_dir,
            socket_path,
            model_calls,
            running: Some(running),
        }
    }

    async fn restart(&mut self, clock: Arc<ManualClock>, model_reply: &str) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown prior daemon");
        }
        let model: Arc<dyn ModelClient> = Arc::new(CountingStubModel {
            reply: model_reply.to_owned(),
            calls: Arc::clone(&self.model_calls),
        });
        let cfg = DaemonConfig::for_home_dir(&self.home_dir)
            .with_clock(clock)
            .with_model(model)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.running = Some(server.spawn());
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc client")
    }

    fn state(&self) -> Arc<epsilon_daemon::DaemonState> {
        self.running.as_ref().expect("running").state()
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_mode_file(path: &Path, content: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, content).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn assert_bytes_not_contain(haystack: &[u8], needle: &str) {
    let needle_bytes = needle.as_bytes();
    assert!(
        !haystack
            .windows(needle_bytes.len())
            .any(|w| w == needle_bytes),
        "zero-knowledge violation: raw rendezvous storage contains plaintext '{needle}'"
    );
}

async fn post_mobile_message(
    rv_client: &RendezvousClient,
    swarm_id: &SwarmId,
    sender_peer: &PeerId,
    swarm_key: &SwarmKey,
    msg: &MobileRendezvousMessage,
    now_ms: u64,
) -> u64 {
    let plaintext = serde_json::to_vec(msg).expect("serialize MobileRendezvousMessage");
    let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().expect("nonce");
    rv_client
        .post_encrypted(swarm_id, sender_peer, swarm_key, &nonce, &plaintext, now_ms)
        .await
        .expect("post_encrypted")
}

/// Event-driven bounded poll for a daemon-sealed `MobileRendezvousMessage` matching `predicate`.
/// Returns `(seq, raw_json_value, typed_message)` as soon as it arrives on the loopback relay.
async fn wait_for_daemon_message<F>(
    rv_client: &RendezvousClient,
    swarm_id: &SwarmId,
    swarm_key: &SwarmKey,
    daemon_peer: &PeerId,
    after_seq: &mut u64,
    mut predicate: F,
) -> (u64, Value, MobileRendezvousMessage)
where
    F: FnMut(&Value, &MobileRendezvousMessage) -> bool,
{
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let items = rv_client
                .poll_envelopes(swarm_id, *after_seq)
                .await
                .expect("poll envelopes");
            for item in items {
                *after_seq = (*after_seq).max(item.seq);
                if item.envelope.sender_peer != *daemon_peer {
                    continue;
                }
                let Ok(plain) = open_rendezvous_envelope(
                    &item.envelope,
                    swarm_id,
                    swarm_key.as_bytes(),
                    &ChaCha20Poly1305Cipher,
                ) else {
                    continue;
                };
                let Ok(raw_val) = serde_json::from_slice::<Value>(&plain) else {
                    continue;
                };
                let Ok(typed) = serde_json::from_value::<MobileRendezvousMessage>(raw_val.clone())
                else {
                    continue;
                };
                if predicate(&raw_val, &typed) {
                    return (item.seq, raw_val, typed);
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for expected daemon mobile bridge message")
}

async fn wait_for_status<F>(rpc: &RpcClient, mut predicate: F) -> Value
where
    F: FnMut(&Value) -> bool,
{
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let st = rpc
                .call("inbox.mobile_bridge.status", json!({}))
                .await
                .expect("inbox.mobile_bridge.status");
            if predicate(&st) {
                return st;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for expected mobile bridge status")
}

async fn recv_and_handle_one_dispatch(node: &TestNode) -> DispatchAck {
    let transport = node
        .state()
        .iroh_transport()
        .await
        .expect("node live transport");
    let (from_peer, alpn, payload) = transport
        .recv_frame()
        .await
        .expect("recv frame")
        .expect("frame present");
    assert_eq!(alpn, ALPN_DISPATCH);
    node.state()
        .handle_dispatch_frame(&from_peer, &payload)
        .await
        .expect("handle dispatch frame")
        .expect("request produces signed ack")
}

// =============================================================================
// Test (a) & (b): Allowlisted RPC round-trip + Non-allowlisted fail-closed
// =============================================================================

#[tokio::test]
async fn mobile_bridge_allowlisted_rpc_roundtrip_and_non_allowlisted_fail_closed() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let node = TestNode::start(Arc::clone(&clock), "Chief of Staff mobile reply ok").await;
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rv_url = rendezvous.base_url().to_owned();
    let rv_client = RendezvousClient::new(&rv_url).expect("rv client");
    let rpc = node.client().await;

    let daemon_peer = PeerId::from(
        rpc.call("bus.id", json!({})).await.expect("bus.id")["peer_id"]
            .as_str()
            .expect("peer_id"),
    );
    let mobile_peer = PeerId::from("mobile_ios_companion_peer");

    // Prepare local project, swarm, CoS user agent, and an open question card.
    rpc.call(
        "project.create",
        json!({
            "slug": "epsilon",
            "title": "Epsilon Bridge Test",
            "repo_path": node.repo_dir.to_string_lossy(),
        }),
    )
    .await
    .expect("project.create");

    let swarm_id = SwarmId::from("sw-mobile-rpc");
    rpc.call(
        "swarm.create",
        json!({
            "swarm_id": swarm_id,
            "title": "Mobile RPC Test Swarm",
            "base_repo_path": node.repo_dir.to_string_lossy(),
            "project": "epsilon",
        }),
    )
    .await
    .expect("swarm.create");

    rpc.call("user_agent.init", json!({ "server_id": "test-node-1" }))
        .await
        .expect("user_agent.init");

    let card_question = "Secret-mobile-question-7711: pick cadence?";
    let card_created = rpc
        .call(
            "card.ask",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "title": "Cadence choice",
                "prompt": card_question,
                "choices": [
                    { "id": "fast", "label": "Fast" },
                    { "id": "full", "label": "Full" }
                ],
                "allow_freeform": true,
            }),
        )
        .await
        .expect("card.ask");
    let card_id = card_created["card"]["card_id"]
        .as_str()
        .expect("card_id")
        .to_owned();

    // Start the encrypted mobile bridge.
    let swarm_key = SwarmKey::try_generate().expect("swarm key");
    let swarm_key_hex = hex_encode_lower(swarm_key.as_bytes());
    let start_status = rpc
        .call(
            "inbox.mobile_bridge.start",
            json!({
                "swarm_id": swarm_id,
                "url": rv_url,
                "key_hex": swarm_key_hex,
            }),
        )
        .await
        .expect("inbox.mobile_bridge.start");
    assert_eq!(start_status["enabled"], json!(true));
    assert_eq!(start_status["running"], json!(true));
    assert!(!start_status.to_string().contains(&swarm_key_hex));

    let mut mobile_after_seq = 0u64;

    // (a1) `inbox.list` -> exact CompanionStore.swift wire shape
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-inbox-1",
            "inbox.list",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_inbox, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-inbox-1"),
    )
    .await;
    assert_eq!(raw_inbox["kind"], json!("server_frame"));
    assert_eq!(raw_inbox["frame"], json!("response"));
    assert!(raw_inbox["result"].is_object());
    assert!(raw_inbox["result"]["projection"].is_object());
    assert!(raw_inbox.get("error").is_none());

    // (a2) `mesh.gateway.snapshot`
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-pulse-1",
            "mesh.gateway.snapshot",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_pulse, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-pulse-1"),
    )
    .await;
    assert_eq!(raw_pulse["kind"], json!("server_frame"));
    assert_eq!(raw_pulse["frame"], json!("response"));
    assert!(raw_pulse["result"]["nodes"].is_array());
    assert!(raw_pulse["result"]["nodes"][0]["swarms"].is_array());

    // (a3) `user_agent.status` -> `session.open`
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-ua-status",
            "user_agent.status",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_ua, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-ua-status"),
    )
    .await;
    assert_eq!(raw_ua["result"]["initialized"], json!(true));
    let cos_session_id = raw_ua["result"]["user_agent"]["session_id"]
        .as_str()
        .expect("cos session_id")
        .to_owned();

    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-sess-open",
            "session.open",
            json!({ "session_id": cos_session_id }),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_open, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-sess-open"),
    )
    .await;
    assert_eq!(raw_open["kind"], json!("server_frame"));
    assert_eq!(raw_open["frame"], json!("response"));
    assert_eq!(
        raw_open["result"]["session"]["session_id"],
        json!(cos_session_id)
    );

    // (a4) `inbox.triage` (snooze card) + `inbox.respond` (answer card) + `user_agent.prompt`
    let snooze_until = clock.now_ms() + 600_000;
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-triage-1",
            "inbox.triage",
            json!({
                "card_id": card_id,
                "snoozed_until_ms": snooze_until,
                "wake_on_activity": true,
                "actor": "user",
            }),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_triage, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-triage-1"),
    )
    .await;
    assert_eq!(raw_triage["kind"], json!("server_frame"));
    assert_eq!(raw_triage["frame"], json!("response"));
    assert!(raw_triage["result"].is_object());

    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-respond-1",
            "inbox.respond",
            json!({
                "swarm_id": swarm_id,
                "card_id": card_id,
                "actor": "user",
                "choice_ids": ["fast"],
                "text": "Pick fast cadence",
                "next_state": "responded",
            }),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_respond, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-respond-1"),
    )
    .await;
    assert_eq!(raw_respond["kind"], json!("server_frame"));
    assert_eq!(raw_respond["frame"], json!("response"));
    assert!(raw_respond["result"].is_object());

    let cos_prompt_secret = "Secret-mobile-cos-prompt-4422";
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-cos-prompt-1",
            "user_agent.prompt",
            json!({
                "prompt": cos_prompt_secret,
                "wait": true,
            }),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_cos, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("req-cos-prompt-1"),
    )
    .await;
    assert_eq!(raw_cos["kind"], json!("server_frame"));
    assert_eq!(raw_cos["frame"], json!("response"));
    assert!(raw_cos["result"].is_object());
    let cos_before = rpc
        .call("session.open", json!({ "session_id": cos_session_id }))
        .await
        .expect("session.open cos before denied");
    let cos_entries_before = cos_before["entries"].as_array().expect("entries").len();
    assert!(
        cos_entries_before >= 2,
        "user_agent.prompt must append user + assistant entries"
    );

    // Zero-knowledge proof: raw rendezvous storage holds ZERO plaintext!
    let raw_storage = rendezvous.inspect_raw_storage_bytes();
    for secret in [
        swarm_id.as_str(),
        card_question,
        cos_prompt_secret,
        "Chief of Staff mobile reply ok",
        &swarm_key_hex,
    ] {
        assert_bytes_not_contain(&raw_storage, secret);
    }

    // (b) Non-allowlisted methods MUST fail closed with RpcResponse::Err and ZERO side effects!
    let policy_before = rpc.call("policy.get", json!({})).await.expect("policy.get");
    for (idx, (method, params)) in [
        ("swarm.kill", json!({ "swarm_id": swarm_id })),
        ("policy.set", json!({ "default_dev_server": "auto" })),
        (
            "inbox.approve",
            json!({ "approval_id": "appr-1", "mode": "once" }),
        ),
        (
            "inbox.deny",
            json!({ "approval_id": "appr-1", "reason": "nope" }),
        ),
        ("daemon.drain", json!({})),
        ("inbox.mobile_bridge.stop", json!({})),
        (
            "session.prompt",
            json!({ "session_id": cos_session_id, "prompt": "hacked" }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let req_id = format!("req-denied-{idx}");
        post_mobile_message(
            &rv_client,
            &swarm_id,
            &mobile_peer,
            &swarm_key,
            &MobileRendezvousMessage::RpcRequest(RpcRequest::new(req_id.clone(), method, params)),
            clock.now_ms(),
        )
        .await;
        let (_, raw_err, typed_err) = wait_for_daemon_message(
            &rv_client,
            &swarm_id,
            &swarm_key,
            &daemon_peer,
            &mut mobile_after_seq,
            |raw, _| raw["id"] == json!(req_id),
        )
        .await;
        assert_eq!(raw_err["kind"], json!("server_frame"));
        assert_eq!(raw_err["frame"], json!("response"));
        assert!(
            raw_err.get("error").is_some(),
            "method '{method}' must fail closed with error frame, got: {raw_err}"
        );
        assert!(raw_err.get("result").is_none());
        match typed_err {
            MobileRendezvousMessage::ServerFrame(ServerFrame::Response(resp)) => {
                assert!(resp.error().is_some());
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    // Verify ZERO side effects from any denied method:
    let policy_after = rpc.call("policy.get", json!({})).await.expect("policy.get");
    assert_eq!(policy_before, policy_after);
    let sw_status = rpc
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("swarm must still exist and be alive");
    assert_eq!(sw_status["roster"]["swarm_id"], json!(swarm_id));
    let bridge_status = rpc
        .call("inbox.mobile_bridge.status", json!({}))
        .await
        .expect("bridge must still be running");
    assert_eq!(bridge_status["running"], json!(true));
    assert!(bridge_status["rejected"].as_u64().unwrap() >= 7);
    let cos_after = rpc
        .call("session.open", json!({ "session_id": cos_session_id }))
        .await
        .expect("session.open cos after denied");
    assert_eq!(
        cos_after["entries"].as_array().expect("entries").len(),
        cos_entries_before,
        "denied session.prompt must NOT append any entry to CoS session"
    );
    let daemon_info = rpc
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(daemon_info["draining"], json!(false));

    node.shutdown().await;
    rendezvous.shutdown().await;
}

// =============================================================================
// Test (c): Signed Ed25519 Mobile Approval + Proactive PendingApprovalNotice
// =============================================================================

#[tokio::test]
async fn mobile_bridge_signed_approval_and_proactive_pending_approval_notice() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let laptop = TestNode::start(Arc::clone(&clock), "mobile-bridge approved worker done").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev coordinator done").await;
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rv_url = rendezvous.base_url().to_owned();
    let rv_client = RendezvousClient::new(&rv_url).expect("rv client");

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;

    // 1. Pair laptop (OwnerDevice) and dev-server (DevServer).
    let init_laptop = rpc_laptop
        .call(
            "mesh.init",
            json!({
                "label": "laptop",
                "capabilities": NodeCapabilities {
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    tags: vec!["laptop".to_owned()],
                    has_gui: true,
                    has_gpu: false,
                    can_enroll_ephemeral: false,
                }
            }),
        )
        .await
        .expect("mesh.init laptop");
    let peer_laptop = PeerId::from(init_laptop["peer_id"].as_str().unwrap());
    let addrs_laptop: Vec<String> =
        serde_json::from_value(init_laptop["bound_addrs"].clone()).unwrap();
    let laptop_cert: SignedNodeCert =
        serde_json::from_value(init_laptop["node_cert"].clone()).unwrap();

    let peer_dev = PeerId::from(
        rpc_dev.call("bus.id", json!({})).await.expect("bus.id dev")["peer_id"]
            .as_str()
            .unwrap(),
    );

    let inv_dev = rpc_laptop
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_dev,
                "label": "dev-server",
                "trust_tier": "dev_server",
                "can_enroll_ephemeral": false,
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("invite dev");
    let joined_dev = rpc_dev
        .call("mesh.join", json!({ "token": inv_dev["token"] }))
        .await
        .expect("join dev");
    let addrs_dev: Vec<String> = serde_json::from_value(joined_dev["bound_addrs"].clone()).unwrap();
    let cert_dev: SignedNodeCert =
        serde_json::from_value(inv_dev["token"]["issued_cert"].clone()).unwrap();

    rpc_laptop
        .call(
            "mesh.pair",
            json!({ "cert": cert_dev, "direct_addrs": addrs_dev }),
        )
        .await
        .expect("pair dev on laptop");
    rpc_dev
        .call(
            "mesh.pair",
            json!({ "cert": laptop_cert, "direct_addrs": addrs_laptop }),
        )
        .await
        .expect("pair laptop on dev");

    for (rpc_node, repo) in [(&rpc_laptop, &laptop.repo_dir), (&rpc_dev, &dev.repo_dir)] {
        rpc_node
            .call(
                "project.create",
                json!({
                    "slug": "epsilon",
                    "title": "Epsilon",
                    "repo_path": repo.to_string_lossy(),
                }),
            )
            .await
            .expect("project.create");
    }

    let swarm_id = SwarmId::from("sw-mobile-appr");
    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": "Mobile Approval Swarm",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create");

    // 2. Start encrypted mobile bridge on laptop BEFORE dispatching so proactive push fires!
    let swarm_key = SwarmKey::try_generate().expect("swarm key");
    let swarm_key_hex = hex_encode_lower(swarm_key.as_bytes());
    rpc_laptop
        .call(
            "inbox.mobile_bridge.start",
            json!({
                "swarm_id": swarm_id,
                "url": rv_url,
                "key_hex": swarm_key_hex,
            }),
        )
        .await
        .expect("start mobile bridge on laptop");

    let mut mobile_after_seq = 0u64;

    // 3. `dev-server` dispatches `SpawnMember` -> `PendingApproval` on `laptop`.
    let (add_res, pending_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "mobile-worker-1",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "Run targeted mobile bridge verification",
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let add_val = add_res.expect("remote swarm.add");
    let dispatch_id = add_val["dispatch_id"].as_str().unwrap().to_owned();
    let approval_id = match &pending_ack.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id.clone(),
        other => panic!("expected PendingApproval, got {other:?}"),
    };

    // 4. Verify laptop's bridge PROACTIVELY pushed `PendingApprovalNotice` to the relay!
    let (_, raw_notice, typed_notice) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &peer_laptop,
        &mut mobile_after_seq,
        |raw, _| raw["kind"] == json!("pending_approval_notice"),
    )
    .await;
    assert_eq!(raw_notice["kind"], json!("pending_approval_notice"));
    assert_eq!(raw_notice["approval_id"], json!(approval_id));
    let pending: ApprovalRecord = match typed_notice {
        MobileRendezvousMessage::PendingApprovalNotice(rec) => rec,
        other => panic!("expected PendingApprovalNotice, got {other:?}"),
    };
    assert_eq!(pending.dispatch_id, dispatch_id);

    // 5. Post 3 forged/untrusted/expired ApprovalDecision envelopes -> MUST fail closed!
    let owner_ca_key = Ed25519KeyPair::load_from_file(&laptop.home_dir.join("mesh").join("ca.key"))
        .expect("load ca.key");
    let dev_bus_key =
        Ed25519KeyPair::load_from_file(&dev.home_dir.join("bus.key")).expect("load dev bus.key");
    let mobile_peer = PeerId::from("mobile_owner_iphone");
    let now_ms = clock.now_ms();

    let forged_dev = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            owner_public_key_hex: dev_bus_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &dev_bus_key,
    )
    .expect("sign forged");

    let expired_owner = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms - 20_000,
            expires_at_ms: now_ms - 1_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign expired");

    let mut tampered_sig = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign valid before tamper");
    tampered_sig.signature_hex = "ff".repeat(64);

    for bad in [forged_dev, expired_owner, tampered_sig] {
        post_mobile_message(
            &rv_client,
            &swarm_id,
            &mobile_peer,
            &swarm_key,
            &MobileRendezvousMessage::ApprovalDecision(bad),
            now_ms,
        )
        .await;
        let (_, raw_err, _) = wait_for_daemon_message(
            &rv_client,
            &swarm_id,
            &swarm_key,
            &peer_laptop,
            &mut mobile_after_seq,
            |raw, _| raw["id"] == json!(format!("mobile-approval-{approval_id}")),
        )
        .await;
        assert!(
            raw_err.get("error").is_some(),
            "adversarial approval must fail closed: {raw_err}"
        );
    }

    // 5b. Admit a REAL receiver-side `CardKind::Approval` card on laptop and prove unsigned
    //     `card.respond` / `inbox.respond` AND caller-supplied `ssh_host` ALL fail closed over
    //     the mobile bridge (MUST-FIX #1).
    let local_appr_swarm = SwarmId::from("sw-laptop-appr-card");
    rpc_laptop
        .call(
            "swarm.create",
            json!({
                "swarm_id": local_appr_swarm,
                "title": "Laptop Approval Card Guard Test",
                "base_repo_path": laptop.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create on laptop");
    let appr_card_posted = rpc_laptop
        .call(
            "card.post",
            json!({
                "swarm_id": local_appr_swarm,
                "from": "system",
                "kind": CardKind::Approval {
                    approval_id: approval_id.clone(),
                    dispatch_id: dispatch_id.clone(),
                    payload_sha256: pending.payload_sha256_hex.clone(),
                    target_peer_id: Some(peer_laptop.clone()),
                    expires_at_ms: pending.expires_at_ms,
                    summary: "Receiver-admitted approval card".to_owned(),
                },
            }),
        )
        .await
        .expect("admit receiver approval card");
    let appr_card_id = appr_card_posted["card"]["card_id"]
        .as_str()
        .expect("approval card_id")
        .to_owned();

    for (idx, (method, params)) in [
        (
            "card.respond",
            json!({
                "swarm_id": local_appr_swarm,
                "card_id": appr_card_id,
                "from": "user",
                "action": "approve_once",
            }),
        ),
        (
            "inbox.respond",
            json!({
                "swarm_id": local_appr_swarm,
                "card_id": appr_card_id,
                "from": "user",
                "action": "approve_once",
            }),
        ),
        (
            "inbox.respond",
            json!({
                "card_id": format!("card:{local_appr_swarm}:{appr_card_id}"),
                "from": "user",
                "text": "trying without approval action",
            }),
        ),
        (
            "inbox.respond",
            json!({
                "card_id": appr_card_id,
                "peer_id": peer_dev,
                "ssh_host": "attacker.example.invalid",
                "from": "user",
                "text": "ssrf attempt",
            }),
        ),
        (
            "inbox.triage",
            json!({
                "card_id": appr_card_id,
                "snoozed_until_ms": now_ms + 60_000,
                "peer_id": peer_dev,
                "ssh_host": "attacker.example.invalid",
            }),
        ),
        (
            "card.triage",
            json!({
                "card_id": appr_card_id,
                "snoozed_until_ms": now_ms + 60_000,
                "ssh_host": "attacker.example.invalid",
            }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let req_id = format!("req-guard-blocked-{idx}");
        post_mobile_message(
            &rv_client,
            &swarm_id,
            &mobile_peer,
            &swarm_key,
            &MobileRendezvousMessage::RpcRequest(RpcRequest::new(req_id.clone(), method, params)),
            now_ms,
        )
        .await;
        let (_, raw_guard_err, _) = wait_for_daemon_message(
            &rv_client,
            &swarm_id,
            &swarm_key,
            &peer_laptop,
            &mut mobile_after_seq,
            |raw, _| raw["id"] == json!(req_id),
        )
        .await;
        assert!(
            raw_guard_err.get("error").is_some(),
            "guarded mobile bridge call {method} must fail closed: {raw_guard_err}"
        );
        assert!(raw_guard_err.get("result").is_none());
    }

    // Approval must STILL be Pending after all 3 forged decisions + all 6 unsigned/ssh_host attempts.
    let inbox_mid = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list");
    assert_eq!(inbox_mid["approvals"].as_array().unwrap().len(), 1);

    // 6. Post valid Ed25519 owner-signed ApprovalDecision -> MUST apply & return updated inbox!
    let valid_decision = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: Some("approved from mobile companion".to_owned()),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign valid decision");

    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::ApprovalDecision(valid_decision.clone()),
        now_ms,
    )
    .await;

    let (_, raw_ok, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &peer_laptop,
        &mut mobile_after_seq,
        |raw, _| {
            raw["id"] == json!(format!("mobile-approval-{approval_id}"))
                && raw.get("result").is_some()
        },
    )
    .await;
    assert_eq!(raw_ok["kind"], json!("server_frame"));
    assert_eq!(raw_ok["frame"], json!("response"));
    assert!(raw_ok["result"]["projection"].is_object());
    assert_eq!(
        raw_ok["result"]["applied_approval"]["approval"]["status"],
        json!("approved_once")
    );
    assert_eq!(
        raw_ok["result"]["applied_approval"]["ack"]["status"]["status"],
        json!("admitted")
    );

    // 7. Replaying the exact same valid ApprovalDecision must fail closed (already decided).
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::ApprovalDecision(valid_decision),
        now_ms,
    )
    .await;
    let (_, raw_replay_err, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &peer_laptop,
        &mut mobile_after_seq,
        |raw, _| {
            raw["id"] == json!(format!("mobile-approval-{approval_id}"))
                && raw.get("error").is_some()
        },
    )
    .await;
    assert!(raw_replay_err.get("error").is_some());

    let st = rpc_laptop
        .call("inbox.mobile_bridge.status", json!({}))
        .await
        .expect("status");
    assert_eq!(st["approvals_applied"], json!(1));
    assert!(st["notices_pushed"].as_u64().unwrap() >= 1);
    assert!(st["rejected"].as_u64().unwrap() >= 4);

    laptop.shutdown().await;
    dev.shutdown().await;
    rendezvous.shutdown().await;
}

// =============================================================================
// Test (d): Tampered ciphertext, wrong key, self-echo, loop frames & dedup
// =============================================================================

#[tokio::test]
async fn mobile_bridge_rejects_tampered_wrong_key_self_echo_and_dedups_mutating_replays() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let node = TestNode::start(Arc::clone(&clock), "dedup check reply").await;
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rv_url = rendezvous.base_url().to_owned();
    let rv_client = RendezvousClient::new(&rv_url).expect("rv client");
    let rpc = node.client().await;

    let daemon_peer = PeerId::from(
        rpc.call("bus.id", json!({})).await.expect("bus.id")["peer_id"]
            .as_str()
            .expect("peer_id"),
    );
    let mobile_peer = PeerId::from("mobile_peer_dedup");

    rpc.call("user_agent.init", json!({ "server_id": "test-node-dedup" }))
        .await
        .expect("user_agent.init");

    let swarm_id = SwarmId::from("sw-mobile-dedup");
    let swarm_key = SwarmKey::try_generate().expect("swarm key");
    let wrong_key = SwarmKey::try_generate().expect("wrong key");
    let swarm_key_hex = hex_encode_lower(swarm_key.as_bytes());

    rpc.call(
        "inbox.mobile_bridge.start",
        json!({
            "swarm_id": swarm_id,
            "url": rv_url,
            "key_hex": swarm_key_hex,
        }),
    )
    .await
    .expect("start bridge");

    let mut mobile_after_seq = 0u64;

    // 1. Envelope sealed with WRONG SwarmKey -> rejected without crashing loop.
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &wrong_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "req-wrong-key",
            "daemon.info",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;

    // 2. Tampered ciphertext envelope posted directly via HTTP -> rejected without crashing loop.
    let mut tampered = seal_rendezvous_envelope(
        &swarm_id,
        mobile_peer.clone(),
        &ChaCha20Poly1305Cipher::try_generate_nonce().expect("nonce"),
        clock.now_ms(),
        b"{\"kind\":\"rpc_request\",\"id\":\"tampered\",\"method\":\"daemon.info\",\"params\":{}}",
        swarm_key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal");
    // Flip a character inside base64 ciphertext while keeping valid base64.
    let mut ct_chars: Vec<char> = tampered.ciphertext_b64.chars().collect();
    ct_chars[0] = if ct_chars[0] == 'A' { 'B' } else { 'A' };
    tampered.ciphertext_b64 = ct_chars.into_iter().collect();

    // Post tampered envelope over raw TCP HTTP/1.1 to loopback server.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = rendezvous.addr();
        let body = serde_json::to_string(&tampered).expect("serialize tampered");
        let req = format!(
            "POST /v1/envelopes HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect loopback");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut resp_buf = Vec::new();
        stream.read_to_end(&mut resp_buf).await.expect("read");
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 200") || resp_str.starts_with("HTTP/1.1 201"),
            "rendezvous server should accept opaque tampered ciphertext: {resp_str}"
        );
    }

    // 3. Self-echo envelope (`sender_peer == daemon_peer`) containing a mutating `user_agent.prompt`
    //    MUST be strictly ignored!
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &daemon_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "self-echo-prompt",
            "user_agent.prompt",
            json!({ "prompt": "must never execute", "wait": true }),
        )),
        clock.now_ms(),
    )
    .await;

    // 4. Inbound ServerFrame from remote peer MUST be ignored (no echo loop!).
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::ServerFrame(ServerFrame::Response(
            epsilon_proto::RpcResponse::ok("remote-resp-ignored", json!({ "ignored": true })),
        )),
        clock.now_ms(),
    )
    .await;

    // 5. Mutating `user_agent.prompt` with id "mut-once-1" executed ONCE, then replayed at a NEW seq!
    let mut_msg = MobileRendezvousMessage::RpcRequest(RpcRequest::new(
        RpcId::String("mut-once-1".to_owned()),
        "user_agent.prompt",
        json!({ "prompt": "run exactly once", "wait": true }),
    ));
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &mut_msg,
        clock.now_ms(),
    )
    .await;
    let (_, raw_first, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("mut-once-1"),
    )
    .await;
    assert!(raw_first.get("result").is_some());
    assert_eq!(node.model_calls.load(Ordering::SeqCst), 1);

    // Replay the EXACT same mutating request_id at a brand new `seq` + follow with a read sentinel.
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &mut_msg,
        clock.now_ms(),
    )
    .await;
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "sentinel-after-replay",
            "daemon.info",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_sentinel, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("sentinel-after-replay"),
    )
    .await;
    assert!(raw_sentinel.get("result").is_some());

    // Model was called EXACTLY ONCE despite self-echo + duplicate request_id replay!
    assert_eq!(node.model_calls.load(Ordering::SeqCst), 1);

    // 6. Scoped dedup regression (MUST-FIX #2):
    //    (a) Replaying SAME (sender, method, req.id, params) with reordered JSON keys MUST still dedup.
    let reordered_replay = MobileRendezvousMessage::RpcRequest(RpcRequest::new(
        RpcId::String("mut-once-1".to_owned()),
        "user_agent.prompt",
        serde_json::from_str(r#"{"wait":true,"prompt":"run exactly once"}"#).expect("json"),
    ));
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &reordered_replay,
        clock.now_ms(),
    )
    .await;
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "sentinel-after-reordered",
            "daemon.info",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;
    let _ = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("sentinel-after-reordered"),
    )
    .await;
    assert_eq!(node.model_calls.load(Ordering::SeqCst), 1);

    //    (b) Simulated iOS app relaunch reusing SAME `req.id` ("mut-once-1") with DIFFERENT params
    //        MUST execute cleanly!
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            RpcId::String("mut-once-1".to_owned()),
            "user_agent.prompt",
            json!({ "prompt": "new prompt after ios app relaunch", "wait": true }),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_relaunch, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("mut-once-1"),
    )
    .await;
    assert!(raw_relaunch.get("result").is_some());
    assert_eq!(node.model_calls.load(Ordering::SeqCst), 2);

    //    (c) Second paired device (`sender_peer` differs) reusing SAME `req.id` and SAME params
    //        MUST execute cleanly!
    let second_mobile_peer = PeerId::from("mobile_peer_second_device");
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &second_mobile_peer,
        &swarm_key,
        &mut_msg,
        clock.now_ms(),
    )
    .await;
    let (_, raw_second_dev, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("mut-once-1"),
    )
    .await;
    assert!(raw_second_dev.get("result").is_some());
    assert_eq!(node.model_calls.load(Ordering::SeqCst), 3);

    let st = wait_for_status(&rpc, |s| {
        s["rejected"].as_u64().unwrap_or(0) >= 2
            && s["duplicates_skipped"].as_u64().unwrap_or(0) >= 2
    })
    .await;
    assert!(st["rejected"].as_u64().unwrap() >= 2);
    assert!(st["duplicates_skipped"].as_u64().unwrap() >= 2);

    node.shutdown().await;
    rendezvous.shutdown().await;
}

// =============================================================================
// Test (e): 0600 files, redaction, auto-discovery, symlink/perm guards, restart
// =============================================================================

#[tokio::test]
async fn mobile_bridge_security_permissions_redaction_autodiscovery_restart_and_clean_stop() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut node = TestNode::start(Arc::clone(&clock), "restart-dedup reply").await;
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rv_url = rendezvous.base_url().to_owned();
    let rv_client = RendezvousClient::new(&rv_url).expect("rv client");

    let rpc = node.client().await;
    let daemon_peer = PeerId::from(
        rpc.call("bus.id", json!({})).await.expect("bus.id")["peer_id"]
            .as_str()
            .expect("peer_id"),
    );
    let mobile_peer = PeerId::from("mobile_peer_restart");
    rpc.call(
        "user_agent.init",
        json!({ "server_id": "test-node-persist" }),
    )
    .await
    .expect("user_agent.init");

    let swarm_id = SwarmId::from("sw-mobile-persist");
    let swarm_key = SwarmKey::try_generate().expect("swarm key");
    let swarm_key_hex = hex_encode_lower(swarm_key.as_bytes());

    // 1. Validation failures: insecure URL, query string, bad key, insecure key_file mode, symlinks.
    assert!(
        rpc.call(
            "inbox.mobile_bridge.start",
            json!({
                "swarm_id": swarm_id,
                "url": "http://rendezvous.example.invalid",
                "key_hex": swarm_key_hex,
            }),
        )
        .await
        .is_err(),
        "non-loopback http:// must fail closed"
    );

    let err_with_query = rpc
        .call(
            "inbox.mobile_bridge.start",
            json!({
                "swarm_id": swarm_id,
                "url": format!("{rv_url}?secret_token=topsecret999"),
                "key_hex": swarm_key_hex,
            }),
        )
        .await
        .expect_err("query string in URL must fail closed");
    assert!(
        !err_with_query.to_string().contains("topsecret999"),
        "error message must never echo URL query secrets"
    );

    assert!(
        rpc.call(
            "inbox.mobile_bridge.start",
            json!({
                "swarm_id": swarm_id,
                "url": rv_url,
                "key_hex": "NOT_VALID_HEX",
            }),
        )
        .await
        .is_err(),
        "invalid key_hex must fail closed"
    );

    #[cfg(unix)]
    {
        // Insecure 0644 key_file rejected.
        let bad_mode_key = node.home_dir.join("bad_mode.key");
        write_mode_file(&bad_mode_key, &format!("{swarm_key_hex}\n"), 0o644);
        assert!(
            rpc.call(
                "inbox.mobile_bridge.start",
                json!({
                    "swarm_id": swarm_id,
                    "url": rv_url,
                    "key_file": bad_mode_key.to_string_lossy(),
                }),
            )
            .await
            .is_err(),
            "0644 key_file must fail closed on Unix"
        );

        // Symlinked key_file & url_file rejected (`O_NOFOLLOW`).
        let good_key = node.home_dir.join("real.key");
        write_mode_file(&good_key, &format!("{swarm_key_hex}\n"), 0o600);
        let sym_key = node.home_dir.join("sym.key");
        std::os::unix::fs::symlink(&good_key, &sym_key).expect("symlink key");
        assert!(
            rpc.call(
                "inbox.mobile_bridge.start",
                json!({
                    "swarm_id": swarm_id,
                    "url": rv_url,
                    "key_file": sym_key.to_string_lossy(),
                }),
            )
            .await
            .is_err(),
            "symlinked key_file must fail closed"
        );

        let good_url = node.home_dir.join("real.url");
        write_mode_file(&good_url, &format!("{rv_url}\n"), 0o600);
        let sym_url = node.home_dir.join("sym.url");
        std::os::unix::fs::symlink(&good_url, &sym_url).expect("symlink url");
        assert!(
            rpc.call(
                "inbox.mobile_bridge.start",
                json!({
                    "swarm_id": swarm_id,
                    "url_file": sym_url.to_string_lossy(),
                    "key_file": good_key.to_string_lossy(),
                }),
            )
            .await
            .is_err(),
            "symlinked url_file must fail closed"
        );
    }

    // 2. Auto-discovery of `<home>/mobile-relay.{url,key}` (both mode 0600)!
    let relay_url_file = node.home_dir.join(DEFAULT_MOBILE_RELAY_URL_FILENAME);
    let relay_key_file = node.home_dir.join(DEFAULT_MOBILE_RELAY_KEY_FILENAME);
    write_mode_file(&relay_url_file, &format!("{rv_url}\n"), 0o600);
    write_mode_file(&relay_key_file, &format!("{swarm_key_hex}\n"), 0o600);

    let st = rpc
        .call("inbox.mobile_bridge.start", json!({ "swarm_id": swarm_id }))
        .await
        .expect("start with auto-discovered relay files");
    assert_eq!(st["enabled"], json!(true));
    assert_eq!(st["running"], json!(true));
    assert_eq!(st["url_origin_redacted"], json!(rv_url));
    assert!(!st.to_string().contains(&swarm_key_hex));

    // Persisted config must be 0600 and MUST NOT duplicate inline_key_hex when key_file was used!
    let cfg_path = node
        .home_dir
        .join("mesh")
        .join(MOBILE_BRIDGE_CONFIG_FILENAME);
    let cfg_raw = std::fs::read_to_string(&cfg_path).expect("read mobile_bridge.json");
    assert!(
        !cfg_raw.contains(&swarm_key_hex),
        "mobile_bridge.json must keep key in key_file rather than duplicating inline_key_hex"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cfg_mode = std::fs::metadata(&cfg_path)
            .expect("cfg meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode, 0o600);
    }

    // 3. Execute one mutating RPC before restart so cursor file is persisted.
    let mut mobile_after_seq = 0u64;
    let pre_restart_prompt = MobileRendezvousMessage::RpcRequest(RpcRequest::new(
        "mut-across-restart-1",
        "user_agent.prompt",
        json!({ "prompt": "before restart", "wait": true }),
    ));
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &pre_restart_prompt,
        clock.now_ms(),
    )
    .await;
    let (_, raw_pre, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("mut-across-restart-1"),
    )
    .await;
    assert!(raw_pre.get("result").is_some());
    assert_eq!(node.model_calls.load(Ordering::SeqCst), 1);

    let cursor_path = node
        .home_dir
        .join("mesh")
        .join(MOBILE_BRIDGE_CURSOR_FILENAME);
    assert!(cursor_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cur_mode = std::fs::metadata(&cursor_path)
            .expect("cursor meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cur_mode, 0o600);
    }

    // 4. Restart daemon on SAME home_dir -> bridge auto-starts, restores cursor, and STILL
    //    deduplicates `mut-across-restart-1` across the restart!
    node.restart(Arc::clone(&clock), "after restart reply")
        .await;
    let rpc2 = node.client().await;
    let st_after_restart = rpc2
        .call("inbox.mobile_bridge.status", json!({}))
        .await
        .expect("status after restart");
    assert_eq!(st_after_restart["enabled"], json!(true));
    assert_eq!(st_after_restart["running"], json!(true));
    assert!(st_after_restart["last_seq"].as_u64().unwrap() >= 1);
    assert!(!st_after_restart.to_string().contains(&swarm_key_hex));

    // Replay `mut-across-restart-1` at a NEW seq + send a fresh read sentinel.
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &pre_restart_prompt,
        clock.now_ms(),
    )
    .await;
    post_mobile_message(
        &rv_client,
        &swarm_id,
        &mobile_peer,
        &swarm_key,
        &MobileRendezvousMessage::RpcRequest(RpcRequest::new(
            "post-restart-info",
            "daemon.info",
            json!({}),
        )),
        clock.now_ms(),
    )
    .await;
    let (_, raw_post_info, _) = wait_for_daemon_message(
        &rv_client,
        &swarm_id,
        &swarm_key,
        &daemon_peer,
        &mut mobile_after_seq,
        |raw, _| raw["id"] == json!("post-restart-info"),
    )
    .await;
    assert!(raw_post_info.get("result").is_some());
    assert_eq!(
        node.model_calls.load(Ordering::SeqCst),
        1,
        "replayed mutating request_id must NOT re-execute after daemon restart"
    );

    // 4b. Hot-restart via `inbox.mobile_bridge.start` while already running preserves latest cursor
    //     (MUST-FIX #3: old supervisor stopped BEFORE loading cursor for replacement).
    let hot_restart_st = rpc2
        .call("inbox.mobile_bridge.start", json!({ "swarm_id": swarm_id }))
        .await
        .expect("hot restart mobile bridge");
    assert_eq!(hot_restart_st["running"], json!(true));
    assert!(
        hot_restart_st["last_seq"].as_u64().unwrap()
            >= st_after_restart["last_seq"].as_u64().unwrap()
    );

    // 5. `inbox.mobile_bridge.stop` stops immediately and persists `enabled: false`.
    let stop_st = rpc2
        .call("inbox.mobile_bridge.stop", json!({}))
        .await
        .expect("inbox.mobile_bridge.stop");
    assert_eq!(stop_st["enabled"], json!(false));
    assert_eq!(stop_st["running"], json!(false));

    // Restarting again after stop MUST NOT auto-start the bridge.
    node.restart(Arc::clone(&clock), "after stop restart").await;
    let rpc3 = node.client().await;
    let st_after_stop_restart = rpc3
        .call("inbox.mobile_bridge.status", json!({}))
        .await
        .expect("status after stop + restart");
    assert_eq!(st_after_stop_restart["enabled"], json!(false));
    assert_eq!(st_after_stop_restart["running"], json!(false));

    node.shutdown().await;
    rendezvous.shutdown().await;
}
