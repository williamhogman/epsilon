//! Hermetic offline loopback integration tests for Wave 5 Slice 5e:
//! - Real `RendezvousServer::bind_loopback()` + real `laptop` (`OwnerDevice`) & `dev-server` daemons
//! - `inbox.pairing_uri` produces strict `#fragment`-only `epsilon-pair://v1#...` URI
//! - `dev-server` dispatches `SpawnMember` -> `PendingApproval` on `laptop`
//! - Adversarial mobile approvals posted to `RendezvousServer` (signed by `DevServer`, wrong
//!   `target_peer_id`, tampered `payload_sha256_hex`, expired) -> strictly rejected fail-closed
//!   without mutating the pending approval
//! - Valid owner-signed `SignedMobileApprovalDecision` (`ApproveOnce`) encrypted with fresh
//!   CSPRNG nonce posted to `RendezvousServer`:
//!   - `server.inspect_raw_storage_bytes()` contains ZERO plaintext (`approval_id`, `dispatch_id`,
//!     `brief`, `owner_public_key_hex`, `swarm_id`) (`[D52]`)
//!   - `laptop` runs `inbox.poll_remote` -> verifies owner signature + binding -> executes
//!     `SpawnMember` in isolated worktree -> returns `Admitted` with `mobile-owner:...` audit trail
//! - Direct `inbox.approve_signed` (`Deny`) + replay rejection (`[D49]`, `[D52]`, `[D70]`, `PR-08`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_bus::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519KeyPairExt, RendezvousClient, RendezvousServer,
    SwarmKey,
};
use epsilon_core::{
    BusTransport, Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    sign_mobile_approval_decision,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    ALPN_DISPATCH, ApprovalDecisionKind, ApprovalRecord, DispatchAck, DispatchAckStatus,
    MOBILE_PAIRING_URI_PREFIX, MobilePairingBundle, MobileRendezvousMessage, NodeCapabilities,
    PeerId, SignedMobileApprovalDecision, SignedNodeCert, SwarmId, TokenUsage,
};
use futures::stream;
use serde_json::json;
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

struct StubModelClient {
    reply: String,
}

#[async_trait]
impl ModelClient for StubModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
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
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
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
        std::fs::write(repo_dir.join("README.md"), "# epsilon mobile\n").expect("write readme");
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
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient {
            reply: model_reply.to_owned(),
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
            running: Some(running),
        }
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

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

#[tokio::test]
async fn live_zero_knowledge_mobile_approval_over_loopback_rendezvous_e2e() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let laptop = TestNode::start(Arc::clone(&clock), "laptop mobile-approved worker done").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev coordinator done").await;
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous server");
    let rendezvous_url = rendezvous.base_url().to_owned();

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;

    // 1. Initialize Personal Mesh on `laptop` (OwnerDevice) and pair `dev-server` (DevServer).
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
        rpc_dev
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id dev")["peer_id"]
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
            json!({
                "cert": cert_dev,
                "direct_addrs": addrs_dev,
            }),
        )
        .await
        .expect("pair dev on laptop");
    rpc_dev
        .call(
            "mesh.pair",
            json!({
                "cert": laptop_cert,
                "direct_addrs": addrs_laptop,
            }),
        )
        .await
        .expect("pair laptop on dev");

    // Register project "epsilon" on both nodes and create swarm on dev-server.
    rpc_laptop
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "title": "Epsilon",
                "repo_path": laptop.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create laptop");
    rpc_dev
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "title": "Epsilon",
                "repo_path": dev.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create dev");

    let swarm_id = SwarmId::from("sw-mobile-e2e");
    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": "Mobile Approval E2E",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create dev");

    // 2. Generate strict #fragment-only pairing URI via `inbox.pairing_uri`.
    let swarm_key = SwarmKey::try_generate().expect("generate SwarmKey");
    let swarm_key_hex = hex_encode_lower(swarm_key.as_bytes());
    let pair_resp = rpc_laptop
        .call(
            "inbox.pairing_uri",
            json!({
                "url": rendezvous_url,
                "swarm_id": swarm_id,
                "key_hex": swarm_key_hex,
            }),
        )
        .await
        .expect("inbox.pairing_uri");
    let pairing_uri = pair_resp["pairing_uri"].as_str().expect("pairing_uri str");
    assert!(pairing_uri.starts_with(MOBILE_PAIRING_URI_PREFIX));
    assert!(!pairing_uri.contains('?'));
    let parsed_bundle = MobilePairingBundle::from_pairing_uri(pairing_uri).expect("parse bundle");
    assert_eq!(parsed_bundle.target_peer_id, peer_laptop);
    assert_eq!(parsed_bundle.swarm_id, swarm_id);

    // 3. `dev-server` dispatches `SpawnMember` -> `PendingApproval` on `laptop`.
    let secret_brief = "Secret mobile brief 98765";
    let (add_res, pending_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "mobile-worker-1",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": secret_brief,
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

    let inbox_val = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list");
    let approvals: Vec<ApprovalRecord> =
        serde_json::from_value(inbox_val["approvals"].clone()).expect("parse approvals");
    assert_eq!(approvals.len(), 1);
    let pending = &approvals[0];
    assert_eq!(pending.approval_id, approval_id);
    assert_eq!(pending.dispatch_id, dispatch_id);

    // Load real keys from disk: Mesh Root CA (authorized owner) and dev-server bus key (unauthorized DevServer).
    let owner_ca_key = Ed25519KeyPair::load_from_file(&laptop.home_dir.join("mesh").join("ca.key"))
        .expect("load laptop mesh ca.key");
    let dev_bus_key =
        Ed25519KeyPair::load_from_file(&dev.home_dir.join("bus.key")).expect("load dev bus.key");

    let rv_client = RendezvousClient::new(&rendezvous_url).expect("rendezvous client");
    let mobile_sender = PeerId::from("mobile_owner_wasm_client");

    // 4. Post 4 adversarial mobile approval decisions to RendezvousServer:
    //    (a) Signed by DevServer
    //    (b) Wrong target_peer_id
    //    (c) Tampered payload_sha256_hex
    //    (d) Expired decision
    let now_ms = clock.now_ms();
    let adv_dev_signed = sign_mobile_approval_decision(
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
    .expect("sign dev adversarial");

    let adv_wrong_target = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: PeerId::from("peer_other_node"),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign wrong target adversarial");

    let adv_wrong_sha = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: "00".repeat(32),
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
    .expect("sign wrong sha adversarial");

    let adv_expired = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms - 10_000,
            expires_at_ms: now_ms - 1_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign expired adversarial");

    for adv in [adv_dev_signed, adv_wrong_target, adv_wrong_sha, adv_expired] {
        let plain = serde_json::to_vec(&MobileRendezvousMessage::ApprovalDecision(adv))
            .expect("serialize adv");
        let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().expect("nonce");
        rv_client
            .post_encrypted(
                &swarm_id,
                &mobile_sender,
                &swarm_key,
                &nonce,
                &plain,
                clock.now_ms(),
            )
            .await
            .expect("post adversarial encrypted envelope");
    }

    // Verify `inbox.poll_remote` is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    let retired_err = rpc_laptop
        .call(
            "inbox.poll_remote",
            json!({
                "url": rendezvous_url,
                "swarm_id": swarm_id,
                "key_hex": swarm_key_hex,
                "after_seq": 0,
            }),
        )
        .await
        .expect_err("inbox.poll_remote must be retired from public RPC dispatch");
    assert!(
        matches!(retired_err, epsilon_daemon::RpcClientError::Rpc { code, .. } if code == epsilon_proto::RpcError::METHOD_NOT_FOUND),
        "expected METHOD_NOT_FOUND for retired inbox.poll_remote, got {retired_err:?}"
    );

    // Deterministic internal step -> ALL 4 adversarial decisions strictly rejected fail-closed!
    let poll_adv = laptop
        .state()
        .step_remote_mobile_approvals(json!({
            "url": rendezvous_url,
            "swarm_id": swarm_id,
            "key_hex": swarm_key_hex,
            "after_seq": 0,
        }))
        .await
        .expect("step_remote_mobile_approvals adversarial");
    assert_eq!(poll_adv["applied"].as_array().unwrap().len(), 0);
    assert_eq!(poll_adv["rejected"].as_array().unwrap().len(), 4);
    assert_eq!(poll_adv["last_seq"], json!(4));

    // Pending approval is untouched!
    let still_pending = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list still pending");
    assert_eq!(still_pending["pending_count"], json!(1));

    // 5. Post a POISONED wrong-key envelope (seq 5) BEFORE the VALID owner-signed ApproveOnce
    //    decision (seq 6) to verify per-envelope AEAD isolation prevents DoS of valid approvals!
    let wrong_key = SwarmKey::try_generate().expect("generate wrong key");
    let poison_nonce = ChaCha20Poly1305Cipher::try_generate_nonce().expect("poison nonce");
    let seq_poison = rv_client
        .post_encrypted(
            &swarm_id,
            &PeerId::from("attacker_wrong_key"),
            &wrong_key,
            &poison_nonce,
            br#"{"poison":true}"#,
            clock.now_ms(),
        )
        .await
        .expect("post poisoned wrong-key envelope");
    assert_eq!(seq_poison, 5);

    clock.advance(2_000);
    let valid_decision = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: approval_id.clone(),
            dispatch_id: dispatch_id.clone(),
            payload_sha256_hex: pending.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign valid mobile approval");

    let valid_plain = serde_json::to_vec(&MobileRendezvousMessage::ApprovalDecision(
        valid_decision.clone(),
    ))
    .expect("serialize valid decision");
    let valid_nonce = ChaCha20Poly1305Cipher::try_generate_nonce().expect("fresh nonce");
    let seq_valid = rv_client
        .post_encrypted(
            &swarm_id,
            &mobile_sender,
            &swarm_key,
            &valid_nonce,
            &valid_plain,
            clock.now_ms(),
        )
        .await
        .expect("post valid encrypted approval");
    assert_eq!(seq_valid, 6);

    // 6. Zero-knowledge check ([D52]): inspect raw RendezvousServer storage bytes!
    let raw_storage = rendezvous.inspect_raw_storage_bytes();
    assert!(!raw_storage.is_empty());
    assert_bytes_not_contain(&raw_storage, &approval_id);
    assert_bytes_not_contain(&raw_storage, &dispatch_id);
    assert_bytes_not_contain(&raw_storage, secret_brief);
    assert_bytes_not_contain(&raw_storage, &owner_ca_key.public_key_hex());
    assert_bytes_not_contain(&raw_storage, swarm_id.as_str());
    assert_bytes_not_contain(&raw_storage, &swarm_key_hex);

    // 7. Laptop steps remote approvals after_seq=4 -> rejects poisoned seq 5 cleanly without
    //    aborting the batch, verifies owner signature on seq 6, spawns worker in isolated
    //    worktree, and advances last_seq=6!
    let poll_ok = laptop
        .state()
        .step_remote_mobile_approvals(json!({
            "url": rendezvous_url,
            "swarm_id": swarm_id,
            "key_hex": swarm_key_hex,
            "after_seq": 4,
        }))
        .await
        .expect("step_remote_mobile_approvals valid");
    let applied = poll_ok["applied"].as_array().unwrap();
    let rejected = poll_ok["rejected"].as_array().unwrap();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["seq"], json!(5));
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0]["seq"], json!(6));
    assert_eq!(poll_ok["last_seq"], json!(6));
    assert_eq!(applied[0]["approval_id"], json!(approval_id));
    assert_eq!(applied[0]["status"], json!("approved_once"));
    assert_eq!(applied[0]["ack"]["status"]["status"], json!("admitted"));
    assert_eq!(
        applied[0]["ack"]["status"]["member_name"],
        json!("mobile-worker-1")
    );
    let expected_prefix = format!("mobile-owner:{}", &owner_ca_key.public_key_hex()[..12]);
    assert_eq!(applied[0]["decided_by"], json!(expected_prefix));

    // Verify worker actually spawned on laptop in an isolated worktree!
    let laptop_swarm = rpc_laptop
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("laptop swarm.status");
    let worker_meta = &laptop_swarm["roster"]["members"]["mobile-worker-1"];
    assert_eq!(worker_meta["workspace_mode"], json!("worktree"));
    assert!(worker_meta["session_id"].as_str().is_some());

    // 8. Test direct `inbox.approve_signed` with a second dispatch -> Deny + replay fails closed!
    let (_add2, pending_ack_2) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "mobile-worker-2",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "Second task to deny",
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let approval_id_2 = match &pending_ack_2.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id.clone(),
        other => panic!("expected PendingApproval #2, got {other:?}"),
    };
    let inbox_2 = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list #2");
    let rec_2: ApprovalRecord =
        serde_json::from_value(inbox_2["approvals"][0].clone()).expect("rec_2");
    assert_eq!(rec_2.approval_id, approval_id_2);

    let deny_decision = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: rec_2.approval_id.clone(),
            dispatch_id: rec_2.dispatch_id.clone(),
            payload_sha256_hex: rec_2.payload_sha256_hex.clone(),
            target_peer_id: peer_laptop.clone(),
            decision: ApprovalDecisionKind::Deny,
            reason: Some("denied from phone".to_owned()),
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            owner_public_key_hex: owner_ca_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &owner_ca_key,
    )
    .expect("sign deny");

    let deny_resp = rpc_laptop
        .call("inbox.approve_signed", json!({ "decision": deny_decision }))
        .await
        .expect("inbox.approve_signed deny");
    assert_eq!(deny_resp["approval"]["status"], json!("denied"));
    assert_eq!(deny_resp["ack"]["status"]["status"], json!("denied"));
    assert_eq!(
        deny_resp["ack"]["status"]["reason"],
        json!("denied from phone")
    );

    // Replaying the exact same signed decision MUST fail closed!
    assert!(
        rpc_laptop
            .call("inbox.approve_signed", json!({ "decision": deny_decision }))
            .await
            .is_err()
    );

    rendezvous.shutdown().await;
    dev.shutdown().await;
    laptop.shutdown().await;
}
