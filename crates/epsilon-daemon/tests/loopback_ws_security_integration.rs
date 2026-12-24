//! Adversarial security integration tests for the loopback-only (`127.0.0.1`) WebSocket
//! `Noise_IK` (`0x01`) + SPAKE2 pairing (`0x02`) listener (`PR-08`, ADR 0024, ADR 0027):
//! 1. CSWSH & `evil.com` Packet-#1 rejection (truncated, >8192B, text, garbage, wrong CA,
//!    expired cert, revoked cert, forged Ed25519 sig, >120s stale timestamp -> 0 bytes + 1008).
//! 2. Flight 1 replay ring rejection within 240s (0 bytes + 1008).
//! 3. Pre-auth DoS isolation (`general_preauth_semaphore` flood NEVER starves paired `bound_origin`).
//! 4. DNS rebinding (`Host: evil.com`) and invalid `Origin` (`null`, `file://`, `http://evil.com`) -> 403.
//! 5. Un-hijackable SPAKE2 pairing (`0x02` closed by default, unknown `slot_id` never burns 3-attempt
//!    counter, `Origin` + 6-digit SAS surfaced, `bound_origin` enforced on reconnect).
//! 6. Non-fatal port fallback (`P` busy -> binds `P2`; all 3 busy -> `daemon.sock` still boots).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use epsilon_core::{Clock, PeerStore, issue_root_node_cert};
use epsilon_crypto::{
    Ed25519KeyPair, MAX_FLIGHT1_BYTES, NoiseFlight1Payload, NoiseIkInitiator, WIRE_TAG_NOISE_IK,
    WIRE_TAG_PAIR_SPAKE2, X25519KeyPair, encode_base64,
};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, LoopbackWsHandle, MAX_LOOPBACK_GENERAL_PREAUTH,
    NoiseIkClient, NoiseIkClientConfig, RpcCallerContext, RpcClient, WebPairClientHello,
    WsClientBinaryTransport, execute_web_pairing_client,
};
use epsilon_proto::{
    NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, SignedNodeCert,
};
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(ms),
        }
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct LoopbackFixture {
    _tmp: TempDir,
    clock: Arc<ManualClock>,
    state: Arc<DaemonState>,
    ws_port: u16,
    shutdown_tx: watch::Sender<bool>,
    ws_task: tokio::task::JoinHandle<()>,
    ca_key: Ed25519KeyPair,
    daemon_static_pub: [u8; 32],
    paired_origin: String,
    paired_ed25519: Ed25519KeyPair,
    paired_x25519: X25519KeyPair,
    paired_cert: SignedNodeCert,
    revoked_ed25519: Ed25519KeyPair,
    revoked_cert: SignedNodeCert,
    expired_ed25519: Ed25519KeyPair,
    expired_cert: SignedNodeCert,
}

impl LoopbackFixture {
    async fn new(now_ms: u64) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        fs::create_dir_all(&home_dir).expect("home_dir");

        let clock = Arc::new(ManualClock::new(now_ms));
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
            .with_enable_iroh_inbound_supervisor(false)
            .with_enable_loopback_ws(true)
            .with_loopback_ws_port(Some(0), true)
            .with_loopback_ws_handshake_timeout_ms(1_500);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        // Initialize mesh via RPC so Root CA, node.cert.json, and bus.key are properly persisted.
        let bus_id = state
            .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
            .await
            .expect("mesh.bus.id");
        let local_peer = PeerId::from(bus_id["peer_id"].as_str().unwrap().to_owned());

        let ca_key = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
        let paired_ed25519 = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
        let paired_x25519 = X25519KeyPair::from_secret_bytes([0x23; 32]);
        let revoked_ed25519 = Ed25519KeyPair::from_secret_bytes(&[0x33; 32]);
        let expired_ed25519 = Ed25519KeyPair::from_secret_bytes(&[0x44; 32]);
        let paired_origin = "https://app.epsilon.example".to_owned();

        let expires_at_ms = now_ms + 3_600_000;
        let local_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-local".to_owned(),
                peer_id: local_peer,
                label: "local-daemon".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 10_000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("local cert");

        let paired_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-paired-web".to_owned(),
                peer_id: paired_ed25519.peer_id(),
                label: "paired-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 10_000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("paired cert");

        let revoked_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-revoked-web".to_owned(),
                peer_id: revoked_ed25519.peer_id(),
                label: "revoked-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 10_000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("revoked cert");

        let expired_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-expired-web".to_owned(),
                peer_id: expired_ed25519.peer_id(),
                label: "expired-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 20_000,
                expires_at_ms: now_ms - 1_000,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("expired cert");

        let mesh_dir = home_dir.join("mesh");
        fs::create_dir_all(&mesh_dir).expect("mesh_dir");
        fs::write(mesh_dir.join("ca.key"), hex::encode(ca_key.secret_bytes())).expect("ca.key");
        fs::write(mesh_dir.join("ca.pub"), ca_key.public_key_hex()).expect("ca.pub");
        let node_cert_path = mesh_dir.join("node.cert.json");
        fs::write(
            &node_cert_path,
            serde_json::to_vec_pretty(&local_cert).unwrap(),
        )
        .expect("node.cert.json");

        let mut peer_store = PeerStore::new();
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: paired_ed25519.peer_id(),
                label: "paired-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert: paired_cert.clone(),
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: Some(now_ms),
                bound_origin: Some(paired_origin.clone()),
                tunnel_x25519_pubkey_hex: Some(paired_x25519.public_key_hex()),
                webauthn_credential: None,
            })
            .expect("upsert paired");
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: revoked_ed25519.peer_id(),
                label: "revoked-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert: revoked_cert.clone(),
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: None,
                bound_origin: Some(paired_origin.clone()),
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .expect("upsert revoked");
        peer_store.revoke_peer(&revoked_ed25519.peer_id());
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: expired_ed25519.peer_id(),
                label: "expired-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert: expired_cert.clone(),
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: None,
                bound_origin: Some(paired_origin.clone()),
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .expect("upsert expired");

        let peers_path = mesh_dir.join("peers.json");
        fs::write(&peers_path, serde_json::to_vec_pretty(&peer_store).unwrap())
            .expect("peers.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&peers_path, &node_cert_path, &mesh_dir.join("ca.key")] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
            }
        }

        let tunnel_key = state
            .load_or_generate_tunnel_x25519_key()
            .await
            .expect("tunnel key");
        let daemon_static_pub = tunnel_key.public_key_bytes();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ws_handle = LoopbackWsHandle::bind_from_config(Arc::clone(&state), shutdown_rx)
            .await
            .expect("bind loopback ws")
            .expect("loopback ws enabled");
        let ws_port = ws_handle.port();

        Self {
            _tmp: tmp,
            clock,
            state,
            ws_port,
            shutdown_tx,
            ws_task: ws_handle.into_task(),
            ca_key,
            daemon_static_pub,
            paired_origin,
            paired_ed25519,
            paired_x25519,
            paired_cert,
            revoked_ed25519,
            revoked_cert,
            expired_ed25519,
            expired_cert,
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.ws_port)
    }

    async fn connect_raw(
        &self,
        origin: Option<&str>,
        host_override: Option<&str>,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        WsError,
    > {
        let mut req = self.ws_url().into_client_request().expect("ws req");
        if let Some(o) = origin {
            req.headers_mut().insert(
                http::header::ORIGIN,
                http::HeaderValue::from_str(o).unwrap(),
            );
        }
        if let Some(h) = host_override {
            req.headers_mut()
                .insert(http::header::HOST, http::HeaderValue::from_str(h).unwrap());
        }
        let (ws, _resp) = tokio_tungstenite::connect_async(req).await?;
        Ok(ws)
    }

    fn paired_client_config(&self) -> NoiseIkClientConfig {
        NoiseIkClientConfig {
            client_static: self.paired_x25519.clone(),
            client_ed25519: self.paired_ed25519.clone(),
            client_cert: self.paired_cert.clone(),
            daemon_static_pub: self.daemon_static_pub,
            root_ca_pubkey_hex: self.ca_key.public_key_hex(),
            client_version: Some("test-browser/1.0".to_owned()),
        }
    }

    async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.ws_task.await;
    }
}

/// Assert that after sending `msg`, the server emits ZERO application bytes (no Binary/Text frames)
/// and closes uniformly with `CloseCode::Policy (1008)` and empty reason `""`.
async fn assert_zero_bytes_policy_close(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    label: &str,
) {
    let mut saw_close_1008 = false;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap_or_else(|_| panic!("{label}: timed out waiting for policy close"))
    {
        match item {
            Ok(Message::Binary(b)) => {
                panic!(
                    "{label}: server leaked {} binary bytes before 1008 close!",
                    b.len()
                );
            }
            Ok(Message::Text(t)) => {
                panic!("{label}: server leaked text frame '{t}' before 1008 close!");
            }
            Ok(Message::Close(Some(cf))) => {
                assert_eq!(
                    cf.code,
                    CloseCode::Policy,
                    "{label}: expected CloseCode::Policy (1008), got {:?}",
                    cf.code
                );
                assert_eq!(
                    cf.reason.as_str(),
                    "",
                    "{label}: expected empty close reason, got '{}'",
                    cf.reason
                );
                saw_close_1008 = true;
                break;
            }
            Ok(Message::Close(None)) => {
                panic!("{label}: expected CloseCode::Policy (1008), got Close(None)");
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert!(
        saw_close_1008,
        "{label}: expected explicit CloseCode::Policy (1008) frame"
    );
}

fn build_flight1_wire(
    client_static: &X25519KeyPair,
    daemon_static_pub: &[u8; 32],
    eph_seed: [u8; 32],
    payload: &NoiseFlight1Payload,
) -> Vec<u8> {
    let mut init = NoiseIkInitiator::new(client_static.clone(), *daemon_static_pub, &[]);
    let raw = init
        .write_message_1(eph_seed, &serde_json::to_vec(payload).unwrap())
        .expect("write_message_1");
    let mut wire = Vec::with_capacity(1 + raw.len());
    wire.push(WIRE_TAG_NOISE_IK);
    wire.extend_from_slice(&raw);
    wire
}

fn build_signed_flight1_wire(
    client_static: &X25519KeyPair,
    client_ed: &Ed25519KeyPair,
    client_cert: &SignedNodeCert,
    daemon_static_pub: &[u8; 32],
    eph_seed: [u8; 32],
    ts_ms: u64,
) -> Vec<u8> {
    let mut init = NoiseIkInitiator::new(client_static.clone(), *daemon_static_pub, &[]);
    let (raw, _h1) = init
        .write_message_1_with(eph_seed, |h1| {
            let p1 = NoiseFlight1Payload::sign(
                client_cert.clone(),
                client_ed,
                h1,
                daemon_static_pub,
                ts_ms,
                1,
                Some("test-client".to_owned()),
            );
            Ok(serde_json::to_vec(&p1).unwrap())
        })
        .expect("write_message_1_with");
    let mut wire = Vec::with_capacity(1 + raw.len());
    wire.push(WIRE_TAG_NOISE_IK);
    wire.extend_from_slice(&raw);
    wire
}

#[tokio::test]
async fn cswsh_dns_rebinding_invalid_origin_and_unpaired_origin_rejected_403() {
    let fx = LoopbackFixture::new(1_000_000).await;

    // 1. DNS rebinding: Host: evil.com:<port> -> 403.
    let err = fx
        .connect_raw(
            Some(&fx.paired_origin),
            Some(&format!("evil.com:{}", fx.ws_port)),
        )
        .await
        .expect_err("Host: evil.com must be rejected");
    assert!(matches!(err, WsError::Http(resp) if resp.status() == http::StatusCode::FORBIDDEN));

    // 2. Missing / invalid Origins -> 403.
    for bad_origin in [
        None,
        Some("null"),
        Some("file://"),
        Some("http://evil.com"),
        Some("data:text/html,x"),
    ] {
        let err = fx
            .connect_raw(bad_origin, None)
            .await
            .expect_err("bad origin must be rejected");
        assert!(
            matches!(err, WsError::Http(ref resp) if resp.status() == http::StatusCode::FORBIDDEN),
            "expected 403 for origin {bad_origin:?}, got {err:?}"
        );
    }

    // 3. Unpaired https://evil.com when NO web pairing session is active -> fast-reject 403!
    let err = fx
        .connect_raw(Some("https://evil.com"), None)
        .await
        .expect_err("unpaired origin must fast-reject with 403");
    assert!(matches!(err, WsError::Http(resp) if resp.status() == http::StatusCode::FORBIDDEN));

    fx.shutdown().await;
}

#[tokio::test]
async fn packet1_attack_matrix_emits_zero_bytes_and_closes_1008() {
    let now_ms = 2_000_000;
    let fx = LoopbackFixture::new(now_ms).await;

    // 1. Truncated frame (< 97B).
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(vec![WIRE_TAG_NOISE_IK; 32].into()))
            .await
            .unwrap();
        assert_zero_bytes_policy_close(&mut ws, "truncated").await;
    }

    // 2. Oversized frame (> 8192B) rejected at WS framing layer with zero bytes + 1008.
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        let _ = ws
            .send(Message::Binary(
                vec![WIRE_TAG_NOISE_IK; MAX_FLIGHT1_BYTES + 128].into(),
            ))
            .await;
        assert_zero_bytes_policy_close(&mut ws, "oversized").await;
    }

    // 3. Text frame rejected with zero bytes + 1008.
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Text("{\"hello\":1}".into()))
            .await
            .unwrap();
        assert_zero_bytes_policy_close(&mut ws, "text").await;
    }

    // 4. Random garbage with 0x01 tag (128B).
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        let mut garbage = vec![0xABu8; 128];
        garbage[0] = WIRE_TAG_NOISE_IK;
        ws.send(Message::Binary(garbage.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "garbage").await;
    }

    // 5. Valid-syntax Flight 1 with untrusted CA cert.
    {
        let rogue_ca = Ed25519KeyPair::from_secret_bytes(&[0x99; 32]);
        let rogue_ed = Ed25519KeyPair::from_secret_bytes(&[0x98; 32]);
        let rogue_x = X25519KeyPair::from_secret_bytes([0x97; 32]);
        let rogue_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-rogue".to_owned(),
                peer_id: rogue_ed.peer_id(),
                label: "rogue".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1000,
                expires_at_ms: now_ms + 60_000,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &rogue_ca,
        )
        .unwrap();
        let wire = build_signed_flight1_wire(
            &rogue_x,
            &rogue_ed,
            &rogue_cert,
            &fx.daemon_static_pub,
            [0x51; 32],
            now_ms,
        );
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "untrusted-ca").await;
    }

    // 6. Expired cert.
    {
        let wire = build_signed_flight1_wire(
            &fx.paired_x25519,
            &fx.expired_ed25519,
            &fx.expired_cert,
            &fx.daemon_static_pub,
            [0x52; 32],
            now_ms,
        );
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "expired-cert").await;
    }

    // 7. Revoked cert.
    {
        let wire = build_signed_flight1_wire(
            &fx.paired_x25519,
            &fx.revoked_ed25519,
            &fx.revoked_cert,
            &fx.daemon_static_pub,
            [0x53; 32],
            now_ms,
        );
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "revoked-cert").await;
    }

    // 8. Forged Ed25519 signature.
    {
        let forged_payload = NoiseFlight1Payload {
            client_cert: fx.paired_cert.clone(),
            client_ts_ms: now_ms,
            client_ed25519_sig: "00".repeat(64),
            protocol_version: 1,
            client_version: None,
        };
        let wire = build_flight1_wire(
            &fx.paired_x25519,
            &fx.daemon_static_pub,
            [0x54; 32],
            &forged_payload,
        );
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "forged-sig").await;
    }

    // 9. Stale timestamp (> 120s skew).
    {
        let wire = build_signed_flight1_wire(
            &fx.paired_x25519,
            &fx.paired_ed25519,
            &fx.paired_cert,
            &fx.daemon_static_pub,
            [0x55; 32],
            now_ms - 125_000,
        );
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "stale-ts").await;
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn flight1_replay_cache_rejects_captured_valid_flight1_within_240s() {
    let now_ms = 3_000_000;
    let fx = LoopbackFixture::new(now_ms).await;

    let captured_flight1 = build_signed_flight1_wire(
        &fx.paired_x25519,
        &fx.paired_ed25519,
        &fx.paired_cert,
        &fx.daemon_static_pub,
        [0x77; 32],
        now_ms,
    );

    // First use succeeds and emits Flight 2!
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(captured_flight1.clone().into()))
            .await
            .unwrap();
        let reply = ws.next().await.expect("flight2").expect("ok msg");
        assert!(matches!(reply, Message::Binary(b) if b.first() == Some(&WIRE_TAG_NOISE_IK)));
        let _ = ws.close(None).await;
    }

    // Replaying exact captured Flight 1 60s later (inside 240s window) fails closed with 0 bytes + 1008!
    fx.clock.now_ms.store(now_ms + 60_000, Ordering::SeqCst);
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(captured_flight1.into()))
            .await
            .unwrap();
        assert_zero_bytes_policy_close(&mut ws, "replayed-flight1").await;
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn preauth_dos_flood_never_starves_paired_bound_origin() {
    let now_ms = 4_000_000;
    let fx = LoopbackFixture::new(now_ms).await;

    // Activate a web pairing session so unpaired origins are admitted into general_preauth_semaphore.
    fx.state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.start",
            json!({ "mode": "web" }),
        )
        .await
        .expect("start web pair");

    // Exhaust ALL `MAX_LOOPBACK_GENERAL_PREAUTH` (8) permits with stalled sockets from unpaired origins
    // (4 per origin across 2 origins so per-origin cap doesn't reject before semaphore fills).
    let mut stalled = Vec::new();
    for i in 0..MAX_LOOPBACK_GENERAL_PREAUTH {
        let origin = format!("https://flood-{}.example", i / 4);
        let ws = fx
            .connect_raw(Some(&origin), None)
            .await
            .expect("stalled flood socket");
        stalled.push(ws);
    }

    // Verify a 9th unpaired socket IS rejected (503 Service Unavailable).
    let err = fx
        .connect_raw(Some("https://flood-overflow.example"), None)
        .await
        .expect_err("9th unpaired socket should hit general_preauth_semaphore cap");
    assert!(
        matches!(err, WsError::Http(ref resp) if resp.status() == http::StatusCode::SERVICE_UNAVAILABLE),
        "expected 503 when general_preauth_semaphore full, got {err:?}"
    );

    // Meanwhile, our paired `bound_origin` connects via `paired_preauth_semaphore` and runs real RPCs!
    let ws = fx
        .connect_raw(Some(&fx.paired_origin), None)
        .await
        .expect("paired origin must NOT be starved by general preauth flood");
    let mut client = NoiseIkClient::connect(
        WsClientBinaryTransport::new(ws),
        &fx.paired_client_config(),
        [0x88; 32],
        now_ms,
    )
    .await
    .expect("paired Noise_IK connect");

    let ping_resp = client
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("ping");
    assert!(
        ping_resp.error().is_none(),
        "ping error: {:?}",
        ping_resp.error()
    );
    assert_eq!(ping_resp.result().unwrap()["ok"], json!(true));

    client.close().await;
    drop(stalled);
    fx.shutdown().await;
}

#[tokio::test]
async fn unhijackable_spake2_web_pairing_origin_binding_and_slot_isolation() {
    let now_ms = 5_000_000;
    let fx = LoopbackFixture::new(now_ms).await;

    // 1. `0x02` rejected with 0 bytes + 1008 when NO web pairing session is active.
    {
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        let hello = WebPairClientHello {
            slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
            p_b_b64: encode_base64(&[1u8; 32]),
        };
        let mut frame = vec![WIRE_TAG_PAIR_SPAKE2];
        frame.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
        ws.send(Message::Binary(frame.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "0x02-inactive").await;
    }

    // 2. Owner initiates web pairing via LocalUnix `mesh.pair.start`.
    let started = fx
        .state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.start",
            json!({ "mode": "web", "label": "my-safari" }),
        )
        .await
        .expect("mesh.pair.start web");
    let slot_id = started["slot_id"].as_str().unwrap().to_owned();
    let pin = started["pin"].as_str().unwrap().to_owned();
    assert_eq!(
        started["tunnel_x25519_pubkey_hex"].as_str().unwrap(),
        hex::encode(fx.daemon_static_pub)
    );
    assert_eq!(
        started["loopback_ws_port"].as_u64(),
        Some(u64::from(fx.ws_port))
    );

    // 3. Attacker sends 5 frames with WRONG `slot_id` -> all dropped 1008, NEVER burns 3-attempt counter!
    for i in 0..5u8 {
        let mut ws = fx
            .connect_raw(Some(&format!("https://probe-{i}.example")), None)
            .await
            .unwrap();
        let wrong_hello = WebPairClientHello {
            slot_id: format!("ffffffffffffffffffffffffffffff{:02x}", i),
            p_b_b64: encode_base64(&[2u8; 32]),
        };
        let mut frame = vec![WIRE_TAG_PAIR_SPAKE2];
        frame.extend_from_slice(&serde_json::to_vec(&wrong_hello).unwrap());
        ws.send(Message::Binary(frame.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "unknown-slot-id").await;
    }
    let st_after_probes = fx
        .state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.status",
            json!({ "session_id": slot_id }),
        )
        .await
        .expect("status");
    assert_eq!(st_after_probes["failed_attempts"], json!(0));
    assert_eq!(st_after_probes["remaining_attempts"], json!(3));

    // 4. Legitimate browser connects from `https://hosted.epsilon.example` and runs SPAKE2!
    let new_origin = "https://hosted.epsilon.example";
    let browser_ed = Ed25519KeyPair::from_secret_bytes(&[0x61; 32]);
    let browser_x = X25519KeyPair::from_secret_bytes([0x62; 32]);
    let ws = fx.connect_raw(Some(new_origin), None).await.unwrap();
    let mut ws_transport = WsClientBinaryTransport::new(ws);

    let (sas_tx, sas_rx) = tokio::sync::oneshot::channel::<String>();
    let slot_clone = slot_id.clone();
    let pin_clone = pin.clone();
    let browser_ed_clone = browser_ed.clone();
    let browser_x_clone = browser_x.clone();
    let browser_task = tokio::spawn(async move {
        execute_web_pairing_client(
            &mut ws_transport,
            &slot_clone,
            &pin_clone,
            &browser_ed_clone,
            &browser_x_clone,
            Some("safari-web".to_owned()),
            [0x63; 64],
            [0x64; 12],
            |sas, _host_proof| {
                let _ = sas_tx.send(sas.to_owned());
            },
        )
        .await
    });

    let client_sas = tokio::time::timeout(Duration::from_secs(3), sas_rx)
        .await
        .expect("sas timeout")
        .expect("sas recv");

    // Poll `mesh.pair.status` until `awaiting_owner_confirm`.
    let joined_status = loop {
        let st = fx
            .state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "mesh.pair.status",
                json!({ "session_id": slot_id }),
            )
            .await
            .expect("status");
        if st["state"] == json!("awaiting_owner_confirm") {
            break st;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(joined_status["browser_origin"], json!(new_origin));
    assert_eq!(joined_status["sas_code"], json!(client_sas));

    // Owner confirms explicitly with matching SAS & expected_origin.
    let confirmed = fx
        .state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.confirm",
            json!({
                "session_id": slot_id,
                "confirm": true,
                "sas_code": client_sas,
                "expected_origin": new_origin,
            }),
        )
        .await
        .expect("mesh.pair.confirm");
    assert_eq!(confirmed["confirmed"], json!(true));
    assert_eq!(confirmed["bound_origin"], json!(new_origin));

    let (bundle, sas_done) = browser_task
        .await
        .expect("browser task join")
        .expect("web pairing client succeeded");
    assert_eq!(sas_done, client_sas);
    assert_eq!(bundle.bound_origin.as_deref(), Some(new_origin));

    // 5. Newly paired browser connects over `Noise_IK` from `new_origin` -> succeeds!
    let new_cfg = NoiseIkClientConfig {
        client_static: browser_x.clone(),
        client_ed25519: browser_ed.clone(),
        client_cert: bundle.issued_cert.clone(),
        daemon_static_pub: fx.daemon_static_pub,
        root_ca_pubkey_hex: bundle.mesh_ca_public_key_hex.clone(),
        client_version: Some("hosted-web/1.0".to_owned()),
    };
    {
        let ws = fx.connect_raw(Some(new_origin), None).await.unwrap();
        let mut client = NoiseIkClient::connect(
            WsClientBinaryTransport::new(ws),
            &new_cfg,
            [0x65; 32],
            now_ms,
        )
        .await
        .expect("connect with newly minted cert from bound_origin");
        let resp = client.call_rpc("daemon.ping", json!({})).await.unwrap();
        assert_eq!(resp.result().unwrap()["ok"], json!(true));
        client.close().await;
    }

    // 6. Same cert attempting to reconnect from a WRONG Origin (`paired_origin` != `new_origin`)
    //    MUST fail closed at Packet #1 with zero bytes + 1008!
    {
        let wire = build_signed_flight1_wire(
            &browser_x,
            &browser_ed,
            &bundle.issued_cert,
            &fx.daemon_static_pub,
            [0x66; 32],
            now_ms,
        );
        let mut ws = fx.connect_raw(Some(&fx.paired_origin), None).await.unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
        assert_zero_bytes_policy_close(&mut ws, "wrong-bound-origin").await;
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn non_fatal_port_fallback_and_daemon_sock_boot_when_all_ports_busy() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home");

    // Occupy 3 real loopback ports to simulate all candidates busy.
    let busy1 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let p1 = busy1.local_addr().unwrap().port();
    let busy2 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let p2 = busy2.local_addr().unwrap().port();
    let busy3 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let p3 = busy3.local_addr().unwrap().port();

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_enable_iroh_inbound_supervisor(false)
        .with_enable_loopback_ws(false);
    let (state, _rx) = DaemonState::initialize(cfg).await.expect("init");
    let (tx, rx) = watch::channel(false);

    // Case A: p1 busy, p2 free (drop busy2 first) -> falls back and binds p2!
    drop(busy2);
    let handle = LoopbackWsHandle::bind_candidates(
        Arc::clone(&state),
        &[p1, p2, p3],
        false,
        Duration::from_secs(1),
        rx.clone(),
    )
    .await
    .expect("non-fatal bind")
    .expect("should bind p2");
    assert_eq!(handle.port(), p2);
    assert_eq!(state.loopback_ws_port(), Some(p2));
    let _ = tx.send(true);
    let _ = handle.into_task().await;

    // Case B: ALL 3 busy -> returns Ok(None) non-fatally!
    let busy2_again = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p2))
        .await
        .unwrap();
    let (_tx2, rx2) = watch::channel(false);
    let none_handle = LoopbackWsHandle::bind_candidates(
        Arc::clone(&state),
        &[p1, p2, p3],
        false,
        Duration::from_secs(1),
        rx2,
    )
    .await
    .expect("non-fatal fallback when all 3 busy");
    assert!(none_handle.is_none());

    // Case C: Full `DaemonServer::bind` with busy loopback port (`strict = false`) STILL boots
    // `daemon.sock` and serves local RPCs cleanly!
    let home2 = tmp.path().join("home2");
    let cfg2 = DaemonConfig::for_home_dir(&home2)
        .with_enable_iroh_inbound_supervisor(false)
        .with_enable_loopback_ws(true)
        .with_loopback_ws_port(Some(p1), false);
    let running = DaemonServer::bind(cfg2)
        .await
        .expect("DaemonServer must boot even if loopback WS port is busy")
        .spawn();
    assert_eq!(running.state().loopback_ws_port(), None);

    let client = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect daemon.sock");
    let ping = client.call("daemon.ping", json!({})).await.expect("ping");
    assert_eq!(ping["ok"], json!(true));

    running.shutdown().await.expect("shutdown");
    drop((busy1, busy2_again, busy3));
}

#[tokio::test]
async fn concurrent_spake2_attempts_enforces_single_in_flight_and_hard_3_host_hello_cap() {
    use epsilon_crypto::Spake2Joiner;

    let now_ms = 6_000_000;
    let fx = LoopbackFixture::new(now_ms).await;

    let started = fx
        .state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.start",
            json!({ "mode": "web" }),
        )
        .await
        .expect("start web pairing");
    let slot_id = started["slot_id"].as_str().unwrap().to_owned();

    // Helper generating a valid Ristretto255 Frame 1 for `slot_id` with a wrong PIN.
    let make_wrong_frame1 = |seed: u8| -> Vec<u8> {
        let (_joiner, p_b) =
            Spake2Joiner::start_with_entropy(&slot_id, "000000", [seed; 64]).unwrap();
        let hello = WebPairClientHello {
            slot_id: slot_id.clone(),
            p_b_b64: encode_base64(&p_b),
        };
        let mut frame = vec![WIRE_TAG_PAIR_SPAKE2];
        frame.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
        frame
    };

    // 1. Blast 6 concurrent Frame 1 connections simultaneously on the SAME `slot_id`!
    //    Use distinct origins so per-origin cap (4) does not interfere with concurrency test.
    let mut sockets = Vec::new();
    for i in 0..6u8 {
        let origin = format!("https://concurrent-{i}.example");
        let ws = fx.connect_raw(Some(&origin), None).await.unwrap();
        sockets.push(ws);
    }
    for (i, ws) in sockets.iter_mut().enumerate() {
        ws.send(Message::Binary(make_wrong_frame1(i as u8 + 1).into()))
            .await
            .unwrap();
    }

    // Collect responses across all 6 concurrent sockets:
    // EXACTLY 1 MUST receive `WebPairHostHello` (`Binary` starting with `0x02`), and ALL 5 rivals
    // MUST receive `CloseCode::Policy (1008)` with ZERO application bytes!
    let mut winners = Vec::new();
    let mut rejected = 0usize;
    for mut ws in sockets {
        let item = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("concurrent frame1 response timeout")
            .expect("ws open")
            .expect("ws ok");
        match item {
            Message::Binary(b) if b.first() == Some(&WIRE_TAG_PAIR_SPAKE2) => {
                winners.push(ws);
            }
            Message::Close(Some(cf)) if cf.code == CloseCode::Policy => {
                rejected += 1;
            }
            other => panic!("unexpected response on concurrent SPAKE2 attempt: {other:?}"),
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "strictly 1 concurrent SPAKE2 attempt may be in-flight at a time"
    );
    assert_eq!(rejected, 5, "all 5 concurrent rivals must be closed 1008");

    // Drop the 1st winner without sending Frame 3 (fails attempt #1, releases in-flight lock).
    let mut winner1 = winners.pop().unwrap();
    let _ = winner1.close(None).await;
    drop(winner1);

    // Wait briefly for the daemon's RAII WebAttemptGuard to release `attempt_in_flight`.
    loop {
        let st = fx
            .state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "mesh.pair.status",
                json!({ "session_id": slot_id }),
            )
            .await
            .unwrap();
        if st["failed_attempts"] == json!(1) {
            assert_eq!(st["remaining_attempts"], json!(2));
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 2. Attempts #2 and #3 each receive `WebPairHostHello` then fail/close; attempt #4 MUST be
    //    rejected with 0 bytes + 1008 (hard cap of 3 `WebPairHostHello` frames total)!
    let mut total_host_hellos = 1usize; // already emitted 1 above
    for attempt_idx in 2..=4u8 {
        let origin = format!("https://seq-{attempt_idx}.example");
        let mut ws = match fx.connect_raw(Some(&origin), None).await {
            Ok(s) => s,
            Err(WsError::Http(resp)) if resp.status() == http::StatusCode::FORBIDDEN => {
                // Once burned after attempt #3, no active web pairing exists -> fast-rejected 403!
                assert_eq!(attempt_idx, 4);
                break;
            }
            Err(other) => panic!("unexpected connect err on attempt {attempt_idx}: {other:?}"),
        };
        ws.send(Message::Binary(make_wrong_frame1(attempt_idx + 20).into()))
            .await
            .unwrap();
        if attempt_idx <= 3 {
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(
                matches!(msg, Message::Binary(b) if b.first() == Some(&WIRE_TAG_PAIR_SPAKE2)),
                "attempt {attempt_idx} expected WebPairHostHello"
            );
            total_host_hellos += 1;
            let _ = ws.close(None).await;
            drop(ws);
            // Wait for attempt guard to record failure before next sequential attempt.
            loop {
                let st = fx
                    .state
                    .authorize_and_dispatch_rpc(
                        &RpcCallerContext::LocalUnix,
                        "mesh.pair.status",
                        json!({ "session_id": slot_id }),
                    )
                    .await
                    .unwrap();
                if st["failed_attempts"].as_u64() == Some(u64::from(attempt_idx)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        } else {
            assert_zero_bytes_policy_close(&mut ws, "4th-attempt-after-burn").await;
        }
    }

    assert_eq!(
        total_host_hellos, 3,
        "at most 3 WebPairHostHello frames may EVER be emitted for one pairing slot"
    );
    let final_st = fx
        .state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.status",
            json!({ "session_id": slot_id }),
        )
        .await
        .unwrap();
    assert_eq!(final_st["state"], json!("burned"));
    assert_eq!(final_st["remaining_attempts"], json!(0));

    fx.shutdown().await;
}

#[tokio::test]
async fn slowloris_partial_http_headers_timeout_and_403_closes_tcp_without_keep_alive() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home");

    let cfg = DaemonConfig::for_home_dir(&home_dir)
        .with_enable_iroh_inbound_supervisor(false)
        .with_enable_loopback_ws(true)
        .with_loopback_ws_port(Some(0), true)
        .with_loopback_ws_handshake_timeout_ms(250);
    let (state, _rx) = DaemonState::initialize(cfg).await.expect("init");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = LoopbackWsHandle::bind_from_config(Arc::clone(&state), shutdown_rx)
        .await
        .unwrap()
        .unwrap();
    let port = handle.port();

    // 1. Slowloris partial HTTP headers (missing `\r\n\r\n`) MUST time out within handshake_timeout
    //    (250ms) and close TCP!
    {
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        tcp.write_all(format!("GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
            .await
            .expect("Slowloris connection MUST be closed promptly within handshake_timeout")
            .expect("tcp read");
        assert_eq!(n, 0, "Slowloris partial headers must close TCP with EOF");
    }

    // 2. Rejected 403 HTTP response MUST disable keep-alive and close TCP immediately!
    {
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.com\r\nConnection: keep-alive\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), tcp.read_to_end(&mut resp))
            .await
            .expect("403 response MUST close TCP immediately (keep_alive=false)")
            .expect("read_to_end");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 Forbidden, got: {resp_str}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = handle.into_task().await;
}
