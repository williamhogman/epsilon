//! End-to-end integration tests for:
//! `NoiseIkClient` <-> `RelayClient` <-> `epsilon-coord` Blind WSS Relay (`HostingMode::Private`)
//! <-> `epsilon-daemon` `RelayTunnelHandle` (`Connector::Rustls`) <-> `serve_noise_ik_tunnel`
//! <-> `serve_stream_with_caller` (`daemon.ping`, `session.list`, Control ping/pong, rekey).

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, HostingMode, PrivateModeConfig, RelayAuthFrame,
};
use epsilon_core::{Clock, PeerStore, issue_root_node_cert};
use epsilon_crypto::{Ed25519KeyPair, X25519KeyPair};
use epsilon_daemon::{
    DaemonConfig, DaemonState, NoiseIkClient, NoiseIkClientConfig, RelayClient, RelayTunnelConfig,
    RelayTunnelHandle, RpcCallerContext, build_rustls_client_config, derive_daemon_relay_slot_id,
};
use epsilon_proto::{NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord};
use serde_json::json;
use tempfile::TempDir;

#[derive(Debug)]
struct SharedClock(AtomicU64);

impl SharedClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
}

impl Clock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn connector_rustls_tls_config_with_webpki_roots_initializes_cleanly() {
    let tls_cfg = build_rustls_client_config().expect("rustls ClientConfig must initialize");
    let _connector = tokio_tungstenite::Connector::Rustls(tls_cfg);
}

#[tokio::test]
async fn end_to_end_private_blind_relay_noise_ik_tunnel_executes_real_rpcs_and_rekey() {
    let now_ms = 50_000_000u64;
    let clock = Arc::new(SharedClock::new(now_ms));
    let relay_token = "private-relay-bearer-secret";

    // 1. Start `epsilon-coord` in Private mode requiring first-frame auth.
    let coord_cfg = CoordServerConfig {
        hosting_mode: HostingMode::Private(PrivateModeConfig::with_token(relay_token)),
        ..CoordServerConfig::default()
    };
    let coord = CoordServerHandle::bind(coord_cfg, Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("bind coord");

    // 2. Initialize `epsilon-daemon` with Personal Mesh Root CA + enrolled OwnerDevice peer (NO iroh!).
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home_dir");
    let dcfg = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_enable_iroh_inbound_supervisor(false);
    let (state, _rx) = DaemonState::initialize(dcfg).await.expect("init daemon");

    let bus_id = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
        .await
        .expect("mesh.bus.id");
    let local_peer = PeerId::from(bus_id["peer_id"].as_str().unwrap().to_owned());

    let ca_key = Ed25519KeyPair::from_secret_bytes(&[0xA1; 32]);
    let client_ed = Ed25519KeyPair::from_secret_bytes(&[0xA2; 32]);
    let client_x = X25519KeyPair::from_secret_bytes([0xA3; 32]);
    let expires_at_ms = now_ms + 3_600_000;

    let local_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-local-relay".to_owned(),
            peer_id: local_peer,
            label: "relay-daemon".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 5_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();
    let client_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-client-relay".to_owned(),
            peer_id: client_ed.peer_id(),
            label: "hosted-web-client".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 5_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();

    let mesh_dir = home_dir.join("mesh");
    fs::create_dir_all(&mesh_dir).unwrap();
    fs::write(mesh_dir.join("ca.pub"), ca_key.public_key_hex()).unwrap();
    fs::write(
        mesh_dir.join("node.cert.json"),
        serde_json::to_vec_pretty(&local_cert).unwrap(),
    )
    .unwrap();
    let mut store = PeerStore::new();
    store
        .upsert_peer(PeerRecord {
            peer_id: client_ed.peer_id(),
            label: "hosted-web-client".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            cert: client_cert.clone(),
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: now_ms,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: Some(client_x.public_key_hex()),
            webauthn_credential: None,
        })
        .unwrap();
    fs::write(
        mesh_dir.join("peers.json"),
        serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [mesh_dir.join("node.cert.json"), mesh_dir.join("peers.json")] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let tunnel_key = state
        .load_or_generate_tunnel_x25519_key()
        .await
        .expect("tunnel key");
    let daemon_static_pub = tunnel_key.public_key_bytes();
    let slot_id = derive_daemon_relay_slot_id(&daemon_static_pub);

    // Verify `mesh.status` surfaces both `tunnel_x25519_pubkey_hex` and `relay_slot_id`!
    let status_res = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.status", json!({}))
        .await
        .expect("mesh.status");
    assert_eq!(
        status_res["tunnel_x25519_pubkey_hex"].as_str(),
        Some(tunnel_key.public_key_hex().as_str())
    );
    assert_eq!(status_res["relay_slot_id"].as_str(), Some(slot_id.as_str()));

    // 3. Start outbound daemon `RelayTunnelHandle` using first-frame Private-mode auth.
    let daemon_ws_url = coord.ws_url(&format!("/v1/relay/daemon/{slot_id}/ws"));
    let mut tunnel_handle = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(daemon_ws_url)
            .with_allow_loopback(true)
            .with_auth_frame(RelayAuthFrame::with_token(relay_token)),
    );
    assert!(
        tunnel_handle.wait_connected(Duration::from_secs(3)).await,
        "daemon relay tunnel must connect"
    );

    // 4. Connect `RelayClient` -> `NoiseIkClient` over blind relay and execute real RPCs!
    let client_ws_url = coord.ws_url("/v1/relay/client/ws");
    let relay_client = RelayClient::connect_with_policy(
        &client_ws_url,
        Some(RelayAuthFrame::with_token(relay_token)),
        &[],
        true,
    )
    .await
    .expect("relay client connect");

    let vstream = relay_client.prepare_stream(&slot_id).await;
    let client_cfg = NoiseIkClientConfig {
        client_static: client_x,
        client_ed25519: client_ed,
        client_cert,
        daemon_static_pub,
        root_ca_pubkey_hex: ca_key.public_key_hex(),
        client_version: Some("relay-e2e-test/1.0".to_owned()),
    };
    let mut noise_client = NoiseIkClient::connect(vstream, &client_cfg, [0xB1; 32], now_ms)
        .await
        .expect("Noise_IK over blind relay must succeed");

    // Execute `daemon.ping` over encrypted `NoiseLane::RpcNdjson`.
    let ping = noise_client
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("daemon.ping over relay");
    assert!(ping.error().is_none(), "ping err: {:?}", ping.error());
    assert_eq!(ping.result().unwrap()["ok"], json!(true));

    // Execute `session.list` over encrypted `NoiseLane::RpcNdjson`.
    let list = noise_client
        .call_rpc("session.list", json!({}))
        .await
        .expect("session.list over relay");
    assert!(
        list.error().is_none(),
        "session.list err: {:?}",
        list.error()
    );
    assert!(list.result().unwrap()["sessions"].is_array());

    // Exercise `NoiseLane::Control` Ping/Pong + symmetric `rekey_send` + post-rekey RPC!
    let pong = noise_client
        .ping(b"relay-keepalive")
        .await
        .expect("ping/pong");
    assert_eq!(pong, b"relay-keepalive");

    noise_client.rekey_send().await.expect("symmetric rekey");
    let ping_after_rekey = noise_client
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("post-rekey daemon.ping");
    assert!(ping_after_rekey.error().is_none());
    assert_eq!(ping_after_rekey.result().unwrap()["ok"], json!(true));

    noise_client.close().await;
    relay_client.close().await;
    tunnel_handle.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test]
async fn stalled_relay_client_withholding_credit_still_terminates_immediately_on_mesh_revoke_and_close()
 {
    use epsilon_coord::{RelayFrame, RelayOp, RelayStreamLimits};
    use epsilon_crypto::{
        NoiseFlight1Payload, NoiseIkInitiator, NoiseLane, NoiseMuxFrame, WIRE_TAG_NOISE_IK,
    };
    use epsilon_proto::{RpcId, RpcRequest};
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let now_ms = 60_000_000u64;
    let clock = Arc::new(SharedClock::new(now_ms));
    let relay_token = "credit-starve-secret";

    // Configure a tiny 2-credit window so sending >2 responses stalls `outbound_credits` unless
    // client sends `RelayOp::Credit`.
    let coord_cfg = CoordServerConfig {
        hosting_mode: HostingMode::Private(PrivateModeConfig::with_token(relay_token)),
        relay_limits: RelayStreamLimits {
            initial_stream_credits: 2,
            max_stream_credits: 4,
            ..RelayStreamLimits::default()
        },
        ..CoordServerConfig::default()
    };
    let coord = CoordServerHandle::bind(coord_cfg, Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("bind coord");

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home");
    let dcfg = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_enable_iroh_inbound_supervisor(false);
    let (state, _rx) = DaemonState::initialize(dcfg).await.expect("init daemon");

    let bus_id = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
        .await
        .unwrap();
    let local_peer = PeerId::from(bus_id["peer_id"].as_str().unwrap().to_owned());

    let ca_key = Ed25519KeyPair::from_secret_bytes(&[0xE1; 32]);
    let peer1_ed = Ed25519KeyPair::from_secret_bytes(&[0xE2; 32]);
    let peer1_x = X25519KeyPair::from_secret_bytes([0xE3; 32]);
    let peer2_ed = Ed25519KeyPair::from_secret_bytes(&[0xE4; 32]);
    let peer2_x = X25519KeyPair::from_secret_bytes([0xE5; 32]);
    let expires_at_ms = now_ms + 3_600_000;

    let local_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-local-cs".to_owned(),
            peer_id: local_peer,
            label: "daemon-cs".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 1_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();
    let peer1_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-peer1-cs".to_owned(),
            peer_id: peer1_ed.peer_id(),
            label: "peer1-cs".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 1_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();
    let peer2_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-peer2-cs".to_owned(),
            peer_id: peer2_ed.peer_id(),
            label: "peer2-cs".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 1_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();

    let mesh_dir = home_dir.join("mesh");
    fs::create_dir_all(&mesh_dir).unwrap();
    fs::write(mesh_dir.join("ca.pub"), ca_key.public_key_hex()).unwrap();
    fs::write(
        mesh_dir.join("node.cert.json"),
        serde_json::to_vec_pretty(&local_cert).unwrap(),
    )
    .unwrap();
    let mut store = PeerStore::new();
    for (ed, x, cert, label) in [
        (&peer1_ed, &peer1_x, peer1_cert.clone(), "peer1-cs"),
        (&peer2_ed, &peer2_x, peer2_cert.clone(), "peer2-cs"),
    ] {
        store
            .upsert_peer(PeerRecord {
                peer_id: ed.peer_id(),
                label: label.to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert,
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: None,
                bound_origin: None,
                tunnel_x25519_pubkey_hex: Some(x.public_key_hex()),
                webauthn_credential: None,
            })
            .unwrap();
    }
    fs::write(
        mesh_dir.join("peers.json"),
        serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [mesh_dir.join("node.cert.json"), mesh_dir.join("peers.json")] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let tunnel_key = state.load_or_generate_tunnel_x25519_key().await.unwrap();
    let daemon_static_pub = tunnel_key.public_key_bytes();
    let slot_id = derive_daemon_relay_slot_id(&daemon_static_pub);

    let mut tunnel_cfg =
        RelayTunnelConfig::new(coord.ws_url(&format!("/v1/relay/daemon/{slot_id}/ws")))
            .with_allow_loopback(true)
            .with_auth_frame(RelayAuthFrame::with_token(relay_token));
    tunnel_cfg.initial_stream_credits = 2;
    tunnel_cfg.max_stream_credits = 4;
    let mut tunnel_handle = RelayTunnelHandle::spawn(Arc::clone(&state), tunnel_cfg);
    assert!(tunnel_handle.wait_connected(Duration::from_secs(3)).await);

    // Connect raw client WS that NEVER sends `RelayOp::Credit`!
    let (mut raw_ws, _) = tokio_tungstenite::connect_async(coord.ws_url("/v1/relay/client/ws"))
        .await
        .expect("raw client ws");
    raw_ws
        .send(Message::Binary(
            RelayFrame::auth(&RelayAuthFrame::with_token(relay_token))
                .unwrap()
                .encode(64 * 1024)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

    #[allow(clippy::too_many_arguments)]
    async fn open_and_stall_stream(
        raw_ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        stream_id: u32,
        daemon_static_pub: [u8; 32],
        now_ms: u64,
        ed: Ed25519KeyPair,
        x: X25519KeyPair,
        cert: epsilon_proto::SignedNodeCert,
        eph_seed: [u8; 32],
        slot_id: &str,
    ) {
        let mut init = NoiseIkInitiator::new(x, daemon_static_pub, &[]);
        let (f1_raw, _) = init
            .write_message_1_with(eph_seed, |h1| {
                let p1 =
                    NoiseFlight1Payload::sign(cert, &ed, h1, &daemon_static_pub, now_ms, 1, None);
                Ok(serde_json::to_vec(&p1).unwrap())
            })
            .unwrap();
        let mut f1_wire = vec![WIRE_TAG_NOISE_IK];
        f1_wire.extend_from_slice(&f1_raw);
        raw_ws
            .send(Message::Binary(
                RelayFrame::open_client(stream_id, slot_id, &f1_wire)
                    .unwrap()
                    .encode(64 * 1024)
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();

        // Receive Flight 2 (consumes daemon's credit #1 of 2).
        let f2_frame = loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), raw_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Binary(b) = msg {
                let rf = RelayFrame::decode(&b, 64 * 1024).unwrap();
                if rf.stream_id == stream_id && rf.op == RelayOp::Data {
                    break rf;
                }
            }
        };
        let (_p2, _h2, mut noise) = init.read_message_2(&f2_frame.payload[1..]).unwrap();

        // Send 2 RPC pings (using client's 2 initial credits, NEVER granting Credit back to daemon!):
        // Response #1 uses daemon's 2nd and LAST credit; Response #2 stalls daemon on `outbound_credits`!
        for rpc_id in 1..=2u64 {
            let mut line = serde_json::to_vec(&RpcRequest::new(
                RpcId::Number(rpc_id),
                "daemon.ping",
                json!({}),
            ))
            .unwrap();
            line.push(b'\n');
            let pt = NoiseMuxFrame::new(NoiseLane::RpcNdjson, line)
                .encode()
                .unwrap();
            let ct = noise.encrypt_frame(&pt).unwrap();
            raw_ws
                .send(Message::Binary(
                    RelayFrame::data(stream_id, ct)
                        .encode(64 * 1024)
                        .unwrap()
                        .into(),
                ))
                .await
                .unwrap();
        }
        // Receive Response #1 so we know daemon processed request #1 and is now stalled on #2!
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(2), raw_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Binary(b) = msg {
                let rf = RelayFrame::decode(&b, 64 * 1024).unwrap();
                if rf.stream_id == stream_id && rf.op == RelayOp::Data {
                    break;
                }
            }
        }
    }

    // Case A: Stream 1 (peer1) stalled on credit exhaustion -> `mesh.revoke` MUST STILL terminate
    // it immediately and emit `RelayOp::Close`!
    open_and_stall_stream(
        &mut raw_ws,
        1,
        daemon_static_pub,
        now_ms,
        peer1_ed.clone(),
        peer1_x.clone(),
        peer1_cert.clone(),
        [0xF1; 32],
        &slot_id,
    )
    .await;

    state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.revoke",
            json!({ "peer_id": peer1_ed.peer_id() }),
        )
        .await
        .expect("mesh.revoke peer1");

    let mut saw_close_stream1 = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Some(Ok(Message::Binary(b)))) = tokio::time::timeout(rem, raw_ws.next()).await
        else {
            break;
        };
        let rf = RelayFrame::decode(&b, 64 * 1024).unwrap();
        if rf.stream_id == 1 && rf.op == RelayOp::Close {
            saw_close_stream1 = true;
            break;
        }
    }
    assert!(
        saw_close_stream1,
        "credit-starved daemon stream MUST terminate immediately and emit Close on mesh.revoke"
    );

    // Case B: Stream 2 (peer2) stalled on credit exhaustion -> client sends `RelayOp::Close`,
    // daemon MUST close `outbound_credits` and free the stream task cleanly!
    open_and_stall_stream(
        &mut raw_ws,
        2,
        daemon_static_pub,
        now_ms,
        peer2_ed.clone(),
        peer2_x.clone(),
        peer2_cert.clone(),
        [0xF2; 32],
        &slot_id,
    )
    .await;

    raw_ws
        .send(Message::Binary(
            RelayFrame::close(2).encode(64 * 1024).unwrap().into(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(coord.active_relay_streams(), 0);

    // Verify a healthy `RelayClient` can still connect and run `daemon.ping` cleanly afterwards!
    let relay_client = RelayClient::connect_with_policy(
        &coord.ws_url("/v1/relay/client/ws"),
        Some(RelayAuthFrame::with_token(relay_token)),
        &[],
        true,
    )
    .await
    .unwrap();
    let vstream = relay_client.prepare_stream(&slot_id).await;
    let cfg2 = NoiseIkClientConfig {
        client_static: peer2_x,
        client_ed25519: peer2_ed,
        client_cert: peer2_cert,
        daemon_static_pub,
        root_ca_pubkey_hex: ca_key.public_key_hex(),
        client_version: None,
    };
    let mut nc = NoiseIkClient::connect(vstream, &cfg2, [0xF3; 32], now_ms)
        .await
        .expect("fresh stream after stalled teardown");
    let ping = nc.call_rpc("daemon.ping", json!({})).await.unwrap();
    assert_eq!(ping.result().unwrap()["ok"], json!(true));

    nc.close().await;
    relay_client.close().await;
    drop(raw_ws);
    tunnel_handle.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test]
async fn daemon_graceful_goodbye_and_noise_control_draining_end_to_end() {
    use epsilon_coord::{RelayGoodbyeReason, RelaySlotState};
    use epsilon_daemon::noise_tunnel::NoiseControlOp;

    // 1. Unit check on NoiseControlOp::Draining codec.
    let encoded = NoiseControlOp::encode_draining(2, 1500);
    assert_eq!(encoded[0], NoiseControlOp::Draining as u8);
    assert_eq!(
        NoiseControlOp::from_u8(0x05),
        Some(NoiseControlOp::Draining)
    );
    assert_eq!(
        NoiseControlOp::parse_draining_body(&encoded[1..]),
        Some((2, 1500))
    );
    assert_eq!(NoiseControlOp::parse_draining_body(&[1, 2, 3]), None);

    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(SharedClock::new(now_ms));
    let relay_token = "goodbye-draining-token";
    let coord = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(PrivateModeConfig::with_token(relay_token)),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .await
    .expect("bind coord");

    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("home_dir");
    let dcfg = DaemonConfig::for_home_dir(&home_dir)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .with_enable_iroh_inbound_supervisor(false);
    let (state, _rx) = DaemonState::initialize(dcfg).await.expect("init daemon");

    let bus_id = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
        .await
        .expect("mesh.bus.id");
    let local_peer = PeerId::from(bus_id["peer_id"].as_str().unwrap().to_owned());

    let ca_key = Ed25519KeyPair::from_secret_bytes(&[0xD1; 32]);
    let peer_ed = Ed25519KeyPair::from_secret_bytes(&[0xB1; 32]);
    let peer_x = X25519KeyPair::from_secret_bytes([0xB2; 32]);
    let expires_at_ms = now_ms + 3_600_000;

    let local_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-local-goodbye".to_owned(),
            peer_id: local_peer,
            label: "goodbye-daemon".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 5_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();
    let peer_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-peer-goodbye".to_owned(),
            peer_id: peer_ed.peer_id(),
            label: "goodbye-client".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            allowed_projects: Vec::new(),
            issued_at_ms: now_ms - 5_000,
            expires_at_ms,
            can_enroll_ephemeral: false,
            issuer_cert_id: None,
            delegation_depth: 0,
        },
        &ca_key,
    )
    .unwrap();

    let mesh_dir = home_dir.join("mesh");
    fs::create_dir_all(&mesh_dir).unwrap();
    fs::write(mesh_dir.join("ca.pub"), ca_key.public_key_hex()).unwrap();
    fs::write(
        mesh_dir.join("node.cert.json"),
        serde_json::to_vec_pretty(&local_cert).unwrap(),
    )
    .unwrap();
    let mut store = PeerStore::new();
    store
        .upsert_peer(PeerRecord {
            peer_id: peer_ed.peer_id(),
            label: "goodbye-client".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            cert: peer_cert.clone(),
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: now_ms,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: Some(peer_x.public_key_hex()),
            webauthn_credential: None,
        })
        .unwrap();
    fs::write(
        mesh_dir.join("peers.json"),
        serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [mesh_dir.join("node.cert.json"), mesh_dir.join("peers.json")] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let tunnel_key = state
        .load_or_generate_tunnel_x25519_key()
        .await
        .expect("tunnel key");
    let daemon_static_pub = tunnel_key.public_key_bytes();
    let slot_id = derive_daemon_relay_slot_id(&daemon_static_pub);

    // Connect RelayClient watcher BEFORE daemon comes online.
    let relay_client = RelayClient::connect_with_policy(
        &coord.ws_url("/v1/relay/client/ws"),
        Some(RelayAuthFrame::with_token(relay_token)),
        &[],
        true,
    )
    .await
    .expect("relay client");
    let mut status_rx = relay_client.subscribe_slot_status();
    relay_client.watch_slots(&[&slot_id]).await.expect("watch");

    let (s0, st0, _) = tokio::time::timeout(Duration::from_secs(2), status_rx.recv())
        .await
        .expect("init timeout")
        .expect("init status");
    assert_eq!(s0, slot_id);
    assert_eq!(st0, RelaySlotState::Offline);

    // Start daemon tunnel -> watcher immediately observes Online!
    let mut tunnel_handle = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(coord.ws_url(&format!("/v1/relay/daemon/{slot_id}/ws")))
            .with_auth_frame(RelayAuthFrame::with_token(relay_token))
            .with_allow_loopback(true),
    );
    assert!(tunnel_handle.wait_connected(Duration::from_secs(3)).await);

    let (s1, st1, _) = tokio::time::timeout(Duration::from_secs(2), status_rx.recv())
        .await
        .expect("online timeout")
        .expect("online status");
    assert_eq!(s1, slot_id);
    assert_eq!(st1, RelaySlotState::Online);

    // Open Noise_IK tunnel, send Control::Draining, and verify RPC still works cleanly!
    let vstream = relay_client.prepare_stream(&slot_id).await;
    let cfg = NoiseIkClientConfig {
        client_static: peer_x,
        client_ed25519: peer_ed,
        client_cert: peer_cert,
        daemon_static_pub,
        root_ca_pubkey_hex: ca_key.public_key_hex(),
        client_version: None,
    };
    let mut nc = NoiseIkClient::connect(vstream, &cfg, [0xB3; 32], now_ms)
        .await
        .expect("noise connect");
    nc.send_draining(1, 2500).await.expect("send draining");
    let ping = nc
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("ping after draining");
    assert_eq!(ping.result().unwrap()["ok"], json!(true));
    nc.close().await;

    // Shut down daemon with `RelayGoodbyeReason::Sleeping` -> watcher receives `GracefulSleep`!
    tunnel_handle
        .shutdown_with_reason(RelayGoodbyeReason::Sleeping)
        .await;
    let (s2, st2, _) = tokio::time::timeout(Duration::from_secs(2), status_rx.recv())
        .await
        .expect("sleep timeout")
        .expect("sleep status");
    assert_eq!(s2, slot_id);
    assert_eq!(st2, RelaySlotState::GracefulSleep);

    relay_client.close().await;
    coord.shutdown().await;
}
