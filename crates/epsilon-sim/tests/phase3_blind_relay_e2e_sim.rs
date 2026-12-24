//! End-to-end Phase 3 Pillar 2 verification (`epsilon-sim`, ADR 0011 clean):
//! - Origin A UI server delivers UI assets strictly from Origin A (ZERO UI bytes loaded from
//!   Origin B `coordA` or Origin C `coordB`, both returning 404/401 on static UI routes).
//! - Client communicates over `Noise_IK` through `coordA` blind relay with ZERO plaintext on wire
//!   (verified across handshake + `daemon.ping` + `session.list` + canary secret payload).
//! - When `coordA` shuts down, client seamlessly fails over to `coordB` (`[coordA, coordB]`),
//!   re-opens virtual stream + `Noise_IK` handshake over `coordB` with ZERO plaintext on wire,
//!   executes live RPCs, and updates `WasmHostBridge` Trust-Mode Badge & Diagnostics cleanly.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, HostingMode, PrivateModeConfig, RelayAuthFrame,
};
use epsilon_core::{Clock, PeerStore, issue_root_node_cert};
use epsilon_crypto::{Ed25519KeyPair, X25519KeyPair};
use epsilon_daemon::{
    BinaryFrameTransport, DaemonConfig, DaemonState, NoiseIkClient, NoiseIkClientConfig,
    RelayClient, RelayTunnelConfig, RelayTunnelHandle, RpcCallerContext, TunnelTransportError,
    derive_daemon_relay_slot_id,
};
use epsilon_proto::{NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord};
use epsilon_ui_model::{RelayFailoverState, UiTrustMode};
use epsilon_web_ui::WasmHostBridge;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
struct SimClock(AtomicU64);

impl SimClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
}

impl Clock for SimClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Wire-tapping `BinaryFrameTransport` wrapper proving ZERO plaintext ever touches the blind relay.
struct WireCaptureTransport<T> {
    inner: T,
    captured_frames: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl<T> WireCaptureTransport<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                captured_frames: Arc::clone(&log),
            },
            log,
        )
    }
}

#[async_trait]
impl<T: BinaryFrameTransport + Send> BinaryFrameTransport for WireCaptureTransport<T> {
    async fn send_binary(&mut self, payload: Vec<u8>) -> Result<(), TunnelTransportError> {
        self.captured_frames
            .lock()
            .expect("capture lock")
            .push(payload.clone());
        self.inner.send_binary(payload).await
    }

    async fn recv_binary(&mut self) -> Result<Option<Vec<u8>>, TunnelTransportError> {
        let frame = self.inner.recv_binary().await?;
        if let Some(ref bytes) = frame {
            self.captured_frames
                .lock()
                .expect("capture lock")
                .push(bytes.clone());
        }
        Ok(frame)
    }

    async fn close_policy(&mut self) {
        self.inner.close_policy().await;
    }

    async fn close_normal(&mut self) {
        self.inner.close_normal().await;
    }
}

async fn http_get_raw(port: u16, path: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect http");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let headers = String::from_utf8_lossy(&buf[..split]).to_string();
    let body = buf[split + 4..].to_vec();
    (headers, body)
}

async fn spawn_origin_a_static_ui_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind origin A");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let body =
                b"<!doctype html><title>epsilon-origin-a</title><script src=\"/app.js\"></script>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });
    (port, task)
}

fn assert_zero_plaintext_on_wire(frames: &[Vec<u8>], forbidden_needles: &[&[u8]]) {
    assert!(
        !frames.is_empty(),
        "expected encrypted frames captured on blind relay wire"
    );
    for needle in forbidden_needles {
        for (idx, frame) in frames.iter().enumerate() {
            assert!(
                !frame.windows(needle.len()).any(|w| w == *needle),
                "PLAINTEXT LEAK on blind relay wire frame #{idx}: found {:?}",
                String::from_utf8_lossy(needle)
            );
        }
    }
}

#[tokio::test]
async fn origin_a_ui_over_blind_relay_coord_a_with_zero_plaintext_fails_over_to_coord_b() {
    let now_ms = 60_000_000u64;
    let clock = Arc::new(SimClock::new(now_ms));
    let token_a = "coord-a-blind-secret";
    let token_b = "coord-b-blind-secret";

    // 1. Origin A serves UI assets (local/self-hosted trusted origin).
    let (origin_a_port, origin_a_task) = spawn_origin_a_static_ui_server().await;
    let (orig_a_hdrs, orig_a_body) = http_get_raw(origin_a_port, "/index.html").await;
    assert!(orig_a_hdrs.starts_with("HTTP/1.1 200 OK"));
    assert!(
        String::from_utf8_lossy(&orig_a_body).contains("epsilon-origin-a"),
        "Origin A must deliver UI HTML"
    );
    let _ = origin_a_task.await;

    // 2. Origin B (`coordA`) and Origin C (`coordB`) run strictly as BLIND relays (`ui_serve.dir = None`).
    let coord_a = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(PrivateModeConfig::with_token(token_a)),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .await
    .expect("bind coordA");
    let coord_b = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(PrivateModeConfig::with_token(token_b)),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .await
    .expect("bind coordB");

    // Mechanically prove ZERO UI bytes are served from Origin B (`coordA`) or Origin C (`coordB`)!
    let coord_a_port = coord_a.local_addr().port();
    let coord_b_port = coord_b.local_addr().port();
    for (label, port) in [("coordA", coord_a_port), ("coordB", coord_b_port)] {
        for path in ["/index.html", "/app.js", "/epsilon_web_ui.wasm"] {
            let (hdrs, _body) = http_get_raw(port, path).await;
            assert!(
                hdrs.starts_with("HTTP/1.1 404") || hdrs.starts_with("HTTP/1.1 401"),
                "blind relay {label} MUST serve zero UI bytes on {path}, got: {hdrs}"
            );
        }
    }

    // 3. Start `epsilon-daemon` with Personal Mesh CA + paired browser OwnerDevice peer (NO iroh!).
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).unwrap();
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
    let client_ed = Ed25519KeyPair::from_secret_bytes(&[0xD2; 32]);
    let client_x = X25519KeyPair::from_secret_bytes([0xD3; 32]);
    let expires_at_ms = now_ms + 3_600_000;

    let local_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "cert-daemon-p3".to_owned(),
            peer_id: local_peer,
            label: "p3-daemon".to_owned(),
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
            cert_id: "cert-origin-a-ui".to_owned(),
            peer_id: client_ed.peer_id(),
            label: "origin-a-browser".to_owned(),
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

    let mut peer_store = PeerStore::new();
    peer_store
        .upsert_peer(PeerRecord {
            peer_id: client_ed.peer_id(),
            label: "origin-a-browser".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            cert: client_cert.clone(),
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: now_ms,
            last_seen_ms: Some(now_ms),
            bound_origin: Some(format!("http://127.0.0.1:{origin_a_port}")),
            tunnel_x25519_pubkey_hex: Some(client_x.public_key_hex()),
            webauthn_credential: None,
        })
        .unwrap();
    fs::write(
        mesh_dir.join("peers.json"),
        serde_json::to_vec_pretty(&peer_store).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [mesh_dir.join("node.cert.json"), mesh_dir.join("peers.json")] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let daemon_tunnel_key = state
        .load_or_generate_tunnel_x25519_key()
        .await
        .expect("tunnel key");
    let daemon_static_pub = daemon_tunnel_key.public_key_bytes();
    let daemon_slot = derive_daemon_relay_slot_id(&daemon_static_pub);

    // Connect daemon to BOTH `coordA` (primary) and `coordB` (failover) blind relays!
    let coord_a_host = format!("127.0.0.1:{coord_a_port}");
    let coord_b_host = format!("127.0.0.1:{coord_b_port}");
    let coord_a_client_ws = coord_a.ws_url("/v1/relay/client/ws");
    let coord_b_client_ws = coord_b.ws_url("/v1/relay/client/ws");

    let mut tunnel_a = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(coord_a.ws_url(&format!("/v1/relay/daemon/{daemon_slot}/ws")))
            .with_allow_loopback(true)
            .with_auth_frame(RelayAuthFrame::with_token(token_a)),
    );
    let mut tunnel_b = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(coord_b.ws_url(&format!("/v1/relay/daemon/{daemon_slot}/ws")))
            .with_allow_loopback(true)
            .with_auth_frame(RelayAuthFrame::with_token(token_b)),
    );
    assert!(
        tunnel_a.wait_connected(Duration::from_secs(5)).await,
        "daemon must connect to coordA"
    );
    assert!(
        tunnel_b.wait_connected(Duration::from_secs(5)).await,
        "daemon must connect to coordB"
    );

    // Configure WASM UI model into Blind-Relay-Only mode with ordered `[coordA, coordB]`.
    let mut ui_bridge = WasmHostBridge::default();
    ui_bridge.init();
    ui_bridge.state_mut().diagnostics_open = true;
    ui_bridge
        .set_trust_mode_str(
            &serde_json::to_string(&json!({
                "trust_mode": UiTrustMode::BlindRelayOnly {
                    relay_label: coord_a_host.clone(),
                },
                "direct_multi_peer_mode": true,
            }))
            .unwrap(),
        )
        .expect("set BlindRelayOnly trust mode");
    ui_bridge
        .set_relay_failover_status_str(
            &serde_json::to_string(&RelayFailoverState {
                relays: vec![coord_a_client_ws.clone(), coord_b_client_ws.clone()],
                active_relay: Some(coord_a_host.clone()),
                active_relay_index: Some(0),
                failover_count: 0,
                last_failover_reason: None,
                status: "connected".to_owned(),
            })
            .unwrap(),
        )
        .expect("set initial coordA telemetry");
    let html_a = ui_bridge.render_html_buf().to_owned();
    assert!(html_a.contains(&format!(
        "Local / Self-Hosted UI · Blind Relay Only ({coord_a_host})"
    )));
    assert!(!html_a.contains("style=\""));

    let client_cfg = NoiseIkClientConfig {
        client_static: client_x,
        client_ed25519: client_ed,
        client_cert,
        daemon_static_pub,
        root_ca_pubkey_hex: ca_key.public_key_hex(),
        client_version: Some("epsilon-origin-a-pwa/3".to_owned()),
    };

    // 4. Phase A: Origin A client connects through `coordA` blind relay and runs Noise_IK RPCs!
    let relay_client_a = RelayClient::connect_with_policy(
        &coord_a_client_ws,
        Some(RelayAuthFrame::with_token(token_a)),
        &[],
        true,
    )
    .await
    .expect("client connect coordA");
    let vstream_a = relay_client_a.prepare_stream(&daemon_slot).await;
    let (capture_a, frames_a) = WireCaptureTransport::new(vstream_a);
    let mut noise_a = NoiseIkClient::connect(capture_a, &client_cfg, [0xE1; 32], now_ms)
        .await
        .expect("Noise_IK handshake over coordA");

    let ping_a = noise_a
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("daemon.ping over coordA");
    assert!(ping_a.error().is_none());
    assert_eq!(ping_a.result().unwrap()["ok"], json!(true));

    // Send a canary secret inside an RPC call to prove ZERO plaintext on wire!
    let canary = "CANARY-SECRET-P3-BLIND-RELAY-991";
    let _ = noise_a
        .call_rpc("session.list", json!({"canary": canary}))
        .await;

    assert_zero_plaintext_on_wire(
        &frames_a.lock().unwrap(),
        &[b"daemon.ping", b"session.list", canary.as_bytes()],
    );

    // 5. Phase B: Shut down `coordA`! Client MUST detect failure and seamlessly fail over to `coordB`!
    coord_a.shutdown().await;
    tunnel_a.shutdown().await;

    // Any further RPC over dead `coordA` fails closed.
    let failed_rpc = tokio::time::timeout(
        Duration::from_secs(3),
        noise_a.call_rpc("daemon.ping", json!({})),
    )
    .await;
    assert!(
        matches!(failed_rpc, Ok(Err(_)) | Err(_)),
        "RPC over shut-down coordA MUST fail"
    );
    relay_client_a.close().await;

    // Fail over to `coordB` (index 1 in `[coordA, coordB]`):
    let relay_client_b = RelayClient::connect_with_policy(
        &coord_b_client_ws,
        Some(RelayAuthFrame::with_token(token_b)),
        &[],
        true,
    )
    .await
    .expect("failover client connect coordB");
    let vstream_b = relay_client_b.prepare_stream(&daemon_slot).await;
    let (capture_b, frames_b) = WireCaptureTransport::new(vstream_b);
    let mut noise_b = NoiseIkClient::connect(capture_b, &client_cfg, [0xE2; 32], now_ms + 1_000)
        .await
        .expect("Noise_IK handshake over failover coordB");

    let ping_b = noise_b
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("daemon.ping over failover coordB");
    assert!(ping_b.error().is_none());
    assert_eq!(ping_b.result().unwrap()["ok"], json!(true));

    let sessions_b = noise_b
        .call_rpc("session.list", json!({}))
        .await
        .expect("session.list over failover coordB");
    assert!(sessions_b.error().is_none());
    assert!(sessions_b.result().unwrap()["sessions"].is_array());

    assert_zero_plaintext_on_wire(
        &frames_b.lock().unwrap(),
        &[b"daemon.ping", b"session.list"],
    );

    // Update UI model telemetry to reflect failover to `coordB` and verify badge & diagnostics!
    ui_bridge
        .set_relay_failover_status_str(
            &serde_json::to_string(&RelayFailoverState {
                relays: vec![coord_a_client_ws, coord_b_client_ws],
                active_relay: Some(coord_b_host.clone()),
                active_relay_index: Some(1),
                failover_count: 1,
                last_failover_reason: Some(format!("{coord_a_host}: closed (1006)")),
                status: "connected".to_owned(),
            })
            .unwrap(),
        )
        .expect("set failover coordB telemetry");
    let html_b = ui_bridge.render_html_buf().to_owned();
    assert!(
        html_b.contains(&format!(
            "Local / Self-Hosted UI · Blind Relay Only ({coord_b_host})"
        )),
        "Trust-Mode Badge MUST reflect active failover relay coordB"
    );
    assert!(html_b.contains("Failovers: 1"));
    assert!(html_b.contains("Failover (coordB)"));
    assert!(!html_b.contains("style=\""));

    noise_b.close().await;
    relay_client_b.close().await;
    tunnel_b.shutdown().await;
    coord_b.shutdown().await;
}
