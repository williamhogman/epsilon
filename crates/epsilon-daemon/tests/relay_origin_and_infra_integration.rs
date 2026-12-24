//! Security & integration tests for:
//! 1. Origin-bound `derive_daemon_relay_claim_token` + cross-origin slot-hijack prevention
//! 2. Durable `<home>/mesh/infra.json` + `mesh.relay.{get,set,clear}` + live `RelayTunnelHandle`
//!    startup/hot-reload/shutdown + `LocalOnly` enforcement
//! 3. `mesh.pair.start` universal stock-camera `https://<pwa>/#pair=<base64url>` URLs vs fallback

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, HostingMode, ManualClock, OpenModeConfig, RelayAuthFrame,
    RelayFrame,
};
use epsilon_crypto::X25519KeyPair;
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, RelayTunnelConfig, RelayTunnelHandle,
    RpcCallerContext, VerifiedMeshPeer, canonicalize_relay_claim_origin, connect_ws_with_rustls,
    connect_ws_with_rustls_with_policy, connect_ws_with_rustls_with_policy_and_timeout,
    derive_daemon_relay_claim_token, derive_daemon_relay_slot_id, load_mesh_infra_config,
    mesh_infra_path,
};
use epsilon_proto::{NodeTrustTier, PeerId};
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message;

fn deterministic_x25519(seed: u8) -> X25519KeyPair {
    X25519KeyPair::from_secret_bytes([seed; 32])
}

#[test]
fn relay_claim_origin_canonicalization_and_domain_separation() {
    let key = deterministic_x25519(0x42);
    let slot_id = derive_daemon_relay_slot_id(&key.public_key_bytes());

    // Equivalent URLs normalize to the exact same origin and produce identical claim tokens.
    assert_eq!(
        canonicalize_relay_claim_origin("https://Coord.Example:443").unwrap(),
        "https://coord.example"
    );
    assert_eq!(
        canonicalize_relay_claim_origin("wss://coord.example/v1/relay/daemon/abc/ws").unwrap(),
        "https://coord.example"
    );
    assert_eq!(
        canonicalize_relay_claim_origin("ws://127.0.0.1:80/v1/relay/daemon/abc/ws").unwrap(),
        "http://127.0.0.1"
    );
    assert_eq!(
        canonicalize_relay_claim_origin("wss://[2001:db8::1]:8443/v1/relay/daemon/abc/ws").unwrap(),
        "https://[2001:db8::1]:8443"
    );

    let tok_https =
        derive_daemon_relay_claim_token(&key, &slot_id, "https://Coord.Example:443").unwrap();
    let tok_wss = derive_daemon_relay_claim_token(
        &key,
        &slot_id,
        &format!("wss://coord.example/v1/relay/daemon/{slot_id}/ws"),
    )
    .unwrap();
    assert_eq!(*tok_https, *tok_wss);
    assert_eq!(tok_https.len(), 64);

    // Distinct origins, ports, and schemes MUST produce distinct tokens!
    let tok_rogue =
        derive_daemon_relay_claim_token(&key, &slot_id, "https://rogue.example").unwrap();
    let tok_port =
        derive_daemon_relay_claim_token(&key, &slot_id, "https://coord.example:8443").unwrap();
    let tok_http = derive_daemon_relay_claim_token(&key, &slot_id, "http://coord.example").unwrap();
    assert_ne!(*tok_https, *tok_rogue);
    assert_ne!(*tok_https, *tok_port);
    assert_ne!(*tok_https, *tok_http);
    assert_ne!(*tok_rogue, *tok_port);

    // Trailing single dot normalizes cleanly; leading dot / double dots fail closed (MUST-FIX #5).
    assert_eq!(
        canonicalize_relay_claim_origin("https://coord.example.").unwrap(),
        "https://coord.example"
    );
    let tok_trailing =
        derive_daemon_relay_claim_token(&key, &slot_id, "https://coord.example.").unwrap();
    assert_eq!(*tok_https, *tok_trailing);

    // Invalid inputs fail closed.
    for bad in &[
        "",
        "ftp://coord.example",
        "https://user:pass@coord.example",
        "https://user@coord.example",
        "https://coord.example:0",
        "https://coord.example..",
        "https://.coord.example",
        "https://coord..example",
        "not a url",
    ] {
        assert!(
            canonicalize_relay_claim_origin(bad).is_err(),
            "must reject invalid origin '{bad}'"
        );
        assert!(
            derive_daemon_relay_claim_token(&key, &slot_id, bad).is_err(),
            "derive_daemon_relay_claim_token must reject '{bad}'"
        );
    }
}

#[tokio::test]
async fn harvested_rogue_origin_claim_token_cannot_hijack_honest_relay_slot() {
    let tmp = TempDir::new().unwrap();
    let cfg = DaemonConfig::for_home_dir(tmp.path().to_path_buf());
    let (state, _rx) = DaemonState::initialize(cfg).await.unwrap();

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let honest_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn epsilon_crypto::Clock>,
    )
    .await
    .unwrap();
    let rogue_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        clock as Arc<dyn epsilon_crypto::Clock>,
    )
    .await
    .unwrap();

    let tunnel_key = state.load_or_generate_tunnel_x25519_key().await.unwrap();
    let slot_id = derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes());
    let honest_ws_url = format!(
        "ws://{}/v1/relay/daemon/{slot_id}/ws",
        honest_srv.local_addr()
    );
    let rogue_ws_url = format!(
        "ws://{}/v1/relay/daemon/{slot_id}/ws",
        rogue_srv.local_addr()
    );

    // 1. Daemon registers legitimately on the honest coordinator (sending honest-origin claim token).
    let mut handle = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(honest_ws_url.clone()).with_allow_loopback(true),
    );
    assert!(
        handle.wait_connected(Duration::from_secs(3)).await,
        "daemon must connect to honest relay"
    );
    // Give the honest relay server a moment to record the slot claim hash.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Rogue coordinator harvests the claim token derived for `rogue_ws_url` and replays it
    //    against `honest_ws_url` to try to evict/hijack the daemon's slot!
    let harvested_rogue_claim =
        derive_daemon_relay_claim_token(&tunnel_key, &slot_id, &rogue_ws_url).unwrap();
    let honest_claim =
        derive_daemon_relay_claim_token(&tunnel_key, &slot_id, &honest_ws_url).unwrap();
    assert_ne!(*harvested_rogue_claim, *honest_claim);

    let mut attacker_ws = connect_ws_with_rustls_with_policy(&honest_ws_url, &[], None, true)
        .await
        .expect("upgrade ws");
    let auth_frame = RelayFrame::auth(&RelayAuthFrame {
        slot_claim_token: Some((*harvested_rogue_claim).clone()),
        ..RelayAuthFrame::default()
    })
    .unwrap()
    .encode(256 * 1024)
    .unwrap();
    attacker_ws
        .send(Message::Binary(auth_frame.into()))
        .await
        .unwrap();

    // Honest coordinator MUST reject the replayed rogue-origin claim token and close attacker WS!
    let closed_or_err = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(msg) = attacker_ws.next().await {
            match msg {
                Ok(Message::Close(_)) | Err(_) => return true,
                _ => {}
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    assert!(
        closed_or_err,
        "honest coordinator MUST close attacker socket when rogue-origin claim token is replayed"
    );
    assert!(
        handle.is_connected(),
        "legitimate daemon tunnel on honest coordinator MUST remain connected and un-evicted"
    );

    handle.shutdown().await;
    honest_srv.shutdown().await;
    rogue_srv.shutdown().await;
}

#[tokio::test]
async fn mesh_relay_rpc_lifecycle_local_only_and_pair_start_defaults() {
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let coord_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        clock,
    )
    .await
    .unwrap();
    let coord_origin = format!("http://{}", coord_srv.local_addr());

    let cfg =
        DaemonConfig::for_home_dir(tmp.path().to_path_buf()).with_allow_loopback_relay_http(true);
    let server = DaemonServer::bind(cfg).await.unwrap();
    let state = server.state();

    // Initialize local Personal Mesh Root CA so `mesh.pair.start` can mint pairing sessions.
    state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.init",
            json!({ "label": "dev-box" }),
        )
        .await
        .expect("mesh.init");

    // Remote peer MUST be rejected on `mesh.relay.set` and `mesh.relay.clear` (LocalOnly!).
    let remote_caller = RpcCallerContext::MeshPeer(VerifiedMeshPeer {
        auth_node: epsilon_crypto::AuthorizedNode {
            peer_id: PeerId::parse("1".repeat(64)).unwrap(),
            cert_id: "nc-remote".to_owned(),
            label: "remote-owner".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            delegation_depth: 0,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
            issued_at_ms: 1,
            expires_at_ms: u64::MAX,
        },
        hop_count: 1,
        negotiated_protocol: 2,
        remote_daemon_version: None,
    });
    assert!(
        state
            .authorize_and_dispatch_rpc(
                &remote_caller,
                "mesh.relay.set",
                json!({ "coords": [coord_origin.clone()] }),
            )
            .await
            .is_err(),
        "mesh.relay.set MUST be strictly LocalOnly"
    );
    assert!(
        state
            .authorize_and_dispatch_rpc(&remote_caller, "mesh.relay.clear", json!({}))
            .await
            .is_err(),
        "mesh.relay.clear MUST be strictly LocalOnly"
    );

    // LocalUnix `mesh.relay.set` persists `infra.json` and hot-reloads live `RelayTunnelHandle`!
    let set_res = state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.relay.set",
            json!({
                "domain": "coord.example.com",
                "coords": [coord_origin.clone()],
                "pwa_url": coord_origin.clone(),
                "hosting_mode": "open",
            }),
        )
        .await
        .expect("mesh.relay.set");
    assert_eq!(set_res["configured"], true);
    assert_eq!(set_res["domain"], "coord.example.com");
    assert_eq!(set_res["pwa_url"], coord_origin);

    // Wait briefly for the spawned RelayTunnelHandle to establish its WSS connection.
    let mut connected = false;
    for _ in 0..40 {
        let st = state
            .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.relay.get", json!({}))
            .await
            .unwrap();
        if st["relay_tunnels"][0]["connected"] == true {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        connected,
        "live RelayTunnelHandle must connect after mesh.relay.set"
    );

    // Verify `mesh.status` and `mesh.gateway.snapshot` both surface active relay summary!
    let status = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.status", json!({}))
        .await
        .unwrap();
    assert_eq!(status["relay"]["domain"], "coord.example.com");
    assert_eq!(status["relay"]["relay_tunnels"][0]["connected"], true);

    let snap = state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.gateway.snapshot",
            json!({}),
        )
        .await
        .unwrap();
    assert_eq!(snap["relay"]["domain"], "coord.example.com");
    assert_eq!(snap["relay"]["pwa_url"], coord_origin);

    // Verify `mesh.pair.start` defaults `relay_url` & `pwa_url` from `infra.json` and emits
    // `<pwa_url>/#pair=<base64url>` (STRICT `#fragment`, NEVER `?query`!).
    let started = state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.start",
            json!({ "mode": "web" }),
        )
        .await
        .expect("mesh.pair.start web");
    let invite_uri = started["invite_uri"].as_str().unwrap();
    let expected_prefix = format!("{coord_origin}/#pair=");
    assert!(
        invite_uri.starts_with(&expected_prefix),
        "expected universal camera URL starting with '{expected_prefix}', got '{invite_uri}'"
    );
    assert!(
        !invite_uri.contains('?'),
        "invite URI must NEVER use ?query"
    );
    let b64 = invite_uri.strip_prefix(&expected_prefix).unwrap();
    let decoded_bytes = URL_SAFE_NO_PAD.decode(b64).expect("base64url no pad");
    let payload: serde_json::Value = serde_json::from_slice(&decoded_bytes).unwrap();
    assert_eq!(payload["v"], 1);
    assert_eq!(payload["mode"], "web");
    assert_eq!(payload["relay_url"], coord_origin);
    assert_eq!(started["pwa_url"], coord_origin);

    // Verify `mesh.relay.clear` removes `infra.json` and shuts down tunnels cleanly.
    let cleared = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.relay.clear", json!({}))
        .await
        .expect("mesh.relay.clear");
    assert_eq!(cleared["cleared"], true);
    assert_eq!(cleared["previously_configured"], true);
    assert!(!mesh_infra_path(&tmp.path().join("mesh")).exists());

    // After clear, `mesh.pair.start` falls back to `epsilon-pair://web#<base64url>`.
    let fallback = state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.pair.start",
            json!({ "mode": "web" }),
        )
        .await
        .expect("mesh.pair.start fallback");
    assert!(
        fallback["invite_uri"]
            .as_str()
            .unwrap()
            .starts_with("epsilon-pair://web#")
    );

    // Corrupt / injected trust keys in `infra.json` MUST fail closed on load!
    let infra_file = mesh_infra_path(&tmp.path().join("mesh"));
    std::fs::write(
        &infra_file,
        serde_json::to_vec(&json!({
            "version": 1,
            "coords": ["https://coord.example.com"],
            "updated_at_ms": 1,
            "mesh_ca_public_key_hex": "00".repeat(32),
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        load_mesh_infra_config(&tmp.path().join("mesh"), false).is_err(),
        "infra.json containing injected trust key MUST fail closed"
    );

    state.shutdown().await;
    coord_srv.shutdown().await;
}

/// MUST-FIX #1: `run_daemon_relay_supervisor` MUST NEVER transmit an unbound `RelayOp::Auth`
/// frame when the URL lacks `/v1/relay/daemon/<slot>/ws` or when `slot_claim_token` is empty.
#[tokio::test]
async fn relay_supervisor_never_transmits_unbound_auth_frame_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let cfg =
        DaemonConfig::for_home_dir(tmp.path().to_path_buf()).with_allow_loopback_relay_http(true);
    let server = DaemonServer::bind(cfg).await.unwrap();
    let state = server.state();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received_any_frame = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let recv_flag = Arc::clone(&received_any_frame);
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let flag = Arc::clone(&recv_flag);
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
                    && let Some(Ok(Message::Binary(_))) = ws.next().await
                {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });

    // Case A: URL missing `/v1/relay/daemon/<slot>/ws` path must refuse before connecting/authing.
    let mut h_missing_slot = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(format!("ws://127.0.0.1:{port}/v1/relay/not-a-slot"))
            .with_allow_loopback(true),
    );
    assert!(
        !h_missing_slot
            .wait_connected(Duration::from_millis(250))
            .await
    );
    h_missing_slot.shutdown().await;

    // Case B: Explicit empty/whitespace `slot_claim_token` must refuse before connecting/authing.
    let auth = RelayAuthFrame {
        slot_claim_token: Some("   ".to_owned()),
        ..Default::default()
    };
    let mut h_empty_tok = RelayTunnelHandle::spawn(
        Arc::clone(&state),
        RelayTunnelConfig::new(format!(
            "ws://127.0.0.1:{port}/v1/relay/daemon/{}/ws",
            "a".repeat(64)
        ))
        .with_allow_loopback(true)
        .with_auth_frame(auth),
    );
    assert!(!h_empty_tok.wait_connected(Duration::from_millis(250)).await);
    h_empty_tok.shutdown().await;

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !received_any_frame.load(std::sync::atomic::Ordering::SeqCst),
        "daemon relay supervisor MUST NEVER send an unbound RelayOp::Auth frame"
    );

    server_task.abort();
    state.shutdown().await;
}

/// MUST-FIX #2: Production `connect_ws_with_rustls` MUST reject `ws://` on non-loopback hosts and
/// reject private/metadata/loopback IPs fail-closed.
#[tokio::test]
async fn connect_ws_with_rustls_rejects_ws_and_ssrf_ips_fail_closed() {
    for bad in &[
        "ws://example.com/v1/relay/daemon/slot/ws",
        "ws://127.0.0.1:7777/v1/relay/daemon/slot/ws",
        "wss://169.254.169.254/v1/relay/daemon/slot/ws",
        "wss://10.0.0.1/v1/relay/daemon/slot/ws",
        "wss://127.0.0.1:7777/v1/relay/daemon/slot/ws",
    ] {
        assert!(
            connect_ws_with_rustls(bad, &[], None).await.is_err(),
            "production connect_ws_with_rustls must reject '{bad}'"
        );
    }
}

/// MUST-FIX #4 + Read-only `mesh.relay.get`:
/// 1. `mesh.relay.get` on a fresh daemon home MUST NOT create `mesh/tunnel_x25519.key`.
/// 2. `mesh.relay.set` after `shutdown_relay_tunnels` MUST install zero active tunnels.
#[tokio::test]
async fn relay_get_is_read_only_and_shutdown_blocks_post_shutdown_tunnels() {
    let tmp = TempDir::new().unwrap();
    let cfg =
        DaemonConfig::for_home_dir(tmp.path().to_path_buf()).with_allow_loopback_relay_http(true);
    let server = DaemonServer::bind(cfg).await.unwrap();
    let state = server.state();

    let key_path = tmp.path().join("mesh").join("tunnel_x25519.key");
    assert!(!key_path.exists());

    let get_res = state
        .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.relay.get", json!({}))
        .await
        .expect("mesh.relay.get");
    assert!(get_res["relay_slot_id"].is_null());
    assert!(
        !key_path.exists(),
        "mesh.relay.get MUST remain strictly read-only and never generate tunnel_x25519.key"
    );

    // After `shutdown_relay_tunnels()`, a late reload/set MUST NOT install live tunnels.
    let coord_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        Arc::new(ManualClock::new(1_700_000_000_000)),
    )
    .await
    .expect("coord");
    let coord_origin = format!("http://{}", coord_srv.local_addr());

    state.shutdown_relay_tunnels().await;
    let set_res = state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.relay.set",
            json!({
                "coords": [coord_origin],
            }),
        )
        .await
        .expect("mesh.relay.set");
    assert_eq!(
        set_res["relay_tunnels"].as_array().unwrap().len(),
        0,
        "post-shutdown relay reload must install zero tunnels"
    );

    state.shutdown().await;
    coord_srv.shutdown().await;
}

/// Fix #2: `connect_ws_with_rustls_with_policy` MUST bound the TLS/WS upgrade handshake against a
/// local TCP tarpit that accepts TCP and sends zero bytes.
#[tokio::test]
async fn connect_ws_with_rustls_times_out_promptly_against_tcp_tarpit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tarpit_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    let url = format!(
        "ws://127.0.0.1:{port}/v1/relay/daemon/{}/ws",
        "a".repeat(64)
    );

    // Fast bounded helper (250ms): proves timeout propagates through WS upgrade.
    let started_fast = std::time::Instant::now();
    let fast_err = connect_ws_with_rustls_with_policy_and_timeout(
        &url,
        &[],
        None,
        true,
        Duration::from_millis(250),
    )
    .await
    .expect_err("WS upgrade tarpit must time out");
    assert!(
        fast_err.to_string().contains("timed out"),
        "expected timeout error, got: {fast_err}"
    );
    assert!(
        started_fast.elapsed() < Duration::from_secs(2),
        "fast WS timeout exceeded 2s: {:?}",
        started_fast.elapsed()
    );

    // Default `connect_ws_with_rustls_with_policy` (`DISCOVERY_TIMEOUT` = 5s): fails closed promptly.
    let started_default = std::time::Instant::now();
    let default_err = connect_ws_with_rustls_with_policy(&url, &[], None, true)
        .await
        .expect_err("default connect_ws_with_rustls_with_policy must time out on TCP tarpit");
    assert!(
        default_err.to_string().contains("timed out"),
        "expected default WS timeout error, got: {default_err}"
    );
    assert!(
        started_default.elapsed() < Duration::from_secs(7),
        "default WS upgrade timeout must stay <= 5s (+slack): {:?}",
        started_default.elapsed()
    );

    tarpit_task.abort();
}
