//! Deterministic adversarial transport simulations for `Noise_IK` over a simulated blind relay
//! (`epsilon-sim`, ADR 0011 clean — zero ambient clock/RNG/HashMap):
//! 1. MITM ciphertext bit-flip / tamper -> fail-closed session termination.
//! 2. Frame reorder -> AEAD nonce mismatch -> fail-closed session termination.
//! 3. Frame replay -> AEAD nonce mismatch -> fail-closed session termination.
//! 4. Live `mesh.revoke` mid-stream -> immediate termination with ZERO further frames (no iroh!).
//! 5. Zero-plaintext-on-wire proof across handshake + RPC requests + responses + canary secrets.

use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use epsilon_core::{Clock, PeerStore, RngSource, issue_root_node_cert};
use epsilon_crypto::{Ed25519KeyPair, X25519KeyPair};
use epsilon_daemon::{
    BinaryFrameTransport, ChannelFrameTransport, DaemonConfig, DaemonState, NoiseIkClient,
    NoiseIkClientConfig, RpcCallerContext, serve_noise_ik_tunnel,
};
use epsilon_proto::{
    NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, SignedNodeCert,
};
use rand::RngCore;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::mpsc;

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

struct SimRng(Mutex<ChaCha8Rng>);

impl SimRng {
    fn seeded(seed: u64) -> Self {
        Self(Mutex::new(ChaCha8Rng::seed_from_u64(seed)))
    }
}

impl RngSource for SimRng {
    fn next_u64(&self) -> u64 {
        self.0.lock().expect("rng lock").next_u64()
    }
}

struct SimFixture {
    _tmp: TempDir,
    repo_dir: std::path::PathBuf,
    state: Arc<DaemonState>,
    client_cfg: NoiseIkClientConfig,
    client_peer_id: PeerId,
    now_ms: u64,
}

fn init_git_repo(dir: &std::path::Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    for args in [
        &["init"][..],
        &["config", "user.email", "sim@epsilon.local"][..],
        &["config", "user.name", "Epsilon Sim"][..],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git");
        assert!(st.success());
    }
    fs::write(dir.join("README.md"), "# sim\n").expect("readme");
    for args in [&["add", "."][..], &["commit", "-m", "init"][..]] {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git commit");
        assert!(st.success());
    }
}

impl SimFixture {
    async fn new(seed: u64, now_ms: u64) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).expect("home");
        init_git_repo(&repo_dir);

        let clock = Arc::new(SimClock::new(now_ms));
        let rng = Arc::new(SimRng::seeded(seed));
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_rng(rng)
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");
        assert!(
            state.iroh_transport().await.is_none(),
            "iroh must NOT be running in adversarial Noise sim"
        );

        let bus_id = state
            .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
            .await
            .expect("mesh.bus.id");
        let local_peer = PeerId::from(bus_id["peer_id"].as_str().unwrap().to_owned());

        let ca_key = Ed25519KeyPair::from_secret_bytes(&[0xC1; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[0xC2; 32]);
        let client_x = X25519KeyPair::from_secret_bytes([0xC3; 32]);
        let expires_at_ms = now_ms + 3_600_000;

        let local_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-sim-local".to_owned(),
                peer_id: local_peer,
                label: "sim-daemon".to_owned(),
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
        let client_cert: SignedNodeCert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-sim-client".to_owned(),
                peer_id: client_ed.peer_id(),
                label: "sim-client".to_owned(),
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
        store
            .upsert_peer(PeerRecord {
                peer_id: client_ed.peer_id(),
                label: "sim-client".to_owned(),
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
        let client_peer_id = client_ed.peer_id();
        let client_cfg = NoiseIkClientConfig {
            client_static: client_x,
            client_ed25519: client_ed,
            client_cert,
            daemon_static_pub: tunnel_key.public_key_bytes(),
            root_ca_pubkey_hex: ca_key.public_key_hex(),
            client_version: Some("sim-client/1.0".to_owned()),
        };

        Self {
            _tmp: tmp,
            repo_dir,
            state,
            client_cfg,
            client_peer_id,
            now_ms,
        }
    }
}

#[derive(Clone, Copy)]
enum MitmMode {
    PassiveWiretap,
    FlipBitOnC2sTransportFrame { target_frame_index: usize },
    ReorderFirstTwoC2sTransportFrames,
    ReplayFirstC2sTransportFrame,
}

/// Spawn a simulated blind relay proxy sitting between `client_transport` and `server_transport`
/// that captures EVERY byte in BOTH directions and optionally injects deterministic MITM faults.
type WireTranscript = Arc<Mutex<Vec<Vec<u8>>>>;

fn spawn_simulated_blind_relay(
    mode: MitmMode,
) -> (
    ChannelFrameTransport,
    ChannelFrameTransport,
    Arc<AtomicBool>,
    WireTranscript,
    tokio::task::JoinHandle<()>,
) {
    let (c_to_relay_tx, mut c_to_relay_rx) = mpsc::channel::<Vec<u8>>(32);
    let (relay_to_c_tx, relay_to_c_rx) = mpsc::channel::<Vec<u8>>(32);
    let (s_to_relay_tx, mut s_to_relay_rx) = mpsc::channel::<Vec<u8>>(32);
    let (relay_to_s_tx, relay_to_s_rx) = mpsc::channel::<Vec<u8>>(32);

    let (client_transport, _c_policy) =
        ChannelFrameTransport::from_channels(c_to_relay_tx, relay_to_c_rx);
    let (server_transport, s_policy) =
        ChannelFrameTransport::from_channels(s_to_relay_tx, relay_to_s_rx);

    let transcript: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let transcript_bg = Arc::clone(&transcript);

    let proxy = tokio::spawn(async move {
        let mut c2s_index = 0usize; // 0 = Flight 1, 1+ = encrypted transport frames
        let mut held_frame: Option<Vec<u8>> = None;

        loop {
            tokio::select! {
                c_frame = c_to_relay_rx.recv() => {
                    let Some(mut bytes) = c_frame else {
                        break;
                    };
                    transcript_bg.lock().unwrap().push(bytes.clone());
                    let idx = c2s_index;
                    c2s_index += 1;

                    match mode {
                        MitmMode::PassiveWiretap => {
                            if relay_to_s_tx.send(bytes).await.is_err() {
                                break;
                            }
                        }
                        MitmMode::FlipBitOnC2sTransportFrame { target_frame_index } => {
                            if idx == target_frame_index && !bytes.is_empty() {
                                let mid = bytes.len() / 2;
                                bytes[mid] ^= 0x01;
                            }
                            if relay_to_s_tx.send(bytes).await.is_err() {
                                break;
                            }
                        }
                        MitmMode::ReorderFirstTwoC2sTransportFrames => {
                            if idx == 1 {
                                held_frame = Some(bytes);
                            } else if idx == 2 {
                                // Deliver frame #2 BEFORE frame #1!
                                if relay_to_s_tx.send(bytes).await.is_err() {
                                    break;
                                }
                                if let Some(first) = held_frame.take()
                                    && relay_to_s_tx.send(first).await.is_err()
                                {
                                    break;
                                }
                            } else if relay_to_s_tx.send(bytes).await.is_err() {
                                break;
                            }
                        }
                        MitmMode::ReplayFirstC2sTransportFrame => {
                            if idx == 1 {
                                let dup = bytes.clone();
                                if relay_to_s_tx.send(bytes).await.is_err() {
                                    break;
                                }
                                // Immediately replay the exact captured ciphertext frame!
                                if relay_to_s_tx.send(dup).await.is_err() {
                                    break;
                                }
                            } else if relay_to_s_tx.send(bytes).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                s_frame = s_to_relay_rx.recv() => {
                    let Some(bytes) = s_frame else {
                        break;
                    };
                    transcript_bg.lock().unwrap().push(bytes.clone());
                    if relay_to_c_tx.send(bytes).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    (
        client_transport,
        server_transport,
        s_policy,
        transcript,
        proxy,
    )
}

fn spawn_daemon_tunnel(
    state: Arc<DaemonState>,
    mut server_transport: ChannelFrameTransport,
) -> tokio::task::JoinHandle<Result<(), epsilon_daemon::TunnelTransportError>> {
    tokio::spawn(async move {
        let first = server_transport
            .recv_binary()
            .await?
            .ok_or(epsilon_daemon::TunnelTransportError::Closed)?;
        serve_noise_ik_tunnel(state, &mut server_transport, first, None, None).await
    })
}

#[tokio::test]
async fn sim_mitm_ciphertext_bitflip_fails_closed_immediately() {
    let fx = SimFixture::new(101, 10_000_000).await;
    let (client_t, server_t, server_policy_closed, _transcript, _proxy) =
        spawn_simulated_blind_relay(MitmMode::FlipBitOnC2sTransportFrame {
            target_frame_index: 1,
        });
    let daemon_task = spawn_daemon_tunnel(Arc::clone(&fx.state), server_t);

    let mut client = NoiseIkClient::connect(client_t, &fx.client_cfg, [0xD1; 32], fx.now_ms)
        .await
        .expect("handshake succeeds before MITM tampers transport frame");

    // Next encrypted RPC frame has 1 bit flipped by MITM -> daemon MUST terminate fail-closed!
    let rpc_res = tokio::time::timeout(
        Duration::from_secs(2),
        client.call_rpc("daemon.ping", json!({})),
    )
    .await
    .expect("must not hang on tamper");
    assert!(
        rpc_res.is_err(),
        "tampered ciphertext frame must fail closed, got {rpc_res:?}"
    );

    let daemon_res = tokio::time::timeout(Duration::from_secs(2), daemon_task)
        .await
        .expect("daemon task exit")
        .expect("daemon join");
    assert!(daemon_res.is_err(), "daemon must report AEAD error");
    assert!(
        server_policy_closed.load(Ordering::SeqCst),
        "daemon must close with policy close (1008) on AEAD tamper"
    );
}

#[tokio::test]
async fn sim_mitm_frame_reorder_fails_closed_on_aead_nonce_mismatch() {
    let fx = SimFixture::new(102, 11_000_000).await;
    let (client_t, server_t, server_policy_closed, _transcript, _proxy) =
        spawn_simulated_blind_relay(MitmMode::ReorderFirstTwoC2sTransportFrames);
    let daemon_task = spawn_daemon_tunnel(Arc::clone(&fx.state), server_t);

    let mut client = NoiseIkClient::connect(client_t, &fx.client_cfg, [0xD2; 32], fx.now_ms)
        .await
        .expect("handshake");

    // Send two encrypted frames back-to-back; MITM swaps [F1, F2] -> [F2, F1]!
    let f1 = epsilon_crypto::NoiseMuxFrame::new(
        epsilon_crypto::NoiseLane::Control,
        vec![epsilon_daemon::NoiseControlOp::Ping as u8, 1],
    );
    let f2 = epsilon_crypto::NoiseMuxFrame::new(
        epsilon_crypto::NoiseLane::Control,
        vec![epsilon_daemon::NoiseControlOp::Ping as u8, 2],
    );
    client.send_mux(&f1).await.unwrap();
    client.send_mux(&f2).await.unwrap();

    // Daemon receives F2 (nonce 1) when expecting nonce 0 -> AEAD decrypt fails closed!
    let daemon_res = tokio::time::timeout(Duration::from_secs(2), daemon_task)
        .await
        .expect("daemon task exit")
        .expect("daemon join");
    assert!(daemon_res.is_err(), "reordered frame must fail closed");
    assert!(server_policy_closed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn sim_mitm_frame_replay_fails_closed_on_aead_nonce_mismatch() {
    let fx = SimFixture::new(103, 12_000_000).await;
    let (client_t, server_t, server_policy_closed, _transcript, _proxy) =
        spawn_simulated_blind_relay(MitmMode::ReplayFirstC2sTransportFrame);
    let daemon_task = spawn_daemon_tunnel(Arc::clone(&fx.state), server_t);

    let mut client = NoiseIkClient::connect(client_t, &fx.client_cfg, [0xD3; 32], fx.now_ms)
        .await
        .expect("handshake");

    // Send 1 encrypted Control Ping; MITM delivers it twice -> 2nd copy hits nonce 1 with nonce-0 ciphertext!
    let ping = epsilon_crypto::NoiseMuxFrame::new(
        epsilon_crypto::NoiseLane::Control,
        vec![epsilon_daemon::NoiseControlOp::Ping as u8, 42],
    );
    client.send_mux(&ping).await.unwrap();

    let daemon_res = tokio::time::timeout(Duration::from_secs(2), daemon_task)
        .await
        .expect("daemon task exit")
        .expect("daemon join");
    assert!(
        daemon_res.is_err(),
        "replayed transport frame must fail closed"
    );
    assert!(server_policy_closed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn sim_live_mesh_revoke_mid_stream_terminates_immediately_without_iroh() {
    let fx = SimFixture::new(104, 13_000_000).await;
    let (client_t, server_t, server_policy_closed, _transcript, _proxy) =
        spawn_simulated_blind_relay(MitmMode::PassiveWiretap);
    let daemon_task = spawn_daemon_tunnel(Arc::clone(&fx.state), server_t);

    let mut client = NoiseIkClient::connect(client_t, &fx.client_cfg, [0xD4; 32], fx.now_ms)
        .await
        .expect("handshake");

    // Verify tunnel is live and working before revocation.
    let ping = client
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("ping");
    assert_eq!(ping.result().unwrap()["ok"], json!(true));

    // Confirm ZERO iroh transport is running, then invoke `mesh.revoke` via LocalUnix!
    assert!(fx.state.iroh_transport().await.is_none());
    fx.state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "mesh.revoke",
            json!({ "peer_id": fx.client_peer_id }),
        )
        .await
        .expect("mesh.revoke");

    // Tunnel MUST terminate immediately with ZERO further frames emitted!
    let daemon_res = tokio::time::timeout(Duration::from_secs(2), daemon_task)
        .await
        .expect("daemon tunnel must terminate promptly on mesh.revoke")
        .expect("daemon join");
    assert!(
        daemon_res.is_ok(),
        "clean revocation teardown: {daemon_res:?}"
    );
    assert!(
        server_policy_closed.load(Ordering::SeqCst),
        "revoked peer tunnel must close with policy close (1008)"
    );

    // Client reading from transport sees EOF (ZERO further application frames emitted)!
    let next = tokio::time::timeout(Duration::from_secs(1), client.recv_mux())
        .await
        .expect("recv timeout");
    assert!(
        matches!(next, Ok(None) | Err(_)),
        "revoked tunnel must emit ZERO further frames, got {next:?}"
    );
}

#[tokio::test]
async fn sim_zero_plaintext_on_wire_proof_across_handshake_and_rpcs() {
    let fx = SimFixture::new(105, 14_000_000).await;
    let (client_t, server_t, _policy, transcript, _proxy) =
        spawn_simulated_blind_relay(MitmMode::PassiveWiretap);
    let daemon_task = spawn_daemon_tunnel(Arc::clone(&fx.state), server_t);

    let mut client = NoiseIkClient::connect(client_t, &fx.client_cfg, [0xD5; 32], fx.now_ms)
        .await
        .expect("handshake");

    // Execute multiple RPCs carrying unique canary secrets across the simulated blind relay.
    let secret_title = "CANARY_SECRET_SESSION_TITLE_9F8E7D6C5B4A";
    let secret_ping_body = b"CANARY_KEEPALIVE_SECRET_112233445566";

    let ping = client
        .call_rpc("daemon.ping", json!({}))
        .await
        .expect("ping");
    assert_eq!(ping.result().unwrap()["ok"], json!(true));

    let created = client
        .call_rpc(
            "session.create",
            json!({
                "workspace_path": fx.repo_dir.to_string_lossy(),
                "title": secret_title,
            }),
        )
        .await
        .expect("session.create");
    assert!(
        created.error().is_none(),
        "create err: {:?}",
        created.error()
    );

    let listed = client
        .call_rpc("session.list", json!({}))
        .await
        .expect("session.list");
    assert!(listed.error().is_none());
    let listed_str = serde_json::to_string(&listed.result()).unwrap();
    assert!(
        listed_str.contains(secret_title),
        "sanity check: decrypted response actually contains the canary session title"
    );

    let pong = client.ping(secret_ping_body).await.expect("control ping");
    assert_eq!(pong, secret_ping_body);

    client.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), daemon_task).await;

    // Inspect EVERY SINGLE BYTE captured on the simulated blind relay wire in BOTH directions!
    let frames = transcript.lock().unwrap().clone();
    assert!(
        frames.len() >= 8,
        "expected handshake + multiple bidirectional RPC/control frames, got {}",
        frames.len()
    );
    let mut all_wire_bytes = Vec::new();
    for f in &frames {
        all_wire_bytes.extend_from_slice(f);
    }

    let forbidden_plaintexts: &[&[u8]] = &[
        secret_title.as_bytes(),
        secret_ping_body,
        b"daemon.ping",
        b"session.create",
        b"session.list",
        b"jsonrpc",
        b"sim-daemon",
        b"sim-client",
        b"cert-sim-client",
        b"cert-sim-local",
    ];
    for needle in forbidden_plaintexts {
        let found = all_wire_bytes
            .windows(needle.len())
            .any(|window| window == *needle);
        assert!(
            !found,
            "ZERO-PLAINTEXT-ON-WIRE VIOLATION: found plaintext {:?} in blind relay wire transcript!",
            String::from_utf8_lossy(needle)
        );
    }
}
