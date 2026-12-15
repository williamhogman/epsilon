//! Offline loopback integration tests for Wave 5a daemon Personal Mesh RPCs
//! (`mesh.init`, `mesh.status`, `mesh.invite`, `mesh.join`, `mesh.pair`, `mesh.list`,
//! `mesh.revoke`, `mesh.ca.export`) and live `IrohBusTransport` listener
//! (`[D8]`, `[D59]`, `[D66]`, `[D67]`, `PR-08`, ADR 0019).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_bus::{ChaCha20Poly1305Cipher, Ed25519KeyPair};
use epsilon_core::{BusTransport, Clock, EnvelopeCipher, decode_base64};
use epsilon_daemon::{DaemonConfig, DaemonServer, EncryptedCaRecovery, RpcClient};
use epsilon_proto::{ALPN_MESH_CTRL, PeerId, SignedNodeCert, StreamScope};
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

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let socket_path = home_dir.join("daemon.sock");
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();
        Self {
            _tmp: tmp,
            home_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown before restart");
        }
        let cfg = DaemonConfig::for_home_dir(&self.home_dir)
            .with_clock(clock)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.running = Some(server.spawn());
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc")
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

#[tokio::test]
async fn three_node_mesh_delegated_enrollment_live_quic_and_cascading_revocation() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut laptop = TestNode::start(clock.clone()).await;
    let dev_server = TestNode::start(clock.clone()).await;
    let dev_no_opt_in = TestNode::start(clock.clone()).await;
    let ephemeral_vm = TestNode::start(clock.clone()).await;

    let laptop_rpc = laptop.client().await;
    let dev_rpc = dev_server.client().await;
    let dev_no_rpc = dev_no_opt_in.client().await;
    let vm_rpc = ephemeral_vm.client().await;

    // 1. Initialize Root CA on laptop (`OwnerDevice`).
    let init = laptop_rpc
        .call(
            "mesh.init",
            json!({ "label": "laptop", "ttl_ms": 86_400_000 }),
        )
        .await
        .expect("mesh.init");
    assert_eq!(init["iroh_listening"], true);
    let laptop_peer_id = PeerId::from(init["peer_id"].as_str().unwrap());
    let laptop_ca_pub = init["mesh_ca_public_key_hex"].as_str().unwrap().to_owned();
    let laptop_bound_addrs: Vec<String> =
        serde_json::from_value(init["bound_addrs"].clone()).unwrap();
    assert!(!laptop_bound_addrs.is_empty());

    // Verify 0600 permissions on ca.key, node.cert.json, peers.json and zero secret leakage.
    let ca_key_path = laptop.home_dir.join("mesh").join("ca.key");
    let node_cert_path = laptop.home_dir.join("mesh").join("node.cert.json");
    let peers_path = laptop.home_dir.join("mesh").join("peers.json");
    assert!(ca_key_path.exists());
    assert!(node_cert_path.exists());
    assert!(peers_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&ca_key_path, &node_cert_path, &peers_path] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
        }
    }
    let raw_ca_hex = fs::read_to_string(&ca_key_path).unwrap().trim().to_owned();
    assert!(!init.to_string().contains(&raw_ca_hex));

    // Re-running mesh.init fails closed.
    assert!(
        laptop_rpc
            .call("mesh.init", json!({ "label": "laptop-2" }))
            .await
            .is_err()
    );

    // Unknown fields fail closed (#[serde(deny_unknown_fields)]).
    assert!(
        laptop_rpc
            .call("mesh.status", json!({ "unexpected": true }))
            .await
            .is_err()
    );

    // 2. Encrypted CA recovery export produces valid ChaCha20-Poly1305 AEAD bundle without plaintext leak.
    let recovery_key_hex = "42".repeat(32);
    let export_val = laptop_rpc
        .call(
            "mesh.ca.export",
            json!({ "recovery_key_hex": recovery_key_hex }),
        )
        .await
        .expect("mesh.ca.export");
    assert!(!export_val.to_string().contains(&raw_ca_hex));
    let bundle: EncryptedCaRecovery = serde_json::from_value(export_val).expect("parse recovery");
    assert_eq!(bundle.ca_public_key_hex, laptop_ca_pub);
    let mut aad = Vec::new();
    aad.extend_from_slice(b"epsilon.mesh.ca_recovery.v1\0");
    aad.extend_from_slice(laptop_ca_pub.as_bytes());
    let key_bytes = [0x42u8; 32];
    let decrypted = ChaCha20Poly1305Cipher
        .decrypt(
            &key_bytes,
            &decode_base64(&bundle.nonce_b64).unwrap(),
            &aad,
            &decode_base64(&bundle.ciphertext_b64).unwrap(),
        )
        .expect("decrypt recovery bundle");
    let recovered_kp = Ed25519KeyPair::from_secret_bytes(&decrypted.try_into().unwrap());
    assert_eq!(recovered_kp.public_key_hex(), laptop_ca_pub);

    // 3. Collect PeerIds on dev-server, dev-no-opt-in, and ephemeral-vm via mesh.status.
    let dev_status = dev_rpc
        .call("mesh.status", json!({}))
        .await
        .expect("dev status");
    let dev_peer_id = PeerId::from(dev_status["peer_id"].as_str().unwrap());
    assert_eq!(dev_status["initialized"], false);

    let dev_no_status = dev_no_rpc
        .call("mesh.status", json!({}))
        .await
        .expect("dev_no status");
    let dev_no_peer_id = PeerId::from(dev_no_status["peer_id"].as_str().unwrap());

    let vm_status = vm_rpc
        .call("mesh.status", json!({}))
        .await
        .expect("vm status");
    let vm_peer_id = PeerId::from(vm_status["peer_id"].as_str().unwrap());

    // 4. Laptop invites dev-server WITH --can-enroll-ephemeral (TTL = 10h) and dev-no-opt-in WITHOUT it.
    let dev_ttl_ms = 10 * 60 * 60 * 1000u64;
    let invite_dev = laptop_rpc
        .call(
            "mesh.invite",
            json!({
                "peer_id": dev_peer_id,
                "label": "dev-server",
                "trust_tier": "dev_server",
                "can_enroll_ephemeral": true,
                "allowed_projects": ["epsilon"],
                "ttl_ms": dev_ttl_ms,
            }),
        )
        .await
        .expect("invite dev-server");

    let invite_dev_no = laptop_rpc
        .call(
            "mesh.invite",
            json!({
                "peer_id": dev_no_peer_id,
                "label": "dev-no-enroll",
                "trust_tier": "dev_server",
                "can_enroll_ephemeral": false,
                "allowed_projects": ["epsilon"],
                "ttl_ms": dev_ttl_ms,
            }),
        )
        .await
        .expect("invite dev-no-enroll");

    // Both servers join.
    let dev_join = dev_rpc
        .call("mesh.join", json!({ "token": invite_dev["token"] }))
        .await
        .expect("dev join");
    assert_eq!(dev_join["iroh_listening"], true);

    dev_no_rpc
        .call("mesh.join", json!({ "token": invite_dev_no["token"] }))
        .await
        .expect("dev_no join");

    // 5. dev-no-opt-in attempting delegated enrollment fails closed ([D67])!
    assert!(
        dev_no_rpc
            .call(
                "mesh.invite",
                json!({
                    "peer_id": vm_peer_id,
                    "label": "ephemeral-vm",
                    "trust_tier": "ephemeral_vm",
                    "allowed_projects": ["epsilon"],
                    "ttl_ms": 3_600_000,
                }),
            )
            .await
            .is_err()
    );

    // 6. dev-server enrolls ephemeral-vm OFFLINE (laptop untouched!) with requested TTL > dev_ttl_ms -> clamped!
    let invite_vm = dev_rpc
        .call(
            "mesh.invite",
            json!({
                "peer_id": vm_peer_id,
                "label": "ephemeral-vm",
                "trust_tier": "ephemeral_vm",
                "allowed_projects": ["epsilon"],
                "ttl_ms": dev_ttl_ms * 5,
            }),
        )
        .await
        .expect("delegated invite vm");
    let vm_cert: SignedNodeCert = serde_json::from_value(invite_vm["cert"].clone()).unwrap();
    let dev_cert: SignedNodeCert = serde_json::from_value(invite_dev["cert"].clone()).unwrap();
    assert_eq!(vm_cert.claims.delegation_depth, 1);
    assert_eq!(vm_cert.claims.expires_at_ms, dev_cert.claims.expires_at_ms);

    // 7. ephemeral-vm joins using dev-server's delegated invite token.
    let vm_join = vm_rpc
        .call("mesh.join", json!({ "token": invite_vm["token"] }))
        .await
        .expect("vm join");
    assert_eq!(vm_join["iroh_listening"], true);
    let vm_bound_addrs: Vec<String> =
        serde_json::from_value(vm_join["bound_addrs"].clone()).unwrap();

    // 8. Live loopback QUIC MeshControl frame from ephemeral-vm -> dev-server AND ephemeral-vm -> laptop!
    let vm_transport = ephemeral_vm
        .state()
        .iroh_transport()
        .await
        .expect("vm transport");
    let dev_transport = dev_server
        .state()
        .iroh_transport()
        .await
        .expect("dev transport");
    let laptop_transport = laptop
        .state()
        .iroh_transport()
        .await
        .expect("laptop transport");

    vm_transport
        .send_scoped_frame(
            &dev_peer_id,
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"vm-to-dev",
        )
        .await
        .expect("vm -> dev live quic");
    let (from, alpn, payload) = dev_transport.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, vm_peer_id);
    assert_eq!(alpn, ALPN_MESH_CTRL);
    assert_eq!(payload, b"vm-to-dev");

    // Register laptop's address on vm_transport so vm dials laptop directly over loopback!
    vm_transport
        .register_peer_endpoints(&laptop_peer_id, &laptop_bound_addrs, None)
        .expect("reg laptop on vm");
    vm_transport
        .send_scoped_frame(
            &laptop_peer_id,
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"vm-to-laptop-before-revoke",
        )
        .await
        .expect("vm -> laptop before revoke");
    let (from, alpn, payload) = laptop_transport.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, vm_peer_id);
    assert_eq!(alpn, ALPN_MESH_CTRL);
    assert_eq!(payload, b"vm-to-laptop-before-revoke");

    // 9. Laptop pairs ephemeral-vm, then revokes dev-server -> cascading revocation!
    laptop_rpc
        .call(
            "mesh.pair",
            json!({
                "cert": vm_cert,
                "direct_addrs": vm_bound_addrs,
            }),
        )
        .await
        .expect("laptop pairs vm");

    let revoke_res = laptop_rpc
        .call("mesh.revoke", json!({ "peer_id": dev_peer_id }))
        .await
        .expect("revoke dev-server");
    let affected: Vec<String> =
        serde_json::from_value(revoke_res["affected_peers"].clone()).unwrap();
    assert!(affected.contains(&dev_peer_id.as_str().to_owned()));
    assert!(affected.contains(&vm_peer_id.as_str().to_owned()));

    let list_res = laptop_rpc
        .call("mesh.list", json!({}))
        .await
        .expect("mesh.list");
    let peers: Vec<Value> = serde_json::from_value(list_res["peers"].clone()).unwrap();
    assert!(
        peers
            .iter()
            .filter(|p| p["peer_id"] == dev_peer_id.as_str() || p["peer_id"] == vm_peer_id.as_str())
            .all(|p| p["revoked"] == true)
    );

    // 10. Immediately after revocation, live loopback QUIC from ephemeral-vm -> laptop FAILS CLOSED!
    assert!(
        vm_transport
            .send_scoped_frame(
                &laptop_peer_id,
                ALPN_MESH_CTRL,
                StreamScope::MeshControl,
                b"vm-to-laptop-after-revoke",
            )
            .await
            .is_err(),
        "ephemeral-vm must fail closed immediately after dev-server is revoked"
    );

    // 11. Restart laptop daemon and verify persisted mesh state, live listener, and revocations survive!
    drop(laptop_transport);
    drop(laptop_rpc);
    laptop.restart(clock.clone()).await;
    let laptop_rpc2 = laptop.client().await;
    let status2 = laptop_rpc2
        .call("mesh.status", json!({}))
        .await
        .expect("status after restart");
    assert_eq!(status2["initialized"], true);
    assert_eq!(status2["has_root_ca"], true);
    assert_eq!(status2["iroh_listening"], true);
    assert!(status2["revoked_count"].as_u64().unwrap() >= 2);
    let new_laptop_addrs: Vec<String> =
        serde_json::from_value(status2["bound_addrs"].clone()).unwrap();
    vm_transport
        .register_peer_endpoints(&laptop_peer_id, &new_laptop_addrs, None)
        .expect("re-reg laptop");
    assert!(
        vm_transport
            .send_scoped_frame(
                &laptop_peer_id,
                ALPN_MESH_CTRL,
                StreamScope::MeshControl,
                b"vm-after-restart",
            )
            .await
            .is_err(),
        "revocation must persist across daemon restart"
    );

    drop(laptop_rpc2);
    drop(dev_rpc);
    drop(dev_no_rpc);
    drop(vm_rpc);
    ephemeral_vm.shutdown().await;
    dev_no_opt_in.shutdown().await;
    dev_server.shutdown().await;
    laptop.shutdown().await;
}

#[tokio::test]
async fn daemon_info_and_mesh_status_report_relay_mode_and_ensure_listener_on_demand() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let node = TestNode::start(clock).await;
    let rpc = node.client().await;

    // 1. Default DaemonConfig::for_home_dir stays strictly offline (`local`).
    let info = rpc
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info["iroh_relay_mode"], json!("local"));

    // 2. Default `mesh.status` `{}` leaves uninitialized node not listening (backwards-compatible).
    let status_before = rpc
        .call("mesh.status", json!({}))
        .await
        .expect("mesh.status");
    assert_eq!(status_before["initialized"], json!(false));
    assert_eq!(status_before["iroh_listening"], json!(false));
    assert_eq!(status_before["iroh_relay_mode"], json!("local"));
    assert_eq!(status_before["relay_url"], Value::Null);
    assert_eq!(status_before["bound_addrs"], json!([]));

    // 3. `mesh.status` with `ensure_listener: true` binds local loopback endpoint on demand.
    let status_ensured = rpc
        .call("mesh.status", json!({ "ensure_listener": true }))
        .await
        .expect("mesh.status ensure_listener");
    assert_eq!(status_ensured["initialized"], json!(false));
    assert_eq!(status_ensured["iroh_listening"], json!(true));
    assert_eq!(status_ensured["iroh_relay_mode"], json!("local"));
    assert_eq!(status_ensured["relay_url"], Value::Null);
    let addrs: Vec<String> = serde_json::from_value(status_ensured["bound_addrs"].clone()).unwrap();
    assert!(
        !addrs.is_empty(),
        "ensure_listener=true must report concrete local bound_addrs"
    );

    drop(rpc);
    node.shutdown().await;
}
