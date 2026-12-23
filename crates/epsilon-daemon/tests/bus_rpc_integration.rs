//! Offline loopback integration tests for Wave 4d daemon bus RPCs (`bus.id`, `bus.cert.issue`,
//! `bus.cert.verify`, `bus.rendezvous.{announce,discover,post,poll}`, ADR 0016, `[D8]`, `[D39]`,
//! `[D40]`, `[D49]`, `[D50]`, `[D52]`, `[D59]`, `PR-08`).
//!
//! Zero internet calls (`[D8]`): all rendezvous traffic hits an in-process `RendezvousServer`
//! bound strictly to `127.0.0.1:0`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_bus::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519KeyPairExt, MAX_PEER_ANNOUNCEMENT_TTL_MS,
    PeerAnnouncement, RendezvousClient, RendezvousServer, SwarmKey,
};
use epsilon_core::{Clock, encode_base64, hash_swarm_id, open_rendezvous_envelope};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, MAX_JOIN_CERT_TTL_MS, RpcClient, RpcClientError, error_codes,
};
use epsilon_proto::{RpcError, SignedJoinCert, SwarmId};
use serde_json::{Value, json};
use tempfile::TempDir;

// -----------------------------------------------------------------------------
// Deterministic Fake Clock for Zero-Sleep Cert Expiry Tests (`PR-01`)
// -----------------------------------------------------------------------------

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

// -----------------------------------------------------------------------------
// Test Helpers
// -----------------------------------------------------------------------------

struct TestDaemon {
    _tmp: TempDir,
    home_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestDaemon {
    async fn start() -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let home_dir = tmp.path().join("home");
        let cfg = DaemonConfig::for_home_dir(&home_dir);
        let socket_path = cfg.socket_path.clone();
        let running = DaemonServer::bind(cfg)
            .await
            .expect("bind daemon server")
            .spawn();
        Self {
            _tmp: tmp,
            home_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn start_with_clock(clock: Arc<dyn Clock>) -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let home_dir = tmp.path().join("home");
        let cfg = DaemonConfig::for_home_dir(&home_dir).with_clock(clock);
        let socket_path = cfg.socket_path.clone();
        let running = DaemonServer::bind(cfg)
            .await
            .expect("bind daemon server with manual clock")
            .spawn();
        Self {
            _tmp: tmp,
            home_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn connect(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc client")
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn expect_rpc_err(res: Result<Value, RpcClientError>, expected_code: i32) -> String {
    match res {
        Err(RpcClientError::Rpc { code, message, .. }) => {
            assert_eq!(
                code, expected_code,
                "unexpected RPC error code {code} (expected {expected_code}): {message}"
            );
            message
        }
        other => panic!("expected RpcClientError::Rpc({expected_code}), got: {other:?}"),
    }
}

// -----------------------------------------------------------------------------
// 1. `bus.id` Identity Lifecycle, Concurrency, Permissions & Secret Hygiene
// -----------------------------------------------------------------------------

#[tokio::test]
async fn bus_id_creates_0600_key_idempotently_concurrently_without_secret_leakage() {
    let daemon = TestDaemon::start().await;

    // Fire 8 concurrent `bus.id` calls on a brand-new home_dir to verify serialization
    // prevents any TOCTOU key-overwrite race.
    let call = || async {
        let client = RpcClient::connect_unix(&daemon.socket_path).await?;
        client.call("bus.id", json!({})).await
    };
    let (a, b, c, d, e, f, g, h) = tokio::try_join!(
        call(),
        call(),
        call(),
        call(),
        call(),
        call(),
        call(),
        call()
    )
    .expect("concurrent bus.id calls");
    let results = [a, b, c, d, e, f, g, h];
    assert_eq!(results.len(), 8);

    let first = &results[0];
    let peer_id = first["peer_id"].as_str().expect("peer_id string");
    let public_key_hex = first["public_key_hex"]
        .as_str()
        .expect("public_key_hex string");
    let key_path = PathBuf::from(first["key_path"].as_str().expect("key_path string"));

    assert_eq!(peer_id.len(), 64);
    assert_eq!(peer_id, public_key_hex);
    assert_eq!(key_path, daemon.home_dir.join("bus.key"));
    assert!(key_path.exists());

    for resp in &results[1..] {
        assert_eq!(resp["peer_id"].as_str(), Some(peer_id));
        assert_eq!(resp["public_key_hex"].as_str(), Some(public_key_hex));
    }

    // Verify strict 0600 Unix permissions on <home_dir>/bus.key.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path)
            .expect("stat bus.key")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "bus.key must have 0600 permissions");
    }

    // Verify zero private key leakage in RPC response and match against loaded keypair.
    let raw_secret_hex = fs::read_to_string(&key_path)
        .expect("read bus.key")
        .trim()
        .to_owned();
    assert_eq!(raw_secret_hex.len(), 64);
    let response_text = serde_json::to_string(first).expect("serialize response");
    assert!(
        !response_text.contains(&raw_secret_hex),
        "private key seed must never appear in bus.id RPC response"
    );

    let loaded = Ed25519KeyPair::load_from_file(&key_path).expect("load bus.key");
    assert_eq!(loaded.public_key_hex(), public_key_hex);
    assert_eq!(loaded.peer_id().as_str(), peer_id);

    // Null params must also work and return the exact same identity.
    let client = daemon.connect().await;
    let reload = client
        .call("bus.id", Value::Null)
        .await
        .expect("idempotent bus.id reload");
    assert_eq!(reload["peer_id"].as_str(), Some(peer_id));

    // Insecure permissions must fail closed without overwriting bus.key.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let err_msg = expect_rpc_err(
            client.call("bus.id", json!({})).await,
            error_codes::INVALID_STATE,
        );
        assert!(
            err_msg.contains("insecure permissions"),
            "expected insecure permissions error, got: {err_msg}"
        );
        // Restore 0600 and confirm original key was NOT overwritten.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let after = client
            .call("bus.id", json!({}))
            .await
            .expect("bus.id after restoring 0600");
        assert_eq!(after["peer_id"].as_str(), Some(peer_id));
    }

    // Restarting a new daemon on the same home_dir loads the same identity.
    let home_dir = daemon.home_dir.clone();
    if let Some(running) = daemon.running {
        running.shutdown().await.expect("shutdown daemon 1");
    }
    let cfg2 = DaemonConfig::for_home_dir(&home_dir);
    let sock2 = cfg2.socket_path.clone();
    let running2 = DaemonServer::bind(cfg2)
        .await
        .expect("restart daemon on same home_dir")
        .spawn();
    let client2 = RpcClient::connect_unix(&sock2)
        .await
        .expect("connect daemon 2");
    let reloaded = client2
        .call("bus.id", json!({}))
        .await
        .expect("bus.id after restart");
    assert_eq!(reloaded["peer_id"].as_str(), Some(peer_id));
    running2.shutdown().await.expect("shutdown daemon 2");
}

// -----------------------------------------------------------------------------
// 2. `bus.cert.issue` & `bus.cert.verify` Fail-Closed Security Matrix
// -----------------------------------------------------------------------------

#[tokio::test]
async fn bus_cert_issue_and_verify_enforces_zero_trust_and_path_safety() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let daemon = TestDaemon::start_with_clock(Arc::clone(&clock) as Arc<dyn Clock>).await;
    let client = daemon.connect().await;

    let id_resp = client
        .call("bus.id", json!({}))
        .await
        .expect("bus.id for peer A");
    let peer_a = id_resp["peer_id"].as_str().unwrap().to_owned();
    let peer_b = Ed25519KeyPair::generate().public_key_hex();

    // Issue a project-scoped worker join cert for swarm "alpha-swarm".
    let issue_resp = client
        .call(
            "bus.cert.issue",
            json!({
                "swarm_id": "alpha-swarm",
                "project": "core-app",
                "peer_id": peer_a,
                "role": "worker",
                "ttl_ms": 60_000
            }),
        )
        .await
        .expect("bus.cert.issue valid");

    let ca_key_path = daemon
        .home_dir
        .join("swarms")
        .join("alpha-swarm")
        .join("ca.key");
    assert!(ca_key_path.exists(), "swarm CA key must be created");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ca_key_path)
            .expect("stat ca.key")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "ca.key must have 0600 permissions");
    }

    // Never leak CA private seed in RPC response.
    let ca_secret_hex = fs::read_to_string(&ca_key_path)
        .expect("read ca.key")
        .trim()
        .to_owned();
    let issue_resp_text = serde_json::to_string(&issue_resp).expect("serialize issue_resp");
    assert!(
        !issue_resp_text.contains(&ca_secret_hex),
        "CA private key seed must never appear in bus.cert.issue response"
    );

    let ca_pk = issue_resp["ca_public_key_hex"]
        .as_str()
        .expect("ca_public_key_hex")
        .to_owned();
    let cert: SignedJoinCert =
        serde_json::from_value(issue_resp["cert"].clone()).expect("deserialize SignedJoinCert");
    assert_eq!(cert.claims.expires_at_ms, 1_700_000_060_000);

    // Verify using local <home_dir>/swarms/alpha-swarm/ca.key (implicit CA).
    let verify_local = client
        .call(
            "bus.cert.verify",
            json!({
                "cert": &cert,
                "transport_peer_id": &peer_a,
                "swarm_id": "alpha-swarm",
                "project": "core-app"
            }),
        )
        .await
        .expect("verify with local CA key");
    assert_eq!(verify_local["valid"], json!(true));
    assert_eq!(verify_local["role"], json!("worker"));
    assert_eq!(verify_local["expires_at_ms"], json!(1_700_000_060_000u64));

    // Verify using explicit ca_public_key_hex.
    let verify_explicit = client
        .call(
            "bus.cert.verify",
            json!({
                "cert": &cert,
                "transport_peer_id": &peer_a,
                "swarm_id": "alpha-swarm",
                "project": "core-app",
                "ca_public_key_hex": &ca_pk
            }),
        )
        .await
        .expect("verify with explicit ca_public_key_hex");
    assert_eq!(verify_explicit["valid"], json!(true));

    // Stolen cert presented by another transport_peer_id MUST fail closed.
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_b,
                    "swarm_id": "alpha-swarm",
                    "project": "core-app"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Wrong project scope MUST fail closed.
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "alpha-swarm",
                    "project": "other-app"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Missing project scope when cert is project-scoped MUST fail closed.
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "alpha-swarm"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Wrong swarm_id MUST fail closed.
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "other-swarm",
                    "project": "core-app",
                    "ca_public_key_hex": &ca_pk
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Tampered signature MUST fail closed.
    let mut bad_sig_cert = cert.clone();
    let flipped = if bad_sig_cert.signature_hex.starts_with('0') {
        format!("1{}", &bad_sig_cert.signature_hex[1..])
    } else {
        format!("0{}", &bad_sig_cert.signature_hex[1..])
    };
    bad_sig_cert.signature_hex = flipped;
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &bad_sig_cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "alpha-swarm",
                    "project": "core-app"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Tampered claims (role escalation Worker -> Owner) MUST fail closed.
    let mut escalated_cert = cert.clone();
    escalated_cert.claims.role = epsilon_proto::PeerRole::Owner;
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &escalated_cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "alpha-swarm",
                    "project": "core-app"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Untrusted explicit CA public key MUST fail closed.
    let rogue_ca_pk = Ed25519KeyPair::generate().public_key_hex();
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "alpha-swarm",
                    "project": "core-app",
                    "ca_public_key_hex": rogue_ca_pk
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    // Missing CA key for an unknown swarm MUST fail closed with NOT_FOUND and never auto-create ca.key.
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "uninitialized-swarm",
                    "project": "core-app"
                }),
            )
            .await,
        error_codes::NOT_FOUND,
    );
    assert!(
        !daemon
            .home_dir
            .join("swarms")
            .join("uninitialized-swarm")
            .join("ca.key")
            .exists(),
        "bus.cert.verify must never create ca.key"
    );

    // Path traversal swarm_id values MUST fail closed on both issue and verify.
    for traversal in ["../escape", "..", "a/b", "a\\b", ".hidden", ""] {
        expect_rpc_err(
            client
                .call(
                    "bus.cert.issue",
                    json!({
                        "swarm_id": traversal,
                        "peer_id": &peer_a,
                        "role": "worker",
                        "ttl_ms": 60_000
                    }),
                )
                .await,
            RpcError::INVALID_PARAMS,
        );
        expect_rpc_err(
            client
                .call(
                    "bus.cert.verify",
                    json!({
                        "cert": &cert,
                        "transport_peer_id": &peer_a,
                        "swarm_id": traversal
                    }),
                )
                .await,
            RpcError::INVALID_PARAMS,
        );
    }

    // Invalid ttl_ms (0 and > 7 days) and invalid role MUST fail closed.
    for bad_ttl in [0u64, MAX_JOIN_CERT_TTL_MS + 1] {
        expect_rpc_err(
            client
                .call(
                    "bus.cert.issue",
                    json!({
                        "swarm_id": "alpha-swarm",
                        "peer_id": &peer_a,
                        "role": "worker",
                        "ttl_ms": bad_ttl
                    }),
                )
                .await,
            RpcError::INVALID_PARAMS,
        );
    }
    expect_rpc_err(
        client
            .call(
                "bus.cert.issue",
                json!({
                    "swarm_id": "alpha-swarm",
                    "peer_id": &peer_a,
                    "role": "root-admin",
                    "ttl_ms": 60_000
                }),
            )
            .await,
        RpcError::INVALID_PARAMS,
    );

    // Symlinked swarm directory MUST fail closed on issue.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = daemon._tmp.path().join("outside-dir");
        fs::create_dir_all(&outside).expect("create outside dir");
        let symlink_swarm = daemon.home_dir.join("swarms").join("sym-swarm");
        symlink(&outside, &symlink_swarm).expect("create symlink");
        expect_rpc_err(
            client
                .call(
                    "bus.cert.issue",
                    json!({
                        "swarm_id": "sym-swarm",
                        "peer_id": &peer_a,
                        "role": "worker",
                        "ttl_ms": 60_000
                    }),
                )
                .await,
            error_codes::INVALID_STATE,
        );
        assert!(
            !outside.join("ca.key").exists(),
            "ca.key must never be written through a symlinked swarm directory"
        );
    }

    // Deterministic expiry test via manual clock (zero sleeps).
    clock.advance(59_999);
    let still_valid = client
        .call(
            "bus.cert.verify",
            json!({
                "cert": &cert,
                "transport_peer_id": &peer_a,
                "swarm_id": "alpha-swarm",
                "project": "core-app"
            }),
        )
        .await
        .expect("cert still valid 1ms before expiry");
    assert_eq!(still_valid["valid"], json!(true));

    clock.advance(1);
    expect_rpc_err(
        client
            .call(
                "bus.cert.verify",
                json!({
                    "cert": &cert,
                    "transport_peer_id": &peer_a,
                    "swarm_id": "alpha-swarm",
                    "project": "core-app"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    daemon.shutdown().await;
}

// -----------------------------------------------------------------------------
// 3. `bus.rendezvous.{announce,discover,post,poll}` End-to-End Zero-Knowledge
// -----------------------------------------------------------------------------

#[tokio::test]
async fn bus_rendezvous_announce_discover_post_poll_end_to_end_zero_plaintext() {
    let server = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous server");
    let url = server.base_url();

    let daemon_a = TestDaemon::start().await;
    let daemon_b = TestDaemon::start().await;
    let client_a = daemon_a.connect().await;
    let client_b = daemon_b.connect().await;

    let peer_a = client_a
        .call("bus.id", json!({}))
        .await
        .expect("peer A bus.id")["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let peer_b = client_b
        .call("bus.id", json!({}))
        .await
        .expect("peer B bus.id")["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(peer_a, peer_b);

    let swarm_id = "zk-rendezvous-swarm";
    let expected_hash = hash_swarm_id(&SwarmId::from(swarm_id));

    // Announce both peers to the loopback rendezvous server.
    let ann_a = client_a
        .call(
            "bus.rendezvous.announce",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "relay_url": "https://relay.example.invalid",
                "direct_addrs": ["127.0.0.1:41001"],
                "ttl_ms": 60_000
            }),
        )
        .await
        .expect("peer A announce");
    assert_eq!(ann_a["ok"], json!(true));
    assert_eq!(ann_a["swarm_id_hash"], json!(&expected_hash));

    let ann_b = client_b
        .call(
            "bus.rendezvous.announce",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "direct_addrs": ["127.0.0.1:41002"]
            }),
        )
        .await
        .expect("peer B announce");
    assert_eq!(ann_b["ok"], json!(true));

    // Discover peers from peer B (full client-side Ed25519 verify_strict).
    let disc = client_b
        .call(
            "bus.rendezvous.discover",
            json!({
                "url": &url,
                "swarm_id": swarm_id
            }),
        )
        .await
        .expect("discover peers");
    assert_eq!(disc["swarm_id_hash"], json!(&expected_hash));
    let peers: Vec<PeerAnnouncement> =
        serde_json::from_value(disc["peers"].clone()).expect("parse PeerAnnouncement list");
    assert_eq!(peers.len(), 2);
    let discovered_ids: Vec<&str> = peers.iter().map(|p| p.peer_id.as_str()).collect();
    assert!(discovered_ids.contains(&peer_a.as_str()));
    assert!(discovered_ids.contains(&peer_b.as_str()));

    // Post two encrypted envelopes from peer A (including identical plaintext twice to confirm
    // fresh 12-byte CSPRNG nonces produce distinct ciphertexts!).
    let swarm_key = SwarmKey::generate();
    let key_hex = encode_hex_lower(swarm_key.as_bytes());
    let wrong_key = SwarmKey::generate();
    let wrong_key_hex = encode_hex_lower(wrong_key.as_bytes());

    let secret_payload = b"CONFIDENTIAL_SWARM_BOARD_PAYLOAD_9F8E7D6C";
    let payload_b64 = encode_base64(secret_payload);

    let post_1 = client_a
        .call(
            "bus.rendezvous.post",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "key_hex": &key_hex,
                "payload_b64": &payload_b64
            }),
        )
        .await
        .expect("post encrypted envelope 1");
    assert_eq!(post_1["seq"], json!(1u64));

    let post_2 = client_a
        .call(
            "bus.rendezvous.post",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "key_hex": &key_hex,
                "payload_b64": &payload_b64
            }),
        )
        .await
        .expect("post encrypted envelope 2");
    assert_eq!(post_2["seq"], json!(2u64));

    // Assert zero-knowledge property in RendezvousServer raw memory:
    // zero plaintext payload, zero plaintext swarm_id, zero SwarmKey hex.
    let raw_storage = server.inspect_raw_storage_bytes();
    assert!(
        !raw_storage
            .windows(secret_payload.len())
            .any(|w| w == secret_payload),
        "plaintext payload must NEVER appear in rendezvous server memory"
    );
    assert!(
        !raw_storage
            .windows(payload_b64.len())
            .any(|w| w == payload_b64.as_bytes()),
        "base64 plaintext payload must NEVER appear in rendezvous server memory"
    );
    assert!(
        !raw_storage
            .windows(swarm_id.len())
            .any(|w| w == swarm_id.as_bytes()),
        "plaintext swarm_id must NEVER appear in rendezvous server memory"
    );
    assert!(
        !raw_storage
            .windows(key_hex.len())
            .any(|w| w == key_hex.as_bytes()),
        "SwarmKey hex must NEVER appear in rendezvous server memory"
    );

    // Inspect raw envelopes JSON via the loopback server to confirm the two identical plaintexts
    // were sealed with DIFFERENT CSPRNG nonces and DIFFERENT ciphertexts.
    let raw_storage_str = String::from_utf8_lossy(&raw_storage);
    let nonce_matches: Vec<&str> = raw_storage_str
        .match_indices("\"nonce_b64\":\"")
        .map(|(idx, pat)| {
            let rest = &raw_storage_str[idx + pat.len()..];
            let end = rest.find('"').unwrap_or(rest.len());
            &rest[..end]
        })
        .collect();
    assert_eq!(nonce_matches.len(), 2, "expected 2 stored envelope nonces");
    assert_ne!(
        nonce_matches[0], nonce_matches[1],
        "each bus.rendezvous.post MUST use a fresh 12-byte CSPRNG nonce"
    );

    // `bus.rendezvous.poll` is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    expect_rpc_err(
        client_b
            .call(
                "bus.rendezvous.poll",
                json!({
                    "url": &url,
                    "swarm_id": swarm_id,
                    "key_hex": &key_hex
                }),
            )
            .await,
        RpcError::METHOD_NOT_FOUND,
    );

    // Verify posted zero-knowledge envelopes, incremental cursor, and AEAD fail-closed directly
    // via `RendezvousClient` + `open_rendezvous_envelope`.
    let rv_client = RendezvousClient::new(&url).expect("rv client");
    let swarm = SwarmId::from(swarm_id);
    let envelopes = rv_client
        .poll_envelopes(&swarm, 0)
        .await
        .expect("poll all envelopes");
    assert_eq!(envelopes.len(), 2);
    for (idx, item) in envelopes.iter().enumerate() {
        assert_eq!(item.seq, (idx + 1) as u64);
        assert_eq!(item.envelope.sender_peer.as_str(), peer_a.as_str());
        let decoded = open_rendezvous_envelope(
            &item.envelope,
            &swarm,
            swarm_key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )
        .expect("decrypt envelope");
        assert_eq!(decoded, secret_payload);
    }

    // Incremental cursor (`after_seq: 1`) returns only seq 2; `after_seq: 2` returns empty.
    let env_after_1 = rv_client
        .poll_envelopes(&swarm, 1)
        .await
        .expect("poll after_seq=1");
    assert_eq!(env_after_1.len(), 1);
    assert_eq!(env_after_1[0].seq, 2u64);

    let env_after_2 = rv_client
        .poll_envelopes(&swarm, 2)
        .await
        .expect("poll after_seq=2");
    assert!(env_after_2.is_empty());

    // Wrong SwarmKey MUST fail closed on AEAD decryption.
    let wrong_key_bytes = wrong_key.as_bytes();
    assert!(
        open_rendezvous_envelope(
            &envelopes[0].envelope,
            &swarm,
            wrong_key_bytes,
            &ChaCha20Poly1305Cipher,
        )
        .is_err(),
        "wrong SwarmKey must fail closed on AEAD decryption"
    );
    let _ = wrong_key_hex;

    // Fail-closed validation checks: bad key_hex (must not echo secret), bad base64,
    // non-loopback plaintext http://, traversal swarm_id, invalid announce ttl_ms.
    let bad_secret_sentinel = "nothex_secret_sentinel_00000000000000000000000000000000000000000";
    let bad_key_msg = expect_rpc_err(
        client_a
            .call(
                "bus.rendezvous.post",
                json!({
                    "url": &url,
                    "swarm_id": swarm_id,
                    "key_hex": bad_secret_sentinel,
                    "payload_b64": &payload_b64
                }),
            )
            .await,
        RpcError::INVALID_PARAMS,
    );
    assert!(
        !bad_key_msg.contains("sentinel"),
        "error message must never echo invalid key_hex material"
    );

    expect_rpc_err(
        client_a
            .call(
                "bus.rendezvous.post",
                json!({
                    "url": &url,
                    "swarm_id": swarm_id,
                    "key_hex": &key_hex,
                    "payload_b64": "not-valid-base64!!!"
                }),
            )
            .await,
        RpcError::INVALID_PARAMS,
    );

    expect_rpc_err(
        client_a
            .call(
                "bus.rendezvous.discover",
                json!({
                    "url": "http://rendezvous.example.invalid",
                    "swarm_id": swarm_id
                }),
            )
            .await,
        error_codes::INVALID_STATE,
    );

    expect_rpc_err(
        client_a
            .call(
                "bus.rendezvous.announce",
                json!({
                    "url": &url,
                    "swarm_id": "../traversal",
                    "ttl_ms": 60_000
                }),
            )
            .await,
        RpcError::INVALID_PARAMS,
    );

    for bad_ttl in [0u64, MAX_PEER_ANNOUNCEMENT_TTL_MS + 1] {
        expect_rpc_err(
            client_a
                .call(
                    "bus.rendezvous.announce",
                    json!({
                        "url": &url,
                        "swarm_id": swarm_id,
                        "ttl_ms": bad_ttl
                    }),
                )
                .await,
            RpcError::INVALID_PARAMS,
        );
    }

    daemon_a.shutdown().await;
    daemon_b.shutdown().await;
    server.shutdown().await;
}
