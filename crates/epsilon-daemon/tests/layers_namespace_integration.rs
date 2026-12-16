//! End-to-end integration tests for `[D74]` strict 5-layer orthogonal RPC namespace consolidation
//! and Layer-5 unified `Inbox` projection (ADR 0020, `PR-01`, `PR-02`, `PR-08`):
//! - `mesh.bus.id` <-> `bus.id` identity parity
//! - `mesh.cert.{issue,verify}` <-> `bus.cert.{issue,verify}` bidirectional interop
//! - `mesh.rendezvous.{announce,discover,post,poll}` <-> `bus.rendezvous.*` bidirectional interop
//! - `models.cache.*` & `models.files.*` <-> `gemini.cache.*` & `gemini.file.*` parity
//! - `inbox.list` backwards-compatible `"approvals"` + `"pending_count"` alongside additive
//!   `"items"`, `"open_decisions_count"`, `"open_alerts_count"`, and fail-closed `kind` filtering.
//!
//! Zero internet calls (`[D8]`): all rendezvous traffic hits an in-process loopback
//! `RendezvousServer` (`127.0.0.1:0`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_bus::{RendezvousServer, SwarmKey};
use epsilon_core::{ApprovalQueueStore, Clock, decode_base64, encode_base64, hash_swarm_id};
use epsilon_daemon::layers_rpc::{
    ArchitectureLayer, LAYER_NAMESPACE_MAP, canonical_rpc_alias, rpc_architecture_layer,
};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, MultiProviderModelClient, OsWorkspaceFs, RpcClient, RpcClientError,
    RunningDaemon,
};
use epsilon_proto::{
    InboxItem, InboxItemKind, NodeTrustTier, PeerId, ProjectSlug, RemoteDispatchOp,
    RemoteDispatchRequest, RpcError, SignedJoinCert, SwarmId, WorkspaceMode,
};
use serde_json::{Value, json};
use tempfile::TempDir;

// -----------------------------------------------------------------------------
// Deterministic Clock & Test Daemon Harness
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
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct TestDaemon {
    _tmp: TempDir,
    home_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<RunningDaemon>,
}

impl TestDaemon {
    async fn start() -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let home_dir = tmp.path().join("home");
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_model(Arc::new(MultiProviderModelClient::new(None, None)));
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
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_model(Arc::new(MultiProviderModelClient::new(None, None)))
            .with_clock(clock);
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

fn expect_rpc_err(res: Result<Value, RpcClientError>, context: &str) -> RpcError {
    match res {
        Err(RpcClientError::Rpc {
            code,
            message,
            data,
        }) => RpcError {
            code,
            message,
            data,
        },
        other => panic!("expected RpcClientError::Rpc for {context}, got {other:?}"),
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

// -----------------------------------------------------------------------------
// 1. Layer-1 `mesh.bus.id` <-> `bus.id` Identity Parity
// -----------------------------------------------------------------------------

#[tokio::test]
async fn mesh_bus_id_matches_legacy_bus_id_exactly() {
    let daemon = TestDaemon::start().await;
    let client = daemon.connect().await;

    let mesh_id = client
        .call("mesh.bus.id", json!({}))
        .await
        .expect("mesh.bus.id");
    let legacy_id = client.call("bus.id", json!({})).await.expect("bus.id");

    assert_eq!(mesh_id["peer_id"], legacy_id["peer_id"]);
    assert_eq!(mesh_id["public_key_hex"], legacy_id["public_key_hex"]);
    assert_eq!(mesh_id["key_path"], legacy_id["key_path"]);
    assert_eq!(canonical_rpc_alias("bus.id"), Some("mesh.bus.id"));
    assert_eq!(
        rpc_architecture_layer("mesh.bus.id"),
        Some(ArchitectureLayer::MeshTransport)
    );

    daemon.shutdown().await;
}

// -----------------------------------------------------------------------------
// 2. Layer-1 `mesh.cert.{issue,verify}` <-> `bus.cert.{issue,verify}` Interop
// -----------------------------------------------------------------------------

#[tokio::test]
async fn mesh_cert_and_legacy_bus_cert_interoperate_bidirectionally() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let daemon = TestDaemon::start_with_clock(clock).await;
    let client = daemon.connect().await;

    let peer_id = client
        .call("mesh.bus.id", json!({}))
        .await
        .expect("mesh.bus.id")["peer_id"]
        .as_str()
        .expect("peer_id string")
        .to_owned();

    // Direction A: issue via canonical `mesh.cert.issue`, verify via legacy `bus.cert.verify`.
    let issued_mesh = client
        .call(
            "mesh.cert.issue",
            json!({
                "swarm_id": "layer-interop",
                "project": "epsilon",
                "peer_id": &peer_id,
                "role": "worker",
                "ttl_ms": 60_000,
            }),
        )
        .await
        .expect("mesh.cert.issue");
    let cert_from_mesh: SignedJoinCert =
        serde_json::from_value(issued_mesh["cert"].clone()).expect("deserialize cert");
    let ca_pk_mesh = issued_mesh["ca_public_key_hex"]
        .as_str()
        .expect("ca_public_key_hex")
        .to_owned();

    let verified_by_legacy = client
        .call(
            "bus.cert.verify",
            json!({
                "cert": &cert_from_mesh,
                "transport_peer_id": &peer_id,
                "swarm_id": "layer-interop",
                "project": "epsilon",
                "ca_public_key_hex": &ca_pk_mesh,
            }),
        )
        .await
        .expect("bus.cert.verify on mesh-issued cert");
    assert_eq!(verified_by_legacy["valid"], json!(true));
    assert_eq!(verified_by_legacy["role"], json!("worker"));

    // Direction B: issue via legacy `bus.cert.issue`, verify via canonical `mesh.cert.verify`.
    let issued_legacy = client
        .call(
            "bus.cert.issue",
            json!({
                "swarm_id": "layer-interop",
                "project": "epsilon",
                "peer_id": &peer_id,
                "role": "coordinator",
                "ttl_ms": 60_000,
            }),
        )
        .await
        .expect("bus.cert.issue");
    assert_eq!(issued_legacy["ca_public_key_hex"], json!(ca_pk_mesh));
    let cert_from_legacy: SignedJoinCert =
        serde_json::from_value(issued_legacy["cert"].clone()).expect("deserialize legacy cert");

    let verified_by_mesh = client
        .call(
            "mesh.cert.verify",
            json!({
                "cert": &cert_from_legacy,
                "transport_peer_id": &peer_id,
                "swarm_id": "layer-interop",
                "project": "epsilon",
            }),
        )
        .await
        .expect("mesh.cert.verify on legacy-issued cert");
    assert_eq!(verified_by_mesh["valid"], json!(true));
    assert_eq!(verified_by_mesh["role"], json!("coordinator"));

    // Fail-closed parity: invalid TTL rejected identically on both methods (`PR-08`).
    let bad_params = json!({
        "swarm_id": "layer-interop",
        "peer_id": &peer_id,
        "role": "worker",
        "ttl_ms": 0,
    });
    let err_mesh = expect_rpc_err(
        client.call("mesh.cert.issue", bad_params.clone()).await,
        "mesh.cert.issue ttl=0",
    );
    let err_legacy = expect_rpc_err(
        client.call("bus.cert.issue", bad_params).await,
        "bus.cert.issue ttl=0",
    );
    assert_eq!(err_mesh.code, RpcError::INVALID_PARAMS);
    assert_eq!(err_mesh.code, err_legacy.code);
    assert_eq!(err_mesh.message, err_legacy.message);

    daemon.shutdown().await;
}

// -----------------------------------------------------------------------------
// 3. Layer-1 `mesh.rendezvous.*` <-> `bus.rendezvous.*` Interop
// -----------------------------------------------------------------------------

#[tokio::test]
async fn mesh_rendezvous_and_legacy_bus_rendezvous_interoperate_seamlessly() {
    let server = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous server");
    let url = server.base_url();

    let daemon_a = TestDaemon::start().await;
    let daemon_b = TestDaemon::start().await;
    let client_a = daemon_a.connect().await;
    let client_b = daemon_b.connect().await;

    let peer_a = client_a
        .call("mesh.bus.id", json!({}))
        .await
        .expect("peer A id")["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let peer_b = client_b.call("bus.id", json!({})).await.expect("peer B id")["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let swarm_id = "layer1-rendezvous-interop";
    let expected_hash = hash_swarm_id(&SwarmId::from(swarm_id));

    // Daemon A announces via canonical `mesh.rendezvous.announce`.
    let ann_a = client_a
        .call(
            "mesh.rendezvous.announce",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "direct_addrs": ["127.0.0.1:42001"],
                "ttl_ms": 60_000,
            }),
        )
        .await
        .expect("mesh.rendezvous.announce");
    assert_eq!(ann_a["swarm_id_hash"], json!(expected_hash));

    // Daemon B announces via legacy `bus.rendezvous.announce`.
    let ann_b = client_b
        .call(
            "bus.rendezvous.announce",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "direct_addrs": ["127.0.0.1:42002"],
                "ttl_ms": 60_000,
            }),
        )
        .await
        .expect("bus.rendezvous.announce");
    assert_eq!(ann_b["swarm_id_hash"], json!(expected_hash));

    // Discover via BOTH `mesh.rendezvous.discover` and `bus.rendezvous.discover` and assert parity.
    let disc_mesh = client_a
        .call(
            "mesh.rendezvous.discover",
            json!({ "url": &url, "swarm_id": swarm_id }),
        )
        .await
        .expect("mesh.rendezvous.discover");
    let disc_legacy = client_b
        .call(
            "bus.rendezvous.discover",
            json!({ "url": &url, "swarm_id": swarm_id }),
        )
        .await
        .expect("bus.rendezvous.discover");
    assert_eq!(disc_mesh, disc_legacy);

    let peers = disc_mesh["peers"].as_array().expect("peers array");
    let discovered_ids: Vec<&str> = peers
        .iter()
        .map(|p| p["peer_id"].as_str().expect("peer_id"))
        .collect();
    assert!(discovered_ids.contains(&peer_a.as_str()));
    assert!(discovered_ids.contains(&peer_b.as_str()));

    // Encrypted envelope interop: post via `mesh.rendezvous.post`, poll via `bus.rendezvous.poll`,
    // and vice versa.
    let key = SwarmKey::from_bytes([0x5a; 32]);
    let key_hex = encode_hex_lower(key.as_bytes());
    let msg_from_a = b"canonical mesh payload";
    let msg_from_b = b"legacy bus payload";

    let post_a = client_a
        .call(
            "mesh.rendezvous.post",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "key_hex": &key_hex,
                "payload_b64": encode_base64(msg_from_a),
            }),
        )
        .await
        .expect("mesh.rendezvous.post");
    let seq_a = post_a["seq"].as_u64().expect("seq_a");

    let post_b = client_b
        .call(
            "bus.rendezvous.post",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "key_hex": &key_hex,
                "payload_b64": encode_base64(msg_from_b),
            }),
        )
        .await
        .expect("bus.rendezvous.post");
    let seq_b = post_b["seq"].as_u64().expect("seq_b");
    assert!(seq_b > seq_a);

    // `bus.rendezvous.poll` is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    let retired_legacy_poll = expect_rpc_err(
        client_b
            .call(
                "bus.rendezvous.poll",
                json!({
                    "url": &url,
                    "swarm_id": swarm_id,
                    "key_hex": &key_hex,
                    "after_seq": 0,
                }),
            )
            .await,
        "retired bus.rendezvous.poll",
    );
    assert_eq!(retired_legacy_poll.code, RpcError::METHOD_NOT_FOUND);

    // Tracked deprecated `mesh.rendezvous.poll` shim (pending Wave 2C CLI removal) still decrypts
    // both envelopes cleanly AND increments its zero-token atomic usage counter!
    let poll_via_mesh = client_a
        .call(
            "mesh.rendezvous.poll",
            json!({
                "url": &url,
                "swarm_id": swarm_id,
                "key_hex": &key_hex,
                "after_seq": 0,
            }),
        )
        .await
        .expect("mesh.rendezvous.poll");

    let envelopes = poll_via_mesh["envelopes"]
        .as_array()
        .expect("envelopes array");
    assert_eq!(envelopes.len(), 2);
    assert_eq!(
        decode_base64(envelopes[0]["payload_b64"].as_str().unwrap()).unwrap(),
        msg_from_a
    );
    assert_eq!(
        decode_base64(envelopes[1]["payload_b64"].as_str().unwrap()).unwrap(),
        msg_from_b
    );

    // Verify zero-token atomic shim counters in `daemon.info` and `layers.info` (ADR 0021 OPP-13).
    let info_a = client_a
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info A");
    assert_eq!(
        info_a["legacy_shim_usage"]["removal_threshold"],
        json!("TBD, measure first")
    );
    assert_eq!(
        info_a["legacy_shim_usage"]["counts"]["mesh.rendezvous.poll"],
        json!(1)
    );
    let info_b = client_b
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info B");
    assert_eq!(
        info_b["legacy_shim_usage"]["counts"]["bus.rendezvous.post"],
        json!(1)
    );
    assert_eq!(
        info_b["legacy_shim_usage"]["counts"]["bus.rendezvous.announce"],
        json!(1)
    );
    assert_eq!(
        info_b["legacy_shim_usage"]["counts"]["bus.rendezvous.discover"],
        json!(1)
    );
    let layers_b = client_b
        .call("layers.info", json!({}))
        .await
        .expect("layers.info B");
    assert_eq!(layers_b["removal_threshold"], json!("TBD, measure first"));
    assert_eq!(
        layers_b["legacy_shim_usage"]["counts"]["bus.rendezvous.post"],
        json!(1)
    );

    daemon_a.shutdown().await;
    daemon_b.shutdown().await;
    server.shutdown().await;
}

// -----------------------------------------------------------------------------
// 4. Layer-2 `models.cache.*` & `models.files.*` <-> `gemini.*` Exact Parity
// -----------------------------------------------------------------------------

#[tokio::test]
async fn models_cache_and_files_rpcs_match_gemini_shims_fail_closed() {
    let daemon = TestDaemon::start().await;
    let client = daemon.connect().await;

    // Cover EVERY Layer-2 mapping in `LAYER_NAMESPACE_MAP` with both valid-shaped params
    // (failing closed on unconfigured provider) and malformed params (failing closed on schema).
    let layer2_cases: &[(&str, &str, Value, Value)] = &[
        (
            "models.cache.create",
            "gemini.cache.create",
            json!({
                "model": "gemini-2.5-pro",
                "system_prompt": "test",
                "ttl_seconds": 300,
            }),
            json!({ "unknown_field": true }),
        ),
        (
            "models.cache.get",
            "gemini.cache.get",
            json!({ "name": "cachedContents/abc123" }),
            json!({ "unknown_field": true }),
        ),
        (
            "models.cache.list",
            "gemini.cache.list",
            json!({}),
            json!({ "unknown_field": true }),
        ),
        (
            "models.cache.update_ttl",
            "gemini.cache.update_ttl",
            json!({ "name": "cachedContents/abc123", "ttl_seconds": 600 }),
            json!({ "unknown_field": true }),
        ),
        (
            "models.cache.delete",
            "gemini.cache.delete",
            json!({ "name": "cachedContents/abc123" }),
            json!({ "unknown_field": true }),
        ),
        (
            "models.files.upload",
            "gemini.file.upload",
            json!({ "path": "/nonexistent/example.txt", "mime_type": "text/plain" }),
            json!({ "unknown_field": true }),
        ),
        (
            "models.files.get",
            "gemini.file.get",
            json!({ "name": "files/abc123" }),
            json!({ "unknown_field": true }),
        ),
        (
            "models.files.list",
            "gemini.file.list",
            json!({}),
            json!({ "unknown_field": true }),
        ),
        (
            "models.files.delete",
            "gemini.file.delete",
            json!({ "name": "files/abc123" }),
            json!({ "unknown_field": true }),
        ),
        (
            "session.set_model",
            "session.set_tools",
            json!({ "session_id": "nonexistent-session", "google_search": true }),
            json!({ "unknown_field": true }),
        ),
    ];

    let mapped_layer2_count = LAYER_NAMESPACE_MAP
        .iter()
        .filter(|e| e.layer == ArchitectureLayer::Execution)
        .count();
    assert_eq!(
        layer2_cases.len(),
        mapped_layer2_count,
        "test must cover every Layer-2 alias in LAYER_NAMESPACE_MAP"
    );

    for &(canonical, legacy, ref valid_shaped_params, ref invalid_params) in layer2_cases {
        assert_eq!(canonical_rpc_alias(legacy), Some(canonical));
        assert_eq!(
            rpc_architecture_layer(canonical),
            Some(ArchitectureLayer::Execution)
        );

        // Unconfigured provider fail-closed parity (never METHOD_NOT_FOUND).
        let canonical_err = expect_rpc_err(
            client.call(canonical, valid_shaped_params.clone()).await,
            canonical,
        );
        let legacy_err = expect_rpc_err(
            client.call(legacy, valid_shaped_params.clone()).await,
            legacy,
        );
        assert_ne!(
            canonical_err.code,
            RpcError::METHOD_NOT_FOUND,
            "{canonical} must be wired in DaemonState dispatch"
        );
        assert_eq!(
            canonical_err.code, legacy_err.code,
            "code parity for {canonical}"
        );
        assert_eq!(
            canonical_err.message, legacy_err.message,
            "message parity for {canonical}"
        );

        // Unknown-field schema rejection parity (`PR-08`).
        let canonical_bad = expect_rpc_err(
            client.call(canonical, invalid_params.clone()).await,
            canonical,
        );
        let legacy_bad = expect_rpc_err(client.call(legacy, invalid_params.clone()).await, legacy);
        assert_eq!(canonical_bad.code, RpcError::INVALID_PARAMS);
        assert_eq!(canonical_bad.code, legacy_bad.code);
        assert_eq!(canonical_bad.message, legacy_bad.message);
    }

    daemon.shutdown().await;
}

// -----------------------------------------------------------------------------
// 5. Layer-5 Unified `inbox.list` Projection & Fail-Closed `kind` Filter
// -----------------------------------------------------------------------------

#[tokio::test]
async fn inbox_list_returns_backwards_compatible_and_additive_unified_fields() {
    let clock = Arc::new(ManualClock::new(1_700_000_100_000));
    let daemon = TestDaemon::start_with_clock(clock).await;
    let client = daemon.connect().await;

    // Empty inbox still returns both legacy and additive fields cleanly.
    let empty = client
        .call("inbox.list", json!({}))
        .await
        .expect("empty inbox.list");
    assert_eq!(empty["approvals"], json!([]));
    assert_eq!(empty["pending_count"], json!(0));
    assert_eq!(empty["open_decisions_count"], json!(0));
    assert_eq!(empty["open_alerts_count"], json!(0));
    assert_eq!(empty["items"], json!([]));

    // Seed one durable pending approval in `<home>/mesh/approvals.jsonl` so `inbox.list`
    // projects a real Layer-4 Governance Approval into Layer-5 unified `items`.
    let mesh_dir = daemon.home_dir.join("mesh");
    fs::create_dir_all(&mesh_dir).expect("create mesh dir");
    let approvals_path = mesh_dir.join("approvals.jsonl");
    let fs_seam = OsWorkspaceFs::new();
    let mut store = ApprovalQueueStore::new(approvals_path.to_string_lossy().into_owned());
    let requester_peer = PeerId::from("a".repeat(64));
    let target_peer = PeerId::from("b".repeat(64));
    let swarm_id = SwarmId::from("sw-inbox");
    let project = ProjectSlug::from("epsilon");
    let request = RemoteDispatchRequest {
        dispatch_id: "disp-inbox-1".to_owned(),
        requester_peer: requester_peer.clone(),
        target_peer,
        swarm_id: swarm_id.clone(),
        project: project.clone(),
        op: RemoteDispatchOp::SpawnMember {
            swarm_id: swarm_id.clone(),
            project: project.clone(),
            member_name: "worker-a".to_owned(),
            brief: "verify layers".to_owned(),
            model: None,
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        },
        issued_at_ms: 1_700_000_100_000,
        expires_at_ms: 1_700_000_200_000,
        payload_sha256_hex: "0".repeat(64),
        signature_hex: "1".repeat(128),
    };
    store
        .enqueue_pending(
            &fs_seam,
            "appr-inbox-1",
            "dev-server",
            NodeTrustTier::DevServer,
            request,
            1_700_000_100_000,
        )
        .await
        .expect("enqueue pending approval");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mesh_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 mesh dir");
        fs::set_permissions(&approvals_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 approvals.jsonl");
    }

    // Unfiltered `inbox.list` returns legacy fields AND unified `items`.
    let full = client
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("populated inbox.list");
    assert_eq!(full["pending_count"], json!(1));
    assert_eq!(full["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(full["open_decisions_count"], json!(0));
    assert_eq!(full["open_alerts_count"], json!(0));
    let items: Vec<InboxItem> =
        serde_json::from_value(full["items"].clone()).expect("deserialize inbox items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].item_id, "approval:appr-inbox-1");
    assert_eq!(items[0].kind, InboxItemKind::Approval);
    assert_eq!(items[0].approval_id.as_deref(), Some("appr-inbox-1"));
    assert_eq!(items[0].status, "pending");
    assert_eq!(items[0].swarm_id, Some(swarm_id));
    assert_eq!(items[0].project, Some(project));

    // `kind: "approval"` keeps the approval item.
    let only_approvals = client
        .call("inbox.list", json!({ "kind": "approval" }))
        .await
        .expect("inbox.list kind=approval");
    assert_eq!(only_approvals["items"].as_array().unwrap().len(), 1);
    assert_eq!(only_approvals["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(only_approvals["pending_count"], json!(1));

    // `kind: "decision_request"` and `kind: "alert"` filter `items` cleanly while leaving
    // backwards-compatible `approvals` and `pending_count` intact (`PR-02`).
    for kind in ["decision_request", "alert"] {
        let filtered = client
            .call("inbox.list", json!({ "kind": kind }))
            .await
            .expect("inbox.list filtered");
        assert_eq!(filtered["items"], json!([]));
        assert_eq!(filtered["approvals"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["pending_count"], json!(1));
    }

    // Invalid `kind` filter MUST fail closed with `INVALID_PARAMS` (`PR-08`).
    for bad_kind in ["", "unknown", "Approval", "system_alert"] {
        let err = expect_rpc_err(
            client.call("inbox.list", json!({ "kind": bad_kind })).await,
            bad_kind,
        );
        assert_eq!(err.code, RpcError::INVALID_PARAMS);
    }

    daemon.shutdown().await;
}

// -----------------------------------------------------------------------------
// 6. Deprecated `session.set_tools` -> `session.set_model` Alias + Usage Counters (OPP-13)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn session_set_tools_alias_routes_to_set_model_and_records_shim_counters() {
    let daemon = TestDaemon::start().await;
    let client = daemon.connect().await;

    let ws = daemon._tmp.path().join("ws");
    fs::create_dir_all(&ws).expect("mkdir ws");

    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws.to_str().unwrap(),
                "title": "shim counter test",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();

    // Calling canonical `session.set_model` MUST NOT increment `session.set_tools` counter.
    let set_model_resp = client
        .call(
            "session.set_model",
            json!({
                "session_id": &sid,
                "google_search": true,
            }),
        )
        .await
        .expect("session.set_model");
    assert_eq!(set_model_resp["model"]["google_search"], json!(true));

    let info_before = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info before");
    assert_eq!(
        info_before["legacy_shim_usage"]["counts"]["session.set_tools"],
        json!(0)
    );

    // Calling deprecated alias `session.set_tools` folds onto `session.set_model` AND records
    // usage in both `daemon.info` and `layers.info` with threshold `"TBD, measure first"`.
    let set_tools_resp = client
        .call(
            "session.set_tools",
            json!({
                "session_id": &sid,
                "url_context": true,
                "code_execution": true,
            }),
        )
        .await
        .expect("session.set_tools");
    assert_eq!(set_tools_resp["session_id"], json!(&sid));
    assert_eq!(set_tools_resp["model"]["google_search"], json!(true));
    assert_eq!(set_tools_resp["model"]["url_context"], json!(true));
    assert_eq!(set_tools_resp["model"]["code_execution"], json!(true));

    // Empty `session.set_tools` still fails closed with exact INVALID_PARAMS error.
    let empty_err = expect_rpc_err(
        client
            .call("session.set_tools", json!({ "session_id": &sid }))
            .await,
        "empty session.set_tools",
    );
    assert_eq!(empty_err.code, RpcError::INVALID_PARAMS);

    // Invoke one `bus.*` and one `gemini.*` shim to verify multi-shim zero-token counting.
    let _ = client.call("bus.id", json!({})).await.expect("bus.id");
    let _ = client.call("gemini.cache.list", json!({})).await;

    let info_after = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info after");
    assert_eq!(
        info_after["legacy_shim_usage"]["removal_threshold"],
        json!("TBD, measure first")
    );
    assert_eq!(
        info_after["legacy_shim_usage"]["counts"]["session.set_tools"],
        json!(2)
    );
    assert_eq!(
        info_after["legacy_shim_usage"]["counts"]["bus.id"],
        json!(1)
    );
    assert_eq!(
        info_after["legacy_shim_usage"]["counts"]["gemini.cache.list"],
        json!(1)
    );
    assert_eq!(info_after["legacy_shim_usage"]["total"], json!(4));

    let layers_info = client
        .call("layers.info", json!({}))
        .await
        .expect("layers.info");
    assert_eq!(
        layers_info["removal_threshold"],
        json!("TBD, measure first")
    );
    assert_eq!(layers_info["legacy_shim_usage"]["total"], json!(4));
    assert_eq!(
        canonical_rpc_alias("session.set_tools"),
        Some("session.set_model")
    );

    daemon.shutdown().await;
}
