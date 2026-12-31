//! End-to-end integration tests for `[D74]` strict 5-layer orthogonal RPC namespace consolidation
//! and Layer-5 unified `Inbox` projection (ADR 0020, `PR-01`, `PR-02`, `PR-08`):
//! - `mesh.bus.id` canonical identity + fail-closed retirement of legacy `bus.*` / v1 rendezvous RPCs
//! - `session.set_tools` <-> `session.set_model` parity (and retired cache/file RPCs `[D92]`)
//! - `inbox.list` backwards-compatible `"approvals"` + `"pending_count"` alongside additive
//!   `"items"`, `"open_decisions_count"`, `"open_alerts_count"`, and fail-closed `kind` filtering.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{Clock, LocalApprovalScope};
use epsilon_daemon::layers_rpc::{
    ArchitectureLayer, LAYER_NAMESPACE_MAP, canonical_rpc_alias, rpc_architecture_layer,
};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, MultiProviderModelClient, OsWorkspaceFs, RpcClient, RpcClientError,
    RunningDaemon,
};
use epsilon_proto::{
    InboxItem, InboxItemKind, NodeTrustTier, PeerId, ProjectSlug, RemoteDispatchOp,
    RemoteDispatchRequest, RpcError, SwarmId, WorkspaceMode,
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

// -----------------------------------------------------------------------------
// 1. Layer-1 `mesh.bus.id` Canonical Identity & Retired Legacy `bus.*` Fail-Closed
// -----------------------------------------------------------------------------

#[tokio::test]
async fn mesh_bus_id_is_deterministic_and_retired_bus_rpcs_fail_closed() {
    let daemon = TestDaemon::start().await;
    let client = daemon.connect().await;

    let first = client
        .call("mesh.bus.id", json!({}))
        .await
        .expect("mesh.bus.id first");
    let second = client
        .call("mesh.bus.id", Value::Null)
        .await
        .expect("mesh.bus.id second");
    assert_eq!(first["peer_id"], second["peer_id"]);
    assert_eq!(first["public_key_hex"], second["public_key_hex"]);
    assert_eq!(first["key_path"], second["key_path"]);

    for retired in [
        "bus.id",
        "bus.cert.issue",
        "bus.cert.verify",
        "bus.rendezvous.announce",
        "bus.rendezvous.discover",
        "bus.rendezvous.post",
        "bus.rendezvous.poll",
        "mesh.cert.issue",
        "mesh.cert.verify",
        "mesh.rendezvous.announce",
        "mesh.rendezvous.discover",
        "mesh.rendezvous.post",
        "mesh.rendezvous.poll",
    ] {
        let err = expect_rpc_err(client.call(retired, json!({})).await, retired);
        assert_eq!(
            err.code,
            RpcError::METHOD_NOT_FOUND,
            "retired RPC '{retired}' must fail closed with METHOD_NOT_FOUND"
        );
    }

    daemon.shutdown().await;
}

// -----------------------------------------------------------------------------
// 4. Layer-2 `session.set_model` <-> `session.set_tools` Exact Parity
// -----------------------------------------------------------------------------

#[tokio::test]
async fn layer2_execution_shims_match_canonical_rpcs_fail_closed() {
    let daemon = TestDaemon::start().await;
    let client = daemon.connect().await;

    // Cover EVERY Layer-2 mapping in `LAYER_NAMESPACE_MAP` with both valid-shaped params
    // and malformed params (failing closed on schema).
    let layer2_cases: &[(&str, &str, Value, Value)] = &[(
        "session.set_model",
        "session.set_tools",
        json!({ "session_id": "nonexistent-session", "google_search": true }),
        json!({ "unknown_field": true }),
    )];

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
    let mut store = LocalApprovalScope::new(approvals_path.to_string_lossy().into_owned());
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
            &epsilon_proto::PeerId::from("local-approval-test-peer"),
            &LocalApprovalTestSigner,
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
    assert_eq!(info_after["legacy_shim_usage"]["total"], json!(2));

    let layers_info = client
        .call("layers.info", json!({}))
        .await
        .expect("layers.info");
    assert_eq!(
        layers_info["removal_threshold"],
        json!("TBD, measure first")
    );
    assert_eq!(layers_info["legacy_shim_usage"]["total"], json!(2));
    assert_eq!(
        canonical_rpc_alias("session.set_tools"),
        Some("session.set_model")
    );

    daemon.shutdown().await;
}

struct LocalApprovalTestSigner;
impl epsilon_core::SignatureSigner for LocalApprovalTestSigner {
    fn public_key_hex(&self) -> String {
        "local-approval-test-peer".to_owned()
    }
    fn sign(&self, _payload: &[u8]) -> String {
        "sig-local-approval-test".to_owned()
    }
}
