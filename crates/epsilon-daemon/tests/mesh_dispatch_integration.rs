//! Hermetic offline loopback integration tests for Wave 5 Slice 5c:
//! - Live two-daemon + three-daemon Personal Mesh E2E over `IrohBusTransport` (`ALPN_DISPATCH`)
//! - `dev-server` -> `laptop` (`OwnerDevice`) remote `swarm.add --node laptop` -> `inbox.list`
//!   (`PendingApproval`) -> duplicate `dispatch_id` idempotency (no duplicate inbox row) ->
//!   `inbox.approve` -> isolated worktree worker spawned on `laptop` -> duplicate `dispatch_id`
//!   across daemon restart returns cached `Admitted` without spawning a second worker
//! - Remote `PR-09` dirty-worktree guard: `swarm.kill` on dirty worktree returns
//!   `DirtyWorktreeBlocked` preserving uncommitted changes; `force: true` succeeds
//! - Local-only `0600` `policy.set` per-project `auto` admits subsequent `dev-server` dispatch
//!   (routed via `--node-selector`) without prompting
//! - `policy.set` refuses `default_ephemeral_vm = auto`, `default_unknown != off`, and
//!   `per_peer[ephemeral_vm] = auto` on `OwnerDevice`
//! - `EphemeralVm` pivot attempt over live `ALPN_DISPATCH` denied fail-closed even when project
//!   policy is `auto` (`[D68]`, `[D70]`, `PR-08`, `PR-09`, ADR 0019).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_bus::{Ed25519KeyPair, Ed25519KeyPairExt};
use epsilon_core::{
    BusTransport, Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    sign_dispatch_ack, sign_dispatch_request,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError, error_codes};
use epsilon_proto::{
    ALPN_DISPATCH, DispatchAck, DispatchAckStatus, DispatchWireFrame, MemberState,
    NodeCapabilities, PeerId, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, SignedNodeCert,
    StreamScope, SwarmId, TokenUsage, WorkspaceMode,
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
                    prompt_tokens: 12,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 6,
                    total_tokens: 18,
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
    model: Arc<dyn ModelClient>,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>, model_reply: &str) -> Self {
        Self::start_inner(clock, model_reply, false).await
    }

    async fn start_with_default_supervisor(clock: Arc<ManualClock>, model_reply: &str) -> Self {
        Self::start_inner(clock, model_reply, true).await
    }

    async fn start_inner(
        clock: Arc<ManualClock>,
        model_reply: &str,
        enable_supervisor: bool,
    ) -> Self {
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
        std::fs::write(repo_dir.join("README.md"), "# epsilon\n").expect("write readme");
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
        let mut cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::clone(&model));
        if !enable_supervisor {
            cfg = cfg.with_enable_iroh_inbound_supervisor(false);
        }
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();
        Self {
            _tmp: tmp,
            home_dir,
            repo_dir,
            socket_path,
            model,
            running: Some(running),
        }
    }

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown before restart");
        }
        let cfg = DaemonConfig::for_home_dir(&self.home_dir)
            .with_clock(clock)
            .with_model(Arc::clone(&self.model))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.running = Some(server.spawn());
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

/// Event-driven helper: wait for one `ALPN_DISPATCH` frame on `node`'s live `IrohBusTransport`
/// and handle it through `DaemonState::handle_dispatch_frame` (zero sleeps!).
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

#[tokio::test]
async fn live_two_daemon_dispatch_approval_dedup_pr09_policy_and_ephemeral_pivot_e2e() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut laptop = TestNode::start(Arc::clone(&clock), "laptop worker done").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev coordinator done").await;
    let vm = TestNode::start(Arc::clone(&clock), "vm worker done").await;

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;
    let rpc_vm = vm.client().await;

    // 1. Pair `laptop` (OwnerDevice) + `dev-server` (DevServer, can_enroll_ephemeral=true)
    //    + delegated `ephemeral-vm` (EphemeralVm scoped to ["epsilon"]) over live loopback QUIC.
    let init_laptop = rpc_laptop
        .call(
            "mesh.init",
            json!({
                "label": "laptop",
                "capabilities": NodeCapabilities {
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    tags: vec!["laptop-gui".to_owned()],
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
    assert!(!addrs_laptop.is_empty());

    let peer_dev = PeerId::from(
        rpc_dev
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id dev")["peer_id"]
            .as_str()
            .unwrap(),
    );
    let peer_vm = PeerId::from(
        rpc_vm
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id vm")["peer_id"]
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
                "can_enroll_ephemeral": true,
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
    // Ensure dev has laptop's capabilities + direct_addrs registered in dev's PeerStore.
    let laptop_cert: SignedNodeCert =
        serde_json::from_value(init_laptop["node_cert"].clone()).expect("laptop cert");
    rpc_dev
        .call(
            "mesh.pair",
            json!({
                "cert": laptop_cert,
                "direct_addrs": addrs_laptop,
                "capabilities": NodeCapabilities {
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    tags: vec!["laptop-gui".to_owned()],
                    has_gui: true,
                    has_gpu: false,
                    can_enroll_ephemeral: false,
                }
            }),
        )
        .await
        .expect("pair laptop caps on dev");

    // Delegate-enroll `ephemeral-vm` from `dev-server` scoped strictly to project "epsilon".
    let inv_vm = rpc_dev
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_vm,
                "label": "ephemeral-vm",
                "trust_tier": "ephemeral_vm",
                "allowed_projects": ["epsilon"],
                "ttl_ms": 600_000,
            }),
        )
        .await
        .expect("delegated invite vm");
    let joined_vm = rpc_vm
        .call("mesh.join", json!({ "token": inv_vm["token"] }))
        .await
        .expect("join vm");
    let addrs_vm: Vec<String> = serde_json::from_value(joined_vm["bound_addrs"].clone()).unwrap();
    let cert_vm: SignedNodeCert =
        serde_json::from_value(inv_vm["token"]["issued_cert"].clone()).unwrap();
    rpc_laptop
        .call(
            "mesh.pair",
            json!({
                "cert": cert_vm,
                "direct_addrs": addrs_vm,
            }),
        )
        .await
        .expect("pair vm on laptop");
    rpc_vm
        .call(
            "mesh.pair",
            json!({
                "cert": laptop_cert,
                "direct_addrs": addrs_laptop,
            }),
        )
        .await
        .expect("pair laptop on vm");

    // Register project "epsilon" on BOTH laptop and dev-server, and create swarm on dev-server.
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

    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-mesh-5c",
                "title": "Mesh Dispatch E2E",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create dev");

    // Reject remote swarm.add with workspace_mode="inherit" fail-closed!
    let inherit_err = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-5c",
                "name": "bad-inherit",
                "workspace_mode": "inherit",
                "node": "laptop",
                "brief": "should fail",
            }),
        )
        .await
        .expect_err("inherit must fail closed on remote dispatch");
    assert!(matches!(inherit_err, RpcClientError::Rpc { .. }));

    // 2. `dev-server` dispatches `swarm.add --node laptop` -> lands in `laptop` inbox as `PendingApproval`!
    let (add_res, first_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-5c",
                "name": "laptop-worker-1",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "Inspect local workspace",
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let add_val = add_res.expect("remote swarm.add");
    let dispatch_id = add_val["dispatch_id"].as_str().unwrap().to_owned();
    assert_eq!(add_val["target_peer"], json!(peer_laptop));
    assert_eq!(add_val["members"][0]["host_peer"], json!(peer_laptop));
    let approval_id = match &first_ack.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id.clone(),
        other => panic!("expected PendingApproval, got {other:?}"),
    };
    assert_eq!(
        add_val["ack"]["status"]["status"],
        json!("pending_approval")
    );
    assert_eq!(add_val["ack"]["status"]["approval_id"], json!(approval_id));

    // Verify `laptop` inbox.list shows exactly 1 pending approval and file mode is 0600 on Unix.
    let inbox_val = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list");
    assert_eq!(inbox_val["pending_count"], json!(1));
    assert_eq!(inbox_val["approvals"][0]["approval_id"], json!(approval_id));
    let original_req: RemoteDispatchRequest =
        serde_json::from_value(inbox_val["approvals"][0]["request"].clone()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(laptop.home_dir.join("mesh/approvals.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "approvals.jsonl must be 0600");
    }

    // 3. Re-delivering the EXACT same `dispatch_id` while pending MUST NOT create a duplicate inbox row!
    let dev_transport = dev.state().iroh_transport().await.expect("dev transport");
    let dup_wire = serde_json::to_vec(&DispatchWireFrame::Request(original_req.clone())).unwrap();
    dev_transport
        .send_scoped_frame(
            &peer_laptop,
            ALPN_DISPATCH,
            StreamScope::MeshControl,
            &dup_wire,
        )
        .await
        .expect("send duplicate pending request");
    let dup_pending_ack = recv_and_handle_one_dispatch(&laptop).await;
    assert_eq!(
        dup_pending_ack.status, first_ack.status,
        "duplicate pending dispatch must return identical approval_id"
    );
    let inbox_after_dup = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list after dup");
    assert_eq!(inbox_after_dup["approvals"].as_array().unwrap().len(), 1);

    // 4. `laptop` approves via `inbox.approve` -> spawns isolated worktree worker on `laptop`!
    let approve_val = rpc_laptop
        .call(
            "inbox.approve",
            json!({
                "approval_id": approval_id,
                "mode": "once",
            }),
        )
        .await
        .expect("inbox.approve");
    assert_eq!(approve_val["approval"]["status"], json!("approved_once"));
    assert_eq!(approve_val["ack"]["status"]["status"], json!("admitted"));
    let admitted_ack: DispatchAck = serde_json::from_value(approve_val["ack"].clone()).unwrap();
    let admitted_session_id = approve_val["ack"]["status"]["session_id"]
        .as_str()
        .expect("admitted session_id")
        .to_owned();

    // Verify isolated worktree exists on laptop and is NOT the base repo path!
    let laptop_status = rpc_laptop
        .call("swarm.status", json!({ "swarm_id": "sw-mesh-5c" }))
        .await
        .expect("laptop swarm.status");
    let laptop_worker = &laptop_status["roster"]["members"]["laptop-worker-1"];
    assert_eq!(laptop_worker["workspace_mode"], json!("worktree"));
    assert!(laptop_worker.get("host_peer").is_none());
    let worker_ws_path = PathBuf::from(laptop_worker["workspace_path"].as_str().unwrap());
    assert_ne!(worker_ws_path, laptop.repo_dir);
    assert!(worker_ws_path.is_dir(), "isolated git worktree must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(laptop.home_dir.join("mesh/dispatch_dedup.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "dispatch_dedup.jsonl must be 0600");
    }

    // Drain async ack on `dev-server` so remote proxy reconciles its `session_id` & `Working` state.
    let dev_ack_wait = dev
        .state()
        .wait_for_dispatch_ack(&peer_laptop, &dispatch_id, 5_000)
        .await
        .expect("dev wait ack");
    assert_eq!(dev_ack_wait, Some(admitted_ack.clone()));
    let dev_status = rpc_dev
        .call("swarm.status", json!({ "swarm_id": "sw-mesh-5c" }))
        .await
        .expect("dev swarm.status");
    assert_eq!(
        dev_status["roster"]["members"]["laptop-worker-1"]["session_id"],
        json!(admitted_session_id)
    );

    // 5. Restart `laptop` daemon and re-deliver duplicate `dispatch_id` -> MUST return exact cached
    //    `Admitted` ack WITHOUT spawning a second worker!
    laptop.restart(Arc::clone(&clock)).await;
    let rpc_laptop = laptop.client().await;
    // Update dev's PeerStore with laptop's new bound socket after restart.
    let laptop_status_mesh = rpc_laptop
        .call("mesh.status", json!({}))
        .await
        .expect("laptop mesh.status after restart");
    let new_laptop_addrs: Vec<String> =
        serde_json::from_value(laptop_status_mesh["bound_addrs"].clone()).unwrap();
    rpc_dev
        .call(
            "mesh.pair",
            json!({
                "cert": laptop_cert,
                "direct_addrs": new_laptop_addrs,
                "capabilities": NodeCapabilities {
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    tags: vec!["laptop-gui".to_owned()],
                    has_gui: true,
                    has_gpu: false,
                    can_enroll_ephemeral: false,
                }
            }),
        )
        .await
        .expect("re-pair laptop addrs on dev");
    rpc_vm
        .call(
            "mesh.pair",
            json!({
                "cert": laptop_cert,
                "direct_addrs": new_laptop_addrs,
            }),
        )
        .await
        .expect("re-pair laptop addrs on vm");

    dev_transport
        .send_scoped_frame(
            &peer_laptop,
            ALPN_DISPATCH,
            StreamScope::MeshControl,
            &dup_wire,
        )
        .await
        .expect("send duplicate after restart");
    let replayed_ack = recv_and_handle_one_dispatch(&laptop).await;
    assert_eq!(replayed_ack, admitted_ack);
    let laptop_roster_after_dup = rpc_laptop
        .call("swarm.status", json!({ "swarm_id": "sw-mesh-5c" }))
        .await
        .expect("laptop status after dup");
    assert_eq!(
        laptop_roster_after_dup["roster"]["members"]
            .as_object()
            .unwrap()
            .len(),
        2,
        "must only have coordinator + laptop-worker-1 (no duplicate worker)"
    );

    // 6. PR-09 remote dirty-worktree guard: write uncommitted file in `laptop-worker-1`'s worktree!
    let dirty_file = worker_ws_path.join("uncommitted-precious.txt");
    std::fs::write(&dirty_file, "do not lose me\n").expect("write dirty file");

    // Because step 4 used `mode: "once"`, the first remote kill prompts (`PendingApproval`).
    let (pending_kill_res, pending_kill_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-mesh-5c",
                "member": "laptop-worker-1",
                "force": false,
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let kill_approval_id = match &pending_kill_ack.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id.clone(),
        other => panic!("expected PendingApproval for kill after ApproveOnce, got {other:?}"),
    };
    let pending_kill_val = pending_kill_res.expect("pending kill returns pending ack");
    assert_eq!(pending_kill_val["pending"], json!(true));
    assert_ne!(pending_kill_val["member"]["state"], json!("killed"));

    // Approving with `mode: "swarm"` executes the kill -> blocked by PR-09 `DirtyWorktreeBlocked`!
    let approve_kill_val = rpc_laptop
        .call(
            "inbox.approve",
            json!({
                "approval_id": kill_approval_id,
                "mode": "swarm",
            }),
        )
        .await
        .expect("approve kill for swarm");
    assert_eq!(
        approve_kill_val["ack"]["status"]["status"],
        json!("dirty_worktree_blocked")
    );
    assert!(
        dirty_file.exists(),
        "PR-09: dirty file preserved on inbox.approve"
    );
    // Drain the async DirtyWorktreeBlocked ack on dev.
    let _ = dev.state().poll_inbound_dispatch_frames().await;

    // Now that `ApproveForSwarm` is active, a direct `swarm.kill` (force=false) is admitted
    // immediately over ALPN_DISPATCH and surfaces `DIRTY_WORKSPACE` (`DirtyWorktreeBlocked`)!
    let (kill_res, kill_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-mesh-5c",
                "member": "laptop-worker-1",
                "force": false,
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    assert!(
        matches!(
            kill_ack.status,
            DispatchAckStatus::DirtyWorktreeBlocked { .. }
        ),
        "expected DirtyWorktreeBlocked, got {:?}",
        kill_ack.status
    );
    match kill_res {
        Err(RpcClientError::Rpc { code, data, .. }) => {
            assert_eq!(code, error_codes::DIRTY_WORKSPACE);
            assert_eq!(
                data.as_ref().unwrap()["ack"]["status"]["status"],
                json!("dirty_worktree_blocked")
            );
        }
        other => panic!("expected DIRTY_WORKSPACE error, got {other:?}"),
    }
    assert!(
        dirty_file.exists(),
        "PR-09: uncommitted file MUST stay intact when force=false"
    );
    let dev_status_still_alive = rpc_dev
        .call("swarm.status", json!({ "swarm_id": "sw-mesh-5c" }))
        .await
        .expect("dev status");
    assert_ne!(
        dev_status_still_alive["roster"]["members"]["laptop-worker-1"]["state"],
        json!(MemberState::Killed)
    );

    // Force kill (`force: true`) succeeds and marks proxy member `Killed` on dev!
    let (force_kill_res, force_kill_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-mesh-5c",
                "member": "laptop-worker-1",
                "force": true,
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    assert!(matches!(
        force_kill_ack.status,
        DispatchAckStatus::Killed { .. }
    ));
    let force_kill_val = force_kill_res.expect("force kill succeeds");
    assert_eq!(force_kill_val["member"]["state"], json!("killed"));

    // 7. `policy.set` per-project `auto` on `laptop` admits subsequent `dev-server` dispatch
    //    (using `--node-selector laptop-gui`) WITHOUT prompting!
    let pol_val = rpc_laptop
        .call(
            "policy.set",
            json!({
                "project": {
                    "slug": "epsilon",
                    "mode": "auto",
                }
            }),
        )
        .await
        .expect("policy.set per-project auto");
    assert_eq!(
        pol_val["policy"]["per_project"]["epsilon"]["mode"],
        json!("auto")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(laptop.home_dir.join("inbound-policy.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "inbound-policy.json must be 0600");
    }

    let (auto_add_res, auto_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-5c",
                "name": "laptop-worker-2",
                "workspace_mode": "worktree",
                "node_selector": "laptop-gui",
                "brief": "Auto admitted task",
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    assert!(matches!(
        auto_ack.status,
        DispatchAckStatus::Admitted { .. }
    ));
    let auto_add_val = auto_add_res.expect("auto-admitted remote swarm.add");
    assert_eq!(auto_add_val["ack"]["status"]["status"], json!("admitted"));
    let inbox_still_empty = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list empty");
    assert_eq!(inbox_still_empty["pending_count"], json!(0));

    // 8. `policy.set` refuses `default_ephemeral_vm = auto`, `default_unknown = ask`, and
    //    `per_peer[ephemeral_vm] = auto` on OwnerDevice fail-closed!
    assert!(
        rpc_laptop
            .call("policy.set", json!({ "default_ephemeral_vm": "auto" }))
            .await
            .is_err()
    );
    assert!(
        rpc_laptop
            .call("policy.set", json!({ "default_unknown": "ask" }))
            .await
            .is_err()
    );
    assert!(
        rpc_laptop
            .call(
                "policy.set",
                json!({ "peer": { "peer_id": peer_vm, "mode": "auto" } })
            )
            .await
            .is_err()
    );

    // 9. `EphemeralVm` pivot attempt over live `ALPN_DISPATCH` against `laptop` (even while
    //    `per_project["epsilon"] == auto`!) MUST be Denied fail-closed!
    let vm_key = Ed25519KeyPair::load_from_file(&vm.home_dir.join("bus.key")).expect("vm bus key");
    let vm_req = sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: "disp-vm-pivot-1".to_owned(),
            requester_peer: peer_vm.clone(),
            target_peer: peer_laptop.clone(),
            swarm_id: SwarmId::from("sw-mesh-5c"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-mesh-5c"),
                project: ProjectSlug::from("epsilon"),
                member_name: "vm-pivot-worker".to_owned(),
                brief: "pivot attempt".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        &vm_key,
    )
    .expect("sign vm pivot request");
    let vm_transport = vm.state().iroh_transport().await.expect("vm transport");
    let vm_wire = serde_json::to_vec(&DispatchWireFrame::Request(vm_req)).unwrap();
    vm_transport
        .send_scoped_frame(
            &peer_laptop,
            ALPN_DISPATCH,
            StreamScope::MeshControl,
            &vm_wire,
        )
        .await
        .expect("send vm pivot frame");
    let vm_ack = recv_and_handle_one_dispatch(&laptop).await;
    assert!(
        matches!(vm_ack.status, DispatchAckStatus::Denied { .. }),
        "EphemeralVm pivot MUST be Denied on OwnerDevice, got {:?}",
        vm_ack.status
    );

    vm.shutdown().await;
    dev.shutdown().await;
    laptop.shutdown().await;
}

#[tokio::test]
async fn live_dispatch_poll_inbox_deny_and_git_bundle_sync_e2e() {
    let clock = Arc::new(ManualClock::new(1_700_000_500_000));
    let laptop = TestNode::start(Arc::clone(&clock), "laptop done").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev done").await;

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;

    // Pair laptop (OwnerDevice) and dev (DevServer).
    let init_laptop = rpc_laptop
        .call("mesh.init", json!({ "label": "laptop" }))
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
            json!({ "cert": cert_dev, "direct_addrs": addrs_dev }),
        )
        .await
        .expect("pair dev on laptop");
    rpc_dev
        .call(
            "mesh.pair",
            json!({ "cert": laptop_cert, "direct_addrs": addrs_laptop }),
        )
        .await
        .expect("pair laptop on dev");

    // Verify default `policy.get` returns fail-closed defaults (`unknown=off`, `dev_server=ask`, `ephemeral_vm=off`).
    let pol = rpc_laptop
        .call("policy.get", json!({}))
        .await
        .expect("policy.get");
    assert_eq!(pol["policy"]["default_unknown"], json!("off"));
    assert_eq!(pol["policy"]["default_dev_server"], json!("ask"));
    assert_eq!(pol["policy"]["default_ephemeral_vm"], json!("off"));

    // Register project "epsilon" on both nodes.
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

    // Make a unique branch commit on `dev` to test PeerGitSync `sync_git_bundle: true`.
    let status = std::process::Command::new("git")
        .args(["checkout", "-q", "-b", "feat/remote-bundle"])
        .current_dir(&dev.repo_dir)
        .status()
        .expect("git checkout -b");
    assert!(status.success());
    std::fs::write(dev.repo_dir.join("synced.txt"), "from dev-server\n").expect("write synced");
    for args in [
        vec!["add", "synced.txt"],
        vec!["commit", "-q", "-m", "remote bundle commit"],
    ] {
        let st = std::process::Command::new("git")
            .args(&args)
            .current_dir(&dev.repo_dir)
            .status()
            .expect("git commit");
        assert!(st.success());
    }

    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-deny-bundle",
                "title": "Deny + Bundle E2E",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create dev");

    // 1. Dispatch worker-deny -> `inbox.deny` -> requester receives signed `Denied` ack!
    let (add_deny_res, pending_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-deny-bundle",
                "name": "worker-deny",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "should be denied",
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let add_deny_val = add_deny_res.expect("add worker-deny");
    let deny_dispatch_id = add_deny_val["dispatch_id"].as_str().unwrap().to_owned();
    let deny_appr_id = match pending_ack.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id,
        other => panic!("expected PendingApproval, got {other:?}"),
    };

    let deny_val = rpc_laptop
        .call(
            "inbox.deny",
            json!({
                "approval_id": deny_appr_id,
                "reason": "not now",
            }),
        )
        .await
        .expect("inbox.deny");
    assert_eq!(deny_val["approval"]["status"], json!("denied"));
    assert_eq!(deny_val["ack"]["status"]["status"], json!("denied"));
    assert_eq!(deny_val["ack"]["status"]["reason"], json!("not now"));

    let dev_denied_ack = dev
        .state()
        .wait_for_dispatch_ack(&peer_laptop, &deny_dispatch_id, 5_000)
        .await
        .expect("wait denied ack")
        .expect("denied ack received");
    assert_eq!(
        dev_denied_ack.status,
        DispatchAckStatus::Denied {
            reason: "not now".to_owned()
        }
    );

    // 2. Enable per-project `auto` and dispatch with `sync_git_bundle: true` + `git_ref` ->
    //    `laptop` applies the verified git bundle into `refs/heads/feat/remote-bundle` and spawns worker!
    rpc_laptop
        .call(
            "policy.set",
            json!({ "project": { "slug": "epsilon", "mode": "auto" } }),
        )
        .await
        .expect("policy.set auto");

    let (bundle_res, bundle_ack) = tokio::join!(
        rpc_dev.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-deny-bundle",
                "name": "worker-bundle",
                "workspace_mode": "worktree",
                "node": peer_laptop,
                "sync_git_bundle": true,
                "git_ref": "feat/remote-bundle",
                "brief": "use synced branch",
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let _ = bundle_res.expect("bundle swarm.add");
    assert!(
        matches!(bundle_ack.status, DispatchAckStatus::Admitted { .. }),
        "expected Admitted after git bundle sync, got {:?}",
        bundle_ack.status
    );

    // Verify `refs/heads/feat/remote-bundle` now exists on `laptop.repo_dir` and staging dir cleaned up!
    let verify_ref = std::process::Command::new("git")
        .args(["rev-parse", "--verify", "refs/heads/feat/remote-bundle"])
        .current_dir(&laptop.repo_dir)
        .output()
        .expect("git rev-parse");
    assert!(
        verify_ref.status.success(),
        "synced git branch must exist on receiver repo"
    );
    assert!(
        !laptop.repo_dir.join(".epsilon-git-sync").exists(),
        "git-sync staging directory must be cleaned up"
    );

    // Verify `dispatch.poll` RPC is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    let poll_err = rpc_laptop
        .call("dispatch.poll", json!({}))
        .await
        .expect_err("dispatch.poll must be retired from public RPC dispatch");
    assert!(
        matches!(poll_err, RpcClientError::Rpc { code, .. } if code == epsilon_proto::RpcError::METHOD_NOT_FOUND),
        "expected METHOD_NOT_FOUND for retired dispatch.poll, got {poll_err:?}"
    );

    dev.shutdown().await;
    laptop.shutdown().await;
}

#[tokio::test]
async fn live_correctness_review_must_1_2_3_4_regressions() {
    let clock = Arc::new(ManualClock::new(1_700_001_000_000));
    let mut laptop = TestNode::start(Arc::clone(&clock), "laptop done").await;
    let dev_b = TestNode::start(Arc::clone(&clock), "dev-b done").await;
    let dev_c = TestNode::start(Arc::clone(&clock), "dev-c done").await;

    let rpc_laptop = laptop.client().await;
    let rpc_b = dev_b.client().await;
    let rpc_c = dev_c.client().await;

    // Pair laptop (OwnerDevice) with dev_b (short cert TTL 100s) and dev_c (long cert TTL 1h).
    let init_laptop = rpc_laptop
        .call("mesh.init", json!({ "label": "laptop" }))
        .await
        .expect("mesh.init laptop");
    let peer_laptop = PeerId::from(init_laptop["peer_id"].as_str().unwrap());
    let addrs_laptop: Vec<String> =
        serde_json::from_value(init_laptop["bound_addrs"].clone()).unwrap();
    let laptop_cert: SignedNodeCert =
        serde_json::from_value(init_laptop["node_cert"].clone()).unwrap();

    let peer_b = PeerId::from(
        rpc_b.call("mesh.bus.id", json!({})).await.unwrap()["peer_id"]
            .as_str()
            .unwrap(),
    );
    let peer_c = PeerId::from(
        rpc_c.call("mesh.bus.id", json!({})).await.unwrap()["peer_id"]
            .as_str()
            .unwrap(),
    );

    let inv_b = rpc_laptop
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_b,
                "label": "dev-b",
                "trust_tier": "dev_server",
                "ttl_ms": 100_000,
            }),
        )
        .await
        .expect("invite dev-b");
    let joined_b = rpc_b
        .call("mesh.join", json!({ "token": inv_b["token"] }))
        .await
        .expect("join dev-b");
    let addrs_b: Vec<String> = serde_json::from_value(joined_b["bound_addrs"].clone()).unwrap();
    let cert_b: SignedNodeCert =
        serde_json::from_value(inv_b["token"]["issued_cert"].clone()).unwrap();
    rpc_laptop
        .call(
            "mesh.pair",
            json!({ "cert": cert_b, "direct_addrs": addrs_b }),
        )
        .await
        .expect("pair b on laptop");
    rpc_b
        .call(
            "mesh.pair",
            json!({ "cert": laptop_cert, "direct_addrs": addrs_laptop }),
        )
        .await
        .expect("pair laptop on b");

    let inv_c = rpc_laptop
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_c,
                "label": "dev-c",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("invite dev-c");
    let joined_c = rpc_c
        .call("mesh.join", json!({ "token": inv_c["token"] }))
        .await
        .expect("join dev-c");
    let addrs_c: Vec<String> = serde_json::from_value(joined_c["bound_addrs"].clone()).unwrap();
    let cert_c: SignedNodeCert =
        serde_json::from_value(inv_c["token"]["issued_cert"].clone()).unwrap();
    rpc_laptop
        .call(
            "mesh.pair",
            json!({ "cert": cert_c, "direct_addrs": addrs_c }),
        )
        .await
        .expect("pair c on laptop");
    rpc_c
        .call(
            "mesh.pair",
            json!({ "cert": laptop_cert, "direct_addrs": addrs_laptop }),
        )
        .await
        .expect("pair laptop on c");
    // Also pair dev_c on dev_b so dev_c is an enrolled peer in dev_b's PeerStore (to test MUST #3
    // cross-peer ack spoofing from an enrolled peer!).
    rpc_b
        .call(
            "mesh.pair",
            json!({ "cert": cert_c, "direct_addrs": addrs_c }),
        )
        .await
        .expect("pair c on b");

    // Register project "epsilon" on laptop and dev_b, and cap `max_concurrent_remote_workers = 1`.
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
    rpc_b
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "title": "Epsilon",
                "repo_path": dev_b.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create dev_b");
    rpc_laptop
        .call("policy.set", json!({ "max_concurrent_remote_workers": 1 }))
        .await
        .expect("set max_concurrent_remote_workers=1");

    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-must",
                "title": "MUST Regressions",
                "base_repo_path": dev_b.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create dev_b");

    // --- MUST #2(b) + MUST #3(a): Queue 2 pending approvals on laptop (cap = 1) ---
    // First spawn `w-1` without waiting for ack yet, and inject a SPOOFED ack from `dev_c`!
    let add1_val = rpc_b
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-must",
                "name": "w-1",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "first worker",
                "await_ack_ms": 0,
            }),
        )
        .await
        .expect("spawn w-1");
    let disp_1 = add1_val["dispatch_id"].as_str().unwrap().to_owned();
    let ack_1_pending = recv_and_handle_one_dispatch(&laptop).await;
    let appr_1 = match ack_1_pending.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id,
        other => panic!("expected PendingApproval for w-1, got {other:?}"),
    };

    // MUST #3(a): Enrolled peer `dev_c` attempts to spoof a `Denied` DispatchAck for `disp_1`
    // (which `dev_b` dispatched to `laptop`)! Must be rejected WITHOUT caching or evicting target!
    let key_c = Ed25519KeyPair::load_from_file(&dev_c.home_dir.join("bus.key")).unwrap();
    let spoofed_ack = sign_dispatch_ack(
        DispatchAck {
            dispatch_id: disp_1.clone(),
            status: DispatchAckStatus::Denied {
                reason: "spoofed by peer c".to_owned(),
            },
            responder_peer: peer_c.clone(),
            handled_at_ms: clock.now_ms(),
            signature_hex: String::new(),
        },
        &key_c,
    )
    .unwrap();
    let spoof_wire = serde_json::to_vec(&DispatchWireFrame::Ack(spoofed_ack)).unwrap();
    assert!(
        dev_b
            .state()
            .handle_dispatch_frame(&peer_c, &spoof_wire)
            .await
            .is_err(),
        "MUST #3(a): spoofed ack from unexpected peer MUST fail closed"
    );
    // Proxy member w-1 must NOT have been transitioned to Stopped by dev_c's spoofed ack!
    let b_status_after_spoof = rpc_b
        .call("swarm.status", json!({ "swarm_id": "sw-must" }))
        .await
        .unwrap();
    assert_eq!(
        b_status_after_spoof["roster"]["members"]["w-1"]["state"],
        json!("waiting")
    );

    // Queue a 2nd pending approval `w-2` (with long dispatch TTL 250s, past dev_b's 100s cert TTL!).
    let (add2_res, ack_2_pending) = tokio::join!(
        rpc_b.call(
            "swarm.add",
            json!({
                "swarm_id": "sw-must",
                "name": "w-2",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "second worker",
                "dispatch_ttl_ms": 250_000,
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let _ = add2_res.expect("spawn w-2");
    let appr_2 = match ack_2_pending.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id,
        other => panic!("expected PendingApproval for w-2, got {other:?}"),
    };

    // Approve `appr_1` -> succeeds (`active_remote_workers == 1`), and `dev_b` reconciles `w-1` to `Working`
    // (proving MUST #3(a) that `dev_c`'s spoofed ack did NOT evict `disp_1` from `outbound_dispatch_targets`!).
    let approve_1 = rpc_laptop
        .call(
            "inbox.approve",
            json!({ "approval_id": appr_1, "mode": "once" }),
        )
        .await
        .expect("approve w-1");
    assert_eq!(approve_1["ack"]["status"]["status"], json!("admitted"));
    let real_ack_1 = dev_b
        .state()
        .wait_for_dispatch_ack(&peer_laptop, &disp_1, 5_000)
        .await
        .expect("wait real ack 1")
        .expect("real ack 1 received");
    assert!(matches!(
        real_ack_1.status,
        DispatchAckStatus::Admitted { .. }
    ));
    let b_status_working = rpc_b
        .call("swarm.status", json!({ "swarm_id": "sw-must" }))
        .await
        .unwrap();
    assert_eq!(
        b_status_working["roster"]["members"]["w-1"]["state"],
        json!("working")
    );

    // MUST #2(b): Approving `appr_2` while `active_remote_workers == 1 >= max_concurrent_remote_workers (1)`
    // MUST fail closed!
    assert!(
        rpc_laptop
            .call(
                "inbox.approve",
                json!({ "approval_id": appr_2, "mode": "once" })
            )
            .await
            .is_err(),
        "MUST #2(b): inbox.approve must enforce max_concurrent_remote_workers"
    );

    // --- MUST #3(b): Denied KillMember ack MUST NOT mark running proxy `w-1` as `Stopped`! ---
    let (kill_pending_res, kill_pending_ack) = tokio::join!(
        rpc_b.call(
            "swarm.kill",
            json!({
                "swarm_id": "sw-must",
                "member": "w-1",
                "force": false,
                "await_ack_ms": 5_000,
            }),
        ),
        recv_and_handle_one_dispatch(&laptop),
    );
    let kill_val = kill_pending_res.expect("pending kill");
    let kill_disp_id = kill_val["dispatch_id"].as_str().unwrap().to_owned();
    let kill_appr_id = match kill_pending_ack.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id,
        other => panic!("expected PendingApproval for kill, got {other:?}"),
    };
    rpc_laptop
        .call(
            "inbox.deny",
            json!({ "approval_id": kill_appr_id, "reason": "keep running" }),
        )
        .await
        .expect("deny kill");
    let kill_denied_ack = dev_b
        .state()
        .wait_for_dispatch_ack(&peer_laptop, &kill_disp_id, 5_000)
        .await
        .expect("wait kill denied ack")
        .expect("kill denied ack");
    assert!(matches!(
        kill_denied_ack.status,
        DispatchAckStatus::Denied { .. }
    ));
    let b_status_still_working = rpc_b
        .call("swarm.status", json!({ "swarm_id": "sw-must" }))
        .await
        .unwrap();
    assert_eq!(
        b_status_still_working["roster"]["members"]["w-1"]["state"],
        json!("working"),
        "MUST #3(b): Denied KillMember ack must leave running proxy member Working"
    );

    // --- MUST #1(b): Peer C reusing Peer B's `disp_1` & Peer B resending `disp_1` with tampered payload ---
    let key_b = Ed25519KeyPair::load_from_file(&dev_b.home_dir.join("bus.key")).unwrap();
    let req_b_tampered = sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: disp_1.clone(),
            requester_peer: peer_b.clone(),
            target_peer: peer_laptop.clone(),
            swarm_id: SwarmId::from("sw-must"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-must"),
                project: ProjectSlug::from("epsilon"),
                member_name: "w-1".to_owned(),
                brief: "DIFFERENT PAYLOAD".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        &key_b,
    )
    .unwrap();
    let ack_b_tampered = laptop
        .state()
        .handle_dispatch_frame(
            &peer_b,
            &serde_json::to_vec(&DispatchWireFrame::Request(req_b_tampered)).unwrap(),
        )
        .await
        .expect("handle tampered")
        .expect("ack");
    assert!(
        matches!(ack_b_tampered.status, DispatchAckStatus::Denied { .. }),
        "MUST #1(b): same dispatch_id with different payload must be Denied"
    );

    let req_c_same_id = sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: disp_1.clone(),
            requester_peer: peer_c.clone(),
            target_peer: peer_laptop.clone(),
            swarm_id: SwarmId::from("sw-must"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-must"),
                project: ProjectSlug::from("epsilon"),
                member_name: "w-c".to_owned(),
                brief: "peer c collision".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        &key_c,
    )
    .unwrap();
    let ack_c_same_id = laptop
        .state()
        .handle_dispatch_frame(
            &peer_c,
            &serde_json::to_vec(&DispatchWireFrame::Request(req_c_same_id)).unwrap(),
        )
        .await
        .expect("handle peer c")
        .expect("ack");
    assert!(
        !matches!(ack_c_same_id.status, DispatchAckStatus::Admitted { .. }),
        "MUST #1(b): Peer C must NOT leak Peer B's cached Admitted ack"
    );

    // --- MUST #4: Restart `laptop` and verify `count_active_remote_workers() == 1` persists! ---
    laptop.restart(Arc::clone(&clock)).await;
    let rpc_laptop = laptop.client().await;
    assert_eq!(
        laptop.state().count_active_remote_workers().await,
        1,
        "MUST #4: count_active_remote_workers must survive daemon restart"
    );
    // Set dev-c to auto and confirm a new SpawnMember from dev-c is STILL Denied by cap=1 after restart!
    rpc_laptop
        .call(
            "policy.set",
            json!({ "peer": { "peer_id": peer_c, "mode": "auto" } }),
        )
        .await
        .expect("set peer c auto");
    let req_c_cap = sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: "disp-c-after-restart".to_owned(),
            requester_peer: peer_c.clone(),
            target_peer: peer_laptop.clone(),
            swarm_id: SwarmId::from("sw-must"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-must"),
                project: ProjectSlug::from("epsilon"),
                member_name: "w-c-cap".to_owned(),
                brief: "should hit cap".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        &key_c,
    )
    .unwrap();
    let ack_c_cap = laptop
        .state()
        .handle_dispatch_frame(
            &peer_c,
            &serde_json::to_vec(&DispatchWireFrame::Request(req_c_cap)).unwrap(),
        )
        .await
        .expect("handle cap after restart")
        .expect("ack");
    assert!(
        matches!(ack_c_cap.status, DispatchAckStatus::Denied { ref reason } if reason.contains("max_concurrent_remote_workers")),
        "MUST #4: max_concurrent_remote_workers must remain enforced after restart, got {:?}",
        ack_c_cap.status
    );

    // --- MUST #2(a) + MUST #1(a): Expire `dev_b`'s cert while `appr_2` is still within dispatch TTL ---
    // Raise worker cap so ONLY cert expiry blocks `appr_2`!
    rpc_laptop
        .call("policy.set", json!({ "max_concurrent_remote_workers": 4 }))
        .await
        .expect("raise cap");
    clock.advance(120_000); // now past dev_b's 100s cert TTL, still inside appr_2's 250s dispatch TTL!

    // MUST #2(a): `inbox.approve` MUST reject `appr_2` because `dev_b`'s cert expired while waiting!
    assert!(
        rpc_laptop
            .call(
                "inbox.approve",
                json!({ "approval_id": appr_2, "mode": "once" })
            )
            .await
            .is_err(),
        "MUST #2(a): inbox.approve must fail closed when requester cert expired while waiting"
    );

    // MUST #1(a): Expired/revoked `dev_b` replaying `disp_1` MUST get Denied (cannot query cached
    // Admitted ack!) AND sending a fresh `dispatch_id` MUST NOT append to `dispatch_dedup.jsonl`!
    let dedup_path = laptop.home_dir.join("mesh/dispatch_dedup.jsonl");
    let dedup_lines_before = std::fs::read_to_string(&dedup_path)
        .unwrap()
        .lines()
        .count();

    let inbox_all = rpc_laptop
        .call("inbox.list", json!({ "pending_only": false }))
        .await
        .unwrap();
    let orig_req_1: RemoteDispatchRequest = inbox_all["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["dispatch_id"] == json!(disp_1))
        .map(|a| serde_json::from_value(a["request"].clone()).unwrap())
        .expect("orig req 1");
    let expired_replay_ack = laptop
        .state()
        .handle_dispatch_frame(
            &peer_b,
            &serde_json::to_vec(&DispatchWireFrame::Request(orig_req_1)).unwrap(),
        )
        .await
        .expect("handle expired replay")
        .expect("ack");
    assert!(
        matches!(expired_replay_ack.status, DispatchAckStatus::Denied { .. }),
        "MUST #1(a): expired peer must NOT receive cached Admitted ack, got {:?}",
        expired_replay_ack.status
    );

    // Also revoke `dev_c` and send a brand-new dispatch_id -> MUST return Denied WITHOUT appending
    // to `dispatch_dedup.jsonl`!
    rpc_laptop
        .call("mesh.revoke", json!({ "peer_id": peer_c }))
        .await
        .expect("revoke peer_c");
    let req_c_revoked = sign_dispatch_request(
        RemoteDispatchRequest {
            dispatch_id: "disp-revoked-poison".to_owned(),
            requester_peer: peer_c.clone(),
            target_peer: peer_laptop.clone(),
            swarm_id: SwarmId::from("sw-must"),
            project: ProjectSlug::from("epsilon"),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-must"),
                project: ProjectSlug::from("epsilon"),
                member_name: "w-revoked".to_owned(),
                brief: "revoked".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 60_000,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        &key_c,
    )
    .unwrap();
    let revoked_ack = laptop
        .state()
        .handle_dispatch_frame(
            &peer_c,
            &serde_json::to_vec(&DispatchWireFrame::Request(req_c_revoked)).unwrap(),
        )
        .await
        .expect("handle revoked")
        .expect("ack");
    assert!(matches!(
        revoked_ack.status,
        DispatchAckStatus::Denied { .. }
    ));
    let dedup_lines_after = std::fs::read_to_string(&dedup_path)
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        dedup_lines_after, dedup_lines_before,
        "MUST #1(a): revoked/expired peers must NOT write to dispatch_dedup.jsonl"
    );

    dev_c.shutdown().await;
    dev_b.shutdown().await;
    laptop.shutdown().await;
}

#[tokio::test]
async fn background_iroh_supervisor_delivers_dispatch_and_wakes_ack_without_manual_poll() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let laptop = TestNode::start_with_default_supervisor(Arc::clone(&clock), "laptop done").await;
    let dev = TestNode::start_with_default_supervisor(Arc::clone(&clock), "dev done").await;

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;

    // 1. Initialize mesh on `laptop` (OwnerDevice) and pair `dev-server` (DevServer, default `ask`).
    let init_laptop = rpc_laptop
        .call("mesh.init", json!({ "label": "laptop" }))
        .await
        .expect("mesh.init laptop");
    let addrs_laptop: Vec<String> =
        serde_json::from_value(init_laptop["bound_addrs"].clone()).unwrap();
    let cert_laptop: SignedNodeCert =
        serde_json::from_value(init_laptop["node_cert"].clone()).unwrap();

    let peer_dev = PeerId::from(
        rpc_dev
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id dev")["peer_id"]
            .as_str()
            .unwrap(),
    );
    let invite_dev = rpc_laptop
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
        .expect("mesh.invite dev");
    let join_dev = rpc_dev
        .call("mesh.join", json!({ "token": invite_dev["token"] }))
        .await
        .expect("mesh.join dev");
    let addrs_dev: Vec<String> = serde_json::from_value(join_dev["bound_addrs"].clone()).unwrap();
    let cert_dev: SignedNodeCert =
        serde_json::from_value(invite_dev["token"]["issued_cert"].clone()).unwrap();

    rpc_laptop
        .call(
            "mesh.pair",
            json!({ "cert": cert_dev, "direct_addrs": addrs_dev }),
        )
        .await
        .expect("pair dev on laptop");
    rpc_dev
        .call(
            "mesh.pair",
            json!({ "cert": cert_laptop, "direct_addrs": addrs_laptop }),
        )
        .await
        .expect("pair laptop on dev");

    assert!(laptop.state().is_iroh_inbound_supervisor_active());
    assert!(dev.state().is_iroh_inbound_supervisor_active());

    // 2. Register project `epsilon` on both nodes and create swarm on `dev`.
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
    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-auto-disp",
                "title": "Auto Dispatch Swarm",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create dev");

    // 3. Dispatch `SpawnMember` from `dev` -> `laptop` with ZERO manual `dispatch.poll` calls!
    let add_res = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-auto-disp",
                "name": "auto-laptop-worker",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "Verify automatic ALPN_DISPATCH background supervisor",
                "await_ack_ms": 5_000,
            }),
        )
        .await
        .expect("swarm.add remote dispatch must receive ack automatically");
    let ack: DispatchAck = serde_json::from_value(add_res["ack"].clone()).expect("ack present");
    let approval_id = match ack.status {
        DispatchAckStatus::PendingApproval { approval_id, .. } => approval_id,
        other => panic!("expected PendingApproval ack under default ask policy, got {other:?}"),
    };
    // Verify proxy member state was reconciled BEFORE `wait_for_dispatch_ack` returned!
    assert_eq!(add_res["members"][0]["state"], json!("waiting"));

    // Verify approval landed durably in `approvals.jsonl` on `laptop` automatically!
    let approvals_path = laptop.home_dir.join("mesh").join("approvals.jsonl");
    assert!(
        approvals_path.exists(),
        "approvals.jsonl must be written automatically by background supervisor"
    );
    let inbox = rpc_laptop
        .call("inbox.list", json!({ "pending_only": true }))
        .await
        .expect("inbox.list laptop");
    assert_eq!(inbox["pending_count"], json!(1));
    assert_eq!(inbox["approvals"][0]["approval_id"], json!(approval_id));

    // 4. Verify `daemon.drain` fails closed on new inbound remote dispatches (and `cancel_drain`
    //    restores acceptance cleanly!).
    let laptop_drain = rpc_laptop
        .call("daemon.drain", json!({ "timeout_ms": 1_000 }))
        .await
        .expect("daemon.drain laptop");
    let laptop_drain_id = laptop_drain["drain_id"].as_u64().expect("drain_id");
    let drain_add = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-auto-disp",
                "name": "blocked-while-draining",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "Should be denied while draining",
                "await_ack_ms": 5_000,
            }),
        )
        .await
        .expect("drain dispatch returns signed Denied ack");
    let drain_ack: DispatchAck =
        serde_json::from_value(drain_add["ack"].clone()).expect("drain ack");
    match drain_ack.status {
        DispatchAckStatus::Denied { ref reason } => {
            assert!(
                reason.contains("draining"),
                "expected draining denial reason, got: {reason}"
            );
        }
        other => panic!("expected Denied while draining, got {other:?}"),
    }

    rpc_laptop
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": laptop_drain_id }),
        )
        .await
        .expect("cancel_drain laptop");
    assert!(laptop.state().is_iroh_inbound_supervisor_active());

    let state_laptop = laptop.state();
    let state_dev = dev.state();
    drop(rpc_laptop);
    drop(rpc_dev);
    dev.shutdown().await;
    laptop.shutdown().await;
    assert!(!state_laptop.is_iroh_inbound_supervisor_active());
    assert!(!state_dev.is_iroh_inbound_supervisor_active());
}

#[tokio::test]
async fn mesh_01_remote_proxy_before_local_worker_does_not_block_all_wakeup() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut node = TestNode::start(Arc::clone(&clock), "z-local ack").await;
    let rpc = node.client().await;

    rpc.call(
        "project.create",
        json!({
            "slug": "epsilon",
            "title": "Epsilon",
            "repo_path": node.repo_dir.to_string_lossy(),
        }),
    )
    .await
    .expect("project.create");
    rpc.call(
        "swarm.create",
        json!({
            "swarm_id": "sw-mesh-01",
            "title": "MESH-01 Swarm",
            "base_repo_path": node.repo_dir.to_string_lossy(),
            "project": "epsilon",
        }),
    )
    .await
    .expect("swarm.create");

    let z_added = rpc
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-01",
                "name": "z-local",
                "workspace_mode": "inherit",
                "brief": "",
                "start": false,
            }),
        )
        .await
        .expect("add z-local");
    let z_sid = z_added["members"][0]["session_id"]
        .as_str()
        .expect("z-local session_id")
        .to_owned();

    // Persist a remote proxy `a-remote` (`host_peer: Some(...)`, NO local session file)
    // alphabetically BEFORE `z-local` in `roster.json`, then restart so neither session is cached.
    drop(rpc);
    let roster_path = node.home_dir.join("swarms/sw-mesh-01/roster.json");
    let mut roster_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&roster_path).expect("read roster"))
            .expect("parse roster");
    let remote_peer = "f".repeat(64);
    roster_json["members"]["a-remote"] = json!({
        "name": "a-remote",
        "session_id": "sess-a-remote-nonexistent",
        "state": "waiting",
        "model": { "model": "gemini-4-neon" },
        "workspace_mode": "worktree",
        "workspace_path": format!("remote://{remote_peer}/epsilon/a-remote"),
        "branch": null,
        "spawned_by": "coordinator",
        "parent": "coordinator",
        "depth": 1,
        "last_board_seq": 0,
        "host_peer": remote_peer,
    });
    std::fs::write(
        &roster_path,
        serde_json::to_string_pretty(&roster_json).expect("serialize roster"),
    )
    .expect("write roster");

    node.restart(Arc::clone(&clock)).await;
    let rpc = node.client().await;

    // Post `@all` — previously aborted in `deliver_board_wakeups` trying to load `a-remote`.
    let post_val = rpc
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-mesh-01",
                "from": "coordinator",
                "body": "@all ping every local worker",
            }),
        )
        .await
        .expect("board.post @all must succeed with remote proxy ahead of z-local");

    let wake_members: Vec<&str> = post_val["wake_ups"]
        .as_array()
        .expect("wake_ups array")
        .iter()
        .filter_map(|w| w["member"].as_str())
        .collect();
    assert_eq!(wake_members, vec!["z-local"]);

    // Wait briefly for `z-local`'s enqueued SwarmMention turn to complete and verify it received `@all`.
    let mut saw_mention = false;
    for _ in 0..50 {
        let entries_val = rpc
            .call("session.tree", json!({ "session_id": z_sid }))
            .await
            .expect("session.tree");
        let text = entries_val.to_string();
        if text.contains("ping every local worker") && text.contains("z-local ack") {
            saw_mention = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        saw_mention,
        "z-local must receive and process the @all board entry despite a-remote preceding it"
    );

    drop(rpc);
    node.shutdown().await;
}

#[tokio::test]
async fn mesh_04_remote_spawn_preserves_no_start_and_initial_proxy_state() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let laptop = TestNode::start_with_default_supervisor(Arc::clone(&clock), "laptop done").await;
    let dev = TestNode::start_with_default_supervisor(Arc::clone(&clock), "dev done").await;

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;

    // 1. Pair `dev-server` <-> `laptop`, enable `auto` policy for project `epsilon` on `laptop`.
    let init_laptop = rpc_laptop
        .call("mesh.init", json!({ "label": "laptop" }))
        .await
        .expect("mesh.init laptop");
    let addrs_laptop: Vec<String> =
        serde_json::from_value(init_laptop["bound_addrs"].clone()).unwrap();
    let cert_laptop: SignedNodeCert =
        serde_json::from_value(init_laptop["node_cert"].clone()).unwrap();

    let peer_dev = PeerId::from(
        rpc_dev
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id dev")["peer_id"]
            .as_str()
            .unwrap(),
    );
    let invite_dev = rpc_laptop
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
        .expect("mesh.invite dev");
    let join_dev = rpc_dev
        .call("mesh.join", json!({ "token": invite_dev["token"] }))
        .await
        .expect("mesh.join dev");
    let addrs_dev: Vec<String> = serde_json::from_value(join_dev["bound_addrs"].clone()).unwrap();
    let cert_dev: SignedNodeCert =
        serde_json::from_value(invite_dev["token"]["issued_cert"].clone()).unwrap();

    rpc_laptop
        .call(
            "mesh.pair",
            json!({ "cert": cert_dev, "direct_addrs": addrs_dev }),
        )
        .await
        .expect("pair dev on laptop");
    rpc_dev
        .call(
            "mesh.pair",
            json!({ "cert": cert_laptop, "direct_addrs": addrs_laptop }),
        )
        .await
        .expect("pair laptop on dev");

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

    rpc_laptop
        .call(
            "policy.set",
            json!({
                "project": {
                    "slug": "epsilon",
                    "mode": "auto",
                }
            }),
        )
        .await
        .expect("policy.set auto");

    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-mesh-04",
                "title": "MESH-04 Swarm",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create dev");

    // Variant 1: non-empty brief + `start: false` (`--no-start`).
    let no_start_res = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-04",
                "name": "w-nostart",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "hello but do not start turn",
                "start": false,
                "await_ack_ms": 5_000,
            }),
        )
        .await
        .expect("remote spawn --no-start");
    let ack1: DispatchAck = serde_json::from_value(no_start_res["ack"].clone()).expect("ack1");
    let sid_nostart = match ack1.status {
        DispatchAckStatus::Admitted {
            session_id,
            initial_state,
            ..
        } => {
            assert_eq!(initial_state, Some(MemberState::Waiting));
            session_id.expect("session_id")
        }
        other => panic!("expected Admitted(Waiting), got {other:?}"),
    };
    assert_eq!(no_start_res["members"][0]["state"], json!("waiting"));

    // Give receiver a brief window to prove NO turn was enqueued for `w-nostart`.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let laptop_roster = rpc_laptop
        .call("swarm.status", json!({ "swarm_id": "sw-mesh-04" }))
        .await
        .expect("laptop swarm.status");
    assert_eq!(
        laptop_roster["roster"]["members"]["w-nostart"]["state"],
        json!("waiting")
    );
    let nostart_entries = rpc_laptop
        .call("session.tree", json!({ "session_id": sid_nostart }))
        .await
        .expect("nostart entries");
    assert!(
        !nostart_entries.to_string().contains("laptop done"),
        "--no-start remote worker must NOT run an initial turn: {nostart_entries}"
    );

    // Variant 2: empty brief + default `start`.
    let empty_res = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-04",
                "name": "w-empty",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "",
                "await_ack_ms": 5_000,
            }),
        )
        .await
        .expect("remote spawn empty brief");
    let ack2: DispatchAck = serde_json::from_value(empty_res["ack"].clone()).expect("ack2");
    match ack2.status {
        DispatchAckStatus::Admitted { initial_state, .. } => {
            assert_eq!(initial_state, Some(MemberState::Waiting));
        }
        other => panic!("expected Admitted(Waiting) for empty brief, got {other:?}"),
    }
    assert_eq!(empty_res["members"][0]["state"], json!("waiting"));

    // Variant 3: non-empty brief + default `start` -> starts turn (`Working`).
    let active_res = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-mesh-04",
                "name": "w-active",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "start immediately",
                "await_ack_ms": 5_000,
            }),
        )
        .await
        .expect("remote spawn active brief");
    let ack3: DispatchAck = serde_json::from_value(active_res["ack"].clone()).expect("ack3");
    let sid_active = match ack3.status {
        DispatchAckStatus::Admitted {
            session_id,
            initial_state,
            ..
        } => {
            assert_eq!(initial_state, Some(MemberState::Working));
            session_id.expect("active session_id")
        }
        other => panic!("expected Admitted(Working) for active brief, got {other:?}"),
    };
    assert_eq!(active_res["members"][0]["state"], json!("working"));

    // Confirm the active remote worker actually executed its turn on `laptop`.
    let mut active_ran = false;
    for _ in 0..50 {
        let entries = rpc_laptop
            .call("session.tree", json!({ "session_id": sid_active }))
            .await
            .expect("active entries");
        if entries.to_string().contains("laptop done") {
            active_ran = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        active_ran,
        "active remote worker must execute its initial turn"
    );

    drop(rpc_laptop);
    drop(rpc_dev);
    dev.shutdown().await;
    laptop.shutdown().await;
}
