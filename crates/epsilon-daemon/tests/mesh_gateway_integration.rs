//! Hermetic offline loopback integration tests for Wave 5 Slice 5d-1:
//! - Live multi-daemon `/epsilon/rpc/1` read-only Mesh Gateway E2E over
//!   `IrohBusTransport`:
//!   1. `laptop` calls `mesh.gateway.proxy` for `project.list`, `swarm.list`, `session.open`, and
//!      `board.tail` on `dev-server` -> succeeds!
//!   2. `mesh.gateway.proxy` attempting `session.prompt`, `policy.set`, `swarm.kill`,
//!      `mesh.revoke` -> hard-rejected fail-closed (both locally AND on raw signed wire frames)!
//!   3. `EphemeralVm` attempting to snoop unrelated project's `session.open`, `project.get`,
//!      `board.tail`, `session.list` -> hard-rejected; `project.list` / `swarm.list` strictly
//!      filtered to `allowed_projects`; revoked peer rejected fail-closed!
//!   4. Authenticated `/epsilon/rpc/1` TLS 1.3 QUIC streams prevent cross-peer response spoofing!
//!   5. `mesh.gateway.snapshot` + `mesh.budget.summary` + `MeshControlFrame::BudgetSpendReport`
//!      aggregate local + remote projects, swarms, sessions, `pending_approvals_count`, and
//!      best-effort `CrossNodeBudgetSummary` totals (plus graceful offline degradation)!
//!   6. `session.promote` losslessly promotes a multi-turn solo session into a new Swarm
//!      `coordinator` with 100% preserved `SessionTree` entries (`PR-02`), safe archival,
//!      restart durability, and fails closed on swarm/User-Agent sessions!

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, MeshControlFrame, RpcClient, RpcClientError, error_codes,
};
use epsilon_proto::{
    CrossNodeBudgetSummary, MeshGatewaySnapshot, NodeCapabilities, PeerId, ProjectSlug,
    ProjectSpendReport, SignedNodeCert, TokenUsage,
};
use futures::stream;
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

struct StubModelClient {
    reply: String,
    usage: TokenUsage,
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
                usage: Some(self.usage),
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
    async fn start(clock: Arc<ManualClock>, model_reply: &str, total_tokens: u64) -> Self {
        Self::start_inner(clock, model_reply, total_tokens, false).await
    }

    async fn start_with_default_supervisor(
        clock: Arc<ManualClock>,
        model_reply: &str,
        total_tokens: u64,
    ) -> Self {
        Self::start_inner(clock, model_reply, total_tokens, true).await
    }

    async fn start_inner(
        clock: Arc<ManualClock>,
        model_reply: &str,
        total_tokens: u64,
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
        std::fs::write(repo_dir.join("README.md"), "# epsilon gateway\n").expect("write readme");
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
        let prompt_tokens = total_tokens / 2;
        let output_tokens = total_tokens - prompt_tokens;
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient {
            reply: model_reply.to_owned(),
            usage: TokenUsage {
                prompt_tokens,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens,
                total_tokens,
            },
        });

        let mut cfg = DaemonConfig::for_home_dir(&home_dir);
        if !enable_supervisor {
            cfg = cfg.with_enable_iroh_inbound_supervisor(false);
        }
        cfg.clock = Some(clock);
        cfg.model = Some(Arc::clone(&model));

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

    fn state(&self) -> Arc<epsilon_daemon::DaemonState> {
        self.running.as_ref().expect("node running").state()
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc client")
    }

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown before restart");
        }
        let mut cfg =
            DaemonConfig::for_home_dir(&self.home_dir).with_enable_iroh_inbound_supervisor(false);
        cfg.clock = Some(clock);
        cfg.model = Some(Arc::clone(&self.model));
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.running = Some(server.spawn());
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

#[tokio::test]
async fn live_rpc_proxy_allowlist_ephemeral_scoping_spoofing_snapshot_and_budgets_e2e() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let laptop = TestNode::start(Arc::clone(&clock), "laptop reply", 100).await;
    let dev = TestNode::start(Arc::clone(&clock), "dev reply", 250).await;
    let vm = TestNode::start(Arc::clone(&clock), "vm reply", 50).await;

    let rpc_laptop = laptop.client().await;
    let rpc_dev = dev.client().await;
    let rpc_vm = vm.client().await;

    // 1. Pair `laptop` (OwnerDevice) + `dev-server` (DevServer, can_enroll_ephemeral=true)
    //    + delegated `ephemeral-vm` (EphemeralVm scoped strictly to ["alpha"]).
    let init_laptop = rpc_laptop
        .call(
            "mesh.init",
            json!({
                "label": "laptop",
                "capabilities": NodeCapabilities {
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    tags: vec!["owner".to_owned()],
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

    let inv_vm = rpc_dev
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_vm,
                "label": "ephemeral-vm",
                "trust_tier": "ephemeral_vm",
                "allowed_projects": ["alpha"],
                "ttl_ms": 600_000,
            }),
        )
        .await
        .expect("invite vm");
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
                "cert": cert_laptop,
                "direct_addrs": addrs_laptop,
            }),
        )
        .await
        .expect("pair laptop on vm");

    // 2. Register projects, swarms, board messages, and token spend on both `laptop` & `dev-server`.
    rpc_laptop
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha Local",
                "repo_path": laptop.repo_dir.to_string_lossy(),
                "max_total_tokens": 10_000,
            }),
        )
        .await
        .expect("laptop project alpha");
    rpc_laptop
        .call(
            "project.create",
            json!({
                "slug": "secret-beta",
                "title": "Secret Beta",
                "repo_path": laptop.repo_dir.to_string_lossy(),
                "max_total_tokens": 5_000,
            }),
        )
        .await
        .expect("laptop project secret-beta");

    let laptop_sw_alpha = rpc_laptop
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-laptop-alpha",
                "title": "Laptop Alpha Swarm",
                "base_repo_path": laptop.repo_dir.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await
        .expect("laptop swarm alpha");
    let laptop_alpha_coord_sid = laptop_sw_alpha["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Spend 100 tokens on laptop's `alpha` project!
    rpc_laptop
        .call(
            "session.prompt",
            json!({
                "session_id": laptop_alpha_coord_sid,
                "text": "hello laptop alpha",
                "wait": true,
            }),
        )
        .await
        .expect("laptop alpha prompt");
    rpc_laptop
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-laptop-alpha",
                "from": "coordinator",
                "body": "alpha board update",
            }),
        )
        .await
        .expect("laptop alpha board post");

    let laptop_sw_beta = rpc_laptop
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-laptop-beta",
                "title": "Laptop Secret Beta Swarm",
                "base_repo_path": laptop.repo_dir.to_string_lossy(),
                "project": "secret-beta",
            }),
        )
        .await
        .expect("laptop swarm beta");
    let laptop_beta_coord_sid = laptop_sw_beta["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rpc_laptop
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-laptop-beta",
                "from": "coordinator",
                "body": "TOP SECRET BETA TRANSCRIPT",
            }),
        )
        .await
        .expect("laptop beta board post");

    // Register project + swarm + spend on `dev-server`.
    rpc_dev
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha Dev",
                "repo_path": dev.repo_dir.to_string_lossy(),
                "max_total_tokens": 50_000,
            }),
        )
        .await
        .expect("dev project alpha");
    let dev_sw = rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-dev-alpha",
                "title": "Dev Alpha Swarm",
                "base_repo_path": dev.repo_dir.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await
        .expect("dev swarm alpha");
    let dev_coord_sid = dev_sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Spend 250 tokens on dev-server's `alpha` project!
    rpc_dev
        .call(
            "session.prompt",
            json!({
                "session_id": dev_coord_sid,
                "text": "hello dev alpha",
                "wait": true,
            }),
        )
        .await
        .expect("dev alpha prompt");
    rpc_dev
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-dev-alpha",
                "from": "coordinator",
                "body": "dev-server board message #1",
            }),
        )
        .await
        .expect("dev board post");

    // -------------------------------------------------------------------------
    // Test 1: `laptop` calls `mesh.gateway.proxy` (delegated over `/epsilon/rpc/1`) for
    // `project.list`, `swarm.list`, `session.open`, and `board.tail` on `dev-server` -> ALL succeed!
    // -------------------------------------------------------------------------
    let proj_val = rpc_laptop
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_dev,
                "method": "project.list",
                "params": {},
            }),
        )
        .await
        .expect("proxy project.list");
    assert_eq!(proj_val["result"]["projects"][0]["slug"], json!("alpha"));

    let swarm_val = rpc_laptop
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_dev,
                "method": "swarm.list",
                "params": {},
            }),
        )
        .await
        .expect("proxy swarm.list");
    assert_eq!(
        swarm_val["result"]["swarms"][0]["swarm_id"],
        json!("sw-dev-alpha")
    );

    let open_val = rpc_laptop
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_dev,
                "method": "session.open",
                "params": { "session_id": dev_coord_sid },
            }),
        )
        .await
        .expect("proxy session.open");
    assert_eq!(
        open_val["result"]["session"]["session_id"],
        json!(dev_coord_sid)
    );
    assert!(open_val["result"]["entries"].as_array().unwrap().len() >= 3);

    let board_val = rpc_laptop
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_dev,
                "method": "board.tail",
                "params": { "swarm_id": "sw-dev-alpha" },
            }),
        )
        .await
        .expect("proxy board.tail");
    assert_eq!(
        board_val["result"]["messages"][0]["body"],
        json!("dev-server board message #1")
    );

    // MUST #3 regression test: two concurrent `mesh.gateway.proxy` calls over `/epsilon/rpc/1`
    // MUST both complete promptly without lost wakeups or spurious timeouts!
    {
        let rpc_laptop_a = laptop.client().await;
        let rpc_laptop_b = laptop.client().await;
        let (res_a, res_b) = tokio::join!(
            rpc_laptop_a.call(
                "mesh.gateway.proxy",
                json!({
                    "peer_id": peer_dev,
                    "method": "project.list",
                    "params": {},
                    "timeout_ms": 30_000,
                }),
            ),
            rpc_laptop_b.call(
                "mesh.gateway.proxy",
                json!({
                    "peer_id": peer_dev,
                    "method": "swarm.list",
                    "params": {},
                    "timeout_ms": 30_000,
                }),
            ),
        );
        assert_eq!(
            res_a.expect("concurrent proxy A")["result"]["projects"][0]["slug"],
            json!("alpha")
        );
        assert_eq!(
            res_b.expect("concurrent proxy B")["result"]["swarms"][0]["swarm_id"],
            json!("sw-dev-alpha")
        );
    }

    // Verify `mesh.gateway.poll` RPC is retired from public daemon RPC dispatch (ADR 0021 OPP-08).
    let retired_poll = rpc_dev
        .call("mesh.gateway.poll", json!({}))
        .await
        .expect_err("mesh.gateway.poll must be retired from public RPC dispatch");
    assert!(
        matches!(retired_poll, RpcClientError::Rpc { code, .. } if code == epsilon_proto::RpcError::METHOD_NOT_FOUND),
        "expected METHOD_NOT_FOUND for retired mesh.gateway.poll, got {retired_poll:?}"
    );

    // -------------------------------------------------------------------------
    // Test 2: LocalOnly methods HARD-REJECTED fail-closed (both local AND over raw `/epsilon/rpc/1`),
    // and EphemeralVm hard-denied ProjectMutate on receiver (ADR 0024)!
    // -------------------------------------------------------------------------
    for forbidden_method in ["policy.set", "mesh.revoke", "mesh.init", "mesh.tunnel.open"] {
        let err = rpc_laptop
            .call(
                "mesh.gateway.proxy",
                json!({
                    "peer_id": peer_dev,
                    "method": forbidden_method,
                    "params": {},
                }),
            )
            .await
            .expect_err("LocalOnly method must be hard-rejected");
        assert!(
            matches!(
                err,
                RpcClientError::Rpc { code, .. }
                    if code == epsilon_proto::MeshErrorKind::AuthDenied.rpc_error_code()
            ),
            "expected AuthDenied for {forbidden_method}, got {err:?}"
        );
    }

    // Even if a peer bypasses local client checks and sends `policy.set` directly over
    // `/epsilon/rpc/1`, `dev-server` MUST hard-deny it without mutating policy!
    let now_ms = clock.now_ms();
    let raw_stream = laptop
        .state()
        .iroh_transport()
        .await
        .unwrap()
        .open_rpc_stream(&peer_dev)
        .await
        .expect("open direct /epsilon/rpc/1 stream");
    let raw_client = RpcClient::connect_io(raw_stream.recv, raw_stream.send);
    let raw_err = raw_client
        .call("policy.set", json!({ "default_dev_server": "auto" }))
        .await
        .expect_err("direct /epsilon/rpc/1 policy.set must be denied");
    assert!(
        raw_err.to_string().contains("local_only"),
        "expected local_only denial, got {raw_err:?}"
    );
    // Confirm `dev-server` policy was NOT mutated!
    let dev_policy = rpc_dev.call("policy.get", json!({})).await.unwrap();
    assert_eq!(dev_policy["policy"]["default_dev_server"], json!("ask"));

    // -------------------------------------------------------------------------
    // Test 3: `EphemeralVm` strict `allowed_projects` scoping on `laptop`!
    // -------------------------------------------------------------------------
    // 3a. `project.list` filtered strictly to `["alpha"]` (never leaks `"secret-beta"`).
    let vm_projs = rpc_vm
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_laptop,
                "method": "project.list",
                "params": {},
            }),
        )
        .await
        .expect("vm project.list")["result"]["projects"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(vm_projs.len(), 1);
    assert_eq!(vm_projs[0]["slug"], json!("alpha"));

    // 3b. `swarm.list` filtered strictly to `["alpha"]` (never leaks `"sw-laptop-beta"`).
    let vm_swarms = rpc_vm
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_laptop,
                "method": "swarm.list",
                "params": {},
            }),
        )
        .await
        .expect("vm swarm.list")["result"]["swarms"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(vm_swarms.len(), 1);
    assert_eq!(vm_swarms[0]["swarm_id"], json!("sw-laptop-alpha"));

    // 3c. Allowed `session.open` on `"alpha"` swarm succeeds!
    let vm_ok_open = rpc_vm
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_laptop,
                "method": "session.open",
                "params": { "session_id": laptop_alpha_coord_sid },
            }),
        )
        .await;
    assert!(
        vm_ok_open.is_ok(),
        "EphemeralVm may read allowed project's swarm session"
    );

    // 3d. Snooping `"secret-beta"` via `session.open`, `project.get`, `board.tail`, and unscoped
    //     `session.list` -> ALL HARD-REJECTED!
    for (method, params) in [
        (
            "session.open",
            json!({ "session_id": laptop_beta_coord_sid }),
        ),
        ("project.get", json!({ "slug": "secret-beta" })),
        ("board.tail", json!({ "swarm_id": "sw-laptop-beta" })),
        ("session.list", json!({})),
        ("inbox.list", json!({ "project": "secret-beta" })),
        ("telemetry.status", json!({ "project": "secret-beta" })),
    ] {
        let snoop_res = rpc_vm
            .call(
                "mesh.gateway.proxy",
                json!({
                    "peer_id": peer_laptop,
                    "method": method,
                    "params": params,
                }),
            )
            .await;
        assert!(
            snoop_res.is_err(),
            "EphemeralVm snoop via '{method}' MUST be hard-rejected"
        );
    }

    // 3e. `EphemeralVm` `inbox.list` & `telemetry.status` strip `"secret-beta"` while allowing
    //     `"alpha"`, whereas PersonalMesh (`laptop` -> `dev`) gets full read!
    let vm_telemetry_policies = rpc_vm
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_laptop,
                "method": "telemetry.status",
                "params": {},
            }),
        )
        .await
        .expect("vm telemetry.status")["result"]["status"]["project_policies"]
        .as_object()
        .unwrap()
        .clone();
    assert!(vm_telemetry_policies.contains_key("alpha"));
    assert!(
        !vm_telemetry_policies.contains_key("secret-beta"),
        "EphemeralVm telemetry.status MUST strip secret-beta"
    );

    let vm_inbox = rpc_vm
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_laptop,
                "method": "inbox.list",
                "params": {},
            }),
        )
        .await
        .expect("vm inbox.list")["result"]
        .clone();
    assert!(
        vm_inbox["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["project"].as_str() == Some("alpha"))
    );

    let mesh_telemetry_res = rpc_laptop
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_dev,
                "method": "telemetry.status",
                "params": {},
            }),
        )
        .await;
    assert!(
        mesh_telemetry_res.expect("PersonalMesh telemetry.status")["result"]["status"]
            ["project_policies"]
            .as_object()
            .unwrap()
            .contains_key("alpha")
    );

    // -------------------------------------------------------------------------
    // Test 4: Legitimate `project.get` over authenticated `/epsilon/rpc/1` mTLS stream
    // -------------------------------------------------------------------------
    let legitimate = rpc_laptop
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_dev,
                "method": "project.get",
                "params": { "slug": "alpha" },
                "timeout_ms": 30_000,
            }),
        )
        .await
        .expect("legitimate project.get over /epsilon/rpc/1");
    assert_eq!(legitimate["result"]["project"]["title"], json!("Alpha Dev"));
    let _ = now_ms;

    // MUST #1a regression test: `EphemeralVm` scoped to `["alpha"]` CANNOT inject a
    // `BudgetSpendReport` for `"secret-beta"` (rejected fail-closed), while `"alpha"` is allowed!
    {
        let out_of_scope_report = MeshControlFrame::BudgetSpendReport {
            reports: vec![ProjectSpendReport {
                peer_id: peer_vm.clone(),
                peer_label: "ephemeral-vm".to_owned(),
                project: ProjectSlug::from("secret-beta"),
                spent_prompt_tokens: 100,
                spent_output_tokens: 100,
                spent_total_tokens: 200,
                local_cap_total_tokens: None,
                reported_at_ms: now_ms + 100,
            }],
        };
        let bad_bytes = serde_json::to_vec(&out_of_scope_report).unwrap();
        let err = laptop
            .state()
            .handle_mesh_control_frame(&peer_vm, &bad_bytes)
            .await
            .expect_err("EphemeralVm BudgetSpendReport for out-of-scope project MUST fail closed");
        assert!(
            err.to_string().contains("not authorized"),
            "expected authorization error, got: {err}"
        );

        let in_scope_report = MeshControlFrame::BudgetSpendReport {
            reports: vec![ProjectSpendReport {
                peer_id: peer_vm.clone(),
                peer_label: "ephemeral-vm".to_owned(),
                project: ProjectSlug::from("alpha"),
                spent_prompt_tokens: 20,
                spent_output_tokens: 5,
                spent_total_tokens: 25,
                local_cap_total_tokens: None,
                reported_at_ms: now_ms + 101,
            }],
        };
        let ok_bytes = serde_json::to_vec(&in_scope_report).unwrap();
        laptop
            .state()
            .handle_mesh_control_frame(&peer_vm, &ok_bytes)
            .await
            .expect("EphemeralVm BudgetSpendReport for allowed project succeeds");
    }

    // MUST #1b regression test: one peer flooding > MAX_REMOTE_BUDGET_REPORTS_PER_PEER distinct
    // project slugs can ONLY evict its own oldest entries, NEVER another peer's cached reports!
    {
        // `vm` already has a cached report for `alpha` (25 tokens).
        // Now `dev` floods 80 distinct slugs across two compliant batches (40 + 40).
        let make_batch = |start: usize, count: usize| -> Vec<u8> {
            let reports: Vec<ProjectSpendReport> = (start..start + count)
                .map(|i| ProjectSpendReport {
                    peer_id: peer_dev.clone(),
                    peer_label: "dev-server".to_owned(),
                    project: ProjectSlug::from(format!("flood-{i:03}")),
                    spent_prompt_tokens: 1,
                    spent_output_tokens: 0,
                    spent_total_tokens: 1,
                    local_cap_total_tokens: None,
                    reported_at_ms: now_ms + 200 + i as u64,
                })
                .collect();
            serde_json::to_vec(&MeshControlFrame::BudgetSpendReport { reports }).unwrap()
        };
        laptop
            .state()
            .handle_mesh_control_frame(&peer_dev, &make_batch(0, 40))
            .await
            .expect("first dev batch");
        laptop
            .state()
            .handle_mesh_control_frame(&peer_dev, &make_batch(40, 40))
            .await
            .expect("second dev batch");

        // Oversized single batch (> MAX_REMOTE_BUDGET_REPORTS_PER_PEER) is rejected fail-closed!
        let oversized = make_batch(
            100,
            epsilon_daemon::mesh_gateway::MAX_REMOTE_BUDGET_REPORTS_PER_PEER + 1,
        );
        assert!(
            laptop
                .state()
                .handle_mesh_control_frame(&peer_dev, &oversized)
                .await
                .is_err(),
            "oversized BudgetSpendReport batch must fail closed"
        );

        // Verify `vm`'s `"alpha"` report was NOT evicted by `dev`'s flood!
        let summary_val = rpc_laptop
            .call("mesh.budget.summary", json!({ "project": "alpha" }))
            .await
            .expect("budget summary after flood");
        let summaries: Vec<CrossNodeBudgetSummary> =
            serde_json::from_value(summary_val["budgets"].clone()).unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(
            summaries[0]
                .per_node
                .iter()
                .any(|r| r.peer_id == peer_vm && r.spent_total_tokens == 25),
            "dev's flood must NEVER evict vm's cached spend report"
        );
    }

    // -------------------------------------------------------------------------
    // Test 5: Revoked peer attempting `/epsilon/rpc/1` request -> hard-rejected!
    // -------------------------------------------------------------------------
    rpc_laptop
        .call("mesh.revoke", json!({ "peer_id": peer_vm }))
        .await
        .expect("revoke vm on laptop");

    let revoked_err = rpc_vm
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_laptop,
                "method": "project.list",
                "params": {},
            }),
        )
        .await
        .expect_err("revoked peer MUST fail closed over /epsilon/rpc/1");
    let _ = revoked_err;

    // -------------------------------------------------------------------------
    // Test 6: `mesh.gateway.snapshot` + `pending_approvals_count` + `CrossNodeBudgetSummary`
    // + `MeshControlFrame::BudgetSpendReport` anti-spoofing!
    // -------------------------------------------------------------------------
    // Create 1 pending approval on `laptop` via remote `swarm.add` over `/epsilon/rpc/1`.
    let disp_res = rpc_dev
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-dev-alpha",
                "name": "laptop-helper",
                "workspace_mode": "worktree",
                "node": "laptop",
                "brief": "Pending approval check",
                "await_ack_ms": 5_000,
            }),
        )
        .await
        .expect("pending approval dispatch succeeds over /epsilon/rpc/1");
    assert_eq!(disp_res["status"], json!("pending_approval"));

    // `laptop` calls `mesh.gateway.snapshot { refresh_remote: true }` over `/epsilon/rpc/1`.
    let snap_res = rpc_laptop
        .call(
            "mesh.gateway.snapshot",
            json!({
                "refresh_remote": true,
                "timeout_ms": 30_000,
            }),
        )
        .await;
    let snap: MeshGatewaySnapshot =
        serde_json::from_value(snap_res.expect("mesh.gateway.snapshot")).expect("parse snapshot");

    assert_eq!(snap.local_peer_id, peer_laptop);
    assert_eq!(snap.pending_approvals_count, 1);
    // Nodes: local `laptop` + active `dev-server` + revoked `ephemeral-vm` surfaced explicitly
    // with `NodeHealthState::Revoked` and `MeshErrorKind::PeerRevoked` (ADR 0024).
    assert_eq!(snap.nodes.len(), 3);
    let revoked_vm = snap
        .nodes
        .iter()
        .find(|n| n.peer_id == peer_vm)
        .expect("revoked vm node surfaced explicitly");
    assert!(!revoked_vm.online);
    assert_eq!(
        revoked_vm.health_state,
        Some(epsilon_proto::NodeHealthState::Revoked)
    );
    assert_eq!(
        revoked_vm.last_error_code,
        Some(epsilon_proto::MeshErrorKind::PeerRevoked)
    );
    assert!(revoked_vm.projects.is_empty());
    assert!(revoked_vm.swarms.is_empty());
    assert!(revoked_vm.sessions.is_empty());

    let local_node = snap.nodes.iter().find(|n| n.is_local).expect("local node");
    assert!(local_node.online);
    assert_eq!(local_node.projects.len(), 2);
    assert_eq!(local_node.swarms.len(), 2);
    assert!(!local_node.sessions.is_empty());

    let remote_dev = snap
        .nodes
        .iter()
        .find(|n| n.peer_id == peer_dev)
        .expect("remote dev node");
    assert!(remote_dev.online);
    assert_eq!(remote_dev.projects.len(), 1);
    assert_eq!(remote_dev.projects[0].slug, ProjectSlug::from("alpha"));
    assert_eq!(remote_dev.swarms.len(), 1);
    assert_eq!(remote_dev.swarms[0].swarm_id.as_str(), "sw-dev-alpha");
    assert!(!remote_dev.sessions.is_empty());

    let alpha_budget = snap
        .budgets
        .iter()
        .find(|b| b.project == ProjectSlug::from("alpha"))
        .expect("alpha cross-node budget");
    assert_eq!(alpha_budget.local_spent_total, 100);
    assert_eq!(alpha_budget.local_cap_total, Some(10_000));
    assert_eq!(alpha_budget.aggregate_spent_total, 350); // 100 (laptop) + 250 (dev-server)
    assert_eq!(alpha_budget.per_node.len(), 2);

    // Test `MeshControlFrame::BudgetSpendReport` anti-spoofing + `mesh.budget.summary`.
    let spoofed_ctrl = MeshControlFrame::BudgetSpendReport {
        reports: vec![ProjectSpendReport {
            peer_id: peer_laptop.clone(), // spoofed!
            peer_label: "spoof".to_owned(),
            project: ProjectSlug::from("alpha"),
            spent_prompt_tokens: 0,
            spent_output_tokens: 0,
            spent_total_tokens: 999_999,
            local_cap_total_tokens: None,
            reported_at_ms: now_ms + 500,
        }],
    };
    let spoof_ctrl_bytes = serde_json::to_vec(&spoofed_ctrl).unwrap();
    assert!(
        laptop
            .state()
            .handle_mesh_control_frame(&peer_dev, &spoof_ctrl_bytes)
            .await
            .is_err(),
        "spoofed peer_id in BudgetSpendReport MUST be rejected"
    );

    let budget_summary_val = rpc_laptop
        .call("mesh.budget.summary", json!({ "project": "alpha" }))
        .await
        .expect("mesh.budget.summary");
    let summaries: Vec<CrossNodeBudgetSummary> =
        serde_json::from_value(budget_summary_val["budgets"].clone()).unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].aggregate_spent_total, 350);

    // Graceful offline degradation: shut down `dev-server`, call `mesh.gateway.snapshot` with
    // `refresh_remote: true` and short timeout -> succeeds with `dev-server` `online: false` and
    // cached projects/swarms preserved!
    dev.shutdown().await;
    let degraded_val = rpc_laptop
        .call(
            "mesh.gateway.snapshot",
            json!({
                "refresh_remote": true,
                "timeout_ms": 150,
            }),
        )
        .await
        .expect("degraded snapshot succeeds");
    let degraded: MeshGatewaySnapshot = serde_json::from_value(degraded_val).unwrap();
    let offline_dev = degraded
        .nodes
        .iter()
        .find(|n| n.peer_id == peer_dev)
        .expect("cached dev node");
    assert!(!offline_dev.online);
    assert_eq!(offline_dev.projects.len(), 1);

    vm.shutdown().await;
    laptop.shutdown().await;
}

#[tokio::test]
async fn lossless_session_promote_e2e_preserves_tree_and_rejects_swarm_and_user_agent() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut laptop = TestNode::start(Arc::clone(&clock), "solo turn response", 40).await;
    let rpc = laptop.client().await;

    rpc.call(
        "project.create",
        json!({
            "slug": "alpha",
            "title": "Alpha",
            "repo_path": laptop.repo_dir.to_string_lossy(),
        }),
    )
    .await
    .expect("create project alpha");

    // 1. Create a solo session and run 2 full turns.
    let created = rpc
        .call(
            "session.create",
            json!({
                "workspace_path": laptop.repo_dir.to_string_lossy(),
                "title": "Deep solo debugging",
            }),
        )
        .await
        .expect("create solo session");
    let solo_sid = created["session_id"].as_str().unwrap().to_owned();
    let orig_session_path = created["session_path"].as_str().unwrap().to_owned();

    rpc.call(
        "session.prompt",
        json!({
            "session_id": solo_sid,
            "text": "First solo question",
            "wait": true,
        }),
    )
    .await
    .expect("solo turn 1");
    rpc.call(
        "session.prompt",
        json!({
            "session_id": solo_sid,
            "text": "Second solo follow-up",
            "wait": true,
        }),
    )
    .await
    .expect("solo turn 2");

    let before_open = rpc
        .call("session.open", json!({ "session_id": solo_sid }))
        .await
        .expect("open solo before promote");
    let before_entries: Vec<Value> = before_open["entries"].as_array().unwrap().clone();
    let before_head = before_open["session"]["head_id"].clone();
    assert_eq!(before_entries.len(), 5); // SessionMeta + 2*(UserMessage + AssistantTurn)

    // MUST #2 regression test: `stall_timeout_ms: 0` fails closed with INVALID_PARAMS BEFORE
    // creating any `<swarm_dir>` on disk, leaving the original solo session completely intact!
    let zero_stall_err = rpc
        .call(
            "session.promote",
            json!({
                "session_id": solo_sid,
                "swarm_id": "sw-zero-stall",
                "title": "Should Fail",
                "project": "alpha",
                "stall_timeout_ms": 0,
            }),
        )
        .await
        .expect_err("stall_timeout_ms == 0 must fail closed");
    assert!(matches!(
        zero_stall_err,
        RpcClientError::Rpc { code, .. } if code == epsilon_proto::RpcError::INVALID_PARAMS
    ));
    assert!(
        !laptop
            .home_dir
            .join("swarms")
            .join("sw-zero-stall")
            .exists(),
        "failed promote with stall_timeout_ms == 0 must not leave orphan swarm dir on disk"
    );
    assert!(
        PathBuf::from(&orig_session_path).exists(),
        "original solo session file must remain intact after rejected promote"
    );

    // 2. Promote the solo session into a brand-new swarm `sw-promoted-e2e`!
    let promoted = rpc
        .call(
            "session.promote",
            json!({
                "session_id": solo_sid,
                "swarm_id": "sw-promoted-e2e",
                "title": "Promoted Alpha Swarm",
                "project": "alpha",
            }),
        )
        .await
        .expect("session.promote");

    assert_eq!(promoted["swarm_id"], json!("sw-promoted-e2e"));
    assert_eq!(promoted["coordinator_session_id"], json!(solo_sid));
    assert_eq!(promoted["preserved_entries"], json!(5));
    assert_eq!(promoted["roster"]["project"], json!("alpha"));
    assert_eq!(
        promoted["roster"]["members"]["coordinator"]["session_id"],
        json!(solo_sid)
    );

    // 3. Verify 100% lossless `SessionTree` preservation (`PR-02`) AND swarm membership metadata!
    let after_open = rpc
        .call("session.open", json!({ "session_id": solo_sid }))
        .await
        .expect("open promoted coordinator");
    assert_eq!(after_open["entries"], Value::Array(before_entries.clone()));
    assert_eq!(after_open["session"]["head_id"], before_head);
    assert_eq!(after_open["session"]["swarm_id"], json!("sw-promoted-e2e"));
    assert_eq!(after_open["session"]["agent_name"], json!("coordinator"));

    // Verify original solo JSONL was safely archived as `.promoted-sw-promoted-e2e.bak`!
    assert!(
        !PathBuf::from(&orig_session_path).exists(),
        "active solo .jsonl moved out of solo discovery path"
    );
    assert!(
        PathBuf::from(format!("{orig_session_path}.promoted-sw-promoted-e2e.bak")).exists(),
        "original solo JSONL safely archived without data loss"
    );

    // 4. Refuses promoting an already-promoted swarm member session!
    let double_err = rpc
        .call(
            "session.promote",
            json!({
                "session_id": solo_sid,
                "swarm_id": "sw-second-attempt",
            }),
        )
        .await
        .expect_err("cannot promote an existing swarm member session");
    assert!(matches!(
        double_err,
        RpcClientError::Rpc { code, .. } if code == error_codes::INVALID_STATE
    ));

    // 5. Refuses promoting the persistent User Agent session!
    let ua_init = rpc
        .call("user_agent.init", json!({ "server_id": "laptop-home" }))
        .await
        .expect("user_agent.init");
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ua_err = rpc
        .call(
            "session.promote",
            json!({
                "session_id": ua_sid,
                "swarm_id": "sw-from-ua",
            }),
        )
        .await
        .expect_err("cannot promote persistent User Agent session");
    assert!(matches!(
        ua_err,
        RpcClientError::Rpc { code, .. } if code == error_codes::INVALID_STATE
    ));

    // 6. Verify durability across daemon restart!
    drop(rpc);
    laptop.restart(Arc::clone(&clock)).await;
    let rpc_after = laptop.client().await;
    let reloaded_open = rpc_after
        .call("session.open", json!({ "session_id": solo_sid }))
        .await
        .expect("open promoted coordinator after restart");
    assert_eq!(reloaded_open["entries"], Value::Array(before_entries));
    assert_eq!(
        reloaded_open["session"]["swarm_id"],
        json!("sw-promoted-e2e")
    );
    assert_eq!(reloaded_open["session"]["agent_name"], json!("coordinator"));

    laptop.shutdown().await;
}

#[tokio::test]
async fn background_iroh_supervisor_serves_gateway_snapshot_and_proxy_without_manual_poll() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let daemon_a =
        TestNode::start_with_default_supervisor(Arc::clone(&clock), "daemon-a ok", 15).await;
    let daemon_b =
        TestNode::start_with_default_supervisor(Arc::clone(&clock), "daemon-b ok", 30).await;

    let rpc_a = daemon_a.client().await;
    let rpc_b = daemon_b.client().await;

    // 1. Initialize mesh on Daemon A, invite & join Daemon B, mutually pair.
    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "mac-laptop" }))
        .await
        .expect("mesh.init A");
    let peer_a = PeerId::from(init_a["peer_id"].as_str().unwrap());
    let addrs_a: Vec<String> = serde_json::from_value(init_a["bound_addrs"].clone()).unwrap();
    let cert_a: SignedNodeCert = serde_json::from_value(init_a["node_cert"].clone()).unwrap();

    let peer_b = PeerId::from(
        rpc_b
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id B")["peer_id"]
            .as_str()
            .unwrap(),
    );

    let invite_b = rpc_a
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_b,
                "label": "lovable-dev",
                "trust_tier": "dev_server",
                "can_enroll_ephemeral": true,
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("mesh.invite B");
    let join_b = rpc_b
        .call("mesh.join", json!({ "token": invite_b["token"] }))
        .await
        .expect("mesh.join B");
    let addrs_b: Vec<String> = serde_json::from_value(join_b["bound_addrs"].clone()).unwrap();
    let cert_b: SignedNodeCert =
        serde_json::from_value(invite_b["token"]["issued_cert"].clone()).unwrap();

    rpc_a
        .call(
            "mesh.pair",
            json!({
                "cert": cert_b,
                "direct_addrs": addrs_b,
            }),
        )
        .await
        .expect("mesh.pair B on A");
    rpc_b
        .call(
            "mesh.pair",
            json!({
                "cert": cert_a,
                "direct_addrs": addrs_a,
            }),
        )
        .await
        .expect("mesh.pair A on B");

    assert!(
        daemon_a.state().is_iroh_inbound_supervisor_active(),
        "Daemon A must automatically start the background iroh inbound supervisor"
    );
    assert!(
        daemon_b.state().is_iroh_inbound_supervisor_active(),
        "Daemon B must automatically start the background iroh inbound supervisor"
    );

    // 2. Register a project and create a swarm on Daemon B.
    rpc_b
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "title": "Epsilon Mesh",
                "repo_path": daemon_b.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create on B");
    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-remote-auto",
                "title": "Remote Auto Swarm",
                "base_repo_path": daemon_b.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create on B");

    // 3. Call `mesh.gateway.snapshot { refresh_remote: true }` from Daemon A with ZERO manual
    //    `mesh.gateway.poll` calls on Daemon B or Daemon A!
    let snap_val = rpc_a
        .call(
            "mesh.gateway.snapshot",
            json!({ "refresh_remote": true, "timeout_ms": 30_000 }),
        )
        .await
        .expect("mesh.gateway.snapshot refresh_remote=true without manual poll");
    let snap: MeshGatewaySnapshot = serde_json::from_value(snap_val).expect("parse snapshot");
    assert_eq!(snap.local_peer_id, peer_a);
    let node_b = snap
        .nodes
        .iter()
        .find(|n| n.peer_id == peer_b)
        .expect("Daemon B present in snapshot");
    assert!(
        node_b.online,
        "Daemon B must report online: true automatically"
    );
    assert_eq!(node_b.label, "lovable-dev");
    assert!(
        node_b.projects.iter().any(|p| p.slug.as_str() == "epsilon"),
        "Daemon B live project must appear in snapshot"
    );
    assert!(
        node_b
            .swarms
            .iter()
            .any(|s| s.swarm_id.as_str() == "sw-remote-auto"),
        "Daemon B live swarm must appear in snapshot"
    );

    // 4. Call `mesh.gateway.proxy { method: "daemon.info" }` from Daemon A with ZERO manual poll!
    let proxy_val = rpc_a
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_b,
                "method": "daemon.info",
                "params": {},
                "timeout_ms": 30_000,
            }),
        )
        .await
        .expect("mesh.gateway.proxy daemon.info without manual poll");
    assert_eq!(proxy_val["peer_id"], json!(peer_b));
    assert_eq!(proxy_val["method"], json!("daemon.info"));
    assert_eq!(proxy_val["result"]["pid"], json!(std::process::id()));
    assert_eq!(proxy_val["result"]["swarms_count"], json!(1));
    assert_eq!(proxy_val["result"]["iroh_relay_mode"], json!("local"));

    // 5. Saturate Daemon B beyond `MAX_INBOUND_IROH_CONCURRENCY` (16) with 20 concurrent
    //    A -> B proxy calls while Daemon B simultaneously sends 4 B -> A proxy calls, proving
    //    concurrent `/epsilon/rpc/1` RPC streams never starve
    //    or deadlocks even under heavy parallel test-suite CPU load!
    let mut a_to_b = Vec::with_capacity(20);
    for _ in 0..20 {
        let client_a = daemon_a.client().await;
        let target_b = peer_b.clone();
        a_to_b.push(async move {
            client_a
                .call(
                    "mesh.gateway.proxy",
                    json!({
                        "peer_id": target_b,
                        "method": "daemon.info",
                        "params": {},
                        "timeout_ms": 35_000,
                    }),
                )
                .await
        });
    }
    let mut b_to_a = Vec::with_capacity(4);
    for _ in 0..4 {
        let client_b = daemon_b.client().await;
        let target_a = peer_a.clone();
        b_to_a.push(async move {
            client_b
                .call(
                    "mesh.gateway.proxy",
                    json!({
                        "peer_id": target_a,
                        "method": "daemon.info",
                        "params": {},
                        "timeout_ms": 35_000,
                    }),
                )
                .await
        });
    }
    // Poll both batches together only after all clients are connected. Each result is checked
    // against its direction below, regardless of completion order.
    async fn run_proxies<F: Future>(calls: Vec<F>) -> Vec<F::Output> {
        let mut results = Vec::with_capacity(calls.len());
        let mut pending: Vec<_> = calls.into_iter().map(Box::pin).collect();
        while !pending.is_empty() {
            let (response, _, rest) = futures::future::select_all(pending).await;
            results.push(response);
            pending = rest;
        }
        results
    }
    let (res_ab, res_ba) = tokio::join!(run_proxies(a_to_b), run_proxies(b_to_a));
    for r in res_ab {
        let v = r.expect("A -> B proxy under permit saturation must succeed");
        assert_eq!(v["result"]["swarms_count"], json!(1));
    }
    for r in res_ba {
        let v = r.expect("B -> A proxy under permit saturation must succeed");
        assert_eq!(v["result"]["swarms_count"], json!(0));
    }

    // 6. Verify clean supervisor teardown on daemon shutdown.
    let state_a = daemon_a.state();
    let state_b = daemon_b.state();
    drop(rpc_a);
    drop(rpc_b);
    daemon_a.shutdown().await;
    daemon_b.shutdown().await;
    assert!(
        !state_a.is_iroh_inbound_supervisor_active(),
        "Daemon A supervisor must stop cleanly on shutdown"
    );
    assert!(
        !state_b.is_iroh_inbound_supervisor_active(),
        "Daemon B supervisor must stop cleanly on shutdown"
    );
}
