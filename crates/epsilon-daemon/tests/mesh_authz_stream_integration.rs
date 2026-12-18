//! End-to-end Wave 3A integration tests for receiver-enforced zero-trust authorization PEP,
//! full-duplex `/epsilon/rpc/1` streaming + `mesh.tunnel.open` upgrade, live revocation and
//! certificate-expiry teardown, and self-healing address refresh (ADR 0024, `SEC-01..SEC-12`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_bus::{
    Ed25519KeyPair, Ed25519KeyPairExt, RendezvousServer, RendezvousServerConfig, SwarmKey,
    sign_contact_card,
};
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    SignatureSigner,
};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, MeshControlFrame, RpcClient, RpcClientError,
};
use epsilon_proto::{
    DaemonEvent, EventScope, MeshErrorKind, PeerId, RpcProxyRequest, RpcProxyWireFrame,
    SignedPeerEndpointRecord, SwarmId, TokenUsage,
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

    fn advance_ms(&self, delta: u64) {
        self.now_ms.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct StaticModel {
    reply: String,
    usage: TokenUsage,
}

#[async_trait]
impl ModelClient for StaticModel {
    async fn stream_turn(&self, _request: ModelRequest) -> CoreResult<ModelEventStream> {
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
    async fn start(clock: Arc<ManualClock>, model_reply: &str) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");
        std::fs::create_dir_all(&home_dir).expect("create home dir");
        let socket_path = home_dir.join("daemon.sock");

        let model: Arc<dyn ModelClient> = Arc::new(StaticModel {
            reply: model_reply.to_owned(),
            usage: TokenUsage {
                prompt_tokens: 10,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 10,
                total_tokens: 20,
            },
        });

        let mut cfg = DaemonConfig::for_home_dir(&home_dir);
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

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            let _ = running.shutdown().await;
        }
        let _ = std::fs::remove_file(&self.socket_path);

        let mut cfg = DaemonConfig::for_home_dir(&self.home_dir);
        cfg.clock = Some(clock);
        cfg.model = Some(Arc::clone(&self.model));

        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        let running = server.spawn();
        self.running = Some(running);
    }

    fn state(&self) -> Arc<DaemonState> {
        self.running.as_ref().expect("daemon running").state()
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc client")
    }

    async fn local_direct_addrs(&self) -> Vec<String> {
        let transport = self
            .state()
            .iroh_transport()
            .await
            .expect("live iroh transport");
        transport
            .local_endpoint_addr()
            .ip_addrs()
            .map(|a| a.to_string())
            .collect()
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            let _ = running.shutdown().await;
        }
    }
}

async fn pair_node(
    issuer_rpc: &RpcClient,
    issuer_init: &Value,
    joiner_rpc: &RpcClient,
    label: &str,
    trust_tier: &str,
    allowed_projects: Vec<&str>,
    ttl_ms: Option<u64>,
) -> PeerId {
    let joiner_peer = PeerId::parse(
        joiner_rpc
            .call("bus.id", json!({}))
            .await
            .expect("bus.id joiner")["peer_id"]
            .as_str()
            .expect("peer_id"),
    )
    .expect("valid joiner peer_id");

    let mut inv_params = json!({
        "peer_id": joiner_peer,
        "label": label,
        "trust_tier": trust_tier,
        "can_enroll_ephemeral": false,
        "allowed_projects": allowed_projects,
        "ttl_ms": ttl_ms.unwrap_or(3_600_000),
    });
    if allowed_projects.is_empty() {
        inv_params
            .as_object_mut()
            .unwrap()
            .remove("allowed_projects");
    }
    let inv = issuer_rpc
        .call("mesh.invite", inv_params)
        .await
        .expect("mesh.invite");
    let joined = joiner_rpc
        .call("mesh.join", json!({ "token": inv["token"] }))
        .await
        .expect("mesh.join");
    let joiner_addrs = joined["bound_addrs"].clone();
    let joiner_cert = inv["token"]["issued_cert"].clone();

    issuer_rpc
        .call(
            "mesh.pair",
            json!({
                "cert": joiner_cert,
                "direct_addrs": joiner_addrs,
            }),
        )
        .await
        .expect("issuer mesh.pair joiner");

    joiner_rpc
        .call(
            "mesh.pair",
            json!({
                "cert": issuer_init["node_cert"],
                "direct_addrs": issuer_init["bound_addrs"],
            }),
        )
        .await
        .expect("joiner mesh.pair issuer");

    joiner_peer
}

async fn open_tunnel(local_socket: &Path, target_node: &str) -> (RpcClient, Value) {
    let client = RpcClient::connect_unix(local_socket)
        .await
        .expect("connect local socket for tunnel");
    let resp = client
        .call("mesh.tunnel.open", json!({ "node": target_node }))
        .await
        .expect("mesh.tunnel.open");
    (client, resp)
}

fn assert_rpc_code(err: &RpcClientError, expected: MeshErrorKind, context: &str) {
    assert!(
        matches!(err, RpcClientError::Rpc { code, .. } if *code == expected.rpc_error_code()),
        "{context}: expected {:?} ({}), got {err:?}",
        expected,
        expected.rpc_error_code()
    );
}

#[tokio::test]
async fn zero_trust_pep_matrix_streaming_rpc_tunnel_events_and_anti_replay_e2e() {
    let clock = Arc::new(ManualClock::new(1_770_000_000_000));

    let owner = TestNode::start(Arc::clone(&clock), "owner-ack").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev-ack").await;
    let vm = TestNode::start(Arc::clone(&clock), "vm-ack").await;

    let rpc_owner = owner.client().await;
    let rpc_dev = dev.client().await;
    let rpc_vm = vm.client().await;

    // 1. Initialize root mesh on `owner` (`OwnerDevice`) and enroll `dev` (`DevServer`) +
    //    `vm` (`EphemeralVm`, scoped strictly to `["alpha"]`).
    let init = rpc_owner
        .call("mesh.init", json!({ "label": "owner-laptop" }))
        .await
        .expect("mesh.init");
    let peer_owner = PeerId::parse(init["peer_id"].as_str().unwrap()).unwrap();

    let peer_dev = pair_node(
        &rpc_owner,
        &init,
        &rpc_dev,
        "dev-server",
        "dev_server",
        vec![],
        None,
    )
    .await;

    let _peer_vm = pair_node(
        &rpc_owner,
        &init,
        &rpc_vm,
        "ephemeral-vm",
        "ephemeral_vm",
        vec!["alpha"],
        None,
    )
    .await;

    // Register two projects on `owner`: `"alpha"` and `"secret-beta"`, plus one swarm on each,
    // plus one pinned UserAgent session on `owner`.
    let owner_alpha_dir = owner.repo_dir.join("alpha");
    let owner_beta_dir = owner.repo_dir.join("secret-beta");
    let dev_alpha_dir = dev.repo_dir.join("alpha");
    for dir in [&owner_alpha_dir, &owner_beta_dir, &dev_alpha_dir] {
        std::fs::create_dir_all(dir).unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@epsilon.local"],
            vec!["config", "user.name", "Epsilon Test"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(&args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(dir.join("README.md"), "# test\n").unwrap();
        for args in [vec!["add", "README.md"], vec!["commit", "-q", "-m", "init"]] {
            assert!(
                std::process::Command::new("git")
                    .args(&args)
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }

    rpc_owner
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha Owner",
                "repo_path": owner_alpha_dir.display().to_string(),
            }),
        )
        .await
        .expect("create alpha on owner");
    rpc_owner
        .call(
            "project.create",
            json!({
                "slug": "secret-beta",
                "title": "Secret Beta Owner",
                "repo_path": owner_beta_dir.display().to_string(),
            }),
        )
        .await
        .expect("create secret-beta on owner");

    rpc_owner
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-owner-alpha",
                "title": "Owner Alpha",
                "project": "alpha",
                "base_repo_path": owner_alpha_dir.display().to_string(),
            }),
        )
        .await
        .expect("create sw-owner-alpha");
    rpc_owner
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-owner-beta",
                "title": "Owner Beta",
                "project": "secret-beta",
                "base_repo_path": owner_beta_dir.display().to_string(),
            }),
        )
        .await
        .expect("create sw-owner-beta");

    // Create a pinned UserAgent session on `owner` (SEC-11 isolation target).
    let ua_resp = rpc_owner
        .call("user_agent.init", json!({ "server_id": "owner-laptop" }))
        .await
        .expect("init user_agent on owner");
    let ua_session_id = ua_resp["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Register `"alpha"` + `"sw-dev-alpha"` on `dev`.
    rpc_dev
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha Dev",
                "repo_path": dev_alpha_dir.display().to_string(),
            }),
        )
        .await
        .expect("create alpha on dev");
    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-dev-alpha",
                "title": "Dev Alpha",
                "project": "alpha",
                "base_repo_path": dev_alpha_dir.display().to_string(),
            }),
        )
        .await
        .expect("create sw-dev-alpha");

    // =========================================================================
    // A. OwnerDevice -> DevServer full-duplex `/epsilon/rpc/1` tunnel + events!
    // =========================================================================
    let (owner_to_dev, tunnel_meta) = open_tunnel(&owner.socket_path, "dev-server").await;
    assert_eq!(tunnel_meta["attached"], json!(true));
    assert_eq!(tunnel_meta["mode"], json!("iroh_quic"));
    assert_eq!(tunnel_meta["peer_id"], json!(peer_dev.as_str()));

    // A1. LocalOnly methods MUST be hard-denied even for `OwnerDevice` over `/epsilon/rpc/1`!
    for local_only in [
        "policy.set",
        "mesh.revoke",
        "mesh.init",
        "mesh.tunnel.open",
        "mesh.gateway.proxy",
        "mesh.invite",
    ] {
        let err = owner_to_dev
            .call(local_only, json!({}))
            .await
            .expect_err("LocalOnly must be rejected over /epsilon/rpc/1");
        assert_rpc_code(&err, MeshErrorKind::AuthDenied, local_only);
    }
    // Verify `dev` policy was NEVER mutated.
    let dev_policy = rpc_dev.call("policy.get", json!({})).await.unwrap();
    assert_eq!(dev_policy["policy"]["default_dev_server"], json!("ask"));

    // A2. OwnerDevice CAN execute NodeRead, ScopedRead, and ProjectMutate on `dev`!
    let ping = owner_to_dev
        .call("daemon.ping", json!({}))
        .await
        .expect("remote daemon.ping");
    assert_eq!(ping["ok"], json!(true));

    let summary = owner_to_dev
        .call("mesh.node.summary", json!({}))
        .await
        .expect("remote mesh.node.summary");
    assert_eq!(summary["projects"].as_array().unwrap().len(), 1);

    // Subscribe to live events on `dev` over the SAME multiplexed `/epsilon/rpc/1` tunnel!
    let (_ack, mut dev_events) = owner_to_dev
        .subscribe(EventScope::Swarm(SwarmId::from("sw-dev-alpha")), None)
        .await
        .expect("remote events.subscribe");

    // Mutate `dev`'s board via the tunnel AND verify the live EventEnvelope streams back!
    let posted = owner_to_dev
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-dev-alpha",
                "from": "coordinator",
                "body": "hello over /epsilon/rpc/1",
            }),
        )
        .await
        .expect("remote owner board.post on dev");
    assert!(posted["message"]["seq"].as_u64().unwrap() >= 1);

    let received_board_event = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(env) = dev_events.recv().await {
            if let DaemonEvent::BoardPosted { message } = env.event
                && message.body == "hello over /epsilon/rpc/1"
            {
                return true;
            }
        }
        false
    })
    .await
    .expect("timeout waiting for remote BoardPosted event");
    assert!(received_board_event, "must receive live BoardPosted event");

    // OwnerDevice CAN start a session and prompt on `dev`!
    let dev_sess = owner_to_dev
        .call(
            "session.create",
            json!({ "workspace_path": dev_alpha_dir.display().to_string() }),
        )
        .await
        .expect("remote session.create on dev");
    let dev_sid = dev_sess["session_id"].as_str().unwrap().to_owned();
    let prompt_res = owner_to_dev
        .call(
            "session.prompt",
            json!({ "session_id": dev_sid, "text": "ping from owner", "wait": true }),
        )
        .await
        .expect("remote session.prompt on dev");
    assert!(prompt_res["ok"].as_bool().unwrap_or(true));

    // =========================================================================
    // B. DevServer -> OwnerDevice: `[D68]` inbound-policy.json + UserAgent + Anti-chain!
    // =========================================================================
    let (dev_to_owner, _) = open_tunnel(&dev.socket_path, "owner-laptop").await;

    // B1. Default policy is `Ask` -> ALL ProjectMutate calls from `dev` fail closed with PolicyDenied!
    let err_post_ask = dev_to_owner
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-owner-alpha",
                "from": "coordinator",
                "body": "should be denied under ask",
            }),
        )
        .await
        .expect_err("dev board.post must fail under default ask policy");
    assert_rpc_code(
        &err_post_ask,
        MeshErrorKind::PolicyDenied,
        "dev board.post under Ask",
    );

    let err_sess_ask = dev_to_owner
        .call(
            "session.create",
            json!({ "workspace_path": owner_alpha_dir.display().to_string() }),
        )
        .await
        .expect_err("dev session.create must fail under default ask policy");
    assert_rpc_code(
        &err_sess_ask,
        MeshErrorKind::PolicyDenied,
        "dev session.create under Ask",
    );

    // B2. SEC-11: `dev` MUST NOT read, mutate, or see `owner`'s pinned UserAgent session!
    let err_ua_open = dev_to_owner
        .call("session.open", json!({ "session_id": ua_session_id }))
        .await
        .expect_err("dev must not open owner UserAgent session");
    assert_rpc_code(&err_ua_open, MeshErrorKind::AuthDenied, "dev open UA");

    let dev_seen_sessions = dev_to_owner
        .call("session.list", json!({}))
        .await
        .expect("dev session.list");
    let dev_sids: Vec<&str> = dev_seen_sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["session_id"].as_str())
        .collect();
    assert!(
        !dev_sids.contains(&ua_session_id.as_str()),
        "UserAgent session MUST be redacted from DevServer session.list"
    );

    // B3. Owner locally grants `Auto` ONLY for project `"alpha"` via local `policy.set`.
    rpc_owner
        .call(
            "policy.set",
            json!({
                "default_dev_server": "ask",
                "project": { "slug": "alpha", "mode": "auto" },
            }),
        )
        .await
        .expect("owner local policy.set per_project alpha=auto");

    // Now `dev` CAN mutate `"alpha"`...
    dev_to_owner
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-owner-alpha",
                "from": "coordinator",
                "body": "authorized under alpha=auto",
            }),
        )
        .await
        .expect("dev board.post on alpha succeeds under per_project=auto");

    // ...but `"secret-beta"` STILL fails closed with PolicyDenied!
    let err_beta = dev_to_owner
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-owner-beta",
                "from": "coordinator",
                "body": "must not cross to secret-beta",
            }),
        )
        .await
        .expect_err("dev board.post on secret-beta must still be denied");
    assert_rpc_code(
        &err_beta,
        MeshErrorKind::PolicyDenied,
        "dev board.post on secret-beta",
    );

    // B4. SEC-10: `dev` MUST NEVER chain remote `swarm.add` with `node` / `node_selector`!
    let err_chain = dev_to_owner
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-owner-alpha",
                "name": "chained-worker",
                "workspace_mode": "worktree",
                "node": "ephemeral-vm",
                "brief": "chain attempt",
            }),
        )
        .await
        .expect_err("dev remote swarm.add chaining must be denied");
    assert_rpc_code(&err_chain, MeshErrorKind::AuthDenied, "dev anti-chain");

    // B5. SEC-11: Peer-bound transfer ownership!
    let xfer = dev_to_owner
        .call(
            "transfer.begin",
            json!({
                "workspace": owner_alpha_dir.display().to_string(),
                "header": {
                    "transfer_id": "xfer-dev-001",
                    "rel_path": "notes.txt",
                    "total_bytes": 4,
                    "sha256_hex": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                },
            }),
        )
        .await
        .expect("dev transfer.begin on alpha");
    let xfer_id = xfer["transfer_id"].as_str().unwrap().to_owned();
    // Owner starts a local transfer on `alpha`, and `dev` (even with alpha=auto!) MUST NOT hijack
    // or abort a transfer owned by another principal!
    rpc_owner
        .call(
            "transfer.begin",
            json!({
                "workspace": owner_alpha_dir.display().to_string(),
                "header": {
                    "transfer_id": "xfer-owner-local-001",
                    "rel_path": "owner-only.txt",
                    "total_bytes": 4,
                    "sha256_hex": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                },
            }),
        )
        .await
        .expect("owner local transfer.begin");
    let err_hijack = dev_to_owner
        .call(
            "transfer.abort",
            json!({ "transfer_id": "xfer-owner-local-001" }),
        )
        .await
        .expect_err("dev must not hijack another principal's active transfer");
    assert_rpc_code(
        &err_hijack,
        MeshErrorKind::AuthDenied,
        "dev cross-principal transfer.abort",
    );

    // B6. Setting `per_peer[dev] = "off"` blocks BOTH mutations AND reads for `dev`!
    rpc_owner
        .call(
            "policy.set",
            json!({
                "peer": { "peer_id": peer_dev.as_str(), "mode": "off" },
            }),
        )
        .await
        .expect("owner local policy.set per_peer dev=off");

    let err_dev_read_off = dev_to_owner
        .call("project.list", json!({}))
        .await
        .expect_err("dev reads must fail when per_peer=off");
    assert_rpc_code(
        &err_dev_read_off,
        MeshErrorKind::PolicyDenied,
        "dev read under per_peer=off",
    );

    // =========================================================================
    // C. EphemeralVm -> OwnerDevice: zero mutations, strict `["alpha"]` scoping!
    // =========================================================================
    let (vm_to_owner, _) = open_tunnel(&vm.socket_path, "owner-laptop").await;

    // C1. Denied ProjectMutate, OwnerAdmin, NodeRead, and transfer hijack!
    for (method, params) in [
        (
            "board.post",
            json!({ "swarm_id": "sw-owner-alpha", "from": "vm", "body": "no" }),
        ),
        (
            "session.create",
            json!({ "workspace_path": owner_alpha_dir.display().to_string() }),
        ),
        ("transfer.abort", json!({ "transfer_id": xfer_id })),
        ("session.list", json!({})),
        ("mesh.node.summary", json!({})),
        (
            "project.create",
            json!({
                "slug": "pwn",
                "title": "Pwn",
                "repo_path": owner_alpha_dir.display().to_string(),
            }),
        ),
    ] {
        let err = vm_to_owner
            .call(method, params)
            .await
            .expect_err("EphemeralVm must be denied");
        assert_rpc_code(&err, MeshErrorKind::AuthDenied, method);
    }

    // C2. `project.list` & `swarm.list` strictly filtered to `["alpha"]`!
    let vm_projects = vm_to_owner
        .call("project.list", json!({}))
        .await
        .expect("vm project.list");
    let proj_arr = vm_projects["projects"].as_array().unwrap();
    assert_eq!(proj_arr.len(), 1);
    assert_eq!(proj_arr[0]["slug"], json!("alpha"));

    // C3. `events.subscribe` denied on Global and on out-of-scope `"sw-owner-beta"`,
    //     allowed on in-scope `"sw-owner-alpha"`!
    let err_global_sub = vm_to_owner
        .subscribe(EventScope::Global, None)
        .await
        .expect_err("EphemeralVm must be denied EventScope::Global");
    assert_rpc_code(&err_global_sub, MeshErrorKind::AuthDenied, "vm global sub");

    let err_beta_sub = vm_to_owner
        .subscribe(EventScope::Swarm(SwarmId::from("sw-owner-beta")), None)
        .await
        .expect_err("EphemeralVm must be denied out-of-scope swarm sub");
    assert_rpc_code(&err_beta_sub, MeshErrorKind::AuthDenied, "vm beta sub");

    let (_vm_ack, mut vm_events) = vm_to_owner
        .subscribe(EventScope::Swarm(SwarmId::from("sw-owner-alpha")), None)
        .await
        .expect("EphemeralVm allowed to subscribe to sw-owner-alpha");

    rpc_owner
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-owner-alpha",
                "from": "coordinator",
                "body": "visible to vm on alpha",
            }),
        )
        .await
        .expect("local board.post on alpha");

    let vm_got_alpha = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(env) = vm_events.recv().await {
            if let DaemonEvent::BoardPosted { message } = env.event
                && message.body == "visible to vm on alpha"
            {
                return true;
            }
        }
        false
    })
    .await
    .expect("timeout waiting for alpha event on vm");
    assert!(vm_got_alpha);

    // =========================================================================
    // D. SEC-09: Unary `ALPN_RPC_PROXY` mutation replay cache rejects duplicate request_id!
    // =========================================================================
    let owner_key =
        Ed25519KeyPair::load_from_file(&owner.home_dir.join("bus.key")).expect("owner bus.key");
    let now_ms = clock.now_ms();
    let mut replay_req = RpcProxyRequest {
        request_id: "replay-mut-001".to_owned(),
        requester_peer: peer_owner.clone(),
        target_peer: peer_dev.clone(),
        method: "board.post".to_owned(),
        params: json!({
            "swarm_id": "sw-dev-alpha",
            "from": "coordinator",
            "body": "once-only replay check",
        }),
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + 30_000,
        hop_count: 0,
        signature_hex: String::new(),
    };
    replay_req.signature_hex = owner_key.sign(&replay_req.canonical_bytes());
    let replay_wire = serde_json::to_vec(&RpcProxyWireFrame::Request(replay_req)).unwrap();

    // First delivery succeeds.
    let first = dev
        .state()
        .handle_rpc_proxy_frame(&peer_owner, &replay_wire)
        .await
        .expect("first delivery handled")
        .expect("first response");
    assert!(first.ok, "first mutating proxy call must succeed");

    // Exact replay MUST be hard-rejected by RpcReplayCache without creating a second board post!
    let second = dev
        .state()
        .handle_rpc_proxy_frame(&peer_owner, &replay_wire)
        .await
        .expect("second delivery handled with denial")
        .expect("denial response");
    assert!(!second.ok, "replayed mutating request_id MUST be rejected");
    assert!(
        second
            .error
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("replay"),
        "expected replay error, got {:?}",
        second.error
    );

    let board = rpc_dev
        .call("board.list", json!({ "swarm_id": "sw-dev-alpha" }))
        .await
        .unwrap();
    let replay_matches = board["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["body"] == json!("once-only replay check"))
        .count();
    assert_eq!(
        replay_matches, 1,
        "replay cache must prevent duplicate side effects"
    );

    drop(owner_to_dev);
    drop(dev_to_owner);
    drop(vm_to_owner);
    vm.shutdown().await;
    dev.shutdown().await;
    owner.shutdown().await;
}

#[tokio::test]
async fn live_revocation_and_cert_expiry_immediately_teardown_active_rpc_streams() {
    let clock = Arc::new(ManualClock::new(1_770_100_000_000));

    let owner = TestNode::start(Arc::clone(&clock), "ok").await;
    let dev = TestNode::start(Arc::clone(&clock), "ok").await;
    let vm = TestNode::start(Arc::clone(&clock), "ok").await;

    let rpc_owner = owner.client().await;
    let rpc_dev = dev.client().await;
    let rpc_vm = vm.client().await;

    let init = rpc_owner
        .call("mesh.init", json!({ "label": "owner-root" }))
        .await
        .expect("mesh.init");

    // 1. Enroll `dev` (normal TTL) and `vm` (short 60s TTL for deterministic ManualClock expiry!).
    let peer_dev = pair_node(
        &rpc_owner,
        &init,
        &rpc_dev,
        "dev-node",
        "dev_server",
        vec![],
        None,
    )
    .await;

    let _peer_vm = pair_node(
        &rpc_owner,
        &init,
        &rpc_vm,
        "short-ttl-vm",
        "ephemeral_vm",
        vec!["alpha"],
        Some(60_000),
    )
    .await;

    // 2. Open LIVE `/epsilon/rpc/1` tunnels from BOTH `dev` -> `owner` and `vm` -> `owner`!
    let (dev_to_owner, _) = open_tunnel(&dev.socket_path, "owner-root").await;
    let ping_dev = dev_to_owner.call("daemon.ping", json!({})).await.unwrap();
    assert_eq!(ping_dev["ok"], json!(true));

    let (vm_to_owner, _) = open_tunnel(&vm.socket_path, "owner-root").await;
    let vm_projs = vm_to_owner.call("project.list", json!({})).await.unwrap();
    assert!(vm_projs["projects"].is_array());

    // 3. LIVE REVOCATION TEARDOWN: `owner` revokes `dev` while `dev_to_owner` stream is ACTIVE!
    rpc_owner
        .call("mesh.revoke", json!({ "peer_id": peer_dev }))
        .await
        .expect("mesh.revoke dev");

    // The active stream MUST tear down promptly without requiring a reconnect!
    let teardown_ok = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match dev_to_owner.call("daemon.ping", json!({})).await {
                Err(_) => return true,
                Ok(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    })
    .await
    .expect("active stream must close promptly upon live revocation");
    assert!(teardown_ok);

    // Reconnecting after revocation MUST also fail closed!
    let reconnect_client = RpcClient::connect_unix(&dev.socket_path).await.unwrap();
    let reconnect_err = reconnect_client
        .call("mesh.tunnel.open", json!({ "node": "owner-root" }))
        .await
        .expect_err("revoked peer reconnect must fail closed");
    assert!(
        matches!(reconnect_err, RpcClientError::Rpc { .. }),
        "expected RPC error on revoked reconnect, got {reconnect_err:?}"
    );

    // 4. LIVE CERT EXPIRY TEARDOWN: advance `ManualClock` past `vm`'s 60_000ms cert TTL while
    //    `vm_to_owner` stream is STILL OPEN!
    clock.advance_ms(65_000);

    let expiry_closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match vm_to_owner.call("project.list", json!({})).await {
                Err(_) => return true,
                Ok(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    })
    .await
    .expect("active stream must terminate promptly once certificate expires");
    assert!(expiry_closed);

    drop(dev_to_owner);
    drop(vm_to_owner);
    vm.shutdown().await;
    dev.shutdown().await;
    owner.shutdown().await;
}

#[tokio::test]
async fn self_healing_endpoint_refresh_layer0_and_rendezvous_contact_card_after_restart() {
    let clock = Arc::new(ManualClock::new(1_770_200_000_000));

    let owner = TestNode::start(Arc::clone(&clock), "ok").await;
    let mut dev = TestNode::start(Arc::clone(&clock), "ok").await;

    let rpc_owner = owner.client().await;
    let rpc_dev = dev.client().await;

    let init = rpc_owner
        .call("mesh.init", json!({ "label": "owner-home" }))
        .await
        .expect("mesh.init");

    let peer_dev = pair_node(
        &rpc_owner,
        &init,
        &rpc_dev,
        "dev-restartable",
        "dev_server",
        vec![],
        None,
    )
    .await;

    // Verify initial live tunnel works and record `dev`'s original UDP addresses.
    let (t1, _) = open_tunnel(&owner.socket_path, "dev-restartable").await;
    assert_eq!(
        t1.call("daemon.ping", json!({})).await.unwrap()["ok"],
        json!(true)
    );
    drop(t1);
    drop(rpc_dev);

    let old_addrs = dev.local_direct_addrs().await;
    assert!(!old_addrs.is_empty());

    // Restart `dev` on the same `home_dir` -> binds a fresh ephemeral UDP port!
    clock.advance_ms(1_000);
    dev.restart(Arc::clone(&clock)).await;
    let new_addrs = dev.local_direct_addrs().await;
    assert!(!new_addrs.is_empty());

    // =========================================================================
    // Layer 0: Signed `MeshControlFrame::EndpointAnnounce` + monotonic epoch anti-replay!
    // =========================================================================
    let dev_key =
        Ed25519KeyPair::load_from_file(&dev.home_dir.join("bus.key")).expect("dev bus.key");
    let fresh_epoch = clock.now_ms() + 10_000;
    let fresh_record = sign_contact_card(&dev_key, fresh_epoch, new_addrs.clone(), None)
        .expect("sign fresh endpoint record");

    let announce_bytes = serde_json::to_vec(&MeshControlFrame::EndpointAnnounce {
        endpoint_record: fresh_record,
    })
    .unwrap();
    owner
        .state()
        .handle_mesh_control_frame(&peer_dev, &announce_bytes)
        .await
        .expect("fresh EndpointAnnounce applied");

    // Stale lower-epoch record pointing to dead address MUST be ignored fail-closed!
    let stale_record = sign_contact_card(
        &dev_key,
        fresh_epoch - 1,
        vec!["127.0.0.1:1".to_owned()],
        None,
    )
    .expect("sign stale endpoint record");
    let stale_bytes = serde_json::to_vec(&MeshControlFrame::EndpointAnnounce {
        endpoint_record: stale_record,
    })
    .unwrap();
    owner
        .state()
        .handle_mesh_control_frame(&peer_dev, &stale_bytes)
        .await
        .expect("stale EndpointAnnounce ignored cleanly without erroring peer");

    // Verify `owner` can immediately tunnel to restarted `dev` using the refreshed UDP address!
    let (t2, _) = open_tunnel(&owner.socket_path, "dev-restartable").await;
    assert_eq!(
        t2.call("daemon.ping", json!({})).await.unwrap()["ok"],
        json!(true),
        "owner must reconnect seamlessly after Layer 0 EndpointAnnounce"
    );
    drop(t2);

    // =========================================================================
    // Layer 1: Zero-knowledge Rendezvous `ContactCard` fallback after poisoning stale addr!
    // =========================================================================
    let rdv_server = RendezvousServer::bind(RendezvousServerConfig::default())
        .await
        .expect("bind loopback rendezvous server");
    let rdv_url = rdv_server.base_url().to_owned();
    let contact_key = SwarmKey::from_bytes([0x5A; 32]);

    // Restart `dev` a second time for a fresh port AND poison `owner`'s cached endpoint for `dev`
    // with an unreachable address so ONLY the Rendezvous `ContactCard` can heal it!
    clock.advance_ms(5_000);
    dev.restart(Arc::clone(&clock)).await;
    let rdv_new_addrs = dev.local_direct_addrs().await;
    owner
        .state()
        .iroh_transport()
        .await
        .unwrap()
        .apply_observed_peer_endpoint(peer_dev.clone(), vec!["127.0.0.1:1".to_owned()], None)
        .await
        .expect("poison owner cached endpoint");

    // `dev` publishes its signed encrypted `ContactCard` to loopback Rendezvous.
    dev.state()
        .publish_local_contact_card_to_rendezvous(&rdv_url, &contact_key)
        .await
        .expect("dev publishes encrypted contact card");

    // `owner` fetches & verifies peer `ContactCard`s from Rendezvous and heals `dev`'s address!
    let applied: Vec<SignedPeerEndpointRecord> = owner
        .state()
        .fetch_peer_contact_cards_from_rendezvous(&rdv_url, &contact_key)
        .await
        .expect("owner fetches contact cards from rendezvous");
    assert!(
        applied
            .iter()
            .any(|c| c.peer_id == peer_dev && c.direct_addrs == rdv_new_addrs),
        "owner must apply dev's freshly published ContactCard from Rendezvous"
    );

    // Immediately verify live `/epsilon/rpc/1` tunnel succeeds over the healed Rendezvous address!
    let (t3, _) = open_tunnel(&owner.socket_path, "dev-restartable").await;
    assert_eq!(
        t3.call("daemon.ping", json!({})).await.unwrap()["ok"],
        json!(true),
        "owner must reconnect seamlessly after Layer 1 Rendezvous ContactCard healing"
    );
    drop(t3);

    rdv_server.shutdown().await;
    dev.shutdown().await;
    owner.shutdown().await;
}
