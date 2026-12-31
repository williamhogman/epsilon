//! End-to-end Wave 3A integration tests for receiver-enforced zero-trust authorization PEP,
//! full-duplex `/epsilon/rpc/1` streaming + `mesh.tunnel.open` upgrade, live revocation and
//! certificate-expiry teardown, and self-healing address refresh (ADR 0024, `SEC-01..SEC-12`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_bus::{Ed25519KeyPair, Ed25519KeyPairExt, RendezvousServer, RendezvousServerConfig};
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    sign_peer_endpoint_record,
};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, MeshControlFrame, RpcClient, RpcClientError,
};
use epsilon_proto::{
    DaemonEvent, EventScope, InboxProjectionSnapshot, MeshErrorKind, PeerId, RpcError,
    SignedPeerEndpointRecord, SwarmId, TokenUsage,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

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
            .call("mesh.bus.id", json!({}))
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
    let _peer_owner = PeerId::parse(init["peer_id"].as_str().unwrap()).unwrap();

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
    let fresh_record = sign_peer_endpoint_record(
        SignedPeerEndpointRecord {
            peer_id: dev_key.peer_id(),
            endpoint_epoch_ms: fresh_epoch,
            direct_addrs: new_addrs.clone(),
            relay_url: None,
            signature_hex: String::new(),
        },
        &dev_key,
    )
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
    let stale_record = sign_peer_endpoint_record(
        SignedPeerEndpointRecord {
            peer_id: dev_key.peer_id(),
            endpoint_epoch_ms: fresh_epoch - 1,
            direct_addrs: vec!["127.0.0.1:1".to_owned()],
            relay_url: None,
            signature_hex: String::new(),
        },
        &dev_key,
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
    // Layer 1: Zero-knowledge Rendezvous `/v2` `ContactCard` fallback after poisoning stale addr!
    // =========================================================================
    let rdv_server = RendezvousServer::bind(RendezvousServerConfig {
        clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind loopback rendezvous server");
    let rdv_url = rdv_server.base_url().to_owned();
    let rdv_key_hex = "5a".repeat(32);

    // Restart `dev` a second time for a fresh port AND poison `owner`'s cached endpoint for `dev`
    // with an unreachable address so ONLY the Rendezvous `/v2` `ContactCard` can heal it!
    clock.advance_ms(5_000);
    dev.restart(Arc::clone(&clock)).await;
    let rdv_new_addrs = dev.local_direct_addrs().await;
    let rpc_dev2 = dev.client().await;
    for cli in [&rpc_owner, &rpc_dev2] {
        cli.call(
            "mesh.rendezvous.configure",
            json!({
                "url": rdv_url,
                "key_hex": rdv_key_hex,
                "enabled": true,
            }),
        )
        .await
        .expect("configure /v2 rendezvous");
    }
    drop(rpc_dev2);

    owner
        .state()
        .iroh_transport()
        .await
        .unwrap()
        .apply_observed_peer_endpoint(peer_dev.clone(), vec!["127.0.0.1:1".to_owned()], None)
        .await
        .expect("poison owner cached endpoint");

    // `dev` publishes its signed encrypted `/v2` `ContactCard` to loopback Rendezvous.
    dev.state()
        .publish_local_contact_card()
        .await
        .expect("dev publishes encrypted /v2 contact card");

    // `owner` fetches & verifies `dev`'s `/v2` `ContactCard` from Rendezvous and heals `dev`'s address!
    let resolved = owner
        .state()
        .resolve_peer_contact_card(&peer_dev)
        .await
        .expect("owner resolves /v2 contact card from rendezvous")
        .expect("dev /v2 contact card must exist");
    assert_eq!(resolved.peer_id, peer_dev);
    assert_eq!(resolved.direct_addrs, rdv_new_addrs);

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

#[tokio::test]
async fn remote_stream_bounded_line_reader_handles_split_and_oversized_frames_across_expiry_ticks()
{
    let clock = Arc::new(ManualClock::new(1_770_010_000_000));
    let owner = TestNode::start(Arc::clone(&clock), "owner-ack").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev-ack").await;

    let rpc_owner = owner.client().await;
    let rpc_dev = dev.client().await;

    let init = rpc_owner
        .call("mesh.init", json!({ "label": "owner-line-target" }))
        .await
        .expect("mesh.init");
    let _peer_dev = pair_node(
        &rpc_owner,
        &init,
        &rpc_dev,
        "dev-line-caller",
        "dev_server",
        vec![],
        None,
    )
    .await;

    // Open a raw Unix stream and upgrade via `mesh.tunnel.open` onto `owner`'s remote
    // `/epsilon/rpc/1` `serve_stream_with_caller` loop (which polls 50ms expiry slices).
    let stream = UnixStream::connect(&dev.socket_path)
        .await
        .expect("connect raw unix stream");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let open_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "mesh.tunnel.open",
        "params": { "node": "owner-line-target" }
    });
    write_half
        .write_all(format!("{open_req}\n").as_bytes())
        .await
        .expect("write mesh.tunnel.open");
    write_half.flush().await.expect("flush mesh.tunnel.open");

    let mut open_resp_line = String::new();
    reader
        .read_line(&mut open_resp_line)
        .await
        .expect("read tunnel open response");
    let open_resp: Value = serde_json::from_str(&open_resp_line).expect("parse open response");
    assert_eq!(
        open_resp["result"]["attached"],
        json!(true),
        "tunnel must attach: {open_resp}"
    );

    // 1. Valid JSON-RPC line split across >50ms (`REMOTE_EXPIRY_CHECK_SLICE_MS = 50`) chunks
    //    must parse cleanly without prefix corruption.
    write_half
        .write_all(br#"{"jsonrpc":"2.0","id":101,"#)
        .await
        .expect("write chunk 1");
    write_half.flush().await.expect("flush chunk 1");
    tokio::time::sleep(Duration::from_millis(120)).await;
    write_half
        .write_all(br#""method":"daemon.ping","params":{}}"#)
        .await
        .expect("write chunk 2");
    write_half.write_all(b"\n").await.expect("write newline");
    write_half.flush().await.expect("flush chunk 2");

    let mut ping_resp_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        reader.read_line(&mut ping_resp_line),
    )
    .await
    .expect("timeout reading split ping response")
    .expect("read split ping response");
    let ping_resp: Value = serde_json::from_str(&ping_resp_line).expect("parse split ping resp");
    assert_eq!(ping_resp["id"], json!(101));
    assert_eq!(
        ping_resp["result"]["ok"],
        json!(true),
        "split remote frame must succeed without PARSE_ERROR: {ping_resp}"
    );

    // 2. Oversized multi-chunk line (>16 MiB MAX_FRAME_BYTES) split across >50ms chunks must
    //    still fail closed with INVALID_REQUEST (-32600) instead of resetting cumulative size.
    let chunk_a = vec![b'a'; 9 * 1024 * 1024];
    let chunk_b = vec![b'b'; 8 * 1024 * 1024];
    write_half
        .write_all(&chunk_a)
        .await
        .expect("write oversized chunk 1");
    write_half.flush().await.expect("flush oversized chunk 1");
    tokio::time::sleep(Duration::from_millis(120)).await;
    write_half
        .write_all(&chunk_b)
        .await
        .expect("write oversized chunk 2");
    write_half.write_all(b"\n").await.expect("write newline");
    write_half.flush().await.expect("flush oversized chunk 2");

    let mut oversize_resp_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        reader.read_line(&mut oversize_resp_line),
    )
    .await
    .expect("timeout reading oversized frame response")
    .expect("read oversized frame response");
    let oversize_resp: Value =
        serde_json::from_str(&oversize_resp_line).expect("parse oversized resp");
    assert_eq!(
        oversize_resp["error"]["code"],
        json!(RpcError::INVALID_REQUEST),
        "oversized multi-chunk frame must fail closed with INVALID_REQUEST: {oversize_resp}"
    );

    // 3. Stream remains usable for subsequent valid frames after draining the oversized line.
    write_half
        .write_all(br#"{"jsonrpc":"2.0","id":102,"method":"daemon.ping","params":{}}"#)
        .await
        .expect("write follow-up ping");
    write_half.write_all(b"\n").await.expect("write newline");
    write_half.flush().await.expect("flush follow-up ping");

    let mut follow_up_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        reader.read_line(&mut follow_up_line),
    )
    .await
    .expect("timeout reading follow-up ping")
    .expect("read follow-up ping");
    let follow_up_resp: Value = serde_json::from_str(&follow_up_line).expect("parse follow-up");
    assert_eq!(follow_up_resp["id"], json!(102));
    assert_eq!(follow_up_resp["result"]["ok"], json!(true));

    drop(reader);
    drop(write_half);
    dev.shutdown().await;
    owner.shutdown().await;
}

#[tokio::test]
async fn review_fix_round1_authz_containment_projection_and_antiloop_regressions() {
    let clock = Arc::new(ManualClock::new(1_770_020_000_000));

    let target = TestNode::start(Arc::clone(&clock), "target-ack").await;
    let scoped_dev = TestNode::start(Arc::clone(&clock), "scoped-dev-ack").await;
    let scoped_owner = TestNode::start(Arc::clone(&clock), "scoped-owner-ack").await;
    let unscoped_owner = TestNode::start(Arc::clone(&clock), "unscoped-owner-ack").await;
    let vm = TestNode::start(Arc::clone(&clock), "vm-ack").await;

    let rpc_target = target.client().await;
    let rpc_scoped_dev = scoped_dev.client().await;
    let rpc_scoped_owner = scoped_owner.client().await;
    let rpc_unscoped_owner = unscoped_owner.client().await;
    let rpc_vm = vm.client().await;

    let init = rpc_target
        .call("mesh.init", json!({ "label": "target-node" }))
        .await
        .expect("mesh.init target");

    let _peer_scoped_dev = pair_node(
        &rpc_target,
        &init,
        &rpc_scoped_dev,
        "scoped-dev",
        "dev_server",
        vec!["alpha"],
        None,
    )
    .await;

    let peer_scoped_owner = pair_node(
        &rpc_target,
        &init,
        &rpc_scoped_owner,
        "scoped-owner",
        "owner_device",
        vec!["alpha"],
        None,
    )
    .await;

    let _peer_vm = pair_node(
        &rpc_target,
        &init,
        &rpc_vm,
        "scoped-vm",
        "ephemeral_vm",
        vec!["alpha"],
        None,
    )
    .await;

    // Pair `unscoped_owner` with explicit capability tags so `node_selector` resolves to it.
    let peer_unscoped_owner = PeerId::parse(
        rpc_unscoped_owner
            .call("mesh.bus.id", json!({}))
            .await
            .expect("bus.id unscoped_owner")["peer_id"]
            .as_str()
            .expect("peer_id"),
    )
    .expect("valid peer_id");
    let inv_unscoped = rpc_target
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_unscoped_owner,
                "label": "unscoped-owner",
                "trust_tier": "owner_device",
                "can_enroll_ephemeral": false,
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("mesh.invite unscoped_owner");
    let joined_unscoped = rpc_unscoped_owner
        .call("mesh.join", json!({ "token": inv_unscoped["token"] }))
        .await
        .expect("mesh.join unscoped_owner");
    rpc_target
        .call(
            "mesh.pair",
            json!({
                "cert": inv_unscoped["token"]["issued_cert"],
                "direct_addrs": joined_unscoped["bound_addrs"],
                "capabilities": {
                    "os": "macos",
                    "arch": "aarch64",
                    "tags": ["owner-macos-tag"],
                    "has_gui": true,
                    "has_gpu": false
                }
            }),
        )
        .await
        .expect("target mesh.pair unscoped_owner with capabilities");
    rpc_unscoped_owner
        .call(
            "mesh.pair",
            json!({
                "cert": init["node_cert"],
                "direct_addrs": init["bound_addrs"],
            }),
        )
        .await
        .expect("unscoped_owner mesh.pair target");

    // Create git repos with an initial commit for projects `"alpha"` and `"beta"`.
    let alpha_dir = target.repo_dir.join("alpha");
    let beta_dir = target.repo_dir.join("beta");
    for dir in [&alpha_dir, &beta_dir] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("README.md"), "# repo\n").unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@epsilon.local"],
            vec!["config", "user.name", "Epsilon Test"],
            vec!["add", "README.md"],
            vec!["commit", "-q", "-m", "initial"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(&args)
                    .current_dir(dir)
                    .status()
                    .expect("git cmd")
                    .success(),
                "git {:?} failed in {}",
                args,
                dir.display()
            );
        }
    }

    rpc_target
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_dir.display().to_string() }),
        )
        .await
        .expect("create project alpha");
    rpc_target
        .call(
            "project.create",
            json!({ "slug": "beta", "repo_path": beta_dir.display().to_string() }),
        )
        .await
        .expect("create project beta");

    rpc_target
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha",
                "title": "Alpha Swarm",
                "project": "alpha",
                "base_repo_path": alpha_dir.display().to_string(),
            }),
        )
        .await
        .expect("create sw-alpha");
    rpc_target
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-beta",
                "title": "Beta Swarm",
                "project": "beta",
                "base_repo_path": beta_dir.display().to_string(),
            }),
        )
        .await
        .expect("create sw-beta");

    // Grant `DevServer` Auto on `"alpha"` only (default remains Ask).
    rpc_target
        .call(
            "policy.set",
            json!({
                "default_dev_server": "ask",
                "project": { "slug": "alpha", "mode": "auto" },
            }),
        )
        .await
        .expect("policy.set alpha auto");

    // Create a solo session inside `alpha` for MUST-5 (`session.promote`).
    let alpha_sess = rpc_target
        .call(
            "session.create",
            json!({ "workspace_path": alpha_dir.display().to_string() }),
        )
        .await
        .expect("create alpha solo session");
    let alpha_session_id = alpha_sess["session_id"].as_str().unwrap().to_owned();

    // Seed inbox items on BOTH `sw-alpha` (1 Question) and `sw-beta` (1 Question + 1 Alert)
    // for MUST-3 (`inbox.list` projection filtering).
    let alpha_q = rpc_target
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Alpha Question",
                "prompt": "Approve alpha plan?",
                "choices": [{ "id": "yes", "label": "Yes" }]
            }),
        )
        .await
        .expect("card.ask on sw-alpha");
    let alpha_card_id = alpha_q["card_id"].as_str().unwrap().to_owned();

    let beta_q = rpc_target
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-beta",
                "from": "coordinator",
                "to": ["user"],
                "title": "Secret Beta Question",
                "prompt": "Secret beta choice?",
                "choices": [{ "id": "yes", "label": "Yes" }]
            }),
        )
        .await
        .expect("card.ask on sw-beta");
    let beta_q_id = beta_q["card_id"].as_str().unwrap().to_owned();

    let beta_alert = rpc_target
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-beta",
                "from": "coordinator",
                "to": ["user"],
                "title": "Secret Beta Alert",
                "kind": {
                    "card_kind": "alert",
                    "severity": "warning",
                    "code": "beta_warn",
                    "summary": "Secret beta alert summary"
                }
            }),
        )
        .await
        .expect("card.post alert on sw-beta");
    let beta_alert_id = beta_alert["card_id"].as_str().unwrap().to_owned();

    let (dev_to_target, _) = open_tunnel(&scoped_dev.socket_path, "target-node").await;
    let (scoped_owner_to_target, _) = open_tunnel(&scoped_owner.socket_path, "target-node").await;
    let (unscoped_owner_to_target, _) =
        open_tunnel(&unscoped_owner.socket_path, "target-node").await;
    let (vm_to_target, _) = open_tunnel(&vm.socket_path, "target-node").await;

    // =========================================================================
    // MUST-2: `agent.spawn` with `swarm_id` + unauthorized `workspace_path` fails closed!
    // =========================================================================
    let sessions_before = rpc_target.call("session.list", json!({})).await.unwrap()["sessions"]
        .as_array()
        .unwrap()
        .len();
    let beta_worktrees_before = String::from_utf8(
        std::process::Command::new("git")
            .args(["worktree", "list", "--porcelain"])
            .current_dir(&beta_dir)
            .output()
            .expect("git worktree list")
            .stdout,
    )
    .unwrap();

    for (label, client) in [
        ("scoped_dev", &dev_to_target),
        ("scoped_owner", &scoped_owner_to_target),
    ] {
        // Explicit `kind: "solo"` + `swarm_id: "sw-alpha"` + `workspace_path: "<beta>"`
        let err_solo = client
            .call(
                "agent.spawn",
                json!({
                    "kind": "solo",
                    "swarm_id": "sw-alpha",
                    "workspace_path": beta_dir.display().to_string(),
                    "workspace_mode": "worktree",
                }),
            )
            .await
            .expect_err("agent.spawn solo with beta workspace_path must fail closed");
        assert_rpc_code(
            &err_solo,
            MeshErrorKind::AuthDenied,
            &format!("{label} agent.spawn solo beta workspace_path"),
        );

        // Omitted `kind` and omitted `name` (resolves to Solo) + `swarm_id` + `workspace_path: "<beta>"`
        let err_implicit = client
            .call(
                "agent.spawn",
                json!({
                    "swarm_id": "sw-alpha",
                    "workspace_path": beta_dir.display().to_string(),
                    "workspace_mode": "worktree",
                }),
            )
            .await
            .expect_err("agent.spawn implicit solo with beta workspace_path must fail closed");
        assert_rpc_code(
            &err_implicit,
            MeshErrorKind::AuthDenied,
            &format!("{label} agent.spawn implicit solo beta workspace_path"),
        );
    }

    let sessions_after = rpc_target.call("session.list", json!({})).await.unwrap()["sessions"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(
        sessions_after, sessions_before,
        "denied agent.spawn must not create any session"
    );
    let beta_worktrees_after = String::from_utf8(
        std::process::Command::new("git")
            .args(["worktree", "list", "--porcelain"])
            .current_dir(&beta_dir)
            .output()
            .expect("git worktree list")
            .stdout,
    )
    .unwrap();
    assert_eq!(
        beta_worktrees_after, beta_worktrees_before,
        "denied agent.spawn must not create any worktree in beta"
    );

    // =========================================================================
    // MUST-3: `inbox.list` filters BOTH top-level fields AND `projection` (`InboxProjectionSnapshot`)!
    // =========================================================================
    // Sanity check: local target sees all 3 items (2 questions, 1 alert).
    let local_inbox = rpc_target.call("inbox.list", json!({})).await.unwrap();
    let local_proj: InboxProjectionSnapshot =
        serde_json::from_value(local_inbox["projection"].clone()).expect("local projection");
    assert_eq!(local_proj.items.len(), 3);
    assert_eq!(local_proj.counts.questions, 2);
    assert_eq!(local_proj.counts.alerts_and_updates, 1);

    for (label, client) in [
        ("ephemeral_vm", &vm_to_target),
        ("scoped_dev", &dev_to_target),
    ] {
        let inbox = client
            .call("inbox.list", json!({}))
            .await
            .unwrap_or_else(|e| panic!("{label} inbox.list failed: {e:?}"));

        // Top-level filtered arrays and counts must include ONLY `alpha`.
        assert_eq!(
            inbox["open_cards_count"],
            json!(1),
            "{label} open_cards_count"
        );
        let open_card_ids: Vec<&str> = inbox["open_cards"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["card_id"].as_str())
            .collect();
        assert_eq!(open_card_ids, vec![alpha_card_id.as_str()]);

        assert_eq!(inbox["items_count"], json!(1), "{label} items_count");
        let raw_json = inbox.to_string();
        assert!(
            !raw_json.contains(&beta_q_id)
                && !raw_json.contains(&beta_alert_id)
                && !raw_json.contains("Secret Beta"),
            "{label} inbox.list MUST NOT leak any beta item anywhere in response: {raw_json}"
        );

        // `projection` (`InboxProjectionSnapshot`) must contain ONLY `alpha` and recomputed counts!
        let proj: InboxProjectionSnapshot =
            serde_json::from_value(inbox["projection"].clone()).expect("parse scoped projection");
        assert_eq!(proj.items.len(), 1, "{label} projection.items len");
        assert_eq!(
            proj.items[0].card_id.as_deref(),
            Some(alpha_card_id.as_str()),
            "{label} projection retained alpha card"
        );
        assert_eq!(proj.counts.questions, 1, "{label} projection questions");
        assert_eq!(
            proj.counts.alerts_and_updates, 0,
            "{label} projection alerts_and_updates"
        );
        assert_eq!(proj.counts.needs_approval, 0);
        assert_eq!(proj.counts.snoozed, 0);
        assert_eq!(proj.counts.resolved, 0);
    }

    // =========================================================================
    // MUST-4: Scoped `OwnerDevice` cannot escape `allowed_projects` via `project.{create,delete,update}`!
    // =========================================================================
    let alpha_before = rpc_target
        .call("project.get", json!({ "slug": "alpha" }))
        .await
        .expect("project.get alpha before");
    let orig_repo_path = alpha_before["project"]["repo_path"]
        .as_str()
        .unwrap()
        .to_owned();

    let err_upd_repo = scoped_owner_to_target
        .call(
            "project.update",
            json!({ "slug": "alpha", "repo_path": "/" }),
        )
        .await
        .expect_err("scoped owner project.update repo_path='/' must fail closed");
    assert_rpc_code(
        &err_upd_repo,
        MeshErrorKind::AuthDenied,
        "scoped owner project.update repo_path",
    );

    let err_upd_mcp = scoped_owner_to_target
        .call(
            "project.update",
            json!({ "slug": "alpha", "mcp_config_path": "/etc/passwd" }),
        )
        .await
        .expect_err("scoped owner project.update mcp_config_path must fail closed");
    assert_rpc_code(
        &err_upd_mcp,
        MeshErrorKind::AuthDenied,
        "scoped owner project.update mcp_config_path",
    );

    let err_upd_skills = scoped_owner_to_target
        .call(
            "project.update",
            json!({ "slug": "alpha", "skills_paths": ["/tmp"] }),
        )
        .await
        .expect_err("scoped owner project.update skills_paths must fail closed");
    assert_rpc_code(
        &err_upd_skills,
        MeshErrorKind::AuthDenied,
        "scoped owner project.update skills_paths",
    );

    let err_del = scoped_owner_to_target
        .call("project.delete", json!({ "slug": "alpha" }))
        .await
        .expect_err("scoped owner project.delete must fail closed");
    assert_rpc_code(
        &err_del,
        MeshErrorKind::AuthDenied,
        "scoped owner project.delete",
    );

    let err_create = scoped_owner_to_target
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": "/" }),
        )
        .await
        .expect_err("scoped owner project.create must fail closed");
    assert_rpc_code(
        &err_create,
        MeshErrorKind::AuthDenied,
        "scoped owner project.create",
    );

    // Safe non-path metadata update for authorized slug still works.
    scoped_owner_to_target
        .call(
            "project.update",
            json!({ "slug": "alpha", "title": "Alpha Updated Title" }),
        )
        .await
        .expect("scoped owner non-path project.update title should succeed");

    let alpha_after = rpc_target
        .call("project.get", json!({ "slug": "alpha" }))
        .await
        .expect("project.get alpha after");
    assert_eq!(
        alpha_after["project"]["repo_path"].as_str().unwrap(),
        orig_repo_path,
        "alpha repo_path MUST remain completely untouched"
    );

    // =========================================================================
    // MUST-5: `session.promote` validates explicit `project` against session project!
    // =========================================================================
    let err_promote = dev_to_target
        .call(
            "session.promote",
            json!({
                "session_id": alpha_session_id,
                "swarm_id": "sw-x",
                "project": "beta",
            }),
        )
        .await
        .expect_err("scoped dev session.promote with mismatched project='beta' must fail closed");
    assert_rpc_code(
        &err_promote,
        MeshErrorKind::AuthDenied,
        "scoped dev session.promote cross-project",
    );

    let swarms = rpc_target.call("swarm.list", json!({})).await.unwrap();
    let swarm_ids: Vec<&str> = swarms["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert!(
        !swarm_ids.contains(&"sw-x"),
        "denied session.promote must not create swarm sw-x"
    );

    // =========================================================================
    // MUST-6: Remote `OwnerDevice` `swarm.add` anti-loop for trimmed `node` & `node_selector`!
    // =========================================================================
    let padded_peer = format!(" {} ", peer_unscoped_owner.as_str());
    let err_padded_node = unscoped_owner_to_target
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-alpha",
                "name": "loop-padded-peer",
                "node": padded_peer,
            }),
        )
        .await
        .expect_err("swarm.add with whitespace-padded caller peer_id must fail closed");
    assert_rpc_code(
        &err_padded_node,
        MeshErrorKind::ProxyHopLimit,
        "swarm.add whitespace-padded caller peer_id",
    );

    let err_padded_label = unscoped_owner_to_target
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-alpha",
                "name": "loop-padded-label",
                "node": " unscoped-owner ",
            }),
        )
        .await
        .expect_err("swarm.add with whitespace-padded caller label must fail closed");
    assert_rpc_code(
        &err_padded_label,
        MeshErrorKind::ProxyHopLimit,
        "swarm.add whitespace-padded caller label",
    );

    let err_selector_tag = unscoped_owner_to_target
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-alpha",
                "name": "loop-selector-tag",
                "node_selector": "tag=owner-macos-tag",
            }),
        )
        .await
        .expect_err("swarm.add with node_selector matching caller tag must fail closed");
    assert_rpc_code(
        &err_selector_tag,
        MeshErrorKind::ProxyHopLimit,
        "swarm.add node_selector tag=<caller_tag>",
    );

    let err_selector_bare = unscoped_owner_to_target
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-alpha",
                "name": "loop-selector-bare",
                "node_selector": "owner-macos-tag",
            }),
        )
        .await
        .expect_err("swarm.add with bare node_selector matching caller tag must fail closed");
    assert_rpc_code(
        &err_selector_bare,
        MeshErrorKind::ProxyHopLimit,
        "swarm.add bare node_selector <caller_tag>",
    );

    // =========================================================================
    // Round-2 MUST: `agent.spawn` `pinned_node` anti-loop (OwnerDevice) & SEC-10 chaining ban (DevServer)!
    // =========================================================================
    let err_spawn_pinned_loop = unscoped_owner_to_target
        .call(
            "agent.spawn",
            json!({
                "kind": "swarm_member",
                "swarm_id": "sw-alpha",
                "name": "w-loop",
                "workspace_mode": "worktree",
                "pinned_node": padded_peer,
            }),
        )
        .await
        .expect_err("agent.spawn with whitespace-padded caller pinned_node must fail closed");
    assert_rpc_code(
        &err_spawn_pinned_loop,
        MeshErrorKind::ProxyHopLimit,
        "agent.spawn whitespace-padded caller pinned_node",
    );

    let err_spawn_both_loop = unscoped_owner_to_target
        .call(
            "agent.spawn",
            json!({
                "kind": "swarm_member",
                "swarm_id": "sw-alpha",
                "name": "w-loop-both",
                "workspace_mode": "worktree",
                "node": peer_scoped_owner.as_str(),
                "pinned_node": peer_unscoped_owner.as_str(),
            }),
        )
        .await
        .expect_err("agent.spawn with non-loop node + self-loop pinned_node must fail closed");
    assert_rpc_code(
        &err_spawn_both_loop,
        MeshErrorKind::ProxyHopLimit,
        "agent.spawn both node and self-loop pinned_node",
    );

    let err_spawn_pinned_non_string = unscoped_owner_to_target
        .call(
            "agent.spawn",
            json!({
                "kind": "swarm_member",
                "swarm_id": "sw-alpha",
                "name": "w-bad-pinned",
                "workspace_mode": "worktree",
                "pinned_node": 42,
            }),
        )
        .await
        .expect_err("agent.spawn with non-string pinned_node must fail closed");
    assert!(
        matches!(
            err_spawn_pinned_non_string,
            RpcClientError::Rpc { code, .. } if code == RpcError::INVALID_PARAMS
        ),
        "expected INVALID_PARAMS for non-string pinned_node, got {err_spawn_pinned_non_string:?}"
    );

    let err_dev_spawn_pinned_chain = dev_to_target
        .call(
            "agent.spawn",
            json!({
                "kind": "swarm_member",
                "swarm_id": "sw-alpha",
                "name": "w-chain",
                "workspace_mode": "worktree",
                "pinned_node": peer_unscoped_owner.as_str(),
            }),
        )
        .await
        .expect_err("DevServer agent.spawn with pinned_node must fail closed with AuthDenied");
    assert_rpc_code(
        &err_dev_spawn_pinned_chain,
        MeshErrorKind::AuthDenied,
        "DevServer agent.spawn pinned_node remote chaining ban",
    );

    drop(vm_to_target);
    drop(unscoped_owner_to_target);
    drop(scoped_owner_to_target);
    drop(dev_to_target);
    vm.shutdown().await;
    unscoped_owner.shutdown().await;
    scoped_owner.shutdown().await;
    scoped_dev.shutdown().await;
    target.shutdown().await;
}

#[tokio::test]
async fn w1_3_fix_round1_must1_card_read_card_create_board_read_pep_enforcement() {
    let clock = Arc::new(ManualClock::new(1_770_030_000_000));

    let target = TestNode::start(Arc::clone(&clock), "target-ack").await;
    let unscoped_dev = TestNode::start(Arc::clone(&clock), "unscoped-dev-ack").await;
    let scoped_dev = TestNode::start(Arc::clone(&clock), "scoped-dev-ack").await;

    let rpc_target = target.client().await;
    let rpc_unscoped_dev = unscoped_dev.client().await;
    let rpc_scoped_dev = scoped_dev.client().await;

    let init = rpc_target
        .call("mesh.init", json!({ "label": "target-node" }))
        .await
        .expect("mesh.init target");

    let _peer_unscoped_dev = pair_node(
        &rpc_target,
        &init,
        &rpc_unscoped_dev,
        "unscoped-dev",
        "dev_server",
        vec![],
        None,
    )
    .await;

    let _peer_scoped_dev = pair_node(
        &rpc_target,
        &init,
        &rpc_scoped_dev,
        "scoped-dev",
        "dev_server",
        vec!["alpha"],
        None,
    )
    .await;

    // Create Standard projects `alpha` and `beta`, plus Sealed project `vault`.
    for (slug, boundary, repl) in [
        ("alpha", "standard", "mesh_wide"),
        ("beta", "standard", "mesh_wide"),
        ("vault", "sealed", "owner_devices_only"),
    ] {
        rpc_target
            .call(
                "project.create",
                json!({
                    "slug": slug,
                    "title": format!("Project {slug}"),
                    "repo_path": target.repo_dir.to_string_lossy(),
                    "inherit_global_mcp": false,
                    "cos": {
                        "enabled": false,
                        "boundary": boundary,
                        "replication_scope": repl,
                    },
                }),
            )
            .await
            .expect("project.create");
    }

    // Create swarms in alpha, beta, and vault.
    for (sw, proj) in [
        ("sw-alpha", "alpha"),
        ("sw-beta", "beta"),
        ("sw-vault", "vault"),
    ] {
        rpc_target
            .call(
                "swarm.create",
                json!({
                    "swarm_id": sw,
                    "title": sw,
                    "base_repo_path": target.repo_dir.to_string_lossy(),
                    "project": proj,
                }),
            )
            .await
            .expect("swarm.create");
    }

    // Seed cards in alpha, beta, vault (Sealed), and user-agent (CoS).
    let alpha_card_id = rpc_target
        .call(
            "card.create",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Alpha question?",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect("card.create alpha")["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let beta_card_id = rpc_target
        .call(
            "card.create",
            json!({
                "swarm_id": "sw-beta",
                "from": "coordinator",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Beta question?",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect("card.create beta")["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let vault_card_id = rpc_target
        .call(
            "card.create",
            json!({
                "swarm_id": "sw-vault",
                "from": "coordinator",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Vault sealed secret?",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect("card.create vault")["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cos_card_id = rpc_target
        .call(
            "card.create",
            json!({
                "scope_id": "user-agent",
                "from": "user-agent",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Global CoS private question?",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect("card.create user-agent")["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (unscoped_dev_tunnel, _) = open_tunnel(&unscoped_dev.socket_path, "target-node").await;
    let (scoped_dev_tunnel, _) = open_tunnel(&scoped_dev.socket_path, "target-node").await;

    // 1. Unscoped DevServer `card.read` (list mode) MUST redact CoS (`user-agent`) AND `Sealed` (`vault`) cards!
    let dev_list = unscoped_dev_tunnel
        .call("card.read", json!({}))
        .await
        .expect("unscoped DevServer card.read list");
    let dev_list_ids: Vec<&str> = dev_list["cards"]
        .as_array()
        .expect("cards array")
        .iter()
        .filter_map(|c| c["card_id"].as_str())
        .collect();
    assert!(dev_list_ids.contains(&alpha_card_id.as_str()));
    assert!(
        !dev_list_ids.contains(&cos_card_id.as_str()),
        "unscoped DevServer card.read MUST redact CoS user-agent cards: {dev_list_ids:?}"
    );
    assert!(
        !dev_list_ids.contains(&vault_card_id.as_str()),
        "unscoped DevServer card.read MUST redact Sealed vault cards: {dev_list_ids:?}"
    );

    // 2. Unscoped DevServer `card.read` (single-card mode) MUST fail closed on CoS and Sealed cards!
    let err_dev_cos = unscoped_dev_tunnel
        .call("card.read", json!({ "card_id": cos_card_id }))
        .await
        .expect_err("unscoped DevServer card.read single CoS card must fail closed");
    assert_rpc_code(
        &err_dev_cos,
        MeshErrorKind::AuthDenied,
        "unscoped DevServer card.read CoS",
    );

    let err_dev_vault = unscoped_dev_tunnel
        .call("card.read", json!({ "card_id": vault_card_id }))
        .await
        .expect_err("unscoped DevServer card.read single Sealed card must fail closed");
    assert_rpc_code(
        &err_dev_vault,
        MeshErrorKind::AuthDenied,
        "unscoped DevServer card.read Sealed",
    );

    // 3. Scoped peer (`allowed_projects = ["alpha"]`):
    //    `card.read`, `board.read`, `card.create` SUCCEED on `alpha` and FAIL CLOSED on `beta`!
    let scoped_alpha_single = scoped_dev_tunnel
        .call(
            "card.read",
            json!({ "swarm_id": "sw-alpha", "card_id": alpha_card_id }),
        )
        .await
        .expect("scoped peer card.read single on allowed project alpha");
    assert_eq!(scoped_alpha_single["card"]["card_id"], json!(alpha_card_id));

    let scoped_alpha_list = scoped_dev_tunnel
        .call("card.read", json!({}))
        .await
        .expect("scoped peer card.read list");
    let scoped_list_ids: Vec<&str> = scoped_alpha_list["cards"]
        .as_array()
        .expect("scoped cards")
        .iter()
        .filter_map(|c| c["card_id"].as_str())
        .collect();
    assert!(scoped_list_ids.contains(&alpha_card_id.as_str()));
    assert!(!scoped_list_ids.contains(&beta_card_id.as_str()));
    assert!(!scoped_list_ids.contains(&vault_card_id.as_str()));
    assert!(!scoped_list_ids.contains(&cos_card_id.as_str()));

    let err_scoped_beta_card = scoped_dev_tunnel
        .call(
            "card.read",
            json!({ "swarm_id": "sw-beta", "card_id": beta_card_id }),
        )
        .await
        .expect_err("scoped peer card.read on disallowed project beta must fail closed");
    assert_rpc_code(
        &err_scoped_beta_card,
        MeshErrorKind::AuthDenied,
        "scoped peer card.read beta",
    );

    let scoped_board_alpha = scoped_dev_tunnel
        .call("board.read", json!({ "swarm_id": "sw-alpha" }))
        .await
        .expect("scoped peer board.read on allowed project alpha");
    assert!(scoped_board_alpha["entries"].is_array());
    assert!(scoped_board_alpha.get("messages").is_none());

    let err_scoped_board_beta = scoped_dev_tunnel
        .call("board.read", json!({ "swarm_id": "sw-beta" }))
        .await
        .expect_err("scoped peer board.read on disallowed project beta must fail closed");
    assert_rpc_code(
        &err_scoped_board_beta,
        MeshErrorKind::AuthDenied,
        "scoped peer board.read beta",
    );

    // Enable inbound `auto` policy for dev_server so project-scoped `card.create` tests
    // specifically exercise `allowed_projects` PEP enforcement on `alpha` (allow) vs `beta` (deny).
    rpc_target
        .call("policy.set", json!({ "default_dev_server": "auto" }))
        .await
        .expect("policy.set default_dev_server=auto");

    scoped_dev_tunnel
        .call(
            "card.create",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Scoped create on alpha",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect("scoped peer card.create on allowed project alpha");

    let err_scoped_create_beta = scoped_dev_tunnel
        .call(
            "card.create",
            json!({
                "swarm_id": "sw-beta",
                "from": "coordinator",
                "to": ["user"],
                "kind": {
                    "card_kind": "question",
                    "prompt": "Scoped create on beta",
                    "choices": [],
                    "allow_freeform": true,
                    "multi_select": false
                }
            }),
        )
        .await
        .expect_err("scoped peer card.create on disallowed project beta must fail closed");
    assert_rpc_code(
        &err_scoped_create_beta,
        MeshErrorKind::AuthDenied,
        "scoped peer card.create beta",
    );

    drop(unscoped_dev_tunnel);
    drop(scoped_dev_tunnel);
    unscoped_dev.shutdown().await;
    scoped_dev.shutdown().await;
    target.shutdown().await;
}
