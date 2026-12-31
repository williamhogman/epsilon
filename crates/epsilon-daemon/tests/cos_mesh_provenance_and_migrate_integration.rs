//! End-to-end multi-node integration tests for authenticated cross-node Mesh CoS Caller Provenance
//! (`_mesh_cos_provenance` + `_must_understand`) and `cos.migrate --project <slug>` handover
//! (`[D56]`, `[D58]`, `[D68]`, `[D70]`, `[D71]`, `PR-02`, `PR-08`, ADR 0019, ADR 0024).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, LocalApprovalScope, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, USER_AGENT_SCOPE_ID,
};
use epsilon_crypto::AuthorizedNode;
use epsilon_daemon::mesh_authz::{RpcCallerContext, VerifiedMeshPeer};
use epsilon_daemon::state::CallerIdentity;
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, OsWorkspaceFs, RpcClient, RpcClientError, error_codes,
};
use epsilon_proto::{
    MESH_COS_PROVENANCE_PARAM_KEY, MeshCosCallerProvenance, NodeTrustTier, PeerId, ProjectSlug,
    RemoteDispatchOp, RemoteDispatchRequest, ScopeId, SessionId, SwarmId, TokenUsage,
    WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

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

struct GatedModel {
    reply: String,
    entered: Option<Arc<Notify>>,
    gate: Option<Arc<Notify>>,
}

impl GatedModel {
    fn immediate(reply: &str) -> Self {
        Self {
            reply: reply.to_owned(),
            entered: None,
            gate: None,
        }
    }

    fn gated(reply: &str) -> (Self, Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let gate = Arc::new(Notify::new());
        (
            Self {
                reply: reply.to_owned(),
                entered: Some(Arc::clone(&entered)),
                gate: Some(Arc::clone(&gate)),
            },
            entered,
            gate,
        )
    }
}

#[async_trait]
impl ModelClient for GatedModel {
    async fn stream_turn(&self, _request: ModelRequest) -> CoreResult<ModelEventStream> {
        if let Some(ref entered) = self.entered {
            entered.notify_one();
        }
        if let Some(ref gate) = self.gate {
            gate.notified().await;
        }
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 10,
                    total_tokens: 20,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).expect("create repo dir");
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .expect("git init");
    assert!(status.success(), "git init must succeed");
    std::fs::write(dir.join("README.md"), "# test\n").expect("write README");
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "add",
            "README.md",
        ])
        .current_dir(dir)
        .status()
        .expect("git add");
    assert!(status.success());
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .current_dir(dir)
        .status()
        .expect("git commit");
    assert!(status.success());
}

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    repos_root: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>, model: Arc<dyn ModelClient>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repos_root = tmp.path().join("repos");
        std::fs::create_dir_all(&home_dir).expect("create home dir");
        std::fs::create_dir_all(&repos_root).expect("create repos dir");
        let socket_path = home_dir.join("daemon.sock");

        let mut cfg = DaemonConfig::for_home_dir(&home_dir);
        cfg.clock = Some(clock);
        cfg.model = Some(model);

        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();

        Self {
            _tmp: tmp,
            home_dir,
            repos_root,
            socket_path,
            running: Some(running),
        }
    }

    fn make_repo(&self, name: &str) -> PathBuf {
        let path = self.repos_root.join(name);
        init_git_repo(&path);
        path
    }

    fn state(&self) -> Arc<DaemonState> {
        self.running.as_ref().expect("daemon running").state()
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc client")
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
) -> (PeerId, Value, Value) {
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
        "ttl_ms": 3_600_000,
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

    (joiner_peer, joiner_cert, joiner_addrs)
}

async fn open_cos_tunnel(
    local_socket: &Path,
    target_node: &str,
    caller_token: &str,
) -> Result<(RpcClient, Value), RpcClientError> {
    let client = RpcClient::connect_unix(local_socket)
        .await
        .expect("connect local socket for CoS tunnel")
        .with_default_caller_token(Some(caller_token.to_owned()));
    let resp = client
        .call(
            "mesh.tunnel.open",
            json!({ "node": target_node, "caller_token": caller_token }),
        )
        .await?;
    Ok((client, resp))
}

async fn open_human_tunnel(local_socket: &Path, target_node: &str) -> (RpcClient, Value) {
    let client = RpcClient::connect_unix(local_socket)
        .await
        .expect("connect local socket for human tunnel");
    let resp = client
        .call("mesh.tunnel.open", json!({ "node": target_node }))
        .await
        .expect("mesh.tunnel.open");
    (client, resp)
}

fn assert_rpc_err_code<T: std::fmt::Debug>(
    res: Result<T, RpcClientError>,
    expected_code: i32,
    ctx: &str,
) -> String {
    match res {
        Err(RpcClientError::Rpc { code, message, .. }) => {
            assert_eq!(
                code, expected_code,
                "{ctx}: expected RPC code {expected_code}, got {code}: {message}"
            );
            message
        }
        other => panic!("{ctx}: expected RPC error {expected_code}, got {other:?}"),
    }
}

#[tokio::test]
async fn positive_cross_node_project_cos_coordination_and_chained_provenance() {
    let clock = Arc::new(ManualClock::new(1_770_000_000_000));
    let (gated_model, entered, gate) = GatedModel::gated("Coordinated across mesh");

    let peer_a = TestNode::start(Arc::clone(&clock), Arc::new(gated_model)).await;
    let peer_b = TestNode::start(
        Arc::clone(&clock),
        Arc::new(GatedModel::immediate("worker-ack")),
    )
    .await;

    let rpc_a = peer_a.client().await;
    let rpc_b = peer_b.client().await;

    // 1. Pair Peer A (OwnerDevice) and Peer B (OwnerDevice) over live iroh QUIC.
    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "peer-a" }))
        .await
        .expect("mesh.init A");
    let peer_a_id = PeerId::parse(init_a["peer_id"].as_str().unwrap()).unwrap();
    let (peer_b_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_b, "peer-b", "owner_device", vec![]).await;

    // 2. Register project `alpha` on both Peer A and Peer B.
    let repo_a = peer_a.make_repo("alpha");
    let repo_b = peer_b.make_repo("alpha");
    rpc_a
        .call(
            "project.create",
            json!({ "slug": "alpha", "title": "Alpha", "repo_path": repo_a.to_string_lossy() }),
        )
        .await
        .expect("project.create alpha on A");
    rpc_b
        .call(
            "project.create",
            json!({ "slug": "alpha", "title": "Alpha", "repo_path": repo_b.to_string_lossy() }),
        )
        .await
        .expect("project.create alpha on B");

    // 3. Enable Global CoS and Project CoS `cos.alpha` pinned on Peer A at epoch 1.
    let ua_a = rpc_a
        .call("user_agent.init", json!({ "server_id": peer_a_id }))
        .await
        .expect("user_agent.init A");
    let ua_sid = SessionId::from(ua_a["user_agent"]["session_id"].as_str().unwrap());

    let cos_a = rpc_a
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": peer_a_id }),
        )
        .await
        .expect("cos.enable alpha on A");
    let alpha_sid = SessionId::from(cos_a["cos"]["session_id"].as_str().unwrap());

    // Replicate `cos.alpha` metadata onto Peer B via signed backup snapshot so Peer B knows
    // `cos.alpha` is pinned to Peer A at epoch 1.
    let alpha_snap = rpc_a
        .call("cos.backup.export", json!({ "project": "alpha" }))
        .await
        .expect("cos.backup.export alpha on A");
    rpc_b
        .call(
            "cos.backup.apply",
            json!({ "project": "alpha", "snapshot": alpha_snap["snapshot"] }),
        )
        .await
        .expect("cos.backup.apply alpha on B");

    // Warm-load `cos.alpha` session once on Peer A so subsequent turns reuse the loaded session,
    // then mint local `caller_token` for `cos.alpha`.
    let warmup_rpc = rpc_a.clone();
    let warmup_task = tokio::spawn(async move {
        warmup_rpc
            .call(
                "cos.prompt",
                json!({ "project": "alpha", "prompt": "Warmup", "wait": true }),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("warmup cos.alpha turn entered");
    gate.notify_one();
    warmup_task
        .await
        .expect("warmup join")
        .expect("warmup completes");

    let alpha_token = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: alpha_sid.clone(),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });

    // Verify local `caller_token` authentication remains 100% intact for local calls & self tunnel.
    let local_proj = rpc_a
        .call(
            "project.get",
            json!({ "slug": "alpha", "caller_token": alpha_token }),
        )
        .await
        .expect("local caller_token project.get alpha");
    assert_eq!(local_proj["project"]["slug"], json!("alpha"));

    let (self_tunnel, self_resp) =
        open_cos_tunnel(&peer_a.socket_path, peer_a_id.as_str(), &alpha_token)
            .await
            .expect("self tunnel");
    assert_eq!(self_resp["mode"], json!("local"));
    let self_proj = self_tunnel
        .call("project.get", json!({ "slug": "alpha" }))
        .await
        .expect("self tunnel preserves local caller_token");
    assert_eq!(self_proj["project"]["slug"], json!("alpha"));

    // 4. Open live mediated remote CoS tunnel Peer A -> Peer B.
    let (cos_tunnel, tunnel_resp) = open_cos_tunnel(&peer_a.socket_path, "peer-b", &alpha_token)
        .await
        .expect("open remote CoS tunnel A -> B");
    assert_eq!(tunnel_resp["mode"], json!("iroh_quic"));
    assert_eq!(tunnel_resp["peer_id"], json!(peer_b_id));

    // Verify forbidden tunnel operations fail closed immediately on the mediating proxy.
    assert_rpc_err_code(
        cos_tunnel
            .call("events.subscribe", json!({ "scope": "global" }))
            .await,
        error_codes::INVALID_STATE,
        "events.subscribe over CoS tunnel must fail closed",
    );
    assert_rpc_err_code(
        cos_tunnel
            .call("mesh.tunnel.open", json!({ "node": "peer-b" }))
            .await,
        error_codes::INVALID_STATE,
        "nested mesh.tunnel.open over CoS tunnel must fail closed",
    );
    assert_rpc_err_code(
        cos_tunnel
            .call(
                "project.get",
                json!({ "slug": "alpha", "caller_token": "wrong-token" }),
            )
            .await,
        error_codes::INVALID_STATE,
        "mismatched caller_token inside CoS tunnel must fail closed",
    );
    assert_rpc_err_code(
        cos_tunnel
            .call(
                "project.get",
                json!({
                    "slug": "alpha",
                    MESH_COS_PROVENANCE_PARAM_KEY: {
                        "cos_id": "cos.alpha",
                        "session_id": alpha_sid,
                        "home_peer_id": peer_a_id,
                        "epoch": 1,
                        "member_name": "cos/alpha",
                        "role_or_skill": "project-cos",
                    }
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "client-forged _mesh_cos_provenance inside CoS tunnel must fail closed",
    );

    // 5. Positive cross-node coordination on Peer B:
    //    `swarm.create`, `swarm.add`, `agent.spawn`, `board.post`, `board.resolve`,
    //    `card.post`, `card.ask`, `card.respond`, `card.triage`, `inbox.triage`, `swarm.kill`!
    let sw = cos_tunnel
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha-remote",
                "title": "Remote Alpha Swarm",
                "base_repo_path": repo_b.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await
        .expect("remote cos.alpha swarm.create on B");
    assert_eq!(sw["roster"]["swarm_id"], json!("sw-alpha-remote"));

    let added = cos_tunnel
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-alpha-remote",
                "name": "worker-1",
                "workspace_mode": "worktree",
            }),
        )
        .await
        .expect("remote cos.alpha swarm.add on B");
    assert_eq!(added["members"][0]["name"], json!("worker-1"));
    assert!(
        added["provenance"].is_object(),
        "remote CoS swarm.add must attach server-derived causal provenance"
    );

    // 5a. Direct owner turn on Peer A -> `delegated_by: "user"` preserved on Peer B!
    let rpc_a_direct = rpc_a.clone();
    let direct_turn = tokio::spawn(async move {
        rpc_a_direct
            .call(
                "cos.prompt",
                json!({
                    "project": "alpha",
                    "prompt": "Post direct owner update to Peer B swarm",
                    "wait": true,
                }),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("direct cos.alpha turn entered");

    let post_direct = cos_tunnel
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-remote",
                "from": "cos/alpha",
                "body": "Direct owner kickoff on Peer B",
            }),
        )
        .await
        .expect("remote board.post during direct owner turn");
    assert_eq!(post_direct["entry"]["from"], json!("cos/alpha"));
    assert_eq!(post_direct["entry"]["delegated_by"], json!("user"));
    let direct_op_id = post_direct["entry"]["op_id"].as_str().unwrap().to_owned();

    let resolved = cos_tunnel
        .call(
            "board.resolve",
            json!({
                "swarm_id": "sw-alpha-remote",
                "from": "cos/alpha",
                "target_op_id": direct_op_id,
                "status": "resolved",
                "rationale": "Kickoff acknowledged",
            }),
        )
        .await
        .expect("remote board.resolve during direct owner turn");
    assert_eq!(resolved["entry"]["from"], json!("cos/alpha"));
    assert_eq!(resolved["entry"]["delegated_by"], json!("user"));

    gate.notify_one();
    direct_turn
        .await
        .expect("direct turn join")
        .expect("direct turn completes");

    // 5b. Delegated Global-CoS turn on Peer A -> `delegated_by: "user->chief-of-staff"` preserved on Peer B!
    let global_token = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: ua_sid,
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let rpc_a_cascade = rpc_a.clone();
    let global_tok_clone = global_token.clone();
    let cascade_turn = tokio::spawn(async move {
        rpc_a_cascade
            .call(
                "cos.prompt",
                json!({
                    "project": "alpha",
                    "prompt": "Follow up on Peer B swarm",
                    "wait": true,
                    "caller_token": global_tok_clone,
                }),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("delegated cos.alpha turn entered");

    let post_delegated = cos_tunnel
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-remote",
                "from": "cos/alpha",
                "body": "Delegated Global CoS update on Peer B",
            }),
        )
        .await
        .expect("remote board.post during delegated turn");
    assert_eq!(post_delegated["entry"]["from"], json!("cos/alpha"));
    assert_eq!(
        post_delegated["entry"]["delegated_by"],
        json!("user->chief-of-staff")
    );

    // Stripping/forging `delegated_by` during an active `user->chief-of-staff` turn MUST fail closed!
    let strip_err = cos_tunnel
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-remote",
                "from": "cos/alpha",
                "delegated_by": "user",
                "body": "attempted hop strip",
            }),
        )
        .await;
    assert!(
        strip_err.is_err(),
        "stripping user->chief-of-staff hop across mesh must fail closed"
    );

    // 5c. Card lifecycle during the active delegated turn: `card.post`, `card.ask`, `card.triage`,
    // `inbox.triage`, `card.respond` (non-Approval) — all must inherit `user->chief-of-staff`!
    let posted_card = cos_tunnel
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-alpha-remote",
                "from": "cos/alpha",
                "kind": { "card_kind": "handoff", "summary": "Ready for QA", "next_owner": "worker-1" },
            }),
        )
        .await
        .expect("remote card.post on B");
    assert_eq!(posted_card["card"]["from"], json!("cos/alpha"));
    assert_eq!(
        posted_card["entry"]["delegated_by"],
        json!("user->chief-of-staff")
    );

    let asked_card = cos_tunnel
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-alpha-remote",
                "from": "cos/alpha",
                "prompt": "Pick release channel?",
                "choices": [
                    { "id": "canary", "label": "Canary" },
                    { "id": "stable", "label": "Stable" },
                ],
            }),
        )
        .await
        .expect("remote card.ask on B");
    let question_card_id = asked_card["card"]["card_id"].as_str().unwrap().to_owned();

    let card_triaged = cos_tunnel
        .call(
            "card.triage",
            json!({
                "swarm_id": "sw-alpha-remote",
                "card_id": question_card_id,
                "actor": "cos/alpha",
                "recommendation": "Prefer canary first",
            }),
        )
        .await
        .expect("remote card.triage on B");
    assert_eq!(
        card_triaged["op"]["recommendation"],
        json!("Prefer canary first")
    );
    assert_eq!(card_triaged["entry"]["from"], json!("cos/alpha"));
    assert_eq!(
        card_triaged["entry"]["delegated_by"],
        json!("user->chief-of-staff")
    );

    let inbox_triaged = cos_tunnel
        .call(
            "inbox.triage",
            json!({
                "card_id": question_card_id,
                "actor": "cos/alpha",
                "recommendation": "Inbox advisory note from cos/alpha",
            }),
        )
        .await
        .expect("remote inbox.triage on B");
    assert_eq!(
        inbox_triaged["triage"]["recommendation"],
        json!("Inbox advisory note from cos/alpha")
    );
    assert_eq!(inbox_triaged["triage"]["actor"], json!("cos/alpha"));

    let responded = cos_tunnel
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-alpha-remote",
                "card_id": question_card_id,
                "from": "cos/alpha",
                "selected_choices": ["canary"],
                "text": "Proceeding with canary",
            }),
        )
        .await
        .expect("remote card.respond (non-Approval) on B");
    assert_eq!(responded["response"]["from"], json!("cos/alpha"));
    assert_eq!(
        responded["entry"]["delegated_by"],
        json!("user->chief-of-staff")
    );

    gate.notify_one();
    cascade_turn
        .await
        .expect("cascade turn join")
        .expect("cascade turn completes");

    // 5d. Scoped agent reads & `swarm.kill` on Peer B succeed.
    let agent_list = cos_tunnel
        .call("agent.list", json!({ "project": "alpha" }))
        .await
        .expect("remote agent.list alpha on B");
    assert!(agent_list["count"].as_u64().unwrap_or(0) >= 1);

    cos_tunnel
        .call(
            "swarm.kill",
            json!({ "swarm_id": "sw-alpha-remote", "member": "worker-1", "force": true }),
        )
        .await
        .expect("remote swarm.kill on B");

    drop(cos_tunnel);
    drop(self_tunnel);
    drop(rpc_a);
    drop(rpc_b);
    peer_a.shutdown().await;
    peer_b.shutdown().await;
}

/// Test 2 — Fail-closed cross-project, Approval, and authority denials across the live iroh mesh:
/// - `cos.alpha` on Peer A CANNOT mutate or read `project-beta` swarms/agents/cards on Peer B
///   (and `swarm.create` with `project: "beta"` fails closed).
/// - `cos.alpha` on Peer A CANNOT approve an `Approval` card on Peer B (via `card.respond` or
///   `inbox.respond`, `PR-08` / `[D72]`).
/// - `cos.alpha` on Peer A CANNOT invoke human-only `cos.migrate` on Peer B.
/// - Non-CoS worker `caller_token` CANNOT open a `mesh.tunnel.open` tunnel.
/// - Revoking `cos.alpha`'s `caller_token` mid-tunnel immediately terminates subsequent remote RPCs.
#[tokio::test]
async fn fail_closed_cross_project_approval_and_mid_tunnel_revocation() {
    let clock = Arc::new(ManualClock::new(1_820_000_000_000));
    let peer_a = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok"))).await;
    let peer_b = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok"))).await;
    let rpc_a = peer_a.client().await;
    let rpc_b = peer_b.client().await;

    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "peer-a" }))
        .await
        .expect("mesh.init A");
    let peer_a_id = PeerId::parse(init_a["peer_id"].as_str().unwrap()).unwrap();
    let (peer_b_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_b, "peer-b", "owner_device", vec![]).await;

    let alpha_repo = peer_a.make_repo("alpha-repo");
    let beta_repo = peer_b.make_repo("beta-repo");
    let alpha_repo_b = peer_b.make_repo("alpha-repo-b");

    rpc_a
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo.display().to_string() }),
        )
        .await
        .expect("project.create alpha on A");
    rpc_b
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo_b.display().to_string() }),
        )
        .await
        .expect("project.create alpha on B");
    rpc_b
        .call(
            "project.create",
            json!({ "slug": "beta", "repo_path": beta_repo.display().to_string() }),
        )
        .await
        .expect("project.create beta on B");

    // Enable `cos.alpha` pinned to Peer A and mirror its CosRecord snapshot onto Peer B.
    let cos_init = rpc_a
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": peer_a_id.as_str() }),
        )
        .await
        .expect("cos.enable alpha on A");
    let alpha_sid = SessionId::from(cos_init["cos"]["session_id"].as_str().unwrap());
    let alpha_snap = rpc_a
        .call("cos.backup.export", json!({ "project": "alpha" }))
        .await
        .expect("cos.backup.export alpha on A");
    rpc_b
        .call(
            "cos.backup.apply",
            json!({ "project": "alpha", "snapshot": alpha_snap["snapshot"] }),
        )
        .await
        .expect("cos.backup.apply alpha on B");

    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha-b",
                "title": "Alpha B",
                "project": "alpha",
                "base_repo_path": alpha_repo_b.display().to_string(),
            }),
        )
        .await
        .expect("swarm.create alpha on B");
    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-beta-b",
                "title": "Beta B",
                "project": "beta",
                "base_repo_path": beta_repo.display().to_string(),
            }),
        )
        .await
        .expect("swarm.create beta on B");
    rpc_b
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-beta-b",
                "name": "beta-worker",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add beta-worker on B");

    // Seed a real pending receiver LocalApprovalScope record on Peer B, then post its Approval card.
    let approval_id = "appr-deploy-v2".to_owned();
    let dispatch_id = "disp-deploy-v2".to_owned();
    let approval_expires = clock.now_ms() + 600_000;
    let payload_sha256 = {
        let req = RemoteDispatchRequest {
            dispatch_id: dispatch_id.clone(),
            requester_peer: peer_a_id.clone(),
            target_peer: peer_b_id.clone(),
            swarm_id: SwarmId::from("sw-alpha-b"),
            project: ProjectSlug::parse("alpha").unwrap(),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: SwarmId::from("sw-alpha-b"),
                project: ProjectSlug::parse("alpha").unwrap(),
                member_name: "gpu-worker".to_owned(),
                brief: "deploy v2".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms(),
            expires_at_ms: approval_expires,
            payload_sha256_hex: "a".repeat(64),
            signature_hex: "1".repeat(128),
        };
        let approvals_path = peer_b.home_dir.join("mesh/approvals.jsonl");
        std::fs::create_dir_all(approvals_path.parent().unwrap()).unwrap();
        let mut store = LocalApprovalScope::new(approvals_path.to_str().unwrap());
        let os_fs = OsWorkspaceFs::new();
        let rec = store
            .enqueue_pending(
                &os_fs,
                approval_id.clone(),
                "peer-a".to_owned(),
                NodeTrustTier::OwnerDevice,
                req,
                clock.now_ms(),
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .expect("enqueue pending approval");
        rec.payload_sha256_hex
    };
    let approval = rpc_b
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-alpha-b",
                "from": "user",
                "kind": {
                    "card_kind": "approval",
                    "approval_id": approval_id,
                    "dispatch_id": dispatch_id,
                    "payload_sha256": payload_sha256,
                    "expires_at_ms": approval_expires,
                    "summary": "Deploy v2 to prod",
                },
            }),
        )
        .await
        .expect("post approval card on B");
    let approval_card_id = approval["card"]["card_id"].as_str().unwrap().to_owned();

    // Non-CoS worker token MUST NOT be allowed to open `mesh.tunnel.open`.
    let worker_token = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: SessionId::from("ses-worker-1"),
        scope_id: ScopeId::from("sw-alpha-b"),
        swarm_id: Some(SwarmId::from("sw-alpha-b")),
        member_name: Some("worker-1".to_owned()),
        role_or_skill: "coder".to_owned(),
    });
    let worker_client = RpcClient::connect_unix(&peer_a.socket_path)
        .await
        .expect("worker client");
    let worker_open = worker_client
        .call(
            "mesh.tunnel.open",
            json!({
                "node": "peer-b",
                "caller_token": worker_token,
            }),
        )
        .await;
    assert!(
        worker_open.is_err(),
        "non-CoS worker token must be denied mesh.tunnel.open"
    );

    // Mint `cos.alpha` token on Peer A and open tunnel to Peer B.
    let alpha_token = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: alpha_sid.clone(),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let (cos_tunnel, _) = open_cos_tunnel(&peer_a.socket_path, "peer-b", &alpha_token)
        .await
        .expect("open cos.alpha tunnel to B");

    // Cross-project `swarm.create` for `beta` MUST fail closed.
    let bad_create = cos_tunnel
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-beta-forged",
                "title": "Forged Beta",
                "project": "beta",
                "base_repo_path": beta_repo.display().to_string(),
            }),
        )
        .await;
    assert!(
        bad_create.is_err(),
        "cos.alpha must not create swarm in project beta on remote peer"
    );

    // Cross-project `board.post` into `sw-beta-b` MUST fail closed (NOT_FOUND opaque denial).
    let bad_board = cos_tunnel
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-beta-b",
                "from": "cos/alpha",
                "body": "cross-project leak attempt",
            }),
        )
        .await;
    assert!(
        bad_board.is_err(),
        "cos.alpha must not post to project beta board on remote peer"
    );

    // Cross-project `agent.list` for `beta` MUST fail closed.
    let bad_agents = cos_tunnel
        .call("agent.list", json!({ "project": "beta" }))
        .await;
    assert!(
        bad_agents.is_err(),
        "cos.alpha must not list project beta agents on remote peer"
    );

    // Project CoS MUST NOT approve Approval card via `card.respond` or `inbox.respond` (`PR-08`).
    let bad_card_approve = cos_tunnel
        .call(
            "card.respond",
            json!({
                "swarm_id": "sw-alpha-b",
                "card_id": approval_card_id,
                "from": "cos/alpha",
                "decision": "approve",
                "text": "forged approval",
            }),
        )
        .await;
    assert!(
        bad_card_approve.is_err(),
        "cos.alpha must be denied Approval card.respond across mesh"
    );
    let bad_inbox_approve = cos_tunnel
        .call(
            "inbox.respond",
            json!({
                "card_id": approval_card_id,
                "from": "cos/alpha",
                "decision": "approve",
                "text": "forged inbox approval",
            }),
        )
        .await;
    assert!(
        bad_inbox_approve.is_err(),
        "cos.alpha must be denied Approval inbox.respond across mesh"
    );

    // Project CoS MUST NOT invoke human-only `cos.migrate` across mesh.
    let bad_migrate = cos_tunnel
        .call("cos.migrate", json!({ "project": "alpha", "to": "peer-a" }))
        .await;
    assert!(
        bad_migrate.is_err(),
        "cos.alpha must be denied human-only cos.migrate"
    );

    // Revoking `cos.alpha`'s local `caller_token` mid-tunnel MUST fail closed on next frame.
    peer_a.state().revoke_caller_tokens_for_session(&alpha_sid);
    let post_after_revoke = cos_tunnel
        .call("agent.list", json!({ "project": "alpha" }))
        .await;
    assert!(
        post_after_revoke.is_err(),
        "revoked caller_token must immediately fail closed mid-tunnel"
    );

    drop(cos_tunnel);
    drop(worker_client);
    drop(rpc_a);
    drop(rpc_b);
    peer_a.shutdown().await;
    peer_b.shutdown().await;
}

/// Test 3 — Spoofed / forged provenance & protocol tampering rejection:
/// - Client injecting raw `__epsilon_mesh_cos_provenance` over local Unix RPC is rejected (`PR-08`).
/// - Client injecting raw `__epsilon_mesh_cos_provenance` over a human tunnel is stripped/rejected.
/// - Direct `MeshCosCallerProvenance` verification rejects:
///   (a) forged `origin_peer_id` != authenticated iroh transport peer,
///   (b) forged `cos_scope` claiming a non-CoS scope or mismatched role,
///   (c) forged/expired `issued_at_ms` outside the replay window,
///   (d) tampered `active_delegation_origin` breaking the Ed25519 signature,
///   (e) missing/stale `host_epoch` mismatch against Peer B's `CoSRegistry`.
#[tokio::test]
async fn spoofed_forged_and_stale_provenance_fails_closed() {
    let clock = Arc::new(ManualClock::new(1_830_000_000_000));
    let peer_a = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok"))).await;
    let peer_b = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok"))).await;
    let rpc_a = peer_a.client().await;
    let rpc_b = peer_b.client().await;

    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "peer-a" }))
        .await
        .expect("mesh.init A");
    let peer_a_id = PeerId::parse(init_a["peer_id"].as_str().unwrap()).unwrap();
    let (peer_b_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_b, "peer-b", "owner_device", vec![]).await;

    let alpha_repo = peer_b.make_repo("alpha-spoof");
    rpc_b
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "repo_path": alpha_repo.display().to_string(),
                "cos": {
                    "enabled": false,
                    "pinned_node": peer_a_id.as_str(),
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only",
                },
            }),
        )
        .await
        .expect("project.create alpha on B");
    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "title": "Alpha Spoof",
                "project": "alpha",
                "base_repo_path": alpha_repo.display().to_string(),
            }),
        )
        .await
        .expect("swarm.create on B");

    // 1. Local Unix client injecting reserved `__epsilon_mesh_cos_provenance` MUST fail closed.
    let forged_local = rpc_b
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "from": "cos/alpha",
                "body": "spoofed local provenance",
                MESH_COS_PROVENANCE_PARAM_KEY: { "forged": true },
            }),
        )
        .await;
    assert!(
        forged_local.is_err(),
        "raw __epsilon_mesh_cos_provenance injection over local Unix RPC must fail closed"
    );

    // 2. Human tunnel injecting reserved `__epsilon_mesh_cos_provenance` MUST fail closed on A.
    let (human_tunnel, _) = open_human_tunnel(&peer_a.socket_path, "peer-b").await;
    let forged_tunnel = human_tunnel
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "from": "user",
                "body": "spoofed tunnel provenance",
                MESH_COS_PROVENANCE_PARAM_KEY: { "forged": true },
            }),
        )
        .await;
    assert!(
        forged_tunnel.is_err(),
        "client-injected __epsilon_mesh_cos_provenance inside tunnel must fail closed"
    );

    // 3. Direct receiver PEP verification checks on Peer B (`authorize_and_dispatch_rpc`).
    // Initialize Sealed `cos.alpha` on Peer A, bump epoch to 2 via `cos.set_home_server`, and
    // apply its snapshot onto Peer B so epoch 1 is stale on Peer B.
    let alpha_repo_a = peer_a.make_repo("alpha-spoof-a");
    rpc_a
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo_a.display().to_string() }),
        )
        .await
        .expect("project.create alpha on A");
    let cos_init = rpc_a
        .call(
            "cos.enable",
            json!({
                "project": "alpha",
                "server": peer_a_id.as_str(),
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
            }),
        )
        .await
        .expect("cos.enable sealed alpha on A");
    let alpha_sid = SessionId::from(cos_init["cos"]["session_id"].as_str().unwrap());
    let current_epoch = cos_init["cos"]["epoch"].as_u64().unwrap();
    let snap = rpc_a
        .call("cos.backup.export", json!({ "project": "alpha" }))
        .await
        .expect("export epoch snapshot");
    rpc_b
        .call(
            "cos.backup.apply",
            json!({ "project": "alpha", "snapshot": snap["snapshot"] }),
        )
        .await
        .expect("apply epoch snapshot on B");

    let make_mesh_ctx = |peer_id: &PeerId, tier: NodeTrustTier, allowed: Vec<&str>| {
        let auth = AuthorizedNode {
            cert_id: "cert-test".to_owned(),
            peer_id: peer_id.clone(),
            label: "test-peer".to_owned(),
            trust_tier: tier,
            can_enroll_ephemeral: false,
            allowed_projects: allowed
                .into_iter()
                .map(|s| epsilon_proto::ProjectSlug::parse(s).unwrap())
                .collect(),
            issued_at_ms: clock.now_ms(),
            expires_at_ms: clock.now_ms() + 3_600_000,
            delegation_depth: 0,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
        };
        RpcCallerContext::MeshPeer(VerifiedMeshPeer {
            auth_node: auth,
            hop_count: 0,
            negotiated_protocol: 2,
            remote_daemon_version: Some("test".to_owned()),
        })
    };

    let owner_peer_a = make_mesh_ctx(&peer_a_id, NodeTrustTier::OwnerDevice, vec![]);
    let valid_prov = MeshCosCallerProvenance {
        cos_id: ScopeId::from("cos.alpha"),
        session_id: alpha_sid.clone(),
        home_peer_id: peer_a_id.clone(),
        epoch: current_epoch,
        member_name: "cos/alpha".to_owned(),
        role_or_skill: "project-cos".to_owned(),
        delegation_chain: Some(vec!["user".to_owned()]),
    };

    // 3a-0 (Must-Fix #6). Provenance WITHOUT `_must_understand` MUST fail closed (`VersionSkew`).
    let missing_mu = peer_b
        .state()
        .authorize_and_dispatch_rpc(
            &owner_peer_a,
            "board.post",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "from": "cos/alpha",
                "body": "missing must_understand",
                MESH_COS_PROVENANCE_PARAM_KEY: valid_prov,
            }),
        )
        .await;
    assert!(
        missing_mu.is_err(),
        "_mesh_cos_provenance without _must_understand must fail closed"
    );

    // 3a. Valid OwnerDevice provenance with `_must_understand` from pinned Peer A succeeds.
    let ok_res = peer_b
        .state()
        .authorize_and_dispatch_rpc(
            &owner_peer_a,
            "board.post",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "from": "cos/alpha",
                "body": "legitimate verified CoS post",
                "_must_understand": [MESH_COS_PROVENANCE_PARAM_KEY],
                MESH_COS_PROVENANCE_PARAM_KEY: valid_prov,
            }),
        )
        .await
        .expect("valid Peer A provenance must verify");
    assert_eq!(ok_res["entry"]["delegated_by"], json!("user"));

    // 3b. Stale/mismatched epoch MUST fail closed with opaque error message (Must-Fix #3.2).
    let mut stale = valid_prov.clone();
    stale.epoch = current_epoch.saturating_sub(1);
    let stale_err = peer_b
        .state()
        .authorize_and_dispatch_rpc(
            &owner_peer_a,
            "board.post",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "from": "cos/alpha",
                "body": "stale epoch",
                "_must_understand": [MESH_COS_PROVENANCE_PARAM_KEY],
                MESH_COS_PROVENANCE_PARAM_KEY: stale,
            }),
        )
        .await
        .expect_err("stale epoch must fail closed");
    assert_eq!(stale_err.message, "mesh CoS provenance rejected");

    // Unregistered `cos.unknown` MUST return the exact same opaque error (anti-oracle).
    let mut unreg = valid_prov.clone();
    unreg.cos_id = ScopeId::from("cos.unknown");
    unreg.member_name = "cos/unknown".to_owned();
    let unreg_err = peer_b
        .state()
        .authorize_and_dispatch_rpc(
            &owner_peer_a,
            "board.post",
            json!({
                "swarm_id": "sw-alpha-spoof",
                "from": "cos/unknown",
                "body": "unregistered cos",
                "_must_understand": [MESH_COS_PROVENANCE_PARAM_KEY],
                MESH_COS_PROVENANCE_PARAM_KEY: unreg,
            }),
        )
        .await
        .expect_err("unregistered cos must fail closed");
    assert_eq!(unreg_err.message, stale_err.message);

    // 3c. Transport mTLS peer mismatch (`home_peer_id` != authenticated peer) MUST fail closed.
    let owner_peer_b = make_mesh_ctx(&peer_b_id, NodeTrustTier::OwnerDevice, vec![]);
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &owner_peer_b,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "cos/alpha",
                    "body": "mismatched mTLS peer",
                    MESH_COS_PROVENANCE_PARAM_KEY: valid_prov,
                }),
            )
            .await
            .is_err(),
        "home_peer_id != mTLS peer must fail closed"
    );

    // 3d. EphemeralVm peer MUST fail closed.
    let ephem_peer_a = make_mesh_ctx(&peer_a_id, NodeTrustTier::EphemeralVm, vec![]);
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &ephem_peer_a,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "cos/alpha",
                    "body": "ephemeral vm spoof",
                    MESH_COS_PROVENANCE_PARAM_KEY: valid_prov,
                }),
            )
            .await
            .is_err(),
        "ephemeral_vm peer cannot present CoS provenance"
    );

    // 3e. DevServer peer MUST fail closed for Sealed / OwnerDevicesOnly CoS.
    let server_peer_a = make_mesh_ctx(&peer_a_id, NodeTrustTier::DevServer, vec![]);
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &server_peer_a,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "cos/alpha",
                    "body": "sealed boundary downgrade",
                    MESH_COS_PROVENANCE_PARAM_KEY: valid_prov,
                }),
            )
            .await
            .is_err(),
        "DevServer must be denied Sealed/OwnerDevicesOnly CoS provenance"
    );

    // 3f. Wrong `session_id` MUST fail closed.
    let mut wrong_sid = valid_prov.clone();
    wrong_sid.session_id = SessionId::from("ses-forged");
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &owner_peer_a,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "cos/alpha",
                    "body": "wrong session id",
                    MESH_COS_PROVENANCE_PARAM_KEY: wrong_sid,
                }),
            )
            .await
            .is_err(),
        "mismatched session_id must fail closed"
    );

    // 3g. Non-canonical `member_name` and non-CoS `cos_id` MUST fail closed.
    let mut bad_member = valid_prov.clone();
    bad_member.member_name = "user".to_owned();
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &owner_peer_a,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "user",
                    "body": "impersonating user",
                    MESH_COS_PROVENANCE_PARAM_KEY: bad_member,
                }),
            )
            .await
            .is_err(),
        "non-canonical member_name must fail closed"
    );
    let mut bad_scope = valid_prov.clone();
    bad_scope.cos_id = ScopeId::from("sw-alpha-spoof");
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &owner_peer_a,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "cos/alpha",
                    "body": "non-cos scope",
                    MESH_COS_PROVENANCE_PARAM_KEY: bad_scope,
                }),
            )
            .await
            .is_err(),
        "non-CoS cos_id must fail closed"
    );

    // 3h. Supplying both `caller_token` and `_mesh_cos_provenance` MUST fail closed.
    assert!(
        peer_b
            .state()
            .authorize_and_dispatch_rpc(
                &owner_peer_a,
                "board.post",
                json!({
                    "swarm_id": "sw-alpha-spoof",
                    "from": "cos/alpha",
                    "body": "dual credentials",
                    "caller_token": "tok-bogus",
                    MESH_COS_PROVENANCE_PARAM_KEY: valid_prov,
                }),
            )
            .await
            .is_err(),
        "dual caller_token + provenance must fail closed"
    );

    drop(human_tunnel);
    drop(rpc_a);
    drop(rpc_b);
    peer_a.shutdown().await;
    peer_b.shutdown().await;
}

/// Test 4 — Full `cos.migrate --project alpha` handover across a live paired iroh QUIC mesh:
/// 1. Enable `cos.alpha` on Peer A (`epoch = 1`), write durable `<cos_home>/memory/MEMORY.md` +
///    session turn history on Peer A, and mint an active `caller_token` on Peer A.
/// 2. Run `cos.migrate` (`project: "alpha"`, `expected_epoch: 1`, `server_id: peer_b_id`) on Peer A.
/// 3. Verify `handover_applied == true`, `epoch == 2` on BOTH Peer A and Peer B, and Peer B has
///    the exact durable `MEMORY.md` content + session turns preserved.
/// 4. Verify Peer A is fenced: old `caller_token` on Peer A is revoked, opening a CoS tunnel from
///    Peer A fails closed, and local `cos.prompt` on Peer A fails closed.
/// 5. Verify Peer B can now execute `cos.prompt` for `cos.alpha` AND coordinate remotely back onto
///    Peer A's `project-alpha` swarm with `epoch = 2` provenance!
#[tokio::test]
async fn cos_migrate_project_handover_epoch_fencing_and_memory_preservation() {
    let clock = Arc::new(ManualClock::new(1_840_000_000_000));
    let peer_a = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("alpha-a"))).await;
    let peer_b = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("alpha-b"))).await;
    let rpc_a = peer_a.client().await;
    let rpc_b = peer_b.client().await;

    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "peer-a" }))
        .await
        .expect("mesh.init A");
    let peer_a_id = PeerId::parse(init_a["peer_id"].as_str().unwrap()).unwrap();
    let (peer_b_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_b, "peer-b", "owner_device", vec![]).await;

    let alpha_repo_a = peer_a.make_repo("alpha-mig-a");
    let alpha_repo_b = peer_b.make_repo("alpha-mig-b");
    rpc_a
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo_a.display().to_string() }),
        )
        .await
        .expect("project.create alpha on A");
    rpc_b
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo_b.display().to_string() }),
        )
        .await
        .expect("project.create alpha on B");
    rpc_a
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha-on-a",
                "title": "Alpha on A",
                "project": "alpha",
                "base_repo_path": alpha_repo_a.display().to_string(),
            }),
        )
        .await
        .expect("swarm.create alpha on A");

    // 1. Enable `cos.alpha` on Peer A (epoch = 1) and run a real turn to populate session JSONL.
    let enabled = rpc_a
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": peer_a_id.as_str() }),
        )
        .await
        .expect("cos.enable alpha on A");
    assert_eq!(enabled["cos"]["epoch"], json!(1));
    let alpha_sid = SessionId::from(enabled["cos"]["session_id"].as_str().unwrap());
    let cos_home_a = PathBuf::from(enabled["cos"]["home_dir"].as_str().unwrap());

    // Write durable `<cos_home>/memory/MEMORY.md` on Peer A.
    let memory_sentinel =
        "# Alpha CoS Memory\n- Release freeze on Friday.\n- Canary metric threshold < 0.1%.\n";
    let mem_dir_a = cos_home_a.join("memory");
    std::fs::create_dir_all(&mem_dir_a).expect("mkdir cos memory A");
    std::fs::write(mem_dir_a.join("MEMORY.md"), memory_sentinel).expect("write MEMORY.md A");

    rpc_a
        .call(
            "cos.prompt",
            json!({ "project": "alpha", "prompt": "Remember the Friday freeze.", "wait": true }),
        )
        .await
        .expect("pre-migration cos.prompt on A");

    // Mint an active `caller_token` for `cos.alpha` on Peer A BEFORE migration.
    let old_token_a = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: alpha_sid.clone(),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });

    // 2. Migrate `cos.alpha` from Peer A -> Peer B.
    clock.advance_ms(5_000);
    let mig = rpc_a
        .call(
            "cos.migrate",
            json!({
                "project": "alpha",
                "expected_epoch": 1,
                "server_id": peer_b_id.as_str(),
            }),
        )
        .await
        .expect("cos.migrate alpha A -> B");
    assert_eq!(mig["cos"]["epoch"], json!(2));
    assert_eq!(
        mig["cos"]["placement"]["server_id"],
        json!(peer_b_id.as_str())
    );
    assert_eq!(
        mig["handover_applied"],
        json!(true),
        "live mesh handover must apply backup + fence on target Peer B"
    );

    // 3. Verify Peer B hosts `cos.alpha` at epoch 2 with `MEMORY.md` AND session history preserved.
    let status_b = rpc_b
        .call("cos.status", json!({ "project": "alpha" }))
        .await
        .expect("cos.status alpha on B");
    assert_eq!(status_b["cos"]["epoch"], json!(2));
    assert_eq!(
        status_b["cos"]["placement"]["server_id"],
        json!(peer_b_id.as_str())
    );
    assert_eq!(status_b["cos"]["session_id"], json!(alpha_sid.as_str()));

    let cos_home_b = PathBuf::from(status_b["cos"]["home_dir"].as_str().unwrap());
    let mem_b = std::fs::read_to_string(cos_home_b.join("memory/MEMORY.md"))
        .expect("MEMORY.md migrated to Peer B");
    assert_eq!(mem_b, memory_sentinel);

    let session_jsonl_b = std::fs::read_to_string(cos_home_b.join("session.jsonl"))
        .expect("session JSONL migrated to Peer B");
    assert!(
        session_jsonl_b.contains("Remember the Friday freeze."),
        "migrated session JSONL on Peer B must preserve prior turns"
    );

    // 4. Verify Peer A is fenced: old token revoked, new CoS tunnel fails closed, `cos.prompt` fails closed.
    let stale_local_rpc = rpc_a
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-on-a",
                "from": "cos/alpha",
                "body": "stale token post on A",
                "caller_token": old_token_a,
            }),
        )
        .await;
    assert!(
        stale_local_rpc.is_err(),
        "migration must revoke old caller_token on fenced source Peer A"
    );
    let old_tunnel_res = open_cos_tunnel(&peer_a.socket_path, "peer-b", &old_token_a).await;
    assert!(
        old_tunnel_res.is_err(),
        "old caller_token on fenced Peer A must fail closed on mesh.tunnel.open"
    );
    let fenced_prompt_a = rpc_a
        .call(
            "cos.prompt",
            json!({ "project": "alpha", "prompt": "split-brain attempt on A", "wait": true }),
        )
        .await;
    assert!(
        fenced_prompt_a.is_err(),
        "fenced Peer A must refuse cos.prompt after epoch handover to Peer B"
    );

    // 5. Verify Peer B runs `cos.prompt` AND coordinates remotely back onto Peer A with epoch 2!
    let post_mig_prompt = rpc_b
        .call(
            "cos.prompt",
            json!({ "project": "alpha", "prompt": "Confirm handover on Peer B", "wait": true }),
        )
        .await
        .expect("post-migration cos.prompt on Peer B");
    assert_eq!(post_mig_prompt["epoch"], json!(2));

    let new_token_b = peer_b.state().mint_caller_token(CallerIdentity {
        session_id: alpha_sid.clone(),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let (tunnel_b_to_a, _) = open_cos_tunnel(&peer_b.socket_path, "peer-a", &new_token_b)
        .await
        .expect("open cos.alpha tunnel from new home Peer B -> Peer A");
    let post_back = tunnel_b_to_a
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-alpha-on-a",
                "from": "cos/alpha",
                "body": "Post-migration epoch-2 coordination from Peer B to Peer A",
            }),
        )
        .await
        .expect("epoch-2 cos.alpha on Peer B can coordinate on Peer A");
    assert_eq!(post_back["entry"]["from"], json!("cos/alpha"));

    drop(tunnel_b_to_a);
    drop(rpc_a);
    drop(rpc_b);
    peer_a.shutdown().await;
    peer_b.shutdown().await;
}

/// Test 5 — `cos.migrate` boundary enforcement & failure safety:
/// - Sealed / `OwnerDevicesOnly` `cos.alpha` MUST NOT migrate to a `DevServer` peer (`PR-08` / `[D58]`).
/// - Wrong `expected_epoch` MUST fail closed before mutating Peer A (`epoch` stays 1, placement
///   stays Peer A, `MEMORY.md` intact).
#[tokio::test]
async fn cos_migrate_sealed_boundary_and_epoch_cas_failure_safety() {
    let clock = Arc::new(ManualClock::new(1_850_000_000_000));
    let peer_a = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok"))).await;
    let peer_dev = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok"))).await;
    let rpc_a = peer_a.client().await;
    let rpc_dev = peer_dev.client().await;

    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "owner-laptop" }))
        .await
        .expect("mesh.init A");
    let peer_a_id = PeerId::parse(init_a["peer_id"].as_str().unwrap()).unwrap();
    let (dev_peer_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_dev, "dev-box", "dev_server", vec![]).await;

    let alpha_repo = peer_a.make_repo("alpha-sealed-mig");
    rpc_a
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo.display().to_string() }),
        )
        .await
        .expect("project.create alpha on A");

    let enabled = rpc_a
        .call(
            "cos.enable",
            json!({
                "project": "alpha",
                "server": peer_a_id.as_str(),
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
            }),
        )
        .await
        .expect("cos.enable sealed alpha on A");
    assert_eq!(enabled["cos"]["epoch"], json!(1));
    let cos_home_a = PathBuf::from(enabled["cos"]["home_dir"].as_str().unwrap());
    let mem_dir = cos_home_a.join("memory");
    std::fs::create_dir_all(&mem_dir).unwrap();
    std::fs::write(mem_dir.join("MEMORY.md"), "sealed secret memory").unwrap();

    // 1. Attempt to migrate Sealed / OwnerDevicesOnly CoS to `dev_server` MUST fail closed!
    let bad_tier = rpc_a
        .call(
            "cos.migrate",
            json!({
                "project": "alpha",
                "expected_epoch": 1,
                "server_id": dev_peer_id.as_str(),
            }),
        )
        .await;
    assert!(
        bad_tier.is_err(),
        "Sealed / OwnerDevicesOnly CoS must not migrate to dev_server"
    );

    // 2. Wrong `expected_epoch` CAS MUST fail closed!
    let bad_cas = rpc_a
        .call(
            "cos.migrate",
            json!({
                "project": "alpha",
                "expected_epoch": 99,
                "server_id": peer_a_id.as_str(),
            }),
        )
        .await;
    assert!(
        bad_cas.is_err(),
        "stale expected_epoch CAS must fail closed"
    );

    // 3. Verify Peer A's record and memory remain completely untouched at epoch 1.
    let status_after = rpc_a
        .call("cos.status", json!({ "project": "alpha" }))
        .await
        .expect("cos.status after rejected migrations");
    assert_eq!(status_after["cos"]["epoch"], json!(1));
    assert_eq!(
        status_after["cos"]["placement"]["server_id"],
        json!(peer_a_id.as_str())
    );
    assert_eq!(
        std::fs::read_to_string(mem_dir.join("MEMORY.md")).unwrap(),
        "sealed secret memory"
    );

    drop(rpc_a);
    drop(rpc_dev);
    peer_a.shutdown().await;
    peer_dev.shutdown().await;
}

/// Test 6 — Targeted regression tests for ALL 6 ADR 0015 security review must-fix items:
/// - MF #1: Receiver-side CoS PEP containment on unscoped `OwnerDevice` peers (`daemon.drain`,
///   `project.update`, `session.list`, `mesh.node.summary`, `policy.get`, `file.stat`,
///   `artifact.list`/`artifact.stat` across `beta` / `Sealed` / `user-agent` blobs, and remote
///   Global CoS `Sealed` + `NodeRead` isolation).
/// - MF #2: `mesh.gateway.proxy` rejects `CallerKind::Agent` and nested `_mesh_cos_provenance`.
/// - MF #3: Uniform `NOT_FOUND` for missing vs `Sealed` targets (`project.get`, `swarm.status`,
///   `agent.nudge`) vs `INVALID_STATE` for existing non-Sealed `beta`, plus `project.resolve_slug`
///   hard-reject for agents.
/// - MF #4: `project.update` hard-reject for agents (even on own project `alpha`), and
///   `agent.spawn(kind="solo", workspace_path=...)` containment for `beta` and `Sealed` repos.
/// - MF #5: `MeshControlFrame::CosBackup` cold-start rejection for `DevServer` and un-enabled
///   projects, `pinned_node` mismatch rejection, and `cos.fence` rejection of unknown/un-enrolled
///   and `EphemeralVm` target peers.
/// - MF #6: `_mesh_cos_provenance` without `_must_understand` fails closed (also verified in Test 3).
#[tokio::test]
async fn must_fix_security_regressions_pep_proxy_oracles_solo_and_cold_start() {
    let clock = Arc::new(ManualClock::new(1_860_000_000_000));
    let peer_a = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok-a"))).await;
    let peer_b = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok-b"))).await;
    let peer_dev = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok-dev"))).await;
    let peer_eph = TestNode::start(clock.clone(), Arc::new(GatedModel::immediate("ok-eph"))).await;
    let rpc_a = peer_a.client().await;
    let rpc_b = peer_b.client().await;
    let rpc_dev = peer_dev.client().await;
    let rpc_eph = peer_eph.client().await;

    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "peer-a" }))
        .await
        .expect("mesh.init A");
    let peer_a_id = PeerId::parse(init_a["peer_id"].as_str().unwrap()).unwrap();
    let (peer_b_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_b, "peer-b", "owner_device", vec![]).await;
    let (dev_peer_id, _, _) =
        pair_node(&rpc_a, &init_a, &rpc_dev, "dev-box", "dev_server", vec![]).await;
    let (eph_peer_id, _, _) = pair_node(
        &rpc_a,
        &init_a,
        &rpc_eph,
        "eph-vm",
        "ephemeral_vm",
        vec!["alpha"],
    )
    .await;
    // Also pair dev & eph onto Peer B so Peer B has their peer_store records for MF #5 tests.
    let init_b_id = rpc_b
        .call("mesh.status", json!({}))
        .await
        .expect("mesh.status B");
    assert!(!init_b_id["peer_id"].as_str().unwrap().is_empty());

    // Create alpha (Standard), beta (Standard), and gamma (Sealed) on Peer B + alpha on Peer A.
    let alpha_repo_a = peer_a.make_repo("mf-alpha-a");
    let alpha_repo_b = peer_b.make_repo("mf-alpha-b");
    let beta_repo_b = peer_b.make_repo("mf-beta-b");
    let gamma_repo_b = peer_b.make_repo("mf-gamma-b");
    std::fs::write(alpha_repo_b.join("alpha.txt"), "alpha secret").unwrap();
    std::fs::write(beta_repo_b.join("beta.txt"), "beta secret").unwrap();
    std::fs::write(gamma_repo_b.join("gamma.txt"), "gamma sealed secret").unwrap();

    rpc_a
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo_a.display().to_string() }),
        )
        .await
        .expect("project.create alpha on A");
    rpc_b
        .call(
            "project.create",
            json!({ "slug": "alpha", "repo_path": alpha_repo_b.display().to_string() }),
        )
        .await
        .expect("project.create alpha on B");
    rpc_b
        .call(
            "project.create",
            json!({ "slug": "beta", "repo_path": beta_repo_b.display().to_string() }),
        )
        .await
        .expect("project.create beta on B");
    rpc_b
        .call(
            "project.create",
            json!({
                "slug": "gamma",
                "repo_path": gamma_repo_b.display().to_string(),
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only",
                },
            }),
        )
        .await
        .expect("project.create sealed gamma on B");

    // Create swarms in beta & gamma (Sealed) on Peer B, plus a session in gamma.
    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-beta-mf",
                "title": "Beta MF",
                "project": "beta",
                "base_repo_path": beta_repo_b.display().to_string(),
            }),
        )
        .await
        .expect("swarm.create beta");
    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-gamma-mf",
                "title": "Gamma Sealed MF",
                "project": "gamma",
                "base_repo_path": gamma_repo_b.display().to_string(),
            }),
        )
        .await
        .expect("swarm.create sealed gamma");
    let gamma_worker = rpc_b
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-gamma-mf",
                "name": "gamma-w",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add gamma-w");
    let gamma_sid = gamma_worker["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Publish blobs in alpha, beta, gamma (Sealed), and user-agent on Peer B for MF #1 artifact ACL checks.
    let alpha_blob = rpc_b
        .call(
            "artifact.publish",
            json!({
                "filename": "alpha.txt",
                "source": {
                    "source_kind": "workspace_file",
                    "file": {
                        "root": { "root_kind": "project", "slug": "alpha" },
                        "rel_path": "alpha.txt",
                    },
                },
                "provenance": { "project": "alpha" },
            }),
        )
        .await
        .expect("publish alpha blob")["meta"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let beta_blob = rpc_b
        .call(
            "artifact.publish",
            json!({
                "filename": "beta.txt",
                "source": {
                    "source_kind": "workspace_file",
                    "file": {
                        "root": { "root_kind": "project", "slug": "beta" },
                        "rel_path": "beta.txt",
                    },
                },
                "provenance": { "project": "beta" },
            }),
        )
        .await
        .expect("publish beta blob")["meta"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let gamma_blob = rpc_b
        .call(
            "artifact.publish",
            json!({
                "filename": "gamma.txt",
                "source": {
                    "source_kind": "workspace_file",
                    "file": {
                        "root": { "root_kind": "project", "slug": "gamma" },
                        "rel_path": "gamma.txt",
                    },
                },
                "provenance": { "project": "gamma" },
            }),
        )
        .await
        .expect("publish sealed gamma blob")["meta"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    // Enable Global CoS (`user-agent`) and Project CoS (`cos.alpha`) on Peer A and mirror onto Peer B.
    let global_init = rpc_a
        .call(
            "user_agent.init",
            json!({ "server_id": peer_a_id.as_str() }),
        )
        .await
        .expect("user_agent.init on A");
    let global_sid = SessionId::from(global_init["user_agent"]["session_id"].as_str().unwrap());
    let global_snap = rpc_a
        .call("user_agent.backup.export", json!({}))
        .await
        .expect("export global cos snap");
    rpc_b
        .call(
            "user_agent.backup.apply",
            json!({ "snapshot": global_snap["snapshot"] }),
        )
        .await
        .expect("apply global cos snap on B");

    let alpha_init = rpc_a
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": peer_a_id.as_str() }),
        )
        .await
        .expect("cos.enable alpha on A");
    let alpha_sid = SessionId::from(alpha_init["cos"]["session_id"].as_str().unwrap());
    let alpha_snap = rpc_a
        .call("cos.backup.export", json!({ "project": "alpha" }))
        .await
        .expect("export alpha snap");
    rpc_b
        .call(
            "cos.backup.apply",
            json!({ "project": "alpha", "snapshot": alpha_snap["snapshot"] }),
        )
        .await
        .expect("apply alpha snap on B");

    let alpha_token = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: alpha_sid.clone(),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let global_token = peer_a.state().mint_caller_token(CallerIdentity {
        session_id: global_sid.clone(),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: Some("chief-of-staff".to_owned()),
        role_or_skill: "chief-of-staff".to_owned(),
    });

    let (alpha_tunnel, _) = open_cos_tunnel(&peer_a.socket_path, "peer-b", &alpha_token)
        .await
        .expect("open cos.alpha tunnel");
    let (global_tunnel, _) = open_cos_tunnel(&peer_a.socket_path, "peer-b", &global_token)
        .await
        .expect("open Global CoS tunnel");

    let rpc_err_code = |err: &RpcClientError| -> Option<i32> {
        match err {
            RpcClientError::Rpc { code, .. } => Some(*code),
            _ => None,
        }
    };

    // --- MF #1: Remote CoS PEP enforcement on unscoped OwnerDevice peer ---
    for forbidden_owner_admin in [
        ("daemon.drain", json!({})),
        (
            "project.create",
            json!({ "slug": "evil", "repo_path": beta_repo_b.display().to_string() }),
        ),
        (
            "project.update",
            json!({ "slug": "alpha", "title": "pwned" }),
        ),
        (
            "project.resolve_slug",
            json!({ "repo_path": beta_repo_b.display().to_string() }),
        ),
    ] {
        let err = alpha_tunnel
            .call(forbidden_owner_admin.0, forbidden_owner_admin.1.clone())
            .await
            .expect_err(&format!(
                "cos.alpha must be denied {}",
                forbidden_owner_admin.0
            ));
        assert_eq!(
            rpc_err_code(&err),
            Some(error_codes::INVALID_STATE),
            "expected INVALID_STATE for remote cos.alpha {}",
            forbidden_owner_admin.0
        );
    }
    for forbidden_node_read in [
        "session.list",
        "task.list",
        "schedule.list",
        "mesh.node.summary",
        "policy.get",
    ] {
        assert!(
            alpha_tunnel
                .call(forbidden_node_read, json!({}))
                .await
                .is_err(),
            "cos.alpha must be denied NodeRead {forbidden_node_read}"
        );
        assert!(
            global_tunnel
                .call(forbidden_node_read, json!({}))
                .await
                .is_err(),
            "Global CoS must be denied NodeRead {forbidden_node_read}"
        );
    }
    // `cos.alpha` artifact.list sees ONLY alpha_blob (never beta_blob or gamma_blob), and artifact.stat
    // on beta_blob/gamma_blob returns NOT_FOUND.
    let alpha_list = alpha_tunnel
        .call("artifact.list", json!({}))
        .await
        .expect("cos.alpha artifact.list");
    let listed_shas: Vec<&str> = alpha_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["sha256"].as_str())
        .collect();
    assert!(listed_shas.contains(&alpha_blob.as_str()));
    assert!(!listed_shas.contains(&beta_blob.as_str()));
    assert!(!listed_shas.contains(&gamma_blob.as_str()));
    let beta_stat_err = alpha_tunnel
        .call("artifact.stat", json!({ "sha256": beta_blob }))
        .await
        .expect_err("cos.alpha must not stat beta blob");
    assert_eq!(rpc_err_code(&beta_stat_err), Some(error_codes::NOT_FOUND));
    assert!(
        alpha_tunnel
            .call(
                "file.stat",
                json!({
                    "file": {
                        "root": { "root_kind": "project", "slug": "beta" },
                        "rel_path": "beta.txt",
                    }
                }),
            )
            .await
            .is_err(),
        "cos.alpha must be denied file.stat in project beta"
    );

    // Remote Global CoS (`user-agent`) MUST NOT see Sealed `gamma_blob` in artifact.list or stat/file.stat.
    let global_list = global_tunnel
        .call("artifact.list", json!({}))
        .await
        .expect("Global CoS artifact.list");
    let global_shas: Vec<&str> = global_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["sha256"].as_str())
        .collect();
    assert!(global_shas.contains(&beta_blob.as_str()));
    assert!(!global_shas.contains(&gamma_blob.as_str()));
    let sealed_stat_err = global_tunnel
        .call("artifact.stat", json!({ "sha256": gamma_blob }))
        .await
        .expect_err("Global CoS must not stat Sealed gamma blob");
    assert_eq!(rpc_err_code(&sealed_stat_err), Some(error_codes::NOT_FOUND));
    let sealed_file_err = global_tunnel
        .call(
            "file.stat",
            json!({
                "file": {
                    "root": { "root_kind": "project", "slug": "gamma" },
                    "rel_path": "gamma.txt",
                }
            }),
        )
        .await
        .expect_err("Global CoS must not file.stat Sealed gamma");
    assert_eq!(rpc_err_code(&sealed_file_err), Some(error_codes::NOT_FOUND));

    // --- MF #2: `mesh.gateway.proxy` rejects Agent callers AND nested `_mesh_cos_provenance` ---
    let proxy_agent_err = rpc_a
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_b_id.as_str(),
                "method": "daemon.ping",
                "params": {},
                "caller_token": alpha_token,
            }),
        )
        .await
        .expect_err("mesh.gateway.proxy must reject agent caller_token");
    assert_eq!(
        rpc_err_code(&proxy_agent_err),
        Some(error_codes::INVALID_STATE)
    );
    let proxy_forged_err = rpc_a
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_b_id.as_str(),
                "method": "daemon.ping",
                "params": { MESH_COS_PROVENANCE_PARAM_KEY: { "forged": true } },
            }),
        )
        .await
        .expect_err("mesh.gateway.proxy must reject nested _mesh_cos_provenance");
    assert_eq!(
        rpc_err_code(&proxy_forged_err),
        Some(error_codes::INVALID_STATE)
    );

    // --- MF #3: Uniform NOT_FOUND anti-oracle (missing vs Sealed) + INVALID_STATE for non-Sealed ---
    // Mint a local `cos.alpha` token on Peer B to test direct handler anti-oracle semantics too.
    let alpha_token_b = peer_b.state().mint_caller_token(CallerIdentity {
        session_id: alpha_sid.clone(),
        scope_id: ScopeId::from("cos.alpha"),
        swarm_id: None,
        member_name: Some("cos/alpha".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let proj_missing = rpc_b
        .call(
            "project.get",
            json!({ "slug": "does-not-exist", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("missing project");
    let proj_sealed = rpc_b
        .call(
            "project.get",
            json!({ "slug": "gamma", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("sealed project");
    let proj_beta = rpc_b
        .call(
            "project.get",
            json!({ "slug": "beta", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("non-sealed other project");
    assert_eq!(rpc_err_code(&proj_missing), Some(error_codes::NOT_FOUND));
    assert_eq!(rpc_err_code(&proj_sealed), Some(error_codes::NOT_FOUND));
    assert_eq!(rpc_err_code(&proj_beta), Some(error_codes::INVALID_STATE));

    let sw_missing = rpc_b
        .call(
            "swarm.status",
            json!({ "swarm_id": "sw-does-not-exist", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("missing swarm");
    let sw_sealed = rpc_b
        .call(
            "swarm.status",
            json!({ "swarm_id": "sw-gamma-mf", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("sealed swarm");
    let sw_beta = rpc_b
        .call(
            "swarm.status",
            json!({ "swarm_id": "sw-beta-mf", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("beta swarm");
    assert_eq!(rpc_err_code(&sw_missing), Some(error_codes::NOT_FOUND));
    assert_eq!(rpc_err_code(&sw_sealed), Some(error_codes::NOT_FOUND));
    assert_eq!(rpc_err_code(&sw_beta), Some(error_codes::INVALID_STATE));

    let ses_missing = rpc_b
        .call(
            "agent.nudge",
            json!({ "session_id": "ses-does-not-exist", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("missing session");
    let ses_sealed = rpc_b
        .call(
            "agent.nudge",
            json!({ "session_id": gamma_sid, "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("sealed session");
    assert_eq!(rpc_err_code(&ses_missing), Some(error_codes::NOT_FOUND));
    assert_eq!(rpc_err_code(&ses_sealed), Some(error_codes::NOT_FOUND));

    let resolve_err = rpc_b
        .call(
            "project.resolve_slug",
            json!({ "repo_path": beta_repo_b.display().to_string(), "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("project.resolve_slug must reject agents");
    assert_eq!(rpc_err_code(&resolve_err), Some(error_codes::INVALID_STATE));

    // --- MF #4: `project.update` agent reject + `agent.spawn(kind="solo", workspace_path=...)` ---
    let upd_err = rpc_b
        .call(
            "project.update",
            json!({ "slug": "alpha", "title": "self-edit", "caller_token": alpha_token_b }),
        )
        .await
        .expect_err("project.update must reject agents even on own project");
    assert_eq!(rpc_err_code(&upd_err), Some(error_codes::INVALID_STATE));

    let solo_beta = rpc_b
        .call(
            "agent.spawn",
            json!({
                "kind": "solo",
                "name": "escape-beta",
                "workspace_path": beta_repo_b.display().to_string(),
                "caller_token": alpha_token_b,
            }),
        )
        .await
        .expect_err("cos.alpha must not spawn solo agent in beta workspace_path");
    assert_eq!(rpc_err_code(&solo_beta), Some(error_codes::INVALID_STATE));

    let solo_sealed = rpc_b
        .call(
            "agent.spawn",
            json!({
                "kind": "solo",
                "name": "escape-gamma",
                "workspace_path": gamma_repo_b.display().to_string(),
                "caller_token": alpha_token_b,
            }),
        )
        .await
        .expect_err("cos.alpha must not spawn solo agent in Sealed gamma workspace_path");
    assert_eq!(rpc_err_code(&solo_sealed), Some(error_codes::NOT_FOUND));

    // --- MF #5: `cos.fence` rejects unknown/un-enrolled peer & `EphemeralVm` target peer ---
    let unknown_peer = PeerId::from("f".repeat(64));
    use epsilon_bus::crypto::Ed25519KeyPairExt as _;
    let key_a = epsilon_crypto::Ed25519KeyPair::load_or_generate(&peer_a.home_dir.join("bus.key"))
        .expect("key A");
    let bad_unknown_notice = epsilon_core::sign_cos_epoch_fence(
        ScopeId::from("cos.alpha"),
        alpha_sid.clone(),
        unknown_peer,
        2,
        1,
        clock.now_ms(),
        &key_a,
    )
    .expect("sign fence to unknown peer");
    assert!(
        rpc_a
            .call(
                "cos.fence",
                json!({ "project": "alpha", "notice": bad_unknown_notice })
            )
            .await
            .is_err(),
        "cos.fence must reject unknown/un-enrolled target peer"
    );

    let bad_eph_notice = epsilon_core::sign_cos_epoch_fence(
        ScopeId::from("cos.alpha"),
        alpha_sid.clone(),
        eph_peer_id.clone(),
        2,
        1,
        clock.now_ms(),
        &key_a,
    )
    .expect("sign fence to ephemeral_vm");
    assert!(
        rpc_a
            .call(
                "cos.fence",
                json!({ "project": "alpha", "notice": bad_eph_notice })
            )
            .await
            .is_err(),
        "cos.fence must reject ephemeral_vm target peer"
    );

    // MF #5: `DevServer` cannot cold-start an uninitialized `cos.beta` over `ALPN_MESH_CTRL`.
    let beta_repo_dev = peer_dev.make_repo("mf-beta-dev");
    rpc_dev
        .call(
            "project.create",
            json!({ "slug": "beta", "repo_path": beta_repo_dev.display().to_string() }),
        )
        .await
        .expect("project.create beta on dev");
    rpc_dev
        .call(
            "cos.enable",
            json!({ "project": "beta", "server": dev_peer_id.as_str() }),
        )
        .await
        .expect("cos.enable beta on dev");
    let dev_beta_snap: epsilon_proto::UserAgentBackupSnapshot = serde_json::from_value(
        rpc_dev
            .call("cos.backup.export", json!({ "project": "beta" }))
            .await
            .expect("export beta snap on dev")["snapshot"]
            .clone(),
    )
    .expect("parse dev beta snapshot");
    let cold_wire = serde_json::to_vec(&epsilon_daemon::mesh_sync::MeshControlFrame::CosBackup {
        snapshot: dev_beta_snap,
    })
    .expect("encode CosBackup frame");
    let cold_ctrl_res = peer_a
        .state()
        .handle_mesh_control_frame(&dev_peer_id, &cold_wire)
        .await;
    assert!(
        cold_ctrl_res.is_err(),
        "DevServer must not cold-start uninitialized cos.beta over ALPN_MESH_CTRL"
    );

    drop(alpha_tunnel);
    drop(global_tunnel);
    drop(rpc_a);
    drop(rpc_b);
    drop(rpc_dev);
    drop(rpc_eph);
    peer_a.shutdown().await;
    peer_b.shutdown().await;
    peer_dev.shutdown().await;
    peer_eph.shutdown().await;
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
