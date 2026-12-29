//! End-to-end 2-node live `iroh` QUIC integration tests for native mesh-first remote inbox
//! routing (`inbox.respond`, `inbox.triage`, `inbox.approve`, `inbox.deny`) over `/epsilon/rpc/1`
//! with ZERO `ssh_host` configured, plus `SEC-10` anti-hop enforcement (ADR 0024).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError};
use epsilon_proto::{MeshErrorKind, PeerId, TokenUsage};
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

struct StaticModel;

#[async_trait]
impl ModelClient for StaticModel {
    async fn stream_turn(&self, _request: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "ok".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 5,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 5,
                    total_tokens: 10,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct TestNode {
    _tmp: TempDir,
    repo_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&home_dir).expect("create home dir");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");

        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@epsilon.local"],
            vec!["config", "user.name", "Epsilon Test"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        std::fs::write(repo_dir.join("README.md"), "# mesh-first\n").unwrap();
        for args in [vec!["add", "README.md"], vec!["commit", "-q", "-m", "init"]] {
            assert!(
                std::process::Command::new("git")
                    .args(&args)
                    .current_dir(&repo_dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let socket_path = home_dir.join("daemon.sock");
        let mut cfg = DaemonConfig::for_home_dir(&home_dir);
        cfg.clock = Some(clock);
        cfg.model = Some(Arc::new(StaticModel));

        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();

        Self {
            _tmp: tmp,
            repo_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect unix rpc client")
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            let _ = running.shutdown().await;
        }
    }
}

async fn pair_peer_without_ssh_host(
    issuer_rpc: &RpcClient,
    issuer_init: &Value,
    joiner_rpc: &RpcClient,
    label: &str,
    trust_tier: &str,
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

    let inv = issuer_rpc
        .call(
            "mesh.invite",
            json!({
                "peer_id": joiner_peer,
                "label": label,
                "trust_tier": trust_tier,
                "can_enroll_ephemeral": false,
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("mesh.invite");
    let joined = joiner_rpc
        .call("mesh.join", json!({ "token": inv["token"] }))
        .await
        .expect("mesh.join");

    // Deliberately pair with ZERO `ssh_host` tag on either peer!
    issuer_rpc
        .call(
            "mesh.pair",
            json!({
                "cert": inv["token"]["issued_cert"],
                "direct_addrs": joined["bound_addrs"],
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

async fn open_tunnel(local_socket: &Path, target_node: &str) -> RpcClient {
    let client = RpcClient::connect_unix(local_socket)
        .await
        .expect("connect local socket for tunnel");
    client
        .call("mesh.tunnel.open", json!({ "node": target_node }))
        .await
        .expect("mesh.tunnel.open");
    client
}

#[tokio::test]
async fn remote_inbox_respond_and_triage_route_natively_over_iroh_without_ssh_host_and_enforce_anti_hop()
 {
    let clock = Arc::new(ManualClock::new(1_770_300_000_000));

    let owner = TestNode::start(Arc::clone(&clock)).await;
    let dev = TestNode::start(Arc::clone(&clock)).await;

    let rpc_owner = owner.client().await;
    let rpc_dev = dev.client().await;

    // 1. Pair `owner` (`OwnerDevice`) <-> `dev` (`DevServer`) with ZERO `ssh_host` tags!
    let init = rpc_owner
        .call("mesh.init", json!({ "label": "owner-mac" }))
        .await
        .expect("mesh.init");
    let peer_dev =
        pair_peer_without_ssh_host(&rpc_owner, &init, &rpc_dev, "dev-box", "dev_server").await;

    // 2. Create project + swarm + two open cards on `dev` (`card_1` and `card_2`).
    rpc_dev
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha Remote",
                "repo_path": dev.repo_dir.display().to_string(),
            }),
        )
        .await
        .expect("create alpha on dev");
    rpc_dev
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-dev-alpha",
                "title": "Dev Alpha Swarm",
                "project": "alpha",
                "base_repo_path": dev.repo_dir.display().to_string(),
            }),
        )
        .await
        .expect("create sw-dev-alpha");

    let card_1 = rpc_dev
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-dev-alpha",
                "from": "coordinator",
                "prompt": "Approve deployment to staging?",
                "choices": [
                    { "id": "ship", "label": "Ship" },
                    { "id": "hold", "label": "Hold" },
                ],
            }),
        )
        .await
        .expect("card.ask 1 on dev");
    let card_1_id = card_1["card_id"].as_str().unwrap().to_owned();

    let card_2 = rpc_dev
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-dev-alpha",
                "from": "coordinator",
                "prompt": "Follow-up card without explicit swarm_id?",
            }),
        )
        .await
        .expect("card.ask 2 on dev");
    let card_2_id = card_2["card_id"].as_str().unwrap().to_owned();

    // 3. Native iroh `inbox.respond` WITH `swarm_id` from `owner` -> `dev` (ZERO `ssh_host`!).
    let resp_1 = rpc_owner
        .call(
            "inbox.respond",
            json!({
                "peer_id": peer_dev,
                "swarm_id": "sw-dev-alpha",
                "card_id": card_1_id,
                "selected_choice": "ship",
                "text": "Ship it over iroh!",
            }),
        )
        .await
        .expect("remote inbox.respond with swarm_id must succeed natively over iroh");
    assert_eq!(resp_1["routed_peer_id"], json!(peer_dev.as_str()));
    assert_eq!(resp_1["transport"], json!("iroh"));

    // Confirm card_1 actually received the response on `dev`!
    let shown_1 = rpc_dev
        .call(
            "card.show",
            json!({ "swarm_id": "sw-dev-alpha", "card_id": card_1_id }),
        )
        .await
        .expect("card.show 1 on dev");
    assert_eq!(shown_1["card"]["state"], json!("responded"));

    // 4. Native iroh `inbox.respond` WITHOUT `swarm_id` (raw `card_id` only, ZERO `ssh_host`!).
    let resp_2 = rpc_owner
        .call(
            "inbox.respond",
            json!({
                "node": "dev-box",
                "card_id": card_2_id,
                "text": "Answered via remote local swarm resolution!",
            }),
        )
        .await
        .expect("remote inbox.respond without swarm_id must succeed natively over iroh");
    assert_eq!(resp_2["routed_peer_id"], json!(peer_dev.as_str()));
    assert_eq!(resp_2["transport"], json!("iroh"));

    let shown_2 = rpc_dev
        .call(
            "card.show",
            json!({ "swarm_id": "sw-dev-alpha", "card_id": card_2_id }),
        )
        .await
        .expect("card.show 2 on dev");
    assert_eq!(shown_2["card"]["state"], json!("responded"));

    // 5. Native iroh `inbox.triage` from `owner` -> `dev` (ZERO `ssh_host`!).
    let snooze_until = clock.now_ms() + 300_000;
    let triage_resp = rpc_owner
        .call(
            "inbox.triage",
            json!({
                "peer_id": peer_dev,
                "card_id": card_1_id,
                "snoozed_until_ms": snooze_until,
                "wake_on_activity": true,
            }),
        )
        .await
        .expect("remote inbox.triage must succeed natively over iroh");
    assert_eq!(triage_resp["snoozed"], json!(true));
    assert_eq!(
        triage_resp["remote_forwarded"],
        json!(true),
        "remote inbox.triage MUST forward natively over iroh without ssh_host: {triage_resp}"
    );
    assert!(
        triage_resp.get("remote_forward_error").is_none(),
        "unexpected remote_forward_error: {triage_resp}"
    );

    // 6. SEC-10 Anti-hop guard: calling `inbox.respond`, `inbox.triage`, `inbox.approve`, or
    //    `inbox.deny` OVER `/epsilon/rpc/1` with `peer_id`/`node`/`ssh_host` MUST fail closed!
    let owner_to_dev = open_tunnel(&owner.socket_path, "dev-box").await;
    for (method, params) in [
        (
            "inbox.respond",
            json!({ "peer_id": peer_dev, "card_id": card_1_id, "text": "bounce" }),
        ),
        (
            "inbox.triage",
            json!({ "node": "other-node", "card_id": card_1_id }),
        ),
        (
            "inbox.approve",
            json!({ "peer_id": peer_dev, "approval_id": "appr-1" }),
        ),
        (
            "inbox.deny",
            json!({ "ssh_host": "evil.example", "approval_id": "appr-1" }),
        ),
    ] {
        let err = owner_to_dev
            .call(method, params)
            .await
            .expect_err("SEC-10 anti-hop must reject remote forwarding params");
        assert!(
            matches!(
                err,
                RpcClientError::Rpc { code, .. }
                    if code == MeshErrorKind::AuthDenied.rpc_error_code()
            ),
            "{method}: expected AuthDenied, got {err:?}"
        );
    }
    drop(owner_to_dev);

    // 7. When `dev` is OFFLINE and has NO `ssh_host`, `inbox.respond` MUST return the real iroh
    //    transport error (NEVER `"no ssh_host configured on peer"`!).
    dev.shutdown().await;
    let offline_err = rpc_owner
        .call(
            "inbox.respond",
            json!({
                "peer_id": peer_dev,
                "swarm_id": "sw-dev-alpha",
                "card_id": card_1_id,
                "text": "peer is offline",
            }),
        )
        .await
        .expect_err("offline peer without ssh_host must fail with iroh error");
    let err_str = format!("{offline_err:?}");
    assert!(
        !err_str.contains("no ssh_host configured on peer"),
        "must surface real iroh error instead of ssh_host error, got: {err_str}"
    );
    assert!(
        matches!(
            offline_err,
            RpcClientError::Rpc { code, .. }
                if code == MeshErrorKind::PeerOffline.rpc_error_code()
        ),
        "expected PeerOffline error code, got: {offline_err:?}"
    );

    owner.shutdown().await;
}
