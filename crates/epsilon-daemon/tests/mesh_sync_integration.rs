//! Hermetic offline loopback integration tests for Wave 5 Slice 5b:
//! - Two real daemons syncing a swarm board through `RendezvousServer::bind_loopback()`
//!   (`swarm.sync.configure`, `swarm.sync.push`, `swarm.sync.pull`, `swarm.sync.status`,
//!   `RendezvousSyncSupervisor`), verifying zero plaintext in raw server storage, zero
//!   double-wakes across repeated pulls and daemon restarts, and fail-closed RPC validation.
//! - Cross-node `project.resolve_slug` + `MeshControlFrame` project catalog query/response.
//! - `UserAgent` `user_agent.backup.export` / `user_agent.backup.apply` / `user_agent.fence` +
//!   live loopback QUIC `EpochFenceNotice` broadcast over `ALPN_MESH_CTRL` (`[D8]`, `[D52]`,
//!   `[D56]`, `[D59]`, `[D69]`, `[D71]`, `PR-06`, `PR-08`, ADR 0016, ADR 0019).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_bus::RendezvousServer;
use epsilon_core::{
    BusTransport, Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, MeshControlFrame, RpcClient};
use epsilon_proto::{
    ALPN_MESH_CTRL, BoardMessage, DaemonEvent, EpochFenceNotice, EventScope, PeerId,
    ProjectSlugResolution, RemoteProjectSummary, SignedNodeCert, SwarmId, TokenUsage,
    UserAgentBackupSnapshot,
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
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 5,
                    total_tokens: 15,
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
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_dir)
            .status()
            .expect("git init");
        assert!(status.success(), "git init must succeed");
        let socket_path = home_dir.join("daemon.sock");
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient {
            reply: model_reply.to_owned(),
        });
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::clone(&model));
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
            .with_model(Arc::clone(&self.model));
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
async fn two_daemons_sync_board_via_loopback_rendezvous_zero_plaintext_and_zero_double_wakes() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rdv_url = rendezvous.base_url();

    let node_a = TestNode::start(Arc::clone(&clock), "ack-a").await;
    let mut node_b = TestNode::start(Arc::clone(&clock), "ack-b").await;

    let rpc_a = node_a.client().await;
    let rpc_b = node_b.client().await;

    let swarm_id = "sw-sync-e2e";
    let key_hex = "42".repeat(32);
    let secret_body = "@worker-b CONFIDENTIAL-SYNC-PAYLOAD-ALPHA-991";

    // 1. Create matching swarm ID on both daemons + add local worker-b on node B.
    rpc_a
        .call(
            "swarm.create",
            json!({
                "title": "Sync Swarm",
                "swarm_id": swarm_id,
                "base_repo_path": node_a.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("create swarm A");

    rpc_b
        .call(
            "swarm.create",
            json!({
                "title": "Sync Swarm",
                "swarm_id": swarm_id,
                "base_repo_path": node_b.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("create swarm B");

    rpc_b
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "worker-b",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-b on node B");

    // 2. Fail-closed parameter validation on `swarm.sync.configure`.
    assert!(
        rpc_a
            .call(
                "swarm.sync.configure",
                json!({
                    "swarm_id": swarm_id,
                    "rendezvous_url": rdv_url,
                    "key_hex": "deadbeef",
                }),
            )
            .await
            .is_err(),
        "short key_hex must fail closed"
    );
    assert!(
        rpc_a
            .call(
                "swarm.sync.configure",
                json!({
                    "swarm_id": swarm_id,
                    "rendezvous_url": "http://rendezvous.example.invalid",
                    "key_hex": key_hex,
                }),
            )
            .await
            .is_err(),
        "plaintext non-loopback rendezvous URL must fail closed"
    );
    assert!(
        rpc_a
            .call(
                "swarm.sync.configure",
                json!({
                    "swarm_id": swarm_id,
                    "rendezvous_url": rdv_url,
                    "key_hex": key_hex,
                    "unexpected_field": true,
                }),
            )
            .await
            .is_err(),
        "unknown field must fail closed"
    );

    // 3. Configure sync on both daemons (manual push/pull first, zero key material echoed!).
    let cfg_a = rpc_a
        .call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_id,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "start_supervisor": false,
            }),
        )
        .await
        .expect("configure sync A");
    assert_eq!(cfg_a["configured"], true);
    assert_eq!(cfg_a["supervisor_running"], false);
    assert!(!cfg_a.to_string().contains(&key_hex));

    let cfg_b = rpc_b
        .call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_id,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "start_supervisor": false,
            }),
        )
        .await
        .expect("configure sync B");
    assert_eq!(cfg_b["configured"], true);

    // 4. Node A posts locally (`board.post` auto-signs into `sync_log.jsonl`) and pushes.
    let post_a = rpc_a
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": secret_body,
            }),
        )
        .await
        .expect("board.post on A");
    assert!(post_a["message"]["op_id"].is_string());
    assert!(post_a["message"]["origin_peer"].is_string());
    assert_eq!(post_a["message"]["lamport_ts"], 1);

    let push_a = rpc_a
        .call("swarm.sync.push", json!({ "swarm_id": swarm_id }))
        .await
        .expect("push from A");
    assert_eq!(push_a["pushed_count"], 1);
    assert_eq!(push_a["last_seq"], 1);

    // Zero-knowledge assertion: raw rendezvous storage contains ZERO plaintext!
    let raw_storage = String::from_utf8_lossy(&rendezvous.inspect_raw_storage_bytes()).into_owned();
    assert!(
        !raw_storage.contains("CONFIDENTIAL-SYNC-PAYLOAD-ALPHA-991"),
        "rendezvous raw storage must never contain plaintext board body"
    );
    assert!(
        !raw_storage.contains(swarm_id),
        "rendezvous raw storage must never contain plaintext swarm_id"
    );
    assert!(
        !raw_storage.contains(&key_hex),
        "rendezvous raw storage must never contain key material"
    );

    // Pushing again is idempotent (0 newly pushed ops).
    let push_a2 = rpc_a
        .call("swarm.sync.push", json!({ "swarm_id": swarm_id }))
        .await
        .expect("second push from A");
    assert_eq!(push_a2["pushed_count"], 0);

    // 5. Node B pulls -> applies message, wakes `worker-b` ONCE, emits BoardPosted!
    let mut sub_b = node_b
        .state()
        .subscribe_events(EventScope::Swarm(SwarmId::from(swarm_id)), None);

    let pull_b1 = rpc_b
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_id }))
        .await
        .expect("pull on B");
    assert_eq!(pull_b1["applied_count"], 1);
    assert_eq!(pull_b1["last_poll_seq"], 1);
    let wakes: Vec<Value> = serde_json::from_value(pull_b1["wake_ups"].clone()).unwrap();
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0]["member"], "worker-b");

    // Verify DaemonEvent::BoardPosted was published on B's EventHub.
    let mut saw_board_posted = false;
    while let Ok(env) = sub_b.rx.try_recv() {
        if let DaemonEvent::BoardPosted { message } = env.event
            && message.body == secret_body
        {
            saw_board_posted = true;
            break;
        }
    }
    assert!(
        saw_board_posted,
        "DaemonEvent::BoardPosted must fire on pull"
    );

    // 6. Repeated pull on B -> ZERO double-wakes!
    let pull_b2 = rpc_b
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_id }))
        .await
        .expect("second pull on B");
    assert_eq!(pull_b2["applied_count"], 0);
    assert!(
        pull_b2["wake_ups"].as_array().unwrap().is_empty(),
        "repeated pull must never double-wake"
    );

    // 7. Restart Node B, reconfigure sync, reset nothing on rendezvous, and pull -> STILL zero
    //    double-wakes because `sync_log.jsonl`, `delivered_ops.json`, and `sync_state.json` persisted!
    drop(rpc_b);
    drop(sub_b);
    node_b.restart(Arc::clone(&clock)).await;
    let rpc_b = node_b.client().await;
    rpc_b
        .call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_id,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "start_supervisor": false,
            }),
        )
        .await
        .expect("reconfigure sync B after restart");
    let status_b_restart = rpc_b
        .call("swarm.sync.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("status B after restart");
    assert_eq!(status_b_restart["sync_log_len"], 1);
    assert_eq!(status_b_restart["last_poll_seq"], 1);
    assert_eq!(status_b_restart["canonical_board_count"], 1);

    let pull_b_restart = rpc_b
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_id }))
        .await
        .expect("pull after restart");
    assert_eq!(pull_b_restart["applied_count"], 0);
    assert!(pull_b_restart["wake_ups"].as_array().unwrap().is_empty());

    // 8. Live opt-in `RendezvousSyncSupervisor` test (zero sleeps — driven by EventHub!).
    let mut live_sub_b = node_b
        .state()
        .subscribe_events(EventScope::Swarm(SwarmId::from(swarm_id)), None);

    rpc_a
        .call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_id,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "poll_interval_ms": 20,
                "start_supervisor": true,
            }),
        )
        .await
        .expect("start supervisor A");
    rpc_b
        .call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_id,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "poll_interval_ms": 20,
                "start_supervisor": true,
            }),
        )
        .await
        .expect("start supervisor B");

    let sup_status = rpc_b
        .call("swarm.sync.status", json!({ "swarm_id": swarm_id }))
        .await
        .expect("supervisor status");
    assert_eq!(sup_status["supervisor_running"], true);

    clock.advance(100);
    let supervisor_body = "supervisor-auto-synced-post";
    rpc_a
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "body": supervisor_body,
            }),
        )
        .await
        .expect("board.post A for supervisor");

    // Await the synced DaemonEvent::BoardPosted on Node B directly via broadcast channel.
    let received_msg = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let env = live_sub_b.rx.recv().await.expect("event recv");
            if let DaemonEvent::BoardPosted { message } = env.event
                && message.body == supervisor_body
            {
                return message;
            }
        }
    })
    .await
    .expect("supervisor synced post within timeout");
    assert_eq!(received_msg.seq, 2);

    // Both nodes agree on canonical board order!
    let tail_a: Vec<BoardMessage> = serde_json::from_value(
        rpc_a
            .call(
                "board.tail",
                json!({ "swarm_id": swarm_id, "canonical": true }),
            )
            .await
            .expect("tail A")["messages"]
            .clone(),
    )
    .unwrap();
    let tail_b: Vec<BoardMessage> = serde_json::from_value(
        rpc_b
            .call(
                "board.tail",
                json!({ "swarm_id": swarm_id, "canonical": true }),
            )
            .await
            .expect("tail B")["messages"]
            .clone(),
    )
    .unwrap();
    assert_eq!(tail_a.len(), 2);
    assert_eq!(tail_b.len(), 2);
    let keys_a: Vec<_> = tail_a.iter().map(|m| (&m.op_id, &m.body)).collect();
    let keys_b: Vec<_> = tail_b.iter().map(|m| (&m.op_id, &m.body)).collect();
    assert_eq!(keys_a, keys_b);

    drop(rpc_a);
    drop(rpc_b);
    drop(live_sub_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
    rendezvous.shutdown().await;
}

#[tokio::test]
async fn cross_node_project_resolve_slug_and_user_agent_backup_and_epoch_fence_roundtrip() {
    let clock = Arc::new(ManualClock::new(1_700_100_000_000));
    let node_a = TestNode::start(Arc::clone(&clock), "Chief of Staff ready.").await;
    let node_b = TestNode::start(Arc::clone(&clock), "Chief of Staff migrated.").await;

    let rpc_a = node_a.client().await;
    let rpc_b = node_b.client().await;

    // 1. Pair nodes A & B in a Personal Mesh with live loopback QUIC so we also verify
    //    live `ALPN_MESH_CTRL` `EpochFenceNotice` broadcast!
    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "home-server-a" }))
        .await
        .expect("mesh.init A");
    let peer_a = PeerId::from(init_a["peer_id"].as_str().unwrap());
    let addrs_a: Vec<String> = serde_json::from_value(init_a["bound_addrs"].clone()).unwrap();

    let id_b = rpc_b.call("bus.id", json!({})).await.expect("bus.id B");
    let peer_b = PeerId::from(id_b["peer_id"].as_str().unwrap());

    let invite = rpc_a
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_b,
                "label": "home-server-b",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("mesh.invite B");
    let joined_b = rpc_b
        .call("mesh.join", json!({ "token": invite["token"] }))
        .await
        .expect("mesh.join B");
    let addrs_b: Vec<String> = serde_json::from_value(joined_b["bound_addrs"].clone()).unwrap();
    let cert_b: SignedNodeCert =
        serde_json::from_value(invite["token"]["issued_cert"].clone()).unwrap();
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
    assert!(!addrs_a.is_empty());

    // 2. Cross-node `project.create` with `--remote` + `MeshControlFrame::ProjectCatalogRequest`
    //    + `project.resolve_slug` auto-link & collision guard (`[D69]`)!
    let proj_a = rpc_a
        .call(
            "project.create",
            json!({
                "slug": "app",
                "title": "Mesh App",
                "repo_path": node_a.repo_dir.to_string_lossy(),
                "canonical_git_remote": "git@example.com:Org/App.git",
            }),
        )
        .await
        .expect("project.create on A");
    assert_eq!(
        proj_a["project"]["canonical_git_remote"],
        "example.com/org/app"
    );

    // Verify `handle_mesh_control_frame` responds to `ProjectCatalogRequest` with normalized remote.
    let catalog_req = serde_json::to_vec(&MeshControlFrame::ProjectCatalogRequest {
        request_id: "req-1".to_owned(),
    })
    .unwrap();
    let resp_frame = node_a
        .state()
        .handle_mesh_control_frame(&peer_b, &catalog_req)
        .await
        .expect("handle catalog request")
        .expect("response frame");
    let peer_projects: Vec<RemoteProjectSummary> = match resp_frame {
        MeshControlFrame::ProjectCatalogResponse {
            request_id,
            projects,
        } => {
            assert_eq!(request_id, "req-1");
            projects
        }
        other => panic!("unexpected frame: {other:?}"),
    };
    assert_eq!(peer_projects.len(), 1);
    assert_eq!(
        peer_projects[0].canonical_git_remote.as_deref(),
        Some("example.com/org/app")
    );

    // Auto-link across normalized HTTPS remote!
    let res_link = rpc_b
        .call(
            "project.resolve_slug",
            json!({
                "repo_path": node_b.repo_dir.to_string_lossy(),
                "git_remote": "https://example.com/org/app/",
                "peer_projects": peer_projects,
            }),
        )
        .await
        .expect("resolve auto-link");
    let parsed_link: ProjectSlugResolution =
        serde_json::from_value(res_link["resolution"].clone()).unwrap();
    assert_eq!(
        parsed_link,
        ProjectSlugResolution::AutoLinked {
            slug: "app".into(),
            matched_peers: vec![peer_a.clone()],
            canonical_remote: "example.com/org/app".to_owned(),
        }
    );

    // Collision guard for unrelated repo wanting slug `app`!
    let res_col = rpc_b
        .call(
            "project.resolve_slug",
            json!({
                "proposed_slug": "app",
                "repo_path": node_b.repo_dir.to_string_lossy(),
                "git_remote": "https://example.com/otherteam/app.git",
                "peer_projects": peer_projects,
            }),
        )
        .await
        .expect("resolve collision");
    let parsed_col: ProjectSlugResolution =
        serde_json::from_value(res_col["resolution"].clone()).unwrap();
    assert_eq!(
        parsed_col,
        ProjectSlugResolution::Collision {
            slug: "app".into(),
            conflicting_peers: vec![peer_a.clone()],
            suggested_slug: "app-otherteam".into(),
        }
    );

    // 3. `UserAgent` backup export/apply + signed `EpochFenceNotice` broadcast over live QUIC!
    let ua_init = rpc_a
        .call("user_agent.init", json!({ "server_id": peer_a }))
        .await
        .expect("user_agent.init on A");
    assert_eq!(ua_init["user_agent"]["epoch"], 1);

    let prompt_res = rpc_a
        .call(
            "user_agent.prompt",
            json!({ "prompt": "Report status", "expected_epoch": 1 }),
        )
        .await
        .expect("user_agent.prompt on active home A");
    assert_eq!(prompt_res["reply"], "Chief of Staff ready.");

    let export_ep1 = rpc_a
        .call("user_agent.backup.export", json!({}))
        .await
        .expect("export epoch-1 backup on A");
    let snap_ep1: UserAgentBackupSnapshot =
        serde_json::from_value(export_ep1["snapshot"].clone()).unwrap();
    assert_eq!(snap_ep1.epoch, 1);
    assert!(snap_ep1.entries.len() >= 3);

    // Apply epoch-1 backup on Node B.
    let apply_ep1 = rpc_b
        .call("user_agent.backup.apply", json!({ "snapshot": snap_ep1 }))
        .await
        .expect("apply epoch-1 backup on B");
    assert_eq!(apply_ep1["applied"], true);
    assert_eq!(apply_ep1["epoch"], 1);

    // Node B is a backup peer, NOT active home -> prompt and export MUST fail closed!
    assert!(
        rpc_b
            .call("user_agent.backup.export", json!({}))
            .await
            .is_err(),
        "backup peer B must refuse backup.export before migration"
    );
    assert!(
        rpc_b
            .call("user_agent.prompt", json!({ "prompt": "illegal write" }))
            .await
            .is_err(),
        "backup peer B must refuse writes before migration"
    );

    // Migrate UserAgent from A -> B (epoch 1 -> 2): signs EpochFenceNotice AND broadcasts over QUIC!
    clock.advance(500);
    let mig_res = rpc_a
        .call(
            "user_agent.migrate",
            json!({ "expected_epoch": 1, "server_id": peer_b }),
        )
        .await
        .expect("user_agent.migrate A -> B");
    assert_eq!(mig_res["user_agent"]["epoch"], 2);
    let fence_notice: EpochFenceNotice =
        serde_json::from_value(mig_res["fence_notice"].clone()).expect("signed fence_notice");
    assert_eq!(fence_notice.new_epoch, 2);
    assert_eq!(fence_notice.previous_epoch, 1);
    assert_eq!(fence_notice.new_home_peer, peer_b);
    let broadcast_peers: Vec<PeerId> =
        serde_json::from_value(mig_res["broadcast_peers"].clone()).unwrap();
    assert!(
        broadcast_peers.contains(&peer_b),
        "live QUIC broadcast should reach paired peer B"
    );

    // Receive the live QUIC `ALPN_MESH_CTRL` frame on Node B and handle it!
    let transport_b = node_b
        .state()
        .iroh_transport()
        .await
        .expect("live iroh transport on B");
    let (from_peer, alpn, raw_frame) = loop {
        let (from, alpn, payload) = transport_b
            .recv_frame()
            .await
            .expect("recv quic")
            .expect("frame");
        if alpn == ALPN_MESH_CTRL {
            let parsed: MeshControlFrame = serde_json::from_slice(&payload).unwrap();
            if matches!(parsed, MeshControlFrame::EpochFence { .. }) {
                break (from, alpn, payload);
            }
        }
    };
    assert_eq!(from_peer, peer_a);
    assert_eq!(alpn, ALPN_MESH_CTRL);

    node_b
        .state()
        .handle_mesh_control_frame(&from_peer, &raw_frame)
        .await
        .expect("apply received EpochFence frame on B");

    // Replaying the same fence via `user_agent.fence` RPC fails closed (equal epoch 2)!
    assert!(
        rpc_b
            .call("user_agent.fence", json!({ "notice": fence_notice }))
            .await
            .is_err(),
        "replayed equal-epoch fence must fail closed"
    );

    // Old home A is now FENCED: both `user_agent.prompt` and `user_agent.backup.export` fail closed!
    assert!(
        rpc_a
            .call("user_agent.prompt", json!({ "prompt": "split brain!" }))
            .await
            .is_err(),
        "fenced old home A must reject prompts"
    );
    assert!(
        rpc_a
            .call("user_agent.backup.export", json!({}))
            .await
            .is_err(),
        "fenced old home A must reject backup export"
    );

    // Stale epoch-1 backup from old home A is REJECTED fail-closed on new home B!
    assert!(
        rpc_b
            .call("user_agent.backup.apply", json!({ "snapshot": snap_ep1 }))
            .await
            .is_err(),
        "stale epoch-1 backup must fail closed on epoch-2 home B"
    );

    // New home B CAN now write (`user_agent.prompt`) and export a verified epoch-2 backup!
    let prompt_b = rpc_b
        .call(
            "user_agent.prompt",
            json!({ "prompt": "Continue on new home", "expected_epoch": 2 }),
        )
        .await
        .expect("prompt on new home B");
    assert_eq!(prompt_b["reply"], "Chief of Staff migrated.");

    let export_ep2 = rpc_b
        .call("user_agent.backup.export", json!({}))
        .await
        .expect("export epoch-2 backup on B");
    let snap_ep2: UserAgentBackupSnapshot =
        serde_json::from_value(export_ep2["snapshot"].clone()).unwrap();
    assert_eq!(snap_ep2.epoch, 2);
    assert_eq!(snap_ep2.home_peer, peer_b);
    assert!(snap_ep2.entries.len() > snap_ep1.entries.len());

    // Old home A accepts the verified epoch-2 backup snapshot as a read-only backup!
    let apply_ep2 = rpc_a
        .call("user_agent.backup.apply", json!({ "snapshot": snap_ep2 }))
        .await
        .expect("apply epoch-2 backup on A");
    assert_eq!(apply_ep2["applied"], true);
    assert_eq!(apply_ep2["epoch"], 2);

    drop(transport_b);
    drop(rpc_a);
    drop(rpc_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
}
