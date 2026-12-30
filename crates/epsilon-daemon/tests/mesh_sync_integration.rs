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
use epsilon_bus::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519KeyPairExt, RendezvousClient, RendezvousServer,
    SwarmKey,
};
use epsilon_core::{
    BusTransport, Clock, CoreResult, JoinCertAuthorizer, ModelClient, ModelEventStream,
    ModelRequest, ModelStreamEvent, ScopeSyncLog, ScopeSyncOpKind, issue_join_cert,
    sign_backup_snapshot, sign_epoch_fence,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, MeshControlFrame, RpcClient};
use epsilon_proto::{
    ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_SWARM_SYNC, BoardEntry, DaemonEvent, EpochFenceNotice,
    EventScope, JoinCertClaims, PeerId, PeerRole, ProjectSlugResolution, RemoteProjectSummary,
    ScopeId, SignedNodeCert, StreamScope, SwarmId, TokenUsage, UserAgentBackupSnapshot,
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

    // Deterministically await BOTH the pulled post AND `worker-b`'s automatic
    // `[daemon completion notice]` on B's EventHub (zero sleeps) before restarting Node B so
    // `sync_log.jsonl` and `board.jsonl` are guaranteed flushed before teardown.
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut saw_board_posted = false;
        let mut saw_completion_notice = false;
        while !(saw_board_posted && saw_completion_notice) {
            let env = sub_b.rx.recv().await.expect("event recv on B");
            if let DaemonEvent::BoardPosted { message } = env.event {
                if message.body == secret_body {
                    saw_board_posted = true;
                } else if message.body.contains("[daemon completion notice]") {
                    saw_completion_notice = true;
                }
            }
        }
    })
    .await
    .expect("DaemonEvent::BoardPosted must fire for pulled post and worker-b completion notice");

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
    // Under W1-3 unified ScopeSyncLog, both the synced op from Node A and the local
    // `[daemon completion notice]` are recorded on `sync.jsonl` (`sync_log_len == 2`).
    assert_eq!(status_b_restart["sync_log_len"], 2);
    assert_eq!(status_b_restart["last_poll_seq"], 1);
    assert_eq!(status_b_restart["canonical_board_count"], 2);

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
    // On Node B, seq 1 is the pulled post, seq 2 is worker-b's local `[daemon completion notice]`,
    // and seq 3 is `supervisor_body`.
    let received_msg = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let env = live_sub_b.rx.recv().await.expect("event recv on B");
            if let DaemonEvent::BoardPosted { message } = env.event
                && message.body == supervisor_body
            {
                return message;
            }
        }
    })
    .await
    .expect("supervisor synced post within timeout on B");
    assert_eq!(received_msg.seq, 3);

    // Both nodes agree on canonical board order across all synced ops, while Node B also retains
    // worker-b's local unsigned `[daemon completion notice]`.
    let tail_a: Vec<BoardEntry> = serde_json::from_value(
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
    let tail_b: Vec<BoardEntry> = serde_json::from_value(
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
    assert_eq!(tail_b.len(), 3);
    let local_notices_b: Vec<_> = tail_b
        .iter()
        .filter(|m| {
            m.origin_peer.as_ref().map(|p| p.as_str()) == Some("local")
                && m.body.contains("[daemon completion notice]")
        })
        .collect();
    assert_eq!(
        local_notices_b.len(),
        1,
        "expected exactly one local worker-b completion notice on Node B"
    );
    let keys_a: Vec<_> = tail_a.iter().map(|m| (&m.op_id, &m.body)).collect();
    let synced_keys_b: Vec<_> = tail_b
        .iter()
        .filter(|m| m.origin_peer.as_ref().map(|p| p.as_str()) != Some("local"))
        .map(|m| (&m.op_id, &m.body))
        .collect();
    assert_eq!(keys_a, synced_keys_b);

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

    let id_b = rpc_b
        .call("mesh.bus.id", json!({}))
        .await
        .expect("bus.id B");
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
            area_uuid: None,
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

#[tokio::test]
async fn must1_unenrolled_keypair_and_ephemeral_vm_rejected_for_fence_and_backup() {
    let clock = Arc::new(ManualClock::new(1_700_200_000_000));
    let owner = TestNode::start(Arc::clone(&clock), "owner-reply").await;
    let dev = TestNode::start(Arc::clone(&clock), "dev-reply").await;
    let vm = TestNode::start(Arc::clone(&clock), "vm-reply").await;

    let rpc_owner = owner.client().await;
    let rpc_dev = dev.client().await;
    let rpc_vm = vm.client().await;

    // 1. Initialize mesh: owner (OwnerDevice) -> dev (DevServer, can_enroll_ephemeral=true) -> vm (EphemeralVm).
    let init_owner = rpc_owner
        .call("mesh.init", json!({ "label": "owner-box" }))
        .await
        .expect("mesh.init owner");
    let peer_owner = PeerId::from(init_owner["peer_id"].as_str().unwrap());

    let peer_dev = PeerId::from(
        rpc_dev
            .call("mesh.bus.id", json!({}))
            .await
            .expect("id dev")["peer_id"]
            .as_str()
            .unwrap(),
    );
    let peer_vm = PeerId::from(
        rpc_vm.call("mesh.bus.id", json!({})).await.expect("id vm")["peer_id"]
            .as_str()
            .unwrap(),
    );

    let inv_dev = rpc_owner
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_dev,
                "label": "dev-box",
                "trust_tier": "dev_server",
                "can_enroll_ephemeral": true,
                "allowed_projects": ["mesh-app"],
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("invite dev");
    let joined_dev = rpc_dev
        .call("mesh.join", json!({ "token": inv_dev["token"] }))
        .await
        .expect("join dev");
    let cert_dev: SignedNodeCert =
        serde_json::from_value(inv_dev["token"]["issued_cert"].clone()).unwrap();
    let addrs_dev: Vec<String> = serde_json::from_value(joined_dev["bound_addrs"].clone()).unwrap();
    rpc_owner
        .call(
            "mesh.pair",
            json!({ "cert": cert_dev, "direct_addrs": addrs_dev }),
        )
        .await
        .expect("pair dev on owner");

    let inv_vm = rpc_dev
        .call(
            "mesh.invite",
            json!({
                "peer_id": peer_vm,
                "label": "ephemeral-worker",
                "trust_tier": "ephemeral_vm",
                "allowed_projects": ["mesh-app"],
                "ttl_ms": 600_000,
            }),
        )
        .await
        .expect("dev delegates ephemeral_vm");
    let joined_vm = rpc_vm
        .call("mesh.join", json!({ "token": inv_vm["token"] }))
        .await
        .expect("join vm");
    let cert_vm: SignedNodeCert =
        serde_json::from_value(inv_vm["token"]["issued_cert"].clone()).unwrap();
    let addrs_vm: Vec<String> = serde_json::from_value(joined_vm["bound_addrs"].clone()).unwrap();
    rpc_owner
        .call(
            "mesh.pair",
            json!({ "cert": cert_vm, "direct_addrs": addrs_vm }),
        )
        .await
        .expect("pair vm on owner");
    rpc_dev
        .call(
            "mesh.pair",
            json!({ "cert": cert_vm, "direct_addrs": addrs_vm }),
        )
        .await
        .expect("pair vm on dev");

    // 2. Owner initializes UserAgent and exports a valid epoch-1 snapshot.
    let ua_init = rpc_owner
        .call("user_agent.init", json!({ "server_id": peer_owner }))
        .await
        .expect("init user agent on owner");
    let session_id = ua_init["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let export_owner = rpc_owner
        .call("user_agent.backup.export", json!({}))
        .await
        .expect("export owner backup");
    let valid_snap: UserAgentBackupSnapshot =
        serde_json::from_value(export_owner["snapshot"].clone()).unwrap();

    // 3. Un-enrolled rogue keypair MUST fail closed attempting to bootstrap backup on uninitialized dev!
    let evil_kp = Ed25519KeyPair::generate();
    let evil_snap = sign_backup_snapshot(
        session_id.clone().into(),
        evil_kp.peer_id(),
        1,
        valid_snap.entries.clone(),
        clock.now_ms(),
        &evil_kp,
    )
    .expect("evil self-signs backup");
    assert!(
        rpc_dev
            .call("user_agent.backup.apply", json!({ "snapshot": evil_snap }))
            .await
            .is_err(),
        "un-enrolled keypair must fail closed on uninitialized backup peer"
    );

    // 4. Enrolled EphemeralVm MUST fail closed attempting to bootstrap backup on uninitialized dev!
    let vm_kp = Ed25519KeyPair::load_from_file(&vm.home_dir.join("bus.key")).expect("vm bus key");
    let vm_snap = sign_backup_snapshot(
        session_id.clone().into(),
        vm_kp.peer_id(),
        1,
        valid_snap.entries.clone(),
        clock.now_ms(),
        &vm_kp,
    )
    .expect("vm self-signs backup");
    assert!(
        rpc_dev
            .call("user_agent.backup.apply", json!({ "snapshot": vm_snap }))
            .await
            .is_err(),
        "enrolled ephemeral_vm must fail closed on user_agent.backup.apply"
    );

    // Now apply legitimate owner backup on dev so dev has epoch 1 pinned to owner.
    rpc_dev
        .call("user_agent.backup.apply", json!({ "snapshot": valid_snap }))
        .await
        .expect("legitimate owner backup accepted on dev");

    // 5. Un-enrolled rogue keypair MUST fail closed on `user_agent.fence` (u64::MAX hijack attempt)!
    let evil_fence = sign_epoch_fence(
        session_id.clone().into(),
        evil_kp.peer_id(),
        u64::MAX,
        1,
        clock.now_ms() + 10,
        &evil_kp,
    )
    .expect("evil signs fence");
    assert!(
        rpc_dev
            .call("user_agent.fence", json!({ "notice": evil_fence }))
            .await
            .is_err(),
        "un-enrolled keypair must fail closed on user_agent.fence"
    );
    let evil_ctrl_raw = serde_json::to_vec(&MeshControlFrame::EpochFence {
        notice: evil_fence.clone(),
    })
    .unwrap();
    assert!(
        dev.state()
            .handle_mesh_control_frame(&evil_kp.peer_id(), &evil_ctrl_raw)
            .await
            .is_err(),
        "un-enrolled sender must fail closed on ALPN_MESH_CTRL EpochFence"
    );

    // 6. Enrolled EphemeralVm MUST fail closed on `user_agent.fence` AND `ALPN_MESH_CTRL` EpochFence!
    let vm_fence = sign_epoch_fence(
        session_id.into(),
        vm_kp.peer_id(),
        2,
        1,
        clock.now_ms() + 20,
        &vm_kp,
    )
    .expect("vm signs fence");
    assert!(
        rpc_dev
            .call("user_agent.fence", json!({ "notice": vm_fence }))
            .await
            .is_err(),
        "enrolled ephemeral_vm must fail closed on user_agent.fence"
    );
    let vm_ctrl_raw =
        serde_json::to_vec(&MeshControlFrame::EpochFence { notice: vm_fence }).unwrap();
    assert!(
        dev.state()
            .handle_mesh_control_frame(&peer_vm, &vm_ctrl_raw)
            .await
            .is_err(),
        "enrolled ephemeral_vm must fail closed on ALPN_MESH_CTRL EpochFence"
    );

    // Dev's UserAgent remains safely pinned to owner at epoch 1.
    let st_dev = rpc_dev
        .call("user_agent.status", json!({}))
        .await
        .expect("status dev");
    assert_eq!(st_dev["user_agent"]["epoch"], 1);
    assert_eq!(
        st_dev["user_agent"]["placement"]["server_id"],
        peer_owner.as_str()
    );

    drop(rpc_owner);
    drop(rpc_dev);
    drop(rpc_vm);
    owner.shutdown().await;
    dev.shutdown().await;
    vm.shutdown().await;
}

#[tokio::test]
async fn must3_and_must4_revoked_peer_rejected_multi_swarm_demux_and_partial_batch_flushes_wakeups()
{
    let clock = Arc::new(ManualClock::new(1_700_300_000_000));
    let rendezvous = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let rdv_url = rendezvous.base_url();

    let node_a = TestNode::start(Arc::clone(&clock), "ack-a").await;
    let node_b = TestNode::start(Arc::clone(&clock), "ack-b").await;

    let rpc_a = node_a.client().await;
    let rpc_b = node_b.client().await;

    // 1. Pair node A (OwnerDevice) and node B (DevServer) in a Personal Mesh.
    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "owner-a" }))
        .await
        .expect("mesh.init A");
    let peer_a = PeerId::from(init_a["peer_id"].as_str().unwrap());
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
                "label": "dev-b",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("invite B");
    let joined_b = rpc_b
        .call("mesh.join", json!({ "token": invite_b["token"] }))
        .await
        .expect("join B");
    let cert_b: SignedNodeCert =
        serde_json::from_value(invite_b["token"]["issued_cert"].clone()).unwrap();
    let addrs_b: Vec<String> = serde_json::from_value(joined_b["bound_addrs"].clone()).unwrap();
    rpc_a
        .call(
            "mesh.pair",
            json!({ "cert": cert_b, "direct_addrs": addrs_b }),
        )
        .await
        .expect("pair B on A");

    let key_hex = "77".repeat(32);
    let swarm_a = "sw-demux-a";
    let swarm_b = "sw-demux-b";
    let swarm_partial = "sw-partial-batch";

    // 2. MUST #4(a): Multi-swarm + multi-ALPN inbound frame demux!
    //    Create `swarm_a` and `swarm_b` on both A & B, configure swarm certs on both transports,
    //    and send frames for swarm_a, swarm_b, ALPN_MESH_CTRL, and ALPN_FILE_TRANSFER to B BEFORE B
    //    calls `swarm.sync.pull(swarm_a)`.
    for sw in [swarm_a, swarm_b, swarm_partial] {
        rpc_a
            .call(
                "swarm.create",
                json!({
                    "title": sw,
                    "swarm_id": sw,
                    "base_repo_path": node_a.repo_dir.to_string_lossy(),
                }),
            )
            .await
            .expect("create swarm on A");
        rpc_b
            .call(
                "swarm.create",
                json!({
                    "title": sw,
                    "swarm_id": sw,
                    "base_repo_path": node_b.repo_dir.to_string_lossy(),
                }),
            )
            .await
            .expect("create swarm on B");
        rpc_b
            .call(
                "swarm.sync.configure",
                json!({
                    "swarm_id": sw,
                    "rendezvous_url": rdv_url,
                    "key_hex": key_hex,
                    "start_supervisor": false,
                }),
            )
            .await
            .expect("configure sync on B");
    }

    // Register swarm join certs + authorizers on live iroh transports for swarm_a and swarm_b.
    let ca_kp = Ed25519KeyPair::generate();
    let kp_a = Ed25519KeyPair::load_from_file(&node_a.home_dir.join("bus.key")).expect("kp A");
    let tx_a = node_a.state().iroh_transport().await.expect("tx A");
    let tx_b = node_b.state().iroh_transport().await.expect("tx B");
    for sw in [swarm_a, swarm_b] {
        let sw_id = SwarmId::from(sw);
        let cert_a_sw = issue_join_cert(
            JoinCertClaims {
                cert_id: format!("jc-a-{sw}"),
                swarm_id: sw_id.clone(),
                project: None,
                peer_id: peer_a.clone(),
                role: PeerRole::Owner,
                issued_at_ms: clock.now_ms() - 1000,
                expires_at_ms: clock.now_ms() + 3_600_000,
            },
            &ca_kp,
        )
        .expect("issue join cert");
        let cert_b_sw = issue_join_cert(
            JoinCertClaims {
                cert_id: format!("jc-b-{sw}"),
                swarm_id: sw_id.clone(),
                project: None,
                peer_id: peer_b.clone(),
                role: PeerRole::Worker,
                issued_at_ms: clock.now_ms() - 1000,
                expires_at_ms: clock.now_ms() + 3_600_000,
            },
            &ca_kp,
        )
        .expect("issue join cert B");
        tx_a.register_local_swarm_cert(sw_id.clone(), cert_a_sw)
            .expect("reg local swarm cert A");
        tx_b.register_local_swarm_cert(sw_id.clone(), cert_b_sw)
            .expect("reg local swarm cert B");
        tx_a.register_swarm_authorizer(JoinCertAuthorizer::new(
            ca_kp.public_key_hex(),
            sw_id.clone(),
            None,
        ))
        .expect("reg swarm authz A");
        tx_b.register_swarm_authorizer(JoinCertAuthorizer::new(
            ca_kp.public_key_hex(),
            sw_id,
            None,
        ))
        .expect("reg swarm authz B");
    }

    let env_sw_a = ScopeSyncLog::new(ScopeId::new(swarm_a).unwrap()).create_signed_envelope(
        "op-direct-a1",
        peer_a.clone(),
        clock.now_ms(),
        ScopeSyncOpKind::Message {
            from: "coordinator".to_owned(),
            mentions: vec![],
            body: "direct-frame-for-swarm-a".to_owned(),

            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &kp_a,
    );
    let env_sw_b = ScopeSyncLog::new(ScopeId::new(swarm_b).unwrap()).create_signed_envelope(
        "op-direct-b1",
        peer_a.clone(),
        clock.now_ms(),
        ScopeSyncOpKind::Message {
            from: "coordinator".to_owned(),
            mentions: vec![],
            body: "direct-frame-for-swarm-b".to_owned(),

            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &kp_a,
    );

    tx_a.send_scoped_frame(
        &peer_b,
        ALPN_SWARM_SYNC,
        StreamScope::Swarm {
            swarm_id: SwarmId::from(swarm_a),
            project: None,
        },
        &serde_json::to_vec(&env_sw_a).unwrap(),
    )
    .await
    .expect("send swarm_a frame");
    tx_a.send_scoped_frame(
        &peer_b,
        ALPN_SWARM_SYNC,
        StreamScope::Swarm {
            swarm_id: SwarmId::from(swarm_b),
            project: None,
        },
        &serde_json::to_vec(&env_sw_b).unwrap(),
    )
    .await
    .expect("send swarm_b frame");
    tx_a.send_scoped_frame(
        &peer_b,
        ALPN_MESH_CTRL,
        StreamScope::MeshControl,
        &serde_json::to_vec(&MeshControlFrame::ProjectCatalogResponse {
            request_id: "cat-99".to_owned(),
            projects: vec![],
        })
        .unwrap(),
    )
    .await
    .expect("send mesh_ctrl frame");
    tx_a.send_scoped_frame(
        &peer_b,
        ALPN_FILE_TRANSFER,
        StreamScope::Swarm {
            swarm_id: SwarmId::from(swarm_a),
            project: None,
        },
        b"xfer-payload-preserved",
    )
    .await
    .expect("send file-transfer frame");

    // Pull `swarm_a` on B — MUST apply `swarm_a`'s frame WITHOUT dropping `swarm_b`, `ALPN_MESH_CTRL`,
    // or `ALPN_FILE_TRANSFER`!
    let pull_sw_a = rpc_b
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_a }))
        .await
        .expect("pull swarm_a");
    assert_eq!(pull_sw_a["applied_count"], 1);
    assert_eq!(
        pull_sw_a["new_messages"][0]["body"],
        "direct-frame-for-swarm-a"
    );

    // Subsequent pull on `swarm_b` MUST still receive `swarm_b`'s buffered frame!
    let pull_sw_b = rpc_b
        .call("swarm.sync.pull", json!({ "swarm_id": swarm_b }))
        .await
        .expect("pull swarm_b");
    assert_eq!(pull_sw_b["applied_count"], 1);
    assert_eq!(
        pull_sw_b["new_messages"][0]["body"],
        "direct-frame-for-swarm-b"
    );

    // `ALPN_MESH_CTRL` and `ALPN_FILE_TRANSFER` frames MUST also be preserved in `InboundBusDemux`!
    let ctrl_frames = node_b.state().take_buffered_mesh_ctrl_frames().await;
    assert_eq!(ctrl_frames.len(), 1);
    assert_eq!(ctrl_frames[0].0, peer_a);
    let xfer_frames = node_b
        .state()
        .take_buffered_alpn_frames(ALPN_FILE_TRANSFER)
        .await;
    assert_eq!(xfer_frames.len(), 1);
    assert_eq!(xfer_frames[0].1, b"xfer-payload-preserved");

    // 3. MUST #4(b): Partial batch failure flushes committed wake-ups & `last_poll_seq`!
    rpc_b
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_partial,
                "name": "worker-b",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("add worker-b on sw-partial-batch");

    let rdv_client = RendezvousClient::new(&rdv_url).expect("rdv client");
    let swarm_key = SwarmKey::from_bytes([0x77u8; 32]);
    let partial_sw_id = SwarmId::from(swarm_partial);

    // Seq 1: valid signed envelope from active enrolled peer A mentioning `@worker-b`.
    let valid_env = ScopeSyncLog::new(ScopeId::new(partial_sw_id.as_str()).unwrap())
        .create_signed_envelope(
            "op-valid-1",
            peer_a.clone(),
            clock.now_ms(),
            ScopeSyncOpKind::Message {
                from: "coordinator".to_owned(),
                mentions: vec!["worker-b".to_owned()],
                body: "@worker-b valid before bad".to_owned(),

                thread_id: None,
                reply_to: None,
                delegated_by: None,
            },
            &kp_a,
        );
    let n1 = ChaCha20Poly1305Cipher::try_generate_nonce().unwrap();
    rdv_client
        .post_encrypted(
            &partial_sw_id,
            &peer_a,
            &swarm_key,
            &n1,
            &serde_json::to_vec(&valid_env).unwrap(),
            clock.now_ms(),
        )
        .await
        .expect("post valid seq 1");

    // Seq 2: tampered signature envelope (fails verification inside the same pull batch!).
    let mut bad_env = ScopeSyncLog::new(ScopeId::new(partial_sw_id.as_str()).unwrap())
        .create_signed_envelope(
            "op-bad-2",
            peer_a.clone(),
            clock.now_ms() + 1,
            ScopeSyncOpKind::Message {
                from: "coordinator".to_owned(),
                mentions: vec![],
                body: "tampered".to_owned(),

                thread_id: None,
                reply_to: None,
                delegated_by: None,
            },
            &kp_a,
        );
    bad_env.signature_hex = "00".repeat(64);
    let n2 = ChaCha20Poly1305Cipher::try_generate_nonce().unwrap();
    rdv_client
        .post_encrypted(
            &partial_sw_id,
            &peer_a,
            &swarm_key,
            &n2,
            &serde_json::to_vec(&bad_env).unwrap(),
            clock.now_ms() + 1,
        )
        .await
        .expect("post bad seq 2");

    let mut sub_partial = node_b
        .state()
        .subscribe_events(EventScope::Swarm(partial_sw_id.clone()), None);
    let mut sub_global = node_b.state().subscribe_events(EventScope::Global, None);

    // Pull MUST fail closed on seq 2, YET seq 1's board post, `last_poll_seq = 1`, event, AND
    // worker-b's wake-up MUST all have been flushed & delivered!
    assert!(
        rpc_b
            .call("swarm.sync.pull", json!({ "swarm_id": swarm_partial }))
            .await
            .is_err(),
        "batch containing tampered seq 2 must return error fail-closed"
    );

    let status_partial = rpc_b
        .call("swarm.sync.status", json!({ "swarm_id": swarm_partial }))
        .await
        .expect("status partial");
    assert_eq!(
        status_partial["last_poll_seq"], 1,
        "last_poll_seq must be durably saved at 1 for committed seq 1"
    );
    assert_eq!(status_partial["local_board_count"], 1);

    // Verify DaemonEvent::BoardPosted fired for seq 1.
    let mut saw_seq1_board = false;
    while let Ok(ev) = sub_partial.rx.try_recv() {
        if let DaemonEvent::BoardPosted { message } = ev.event
            && message.body == "@worker-b valid before bad"
        {
            saw_seq1_board = true;
            break;
        }
    }
    assert!(saw_seq1_board, "BoardPosted for committed seq 1 must flush");

    // Verify worker-b actually ran its woken turn (TurnCompleted emitted on EventHub, NOT stranded!).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = sub_global.rx.recv().await.expect("global event");
            if matches!(ev.event, DaemonEvent::TurnCompleted { .. }) {
                return;
            }
        }
    })
    .await
    .expect("worker-b must receive and complete its flushed wake-up turn");

    // 4. MUST #3: Revoke peer B via `mesh.revoke` on A -> B still holding `SwarmKey` pushes a
    //    signed envelope via rendezvous -> A's `swarm.sync.pull` MUST reject it fail-closed!
    rpc_a
        .call("mesh.revoke", json!({ "peer_id": peer_b }))
        .await
        .expect("revoke peer B on A");
    rpc_a
        .call(
            "swarm.sync.configure",
            json!({
                "swarm_id": swarm_a,
                "rendezvous_url": rdv_url,
                "key_hex": key_hex,
                "start_supervisor": false,
            }),
        )
        .await
        .expect("configure sync A");

    rpc_b
        .call(
            "board.post",
            json!({
                "swarm_id": swarm_a,
                "from": "coordinator",
                "body": "post from revoked mesh peer B",
            }),
        )
        .await
        .expect("revoked B posts offline");
    rpc_b
        .call("swarm.sync.push", json!({ "swarm_id": swarm_a }))
        .await
        .expect("revoked B pushes with shared SwarmKey");

    assert!(
        rpc_a
            .call("swarm.sync.pull", json!({ "swarm_id": swarm_a }))
            .await
            .is_err(),
        "Node A must reject rendezvous envelope authored by mesh.revoke'd peer B"
    );
    let tail_a = rpc_a
        .call("board.tail", json!({ "swarm_id": swarm_a }))
        .await
        .expect("tail A");
    let msgs_a = tail_a["messages"].as_array().unwrap();
    assert!(
        !msgs_a.iter().any(|m| {
            m["body"] == "post from revoked mesh peer B" || m["origin_peer"] == peer_b.as_str()
        }),
        "revoked peer B's message must NOT appear on Node A's board (got {msgs_a:?})"
    );

    drop(sub_partial);
    drop(sub_global);
    drop(tx_a);
    drop(tx_b);
    drop(rpc_a);
    drop(rpc_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
    rendezvous.shutdown().await;
}

#[tokio::test]
async fn background_iroh_supervisor_ingests_swarm_sync_and_budget_ctrl_without_manual_poll() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let node_a = TestNode::start_with_default_supervisor(Arc::clone(&clock), "node-a reply").await;
    let node_b =
        TestNode::start_with_default_supervisor(Arc::clone(&clock), "maker woke up cleanly").await;

    let rpc_a = node_a.client().await;
    let rpc_b = node_b.client().await;

    // 1. Initialize mesh on A, invite/join B, mutually pair.
    let init_a = rpc_a
        .call("mesh.init", json!({ "label": "node-a" }))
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
                "label": "node-b",
                "trust_tier": "dev_server",
                "can_enroll_ephemeral": false,
                "ttl_ms": 3_600_000,
            }),
        )
        .await
        .expect("invite B");
    let join_b = rpc_b
        .call("mesh.join", json!({ "token": invite_b["token"] }))
        .await
        .expect("join B");
    let addrs_b: Vec<String> = serde_json::from_value(join_b["bound_addrs"].clone()).unwrap();
    let cert_b: SignedNodeCert =
        serde_json::from_value(invite_b["token"]["issued_cert"].clone()).unwrap();

    rpc_a
        .call(
            "mesh.pair",
            json!({ "cert": cert_b, "direct_addrs": addrs_b }),
        )
        .await
        .expect("pair B on A");
    rpc_b
        .call(
            "mesh.pair",
            json!({ "cert": cert_a, "direct_addrs": addrs_a }),
        )
        .await
        .expect("pair A on B");

    // 2. Register project `epsilon` on both nodes (with a TokenBudget cap on A) and create
    //    matching swarm `sw-bg-sync` on both nodes + worker `maker` on B.
    rpc_a
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "title": "Epsilon",
                "repo_path": node_a.repo_dir.to_string_lossy(),
                "token_budget": { "max_total_tokens": 250000 },
            }),
        )
        .await
        .expect("project.create A");
    rpc_b
        .call(
            "project.create",
            json!({
                "slug": "epsilon",
                "title": "Epsilon",
                "repo_path": node_b.repo_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create B");

    let swarm_id = SwarmId::from("sw-bg-sync");
    rpc_a
        .call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": "Background Sync Swarm",
                "base_repo_path": node_a.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create A");
    rpc_b
        .call(
            "swarm.create",
            json!({
                "swarm_id": swarm_id,
                "title": "Background Sync Swarm",
                "base_repo_path": node_b.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await
        .expect("swarm.create B");
    let add_maker = rpc_b
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "maker",
                "workspace_mode": "inherit",
            }),
        )
        .await
        .expect("add maker on B");
    let maker_sid = add_maker["members"][0]["session_id"]
        .as_str()
        .expect("maker session_id")
        .to_owned();

    // 3. Subscribe to swarm events & maker session events on B BEFORE A sends over ALPN_SWARM_SYNC.
    let rpc_b_swarm_sub = node_b.client().await;
    let (_sub_swarm_ack, mut sub_swarm) = rpc_b_swarm_sub
        .subscribe(EventScope::Swarm(swarm_id.clone()), Some(0))
        .await
        .expect("subscribe swarm B");
    let rpc_b_maker_sub = node_b.client().await;
    let (_sub_maker_ack, mut sub_maker) = rpc_b_maker_sub
        .subscribe(EventScope::Session(maker_sid.clone().into()), Some(0))
        .await
        .expect("subscribe maker B");

    // Register swarm join certs + authorizers on both transports for `StreamScope::Swarm`.
    let swarm_ca = Ed25519KeyPair::generate();
    let tx_a = node_a.state().iroh_transport().await.expect("tx A");
    let tx_b = node_b.state().iroh_transport().await.expect("tx B");
    let jc_a = issue_join_cert(
        JoinCertClaims {
            cert_id: "jc-a-bg-sync".to_owned(),
            swarm_id: swarm_id.clone(),
            project: Some("epsilon".into()),
            peer_id: peer_a.clone(),
            role: PeerRole::Owner,
            issued_at_ms: clock.now_ms() - 1_000,
            expires_at_ms: clock.now_ms() + 3_600_000,
        },
        &swarm_ca,
    )
    .expect("issue jc A");
    let jc_b = issue_join_cert(
        JoinCertClaims {
            cert_id: "jc-b-bg-sync".to_owned(),
            swarm_id: swarm_id.clone(),
            project: Some("epsilon".into()),
            peer_id: peer_b.clone(),
            role: PeerRole::Worker,
            issued_at_ms: clock.now_ms() - 1_000,
            expires_at_ms: clock.now_ms() + 3_600_000,
        },
        &swarm_ca,
    )
    .expect("issue jc B");
    tx_a.register_local_swarm_cert(swarm_id.clone(), jc_a)
        .expect("reg jc A");
    tx_b.register_local_swarm_cert(swarm_id.clone(), jc_b)
        .expect("reg jc B");
    tx_a.register_swarm_authorizer(JoinCertAuthorizer::new(
        swarm_ca.public_key_hex(),
        swarm_id.clone(),
        Some("epsilon".into()),
    ))
    .expect("reg swarm authz A");
    tx_b.register_swarm_authorizer(JoinCertAuthorizer::new(
        swarm_ca.public_key_hex(),
        swarm_id.clone(),
        Some("epsilon".into()),
    ))
    .expect("reg swarm authz B");

    // Create a signed `SyncEnvelope` from Node A mentioning `@maker` and send directly over
    // `ALPN_SWARM_SYNC` — ZERO manual `swarm.sync.pull` calls on B!
    let key_a =
        Ed25519KeyPair::load_from_file(&node_a.home_dir.join("bus.key")).expect("load A bus key");
    let env = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap()).create_signed_envelope(
        "op-bg-sync-1",
        peer_a.clone(),
        clock.now_ms(),
        ScopeSyncOpKind::Message {
            from: "coordinator".to_owned(),
            mentions: vec!["maker".to_owned()],
            body: "hello @maker over background ALPN_SWARM_SYNC".to_owned(),

            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &key_a,
    );
    let env_wire = serde_json::to_vec(&env).expect("serialize SyncEnvelope");

    tx_a.send_scoped_frame(
        &peer_b,
        ALPN_SWARM_SYNC,
        StreamScope::Swarm {
            swarm_id: swarm_id.clone(),
            project: Some("epsilon".into()),
        },
        &env_wire,
    )
    .await
    .expect("send ALPN_SWARM_SYNC frame");

    // Event-driven proof: B automatically ingests the board post AND wakes `@maker`!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = sub_swarm.recv().await.expect("swarm event stream open");
            if let DaemonEvent::BoardPosted { message } = ev.event
                && message.body == "hello @maker over background ALPN_SWARM_SYNC"
            {
                break;
            }
        }
    })
    .await
    .expect("background supervisor must ingest ALPN_SWARM_SYNC board post in real time");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = sub_maker.recv().await.expect("maker event stream open");
            if matches!(ev.event, DaemonEvent::TurnCompleted { .. }) {
                break;
            }
        }
    })
    .await
    .expect("background supervisor must automatically wake @maker on synced board mention");
    drop(tx_b);

    // 4. Broadcast `BudgetSpendReport` over `ALPN_MESH_CTRL` from A -> B and verify B ingests it
    //    automatically with ZERO manual poll or `refresh_remote: true`!
    let delivered = node_a.state().broadcast_budget_spend_report().await;
    assert!(
        delivered.contains(&peer_b),
        "broadcast_budget_spend_report must deliver to peer B"
    );

    let remote_report = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let summary = rpc_b
                .call("mesh.budget.summary", json!({ "project": "epsilon" }))
                .await
                .expect("mesh.budget.summary B");
            if let Some(budgets) = summary["budgets"].as_array()
                && let Some(first) = budgets.first()
                && let Some(nodes) = first["per_node"].as_array()
                && let Some(found) = nodes.iter().find(|n| n["peer_id"] == json!(peer_a))
            {
                break found.clone();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("background supervisor must automatically ingest ALPN_MESH_CTRL BudgetSpendReport");
    assert_eq!(remote_report["local_cap_total_tokens"], json!(250000));

    drop(sub_swarm);
    drop(sub_maker);
    drop(rpc_b_swarm_sub);
    drop(rpc_b_maker_sub);
    drop(tx_a);
    drop(rpc_a);
    drop(rpc_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
}
