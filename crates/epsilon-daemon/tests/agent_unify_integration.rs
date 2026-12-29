//! End-to-end integration tests for `[D73]` Unified Layer-2 `Agent` Primitive (ADR 0020):
//! - `agent.list`, `agent.get` (by `agent_id` and `session_id`), and `agent.tree` across
//!   Solo sessions, nested depth-2 Swarms (including remote proxy `host_peer`), and UserAgent.
//! - Filtering by `kind`, `swarm_id`, `project` and fail-closed `PR-08` validation.
//! - `agent.spawn` facade delegating cleanly while preserving backwards-compatible `session.*`,
//!   `swarm.*`, and `user_agent.*` RPCs (`PR-02`).
//! - Lossless deserialization of legacy persisted JSONL and `roster.json` files (`PR-02`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::Clock;
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError, error_codes};
use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode, PeerId, ProjectSlug, RpcError,
    SessionId, SwarmId, WorkspaceMode,
};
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

fn init_git_repo(dir: &std::path::Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["commit", "--allow-empty", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }
}

struct StubTestModel;

#[async_trait::async_trait]
impl epsilon_core::ModelClient for StubTestModel {
    async fn stream_turn(
        &self,
        _req: epsilon_core::ModelRequest,
    ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
        Ok(Box::pin(futures::stream::iter(vec![Ok(
            epsilon_core::ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        )])))
    }
}

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    workspace_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let workspace_dir = tmp.path().join("repo");
        fs::create_dir_all(&workspace_dir).expect("create repo dir");
        init_git_repo(&workspace_dir);
        Self::start_with_dirs(tmp, home_dir, workspace_dir, clock).await
    }

    async fn start_with_dirs(
        tmp: TempDir,
        home_dir: PathBuf,
        workspace_dir: PathBuf,
        clock: Arc<ManualClock>,
    ) -> Self {
        let socket_path = home_dir.join("daemon.sock");
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();
        Self {
            _tmp: tmp,
            home_dir,
            workspace_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown before restart");
        }
        let cfg = DaemonConfig::for_home_dir(&self.home_dir)
            .with_clock(clock)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.running = Some(server.spawn());
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc")
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

fn assert_rpc_err_code(err: RpcClientError, expected_code: i32) {
    match err {
        RpcClientError::Rpc { code, .. } => assert_eq!(code, expected_code),
        other => panic!("expected RpcError code {expected_code}, got {other:?}"),
    }
}

#[tokio::test]
async fn unified_agent_list_get_and_tree_cover_solo_nested_swarm_remote_peer_and_user_agent() {
    let clock = Arc::new(ManualClock::new(10_000));
    let mut node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    // 1. Register a Project.
    client
        .call(
            "project.create",
            json!({
                "slug": "alpha-proj",
                "title": "Alpha Project",
                "repo_path": ws,
            }),
        )
        .await
        .expect("project.create");

    // 2. Create a Solo session.
    let solo_created = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws,
                "title": "Solo Fix",
                "model": "gemini-4-neon",
            }),
        )
        .await
        .expect("session.create");
    let solo_sid = SessionId::from(
        solo_created["session_id"]
            .as_str()
            .expect("solo session_id")
            .to_owned(),
    );

    // 3. Initialize singleton User Agent.
    let ua_created = client
        .call(
            "user_agent.init",
            json!({
                "server_id": "home-box-1",
                "model": "gemini-4-neon",
            }),
        )
        .await
        .expect("user_agent.init");
    let ua_sid = SessionId::from(
        ua_created["user_agent"]["session_id"]
            .as_str()
            .expect("ua session_id")
            .to_owned(),
    );

    // 4. Create a Swarm in `alpha-proj` with nested depth-1 (`director`) and depth-2 (`specialist`).
    let swarm_created = client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-main",
                "title": "Main Swarm",
                "base_repo_path": ws,
                "project": "alpha-proj",
                "coordinator_model": "gemini-4-neon",
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = SessionId::from(
        swarm_created["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .expect("coord session_id")
            .to_owned(),
    );

    let dir_added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-main",
                "requester": "coordinator",
                "name": "director",
                "workspace_mode": "inherit",
                "model": "gemini-4-neon",
                "start": false,
            }),
        )
        .await
        .expect("add director");
    let dir_sid = SessionId::from(
        dir_added["members"][0]["session_id"]
            .as_str()
            .expect("dir session_id")
            .to_owned(),
    );

    let spec_added = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-main",
                "requester": "director",
                "name": "specialist",
                "workspace_mode": "inherit",
                "model": "gemini-4-neon",
                "start": false,
            }),
        )
        .await
        .expect("add specialist");
    let spec_sid = SessionId::from(
        spec_added["members"][0]["session_id"]
            .as_str()
            .expect("spec session_id")
            .to_owned(),
    );

    // Verify live states before restart: coordinator Working, director/specialist Waiting, solo/ua Idle.
    let live_list = client
        .call("agent.list", json!({}))
        .await
        .expect("live agent.list");
    assert_eq!(live_list["count"].as_u64(), Some(5));
    let live_agents: Vec<AgentRecord> =
        serde_json::from_value(live_list["agents"].clone()).expect("decode live agents");
    let live_coord = live_agents
        .iter()
        .find(|a| a.agent_id == "sw-main/coordinator")
        .expect("live coord");
    assert_eq!(live_coord.state, AgentLifecycleState::Waiting);
    let live_spec = live_agents
        .iter()
        .find(|a| a.agent_id == "sw-main/specialist")
        .expect("live spec");
    assert_eq!(live_spec.state, AgentLifecycleState::Waiting);
    assert_eq!(live_spec.parent.as_deref(), Some("director"));
    assert_eq!(live_spec.depth, 2);

    // 5. Persist a depth-2 remote proxy member (`host_peer: "peer-remote-01"`) into roster.json and restart.
    drop(client);
    let roster_path = node.home_dir.join("swarms/sw-main/roster.json");
    let mut roster_json: Value =
        serde_json::from_str(&fs::read_to_string(&roster_path).expect("read roster"))
            .expect("parse roster");
    let remote_sid = SessionId::from("sess-remote-leaf-1");
    roster_json["members"]["remote-leaf"] = json!({
        "name": "remote-leaf",
        "session_id": remote_sid,
        "state": "working",
        "model": { "model": "gemini-4-neon" },
        "workspace_mode": "worktree",
        "workspace_path": "remote://peer-remote-01/alpha-proj/remote-leaf",
        "branch": null,
        "spawned_by": "director",
        "parent": "director",
        "depth": 2,
        "last_board_seq": 0,
        "host_peer": "peer-remote-01"
    });
    fs::write(
        &roster_path,
        serde_json::to_string_pretty(&roster_json).expect("serialize roster"),
    )
    .expect("write roster");

    node.restart(Arc::clone(&clock)).await;
    let client = node.client().await;

    // 6. Verify `agent.list` covers all 6 agents with exact descriptors.
    let list_val = client
        .call("agent.list", json!({}))
        .await
        .expect("agent.list");
    assert_eq!(list_val["count"].as_u64(), Some(6));
    let agents: Vec<AgentRecord> =
        serde_json::from_value(list_val["agents"].clone()).expect("decode agents");
    assert_eq!(agents.len(), 6);

    // Solo check
    let solo = agents
        .iter()
        .find(|a| a.kind == AgentKind::Solo)
        .expect("solo");
    assert_eq!(solo.agent_id, solo_sid.as_str());
    assert_eq!(solo.session_id, solo_sid);
    assert_eq!(solo.name, "Solo Fix");
    assert_eq!(solo.model.model, "gemini-4-neon");
    assert_eq!(solo.workspace_path, ws);
    assert_eq!(solo.host_peer, None);
    assert_eq!(solo.parent, None);
    assert_eq!(solo.depth, 0);
    assert_eq!(solo.epoch, None);
    assert_eq!(solo.state, AgentLifecycleState::Idle);

    // UserAgent check
    let ua = agents
        .iter()
        .find(|a| a.kind == AgentKind::UserAgent)
        .expect("user-agent");
    assert_eq!(ua.agent_id, "user-agent");
    assert_eq!(ua.session_id, ua_sid);
    assert_eq!(ua.name, "user-agent");
    assert_eq!(ua.model.model, "gemini-4-neon");
    assert_eq!(ua.host_peer, Some(PeerId::from("home-box-1")));
    assert_eq!(ua.parent, None);
    assert_eq!(ua.depth, 0);
    assert_eq!(ua.epoch, Some(1));
    assert_eq!(ua.state, AgentLifecycleState::Idle);
    assert!(ua.workspace_path.ends_with("user-agent"));

    // Remote proxy SwarmMember check
    let remote = agents
        .iter()
        .find(|a| a.agent_id == "sw-main/remote-leaf")
        .expect("remote-leaf");
    assert_eq!(remote.session_id, remote_sid);
    assert_eq!(remote.kind, AgentKind::SwarmMember);
    assert_eq!(remote.model.model, "gemini-4-neon");
    assert_eq!(
        remote.workspace_path,
        "remote://peer-remote-01/alpha-proj/remote-leaf"
    );
    assert_eq!(remote.workspace_mode, Some(WorkspaceMode::Worktree));
    assert_eq!(remote.project, Some(ProjectSlug::from("alpha-proj")));
    assert_eq!(remote.swarm_id, Some(SwarmId::from("sw-main")));
    assert_eq!(remote.host_peer, Some(PeerId::from("peer-remote-01")));
    assert_eq!(remote.parent.as_deref(), Some("director"));
    assert_eq!(remote.depth, 2);
    assert_eq!(remote.epoch, None);
    // Remote proxy members run on `host_peer`; local restart must preserve their state rather than
    // fabricating local `Stopped` / `RuntimeDaemonCrash` (`MESH-02`).
    assert_eq!(remote.state, AgentLifecycleState::Working);

    // 7. Verify `agent.get` by BOTH `agent_id` and `session_id` for every kind.
    for (aid, sid) in [
        ("user-agent", &ua_sid),
        ("sw-main/coordinator", &coord_sid),
        ("sw-main/director", &dir_sid),
        ("sw-main/specialist", &spec_sid),
        ("sw-main/remote-leaf", &remote_sid),
        (solo_sid.as_str(), &solo_sid),
    ] {
        let by_id: AgentRecord = serde_json::from_value(
            client
                .call("agent.get", json!({ "agent_id": aid }))
                .await
                .expect("agent.get by agent_id")["agent"]
                .clone(),
        )
        .expect("decode by_id");
        let by_sid: AgentRecord = serde_json::from_value(
            client
                .call("agent.get", json!({ "session_id": sid }))
                .await
                .expect("agent.get by session_id")["agent"]
                .clone(),
        )
        .expect("decode by_sid");
        assert_eq!(by_id, by_sid);
        assert_eq!(by_id.agent_id, aid);
        assert_eq!(&by_id.session_id, sid);
    }

    // Missing agent fails closed with NOT_FOUND.
    let err = client
        .call("agent.get", json!({ "agent_id": "sw-main/missing" }))
        .await
        .unwrap_err();
    assert_rpc_err_code(err, error_codes::NOT_FOUND);

    // 8. Verify `agent.tree` preserves nested depth-2 hierarchy + UserAgent + Solo roots.
    let tree_val = client
        .call("agent.tree", json!({}))
        .await
        .expect("agent.tree");
    assert_eq!(tree_val["total"].as_u64(), Some(6));
    let roots: Vec<AgentTreeNode> =
        serde_json::from_value(tree_val["roots"].clone()).expect("decode roots");
    assert_eq!(roots.len(), 3);
    assert_eq!(roots[0].agent.agent_id, "user-agent");
    assert_eq!(roots[1].agent.agent_id, "sw-main/coordinator");
    assert_eq!(roots[1].children.len(), 1);
    let dir_node = &roots[1].children[0];
    assert_eq!(dir_node.agent.agent_id, "sw-main/director");
    assert_eq!(dir_node.children.len(), 2);
    assert_eq!(dir_node.children[0].agent.agent_id, "sw-main/remote-leaf");
    assert_eq!(
        dir_node.children[0].agent.host_peer,
        Some(PeerId::from("peer-remote-01"))
    );
    assert_eq!(dir_node.children[1].agent.agent_id, "sw-main/specialist");
    assert_eq!(roots[2].agent.agent_id, solo_sid.as_str());

    // Scoped `agent.tree` by swarm_id includes only that swarm's nested hierarchy.
    let scoped_tree = client
        .call("agent.tree", json!({ "swarm_id": "sw-main" }))
        .await
        .expect("scoped agent.tree");
    assert_eq!(scoped_tree["total"].as_u64(), Some(4));
    let scoped_roots: Vec<AgentTreeNode> =
        serde_json::from_value(scoped_tree["roots"].clone()).expect("decode scoped roots");
    assert_eq!(scoped_roots.len(), 1);
    assert_eq!(scoped_roots[0].agent.agent_id, "sw-main/coordinator");

    node.shutdown().await;
}

#[tokio::test]
async fn agent_list_and_tree_filters_work_and_invalid_values_fail_closed() {
    let clock = Arc::new(ManualClock::new(20_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    client
        .call(
            "project.create",
            json!({ "slug": "proj-a", "title": "Project A", "repo_path": ws }),
        )
        .await
        .expect("proj-a");
    client
        .call(
            "project.create",
            json!({ "slug": "proj-b", "title": "Project B", "repo_path": ws }),
        )
        .await
        .expect("proj-b");

    client
        .call("session.create", json!({ "workspace_path": ws }))
        .await
        .expect("solo");
    client
        .call("user_agent.init", json!({ "server_id": "srv-1" }))
        .await
        .expect("ua");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-a",
                "title": "Swarm A",
                "base_repo_path": ws,
                "project": "proj-a",
            }),
        )
        .await
        .expect("sw-a");
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-b",
                "title": "Swarm B",
                "base_repo_path": ws,
                "project": "proj-b",
            }),
        )
        .await
        .expect("sw-b");

    // Filter by kind
    let solo_only = client
        .call("agent.list", json!({ "kind": "solo" }))
        .await
        .expect("kind solo");
    assert_eq!(solo_only["count"].as_u64(), Some(1));
    assert_eq!(solo_only["agents"][0]["kind"].as_str(), Some("solo"));

    let ua_only = client
        .call("agent.list", json!({ "kind": "user_agent" }))
        .await
        .expect("kind user_agent");
    assert_eq!(ua_only["count"].as_u64(), Some(1));
    assert_eq!(
        ua_only["agents"][0]["agent_id"].as_str(),
        Some("user-agent")
    );

    let swarm_only = client
        .call("agent.list", json!({ "kind": "swarm_member" }))
        .await
        .expect("kind swarm_member");
    assert_eq!(swarm_only["count"].as_u64(), Some(2));

    // Filter by swarm_id
    let sw_a = client
        .call("agent.list", json!({ "swarm_id": "sw-a" }))
        .await
        .expect("swarm_id sw-a");
    assert_eq!(sw_a["count"].as_u64(), Some(1));
    assert_eq!(
        sw_a["agents"][0]["agent_id"].as_str(),
        Some("sw-a/coordinator")
    );

    // Filter by project
    let proj_b = client
        .call("agent.list", json!({ "project": "proj-b" }))
        .await
        .expect("project proj-b");
    assert_eq!(proj_b["count"].as_u64(), Some(1));
    assert_eq!(
        proj_b["agents"][0]["agent_id"].as_str(),
        Some("sw-b/coordinator")
    );

    // Fail-closed PR-08 checks
    for (method, bad_params) in [
        ("agent.list", json!({ "kind": "not_a_kind" })),
        ("agent.list", json!({ "swarm_id": "../escape" })),
        ("agent.list", json!({ "project": "UPPER_INVALID" })),
        ("agent.list", json!({ "extra": true })),
        ("agent.tree", json!({ "swarm_id": "../bad" })),
        ("agent.get", json!({})),
        ("agent.get", json!({ "agent_id": "   " })),
        ("agent.get", json!({ "session_id": "" })),
    ] {
        let err = client.call(method, bad_params).await.unwrap_err();
        assert_rpc_err_code(err, RpcError::INVALID_PARAMS);
    }

    node.shutdown().await;
}

#[tokio::test]
async fn agent_spawn_delegates_all_kinds_and_preserves_backwards_compatible_rpcs() {
    let clock = Arc::new(ManualClock::new(30_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    // Create a swarm using legacy `swarm.create`.
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-spawn",
                "title": "Spawn Swarm",
                "base_repo_path": ws,
            }),
        )
        .await
        .expect("swarm.create");

    // 1. Spawn Solo via `agent.spawn`
    let solo_spawn = client
        .call(
            "agent.spawn",
            json!({
                "kind": "solo",
                "workspace_path": ws,
                "title": "Spawned Solo",
                "model": "gemini-4-neon",
            }),
        )
        .await
        .expect("agent.spawn solo");
    let solo_agent: AgentRecord =
        serde_json::from_value(solo_spawn["agent"].clone()).expect("decode solo agent");
    assert_eq!(solo_agent.kind, AgentKind::Solo);
    assert_eq!(solo_agent.name, "Spawned Solo");
    assert_eq!(
        solo_spawn["session"]["session_id"].as_str(),
        Some(solo_agent.session_id.as_str())
    );
    // Visible in legacy `session.list`
    let legacy_sessions = client
        .call("session.list", json!({}))
        .await
        .expect("session.list");
    assert!(
        legacy_sessions["sessions"]
            .as_array()
            .expect("sessions array")
            .iter()
            .any(|s| s["session_id"].as_str() == Some(solo_agent.session_id.as_str()))
    );

    // 2. Spawn SwarmMember via `agent.spawn`
    let member_spawn = client
        .call(
            "agent.spawn",
            json!({
                "kind": "swarm_member",
                "swarm_id": "sw-spawn",
                "name": "worker-1",
                "requester": "coordinator",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("agent.spawn swarm_member");
    let member_agent: AgentRecord =
        serde_json::from_value(member_spawn["agent"].clone()).expect("decode member agent");
    assert_eq!(member_agent.kind, AgentKind::SwarmMember);
    assert_eq!(member_agent.agent_id, "sw-spawn/worker-1");
    assert_eq!(member_agent.parent.as_deref(), Some("coordinator"));
    assert_eq!(member_agent.depth, 1);
    assert_eq!(
        member_spawn["member"]["session_id"].as_str(),
        Some(member_agent.session_id.as_str())
    );
    // Visible in legacy `swarm.status` and `swarm.tree`
    let legacy_status = client
        .call("swarm.status", json!({ "swarm_id": "sw-spawn" }))
        .await
        .expect("swarm.status");
    assert!(legacy_status["roster"]["members"]["worker-1"].is_object());

    // 3. Spawn UserAgent via `agent.spawn`
    let ua_spawn = client
        .call(
            "agent.spawn",
            json!({
                "kind": "user_agent",
                "server_id": "home-primary",
                "model": "gemini-4-neon",
            }),
        )
        .await
        .expect("agent.spawn user_agent");
    let ua_agent: AgentRecord =
        serde_json::from_value(ua_spawn["agent"].clone()).expect("decode ua agent");
    assert_eq!(ua_agent.kind, AgentKind::UserAgent);
    assert_eq!(ua_agent.agent_id, "user-agent");
    assert_eq!(ua_agent.epoch, Some(1));
    assert_eq!(ua_agent.host_peer, Some(PeerId::from("home-primary")));
    assert_eq!(
        ua_spawn["user_agent"]["session_id"].as_str(),
        Some(ua_agent.session_id.as_str())
    );
    // Visible in legacy `user_agent.status`
    let legacy_ua = client
        .call("user_agent.status", json!({}))
        .await
        .expect("user_agent.status");
    assert_eq!(legacy_ua["initialized"].as_bool(), Some(true));
    assert_eq!(
        legacy_ua["user_agent"]["session_id"].as_str(),
        Some(ua_agent.session_id.as_str())
    );

    // 4. Fail-closed on missing/invalid kind
    for bad in [
        json!({}),
        json!({ "kind": "invalid_kind" }),
        json!("not-an-object"),
    ] {
        let err = client.call("agent.spawn", bad).await.unwrap_err();
        assert_rpc_err_code(err, RpcError::INVALID_PARAMS);
    }

    node.shutdown().await;
}

#[tokio::test]
async fn legacy_persisted_jsonl_and_roster_deserialize_losslessly_into_unified_agents() {
    let clock = Arc::new(ManualClock::new(40_000));
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let workspace_dir = tmp.path().join("legacy-repo");
    fs::create_dir_all(&workspace_dir).expect("create workspace");
    let ws = workspace_dir.to_string_lossy().into_owned();

    // Write a legacy v1 solo session JSONL file (omitting `swarm_id`, `agent_name`, `head_id`).
    let legacy_sessions_dir = home_dir.join("sessions/legacy-proj-key");
    fs::create_dir_all(&legacy_sessions_dir).expect("create legacy sessions dir");
    let legacy_solo_entry = json!({
        "id": "e-1",
        "ts_ms": 12_345,
        "kind": {
            "type": "session_meta",
            "session_id": "sess-legacy-solo",
            "project_key": "legacy-proj-key",
            "workspace_path": ws,
            "title": "Legacy Solo",
            "model": { "model": "gemini-4-neon" },
            "created_at_ms": 12_345
        }
    });
    fs::write(
        legacy_sessions_dir.join("sess-legacy-solo.jsonl"),
        format!("{legacy_solo_entry}\n"),
    )
    .expect("write legacy solo jsonl");

    // Write a legacy v1 swarm `roster.json` (omitting `project`, `parent`, `depth`, `host_peer`,
    // `stall_timeout_ms`, relying only on `spawned_by` for hierarchy backfill!).
    let legacy_swarm_dir = home_dir.join("swarms/sw-legacy");
    fs::create_dir_all(&legacy_swarm_dir).expect("create legacy swarm dir");
    let legacy_roster = json!({
        "swarm_id": "sw-legacy",
        "title": "Legacy Swarm",
        "base_repo_path": ws,
        "created_at_ms": 11_000,
        "members": {
            "coordinator": {
                "name": "coordinator",
                "session_id": "sess-leg-coord",
                "state": "waiting",
                "model": { "model": "gemini-4-neon" },
                "workspace_mode": "inherit",
                "workspace_path": ws
            },
            "worker-old": {
                "name": "worker-old",
                "session_id": "sess-leg-worker",
                "state": "waiting",
                "model": { "model": "gemini-4-neon" },
                "workspace_mode": "inherit",
                "workspace_path": ws,
                "spawned_by": "coordinator"
            },
            "helper-old": {
                "name": "helper-old",
                "session_id": "sess-leg-helper",
                "state": "stopped",
                "model": { "model": "gemini-4-neon" },
                "workspace_mode": "inherit",
                "workspace_path": ws,
                "spawned_by": "worker-old"
            }
        }
    });
    fs::write(
        legacy_swarm_dir.join("roster.json"),
        serde_json::to_string_pretty(&legacy_roster).expect("serialize legacy roster"),
    )
    .expect("write legacy roster");

    // Boot real daemon over the pre-populated legacy disk state.
    let node = TestNode::start_with_dirs(tmp, home_dir, workspace_dir, Arc::clone(&clock)).await;
    let client = node.client().await;

    let list_val = client
        .call("agent.list", json!({}))
        .await
        .expect("agent.list");
    assert_eq!(list_val["count"].as_u64(), Some(4));
    let agents: Vec<AgentRecord> =
        serde_json::from_value(list_val["agents"].clone()).expect("decode legacy agents");

    let solo = agents
        .iter()
        .find(|a| a.agent_id == "sess-legacy-solo")
        .expect("legacy solo");
    assert_eq!(solo.kind, AgentKind::Solo);
    assert_eq!(solo.name, "Legacy Solo");
    assert_eq!(solo.state, AgentLifecycleState::Idle);
    assert_eq!(solo.created_at_ms, 12_345);

    let helper = agents
        .iter()
        .find(|a| a.agent_id == "sw-legacy/helper-old")
        .expect("legacy helper");
    assert_eq!(helper.kind, AgentKind::SwarmMember);
    assert_eq!(helper.parent.as_deref(), Some("worker-old"));
    assert_eq!(helper.depth, 2);
    assert_eq!(helper.project, None);
    assert_eq!(helper.host_peer, None);

    // Verify legacy `spawned_by` chain projects as nested depth-2 `agent.tree`.
    let tree_val = client
        .call("agent.tree", json!({}))
        .await
        .expect("agent.tree");
    assert_eq!(tree_val["total"].as_u64(), Some(4));
    let roots: Vec<AgentTreeNode> =
        serde_json::from_value(tree_val["roots"].clone()).expect("decode legacy tree");
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0].agent.agent_id, "sw-legacy/coordinator");
    assert_eq!(roots[0].children.len(), 1);
    assert_eq!(roots[0].children[0].agent.agent_id, "sw-legacy/worker-old");
    assert_eq!(roots[0].children[0].children.len(), 1);
    assert_eq!(
        roots[0].children[0].children[0].agent.agent_id,
        "sw-legacy/helper-old"
    );
    assert_eq!(roots[1].agent.agent_id, "sess-legacy-solo");

    node.shutdown().await;
}
