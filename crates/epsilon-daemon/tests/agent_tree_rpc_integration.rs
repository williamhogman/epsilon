//! Hermetic integration tests for ADR 0028 PR 2:
//! - Boot import & live sync into `DaemonState::agent_tree` (`<home>/scopes/tree.json`)
//! - `agent.list`, `agent.get`, `agent.tree` backed by `AgentTree` + `is_agent_visible_to`
//! - Real `--parent` spawning under solo sessions & CoS with lazy Board attachment, monotonic
//!   narrowing rejection, `Isolated` parent -> `Worktree` repo resolution, and private `MEMORY.md`
//! - Canonical `agent.send` (Root lazy cold-start, sync downward reply, `wait: false`,
//!   `mode: "steer"`, upward `..` & peer `@sibling` Board routes, `single_voice` rejection, and
//!   `Sealed` anti-oracle `NOT_FOUND`)
//! - Canonical `agent.digest` (`Sealed` omitted for agent callers, visible to human owner,
//!   bounded `MEMORY.md` summary extraction)
//! - Canonical `agent.{branches, switch_branch, compact, model, archive, migrate, kill}`
//!   including `PR-09` dirty-worktree guard.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{Clock, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, DaemonState, RpcClient, RpcClientError, error_codes,
};
use epsilon_proto::{AgentDisposition, ProjectKind, RpcRequest, ScopeId, SessionId, WorkspaceMode};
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

/// Zero-credential deterministic stub `ModelClient` returning a clean echo reply.
struct EchoStubModel;

#[async_trait::async_trait]
impl ModelClient for EchoStubModel {
    async fn stream_turn(&self, req: ModelRequest) -> epsilon_core::CoreResult<ModelEventStream> {
        let last_user = req
            .contents
            .iter()
            .rev()
            .find_map(|m| {
                m.parts.iter().find_map(|part| match part {
                    epsilon_core::ModelPart::Text { text, .. } => Some(text.clone()),
                    _ => None,
                })
            })
            .unwrap_or_else(|| "ok".to_owned());
        let reply = format!("echo:{last_user}");
        Ok(Box::pin(futures::stream::iter(vec![
            Ok(ModelStreamEvent::TextDelta {
                text: reply,
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            }),
        ])))
    }
}

fn init_git_repo(dir: &Path) {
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

struct TestNode {
    _tmp: TempDir,
    home_dir: PathBuf,
    workspace_dir: PathBuf,
    socket_path: PathBuf,
    state: Arc<DaemonState>,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl TestNode {
    async fn start(clock: Arc<ManualClock>) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let workspace_dir = tmp.path().join("repo");
        fs::create_dir_all(&workspace_dir).expect("create repo dir");
        init_git_repo(&workspace_dir);
        let socket_path = home_dir.join("daemon.sock");
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::new(EchoStubModel))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let state = server.state();
        let running = server.spawn();
        Self {
            _tmp: tmp,
            home_dir,
            workspace_dir,
            socket_path,
            state,
            running: Some(running),
        }
    }

    async fn restart(&mut self, clock: Arc<ManualClock>) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown before restart");
        }
        let cfg = DaemonConfig::for_home_dir(&self.home_dir)
            .with_clock(clock)
            .with_model(Arc::new(EchoStubModel))
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("rebind daemon");
        self.state = server.state();
        self.running = Some(server.spawn());
    }

    async fn client(&self) -> RpcClient {
        RpcClient::connect_unix(&self.socket_path)
            .await
            .expect("connect rpc")
    }

    async fn call_state(&self, method: &str, params: Value) -> Result<Value, (i32, String)> {
        let resp = self
            .state
            .handle_request(RpcRequest::new(1u64, method, params))
            .await;
        match (resp.result().cloned(), resp.error().cloned()) {
            (Some(val), None) => Ok(val),
            (None, Some(err)) => Err((err.code, err.message)),
            other => panic!("unexpected rpc response: {other:?}"),
        }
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
async fn boot_import_parent_spawn_lazy_board_and_monotonic_narrowing() {
    let clock = Arc::new(ManualClock::new(10_000));
    let mut node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    // Register a git project + an Area project.
    client
        .call(
            "project.create",
            json!({ "slug": "alpha", "title": "Alpha", "repo_path": ws }),
        )
        .await
        .expect("project.create alpha");

    let area_dir = node.home_dir.join("area-notes");
    fs::create_dir_all(&area_dir).expect("mkdir area");
    client
        .call(
            "project.create",
            json!({
                "slug": "notes",
                "title": "Notes",
                "kind": ProjectKind::Area,
                "repo_path": area_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("project.create area");

    // Create a Solo session (zero Board initially).
    let solo = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws,
                "title": "Lead Solo",
                "project": "alpha",
            }),
        )
        .await
        .expect("session.create solo");
    let solo_sid = solo["session_id"].as_str().expect("solo sid").to_owned();

    let before_get = client
        .call("agent.get", json!({ "target": solo_sid }))
        .await
        .expect("agent.get solo before spawn");
    assert!(
        before_get["node"]["board"].is_null(),
        "solo session starts without a board"
    );

    // Spawn a child directly under the Solo session via `--parent` (`parent`) with `has_memory: true`!
    clock.advance(100);
    let spawned = client
        .call(
            "agent.spawn",
            json!({
                "parent": solo_sid,
                "name": "worker-a",
                "has_memory": true,
                "privacy": "owner_private",
                "replication": "owner_devices_only",
                "brief": "Investigate parser edge cases.",
            }),
        )
        .await
        .expect("agent.spawn --parent under solo");
    let child_id = spawned["node"]["id"].as_str().expect("child_id").to_owned();
    let child_path = spawned["path"].as_str().expect("child path").to_owned();
    assert!(child_path.ends_with("/worker-a"), "path was {child_path}");

    // Lazy Board was atomically attached to BOTH parent and child!
    let board_scope_id = spawned["board_scope_id"]
        .as_str()
        .expect("board_scope_id")
        .to_owned();
    assert_eq!(
        spawned["parent_board"]["board_scope_id"].as_str(),
        Some(board_scope_id.as_str())
    );
    assert_eq!(
        spawned["node"]["board"]["board_scope_id"].as_str(),
        Some(board_scope_id.as_str())
    );
    assert!(
        node.home_dir.join("scopes").join(&board_scope_id).is_dir(),
        "scope board dir exists"
    );

    // Private MEMORY.md exists strictly outside git repos.
    let mem_path = node
        .home_dir
        .join("scopes")
        .join(&child_id)
        .join("memory/MEMORY.md");
    assert!(mem_path.is_file(), "MEMORY.md must be created outside repo");

    // Monotonic narrowing: child under `owner_private` / `owner_devices_only` CANNOT widen back to
    // `standard` or `mesh_wide`, nor switch projects!
    let widen_privacy = client
        .call(
            "agent.spawn",
            json!({
                "parent": child_path,
                "name": "bad-priv",
                "privacy": "standard",
            }),
        )
        .await
        .unwrap_err();
    assert_rpc_err_code(widen_privacy, error_codes::INVALID_STATE);

    let widen_repl = client
        .call(
            "agent.spawn",
            json!({
                "parent": child_path,
                "name": "bad-repl",
                "replication": "mesh_wide",
            }),
        )
        .await
        .unwrap_err();
    assert_rpc_err_code(widen_repl, error_codes::INVALID_STATE);

    let cross_proj = client
        .call(
            "agent.spawn",
            json!({
                "parent": child_path,
                "name": "bad-proj",
                "project": "notes",
            }),
        )
        .await
        .unwrap_err();
    assert_rpc_err_code(cross_proj, error_codes::INVALID_STATE);

    // Isolated parent + Worktree child fails closed for Area project.
    let area_solo = client
        .call(
            "session.create",
            json!({
                "workspace_path": area_dir.to_string_lossy(),
                "workspace_mode": "isolated",
                "project": "notes",
                "title": "Area Lead",
            }),
        )
        .await
        .expect("area solo");
    let area_sid = area_solo["session_id"].as_str().unwrap().to_owned();
    let area_wt_err = client
        .call(
            "agent.spawn",
            json!({
                "parent": area_sid,
                "name": "bad-wt",
                "workspace_mode": WorkspaceMode::Worktree,
            }),
        )
        .await
        .unwrap_err();
    assert_rpc_err_code(area_wt_err, epsilon_proto::RpcError::INVALID_PARAMS);

    // Verify tree.json persisted and survives daemon restart idempotently!
    assert!(node.home_dir.join("scopes/tree.json").is_file());
    node.restart(Arc::clone(&clock)).await;
    let client2 = node.client().await;
    let tree = client2
        .call("agent.tree", json!({}))
        .await
        .expect("agent.tree after restart");
    assert!(tree["total"].as_u64().unwrap_or(0) >= 3);
    let after_get = client2
        .call("agent.get", json!({ "target": child_path }))
        .await
        .expect("agent.get child after restart");
    assert_eq!(after_get["node"]["id"].as_str(), Some(child_id.as_str()));

    node.shutdown().await;
}

#[tokio::test]
async fn agent_send_routing_single_voice_and_sealed_anti_oracle() {
    let clock = Arc::new(ManualClock::new(20_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    // 1. Lazy cold-start of Root `/` via `agent.send` + default synchronous reply (`[D87]`)!
    let root_reply = client
        .call(
            "agent.send",
            json!({
                "target": "/",
                "prompt": "status check",
            }),
        )
        .await
        .expect("agent.send to / cold-starts Root CoS");
    assert_eq!(root_reply["route"].as_str(), Some("direct_downward"));
    assert_eq!(root_reply["status"].as_str(), Some("completed"));
    assert_eq!(root_reply["reply"].as_str(), Some("echo:status check"));
    let root_sid = SessionId::from(root_reply["session_id"].as_str().unwrap());

    // 2. `wait: false` queues asynchronously and `mode: "steer"` is accepted.
    let queued = client
        .call(
            "agent.send",
            json!({
                "target": "/",
                "prompt": "queued task",
                "wait": false,
                "mode": "steer",
            }),
        )
        .await
        .expect("agent.send wait=false steer");
    assert_eq!(queued["status"].as_str(), Some("queued"));

    // 3. Create two projects: `open-proj` (with Project CoS -> single_voice=true) and `secret-proj` (Sealed!).
    client
        .call(
            "project.create",
            json!({ "slug": "open-proj", "title": "Open", "repo_path": ws }),
        )
        .await
        .expect("open-proj");
    let open_cos = client
        .call(
            "cos.enable",
            json!({ "project": "open-proj", "boundary": "standard" }),
        )
        .await
        .expect("cos.enable open-proj");
    let open_cos_id = open_cos["cos"]["cos_id"].as_str().unwrap().to_owned();

    let secret_dir = node.home_dir.join("secret-repo");
    fs::create_dir_all(&secret_dir).expect("mkdir secret");
    init_git_repo(&secret_dir);
    client
        .call(
            "project.create",
            json!({
                "slug": "secret-proj",
                "title": "Secret",
                "repo_path": secret_dir.to_string_lossy(),
            }),
        )
        .await
        .expect("secret-proj");
    client
        .call(
            "cos.enable",
            json!({ "project": "secret-proj", "boundary": "sealed" }),
        )
        .await
        .expect("cos.enable secret-proj");

    // Spawn two sibling children (`worker-a`, `worker-b`) under `cos.open-proj`!
    let wa = client
        .call(
            "agent.spawn",
            json!({ "parent": open_cos_id, "name": "worker-a" }),
        )
        .await
        .expect("spawn worker-a");
    let wb = client
        .call(
            "agent.spawn",
            json!({ "parent": open_cos_id, "name": "worker-b" }),
        )
        .await
        .expect("spawn worker-b");
    let wa_id = ScopeId::new(wa["node"]["id"].as_str().unwrap()).unwrap();
    let wa_sid = SessionId::from(wa["node"]["session_id"].as_str().unwrap());
    let board_scope_id = wa["board_scope_id"].as_str().unwrap().to_owned();

    // Mint server caller tokens for Root CoS and worker-a to test agent-authored RPCs!
    let root_token = node
        .state
        .mint_caller_token(epsilon_daemon::state::CallerIdentity {
            session_id: root_sid.clone(),
            scope_id: ScopeId::from("user-agent"),
            swarm_id: None,
            member_name: Some("chief-of-staff".to_owned()),
            role_or_skill: "chief-of-staff".to_owned(),
        });
    let wa_token = node
        .state
        .mint_caller_token(epsilon_daemon::state::CallerIdentity {
            session_id: wa_sid.clone(),
            scope_id: wa_id.clone(),
            swarm_id: None,
            member_name: Some("worker-a".to_owned()),
            role_or_skill: "worker-a".to_owned(),
        });

    // 4. Upward `..` send from `worker-a` -> routes through shared lazy Board!
    let upward = node
        .call_state(
            "agent.send",
            json!({
                "caller_token": wa_token,
                "target": "..",
                "prompt": "PR ready for review",
            }),
        )
        .await
        .expect("upward send routes via board");
    assert_eq!(upward["route"].as_str(), Some("board"));
    assert_eq!(upward["status"].as_str(), Some("board_posted"));
    assert_eq!(
        upward["board_scope_id"].as_str(),
        Some(board_scope_id.as_str())
    );

    // 5. Lateral peer `@worker-b` send from `worker-a` -> routes through shared lazy Board!
    let peer = node
        .call_state(
            "agent.send",
            json!({
                "caller_token": wa_token,
                "target": "@worker-b",
                "prompt": "please check schema",
            }),
        )
        .await
        .expect("peer send routes via board");
    assert_eq!(peer["route"].as_str(), Some("board"));
    assert_eq!(peer["status"].as_str(), Some("board_posted"));
    assert_eq!(peer["handle"].as_str(), Some("worker-b"));

    // Verify durable scope ScopeSyncLog JSONL has both entries.
    let board_file = node
        .home_dir
        .join("scopes")
        .join(&board_scope_id)
        .join("sync.jsonl");
    let raw_board = fs::read_to_string(&board_file).expect("read scope sync.jsonl");
    assert_eq!(raw_board.lines().count(), 2);

    // 6. `single_voice` enforcement: Root CoS CANNOT directly send downward past `cos.open-proj` to `worker-a`!
    let sv_err = node
        .call_state(
            "agent.send",
            json!({
                "caller_token": root_token,
                "target": wa["path"].as_str().unwrap(),
                "prompt": "bypass single voice",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(sv_err.0, error_codes::INVALID_STATE);
    assert!(sv_err.1.contains("single_voice"), "got: {}", sv_err.1);

    // 7. `Sealed` anti-oracle NOT_FOUND: Root CoS gets uniform NOT_FOUND for `cos.secret-proj`!
    let sealed_err = node
        .call_state(
            "agent.send",
            json!({
                "caller_token": root_token,
                "target": "id:cos.secret-proj",
                "prompt": "probe sealed",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(sealed_err.0, error_codes::NOT_FOUND);
    assert!(
        !sealed_err.1.to_ascii_lowercase().contains("sealed"),
        "anti-oracle error must not leak sealed state: {}",
        sealed_err.1
    );

    // 8. `agent.digest`: Sealed subtree omitted for Root CoS, visible to LocalOwner!
    let secret_mem = node
        .home_dir
        .join("scopes/cos.secret-proj/memory/MEMORY.md");
    fs::create_dir_all(secret_mem.parent().unwrap()).expect("mkdir secret mem");
    fs::write(&secret_mem, "# Secret\nTop-secret acquisition note.\n").expect("write secret mem");

    let cos_digest = node
        .call_state("agent.digest", json!({ "caller_token": root_token }))
        .await
        .expect("agent.digest as Root CoS");
    let cos_node_ids: Vec<&str> = cos_digest["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["agent_id"].as_str())
        .collect();
    assert!(
        !cos_node_ids.contains(&"cos.secret-proj"),
        "Sealed node must be omitted for agent caller: {cos_node_ids:?}"
    );

    let owner_digest = client
        .call("agent.digest", json!({}))
        .await
        .expect("agent.digest as LocalOwner");
    let secret_entry = owner_digest["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["agent_id"].as_str() == Some("cos.secret-proj"))
        .expect("LocalOwner sees Sealed node in digest");
    assert!(
        secret_entry["memory_summary"]
            .as_str()
            .unwrap_or("")
            .contains("Top-secret acquisition note"),
        "expected bounded MEMORY.md summary for owner, got: {secret_entry}"
    );

    let _ = wb;
    node.shutdown().await;
}

#[tokio::test]
async fn agent_branches_switch_branch_compact_model_archive_migrate_and_dirty_kill_guard() {
    let clock = Arc::new(ManualClock::new(30_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    client
        .call(
            "project.create",
            json!({ "slug": "proj", "title": "Proj", "repo_path": ws }),
        )
        .await
        .expect("project.create");

    // Spawn a Solo parent + Worktree child.
    let solo = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws,
                "project": "proj",
                "title": "Root Lead",
            }),
        )
        .await
        .expect("solo");
    let solo_sid = solo["session_id"].as_str().unwrap().to_owned();

    let wt_child = client
        .call(
            "agent.spawn",
            json!({
                "parent": solo_sid,
                "name": "wt-worker",
                "workspace_mode": WorkspaceMode::Worktree,
            }),
        )
        .await
        .expect("spawn worktree child");
    let wt_path = wt_child["path"].as_str().unwrap().to_owned();
    let wt_dir = PathBuf::from(wt_child["node"]["workspace_path"].as_str().unwrap());

    // Run 2 turns so SessionTree has multiple entries for `agent.branches` + `agent.switch_branch` + `agent.compact`.
    let r1 = client
        .call(
            "agent.send",
            json!({ "target": wt_path, "prompt": "turn one" }),
        )
        .await
        .expect("turn 1");
    assert_eq!(r1["reply"].as_str(), Some("echo:turn one"));
    let first_end_id = r1["end_entry_id"]
        .as_str()
        .expect("first end_entry_id")
        .to_owned();

    let r2 = client
        .call(
            "agent.send",
            json!({ "target": wt_path, "prompt": "turn two" }),
        )
        .await
        .expect("turn 2");
    assert_eq!(r2["reply"].as_str(), Some("echo:turn two"));

    // 1. `agent.branches` exposes intra-session SessionTree cleanly.
    let branches = client
        .call("agent.branches", json!({ "target": wt_path }))
        .await
        .expect("agent.branches");
    assert_eq!(branches["path"].as_str(), Some(wt_path.as_str()));
    assert!(branches["entries"].as_array().unwrap().len() >= 4);

    // 2. `agent.switch_branch` moves active leaf back to `first_end_id`.
    let switched = client
        .call(
            "agent.switch_branch",
            json!({
                "target": wt_path,
                "target_id": first_end_id,
                "summary": "rewind to turn 1",
            }),
        )
        .await
        .expect("agent.switch_branch");
    assert_eq!(switched["path"].as_str(), Some(wt_path.as_str()));

    // 3. `agent.compact` compacts the session cleanly.
    let compacted = client
        .call(
            "agent.compact",
            json!({
                "target": wt_path,
                "summary": "compacted summary",
                "keep_recent": 1,
            }),
        )
        .await
        .expect("agent.compact");
    assert_eq!(compacted["path"].as_str(), Some(wt_path.as_str()));

    // 4. `agent.model` updates live session & AgentTree model.
    let updated_model = client
        .call(
            "agent.model",
            json!({
                "target": wt_path,
                "model": {
                    "model": "gemini-2.5-pro",
                },
            }),
        )
        .await
        .expect("agent.model");
    assert_eq!(
        updated_model["model"]["model"].as_str(),
        Some("gemini-2.5-pro")
    );

    // 5. `agent.migrate` bumps lease_epoch and pins node for owner.
    let migrated = client
        .call(
            "agent.migrate",
            json!({
                "target": wt_path,
                "target_node": "local",
                "expected_epoch": 0,
            }),
        )
        .await
        .expect("agent.migrate");
    assert_eq!(migrated["lease_epoch"].as_u64(), Some(1));

    // 6. `agent.archive` marks archived=true then unarchives.
    let arch = client
        .call("agent.archive", json!({ "target": wt_path }))
        .await
        .expect("agent.archive");
    assert_eq!(arch["archived"].as_bool(), Some(true));
    let unarch = client
        .call(
            "agent.archive",
            json!({ "target": wt_path, "archived": false }),
        )
        .await
        .expect("agent.archive false");
    assert_eq!(unarch["archived"].as_bool(), Some(false));

    // 7. PR-09 Dirty-Worktree Guard on `agent.kill`: dirty worktree MUST fail closed unless `force: true`!
    fs::write(wt_dir.join("uncommitted.txt"), "precious work\n").expect("dirty worktree");
    let dirty_err = client
        .call("agent.kill", json!({ "target": wt_path }))
        .await
        .unwrap_err();
    assert_rpc_err_code(dirty_err, error_codes::DIRTY_WORKSPACE);
    assert!(
        wt_dir.join("uncommitted.txt").is_file(),
        "dirty worktree file must remain intact after refused kill"
    );

    // With `force: true`, teardown succeeds and sets `AgentDisposition::Killed`.
    let forced = client
        .call("agent.kill", json!({ "target": wt_path, "force": true }))
        .await
        .expect("agent.kill force=true");
    assert_eq!(forced["force"].as_bool(), Some(true));
    let after_kill = client
        .call("agent.get", json!({ "target": wt_path }))
        .await
        .expect("agent.get after kill");
    let disp: AgentDisposition =
        serde_json::from_value(after_kill["node"]["disposition"].clone()).expect("disposition");
    assert!(matches!(disp, AgentDisposition::Killed { .. }));

    node.shutdown().await;
}

#[tokio::test]
async fn regression_must_fix_1_to_6_swarm_cos_fork_sealed_solo_and_non_cos_epoch() {
    let clock = Arc::new(ManualClock::new(40_000));
    let node = TestNode::start(Arc::clone(&clock)).await;
    let client = node.client().await;
    let ws = node.workspace_dir.to_string_lossy().into_owned();

    // 1. Setup open project + CoS (single_voice=true) + live swarm with a worktree worker.
    client
        .call(
            "project.create",
            json!({ "slug": "open", "title": "Open", "repo_path": ws }),
        )
        .await
        .expect("project open");
    client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .expect("user_agent.init");
    client
        .call(
            "cos.enable",
            json!({ "project": "open", "boundary": "standard", "server": "local" }),
        )
        .await
        .expect("cos.enable open");

    // MUST-FIX #1a: CoS `agent.migrate` delegates with `server_id` + `expected_epoch` cleanly!
    let migrated_root = client
        .call(
            "agent.migrate",
            json!({
                "target": "/",
                "target_node": "srv-next",
                "expected_epoch": 1,
            }),
        )
        .await
        .expect("agent.migrate root CoS");
    assert_eq!(migrated_root["lease_epoch"].as_u64(), Some(2));
    assert_eq!(migrated_root["pinned_node"].as_str(), Some("srv-next"));

    let migrated_pcos = client
        .call(
            "agent.migrate",
            json!({
                "target": "id:cos.open",
                "target_node": "srv-proj-2",
                "expected_epoch": 1,
            }),
        )
        .await
        .expect("agent.migrate project CoS");
    assert_eq!(migrated_pcos["lease_epoch"].as_u64(), Some(2));
    assert_eq!(migrated_pcos["pinned_node"].as_str(), Some("srv-proj-2"));

    // MUST-FIX #1b/c/d: Live swarm `agent.model`, `agent.archive`, and `agent.kill` (propagating dirty error!).
    let sw_create = client
        .call(
            "swarm.create",
            json!({
                "title": "Live Swarm",
                "base_repo_path": ws,
                "project": "open",
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = sw_create["roster"]["swarm_id"]
        .as_str()
        .expect("swarm_id")
        .to_owned();
    let sw_add = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": swarm_id,
                "name": "builder",
                "workspace_mode": "worktree",
                "brief": "build it",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add");
    let builder_ws = PathBuf::from(
        sw_add["members"][0]["workspace_path"]
            .as_str()
            .expect("builder ws"),
    );
    let builder_target = format!("id:{swarm_id}.builder");

    // `agent.model` on live swarm worker delegates to `swarm.model` with `"member"` cleanly.
    let sw_model = client
        .call(
            "agent.model",
            json!({
                "target": builder_target,
                "model": "gemini-2.5-pro",
            }),
        )
        .await
        .expect("agent.model on live swarm member");
    assert_eq!(sw_model["model"]["model"].as_str(), Some("gemini-2.5-pro"));

    // `agent.archive` on live swarm coordinator delegates to `swarm.archive` with `"unarchive": !archived`.
    let sw_coord_target = format!("id:{swarm_id}");
    let sw_arch = client
        .call("agent.archive", json!({ "target": sw_coord_target }))
        .await
        .expect("agent.archive live swarm");
    assert_eq!(sw_arch["archived"].as_bool(), Some(true));
    let sw_unarch = client
        .call(
            "agent.archive",
            json!({ "target": sw_coord_target, "archived": false }),
        )
        .await
        .expect("agent.archive unarchive live swarm");
    assert_eq!(sw_unarch["archived"].as_bool(), Some(false));

    // Dirty worktree on live swarm worker MUST refuse `agent.kill` (propagating dirty error!).
    fs::write(builder_ws.join("dirty.txt"), "keep me\n").expect("write dirty");
    let sw_kill_err = client
        .call("agent.kill", json!({ "target": builder_target }))
        .await
        .unwrap_err();
    assert_rpc_err_code(sw_kill_err, error_codes::DIRTY_WORKSPACE);
    let still_alive = client
        .call("agent.get", json!({ "target": builder_target }))
        .await
        .expect("get builder after refused kill");
    let disp_alive: AgentDisposition =
        serde_json::from_value(still_alive["node"]["disposition"].clone()).unwrap();
    assert!(
        !disp_alive.is_terminal(),
        "refused kill must NOT mark node Killed"
    );

    // Forced `agent.kill` succeeds and updates BOTH swarm roster and AgentTree!
    client
        .call(
            "agent.kill",
            json!({ "target": builder_target, "force": true }),
        )
        .await
        .expect("agent.kill force on live swarm worker");
    let after_sw_kill = client
        .call("agent.get", json!({ "target": builder_target }))
        .await
        .expect("get builder after forced kill");
    let disp_dead: AgentDisposition =
        serde_json::from_value(after_sw_kill["node"]["disposition"].clone()).unwrap();
    assert!(matches!(disp_dead, AgentDisposition::Killed { .. }));

    // 2. MUST-FIX #2: `WorkspaceMode::Fork` creates an isolated forked worktree + PR-09 dirty guard!
    let solo = client
        .call(
            "session.create",
            json!({ "workspace_path": ws, "project": "open", "title": "Fork Parent" }),
        )
        .await
        .expect("fork parent solo");
    let solo_sid = solo["session_id"].as_str().unwrap().to_owned();
    let forked = client
        .call(
            "agent.spawn",
            json!({
                "parent": solo_sid,
                "name": "fork-child",
                "workspace_mode": WorkspaceMode::Fork,
            }),
        )
        .await
        .expect("spawn fork child");
    let fork_path = forked["path"].as_str().unwrap().to_owned();
    let fork_ws = PathBuf::from(forked["node"]["workspace_path"].as_str().unwrap());
    assert_ne!(
        fs::canonicalize(&fork_ws).unwrap(),
        fs::canonicalize(&ws).unwrap(),
        "WorkspaceMode::Fork must create an isolated worktree distinct from parent"
    );

    // MUST-FIX #6: `agent.send` with `expected_epoch` on a non-CoS node succeeds on match, fails on stale!
    let epoch_ok = client
        .call(
            "agent.send",
            json!({
                "target": fork_path,
                "prompt": "epoch zero check",
                "expected_epoch": 0,
            }),
        )
        .await
        .expect("agent.send expected_epoch=0 on non-CoS node");
    assert_eq!(epoch_ok["reply"].as_str(), Some("echo:epoch zero check"));

    let epoch_stale = client
        .call(
            "agent.send",
            json!({
                "target": fork_path,
                "prompt": "stale epoch",
                "expected_epoch": 99,
            }),
        )
        .await
        .unwrap_err();
    assert_rpc_err_code(epoch_stale, error_codes::INVALID_STATE);

    // PR-09 dirty guard on Fork worktree (uncommitted file + unmerged commit).
    fs::write(fork_ws.join("fork-work.txt"), "uncommitted\n").expect("dirty fork");
    let fork_dirty_err = client
        .call("agent.kill", json!({ "target": fork_path }))
        .await
        .unwrap_err();
    assert_rpc_err_code(fork_dirty_err, error_codes::DIRTY_WORKSPACE);
    assert!(fork_ws.join("fork-work.txt").is_file());
    client
        .call("agent.kill", json!({ "target": fork_path, "force": true }))
        .await
        .expect("force kill fork child");

    // 3. MUST-FIX #3: Root CoS `single_voice` rejection on `agent.spawn --parent` AND `Sealed` parent rejection!
    let root_get = client
        .call("agent.get", json!({ "target": "/" }))
        .await
        .expect("get root");
    let root_sid = SessionId::from(root_get["node"]["session_id"].as_str().unwrap());
    let root_token = node
        .state
        .mint_caller_token(epsilon_daemon::state::CallerIdentity {
            session_id: root_sid,
            scope_id: ScopeId::from("user-agent"),
            swarm_id: None,
            member_name: Some("chief-of-staff".to_owned()),
            role_or_skill: "chief-of-staff".to_owned(),
        });
    let sv_spawn_err = node
        .call_state(
            "agent.spawn",
            json!({
                "caller_token": root_token,
                "parent": "/",
                "name": "bypass-open",
                "project": "open",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(sv_spawn_err.0, error_codes::INVALID_STATE);

    // Owner trying to spawn a `Sealed` child under Root `/` MUST fail closed (PR-08)!
    let sealed_under_root = client
        .call(
            "agent.spawn",
            json!({
                "parent": "/",
                "name": "bad-sealed-child",
                "privacy": "sealed",
                "replication": "owner_devices_only",
            }),
        )
        .await
        .unwrap_err();
    assert_rpc_err_code(sealed_under_root, error_codes::INVALID_STATE);

    // 4. MUST-FIX #5: Live `session.create` inside a `Sealed` project repo WITHOUT explicit `"project"`
    //    param MUST be attributed to the `Sealed` project and invisible (`NOT_FOUND`) to Root CoS!
    let sealed_repo = node.home_dir.join("sealed-live-repo");
    fs::create_dir_all(&sealed_repo).expect("mkdir sealed repo");
    init_git_repo(&sealed_repo);
    client
        .call(
            "project.create",
            json!({
                "slug": "vault",
                "title": "Vault",
                "repo_path": sealed_repo.to_string_lossy(),
            }),
        )
        .await
        .expect("project vault");
    client
        .call(
            "cos.enable",
            json!({ "project": "vault", "boundary": "sealed" }),
        )
        .await
        .expect("cos.enable vault sealed");

    // Create a solo session inside `sealed_repo` with NO `"project"` param!
    let vault_solo = client
        .call(
            "session.create",
            json!({
                "workspace_path": sealed_repo.to_string_lossy(),
                "title": "Vault Solo",
            }),
        )
        .await
        .expect("vault solo");
    let vault_sid = vault_solo["session_id"].as_str().unwrap().to_owned();

    // Owner sees it classified as Sealed + OwnerDevicesOnly.
    let owner_vault_get = client
        .call("agent.get", json!({ "target": vault_sid }))
        .await
        .expect("owner gets vault solo");
    assert_eq!(owner_vault_get["node"]["privacy"].as_str(), Some("sealed"));
    assert_eq!(
        owner_vault_get["node"]["replication"].as_str(),
        Some("owner_devices_only")
    );
    assert_eq!(owner_vault_get["node"]["project"].as_str(), Some("vault"));

    // Root CoS gets uniform anti-oracle NOT_FOUND for it (and it is omitted from agent.list & agent.digest)!
    let root_probe = node
        .call_state(
            "agent.get",
            json!({ "caller_token": root_token, "target": vault_sid }),
        )
        .await
        .unwrap_err();
    assert_eq!(root_probe.0, error_codes::NOT_FOUND);

    let root_list = node
        .call_state("agent.list", json!({ "caller_token": root_token }))
        .await
        .expect("root agent.list");
    let listed_sids: Vec<&str> = root_list["agents"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["session_id"].as_str())
        .collect();
    assert!(
        !listed_sids.contains(&vault_sid.as_str()),
        "Sealed solo session must never appear in Root CoS agent.list"
    );

    node.shutdown().await;
}
