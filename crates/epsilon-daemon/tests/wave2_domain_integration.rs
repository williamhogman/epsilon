//! Deterministic integration tests for Wave 2a Daemon RPCs (ADR 0014, `[D45]`, `[D56]`..`[D58]`, `[D62]`):
//! - `project.{create,list,get,update,delete}` + `swarm.create --project` + `swarm.list --project`
//! - Fail-closed project `TokenBudget` enforcement across turns (`[D62]`)
//! - `swarm.tree` + `swarm.kill --recursive` (atomic `PR-09` dirty-child refusal & background task cleanup)
//! - `user_agent.{init,status,migrate,prompt}` with monotonic `epoch` fencing & strict 2-tool core (`[D57]`)
//! - `StallCheck` silence when 0 non-coordinator workers exist + non-spam one-shot latch

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreError, CoreResult, DirtyStatus, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, RngSource, SalvageReport, SchedulerTrigger, WorkspaceBackend, WorkspaceFs,
    WorkspaceHandle,
};
use epsilon_daemon::{DaemonConfig, DaemonState, OsWorkspaceFs, error_codes};
use epsilon_proto::{
    CoreTool, MemberState, ProjectRecord, RpcError, RpcId, RpcOutcome, RpcRequest, SwarmTreeNode,
    TaskState, TokenUsage, ToolCall, UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Barrier, Notify};

type ScriptedTurn = Vec<CoreResult<ModelStreamEvent>>;

struct TestClock(AtomicU64);

impl TestClock {
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct TestRng(AtomicU64);

impl TestRng {
    fn new(seed: u64) -> Self {
        Self(AtomicU64::new(seed))
    }
}

impl RngSource for TestRng {
    fn next_u64(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

struct ScriptedModelClient {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    requests: Mutex<Vec<ModelRequest>>,
}

impl ScriptedModelClient {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);
        let events = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| text_turn("ok", 5, 5, 10));
        Ok(Box::pin(stream::iter(events)))
    }
}

fn text_turn(
    text: &str,
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            finish_reason: Some("STOP".to_owned()),
            usage: Some(TokenUsage {
                prompt_tokens,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens,
                total_tokens,
            }),
        }),
    ]
}

fn bash_call_turn(call_id: &str, command: &str, background: bool) -> ScriptedTurn {
    vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: call_id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({
                "command": command,
                "background": background,
            }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            finish_reason: Some("STOP".to_owned()),
            usage: Some(TokenUsage {
                prompt_tokens: 10,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 5,
                total_tokens: 15,
            }),
        }),
    ]
}

struct RecordingWorkspace {
    handles: Mutex<BTreeMap<String, WorkspaceHandle>>,
    dirty: Mutex<BTreeMap<String, DirtyStatus>>,
    removed: Mutex<Vec<String>>,
}

impl RecordingWorkspace {
    fn new() -> Self {
        Self {
            handles: Mutex::new(BTreeMap::new()),
            dirty: Mutex::new(BTreeMap::new()),
            removed: Mutex::new(Vec::new()),
        }
    }

    fn set_dirty(&self, name: &str, status: DirtyStatus) {
        self.dirty
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.to_owned(), status);
    }

    fn removed(&self) -> Vec<String> {
        self.removed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl WorkspaceBackend for RecordingWorkspace {
    fn name(&self) -> &'static str {
        "recording-fake"
    }

    async fn detect(&self, _path: &str) -> CoreResult<bool> {
        Ok(true)
    }

    async fn create(
        &self,
        base_repo: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        let handle = WorkspaceHandle {
            name: name.to_owned(),
            path: base_repo.to_owned(),
            branch: if mode == WorkspaceMode::Inherit {
                None
            } else {
                Some(format!("epsilon/{name}"))
            },
            mode,
            backend: self.name().to_owned(),
        };
        if mode != WorkspaceMode::Inherit {
            self.handles
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(name.to_owned(), handle.clone());
        }
        Ok(handle)
    }

    async fn fork(&self, source: &WorkspaceHandle, name: &str) -> CoreResult<WorkspaceHandle> {
        self.create(&source.path, name, WorkspaceMode::Fork).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        Ok(self
            .dirty
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&handle.name)
            .cloned()
            .unwrap_or_default())
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        let _ = handle;
        Ok(SalvageReport {
            patch_path: None,
            preserved_files: Vec::new(),
            notes: String::new(),
        })
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        if !force {
            let status = self.is_dirty(handle).await?;
            if status.has_uncommitted_work() {
                return Err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: "dirty".to_owned(),
                });
            }
        }
        self.handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&handle.name);
        self.removed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(handle.name.clone());
        Ok(())
    }
}

async fn rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Ok(result) => result,
        RpcOutcome::Err(error) => {
            panic!(
                "RPC '{method}' unexpectedly failed: {} ({})",
                error.message, error.code
            );
        }
    }
}

async fn rpc_err(state: &Arc<DaemonState>, method: &str, params: Value) -> RpcError {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Err(error) => error,
        RpcOutcome::Ok(result) => {
            panic!("RPC '{method}' unexpectedly succeeded: {result}");
        }
    }
}

#[tokio::test]
async fn project_rpc_crud_swarm_inheritance_and_filter() {
    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model)
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    // Create two projects.
    let created_a = rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "proj-a",
            "title": "Project A",
            "repo_path": "/repos/proj-a",
            "default_model": "gpt-6.3-astra",
            "max_total_tokens": 5000,
        }),
    )
    .await;
    let proj_a: ProjectRecord = serde_json::from_value(created_a["project"].clone()).unwrap();
    assert_eq!(proj_a.slug.as_str(), "proj-a");
    assert_eq!(
        proj_a.default_model.as_ref().unwrap().model,
        "gpt-6.3-astra"
    );
    assert_eq!(
        proj_a.token_budget.as_ref().unwrap().max_total_tokens,
        Some(5000)
    );

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "proj-b",
            "repo_path": "/repos/proj-b",
        }),
    )
    .await;

    // List returns deterministic order.
    let list_val = rpc_ok(&state, "project.list", json!({})).await;
    let listed: Vec<ProjectRecord> = serde_json::from_value(list_val["projects"].clone()).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].slug.as_str(), "proj-a");
    assert_eq!(listed[1].slug.as_str(), "proj-b");

    // Get + Update.
    let got = rpc_ok(&state, "project.get", json!({ "slug": "proj-b" })).await;
    assert_eq!(got["project"]["title"], "proj-b");

    let updated = rpc_ok(
        &state,
        "project.update",
        json!({ "slug": "proj-b", "title": "Project B Renamed" }),
    )
    .await;
    assert_eq!(updated["project"]["title"], "Project B Renamed");

    // swarm.create with missing project fails closed.
    let err = rpc_err(
        &state,
        "swarm.create",
        json!({
            "title": "Ghost Swarm",
            "base_repo_path": "/repos/ghost",
            "project": "no-such-project",
        }),
    )
    .await;
    assert_eq!(err.code, error_codes::NOT_FOUND);

    // swarm.create with proj-a inherits proj-a's default_model when coordinator_model is omitted!
    let sw_a = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-a",
            "title": "Swarm A",
            "base_repo_path": "/repos/proj-a",
            "project": "proj-a",
        }),
    )
    .await;
    assert_eq!(sw_a["roster"]["project"], "proj-a");
    assert_eq!(
        sw_a["roster"]["members"]["coordinator"]["model"]["model"],
        "gpt-6.3-astra"
    );

    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-b",
            "title": "Swarm B",
            "base_repo_path": "/repos/proj-b",
            "project": "proj-b",
        }),
    )
    .await;

    // swarm.list filtered by project returns ONLY matching swarms.
    let filtered = rpc_ok(&state, "swarm.list", json!({ "project": "proj-a" })).await;
    let swarms = filtered["swarms"].as_array().unwrap();
    assert_eq!(swarms.len(), 1);
    assert_eq!(swarms[0]["swarm_id"], "sw-a");

    // project.delete succeeds when referencing swarm has only an idle coordinator (`Waiting`) and 0 workers.
    rpc_ok(&state, "project.delete", json!({ "slug": "proj-b" })).await;
    let get_deleted = rpc_err(&state, "project.get", json!({ "slug": "proj-b" })).await;
    assert_eq!(get_deleted.code, error_codes::NOT_FOUND);
}

#[tokio::test]
async fn project_token_budget_enforced_fail_closed_across_turns() {
    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("Turn 1 reply", 40, 20, 60),
        text_turn("Turn 2 reply", 30, 20, 50),
        text_turn("Turn 3 must never run", 10, 10, 20),
    ]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model.clone())
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "budgeted",
            "repo_path": tmp.path().to_string_lossy(),
            "max_total_tokens": 100,
        }),
    )
    .await;

    let sw = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-budget",
            "title": "Budgeted Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
            "project": "budgeted",
        }),
    )
    .await;
    let coord_sid = sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Turn 1: spends 60 / 100 -> allowed.
    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Hello 1", "wait": true }),
    )
    .await;
    let p1 = rpc_ok(&state, "project.get", json!({ "slug": "budgeted" })).await;
    assert_eq!(p1["project"]["token_budget"]["spent_total_tokens"], 60);

    // Turn 2: spends 50 -> total 110 >= 100 -> persisted.
    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Hello 2", "wait": true }),
    )
    .await;
    let p2 = rpc_ok(&state, "project.get", json!({ "slug": "budgeted" })).await;
    assert_eq!(p2["project"]["token_budget"]["spent_total_tokens"], 110);

    // Turn 3: MUST fail closed without invoking ModelClient!
    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Hello 3", "wait": true }),
    )
    .await;
    assert_eq!(err.code, error_codes::INVALID_STATE);
    assert!(
        err.message.contains("total token budget exceeded"),
        "unexpected error message: {}",
        err.message
    );
    assert_eq!(
        model.requests().len(),
        2,
        "over-budget turn must not call ModelClient"
    );
}

#[tokio::test]
async fn swarm_tree_and_recursive_kill_enforces_atomic_pr09_and_kills_tasks() {
    let tmp = TempDir::new().unwrap();
    let ws = Arc::new(RecordingWorkspace::new());
    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_call_turn("call-bg-1", "sleep 60", true),
        text_turn("Background task started.", 10, 5, 15),
    ]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model)
        .with_workspace(ws.clone());
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-tree",
            "title": "Tree Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
        }),
    )
    .await;

    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-tree",
            "requester": "coordinator",
            "name": "worker-a",
            "workspace_mode": "worktree",
            "start": false,
        }),
    )
    .await;
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-tree",
            "requester": "coordinator",
            "name": "worker-b",
            "workspace_mode": "worktree",
            "start": false,
        }),
    )
    .await;
    let helper_resp = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-tree",
            "requester": "worker-a",
            "name": "helper-1",
            "workspace_mode": "worktree",
            "start": false,
        }),
    )
    .await;
    let helper_sid = helper_resp["members"][0]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Verify swarm.tree RPC hierarchy.
    let tree_val = rpc_ok(&state, "swarm.tree", json!({ "swarm_id": "sw-tree" })).await;
    let tree: SwarmTreeNode = serde_json::from_value(tree_val["tree"].clone()).unwrap();
    assert_eq!(tree.name, "coordinator");
    assert_eq!(tree.depth, 0);
    assert_eq!(tree.children.len(), 2);
    assert_eq!(tree.children[0].name, "worker-a");
    assert_eq!(tree.children[0].depth, 1);
    assert_eq!(tree.children[0].children.len(), 1);
    assert_eq!(tree.children[0].children[0].name, "helper-1");
    assert_eq!(tree.children[0].children[0].depth, 2);

    // Spawn a real running background task inside helper-1.
    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": helper_sid, "text": "Start background job", "wait": true }),
    )
    .await;
    let tasks_before = rpc_ok(&state, "task.list", json!({ "session_id": helper_sid })).await;
    let task_list = tasks_before["tasks"].as_array().unwrap();
    assert_eq!(task_list.len(), 1);
    assert_eq!(
        serde_json::from_value::<TaskState>(task_list[0]["state"].clone()).unwrap(),
        TaskState::Running
    );

    // Mark helper-1 dirty while its background task is STILL running:
    // F2-H3 / INV-W5 quiescence pre-gate MUST fail closed with `ERR_SUBTREE_ACTIVE` BEFORE any
    // mutation or task kill!
    ws.set_dirty(
        "helper-1",
        DirtyStatus {
            is_dirty: true,
            uncommitted_files: vec!["dirty.txt".to_owned()],
            unmerged_commits: 0,
        },
    );

    let active_err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-tree",
            "requester": "coordinator",
            "member": "worker-a",
            "recursive": true,
            "force": false,
        }),
    )
    .await;
    assert_eq!(active_err.code, error_codes::INVALID_STATE);
    assert!(
        active_err.message.contains("ERR_SUBTREE_ACTIVE"),
        "expected ERR_SUBTREE_ACTIVE while helper-1 has running task, got: {}",
        active_err.message
    );
    assert!(
        ws.removed().is_empty(),
        "active child must leave parent intact"
    );

    // Stop helper-1's background task so subtree is quiescent; dirty check MUST now fail closed
    // atomically with `DIRTY_WORKSPACE`, leaving parent intact!
    let bg_task_id = task_list[0]["id"].as_str().unwrap().to_owned();
    rpc_ok(
        &state,
        "task.kill",
        json!({ "task_id": bg_task_id, "caller_session_id": helper_sid }),
    )
    .await;

    let dirty_err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-tree",
            "requester": "coordinator",
            "member": "worker-a",
            "recursive": true,
            "force": false,
        }),
    )
    .await;
    assert_eq!(dirty_err.code, error_codes::DIRTY_WORKSPACE);
    assert!(
        ws.removed().is_empty(),
        "dirty child must leave parent intact"
    );

    // Clean helper-1 and perform recursive kill -> removes worktrees in post-order!
    ws.set_dirty("helper-1", DirtyStatus::default());
    let kill_val = rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-tree",
            "requester": "coordinator",
            "member": "worker-a",
            "recursive": true,
            "force": false,
        }),
    )
    .await;
    let killed = kill_val["killed_members"].as_array().unwrap();
    assert_eq!(killed.len(), 2);
    assert_eq!(killed[0]["name"], "helper-1");
    assert_eq!(killed[1]["name"], "worker-a");
    assert_eq!(ws.removed(), vec!["helper-1", "worker-a"]);

    let tasks_after = rpc_ok(&state, "task.list", json!({ "session_id": helper_sid })).await;
    let task_after = &tasks_after["tasks"].as_array().unwrap()[0];
    assert_ne!(
        serde_json::from_value::<TaskState>(task_after["state"].clone()).unwrap(),
        TaskState::Running
    );

    // Verify worker-b is still alive and helper-1 / worker-a are Killed.
    let status = rpc_ok(&state, "swarm.status", json!({ "swarm_id": "sw-tree" })).await;
    assert_eq!(status["roster"]["members"]["helper-1"]["state"], "killed");
    assert_eq!(status["roster"]["members"]["worker-a"]["state"], "killed");
    assert_ne!(status["roster"]["members"]["worker-b"]["state"], "killed");
}

#[tokio::test]
async fn user_agent_rpc_init_migrate_epoch_fencing_and_strict_two_tool_prompt() {
    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("Epoch 1 chief-of-staff answer.", 20, 10, 30),
        text_turn("Epoch 2 migrated answer.", 20, 10, 30),
    ]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model.clone())
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    // Uninitialized status & fail-closed prompt.
    let st0 = rpc_ok(&state, "user_agent.status", json!({})).await;
    assert_eq!(st0["initialized"], false);
    assert!(st0["user_agent"].is_null());

    let pre_err = rpc_err(&state, "user_agent.prompt", json!({ "prompt": "Hello?" })).await;
    assert_eq!(pre_err.code, error_codes::NOT_FOUND);

    // Initialize pinned on srv-a.
    let init_val = rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
    )
    .await;
    let rec1: UserAgentRecord = serde_json::from_value(init_val["user_agent"].clone()).unwrap();
    assert_eq!(rec1.epoch, 1);
    assert_eq!(
        rec1.placement,
        UserAgentPlacement::Pinned {
            server_id: "srv-a".to_owned()
        }
    );

    // Prompt at epoch 1 succeeds with strict 2-tool core ([D57]).
    let resp1 = rpc_ok(
        &state,
        "user_agent.prompt",
        json!({
            "prompt": "List all projects.",
            "expected_epoch": 1,
            "wait": true,
        }),
    )
    .await;
    assert_eq!(resp1["epoch"], 1);
    assert_eq!(resp1["reply"], "Epoch 1 chief-of-staff answer.");

    // Verify ModelRequest used ONLY bash + view_image and chief-of-staff prompt.
    let reqs = model.requests();
    assert_eq!(reqs.len(), 1);
    let tool_names: Vec<&str> = reqs[0].tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(tool_names, vec!["bash", "view_image"]);
    let sys1 = reqs[0].system_instruction.as_deref().unwrap_or("");
    assert!(sys1.contains("srv-a"));
    assert!(sys1.contains("epoch 1"));
    assert!(sys1.contains("epsilon"));

    // Migration with wrong epoch fails closed.
    let bad_mig = rpc_err(
        &state,
        "user_agent.migrate",
        json!({ "expected_epoch": 99, "server_id": "srv-b" }),
    )
    .await;
    assert_eq!(bad_mig.code, error_codes::INVALID_STATE);

    // Migration with epoch 1 -> epoch 2 succeeds.
    let mig_val = rpc_ok(
        &state,
        "user_agent.migrate",
        json!({ "expected_epoch": 1, "server_id": "srv-b" }),
    )
    .await;
    let rec2: UserAgentRecord = serde_json::from_value(mig_val["user_agent"].clone()).unwrap();
    assert_eq!(rec2.epoch, 2);
    assert_eq!(
        rec2.placement,
        UserAgentPlacement::Pinned {
            server_id: "srv-b".to_owned()
        }
    );

    // Stale epoch 1 prompt fails closed!
    let stale_prompt = rpc_err(
        &state,
        "user_agent.prompt",
        json!({ "prompt": "Stale", "expected_epoch": 1 }),
    )
    .await;
    assert_eq!(stale_prompt.code, error_codes::INVALID_STATE);

    // Epoch 2 prompt succeeds with refreshed system prompt mentioning srv-b and epoch 2!
    let resp2 = rpc_ok(
        &state,
        "user_agent.prompt",
        json!({ "prompt": "Verify home", "expected_epoch": 2, "wait": true }),
    )
    .await;
    assert_eq!(resp2["epoch"], 2);
    assert_eq!(resp2["reply"], "Epoch 2 migrated answer.");
    let reqs2 = model.requests();
    assert_eq!(reqs2.len(), 2);
    let sys2 = reqs2[1].system_instruction.as_deref().unwrap_or("");
    assert!(sys2.contains("srv-b"));
    assert!(sys2.contains("epoch 2"));
}

#[tokio::test]
async fn stall_check_silent_without_workers_and_does_not_spam_overnight() {
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(TestClock::new(1_000_000));
    let rng = Arc::new(TestRng::new(0x5EED_2B01));
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn("Coordinator ready", 10, 5, 15),
        text_turn("StallCheck reviewed; staying idle.", 10, 5, 15),
        text_turn("Handled new board post.", 10, 5, 15),
        text_turn("Second legitimate StallCheck.", 10, 5, 15),
    ]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_clock(clock.clone())
        .with_rng(rng)
        .with_model(model)
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let sw = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-stall",
            "title": "Stall Guard Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
            "stall_timeout_ms": 300_000,
        }),
    )
    .await;
    let coord_sid = sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Deterministically wait for coordinator turn completion, `MemberState::Waiting`, AND
    // `daemon.info()["active_turns"] == 0` (which reads `active_drivers_count()`, strictly
    // ordered AFTER `sync_swarm_stall_status` completes and `driver_guard` drops).
    async fn wait_for_coordinator_settled(
        state: &Arc<DaemonState>,
        swarm_id: &str,
        coord_sid: &str,
        expected_assistant_turns: usize,
    ) {
        let mut sub = state.subscribe_events(epsilon_proto::EventScope::Global, None);
        // Durable `OsWorkspaceFs` writes (`sync_data` + parent-dir `fsync`) can serialize under
        // parallel nextest I/O contention; wait event-driven with a bounded 30s deadline.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let opened = rpc_ok(state, "session.open", json!({ "session_id": coord_sid })).await;
            let last_turns = opened["active_branch"]
                .as_array()
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|e| e["kind"]["type"] == "assistant_turn")
                        .count()
                })
                .unwrap_or(0);
            let st = rpc_ok(state, "swarm.status", json!({ "swarm_id": swarm_id })).await;
            let last_state = st["roster"]["members"]["coordinator"]["state"].clone();
            let info = rpc_ok(state, "daemon.info", json!({})).await;
            let last_active_turns = info["active_turns"].as_u64();

            if last_turns == expected_assistant_turns
                && last_state == "waiting"
                && last_active_turns == Some(0)
            {
                assert_eq!(
                    serde_json::from_value::<MemberState>(last_state).unwrap(),
                    MemberState::Waiting
                );
                return;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                panic!(
                    "coordinator did not settle: assistant_turns={last_turns} (expected {expected_assistant_turns}), member_state={last_state}, active_turns={last_active_turns:?}"
                );
            }
            let step = (deadline - now).min(Duration::from_millis(25));
            let _ = tokio::time::timeout(step, sub.rx.recv()).await;
        }
    }

    // Run one coordinator turn so coordinator transitions Working -> Waiting with 0 workers.
    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Finish up", "wait": true }),
    )
    .await;
    wait_for_coordinator_settled(&state, "sw-stall", &coord_sid, 1).await;

    // 0 non-coordinator workers => ZERO StallChecks over 12 x 5min!
    for _ in 0..12 {
        clock.advance(300_000);
        let fired = state.tick_scheduler().await;
        assert!(
            fired.is_empty(),
            "0 non-coordinator workers must produce ZERO StallChecks, got: {fired:?}"
        );
    }

    // Add one non-coordinator worker in Waiting state (start=false, empty brief).
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-stall",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;

    // Now 1 active worker is Waiting + coordinator is Waiting => fires ONCE after 300_000ms.
    clock.advance(300_000);
    let fired1 = state.tick_scheduler().await;
    assert_eq!(fired1.len(), 1);
    assert!(matches!(
        fired1[0],
        SchedulerTrigger::SwarmStallCheck { .. }
    ));

    // Wait for coordinator to finish its StallCheck turn, return to Waiting, and drop its driver.
    wait_for_coordinator_settled(&state, "sw-stall", &coord_sid, 2).await;

    // Overnight: advancing 10 more 5-minute intervals MUST NOT spam StallCheck again!
    for _ in 0..10 {
        clock.advance(300_000);
        let fired_again = state.tick_scheduler().await;
        assert!(
            fired_again.is_empty(),
            "StallCheck must NOT re-arm endlessly without new board/worker activity, got: {fired_again:?}"
        );
    }

    // Genuine new board activity mentioning @coordinator resets the latch!
    rpc_ok(
        &state,
        "board.post",
        json!({
            "swarm_id": "sw-stall",
            "from": "user",
            "body": "@coordinator please check worker-1",
        }),
    )
    .await;
    wait_for_coordinator_settled(&state, "sw-stall", &coord_sid, 3).await;

    // After genuine board activity and settling back to Waiting, a new stall fires once again.
    clock.advance(300_000);
    let fired2 = state.tick_scheduler().await;
    assert_eq!(fired2.len(), 1);
    assert!(matches!(
        fired2[0],
        SchedulerTrigger::SwarmStallCheck { .. }
    ));
    wait_for_coordinator_settled(&state, "sw-stall", &coord_sid, 4).await;
}

struct GatedModelClient {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    requests: Mutex<Vec<ModelRequest>>,
    gate_first_turn: AtomicBool,
    first_turn_started: Arc<Notify>,
    release_first_turn: Arc<Notify>,
}

impl GatedModelClient {
    fn new(
        turns: Vec<ScriptedTurn>,
        first_turn_started: Arc<Notify>,
        release_first_turn: Arc<Notify>,
    ) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
            requests: Mutex::new(Vec::new()),
            gate_first_turn: AtomicBool::new(true),
            first_turn_started,
            release_first_turn,
        }
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl ModelClient for GatedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req);
        if self.gate_first_turn.swap(false, Ordering::SeqCst) {
            self.first_turn_started.notify_one();
            self.release_first_turn.notified().await;
        }
        let events = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| text_turn("ok", 5, 5, 10));
        Ok(Box::pin(stream::iter(events)))
    }
}

struct MigrationGateFs {
    inner: OsWorkspaceFs,
    armed: AtomicBool,
    migration_started: Notify,
    driver_and_writer: Barrier,
    allow_epoch_write: Notify,
}

#[async_trait]
impl WorkspaceFs for MigrationGateFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        self.inner.read_bytes(path).await
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        let out = self.inner.read_to_string(path).await;
        if self.armed.load(Ordering::SeqCst) && path.ends_with("/user-agent/meta.json") {
            self.migration_started.notify_one();
        }
        out
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        if self.armed.load(Ordering::SeqCst) && path.ends_with("/user-agent/meta.json") {
            // Migration holds `record.agent` here. Keep epoch 1 on disk until the driver
            // has dequeued the first follow-up and must contend for the same lock.
            let next: UserAgentRecord = serde_json::from_slice(data).unwrap();
            assert_eq!(next.epoch, 2);
            self.driver_and_writer.wait().await;
            self.allow_epoch_write.notified().await;
        }
        self.inner.write_bytes(path, data).await
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        self.inner.append_line(path, line).await
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        if self.armed.load(Ordering::SeqCst) && path.ends_with("/projects") {
            // The driver's post-turn telemetry lists projects after dropping `record.agent`
            // and before popping the next work item. Give migration the lock first.
            self.driver_and_writer.wait().await;
            self.armed.store(false, Ordering::SeqCst);
        }
        self.inner.exists(path).await
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
        self.inner.list_dir(path).await
    }

    async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
        self.inner.create_dir_all(path).await
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        self.inner.remove_file(path).await
    }
}

/// `[MUST-1]` Regression: if turn 1 exhausts the project `TokenBudget`, a queued follow-up turn
/// is rejected fail-closed (`[D62]`) AND turn 1's spent tokens remain durably recorded in `project.json`.
#[tokio::test]
async fn project_token_budget_records_turn1_immediately_and_rejects_queued_followup() {
    let tmp = TempDir::new().unwrap();
    let turn1_started = Arc::new(Notify::new());
    let release_turn1 = Arc::new(Notify::new());
    let model = Arc::new(GatedModelClient::new(
        vec![
            text_turn("Turn 1 spends full budget", 60, 40, 100),
            text_turn("Follow-up must never invoke model", 10, 10, 20),
        ],
        Arc::clone(&turn1_started),
        Arc::clone(&release_turn1),
    ));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model.clone())
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "budget-followup",
            "repo_path": tmp.path().to_string_lossy(),
            "max_total_tokens": 100,
        }),
    )
    .await;

    let sw = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-budget-fu",
            "title": "Budget FollowUp Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
            "project": "budget-followup",
        }),
    )
    .await;
    let coord_sid = sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Start turn 1 and pause it in-flight inside ModelClient.
    let state_t1 = Arc::clone(&state);
    let sid_t1 = coord_sid.clone();
    let t1_handle = tokio::spawn(async move {
        rpc_ok(
            &state_t1,
            "session.prompt",
            json!({ "session_id": sid_t1, "text": "Turn 1", "wait": true }),
        )
        .await
    });
    turn1_started.notified().await;

    // Queue a follow-up while turn 1 is still running (passes pre-enqueue budget check because 0 < 100).
    let state_t2 = Arc::clone(&state);
    let sid_t2 = coord_sid.clone();
    let t2_handle = tokio::spawn(async move {
        rpc_err(
            &state_t2,
            "session.prompt",
            json!({
                "session_id": sid_t2,
                "text": "Queued follow-up",
                "mode": "follow_up",
                "wait": true,
            }),
        )
        .await
    });

    // Also enqueue a non-waiting follow-up after yielding so we are certain the waiting follow-up
    // has already been accepted into `dispatch.inbox` before turn 1 finishes.
    tokio::task::yield_now().await;
    let queued_ack = rpc_ok(
        &state,
        "session.prompt",
        json!({
            "session_id": coord_sid,
            "text": "Queued follow-up 2",
            "mode": "follow_up",
            "wait": false,
        }),
    )
    .await;
    assert_eq!(queued_ack["was_running"], true);

    // Release turn 1 -> spends 100/100 tokens.
    release_turn1.notify_one();

    let t1_res = t1_handle.await.unwrap();
    assert_eq!(t1_res["summary"]["total_usage"]["total_tokens"], 100);

    let t2_err = t2_handle.await.unwrap();
    assert_eq!(t2_err.code, error_codes::INVALID_STATE);
    assert!(
        t2_err.message.contains("total token budget exceeded"),
        "unexpected error: {}",
        t2_err.message
    );

    // ModelClient MUST have been called only ONCE (turn 1).
    assert_eq!(model.requests().len(), 1);

    // Verify turn 1's spent tokens are durably persisted in `project.json` on disk (not lost, not double-counted).
    let project_json_path = tmp
        .path()
        .join("projects")
        .join("budget-followup")
        .join("project.json");
    let raw = std::fs::read_to_string(&project_json_path).expect("project.json must exist");
    let persisted: ProjectRecord = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        persisted.token_budget.as_ref().unwrap().spent_total_tokens,
        100
    );
}

/// `[MUST-2]` Regression: a queued `user_agent.prompt(expected_epoch: Some(1))` fails closed
/// after a concurrent `user_agent.migrate(1 -> 2)` without mutating `session.jsonl`.
#[tokio::test]
async fn user_agent_queued_prompt_fails_closed_after_concurrent_migrate_without_mutating_jsonl() {
    let tmp = TempDir::new().unwrap();
    let turn1_started = Arc::new(Notify::new());
    let release_turn1 = Arc::new(Notify::new());
    let model = Arc::new(GatedModelClient::new(
        vec![
            text_turn("Epoch 1 turn 1 answer", 10, 5, 15),
            text_turn("Stale epoch 1 prompt must never run", 10, 5, 15),
        ],
        Arc::clone(&turn1_started),
        Arc::clone(&release_turn1),
    ));
    let fs = Arc::new(MigrationGateFs {
        inner: OsWorkspaceFs::new(),
        armed: AtomicBool::new(false),
        migration_started: Notify::new(),
        driver_and_writer: Barrier::new(2),
        allow_epoch_write: Notify::new(),
    });
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model.clone())
        .with_fs(fs.clone())
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    rpc_ok(
        &state,
        "user_agent.init",
        json!({ "server_id": "srv-a", "model": "gemini-4-neon" }),
    )
    .await;

    // Start turn 1 at epoch 1 and pause while holding `record.agent`.
    let state_t1 = Arc::clone(&state);
    let t1_handle = tokio::spawn(async move {
        rpc_ok(
            &state_t1,
            "user_agent.prompt",
            json!({
                "prompt": "Epoch 1 legitimate turn",
                "expected_epoch": 1,
                "wait": true,
            }),
        )
        .await
    });
    turn1_started.notified().await;

    // 1) Synchronously queue a non-waiting epoch-1 prompt directly onto `dispatch.inbox`.
    let queued_nowait = rpc_ok(
        &state,
        "user_agent.prompt",
        json!({
            "prompt": "STALE_QUEUED_NOWAIT_PROMPT",
            "expected_epoch": 1,
            "mode": "follow_up",
            "wait": false,
        }),
    )
    .await;
    assert_eq!(queued_nowait["was_running"], true);

    // 2) Queue a waiting epoch-1 prompt and observe both entries in the actual inbox.
    let session_id = serde_json::from_value(queued_nowait["session_id"].clone()).unwrap();
    let state_t2 = Arc::clone(&state);
    let t2_handle = tokio::spawn(async move {
        rpc_err(
            &state_t2,
            "user_agent.prompt",
            json!({
                "prompt": "STALE_QUEUED_WAIT_PROMPT",
                "expected_epoch": 1,
                "mode": "follow_up",
                "wait": true,
            }),
        )
        .await
    });

    let wait_for_inbox = async |expected| {
        while state.session_pending_inbox_len(&session_id).await != expected {
            tokio::task::yield_now().await;
        }
    };
    let (t1_res, mig_res) = tokio::time::timeout(Duration::from_secs(30), async {
        wait_for_inbox(2).await;

        // 3) Start migration during turn 1. Its initial metadata read precedes asynchronous
        // peer checks, so only the write barrier establishes the lock order.
        fs.armed.store(true, Ordering::SeqCst);
        let state_mig = Arc::clone(&state);
        let mig_handle = tokio::spawn(async move {
            rpc_ok(
                &state_mig,
                "user_agent.migrate",
                json!({ "expected_epoch": 1, "server_id": "srv-b" }),
            )
            .await
        });
        fs.migration_started.notified().await;
        release_turn1.notify_one();

        let t1_res = t1_handle.await.unwrap();
        wait_for_inbox(1).await;
        assert!(
            !fs.armed.load(Ordering::SeqCst),
            "driver missed epoch write"
        );
        fs.allow_epoch_write.notify_one();
        (t1_res, mig_handle.await.unwrap())
    })
    .await
    .expect("queued prompts and migration must reach the epoch write barrier");

    assert_eq!(t1_res["epoch"], 1);
    assert_eq!(t1_res["reply"], "Epoch 1 turn 1 answer");

    assert_eq!(mig_res["user_agent"]["epoch"], 2);

    let t2_err = t2_handle.await.unwrap();
    assert_eq!(t2_err.code, error_codes::INVALID_STATE);
    assert!(
        t2_err.message.contains("epoch"),
        "expected epoch mismatch error, got: {}",
        t2_err.message
    );

    // ModelClient MUST only have seen Turn 1.
    assert_eq!(model.requests().len(), 1);

    // `session.jsonl` MUST contain Turn 1 and MUST NOT contain either stale queued prompt!
    let jsonl_path = tmp.path().join("user-agent").join("session.jsonl");
    let jsonl = std::fs::read_to_string(&jsonl_path).expect("user-agent session.jsonl must exist");
    assert!(jsonl.contains("Epoch 1 legitimate turn"));
    assert!(
        !jsonl.contains("STALE_QUEUED_NOWAIT_PROMPT"),
        "stale epoch-1 no-wait prompt must not mutate session.jsonl"
    );
    assert!(
        !jsonl.contains("STALE_QUEUED_WAIT_PROMPT"),
        "stale epoch-1 waiting prompt must not mutate session.jsonl"
    );
}

struct DynamicSpawnWorkspace {
    inner: RecordingWorkspace,
    state_slot: Mutex<Option<Arc<DaemonState>>>,
    spawned: AtomicBool,
    dynamic_sid: Mutex<Option<String>>,
    dirty_checks: Mutex<Vec<String>>,
    task_stopped_before_remove: AtomicBool,
}

impl DynamicSpawnWorkspace {
    fn new() -> Self {
        Self {
            inner: RecordingWorkspace::new(),
            state_slot: Mutex::new(None),
            spawned: AtomicBool::new(false),
            dynamic_sid: Mutex::new(None),
            dirty_checks: Mutex::new(Vec::new()),
            task_stopped_before_remove: AtomicBool::new(false),
        }
    }

    fn attach_state(&self, state: Arc<DaemonState>) {
        *self.state_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(state);
    }

    fn dirty_checks(&self) -> Vec<String> {
        self.dirty_checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn removed(&self) -> Vec<String> {
        self.inner.removed()
    }

    fn task_stopped_before_remove(&self) -> bool {
        self.task_stopped_before_remove.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl WorkspaceBackend for DynamicSpawnWorkspace {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn detect(&self, path: &str) -> CoreResult<bool> {
        self.inner.detect(path).await
    }

    async fn create(
        &self,
        base_repo: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner.create(base_repo, name, mode).await
    }

    async fn fork(&self, source: &WorkspaceHandle, name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, name).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.dirty_checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(handle.name.clone());

        // On the FIRST `is_dirty("worker-a")` check (Step 2 of iteration 1, AFTER Step 1
        // snapshotted `targets = [worker-a]`), dynamically spawn `helper-dynamic` under `worker-a`
        // AND start a running background task on `helper-dynamic`!
        if handle.name == "worker-a" && !self.spawned.swap(true, Ordering::SeqCst) {
            let state = self
                .state_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .expect("DaemonState attached");
            let added = rpc_ok(
                &state,
                "swarm.add",
                json!({
                    "swarm_id": "sw-conv",
                    "requester": "worker-a",
                    "name": "helper-dynamic",
                    "workspace_mode": "worktree",
                    "start": false,
                }),
            )
            .await;
            let dyn_sid = added["members"][0]["session_id"]
                .as_str()
                .unwrap()
                .to_owned();
            *self.dynamic_sid.lock().unwrap_or_else(|p| p.into_inner()) = Some(dyn_sid.clone());
            rpc_ok(
                &state,
                "session.prompt",
                json!({
                    "session_id": dyn_sid,
                    "text": "Start background sleep",
                    "wait": true,
                }),
            )
            .await;
        }

        self.inner.is_dirty(handle).await
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        self.inner.salvage(handle).await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        if handle.name == "helper-dynamic" {
            let state = self
                .state_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .expect("DaemonState attached");
            let dyn_sid = self
                .dynamic_sid
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .expect("dynamic_sid recorded");
            let tasks_val = rpc_ok(&state, "task.list", json!({ "session_id": dyn_sid })).await;
            let tasks = tasks_val["tasks"].as_array().unwrap();
            let all_stopped = !tasks.is_empty()
                && tasks.iter().all(|t| {
                    serde_json::from_value::<TaskState>(t["state"].clone()).unwrap()
                        != TaskState::Running
                });
            self.task_stopped_before_remove
                .store(all_stopped, Ordering::SeqCst);
        }
        self.inner.remove(handle, force).await
    }
}

/// `[MUST-3]` Regression: `swarm.kill --recursive` converges dynamically spawned descendants
/// (stopping/locking them and killing their background tasks BEFORE removing their worktrees)
/// and fails closed when targeting `coordinator`.
#[tokio::test]
async fn swarm_recursive_kill_converges_dynamic_descendant_and_rejects_coordinator() {
    let tmp = TempDir::new().unwrap();
    let ws = Arc::new(DynamicSpawnWorkspace::new());
    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_call_turn("call-dyn-bg", "sleep 60", true),
        text_turn("Dynamic descendant background task started.", 10, 5, 15),
    ]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model)
        .with_workspace(ws.clone());
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();
    ws.attach_state(Arc::clone(&state));

    rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-conv",
            "title": "Convergence Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
        }),
    )
    .await;

    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-conv",
            "requester": "coordinator",
            "name": "worker-a",
            "workspace_mode": "worktree",
            "start": false,
        }),
    )
    .await;

    // `swarm.kill --recursive` targeting `coordinator` MUST fail closed.
    let coord_err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-conv",
            "requester": "coordinator",
            "member": "coordinator",
            "recursive": true,
            "force": true,
        }),
    )
    .await;
    assert_eq!(coord_err.code, error_codes::INVALID_STATE);
    assert!(coord_err.message.contains("coordinator"));

    // 1. With `force: false` (`F2-H3` / `INV-W5`): dynamic spawn of `helper-dynamic` between
    //    Step 1 and Step 3 MUST fail closed with `ERR_SUBTREE_CHANGED` without removing any
    //    worktree!
    let changed_err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-conv",
            "requester": "coordinator",
            "member": "worker-a",
            "recursive": true,
            "force": false,
        }),
    )
    .await;
    assert_eq!(changed_err.code, error_codes::INVALID_STATE);
    assert!(
        changed_err.message.contains("ERR_SUBTREE_CHANGED"),
        "expected ERR_SUBTREE_CHANGED on concurrent dynamic spawn under force=false, got: {}",
        changed_err.message
    );
    assert!(
        ws.removed().is_empty(),
        "force=false must not remove any worktree when subtree changes concurrently"
    );

    // 2. With `force: true`: bounded convergence loop converges `helper-dynamic`, kills its
    //    running background task BEFORE removing its worktree, and removes worktrees in post-order!
    let kill_val = rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-conv",
            "requester": "coordinator",
            "member": "worker-a",
            "recursive": true,
            "force": true,
        }),
    )
    .await;
    let killed = kill_val["killed_members"].as_array().unwrap();
    assert_eq!(killed.len(), 2);
    assert_eq!(killed[0]["name"], "helper-dynamic");
    assert_eq!(killed[1]["name"], "worker-a");
    assert_eq!(ws.removed(), vec!["helper-dynamic", "worker-a"]);

    assert!(
        ws.dirty_checks().iter().any(|n| n == "worker-a"),
        "expected dirty check on worker-a during force=false pre-gate, got: {:?}",
        ws.dirty_checks()
    );
    assert!(
        ws.task_stopped_before_remove(),
        "helper-dynamic's running background task must be killed BEFORE its worktree is removed"
    );

    let status = rpc_ok(&state, "swarm.status", json!({ "swarm_id": "sw-conv" })).await;
    assert_eq!(
        status["roster"]["members"]["helper-dynamic"]["state"],
        "killed"
    );
    assert_eq!(status["roster"]["members"]["worker-a"]["state"], "killed");
}

/// `[MUST-4]` Regression: `project.delete` refuses fail-closed while any active referencing swarm
/// exists (coordinator `Working` OR non-coordinator worker `Working`/`Waiting`) and succeeds once
/// workers are killed and coordinator is idle (`Waiting`).
#[tokio::test]
async fn project_delete_refuses_while_active_swarm_references_project() {
    let tmp = TempDir::new().unwrap();
    let coord_started = Arc::new(Notify::new());
    let release_coord = Arc::new(Notify::new());
    let model = Arc::new(GatedModelClient::new(
        vec![text_turn("Coordinator done", 10, 5, 15)],
        Arc::clone(&coord_started),
        Arc::clone(&release_coord),
    ));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model)
        .with_workspace(Arc::new(RecordingWorkspace::new()));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "proj-guarded",
            "repo_path": tmp.path().to_string_lossy(),
        }),
    )
    .await;

    let sw = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-guarded",
            "title": "Guarded Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
            "project": "proj-guarded",
        }),
    )
    .await;
    let coord_sid = sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1) While coordinator is actively executing a turn (`MemberState::Working`), delete MUST fail closed!
    let state_coord = Arc::clone(&state);
    let sid_coord = coord_sid.clone();
    let coord_turn = tokio::spawn(async move {
        rpc_ok(
            &state_coord,
            "session.prompt",
            json!({ "session_id": sid_coord, "text": "Active turn", "wait": true }),
        )
        .await
    });
    coord_started.notified().await;

    let err1 = rpc_err(&state, "project.delete", json!({ "slug": "proj-guarded" })).await;
    assert_eq!(err1.code, error_codes::INVALID_STATE);
    assert!(err1.message.contains("sw-guarded"));
    assert!(err1.message.contains("coordinator"));

    // Release coordinator turn so it settles back to `Waiting`.
    release_coord.notify_one();
    coord_turn.await.unwrap();
    for _ in 0..50 {
        let st = rpc_ok(&state, "swarm.status", json!({ "swarm_id": "sw-guarded" })).await;
        if st["roster"]["members"]["coordinator"]["state"] == "waiting" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2) Add non-coordinator worker in `Waiting` -> MUST STILL refuse!
    rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": "sw-guarded",
            "requester": "coordinator",
            "name": "worker-1",
            "workspace_mode": "inherit",
            "start": false,
        }),
    )
    .await;

    let err2 = rpc_err(&state, "project.delete", json!({ "slug": "proj-guarded" })).await;
    assert_eq!(err2.code, error_codes::INVALID_STATE);
    assert!(err2.message.contains("worker-1"));

    // 3) Kill `worker-1` -> coordinator is `Waiting` and no live non-coordinator workers remain -> succeeds!
    rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": "sw-guarded",
            "requester": "coordinator",
            "member": "worker-1",
            "force": true,
        }),
    )
    .await;

    let deleted = rpc_ok(&state, "project.delete", json!({ "slug": "proj-guarded" })).await;
    assert_eq!(deleted["project"]["slug"], "proj-guarded");

    let missing = rpc_err(&state, "project.get", json!({ "slug": "proj-guarded" })).await;
    assert_eq!(missing.code, error_codes::NOT_FOUND);
}
