//! Deterministic offline regression tests for Track 2 Slice A:
//! - `CAP-01`: Multi-turn `AgentLoop` enforces project token cap before every model request.
//! - `CAP-02`: Model-backed `session.compact` enforces project cap & counts token usage while
//!   local explicit-summary / `keep_recent` compaction remains allowed at cap.
//! - `CAP-03`: Accounting write failures surface errors and fail closed on subsequent prompts.
//! - `SCHED-01`: `schedule.create` rejects nonexistent targets (`-32004`) and firing against a
//!   vanished session rolls back the undelivered run and emits `DaemonEvent::TurnError`.
//! - `SCHED-02`: `schedule.cancel` distinguishes already-inactive schedules from newly cancelled.
//! - `TASK-01`: `task.kill` on an already-exited task reports `killed: false, already_exited: true`
//!   with the real `TaskState::Exited { exit_code }` instead of claiming it killed the task.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreError, CoreResult, DirtyStatus, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, SalvageReport, WorkspaceBackend, WorkspaceFs, WorkspaceHandle,
};
use epsilon_daemon::{DaemonConfig, DaemonState, OsWorkspaceFs, error_codes};
use epsilon_proto::{
    CoreTool, DaemonEvent, EventScope, ProjectRecord, RpcError, RpcId, RpcOutcome, RpcRequest,
    SessionId, TaskState, TokenUsage, ToolCall, WorkspaceMode,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;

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
            .unwrap_or_else(|| text_turn_usage_event("ok", 60, 40, 100));
        Ok(Box::pin(stream::iter(events)))
    }
}

fn usage(prompt_tokens: u64, output_tokens: u64, total_tokens: u64) -> TokenUsage {
    TokenUsage {
        prompt_tokens,
        cached_tokens: 0,
        thought_tokens: 0,
        output_tokens,
        total_tokens,
    }
}

fn text_turn_usage_event(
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
        Ok(ModelStreamEvent::Usage(usage(
            prompt_tokens,
            output_tokens,
            total_tokens,
        ))),
        Ok(ModelStreamEvent::Done {
            finish_reason: Some("STOP".to_owned()),
            usage: None,
        }),
    ]
}

fn text_turn_done_usage(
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
            usage: Some(usage(prompt_tokens, output_tokens, total_tokens)),
        }),
    ]
}

fn bash_call_turn_with_usage(
    call_id: &str,
    command: &str,
    background: bool,
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
) -> ScriptedTurn {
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
        Ok(ModelStreamEvent::Usage(usage(
            prompt_tokens,
            output_tokens,
            total_tokens,
        ))),
        Ok(ModelStreamEvent::Done {
            finish_reason: Some("TOOL_CALL".to_owned()),
            usage: None,
        }),
    ]
}

struct StubWorkspace;

#[async_trait]
impl WorkspaceBackend for StubWorkspace {
    fn name(&self) -> &'static str {
        "stub-workspace"
    }

    async fn detect(&self, _base_repo_path: &str) -> CoreResult<bool> {
        Ok(true)
    }

    async fn create(
        &self,
        base_repo: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        Ok(WorkspaceHandle {
            name: name.to_owned(),
            path: base_repo.to_owned(),
            branch: if mode == WorkspaceMode::Inherit {
                None
            } else {
                Some(format!("stub/{name}"))
            },
            mode,
            backend: self.name().to_owned(),
        })
    }

    async fn fork(&self, source: &WorkspaceHandle, name: &str) -> CoreResult<WorkspaceHandle> {
        self.create(&source.path, name, WorkspaceMode::Fork).await
    }

    async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        Ok(DirtyStatus::default())
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Ok(SalvageReport {
            patch_path: None,
            preserved_files: Vec::new(),
            notes: String::new(),
        })
    }

    async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
        Ok(())
    }
}

struct FailingProjectJsonFs {
    inner: OsWorkspaceFs,
    fail_project_json_writes: AtomicBool,
}

impl FailingProjectJsonFs {
    fn new() -> Self {
        Self {
            inner: OsWorkspaceFs::new(),
            fail_project_json_writes: AtomicBool::new(false),
        }
    }

    fn set_fail_writes(&self, fail: bool) {
        self.fail_project_json_writes.store(fail, Ordering::SeqCst);
    }
}

#[async_trait]
impl WorkspaceFs for FailingProjectJsonFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        self.inner.read_bytes(path).await
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        self.inner.read_to_string(path).await
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        if self.fail_project_json_writes.load(Ordering::SeqCst) && path.ends_with("/project.json") {
            return Err(CoreError::Io(format!(
                "simulated permission denied writing '{path}'"
            )));
        }
        self.inner.write_bytes(path, data).await
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        self.inner.append_line(path, line).await
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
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

async fn rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    let req = RpcRequest::new(RpcId::from(1u64), method, params);
    let resp = state.handle_request(req).await;
    match resp.outcome {
        RpcOutcome::Ok(v) => v,
        RpcOutcome::Err(err) => panic!("expected RPC ok for '{method}', got error: {err:?}"),
    }
}

async fn rpc_err(state: &Arc<DaemonState>, method: &str, params: Value) -> RpcError {
    let req = RpcRequest::new(RpcId::from(1u64), method, params);
    let resp = state.handle_request(req).await;
    match resp.outcome {
        RpcOutcome::Ok(v) => panic!("expected RPC error for '{method}', got ok: {v}"),
        RpcOutcome::Err(err) => err,
    }
}

async fn setup_budgeted_coordinator(
    tmp: &TempDir,
    model: Arc<ScriptedModelClient>,
    fs: Option<Arc<dyn WorkspaceFs>>,
    max_total_tokens: u64,
) -> (Arc<DaemonState>, String) {
    let mut cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model)
        .with_workspace(Arc::new(StubWorkspace));
    if let Some(custom_fs) = fs {
        cfg = cfg.with_fs(custom_fs);
    }
    let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": "test",
            "repo_path": tmp.path().to_string_lossy(),
            "max_total_tokens": max_total_tokens,
        }),
    )
    .await;

    let sw = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": "sw-cap",
            "title": "Budget Test Swarm",
            "base_repo_path": tmp.path().to_string_lossy(),
            "project": "test",
        }),
    )
    .await;
    let coord_sid = sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coordinator session_id")
        .to_owned();
    (state, coord_sid)
}

#[tokio::test]
async fn cap01_multi_turn_prompt_stops_before_second_model_call_when_first_turn_hits_cap() {
    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_call_turn_with_usage("call-1", "printf ok", false, 60, 40, 100),
        text_turn_usage_event("Turn 2 must never execute", 60, 40, 100),
    ]));
    let (state, coord_sid) = setup_budgeted_coordinator(&tmp, model.clone(), None, 100).await;

    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Run bash and summarize", "wait": true }),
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
        1,
        "CAP-01: agent loop must not send a second model request after turn 1 hits the cap"
    );

    let proj = rpc_ok(&state, "project.get", json!({ "slug": "test" })).await;
    assert_eq!(
        proj["project"]["token_budget"]["spent_total_tokens"],
        json!(100),
        "CAP-01: recorded spend must equal turn 1's 100 tokens without double-counting"
    );
}

#[tokio::test]
async fn cap02_model_backed_compaction_enforces_cap_counts_usage_and_allows_local_compaction() {
    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![
        // Prompt 1 spends 100 / 150.
        text_turn_usage_event("First reply", 60, 40, 100),
        // Model-backed compact 1 spends 50 / 150 (total 150 / 150).
        text_turn_done_usage("Compacted summary from model", 30, 20, 50),
        // Model-backed compact 2 MUST NEVER be called.
        text_turn_usage_event("Must not run at cap", 60, 40, 100),
    ]));
    let (state, coord_sid) = setup_budgeted_coordinator(&tmp, model.clone(), None, 150).await;

    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Initial turn", "wait": true }),
    )
    .await;
    assert_eq!(model.requests().len(), 1);
    let p1 = rpc_ok(&state, "project.get", json!({ "slug": "test" })).await;
    assert_eq!(
        p1["project"]["token_budget"]["spent_total_tokens"],
        json!(100)
    );

    // Under cap: model-backed compaction succeeds AND records its 50-token usage.
    let compact_ok = rpc_ok(
        &state,
        "session.compact",
        json!({ "session_id": coord_sid }),
    )
    .await;
    assert_eq!(compact_ok["compacted"], json!(true));
    assert_eq!(model.requests().len(), 2);
    let p2 = rpc_ok(&state, "project.get", json!({ "slug": "test" })).await;
    assert_eq!(
        p2["project"]["token_budget"]["spent_total_tokens"],
        json!(150),
        "CAP-02: model-backed compaction must count its token usage against the project budget"
    );

    // At cap (150/150): model-backed compaction MUST be rejected without calling ModelClient.
    let compact_err = rpc_err(
        &state,
        "session.compact",
        json!({ "session_id": coord_sid }),
    )
    .await;
    assert_eq!(compact_err.code, error_codes::INVALID_STATE);
    assert!(
        compact_err.message.contains("total token budget exceeded"),
        "unexpected error: {}",
        compact_err.message
    );
    assert_eq!(
        model.requests().len(),
        2,
        "CAP-02: over-cap model-backed compaction must not invoke ModelClient"
    );

    // Separate at-cap session (100/100 spent): model-backed compaction rejected, while explicit
    // local summary compaction (non-model-backed) succeeds with `compacted: true`!
    let tmp2 = TempDir::new().unwrap();
    let model2 = Arc::new(ScriptedModelClient::new(vec![
        text_turn_usage_event("Exact cap turn", 60, 40, 100),
        text_turn_usage_event("Must never run", 60, 40, 100),
    ]));
    let (state2, coord_sid2) = setup_budgeted_coordinator(&tmp2, model2.clone(), None, 100).await;
    rpc_ok(
        &state2,
        "session.prompt",
        json!({ "session_id": coord_sid2, "text": "Spend 100/100", "wait": true }),
    )
    .await;
    assert_eq!(model2.requests().len(), 1);

    let err_at_cap = rpc_err(
        &state2,
        "session.compact",
        json!({ "session_id": coord_sid2 }),
    )
    .await;
    assert_eq!(err_at_cap.code, error_codes::INVALID_STATE);
    assert_eq!(model2.requests().len(), 1);

    let local_compact = rpc_ok(
        &state2,
        "session.compact",
        json!({
            "session_id": coord_sid2,
            "summary": "Explicit local compaction summary",
            "keep_recent": 0,
        }),
    )
    .await;
    assert_eq!(local_compact["compacted"], json!(true));
    assert_eq!(
        model2.requests().len(),
        1,
        "CAP-02: local explicit summary compaction must remain allowed at cap without calling model"
    );
}

#[tokio::test]
async fn cap03_accounting_write_failure_surfaces_error_and_blocks_second_prompt_via_seam() {
    let tmp = TempDir::new().unwrap();
    let fs = Arc::new(FailingProjectJsonFs::new());
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn_usage_event("First reply", 60, 40, 100),
        text_turn_usage_event("Second reply must not run", 60, 40, 100),
    ]));
    let (state, coord_sid) =
        setup_budgeted_coordinator(&tmp, model.clone(), Some(fs.clone()), 100).await;

    // Make `project.json` writes fail.
    fs.set_fail_writes(true);

    // Prompt 1: model emits 100 tokens, accounting write fails -> error MUST surface!
    let err1 = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Prompt 1", "wait": true }),
    )
    .await;
    assert_eq!(err1.code, error_codes::IO_ERROR);
    assert_eq!(model.requests().len(), 1);

    // On-disk spend stayed 0 because project.json was unwritable.
    let raw = std::fs::read_to_string(tmp.path().join("projects/test/project.json")).unwrap();
    let on_disk: ProjectRecord = serde_json::from_str(&raw).unwrap();
    assert_eq!(on_disk.token_budget.as_ref().unwrap().spent_total_tokens, 0);

    // Prompt 2 while still unwritable: MUST NOT be admitted on stale 0 total!
    let err2 = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Prompt 2", "wait": true }),
    )
    .await;
    assert_eq!(err2.code, error_codes::INVALID_STATE);
    assert!(
        err2.message.contains("unpersisted"),
        "unexpected error on prompt 2: {}",
        err2.message
    );
    assert_eq!(
        model.requests().len(),
        1,
        "CAP-03: second prompt must not invoke ModelClient while accounting is unpersisted"
    );

    // Once writes become writable again, check_budget flushes the 100 tokens and STILL rejects
    // prompt 3 because the 100/100 cap is now durably reached!
    fs.set_fail_writes(false);
    let err3 = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Prompt 3", "wait": true }),
    )
    .await;
    assert_eq!(err3.code, error_codes::INVALID_STATE);
    assert!(
        err3.message.contains("total token budget exceeded"),
        "unexpected error on prompt 3: {}",
        err3.message
    );
    assert_eq!(model.requests().len(), 1);

    let proj = rpc_ok(&state, "project.get", json!({ "slug": "test" })).await;
    assert_eq!(
        proj["project"]["token_budget"]["spent_total_tokens"],
        json!(100)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cap03_readonly_project_json_and_dir_blocks_further_prompts_when_non_root() {
    use std::os::unix::fs::PermissionsExt;

    if unsafe { libc::geteuid() } == 0 {
        // Root bypasses POSIX 0444/0555 DAC bits; the seam test above always enforces CAP-03.
        return;
    }

    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![
        text_turn_usage_event("First reply", 60, 40, 100),
        text_turn_usage_event("Second reply must never run", 60, 40, 100),
    ]));
    let (state, coord_sid) = setup_budgeted_coordinator(&tmp, model.clone(), None, 100).await;

    let project_dir = tmp.path().join("projects/test");
    let project_json = project_dir.join("project.json");

    struct RestorePermsGuard {
        dir: std::path::PathBuf,
        file: std::path::PathBuf,
    }
    impl Drop for RestorePermsGuard {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::set_permissions(&self.file, std::fs::Permissions::from_mode(0o644));
        }
    }
    let _restore = RestorePermsGuard {
        dir: project_dir.clone(),
        file: project_json.clone(),
    };

    std::fs::set_permissions(&project_json, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444 project.json");
    std::fs::set_permissions(&project_dir, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 projects/test");

    let err1 = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Prompt 1", "wait": true }),
    )
    .await;
    assert_eq!(err1.code, error_codes::IO_ERROR);
    assert_eq!(model.requests().len(), 1);

    let err2 = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "Prompt 2", "wait": true }),
    )
    .await;
    assert_eq!(err2.code, error_codes::INVALID_STATE);
    assert_eq!(
        model.requests().len(),
        1,
        "CAP-03: read-only project.json must block second prompt instead of running on stale 0 total"
    );
}

#[tokio::test]
async fn sched01_rejects_nonexistent_session_at_creation_and_exposes_vanished_delivery_failure() {
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let model = Arc::new(ScriptedModelClient::new(vec![]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_clock(clock.clone())
        .with_model(model.clone())
        .with_workspace(Arc::new(StubWorkspace));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    // Part A: nonexistent target session MUST be rejected at creation with -32004 (NOT_FOUND).
    let err = rpc_err(
        &state,
        "schedule.create",
        json!({
            "session_id": "absent",
            "kind": "once",
            "duration_ms": 1_000,
            "prompt": "probe",
        }),
    )
    .await;
    assert_eq!(err.code, error_codes::NOT_FOUND);
    let listed = rpc_ok(&state, "schedule.list", json!({})).await;
    assert_eq!(listed["schedules"].as_array().unwrap().len(), 0);

    // Part B: valid session exists at creation, then disappears on disk before restart/fire.
    let created = rpc_ok(
        &state,
        "session.create",
        json!({ "workspace_path": tmp.path().to_string_lossy() }),
    )
    .await;
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let sched = rpc_ok(
        &state,
        "schedule.create",
        json!({
            "session_id": sid,
            "kind": "once",
            "duration_ms": 1_000,
            "prompt": "probe vanished",
        }),
    )
    .await;
    let sched_id = sched["schedule"]["id"].as_str().unwrap().to_owned();
    drop(state);

    // Remove the persisted solo session file before daemon reload so the target vanished.
    let sessions_dir = tmp.path().join("sessions");
    for entry in std::fs::read_dir(&sessions_dir).unwrap() {
        let dir_path = entry.unwrap().path();
        if dir_path.is_dir() {
            let candidate = dir_path.join(format!("{sid}.jsonl"));
            if candidate.exists() {
                std::fs::remove_file(candidate).unwrap();
            }
        }
    }

    let cfg2 = DaemonConfig::for_home_dir(tmp.path())
        .with_clock(clock.clone())
        .with_model(model)
        .with_workspace(Arc::new(StubWorkspace));
    let (state2, _) = DaemonState::initialize(cfg2).await.unwrap();
    let mut sub =
        state2.subscribe_events(EventScope::Session(SessionId::from(sid.as_str())), Some(0));

    clock.advance(2_000);
    let fired = state2.tick_scheduler().await;
    assert_eq!(fired.len(), 1);

    // Verify delivery failure is surfaced via TurnError and `runs` is rolled back to 0!
    let mut saw_turn_error = false;
    while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_millis(50), sub.rx.recv()).await {
        if let DaemonEvent::TurnError { message, .. } = env.event
            && message.contains(&sched_id)
        {
            saw_turn_error = true;
            break;
        }
    }
    assert!(
        saw_turn_error,
        "SCHED-01: firing against a vanished session must emit DaemonEvent::TurnError"
    );

    let after = rpc_ok(&state2, "schedule.list", json!({})).await;
    let arr = after["schedules"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["active"], json!(false));
    assert_eq!(
        arr[0]["runs"],
        json!(0),
        "SCHED-01: undelivered trigger must not report runs=1"
    );
}

#[tokio::test]
async fn sched02_cancel_already_fired_schedule_reports_already_inactive() {
    let tmp = TempDir::new().unwrap();
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let model = Arc::new(ScriptedModelClient::new(vec![text_turn_usage_event(
        "handled", 10, 5, 15,
    )]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_clock(clock.clone())
        .with_model(model)
        .with_workspace(Arc::new(StubWorkspace));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "session.create",
        json!({ "workspace_path": tmp.path().to_string_lossy() }),
    )
    .await;
    let sid = created["session_id"].as_str().unwrap().to_owned();

    // Active schedule -> cancelling returns cancelled=true, already_inactive=false.
    let active_sched = rpc_ok(
        &state,
        "schedule.create",
        json!({
            "session_id": sid,
            "kind": "once",
            "duration_ms": 5_000,
            "prompt": "cancel me while active",
        }),
    )
    .await;
    let active_id = active_sched["schedule"]["id"].as_str().unwrap().to_owned();
    let cancel_active = rpc_ok(
        &state,
        "schedule.cancel",
        json!({ "schedule_id": active_id }),
    )
    .await;
    assert_eq!(cancel_active["cancelled"], json!(true));
    assert_eq!(cancel_active["already_inactive"], json!(false));
    assert_eq!(cancel_active["schedule"]["active"], json!(false));

    // One-shot schedule that fires -> cancelling returns cancelled=false, already_inactive=true.
    let once_sched = rpc_ok(
        &state,
        "schedule.create",
        json!({
            "session_id": sid,
            "kind": "once",
            "duration_ms": 1_000,
            "prompt": "fire once",
        }),
    )
    .await;
    let once_id = once_sched["schedule"]["id"].as_str().unwrap().to_owned();
    clock.advance(2_000);
    let fired = state.tick_scheduler().await;
    assert_eq!(fired.len(), 1);

    let cancel_fired = rpc_ok(&state, "schedule.cancel", json!({ "schedule_id": once_id })).await;
    assert_eq!(cancel_fired["cancelled"], json!(false));
    assert_eq!(cancel_fired["already_inactive"], json!(true));
    assert_eq!(cancel_fired["schedule"]["active"], json!(false));
    assert_eq!(cancel_fired["schedule"]["runs"], json!(1));
}

#[tokio::test]
async fn task01_kill_already_exited_task_reports_already_exited_not_killed() {
    let tmp = TempDir::new().unwrap();
    let model = Arc::new(ScriptedModelClient::new(vec![
        bash_call_turn_with_usage("call-exit7", "exit 7", true, 10, 5, 15),
        text_turn_usage_event("Spawned bg task", 10, 5, 15),
        text_turn_usage_event("Observed bg exit 7", 10, 5, 15),
    ]));
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(model)
        .with_workspace(Arc::new(StubWorkspace));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "session.create",
        json!({ "workspace_path": tmp.path().to_string_lossy() }),
    )
    .await;
    let sid = created["session_id"].as_str().unwrap().to_owned();

    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": sid, "text": "Run exit 7 in background", "wait": true }),
    )
    .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let exited_task_id = loop {
        let tasks = rpc_ok(&state, "task.list", json!({ "session_id": sid })).await;
        if let Some(task) = tasks["tasks"].as_array().and_then(|arr| arr.first())
            && let Ok(TaskState::Exited { exit_code: 7 }) =
                serde_json::from_value::<TaskState>(task["state"].clone())
        {
            break task["id"].as_str().unwrap().to_owned();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for background task `exit 7` to exit"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let kill_resp = rpc_ok(&state, "task.kill", json!({ "task_id": exited_task_id })).await;
    assert_eq!(
        kill_resp["killed"],
        json!(false),
        "TASK-01: killing an already-exited task must return killed=false"
    );
    assert_eq!(kill_resp["transitioned"], json!(false));
    assert_eq!(kill_resp["already_exited"], json!(true));
    assert_eq!(kill_resp["already_killed"], json!(false));
    assert_eq!(
        serde_json::from_value::<TaskState>(kill_resp["state"].clone()).unwrap(),
        TaskState::Exited { exit_code: 7 }
    );
}
