//! End-to-end daemon and core integration tests for P17: Mid-stream cancellation & Phase-2 active
//! drain interruption must account already-observed cumulative `ModelStreamEvent::Usage` exact-once
//! across RPC `TurnRunSummary`, `[D62]` project token budgets, and `[D79]` session telemetry,
//! without persisting partial `AssistantTurn`s, executing buffered tools, or writing `Cancelled`
//! entries on drain interrupt.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    AgentControlHandle, AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashOutputEvent,
    BashRunRequest, BashRunResult, CoreError, CoreResult, DirtyStatus, ModelClient,
    ModelEventStream, ModelRequest, ModelStreamEvent, ProcessRunner, SalvageReport,
    WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonState, OsWorkspaceFs, SystemClock, SystemRng,
    error_codes,
};
use epsilon_proto::{
    CoreTool, DaemonEvent, DrainInterruptPhase, EntryKind, EventScope, ModelConfig, PromptMode,
    RpcError, RpcId, RpcOutcome, RpcRequest, SessionEntry, SessionId, SessionMetrics,
    SessionOutcome, SessionState, TaskId, TaskInfo, TokenUsage, ToolCall, WorkspaceMode,
};
use futures::channel::mpsc::UnboundedSender;
use futures::{Stream, StreamExt, stream};
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Default)]
struct RecordingProcessRunner {
    commands: Mutex<Vec<String>>,
}

impl RecordingProcessRunner {
    fn commands(&self) -> Vec<String> {
        self.commands
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl ProcessRunner for RecordingProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        _output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        self.commands
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req.command);
        Ok(BashRunResult {
            exit_code: Some(0),
            tail_output: "p17-tool-ok\n".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        })
    }

    async fn spawn_background(&self, req: BashRunRequest) -> CoreResult<TaskInfo> {
        self.commands
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(req.command);
        Err(CoreError::InvalidState(
            "unexpected background bash spawn in test".to_owned(),
        ))
    }

    async fn task_status(&self, _task_id: &TaskId) -> CoreResult<TaskInfo> {
        Err(CoreError::NotFound("no background tasks".to_owned()))
    }

    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
        Err(CoreError::NotFound("no background tasks".to_owned()))
    }

    async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
        Err(CoreError::NotFound("no background tasks".to_owned()))
    }

    async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }
}

struct StubWorkspace;

#[async_trait]
impl WorkspaceBackend for StubWorkspace {
    fn name(&self) -> &'static str {
        "stub-workspace"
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
        Ok(WorkspaceHandle {
            name: name.to_owned(),
            path: base_repo.to_owned(),
            branch: if mode == WorkspaceMode::Inherit {
                None
            } else {
                Some(format!("epsilon/{name}"))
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

enum ScriptedTurn {
    /// Emit `events` immediately, then keep the stream open (pending forever) until dropped.
    HoldOpen(Vec<CoreResult<ModelStreamEvent>>),
    /// Emit `events` and finish cleanly.
    Complete(Vec<CoreResult<ModelStreamEvent>>),
}

struct CountingScriptedModel {
    turns: Mutex<VecDeque<ScriptedTurn>>,
    calls: AtomicUsize,
}

impl CountingScriptedModel {
    fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self {
            turns: Mutex::new(VecDeque::from(turns)),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ModelClient for CountingScriptedModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let turn = self
            .turns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .unwrap_or_else(|| {
                ScriptedTurn::Complete(vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "unexpected-fallback".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        usage: Some(usage_with_total(2, 1, 0, 1)),
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ])
            });

        match turn {
            ScriptedTurn::Complete(items) => Ok(Box::pin(stream::iter(items))),
            ScriptedTurn::HoldOpen(prefix) => {
                let pending = stream::pending::<CoreResult<ModelStreamEvent>>();
                Ok(Box::pin(stream::iter(prefix).chain(pending)))
            }
        }
    }
}

fn usage_with_total(total: u64, prompt: u64, cached: u64, output: u64) -> TokenUsage {
    TokenUsage {
        prompt_tokens: prompt,
        cached_tokens: cached,
        thought_tokens: 0,
        output_tokens: output,
        total_tokens: total,
    }
}

fn make_bash_call(id: &str, command: &str) -> ToolCall {
    ToolCall {
        id: id.to_owned(),
        tool: CoreTool::Bash,
        arguments: json!({ "command": command }),
        thought_signature: None,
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

fn assert_budget_exceeded(err: &RpcError) {
    assert_eq!(
        err.code,
        error_codes::INVALID_STATE,
        "expected INVALID_STATE for exhausted budget, got {err:?}"
    );
    assert!(
        err.message.contains("token budget exceeded"),
        "expected token budget exceeded error message, got: {}",
        err.message
    );
}

async fn init_daemon(
    home: &Path,
    model: Arc<dyn ModelClient>,
    process: Arc<RecordingProcessRunner>,
) -> Arc<DaemonState> {
    let cfg = DaemonConfig::for_home_dir(home)
        .with_model(model)
        .with_workspace(Arc::new(StubWorkspace))
        .with_process(process)
        .with_transient_retry_base_backoff_ms(0)
        .with_enable_auto_reflection(false);
    let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");
    state
}

async fn setup_project_swarm_session(
    model: Arc<CountingScriptedModel>,
    slug: &str,
    max_total_tokens: u64,
) -> (
    TempDir,
    Arc<DaemonState>,
    Arc<RecordingProcessRunner>,
    String,
) {
    let tmp = TempDir::new().expect("tempdir");
    let process = Arc::new(RecordingProcessRunner::default());
    let state = init_daemon(tmp.path(), model, process.clone()).await;

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": slug,
            "repo_path": tmp.path().to_string_lossy(),
            "max_total_tokens": max_total_tokens,
        }),
    )
    .await;

    let sw = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "swarm_id": format!("sw-{slug}"),
            "title": format!("Swarm {slug}"),
            "base_repo_path": tmp.path().to_string_lossy(),
            "project": slug,
        }),
    )
    .await;
    let coord_sid = sw["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coordinator session_id")
        .to_owned();

    (tmp, state, process, coord_sid)
}

async fn project_spent_tokens(state: &Arc<DaemonState>, slug: &str) -> (u64, u64, u64) {
    let proj = rpc_ok(state, "project.get", json!({ "slug": slug })).await;
    let budget = &proj["project"]["token_budget"];
    (
        budget["spent_total_tokens"].as_u64().unwrap_or(0),
        budget["spent_prompt_tokens"].as_u64().unwrap_or(0),
        budget["spent_output_tokens"].as_u64().unwrap_or(0),
    )
}

async fn telemetry_rows(state: &Arc<DaemonState>, session_id: &str) -> Vec<SessionMetrics> {
    let telem = rpc_ok(
        state,
        "telemetry.sessions",
        json!({ "session_id": session_id, "limit": 100 }),
    )
    .await;
    serde_json::from_value(telem["sessions"].clone()).expect("Vec<SessionMetrics>")
}

fn coordinator_session_jsonl_path(home: &Path, slug: &str) -> PathBuf {
    home.join("swarms")
        .join(format!("sw-{slug}"))
        .join("sessions")
        .join("coordinator.jsonl")
}

fn read_session_entries(path: &Path) -> Vec<SessionEntry> {
    let raw = fs::read_to_string(path).expect("read session.jsonl");
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<SessionEntry>(line).expect("parse SessionEntry"))
        .collect()
}

fn count_assistant_turns(entries: &[SessionEntry]) -> usize {
    entries
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::AssistantTurn { .. }))
        .count()
}

fn count_cancelled_entries(entries: &[SessionEntry]) -> usize {
    entries
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::Cancelled { .. }))
        .count()
}

async fn wait_for_text_delta(sub: &mut epsilon_daemon::EventSubscription, expected_delta: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let env = sub.rx.recv().await.expect("session event stream open");
            if let DaemonEvent::TurnTextDelta { delta, .. } = env.event
                && delta == expected_delta
            {
                return;
            }
        }
    })
    .await
    .expect("timed out waiting for TurnTextDelta marker");
}

async fn wait_all_drivers_idle(state: &Arc<DaemonState>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let info = rpc_ok(state, "daemon.info", json!({})).await;
            if info["active_turns"].as_u64() == Some(0) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("timed out waiting for active_turns == 0");
}

/// 1. Mid-stream cancel after observed usage `[21]` at `max_total_tokens = 21`:
///    RPC summary = 21, project budget spent = 21, Aborted telemetry = 21, zero partial
///    AssistantTurn, and next prompt fails closed on budget cap (zero extra model call).
#[tokio::test]
async fn cancel_after_observed_usage_21_bills_all_surfaces_and_blocks_next_prompt() {
    let marker = "CANCEL_MARKER_21";
    let model = Arc::new(CountingScriptedModel::new(vec![
        ScriptedTurn::HoldOpen(vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(21, 15, 4, 6))),
            Ok(ModelStreamEvent::TextDelta {
                text: marker.to_owned(),
                thought_signature: None,
            }),
        ]),
        ScriptedTurn::Complete(vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "must-not-run".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(20, 15, 0, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]),
    ]));
    let (tmp, state, _process, coord_sid) =
        setup_project_swarm_session(model.clone(), "p17-cancel-21", 21).await;

    let mut sub = state.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "start turn", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    rpc_ok(
        &state,
        "session.cancel",
        json!({ "session_id": coord_sid, "reason": "user-cancel-21" }),
    )
    .await;

    let prompt_res = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("prompt RPC must settle immediately on cancel")
        .expect("prompt task join");
    assert_eq!(prompt_res["summary"]["cancelled"], json!(true));
    assert_eq!(
        prompt_res["summary"]["total_usage"]["total_tokens"],
        json!(21)
    );
    assert_eq!(
        prompt_res["summary"]["total_usage"]["prompt_tokens"],
        json!(15)
    );
    assert_eq!(
        prompt_res["summary"]["total_usage"]["cached_tokens"],
        json!(4)
    );
    assert_eq!(
        prompt_res["summary"]["total_usage"]["output_tokens"],
        json!(6)
    );

    assert_eq!(
        project_spent_tokens(&state, "p17-cancel-21").await,
        (21, 15, 6)
    );

    let rows = telemetry_rows(&state, &coord_sid).await;
    let latest = rows.last().expect("aborted telemetry row");
    assert_eq!(latest.outcome, SessionOutcome::Aborted);
    assert_eq!(latest.total_tokens, 21);
    assert_eq!(latest.prompt_tokens, 15);
    assert_eq!(latest.cached_tokens, 4);
    assert_eq!(latest.output_tokens, 6);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-cancel-21");
    let entries = read_session_entries(&jsonl_path);
    assert_eq!(
        count_assistant_turns(&entries),
        0,
        "no partial AssistantTurn"
    );
    assert_eq!(
        count_cancelled_entries(&entries),
        1,
        "exactly one Cancelled entry"
    );
    let raw_jsonl = fs::read_to_string(&jsonl_path).expect("raw session jsonl");
    assert!(!raw_jsonl.contains(marker), "partial text must not persist");

    // Next prompt MUST fail closed on budget cap with ZERO extra model calls.
    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "must fail closed", "wait": true }),
    )
    .await;
    assert_budget_exceeded(&err);
    assert_eq!(
        model.call_count(),
        1,
        "exhausted cap must block model dispatch"
    );

    state.shutdown().await;
}

/// 2. Mid-stream cancel after cumulative `[17, 21]` + buffered tool call:
///    only latest cumulative `21` is billed ONCE across summary/budget/telemetry, zero tool
///    execution, zero partial AssistantTurn, next prompt blocked by cap.
#[tokio::test]
async fn cancel_after_cumulative_17_21_and_buffered_tool_bills_21_once_and_skips_tool() {
    let marker = "CANCEL_MARKER_CUMULATIVE_TOOL";
    let model = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::HoldOpen(
        vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(17, 13, 2, 4))),
            Ok(ModelStreamEvent::Usage(usage_with_total(21, 15, 3, 6))),
            Ok(ModelStreamEvent::ToolCall(make_bash_call(
                "call_buffered_1",
                "echo MUST_NOT_EXECUTE",
            ))),
            Ok(ModelStreamEvent::TextDelta {
                text: marker.to_owned(),
                thought_signature: None,
            }),
        ],
    )]));
    let (tmp, state, process, coord_sid) =
        setup_project_swarm_session(model.clone(), "p17-cancel-cumul", 21).await;

    let mut sub = state.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "run buffered tool", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    rpc_ok(
        &state,
        "session.cancel",
        json!({ "session_id": coord_sid, "reason": "user-cancel-cumul" }),
    )
    .await;

    let prompt_res = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("prompt settles on cancel")
        .expect("join");
    assert_eq!(prompt_res["summary"]["cancelled"], json!(true));
    assert_eq!(prompt_res["summary"]["tool_calls_executed"], json!(0));
    assert_eq!(
        prompt_res["summary"]["total_usage"]["total_tokens"],
        json!(21)
    );

    assert!(
        process.commands().is_empty(),
        "buffered tool call MUST NOT execute on mid-stream cancel"
    );
    assert_eq!(
        project_spent_tokens(&state, "p17-cancel-cumul").await,
        (21, 15, 6)
    );

    let rows = telemetry_rows(&state, &coord_sid).await;
    let latest = rows.last().expect("aborted telemetry row");
    assert_eq!(latest.outcome, SessionOutcome::Aborted);
    assert_eq!(latest.total_tokens, 21);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-cancel-cumul");
    let entries = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries), 0);

    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "blocked after 21", "wait": true }),
    )
    .await;
    assert_budget_exceeded(&err);
    assert_eq!(model.call_count(), 1);

    state.shutdown().await;
}

/// 3. Mid-stream cancel after `[17]` below cap `21`:
///    `17` billed ONCE across summary/budget/telemetry, next prompt permitted and cumulative
///    totals add cleanly (`17 + 20 = 37`), then 3rd prompt blocked.
#[tokio::test]
async fn cancel_after_17_below_cap_21_bills_17_and_permits_next_prompt() {
    let marker = "CANCEL_MARKER_17";
    let model = Arc::new(CountingScriptedModel::new(vec![
        ScriptedTurn::HoldOpen(vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(17, 12, 3, 5))),
            Ok(ModelStreamEvent::TextDelta {
                text: marker.to_owned(),
                thought_signature: None,
            }),
        ]),
        ScriptedTurn::Complete(vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "turn-2-complete".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(20, 15, 5, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]),
    ]));
    let (tmp, state, _process, coord_sid) =
        setup_project_swarm_session(model.clone(), "p17-cancel-17", 21).await;

    let mut sub = state.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "turn 1", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    rpc_ok(
        &state,
        "session.cancel",
        json!({ "session_id": coord_sid, "reason": "cancel-17" }),
    )
    .await;

    let res1 = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("turn 1 settles")
        .expect("join");
    assert_eq!(res1["summary"]["cancelled"], json!(true));
    assert_eq!(res1["summary"]["total_usage"]["total_tokens"], json!(17));
    assert_eq!(
        project_spent_tokens(&state, "p17-cancel-17").await,
        (17, 12, 5)
    );

    let rows1 = telemetry_rows(&state, &coord_sid).await;
    let latest1 = rows1.last().expect("aborted row");
    assert_eq!(latest1.outcome, SessionOutcome::Aborted);
    assert_eq!(latest1.total_tokens, 17);

    // Turn 2 permitted (17 < 21) -> cumulative 37.
    let res2 = rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "turn 2", "wait": true }),
    )
    .await;
    assert_eq!(res2["summary"]["cancelled"], json!(false));
    assert_eq!(res2["summary"]["total_usage"]["total_tokens"], json!(20));
    assert_eq!(
        project_spent_tokens(&state, "p17-cancel-17").await,
        (37, 27, 10)
    );

    let rows2 = telemetry_rows(&state, &coord_sid).await;
    let latest2 = rows2.last().expect("completed row");
    assert_eq!(latest2.outcome, SessionOutcome::Completed);
    assert_eq!(latest2.total_tokens, 37);
    assert_eq!(latest2.prompt_tokens, 27);
    assert_eq!(latest2.cached_tokens, 8);
    assert_eq!(latest2.output_tokens, 10);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-cancel-17");
    let entries = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries), 1);

    // Turn 3 blocked (37 >= 21).
    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "turn 3", "wait": true }),
    )
    .await;
    assert_budget_exceeded(&err);
    assert_eq!(model.call_count(), 2);

    state.shutdown().await;
}

/// 4. Controls: cancel before any usage (`[]`) stays `0` and allows next prompt; normal `STOP`
///    (`[21]`) bills `21` and blocks next prompt.
#[tokio::test]
async fn cancel_before_usage_stays_zero_and_normal_stop_control_bills_21() {
    let marker = "CANCEL_MARKER_ZERO";
    let model = Arc::new(CountingScriptedModel::new(vec![
        ScriptedTurn::HoldOpen(vec![Ok(ModelStreamEvent::TextDelta {
            text: marker.to_owned(),
            thought_signature: None,
        })]),
        ScriptedTurn::Complete(vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "normal-stop-21".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(21, 16, 4, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]),
    ]));
    let (tmp, state, _process, coord_sid) =
        setup_project_swarm_session(model.clone(), "p17-cancel-zero", 21).await;

    let mut sub = state.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "turn zero", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    rpc_ok(
        &state,
        "session.cancel",
        json!({ "session_id": coord_sid, "reason": "cancel-before-usage" }),
    )
    .await;

    let res1 = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("turn zero settles")
        .expect("join");
    assert_eq!(res1["summary"]["cancelled"], json!(true));
    assert_eq!(res1["summary"]["total_usage"]["total_tokens"], json!(0));
    assert_eq!(
        project_spent_tokens(&state, "p17-cancel-zero").await,
        (0, 0, 0)
    );

    let rows1 = telemetry_rows(&state, &coord_sid).await;
    let latest1 = rows1.last().expect("zero aborted row");
    assert_eq!(latest1.outcome, SessionOutcome::Aborted);
    assert_eq!(latest1.total_tokens, 0);

    // Control: normal STOP bills 21 and blocks subsequent prompt.
    let res2 = rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "normal stop", "wait": true }),
    )
    .await;
    assert_eq!(res2["summary"]["cancelled"], json!(false));
    assert_eq!(res2["summary"]["total_usage"]["total_tokens"], json!(21));
    assert_eq!(
        project_spent_tokens(&state, "p17-cancel-zero").await,
        (21, 16, 5)
    );

    let rows2 = telemetry_rows(&state, &coord_sid).await;
    let latest2 = rows2.last().expect("completed row");
    assert_eq!(latest2.outcome, SessionOutcome::Completed);
    assert_eq!(latest2.total_tokens, 21);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-cancel-zero");
    let entries = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries), 1);

    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "blocked after stop", "wait": true }),
    )
    .await;
    assert_budget_exceeded(&err);
    assert_eq!(model.call_count(), 2);

    state.shutdown().await;
}

/// 5. Prior persisted tool iteration + mid-stream cancelled 2nd iteration in the SAME turn:
///    iteration 1's persisted usage (15) + iteration 2's observed unpersisted usage (normalized
///    `total_tokens: 0` -> `7 + 3 = 10`) = exact 25 across summary/budget/telemetry with ZERO
///    double-counting across subsequent turns!
#[tokio::test]
async fn prior_persisted_tool_iteration_plus_cancelled_second_iteration_has_zero_double_count() {
    let marker = "ITER2_CANCEL_MARKER";
    let model = Arc::new(CountingScriptedModel::new(vec![
        // Iteration 1 of Turn 1: persisted tool call with usage 15.
        ScriptedTurn::Complete(vec![
            Ok(ModelStreamEvent::ToolCall(make_bash_call(
                "call_iter1",
                "echo iter1",
            ))),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(15, 10, 2, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]),
        // Iteration 2 of Turn 1: observed usage with `total_tokens: 0` fallback (7 + 3 = 10), then held open.
        ScriptedTurn::HoldOpen(vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(0, 7, 1, 3))),
            Ok(ModelStreamEvent::TextDelta {
                text: marker.to_owned(),
                thought_signature: None,
            }),
        ]),
        // Turn 2: normal completion with usage 12.
        ScriptedTurn::Complete(vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "turn-2-after-multi-iter".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(12, 8, 2, 4)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]),
    ]));
    let (tmp, state, process, coord_sid) =
        setup_project_swarm_session(model.clone(), "p17-multi-iter", 100).await;

    let mut sub = state.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "multi iter turn", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    rpc_ok(
        &state,
        "session.cancel",
        json!({ "session_id": coord_sid, "reason": "cancel-iter2" }),
    )
    .await;

    let res1 = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("multi-iter turn settles")
        .expect("join");
    assert_eq!(res1["summary"]["cancelled"], json!(true));
    assert_eq!(res1["summary"]["model_turns"], json!(1));
    assert_eq!(res1["summary"]["tool_calls_executed"], json!(1));
    assert_eq!(res1["summary"]["total_usage"]["total_tokens"], json!(25));
    assert_eq!(res1["summary"]["total_usage"]["prompt_tokens"], json!(17));
    assert_eq!(res1["summary"]["total_usage"]["output_tokens"], json!(8));
    assert_eq!(process.commands(), vec!["echo iter1".to_owned()]);

    assert_eq!(
        project_spent_tokens(&state, "p17-multi-iter").await,
        (25, 17, 8)
    );

    let rows1 = telemetry_rows(&state, &coord_sid).await;
    let latest1 = rows1.last().expect("aborted multi-iter row");
    assert_eq!(latest1.outcome, SessionOutcome::Aborted);
    assert_eq!(latest1.total_tokens, 25);
    assert_eq!(latest1.prompt_tokens, 17);
    assert_eq!(latest1.cached_tokens, 3);
    assert_eq!(latest1.output_tokens, 8);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-multi-iter");
    let entries = read_session_entries(&jsonl_path);
    assert_eq!(
        count_assistant_turns(&entries),
        1,
        "only iteration 1 persisted"
    );
    let raw = fs::read_to_string(&jsonl_path).expect("raw jsonl");
    assert!(
        !raw.contains(marker),
        "iteration 2 partial text must not persist"
    );

    // Turn 2 adds 12 -> total 37 across budget and telemetry (no double-count of iteration 1 or 2).
    let res2 = rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "turn 2", "wait": true }),
    )
    .await;
    assert_eq!(res2["summary"]["total_usage"]["total_tokens"], json!(12));
    assert_eq!(
        project_spent_tokens(&state, "p17-multi-iter").await,
        (37, 25, 12)
    );

    let rows2 = telemetry_rows(&state, &coord_sid).await;
    let latest2 = rows2.last().expect("completed row");
    assert_eq!(latest2.outcome, SessionOutcome::Completed);
    assert_eq!(latest2.total_tokens, 37);
    assert_eq!(latest2.prompt_tokens, 25);
    assert_eq!(latest2.cached_tokens, 5);
    assert_eq!(latest2.output_tokens, 12);

    state.shutdown().await;
}

#[tokio::test]
async fn mixed_provider_totals_use_the_fallback_per_persisted_or_failed_attempt() {
    let first = usage_with_total(0, 10, 2, 5);
    let second = usage_with_total(17, 7, 1, 3);
    for retry in [false, true] {
        let attempts = if retry {
            vec![
                ScriptedTurn::Complete(vec![
                    Ok(ModelStreamEvent::Usage(first)),
                    Err(CoreError::Model("HTTP 503 service unavailable".to_owned())),
                ]),
                ScriptedTurn::Complete(vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "retry succeeded".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        usage: Some(second),
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ]),
            ]
        } else {
            vec![
                ScriptedTurn::Complete(vec![
                    Ok(ModelStreamEvent::ToolCall(make_bash_call(
                        "tool", "echo ok",
                    ))),
                    Ok(ModelStreamEvent::Done {
                        usage: Some(first),
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ]),
                ScriptedTurn::HoldOpen(vec![
                    Ok(ModelStreamEvent::Usage(second)),
                    Ok(ModelStreamEvent::TextDelta {
                        text: "cancel here".to_owned(),
                        thought_signature: None,
                    }),
                ]),
            ]
        };
        let model = Arc::new(CountingScriptedModel::new(attempts));
        let slug = "mixed-usage";
        let (tmp, state, process, sid) = setup_project_swarm_session(model.clone(), slug, 32).await;
        let mut sub =
            state.subscribe_events(EventScope::Session(SessionId::from(sid.as_str())), None);
        let prompt = rpc_ok(
            &state,
            "session.prompt",
            json!({ "session_id": sid, "text": "mixed usage", "wait": true }),
        );
        let cancel = async {
            if !retry {
                wait_for_text_delta(&mut sub, "cancel here").await;
                rpc_ok(&state, "session.cancel", json!({ "session_id": sid })).await;
            }
        };
        let (response, ()) = tokio::join!(prompt, cancel);
        assert_eq!(response["summary"]["cancelled"], !retry);
        assert_eq!(response["summary"]["total_usage"]["total_tokens"], 32);
        assert_eq!(project_spent_tokens(&state, slug).await, (32, 17, 8));
        let rows = telemetry_rows(&state, &sid).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].total_tokens, 32);
        assert_eq!(rows[0].cached_tokens, 3);
        assert_eq!(process.commands().len(), usize::from(!retry));
        let entries = read_session_entries(&coordinator_session_jsonl_path(tmp.path(), slug));
        let raw: Vec<_> = entries
            .iter()
            .filter_map(|entry| match entry.kind {
                EntryKind::AssistantTurn { usage, .. } => usage,
                _ => None,
            })
            .collect();
        assert_eq!(raw, [if retry { second } else { first }]);
        let err = rpc_err(
            &state,
            "session.prompt",
            json!({ "session_id": sid, "text": "over cap", "wait": true }),
        )
        .await;
        assert_budget_exceeded(&err);
        assert_eq!(model.call_count(), 2);
        state.shutdown().await;
    }
}

/// 6. Active-turn drain interruption (`timeout_ms: 0`, `evict_stuck_then_interrupt_active`) after
///    cumulative `[17, 21]` with `cap = 21`:
///    - Daemon 1: `21` billed ONCE across RPC summary, project budget, and telemetry; `run_existing_head`
///      saved in `drain_revive.json` with ZERO partial `AssistantTurn` and ZERO `Cancelled` entry.
///    - Daemon 2 restart revival: fails closed on budget cap with ZERO extra model call!
#[tokio::test]
async fn drain_interrupt_cumulative_17_21_at_cap_21_bills_once_and_restart_revival_fails_closed() {
    let marker = "DRAIN_MARKER_21";
    let model1 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::HoldOpen(
        vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(17, 13, 2, 4))),
            Ok(ModelStreamEvent::Usage(usage_with_total(21, 15, 3, 6))),
            Ok(ModelStreamEvent::TextDelta {
                text: marker.to_owned(),
                thought_signature: None,
            }),
        ],
    )]));
    let (tmp, state1, _process1, coord_sid) =
        setup_project_swarm_session(model1.clone(), "p17-drain-21", 21).await;

    let mut sub = state1.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state1);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "drain capped turn", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    let drain_res = rpc_ok(
        &state1,
        "daemon.drain",
        json!({
            "timeout_ms": 0,
            "policy": "evict_stuck_then_interrupt_active"
        }),
    )
    .await;
    assert_eq!(drain_res["drained"], json!(true));

    let prompt_res = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("prompt settles on drain")
        .expect("join");
    assert_eq!(prompt_res["summary"]["cancelled"], json!(true));
    assert_eq!(
        prompt_res["summary"]["total_usage"]["total_tokens"],
        json!(21)
    );

    assert_eq!(
        project_spent_tokens(&state1, "p17-drain-21").await,
        (21, 15, 6)
    );

    let rows1 = telemetry_rows(&state1, &coord_sid).await;
    let latest1 = rows1.last().expect("drain aborted telemetry");
    assert_eq!(latest1.outcome, SessionOutcome::Aborted);
    assert_eq!(latest1.total_tokens, 21);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-drain-21");
    let entries1 = read_session_entries(&jsonl_path);
    assert_eq!(
        count_assistant_turns(&entries1),
        0,
        "no partial AssistantTurn"
    );
    assert_eq!(
        count_cancelled_entries(&entries1),
        0,
        "drain interrupt MUST NOT write EntryKind::Cancelled"
    );

    let revive_raw = fs::read_to_string(tmp.path().join(DRAIN_REVIVE_FILENAME))
        .expect("drain_revive.json written");
    let revive_json: Value = serde_json::from_str(&revive_raw).expect("parse drain_revive.json");
    let revive_entries = revive_json["entries"].as_array().expect("entries array");
    let coord_entry = revive_entries
        .iter()
        .find(|e| e["session_id"].as_str() == Some(coord_sid.as_str()))
        .expect("coordinator entry in drain_revive.json");
    let pending_work = coord_entry["pending_work"]
        .as_array()
        .expect("pending_work");
    assert_eq!(pending_work.len(), 1, "exactly one saved pending_work item");
    assert_eq!(pending_work[0]["kind"], json!("run_existing_head"));

    state1.shutdown().await;

    // Boot Daemon 2 on same home: revival MUST fail closed on budget cap (0 model calls!).
    let model2 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::Complete(
        vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "should-never-replay".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(20, 15, 0, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ],
    )]));
    let process2 = Arc::new(RecordingProcessRunner::default());
    let state2 = init_daemon(tmp.path(), model2.clone(), process2).await;
    wait_all_drivers_idle(&state2).await;

    assert_eq!(
        model2.call_count(),
        0,
        "revival MUST fail closed on exhausted cap with ZERO extra model calls"
    );
    assert_eq!(
        project_spent_tokens(&state2, "p17-drain-21").await,
        (21, 15, 6)
    );

    let rows2 = telemetry_rows(&state2, &coord_sid).await;
    let latest2 = rows2.last().expect("post-revival telemetry");
    assert_eq!(latest2.total_tokens, 21);

    let entries2 = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries2), 0);

    state2.shutdown().await;
}

/// 7. Active-turn drain interruption after `[17]` with `cap = 21`:
///    `17` is billed ONCE on Daemon 1, then Daemon 2 legitimately replays `run_existing_head`
///    and completes with cumulative total `37` (`17 -> 37`) across project budget and telemetry!
#[tokio::test]
async fn drain_interrupt_17_below_cap_21_stays_billed_across_restart_replay_17_to_37() {
    let marker = "DRAIN_MARKER_17";
    let model1 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::HoldOpen(
        vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(17, 12, 3, 5))),
            Ok(ModelStreamEvent::TextDelta {
                text: marker.to_owned(),
                thought_signature: None,
            }),
        ],
    )]));
    let (tmp, state1, _process1, coord_sid) =
        setup_project_swarm_session(model1.clone(), "p17-drain-17", 21).await;

    let mut sub = state1.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state1);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "drain replay 17", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    let drain_res = rpc_ok(
        &state1,
        "daemon.drain",
        json!({
            "timeout_ms": 0,
            "policy": "evict_stuck_then_interrupt_active"
        }),
    )
    .await;
    assert_eq!(drain_res["drained"], json!(true));

    let prompt_res = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("prompt settles on drain")
        .expect("join");
    assert_eq!(prompt_res["summary"]["cancelled"], json!(true));
    assert_eq!(
        prompt_res["summary"]["total_usage"]["total_tokens"],
        json!(17)
    );
    assert_eq!(
        project_spent_tokens(&state1, "p17-drain-17").await,
        (17, 12, 5)
    );

    let rows1 = telemetry_rows(&state1, &coord_sid).await;
    let latest1 = rows1.last().expect("drain aborted telemetry");
    assert_eq!(latest1.outcome, SessionOutcome::Aborted);
    assert_eq!(latest1.total_tokens, 17);

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-drain-17");
    let entries1 = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries1), 0);
    assert_eq!(count_cancelled_entries(&entries1), 0);

    state1.shutdown().await;

    let telemetry_path = tmp.path().join("telemetry/sessions.jsonl");
    let before_replay = fs::read(&telemetry_path).unwrap();
    let durable: SessionMetrics = serde_json::from_slice(&before_replay).unwrap();
    assert_eq!(durable.total_tokens, 17);

    // Boot Daemon 2: replays legitimately and reaches cumulative 37 (17 + 20).
    let model2 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::Complete(
        vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "replayed-after-17".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(20, 15, 5, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ],
    )]));
    let process2 = Arc::new(RecordingProcessRunner::default());
    let state2 = init_daemon(tmp.path(), model2.clone(), process2).await;
    wait_all_drivers_idle(&state2).await;

    assert_eq!(model2.call_count(), 1, "must replay once when 17 < 21");
    assert_eq!(
        project_spent_tokens(&state2, "p17-drain-17").await,
        (37, 27, 10)
    );

    let rows2 = telemetry_rows(&state2, &coord_sid).await;
    let latest2 = rows2.last().expect("completed replay telemetry");
    assert_eq!(latest2.outcome, SessionOutcome::Completed);
    assert_eq!(latest2.total_tokens, 37);
    assert_eq!(latest2.prompt_tokens, 27);
    assert_eq!(latest2.cached_tokens, 8);
    assert_eq!(latest2.output_tokens, 10);

    let entries2 = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries2), 1);

    state2.shutdown().await;

    // Reconstruct a crash after the replay committed its AssistantTurn and project spend
    // but before its telemetry append. Only the original 17-token snapshot is durable.
    fs::write(&telemetry_path, before_replay).unwrap();
    let model3 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::Complete(
        vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "no new usage".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            }),
        ],
    )]));
    let state3 = init_daemon(
        tmp.path(),
        model3.clone(),
        Arc::new(RecordingProcessRunner::default()),
    )
    .await;
    rpc_ok(
        &state3,
        "project.update",
        json!({ "slug": "p17-drain-17", "max_total_tokens": 100 }),
    )
    .await;
    rpc_ok(
        &state3,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "after replay crash", "wait": true }),
    )
    .await;
    assert_eq!(model3.call_count(), 1);
    assert_eq!(
        project_spent_tokens(&state3, "p17-drain-17").await,
        (37, 27, 10)
    );
    let result = rpc_ok(
        &state3,
        "telemetry.sessions",
        json!({ "session_id": coord_sid }),
    )
    .await;
    let rows = result["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row.get("unpersisted_usage").is_none())
    );
    let recovered: SessionMetrics = serde_json::from_value(rows[1].clone()).unwrap();
    assert_eq!(recovered.total_tokens, 37);
    assert_eq!(recovered.prompt_tokens, 27);
    assert_eq!(recovered.cached_tokens, 8);
    assert_eq!(recovered.output_tokens, 10);
    assert!((recovered.cache_hit_ratio - 8.0 / 27.0).abs() < 1e-9);
    state3.shutdown().await;
}

/// 8. Active-turn drain interruption with ZERO observed usage (`[]`):
///    `0` on Daemon 1, replays cleanly on Daemon 2 to `20` (`0 -> 20`).
#[tokio::test]
async fn drain_interrupt_zero_usage_replays_normally_0_to_20() {
    let marker = "DRAIN_MARKER_ZERO";
    let model1 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::HoldOpen(
        vec![Ok(ModelStreamEvent::TextDelta {
            text: marker.to_owned(),
            thought_signature: None,
        })],
    )]));
    let (tmp, state1, _process1, coord_sid) =
        setup_project_swarm_session(model1.clone(), "p17-drain-zero", 21).await;

    let mut sub = state1.subscribe_events(
        EventScope::Session(SessionId::from(coord_sid.as_str())),
        None,
    );
    let state_bg = Arc::clone(&state1);
    let sid_bg = coord_sid.clone();
    let prompt_task = tokio::spawn(async move {
        rpc_ok(
            &state_bg,
            "session.prompt",
            json!({ "session_id": sid_bg, "text": "drain replay zero", "wait": true }),
        )
        .await
    });

    wait_for_text_delta(&mut sub, marker).await;
    let drain_res = rpc_ok(
        &state1,
        "daemon.drain",
        json!({
            "timeout_ms": 0,
            "policy": "evict_stuck_then_interrupt_active"
        }),
    )
    .await;
    assert_eq!(drain_res["drained"], json!(true));

    let prompt_res = tokio::time::timeout(Duration::from_secs(5), prompt_task)
        .await
        .expect("prompt settles on drain")
        .expect("join");
    assert_eq!(prompt_res["summary"]["cancelled"], json!(true));
    assert_eq!(
        prompt_res["summary"]["total_usage"]["total_tokens"],
        json!(0)
    );
    assert_eq!(
        project_spent_tokens(&state1, "p17-drain-zero").await,
        (0, 0, 0)
    );

    let jsonl_path = coordinator_session_jsonl_path(tmp.path(), "p17-drain-zero");
    let entries1 = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries1), 0);
    assert_eq!(count_cancelled_entries(&entries1), 0);

    state1.shutdown().await;

    // Boot Daemon 2: replays normally (`0 -> 20`).
    let model2 = Arc::new(CountingScriptedModel::new(vec![ScriptedTurn::Complete(
        vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "replayed-after-zero".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage_with_total(20, 15, 5, 5)),
                finish_reason: Some("STOP".to_owned()),
            }),
        ],
    )]));
    let process2 = Arc::new(RecordingProcessRunner::default());
    let state2 = init_daemon(tmp.path(), model2.clone(), process2).await;
    wait_all_drivers_idle(&state2).await;

    assert_eq!(model2.call_count(), 1);
    assert_eq!(
        project_spent_tokens(&state2, "p17-drain-zero").await,
        (20, 15, 5)
    );

    let rows2 = telemetry_rows(&state2, &coord_sid).await;
    let latest2 = rows2.last().expect("completed replay telemetry");
    assert_eq!(latest2.outcome, SessionOutcome::Completed);
    assert_eq!(latest2.total_tokens, 20);

    let entries2 = read_session_entries(&jsonl_path);
    assert_eq!(count_assistant_turns(&entries2), 1);

    state2.shutdown().await;
}

/// 9. Deterministic test of Exit (b) (`take_cancel_with_kind()` AFTER `stream.next()` yields an
///    item) in `AgentLoop::run_pending_inner` for BOTH normal cancel and drain-interrupt cancel!
///    Verifies `normalize_attempt_usage_total` (`total_tokens: 0` -> `prompt + output`), exact
///    `total_usage` and `unpersisted_usage`, zero partial `AssistantTurn`, and proper
///    `DrainInterruptPhase::PurePreTool` / `EntryKind::Cancelled` semantics.
#[tokio::test]
async fn agent_loop_after_next_item_cancel_exit_accounts_usage_for_normal_and_drain() {
    struct CancelOnItemStream {
        step: usize,
        control: AgentControlHandle,
        is_drain: bool,
    }

    impl Stream for CancelOnItemStream {
        type Item = CoreResult<ModelStreamEvent>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let step = self.step;
            self.step += 1;
            match step {
                0 => Poll::Ready(Some(Ok(ModelStreamEvent::Usage(usage_with_total(
                    17, 13, 2, 4,
                ))))),
                // Cumulative frame with `total_tokens: 0` to verify `normalize_attempt_usage_total`.
                1 => Poll::Ready(Some(Ok(ModelStreamEvent::Usage(usage_with_total(
                    0, 15, 3, 6,
                ))))),
                // Arm cancel INSIDE `poll_next` BEFORE returning Ready so `select_biased!` takes
                // `next_fut` and `run_pending_inner` deterministically hits the post-item
                // `take_cancel_with_kind()` exit (Exit b)!
                2 => {
                    if self.is_drain {
                        self.control.request_drain_interrupt();
                    } else {
                        self.control
                            .request_cancel(Some("post-item-cancel".to_owned()));
                    }
                    Poll::Ready(Some(Ok(ModelStreamEvent::TextDelta {
                        text: "MUST_NOT_BE_PROCESSED".to_owned(),
                        thought_signature: None,
                    })))
                }
                _ => Poll::Ready(None),
            }
        }
    }

    struct PostItemCancelModel {
        control: Mutex<Option<AgentControlHandle>>,
        is_drain: bool,
    }

    #[async_trait]
    impl ModelClient for PostItemCancelModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
            let control = self
                .control
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
                .expect("control wired");
            Ok(Box::pin(CancelOnItemStream {
                step: 0,
                control,
                is_drain: self.is_drain,
            }))
        }
    }

    for is_drain in [false, true] {
        let tmp = TempDir::new().expect("tempdir");
        let session_path = tmp.path().join(format!("p17-exit-b-{is_drain}.jsonl"));
        let logs_dir = tmp.path().join("logs");
        let sock_path = tmp.path().join("daemon.sock");
        let model = Arc::new(PostItemCancelModel {
            control: Mutex::new(None),
            is_drain,
        });
        let deps = AgentRuntimeDeps {
            clock: Arc::new(SystemClock),
            rng: Arc::new(SystemRng),
            fs: Arc::new(OsWorkspaceFs::new()),
            process: Arc::new(RecordingProcessRunner::default()),
            model: model.clone(),
        };
        let cfg = AgentLoopConfig::new(
            session_path.to_string_lossy(),
            tmp.path().to_string_lossy(),
            logs_dir.to_string_lossy(),
            sock_path.to_string_lossy(),
        );
        let mut agent = AgentLoop::create(
            deps,
            cfg,
            Some(SessionId::from(format!("sess-exit-b-{is_drain}"))),
            "p17-exit-b",
            ModelConfig::new("gemini-2.5-pro"),
            None,
        )
        .await
        .expect("create agent");

        *model.control.lock().unwrap_or_else(|p| p.into_inner()) = Some(agent.control_handle());

        let summary = agent
            .submit_prompt("trigger exit b", PromptMode::Normal)
            .await
            .expect("cancelled cleanly");

        assert!(summary.cancelled);
        assert_eq!(summary.final_state, SessionState::Idle);
        let expected = usage_with_total(21, 15, 3, 6);
        assert_eq!(
            summary.total_usage, expected,
            "Exit (b) must normalize and account observed usage into total_usage (is_drain={is_drain})"
        );
        assert_eq!(
            summary.unpersisted_usage, expected,
            "Exit (b) must normalize and account observed usage into unpersisted_usage (is_drain={is_drain})"
        );

        let branch = agent.tree().active_branch().expect("active branch");
        assert!(
            !branch
                .iter()
                .any(|e| matches!(e.kind, EntryKind::AssistantTurn { .. })),
            "no partial AssistantTurn on Exit (b)"
        );
        if is_drain {
            assert_eq!(
                summary.drain_interrupt_phase,
                Some(DrainInterruptPhase::PurePreTool)
            );
            assert!(
                !branch
                    .iter()
                    .any(|e| matches!(e.kind, EntryKind::Cancelled { .. })),
                "drain interrupt on Exit (b) MUST NOT write EntryKind::Cancelled"
            );
        } else {
            assert_eq!(summary.drain_interrupt_phase, None);
            assert!(
                branch
                    .iter()
                    .any(|e| matches!(e.kind, EntryKind::Cancelled { .. })),
                "normal cancel on Exit (b) MUST write EntryKind::Cancelled"
            );
        }
    }
}

mod compaction_usage {
    use super::*;

    fn reply(usage: TokenUsage) -> ScriptedTurn {
        ScriptedTurn::Complete(vec![
            Ok(ModelStreamEvent::Usage(usage_with_total(2, 1, 0, 1))),
            Ok(ModelStreamEvent::TextDelta {
                text: "done".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(usage),
                finish_reason: Some("STOP".to_owned()),
            }),
        ])
    }

    async fn prompt(state: &Arc<DaemonState>, sid: &str) -> Value {
        rpc_ok(
            state,
            "session.prompt",
            json!({ "session_id": sid, "text": "continue", "wait": true }),
        )
        .await
    }

    #[tokio::test]
    async fn idle_compaction_counts_once_across_snapshots_and_restart() {
        let turn = usage_with_total(7_010, 7_000, 6_900, 10);
        let model = Arc::new(CountingScriptedModel::new(vec![
            reply(turn),
            reply(usage_with_total(7_100, 7_000, 0, 100)),
            reply(turn),
            reply(turn),
        ]));
        let slug = "compact-usage";
        let (tmp, state, process, sid) =
            setup_project_swarm_session(model.clone(), slug, 28_130).await;
        prompt(&state, &sid).await;
        let compact = rpc_ok(&state, "session.compact", json!({ "session_id": sid })).await;
        assert_eq!(compact["compacted"], true);
        assert_eq!(
            project_spent_tokens(&state, slug).await,
            (14_110, 14_000, 110)
        );
        assert_eq!(telemetry_rows(&state, &sid).await.len(), 1);
        let response = prompt(&state, &sid).await;
        assert_eq!(response["summary"]["total_usage"], json!(turn));
        let rows = telemetry_rows(&state, &sid).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].total_tokens, 7_010);
        assert_eq!(rows[1].total_tokens, 21_120);
        assert_eq!((rows[1].turns, rows[1].compactions), (2, 1));
        state.shutdown().await;

        let state = init_daemon(tmp.path(), model.clone(), process).await;
        let local = rpc_ok(
            &state,
            "session.compact",
            json!({ "session_id": sid, "keep_recent": 0, "summary": "local" }),
        )
        .await;
        assert_eq!(local["compacted"], true);
        prompt(&state, &sid).await;
        let rows = telemetry_rows(&state, &sid).await;
        assert_eq!(rows.len(), 3);
        let latest = &rows[2];
        assert_eq!((latest.turns, latest.compactions), (3, 2));
        assert_eq!(latest.total_tokens, 28_130);
        assert_eq!(latest.prompt_tokens, 28_000);
        assert_eq!(latest.cached_tokens, 20_700);
        assert_eq!(latest.output_tokens, 130);
        assert!((latest.cache_hit_ratio - 20_700.0 / 28_000.0).abs() < 1e-9);
        let decision =
            epsilon_core::should_reflect(latest, epsilon_proto::ReflectionPolicy::OnAnomaly, None);
        assert_eq!(decision.reasons, ["low_cache_hit_ratio=0.739"]);
        assert_eq!(
            project_spent_tokens(&state, slug).await,
            (28_130, 28_000, 130)
        );
        let err = rpc_err(&state, "session.compact", json!({ "session_id": sid })).await;
        assert_budget_exceeded(&err);
        assert_eq!(model.call_count(), 4);
        state.shutdown().await;
    }

    #[tokio::test]
    async fn failed_compactions_normalize_each_attempt_only_for_the_requesting_session() {
        let turn = usage_with_total(20, 15, 5, 5);
        let model = Arc::new(CountingScriptedModel::new(vec![
            ScriptedTurn::Complete(vec![
                Ok(ModelStreamEvent::Usage(usage_with_total(0, 10, 2, 5))),
                Err(CoreError::Model("stream failed".to_owned())),
            ]),
            ScriptedTurn::Complete(vec![
                Ok(ModelStreamEvent::Usage(usage_with_total(17, 7, 1, 3))),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("MAX_TOKENS".to_owned()),
                }),
            ]),
            ScriptedTurn::Complete(vec![Err(CoreError::Model("no sample".to_owned()))]),
            reply(turn),
            reply(turn),
        ]));
        let tmp = TempDir::new().unwrap();
        let state = init_daemon(tmp.path(), model.clone(), Arc::default()).await;
        for sid in ["source", "other"] {
            rpc_ok(
                &state,
                "session.create",
                json!({ "session_id": sid, "workspace_path": tmp.path() }),
            )
            .await;
        }
        // Neither Session has a Project budget hook.
        for reason in ["stream failed", "MAX_TOKENS", "no sample"] {
            let err = rpc_err(&state, "session.compact", json!({ "session_id": "source" })).await;
            assert!(err.message.contains(reason), "{err:?}");
        }
        prompt(&state, "other").await;
        assert_eq!(telemetry_rows(&state, "other").await[0].total_tokens, 20);
        prompt(&state, "source").await;
        let rows = telemetry_rows(&state, "source").await;
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!((row.turns, row.compactions), (1, 0));
        assert_eq!(row.total_tokens, 15 + 17 + 20);
        assert_eq!(
            (row.prompt_tokens, row.cached_tokens, row.output_tokens),
            (32, 8, 13)
        );
        assert_eq!(model.call_count(), 5);
        state.shutdown().await;
    }

    #[tokio::test]
    async fn deferred_compaction_preserves_cancelled_turn_usage() {
        let model = Arc::new(CountingScriptedModel::new(vec![
            ScriptedTurn::HoldOpen(vec![
                Ok(ModelStreamEvent::Usage(usage_with_total(17, 12, 3, 5))),
                Ok(ModelStreamEvent::TextDelta {
                    text: "busy".to_owned(),
                    thought_signature: None,
                }),
            ]),
            reply(usage_with_total(21, 15, 4, 6)),
            reply(usage_with_total(20, 15, 5, 5)),
        ]));
        let slug = "compact-deferred";
        let (_tmp, state, _process, sid) =
            setup_project_swarm_session(model.clone(), slug, 58).await;
        let mut sub =
            state.subscribe_events(EventScope::Session(SessionId::from(sid.as_str())), None);
        rpc_ok(
            &state,
            "session.prompt",
            json!({ "session_id": sid, "text": "start", "wait": false }),
        )
        .await;
        wait_for_text_delta(&mut sub, "busy").await;
        let compact = rpc_ok(&state, "session.compact", json!({ "session_id": sid })).await;
        assert_eq!(compact["deferred"], true);
        rpc_ok(&state, "session.cancel", json!({ "session_id": sid })).await;
        wait_all_drivers_idle(&state).await;
        assert_eq!(project_spent_tokens(&state, slug).await, (38, 27, 11));
        prompt(&state, &sid).await;
        let rows = telemetry_rows(&state, &sid).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].total_tokens, 17);
        assert_eq!(rows[1].compactions, 1);
        assert_eq!(rows[1].total_tokens, 58);
        assert_eq!(rows[1].cached_tokens, 12);
        assert_eq!(project_spent_tokens(&state, slug).await, (58, 42, 16));
        assert_eq!(model.call_count(), 3);
        state.shutdown().await;
    }
}
