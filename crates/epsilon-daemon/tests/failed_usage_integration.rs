//! End-to-end daemon integration tests for P14: Unpersisted/Failed-Turn & Retry Usage in Session
//! Telemetry (`[D62]`, `[D79]`, `PR-01`, `PR-08`).
//!
//! Uses a real `GeminiClient` against an inert deterministic loopback fake-Gemini HTTP server
//! (and a deterministic in-memory `ModelClient` for `u64::MAX` saturation) plus an in-memory
//! recording `ProcessRunner` — zero live models, credentials, or spend (`[D8]`).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BashRunResult, CoreError, CoreResult, DirtyStatus,
    ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent, ProcessRunner, SalvageReport,
    WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::{DaemonConfig, DaemonState, error_codes};
use epsilon_gemini::{GeminiAuth, GeminiClient, RetryPolicy};
use epsilon_proto::{
    EntryKind, ProjectSlug, RpcError, RpcId, RpcOutcome, RpcRequest, SessionEntry, SessionId,
    SessionMetrics, SessionOutcome, TaskId, TaskInfo, TokenUsage, WorkspaceMode,
};
use futures::channel::mpsc::UnboundedSender;
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn sse_frame(value: &Value) -> String {
    format!("data: {}\r\n\r\n", serde_json::to_string(value).unwrap())
}

fn sse_raw_data(raw: &str) -> String {
    format!("data: {raw}\r\n\r\n")
}

struct FakeGeminiSseServer {
    base_url: String,
    request_count: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl FakeGeminiSseServer {
    async fn start(responses: Vec<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback fake Gemini server");
        let addr = listener.local_addr().expect("local addr");
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        let request_count = Arc::new(AtomicUsize::new(0));
        let request_count_bg = Arc::clone(&request_count);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept = listener.accept() => {
                        let Ok((mut socket, _)) = accept else { break };
                        let queue_req = Arc::clone(&queue);
                        let count_req = Arc::clone(&request_count_bg);
                        tokio::spawn(async move {
                            let mut raw = Vec::new();
                            let mut buf = [0u8; 4096];
                            let header_end = loop {
                                let Ok(n) = socket.read(&mut buf).await else { return };
                                if n == 0 {
                                    return;
                                }
                                raw.extend_from_slice(&buf[..n]);
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                            };
                            let header_str = String::from_utf8_lossy(&raw[..header_end - 4]);
                            let content_length = header_str
                                .split("\r\n")
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            while raw.len() < header_end + content_length {
                                let Ok(n) = socket.read(&mut buf).await else { return };
                                if n == 0 {
                                    break;
                                }
                                raw.extend_from_slice(&buf[..n]);
                            }
                            count_req.fetch_add(1, Ordering::SeqCst);
                            let body = queue_req
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .pop_front()
                                .unwrap_or_else(|| {
                                    sse_frame(&json!({
                                        "candidates": [{
                                            "content": { "role": "model", "parts": [{ "text": "unexpected extra request" }] },
                                            "finishReason": "STOP"
                                        }],
                                        "usageMetadata": { "promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2 }
                                    }))
                                });
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                            let _ = socket.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            request_count,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }
}

impl Drop for FakeGeminiSseServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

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
            tail_output: "p14-tool-ok\n".to_owned(),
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

struct ScriptedModelClient {
    streams: Mutex<VecDeque<Vec<CoreResult<ModelStreamEvent>>>>,
}

impl ScriptedModelClient {
    fn new(streams: Vec<Vec<CoreResult<ModelStreamEvent>>>) -> Self {
        Self {
            streams: Mutex::new(VecDeque::from(streams)),
        }
    }
}

#[async_trait]
impl ModelClient for ScriptedModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let items = self
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front()
            .expect("scripted stream available");
        Ok(Box::pin(stream::iter(items)))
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

async fn init_daemon_for_home(
    home: &Path,
    base_url: &str,
    process: Arc<RecordingProcessRunner>,
) -> Arc<DaemonState> {
    let gemini = Arc::new(
        GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("build GeminiClient")
            .with_retry_policy(RetryPolicy::no_delay(3)),
    );
    let cfg = DaemonConfig::for_home_dir(home)
        .with_model(gemini.clone())
        .with_gemini_client(gemini)
        .with_workspace(Arc::new(StubWorkspace))
        .with_process(process)
        .with_transient_retry_base_backoff_ms(0)
        .with_enable_auto_reflection(false);
    let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");
    state
}

async fn setup_project_swarm_session(
    base_url: &str,
    slug: &str,
) -> (
    TempDir,
    Arc<DaemonState>,
    Arc<RecordingProcessRunner>,
    String,
) {
    let tmp = TempDir::new().expect("tempdir");
    let process = Arc::new(RecordingProcessRunner::default());
    let state = init_daemon_for_home(tmp.path(), base_url, process.clone()).await;

    rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": slug,
            "repo_path": tmp.path().to_string_lossy(),
            "max_total_tokens": 100_000,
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

fn ok_sse(text: &str, prompt: u64, cached: u64, output: u64, total: u64) -> String {
    sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": text }] },
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": prompt,
            "cachedContentTokenCount": cached,
            "candidatesTokenCount": output,
            "totalTokenCount": total
        }
    }))
}

#[tokio::test]
async fn success_then_partial_invalid_schema_error_then_success_accounts_20_41_61() {
    let leaked_partial = "PARTIAL_LEAK_MARKER_SHOULD_NOT_PERSIST";
    let turn1 = ok_sse("Turn 1 complete.", 15, 5, 5, 20);
    // Turn 2: emits partial text + usage 21, then invalid JSON frame triggering MODEL_ERROR (-32015).
    let turn2 = format!(
        "{}{}",
        sse_frame(&json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": leaked_partial }] }
            }],
            "usageMetadata": {
                "promptTokenCount": 18,
                "cachedContentTokenCount": 6,
                "candidatesTokenCount": 3,
                "totalTokenCount": 21
            }
        })),
        sse_raw_data("{invalid-json-schema-mid-stream")
    );
    let turn3 = ok_sse("Turn 3 complete.", 15, 9, 5, 20);

    let server = FakeGeminiSseServer::start(vec![turn1, turn2, turn3]).await;
    let slug = "p14-20-41-61";
    let (tmp, state, _process, sid) = setup_project_swarm_session(server.base_url(), slug).await;

    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": sid, "text": "Turn 1", "wait": true }),
    )
    .await;

    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": sid, "text": "Turn 2", "wait": true }),
    )
    .await;
    assert_eq!(err.code, error_codes::MODEL_ERROR);

    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": sid, "text": "Turn 3", "wait": true }),
    )
    .await;

    let rows = telemetry_rows(&state, &sid).await;
    assert_eq!(
        rows.len(),
        3,
        "expected 3 telemetry snapshots, got {rows:?}"
    );
    let totals: Vec<u64> = rows.iter().map(|r| r.total_tokens).collect();
    assert_eq!(
        totals,
        vec![20, 41, 61],
        "failed turn usage must be preserved across snapshots (got {totals:?})"
    );
    assert_eq!(rows[0].outcome, SessionOutcome::Completed);
    assert_eq!(rows[1].outcome, SessionOutcome::Error);
    assert_eq!(rows[2].outcome, SessionOutcome::Completed);

    // Exact field totals on snapshot 3: prompt=48, cached=20, output=13, total=61.
    assert_eq!(rows[2].prompt_tokens, 48);
    assert_eq!(rows[2].cached_tokens, 20);
    assert_eq!(rows[2].output_tokens, 13);
    assert!((rows[2].cache_hit_ratio - (20.0 / 48.0)).abs() < 1e-9);

    // Project budget [D62] must remain charged exact-once (61 total).
    let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
    assert_eq!(proj["project"]["token_budget"]["spent_total_tokens"], 61);

    // Zero fake AssistantTurn entries and zero leaked partial text in session.jsonl or sessions.jsonl.
    let session_path = coordinator_session_jsonl_path(tmp.path(), slug);
    let session_raw = fs::read_to_string(&session_path).expect("read coordinator.jsonl");
    assert!(
        !session_raw.contains(leaked_partial),
        "partial text from failed turn must never leak into session.jsonl"
    );
    let entries = read_session_entries(&session_path);
    assert_eq!(
        count_assistant_turns(&entries),
        2,
        "only the 2 successful turns may persist AssistantTurn entries"
    );
    let telem_raw = fs::read_to_string(tmp.path().join("telemetry").join("sessions.jsonl"))
        .expect("read sessions.jsonl");
    assert!(
        !telem_raw.contains(leaked_partial),
        "partial text from failed turn must never leak into telemetry/sessions.jsonl"
    );

    // Single blocked turn (23 tokens) must also record total_tokens == 23 (NOT 0).
    let blocked_sse = format!(
        "{}data: [DONE]\r\n\r\n",
        sse_frame(&json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": "SAFETY",
                "blockReasonMessage": "BLOCKED_SECRET_CONTENT"
            },
            "usageMetadata": {
                "promptTokenCount": 23,
                "cachedContentTokenCount": 0,
                "candidatesTokenCount": 0,
                "totalTokenCount": 23
            }
        }))
    );
    let blocked_server = FakeGeminiSseServer::start(vec![blocked_sse]).await;
    let (tmp_b, state_b, _proc_b, sid_b) =
        setup_project_swarm_session(blocked_server.base_url(), "p14-single-blocked").await;
    let err_b = rpc_err(
        &state_b,
        "session.prompt",
        json!({ "session_id": sid_b, "text": "Blocked turn", "wait": true }),
    )
    .await;
    assert_eq!(err_b.code, error_codes::MODEL_ERROR);
    let rows_b = telemetry_rows(&state_b, &sid_b).await;
    assert_eq!(rows_b.len(), 1);
    assert_eq!(rows_b[0].outcome, SessionOutcome::Error);
    assert_eq!(rows_b[0].prompt_tokens, 23);
    assert_eq!(rows_b[0].total_tokens, 23);
    let proj_b = rpc_ok(
        &state_b,
        "project.get",
        json!({ "slug": "p14-single-blocked" }),
    )
    .await;
    assert_eq!(proj_b["project"]["token_budget"]["spent_total_tokens"], 23);
    let entries_b = read_session_entries(&coordinator_session_jsonl_path(
        tmp_b.path(),
        "p14-single-blocked",
    ));
    assert_eq!(count_assistant_turns(&entries_b), 0);
}

#[tokio::test]
async fn truncated_retry_succeeding_and_truncated_retry_then_schema_error() {
    // Case A: Attempt 1 emits usage 21 then truncated stream (no finishReason) ->
    // Attempt 2 succeeds with usage 20 -> telemetry snapshot MUST be 41.
    let truncated_attempt1 = sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "TRUNCATED_PARTIAL_SHOULD_NOT_PERSIST" }] }
        }],
        "usageMetadata": {
            "promptTokenCount": 18,
            "cachedContentTokenCount": 6,
            "candidatesTokenCount": 3,
            "totalTokenCount": 21
        }
    }));
    let retry_attempt2_ok = ok_sse("Recovered after truncated retry.", 15, 5, 5, 20);

    let server_a = FakeGeminiSseServer::start(vec![truncated_attempt1, retry_attempt2_ok]).await;
    let slug_a = "p14-trunc-retry-ok";
    let (tmp_a, state_a, _proc_a, sid_a) =
        setup_project_swarm_session(server_a.base_url(), slug_a).await;

    rpc_ok(
        &state_a,
        "session.prompt",
        json!({ "session_id": sid_a, "text": "Retry me", "wait": true }),
    )
    .await;
    assert_eq!(server_a.request_count(), 2, "expected 1 transient retry");

    let rows_a = telemetry_rows(&state_a, &sid_a).await;
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_a[0].outcome, SessionOutcome::Completed);
    assert_eq!(rows_a[0].prompt_tokens, 33);
    assert_eq!(rows_a[0].cached_tokens, 11);
    assert_eq!(rows_a[0].output_tokens, 8);
    assert_eq!(rows_a[0].total_tokens, 41);
    assert!((rows_a[0].cache_hit_ratio - (11.0 / 33.0)).abs() < 1e-9);

    let proj_a = rpc_ok(&state_a, "project.get", json!({ "slug": slug_a })).await;
    assert_eq!(proj_a["project"]["token_budget"]["spent_total_tokens"], 41);

    let session_path_a = coordinator_session_jsonl_path(tmp_a.path(), slug_a);
    let raw_a = fs::read_to_string(&session_path_a).expect("read coordinator.jsonl");
    assert!(!raw_a.contains("TRUNCATED_PARTIAL_SHOULD_NOT_PERSIST"));
    assert_eq!(
        count_assistant_turns(&read_session_entries(&session_path_a)),
        1
    );

    // Case B: Attempt 1 truncated (usage 21) -> Attempt 2 invalid schema error (usage 19) ->
    // telemetry snapshot MUST be 40 with outcome Error and 0 AssistantTurns.
    let truncated_b1 = sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "partial b1" }] }
        }],
        "usageMetadata": {
            "promptTokenCount": 19,
            "cachedContentTokenCount": 4,
            "candidatesTokenCount": 2,
            "totalTokenCount": 21
        }
    }));
    let schema_err_b2 = format!(
        "{}{}",
        sse_frame(&json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "partial b2" }] }
            }],
            "usageMetadata": {
                "promptTokenCount": 17,
                "cachedContentTokenCount": 5,
                "candidatesTokenCount": 2,
                "totalTokenCount": 19
            }
        })),
        sse_raw_data("{bad-schema-attempt-2")
    );
    let server_b = FakeGeminiSseServer::start(vec![truncated_b1, schema_err_b2]).await;
    let slug_b = "p14-trunc-retry-err";
    let (tmp_b, state_b, _proc_b, sid_b) =
        setup_project_swarm_session(server_b.base_url(), slug_b).await;

    let err_b = rpc_err(
        &state_b,
        "session.prompt",
        json!({ "session_id": sid_b, "text": "Retry then fail", "wait": true }),
    )
    .await;
    assert_eq!(err_b.code, error_codes::MODEL_ERROR);
    assert_eq!(server_b.request_count(), 2);

    let rows_b = telemetry_rows(&state_b, &sid_b).await;
    assert_eq!(rows_b.len(), 1);
    assert_eq!(rows_b[0].outcome, SessionOutcome::Error);
    assert_eq!(rows_b[0].prompt_tokens, 36);
    assert_eq!(rows_b[0].cached_tokens, 9);
    assert_eq!(rows_b[0].output_tokens, 4);
    assert_eq!(rows_b[0].total_tokens, 40);
    assert!((rows_b[0].cache_hit_ratio - (9.0 / 36.0)).abs() < 1e-9);

    let proj_b = rpc_ok(&state_b, "project.get", json!({ "slug": slug_b })).await;
    assert_eq!(proj_b["project"]["token_budget"]["spent_total_tokens"], 40);
    assert_eq!(
        count_assistant_turns(&read_session_entries(&coordinator_session_jsonl_path(
            tmp_b.path(),
            slug_b,
        ))),
        0
    );
}

#[tokio::test]
async fn successful_tool_turn_then_failing_second_model_iteration_never_double_counts() {
    // Iteration 1: persists AssistantTurn with bash tool call (15 tokens: prompt=10, cached=4, output=5, total=15).
    let iter1_tool_call = sse_frame(&json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {
                        "id": "fc-p14-tool-1",
                        "name": "bash",
                        "args": { "command": "echo p14_tool_ok" }
                    }
                }]
            },
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 10,
            "cachedContentTokenCount": 4,
            "candidatesTokenCount": 5,
            "totalTokenCount": 15
        }
    }));
    // Iteration 2 (after tool result): emits usage 21 then fails with MALFORMED_RESPONSE.
    let iter2_fail = sse_frame(&json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{ "text": "ITER2_BLOCKED_LEAK" }]
            },
            "finishReason": "MALFORMED_RESPONSE"
        }],
        "usageMetadata": {
            "promptTokenCount": 18,
            "cachedContentTokenCount": 6,
            "candidatesTokenCount": 3,
            "totalTokenCount": 21
        }
    }));

    let server = FakeGeminiSseServer::start(vec![iter1_tool_call, iter2_fail]).await;
    let slug = "p14-tool-then-fail";
    let (tmp, state, process, sid) = setup_project_swarm_session(server.base_url(), slug).await;

    let err = rpc_err(
        &state,
        "session.prompt",
        json!({ "session_id": sid, "text": "Run tool then fail iter 2", "wait": true }),
    )
    .await;
    assert_eq!(err.code, error_codes::MODEL_ERROR);
    assert_eq!(server.request_count(), 2);
    assert_eq!(process.commands(), vec!["echo p14_tool_ok".to_owned()]);

    // Telemetry MUST be 15 + 21 = 36 (NEVER 51 from double-counting Iteration 1's persisted 15!).
    let rows = telemetry_rows(&state, &sid).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, SessionOutcome::Error);
    assert_eq!(rows[0].prompt_tokens, 28);
    assert_eq!(rows[0].cached_tokens, 10);
    assert_eq!(rows[0].output_tokens, 8);
    assert_eq!(rows[0].total_tokens, 36);
    assert!((rows[0].cache_hit_ratio - (10.0 / 28.0)).abs() < 1e-9);

    // Project budget [D62] exact-once: 15 + 21 = 36.
    let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
    assert_eq!(proj["project"]["token_budget"]["spent_total_tokens"], 36);

    // Exactly 1 AssistantTurn persisted (Iteration 1), zero Iteration 2 leak.
    let session_path = coordinator_session_jsonl_path(tmp.path(), slug);
    let raw = fs::read_to_string(&session_path).expect("read coordinator.jsonl");
    assert!(!raw.contains("ITER2_BLOCKED_LEAK"));
    assert_eq!(
        count_assistant_turns(&read_session_entries(&session_path)),
        1
    );
}

#[tokio::test]
async fn latest_cumulative_provider_frame_only_all_fields_fallback_and_saturation() {
    // Subtest A: Single failed attempt emitting two cumulative usage frames (13 then 23) ->
    // MUST account 23 (NOT 36 = 13 + 23), with accurate all-field totals & cache_hit_ratio.
    let two_frame_fail = format!(
        "{}{}",
        sse_frame(&json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "part 1" }] }
            }],
            "usageMetadata": {
                "promptTokenCount": 10,
                "cachedContentTokenCount": 4,
                "candidatesTokenCount": 3,
                "totalTokenCount": 13
            }
        })),
        sse_frame(&json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "part 2 blocked" }] },
                "finishReason": "SAFETY"
            }],
            "usageMetadata": {
                "promptTokenCount": 20,
                "cachedContentTokenCount": 10,
                "candidatesTokenCount": 3,
                "totalTokenCount": 23
            }
        }))
    );
    let server_a = FakeGeminiSseServer::start(vec![two_frame_fail]).await;
    let slug_a = "p14-latest-frame";
    let (_tmp_a, state_a, _proc_a, sid_a) =
        setup_project_swarm_session(server_a.base_url(), slug_a).await;

    let err_a = rpc_err(
        &state_a,
        "session.prompt",
        json!({ "session_id": sid_a, "text": "Two cumulative frames", "wait": true }),
    )
    .await;
    assert_eq!(err_a.code, error_codes::MODEL_ERROR);

    let rows_a = telemetry_rows(&state_a, &sid_a).await;
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_a[0].prompt_tokens, 20);
    assert_eq!(rows_a[0].cached_tokens, 10);
    assert_eq!(rows_a[0].output_tokens, 3);
    assert_eq!(rows_a[0].total_tokens, 23);
    assert!((rows_a[0].cache_hit_ratio - 0.5).abs() < 1e-9);
    let proj_a = rpc_ok(&state_a, "project.get", json!({ "slug": slug_a })).await;
    assert_eq!(proj_a["project"]["token_budget"]["spent_total_tokens"], 23);

    // Subtest B: totalTokenCount == 0 fallback -> prompt + output = 16 + 4 = 20.
    let zero_total_fail = sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "blocked zero total" }] },
            "finishReason": "RECITATION"
        }],
        "usageMetadata": {
            "promptTokenCount": 16,
            "cachedContentTokenCount": 8,
            "candidatesTokenCount": 4,
            "totalTokenCount": 0
        }
    }));
    let server_b = FakeGeminiSseServer::start(vec![zero_total_fail]).await;
    let slug_b = "p14-zero-total-fallback";
    let (_tmp_b, state_b, _proc_b, sid_b) =
        setup_project_swarm_session(server_b.base_url(), slug_b).await;

    let err_b = rpc_err(
        &state_b,
        "session.prompt",
        json!({ "session_id": sid_b, "text": "Zero total fallback", "wait": true }),
    )
    .await;
    assert_eq!(err_b.code, error_codes::MODEL_ERROR);

    let rows_b = telemetry_rows(&state_b, &sid_b).await;
    assert_eq!(rows_b.len(), 1);
    assert_eq!(rows_b[0].prompt_tokens, 16);
    assert_eq!(rows_b[0].cached_tokens, 8);
    assert_eq!(rows_b[0].output_tokens, 4);
    assert_eq!(rows_b[0].total_tokens, 20);
    assert!((rows_b[0].cache_hit_ratio - 0.5).abs() < 1e-9);

    // Subtest C: Saturating arithmetic near u64::MAX without overflow or panic.
    let tmp_c = TempDir::new().expect("tempdir");
    let scripted = Arc::new(ScriptedModelClient::new(vec![
        vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "Near max ok.".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: u64::MAX - 5,
                    cached_tokens: u64::MAX - 10,
                    thought_tokens: 0,
                    output_tokens: 2,
                    total_tokens: u64::MAX - 3,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ],
        vec![
            Ok(ModelStreamEvent::Usage(TokenUsage {
                prompt_tokens: 20,
                cached_tokens: 20,
                thought_tokens: 0,
                output_tokens: 10,
                total_tokens: 0,
            })),
            Err(CoreError::Model("non-transient schema failure".to_owned())),
        ],
    ]));
    let cfg_c = DaemonConfig::for_home_dir(tmp_c.path())
        .with_model(scripted)
        .with_workspace(Arc::new(StubWorkspace))
        .with_process(Arc::new(RecordingProcessRunner::default()))
        .with_transient_retry_base_backoff_ms(0)
        .with_enable_auto_reflection(false);
    let (state_c, _) = DaemonState::initialize(cfg_c).await.expect("init daemon");
    let created = rpc_ok(
        &state_c,
        "session.create",
        json!({ "workspace_path": tmp_c.path().to_string_lossy() }),
    )
    .await;
    let sid_c = created["session_id"].as_str().expect("sid").to_owned();

    rpc_ok(
        &state_c,
        "session.prompt",
        json!({ "session_id": sid_c, "text": "Turn 1 max", "wait": true }),
    )
    .await;
    let err_c = rpc_err(
        &state_c,
        "session.prompt",
        json!({ "session_id": sid_c, "text": "Turn 2 saturate", "wait": true }),
    )
    .await;
    assert_eq!(err_c.code, error_codes::MODEL_ERROR);

    let rows_c = telemetry_rows(&state_c, &sid_c).await;
    assert_eq!(rows_c.len(), 2);
    assert_eq!(rows_c[1].prompt_tokens, u64::MAX);
    assert_eq!(rows_c[1].cached_tokens, u64::MAX);
    assert_eq!(rows_c[1].output_tokens, 12);
    assert_eq!(rows_c[1].total_tokens, u64::MAX);
    assert!((0.0..=1.0).contains(&rows_c[1].cache_hit_ratio));
}

#[tokio::test]
async fn consecutive_failures_and_zero_usage_error() {
    let fail1 = sse_frame(&json!({
        "candidates": [],
        "promptFeedback": { "blockReason": "SAFETY" },
        "usageMetadata": {
            "promptTokenCount": 14,
            "cachedContentTokenCount": 0,
            "candidatesTokenCount": 0,
            "totalTokenCount": 14
        }
    }));
    // Non-transient error with NO usage emitted before failure.
    let fail2_zero_usage = sse_raw_data("{malformed-json-before-any-usage");
    let fail3 = sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "blocked 3" }] },
            "finishReason": "PROHIBITED_CONTENT"
        }],
        "usageMetadata": {
            "promptTokenCount": 16,
            "cachedContentTokenCount": 4,
            "candidatesTokenCount": 3,
            "totalTokenCount": 19
        }
    }));

    let server = FakeGeminiSseServer::start(vec![fail1, fail2_zero_usage, fail3]).await;
    let slug = "p14-consec-fail";
    let (_tmp, state, _proc, sid) = setup_project_swarm_session(server.base_url(), slug).await;

    for prompt in ["Fail 1", "Fail 2 zero", "Fail 3"] {
        let err = rpc_err(
            &state,
            "session.prompt",
            json!({ "session_id": sid, "text": prompt, "wait": true }),
        )
        .await;
        assert_eq!(err.code, error_codes::MODEL_ERROR);
    }

    let rows = telemetry_rows(&state, &sid).await;
    assert_eq!(rows.len(), 3);
    let totals: Vec<u64> = rows.iter().map(|r| r.total_tokens).collect();
    assert_eq!(totals, vec![14, 14, 33]);
    assert_eq!(rows[2].prompt_tokens, 30);
    assert_eq!(rows[2].cached_tokens, 4);
    assert_eq!(rows[2].output_tokens, 3);

    let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
    assert_eq!(proj["project"]["token_budget"]["spent_total_tokens"], 33);
}

#[tokio::test]
async fn multiple_daemon_restarts_and_older_telemetry_reload() {
    let tmp = TempDir::new().expect("tempdir");
    let slug = "p14-restarts";

    // Seed telemetry/sessions.jsonl with 50 older pre-P14 unrelated session records BEFORE Boot 1.
    let telem_dir = tmp.path().join("telemetry");
    fs::create_dir_all(&telem_dir).expect("create telemetry dir");
    let sessions_jsonl = telem_dir.join("sessions.jsonl");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&sessions_jsonl)
            .expect("open sessions.jsonl");
        for i in 0..50u64 {
            let legacy = SessionMetrics {
                session_id: SessionId::from(format!("legacy-session-{i:03}")),
                project: Some(ProjectSlug::from("legacy-proj")),
                swarm_id: None,
                agent_name: None,
                recorded_at_ms: 1_700_000_000_000 + i,
                turns: 1,
                tool_calls: 0,
                tool_errors: 0,
                repeated_failed_cmds: 0,
                cache_hit_ratio: 0.5,
                sleep_calls: 0,
                compactions: 0,
                prompt_tokens: 100 + i,
                cached_tokens: 50,
                output_tokens: 20,
                total_tokens: 120 + i,
                wall_ms: 500,
                outcome: SessionOutcome::Completed,
            };
            writeln!(f, "{}", serde_json::to_string(&legacy).unwrap()).expect("write legacy row");
        }
    }

    // Boot 1: Turn 1 success (20) -> Turn 2 invalid schema error (21) -> snapshots [20, 41].
    let server1 = FakeGeminiSseServer::start(vec![
        ok_sse("Boot 1 turn 1 ok.", 15, 5, 5, 20),
        format!(
            "{}{}",
            sse_frame(&json!({
                "candidates": [{
                    "content": { "role": "model", "parts": [{ "text": "BOOT1_PARTIAL" }] }
                }],
                "usageMetadata": {
                    "promptTokenCount": 21,
                    "cachedContentTokenCount": 7,
                    "candidatesTokenCount": 0,
                    "totalTokenCount": 21
                }
            })),
            sse_raw_data("{bad-schema-boot1")
        ),
    ])
    .await;

    let sid = {
        let state1 = init_daemon_for_home(
            tmp.path(),
            server1.base_url(),
            Arc::new(RecordingProcessRunner::default()),
        )
        .await;
        rpc_ok(
            &state1,
            "project.create",
            json!({
                "slug": slug,
                "repo_path": tmp.path().to_string_lossy(),
                "max_total_tokens": 100_000,
            }),
        )
        .await;
        let sw = rpc_ok(
            &state1,
            "swarm.create",
            json!({
                "swarm_id": format!("sw-{slug}"),
                "title": format!("Swarm {slug}"),
                "base_repo_path": tmp.path().to_string_lossy(),
                "project": slug,
            }),
        )
        .await;
        let sid = sw["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .expect("coord sid")
            .to_owned();

        rpc_ok(
            &state1,
            "session.prompt",
            json!({ "session_id": sid, "text": "Boot 1 Turn 1", "wait": true }),
        )
        .await;
        let err = rpc_err(
            &state1,
            "session.prompt",
            json!({ "session_id": sid, "text": "Boot 1 Turn 2 err", "wait": true }),
        )
        .await;
        assert_eq!(err.code, error_codes::MODEL_ERROR);

        let rows1 = telemetry_rows(&state1, &sid).await;
        let totals1: Vec<u64> = rows1.iter().map(|r| r.total_tokens).collect();
        assert_eq!(totals1, vec![20, 41]);
        sid
    };

    // Boot 2 (Restart #1): Turn 3 success (20) -> snapshot MUST be 61.
    let server2 = FakeGeminiSseServer::start(vec![ok_sse("Boot 2 turn 3 ok.", 15, 8, 5, 20)]).await;
    {
        let state2 = init_daemon_for_home(
            tmp.path(),
            server2.base_url(),
            Arc::new(RecordingProcessRunner::default()),
        )
        .await;
        rpc_ok(
            &state2,
            "session.prompt",
            json!({ "session_id": sid, "text": "Boot 2 Turn 3", "wait": true }),
        )
        .await;

        let rows2 = telemetry_rows(&state2, &sid).await;
        let totals2: Vec<u64> = rows2.iter().map(|r| r.total_tokens).collect();
        assert_eq!(totals2, vec![20, 41, 61]);
        assert_eq!(rows2[2].prompt_tokens, 51);
        assert_eq!(rows2[2].cached_tokens, 20);
        assert_eq!(rows2[2].output_tokens, 10);
        assert!((rows2[2].cache_hit_ratio - (20.0 / 51.0)).abs() < 1e-9);
    }

    // Boot 3 (Restart #2): Turn 4 error (17) -> snapshot MUST be 78.
    let server3 = FakeGeminiSseServer::start(vec![sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "boot 3 blocked" }] },
            "finishReason": "SAFETY"
        }],
        "usageMetadata": {
            "promptTokenCount": 14,
            "cachedContentTokenCount": 4,
            "candidatesTokenCount": 3,
            "totalTokenCount": 17
        }
    }))])
    .await;
    {
        let state3 = init_daemon_for_home(
            tmp.path(),
            server3.base_url(),
            Arc::new(RecordingProcessRunner::default()),
        )
        .await;
        let err3 = rpc_err(
            &state3,
            "session.prompt",
            json!({ "session_id": sid, "text": "Boot 3 Turn 4 err", "wait": true }),
        )
        .await;
        assert_eq!(err3.code, error_codes::MODEL_ERROR);

        let rows3 = telemetry_rows(&state3, &sid).await;
        let totals3: Vec<u64> = rows3.iter().map(|r| r.total_tokens).collect();
        assert_eq!(totals3, vec![20, 41, 61, 78]);
        assert_eq!(rows3[3].prompt_tokens, 65);
        assert_eq!(rows3[3].cached_tokens, 24);
        assert_eq!(rows3[3].output_tokens, 13);
        assert!((rows3[3].cache_hit_ratio - (24.0 / 65.0)).abs() < 1e-9);

        // Project budget [D62] across all 3 boots is exact-once: 20 + 21 + 20 + 17 = 78.
        let proj = rpc_ok(&state3, "project.get", json!({ "slug": slug })).await;
        assert_eq!(proj["project"]["token_budget"]["spent_total_tokens"], 78);

        // All 50 older rows + 4 new rows remain intact in sessions.jsonl.
        let total_lines = fs::read_to_string(&sessions_jsonl)
            .expect("read sessions.jsonl")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        assert_eq!(total_lines, 54);
    }

    // Legacy pre-P14 session reload: persisted transcript (20) matches prior snapshot (20) ->
    // zero underflow, subsequent error (11) produces 31.
    let tmp_leg = TempDir::new().expect("tempdir legacy");
    let server_leg1 = FakeGeminiSseServer::start(vec![ok_sse("Legacy ok.", 15, 5, 5, 20)]).await;
    let leg_sid = {
        let state_l1 = init_daemon_for_home(
            tmp_leg.path(),
            server_leg1.base_url(),
            Arc::new(RecordingProcessRunner::default()),
        )
        .await;
        let created = rpc_ok(
            &state_l1,
            "session.create",
            json!({ "workspace_path": tmp_leg.path().to_string_lossy() }),
        )
        .await;
        let sid = created["session_id"].as_str().expect("sid").to_owned();
        rpc_ok(
            &state_l1,
            "session.prompt",
            json!({ "session_id": sid, "text": "Legacy turn 1", "wait": true }),
        )
        .await;
        sid
    };
    let server_leg2 = FakeGeminiSseServer::start(vec![sse_frame(&json!({
        "candidates": [],
        "promptFeedback": { "blockReason": "BLOCKLIST" },
        "usageMetadata": {
            "promptTokenCount": 11,
            "cachedContentTokenCount": 0,
            "candidatesTokenCount": 0,
            "totalTokenCount": 11
        }
    }))])
    .await;
    {
        let state_l2 = init_daemon_for_home(
            tmp_leg.path(),
            server_leg2.base_url(),
            Arc::new(RecordingProcessRunner::default()),
        )
        .await;
        let err = rpc_err(
            &state_l2,
            "session.prompt",
            json!({ "session_id": leg_sid, "text": "Legacy turn 2 fail", "wait": true }),
        )
        .await;
        assert_eq!(err.code, error_codes::MODEL_ERROR);
        let rows = telemetry_rows(&state_l2, &leg_sid).await;
        let totals: Vec<u64> = rows.iter().map(|r| r.total_tokens).collect();
        assert_eq!(totals, vec![20, 31]);
    }
}
