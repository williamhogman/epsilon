//! End-to-end daemon integration tests for Gemini blocked/malformed terminal outcomes (P4).
//!
//! Uses a real `GeminiClient` against an inert deterministic loopback fake-Gemini HTTP server
//! and an in-memory recording `ProcessRunner` (zero live models, credentials, or spend `[D8]`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BashRunResult, CoreError, CoreResult, DirtyStatus,
    ProcessRunner, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::{DaemonConfig, DaemonState, error_codes, is_transient_model_error};
use epsilon_gemini::{GeminiAuth, GeminiClient, RetryPolicy};
use epsilon_proto::{
    RpcError, RpcId, RpcOutcome, RpcRequest, SessionId, SessionMetrics, SessionOutcome, TaskId,
    TaskInfo, WorkspaceMode,
};
use futures::channel::mpsc::UnboundedSender;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const BLOCKED_FINISH_REASONS: &[&str] = &[
    "RECITATION",
    "SAFETY",
    "MALFORMED_FUNCTION_CALL",
    "MALFORMED_RESPONSE",
    "LANGUAGE",
    "BLOCKLIST",
    "PROHIBITED_CONTENT",
    "SPII",
    "IMAGE_SAFETY",
    "IMAGE_PROHIBITED_CONTENT",
    "IMAGE_RECITATION",
    "UNEXPECTED_TOOL_CALL",
    "TOO_MANY_TOOL_CALLS",
    "MISSING_THOUGHT_SIGNATURE",
    "ESCALATION",
    "PUP_LIMITED_DISABLED",
];

fn sse_frame(value: &Value) -> String {
    format!("data: {}\r\n\r\n", serde_json::to_string(value).unwrap())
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
                            let mut body_read = raw.len().saturating_sub(header_end);
                            while body_read < content_length {
                                let Ok(n) = socket.read(&mut buf).await else { break };
                                if n == 0 {
                                    break;
                                }
                                body_read += n;
                            }

                            count_req.fetch_add(1, Ordering::SeqCst);
                            let fallback_stop = sse_frame(&json!({
                                "candidates": [{
                                    "content": { "role": "model", "parts": [{ "text": "unexpected second call" }] },
                                    "finishReason": "STOP"
                                }],
                                "usageMetadata": { "promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2 }
                            }));
                            let sse_body = queue_req
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .pop_front()
                                .unwrap_or(fallback_stop);

                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                sse_body.len(),
                                sse_body
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                            let _ = socket.flush().await;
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
            tail_output: "marker-executed\n".to_owned(),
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
    let gemini = Arc::new(
        GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("build GeminiClient")
            .with_retry_policy(RetryPolicy::no_delay(3)),
    );
    let cfg = DaemonConfig::for_home_dir(tmp.path())
        .with_model(gemini.clone())
        .with_gemini_client(gemini)
        .with_workspace(Arc::new(StubWorkspace))
        .with_process(process.clone())
        .with_transient_retry_base_backoff_ms(0)
        .with_enable_auto_reflection(false);
    let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");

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

#[tokio::test]
async fn blocked_finish_reasons_with_earlier_buffered_tool_never_execute_tools_or_retry() {
    for (idx, &reason) in BLOCKED_FINISH_REASONS.iter().enumerate() {
        let with_done = idx % 2 == 1;
        let leak_msg = format!("LEAKED_FINISH_MSG_{reason} try again timeout");
        let mut sse = format!(
            "{}{}",
            sse_frame(&json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": {
                                "id": format!("fc-early-{idx}"),
                                "name": "bash",
                                "args": { "command": format!("echo marker-{reason}") }
                            }
                        }]
                    }
                }]
            })),
            sse_frame(&json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            { "thought": true, "text": "blocked thought" },
                            { "text": "blocked text" }
                        ]
                    },
                    "finishReason": reason,
                    "finishMessage": leak_msg
                }],
                "usageMetadata": {
                    "promptTokenCount": 15,
                    "thoughtsTokenCount": 5,
                    "candidatesTokenCount": 3,
                    "totalTokenCount": 23
                }
            }))
        );
        if with_done {
            sse.push_str("data: [DONE]\r\n\r\n");
        }

        let server = FakeGeminiSseServer::start(vec![sse]).await;
        let slug = format!("p4-reason-{idx}");
        let (_tmp, state, process, coord_sid) =
            setup_project_swarm_session(server.base_url(), &slug).await;

        let err = rpc_err(
            &state,
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Run marker", "wait": true }),
        )
        .await;

        assert_eq!(
            err.code,
            error_codes::MODEL_ERROR,
            "reason={reason} must fail with MODEL_ERROR: {err:?}"
        );
        assert!(
            err.message.contains(reason),
            "reason={reason} must appear in error message: {}",
            err.message
        );
        assert!(
            !err.message.contains(&leak_msg) && !err.message.contains("try again"),
            "reason={reason} must not leak finishMessage: {}",
            err.message
        );
        assert!(
            !is_transient_model_error(&CoreError::Model(err.message.clone())),
            "reason={reason} must be non-transient: {}",
            err.message
        );
        assert!(
            process.commands().is_empty(),
            "reason={reason} must NEVER execute buffered tools; executed: {:?}",
            process.commands()
        );
        assert_eq!(
            server.request_count(),
            1,
            "reason={reason} must make strictly 1 model call (no retry, no second turn)"
        );

        let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
        assert_eq!(
            proj["project"]["token_budget"]["spent_total_tokens"], 23,
            "reason={reason} must preserve project token spend"
        );

        let telem = rpc_ok(
            &state,
            "telemetry.sessions",
            json!({ "session_id": coord_sid }),
        )
        .await;
        let rows: Vec<SessionMetrics> =
            serde_json::from_value(telem["sessions"].clone()).expect("Vec<SessionMetrics>");
        assert_eq!(
            rows.len(),
            1,
            "reason={reason} must emit Error telemetry exactly once"
        );
        assert_eq!(rows[0].outcome, SessionOutcome::Error);
    }
}

#[tokio::test]
async fn thought_only_recitation_fails_closed_and_records_later_frame_usage() {
    for with_done in [false, true] {
        let mut sse = format!(
            "{}{}{}",
            sse_frame(&json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{ "thought": true, "text": "thinking through problem..." }]
                    }
                }]
            })),
            sse_frame(&json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{ "thought": true, "text": "blocked thought" }]
                    },
                    "finishReason": "RECITATION",
                    "finishMessage": "DO_NOT_LEAK_RECITATION_MESSAGE"
                }]
            })),
            sse_frame(&json!({
                "candidates": [],
                "usageMetadata": {
                    "promptTokenCount": 31,
                    "thoughtsTokenCount": 11,
                    "candidatesTokenCount": 0,
                    "totalTokenCount": 42
                }
            }))
        );
        if with_done {
            sse.push_str("data: [DONE]\r\n\r\n");
        }

        let server = FakeGeminiSseServer::start(vec![sse]).await;
        let slug = if with_done {
            "p4-recitation-done"
        } else {
            "p4-recitation-eof"
        };
        let (_tmp, state, process, coord_sid) =
            setup_project_swarm_session(server.base_url(), slug).await;

        let err = rpc_err(
            &state,
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Explain.", "wait": true }),
        )
        .await;

        assert_eq!(err.code, error_codes::MODEL_ERROR);
        assert!(err.message.contains("RECITATION"), "got: {}", err.message);
        assert!(
            !err.message.contains("DO_NOT_LEAK_RECITATION_MESSAGE"),
            "leaked finishMessage: {}",
            err.message
        );
        assert!(!is_transient_model_error(&CoreError::Model(
            err.message.clone()
        )));
        assert!(process.commands().is_empty());
        assert_eq!(server.request_count(), 1);

        let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
        assert_eq!(
            proj["project"]["token_budget"]["spent_total_tokens"], 42,
            "later-frame usageMetadata after RECITATION must be recorded in project spend (done={with_done})"
        );

        let telem = rpc_ok(
            &state,
            "telemetry.sessions",
            json!({ "session_id": coord_sid }),
        )
        .await;
        let rows: Vec<SessionMetrics> =
            serde_json::from_value(telem["sessions"].clone()).expect("Vec<SessionMetrics>");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].outcome, SessionOutcome::Error);
    }
}

#[tokio::test]
async fn no_candidate_usage_and_prompt_feedback_block_preserves_17_tokens_and_single_error_telemetry()
 {
    for with_done in [false, true] {
        let leak_msg = "LEAKED_BLOCK_REASON_MESSAGE please try again";
        let mut sse = sse_frame(&json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": "SAFETY",
                "blockReasonMessage": leak_msg
            },
            "usageMetadata": {
                "promptTokenCount": 17,
                "cachedContentTokenCount": 0,
                "thoughtsTokenCount": 0,
                "candidatesTokenCount": 0,
                "totalTokenCount": 17
            }
        }));
        if with_done {
            sse.push_str("data: [DONE]\r\n\r\n");
        }

        let server = FakeGeminiSseServer::start(vec![sse]).await;
        let slug = if with_done {
            "p4-prompt-block-done"
        } else {
            "p4-prompt-block-eof"
        };
        let (_tmp, state, process, coord_sid) =
            setup_project_swarm_session(server.base_url(), slug).await;

        let err = rpc_err(
            &state,
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Blocked prompt", "wait": true }),
        )
        .await;

        assert_eq!(err.code, error_codes::MODEL_ERROR);
        assert!(err.message.contains("SAFETY"), "got: {}", err.message);
        assert!(
            !err.message.contains(leak_msg) && !err.message.contains("LEAKED_BLOCK_REASON_MESSAGE"),
            "must not leak blockReasonMessage: {}",
            err.message
        );
        assert!(!is_transient_model_error(&CoreError::Model(
            err.message.clone()
        )));
        assert!(process.commands().is_empty());
        assert_eq!(server.request_count(), 1);

        let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
        assert_eq!(
            proj["project"]["token_budget"]["spent_total_tokens"], 17,
            "17 prompt tokens must be preserved in project spend (done={with_done})"
        );

        let telem = rpc_ok(
            &state,
            "telemetry.sessions",
            json!({ "session_id": coord_sid }),
        )
        .await;
        let rows: Vec<SessionMetrics> =
            serde_json::from_value(telem["sessions"].clone()).expect("Vec<SessionMetrics>");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].outcome, SessionOutcome::Error);
    }
}

#[tokio::test]
async fn monotonicity_blocked_then_stop_and_prompt_block_with_contradictory_stop_tool_fail_closed()
{
    // Case A: Blocked finishReason followed by contradictory STOP + tool call.
    let sse_a = format!(
        "{}{}",
        sse_frame(&json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "thought": true, "text": "t" }] },
                "finishReason": "SAFETY"
            }]
        })),
        sse_frame(&json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "id": "fc-later-stop",
                            "name": "bash",
                            "args": { "command": "echo must_never_run" }
                        }
                    }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": { "promptTokenCount": 25, "totalTokenCount": 25 }
        }))
    );

    let server_a = FakeGeminiSseServer::start(vec![sse_a]).await;
    let (_tmp_a, state_a, process_a, coord_sid_a) =
        setup_project_swarm_session(server_a.base_url(), "p4-mono-stop").await;

    let err_a = rpc_err(
        &state_a,
        "session.prompt",
        json!({ "session_id": coord_sid_a, "text": "Check monotonicity", "wait": true }),
    )
    .await;
    assert_eq!(err_a.code, error_codes::MODEL_ERROR);
    assert!(err_a.message.contains("SAFETY"), "got: {}", err_a.message);
    assert!(process_a.commands().is_empty());
    assert_eq!(server_a.request_count(), 1);
    let proj_a = rpc_ok(&state_a, "project.get", json!({ "slug": "p4-mono-stop" })).await;
    assert_eq!(proj_a["project"]["token_budget"]["spent_total_tokens"], 25);
    let telem_a = rpc_ok(
        &state_a,
        "telemetry.sessions",
        json!({ "session_id": coord_sid_a }),
    )
    .await;
    let rows_a: Vec<SessionMetrics> =
        serde_json::from_value(telem_a["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows_a.len(), 1);
    assert_eq!(rows_a[0].outcome, SessionOutcome::Error);

    // Case B: Contradictory promptFeedback.blockReason paired with STOP candidate + tool call.
    let leak_b = "LEAKED_CONTRADICTORY_PROMPT_BLOCK";
    let sse_b = format!(
        "{}data: [DONE]\r\n\r\n",
        sse_frame(&json!({
            "promptFeedback": {
                "blockReason": "PROHIBITED_CONTENT",
                "blockReasonMessage": leak_b
            },
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "id": "fc-contradictory-stop",
                            "name": "bash",
                            "args": { "command": "echo must_never_run_b" }
                        }
                    }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": { "promptTokenCount": 19, "totalTokenCount": 19 }
        }))
    );

    let server_b = FakeGeminiSseServer::start(vec![sse_b]).await;
    let (_tmp_b, state_b, process_b, coord_sid_b) =
        setup_project_swarm_session(server_b.base_url(), "p4-mono-prompt").await;

    let err_b = rpc_err(
        &state_b,
        "session.prompt",
        json!({ "session_id": coord_sid_b, "text": "Check contradictory block", "wait": true }),
    )
    .await;
    assert_eq!(err_b.code, error_codes::MODEL_ERROR);
    assert!(
        err_b.message.contains("PROHIBITED_CONTENT"),
        "got: {}",
        err_b.message
    );
    assert!(
        !err_b.message.contains(leak_b),
        "must not leak blockReasonMessage: {}",
        err_b.message
    );
    assert!(process_b.commands().is_empty());
    assert_eq!(server_b.request_count(), 1);
    let proj_b = rpc_ok(&state_b, "project.get", json!({ "slug": "p4-mono-prompt" })).await;
    assert_eq!(proj_b["project"]["token_budget"]["spent_total_tokens"], 19);
    let telem_b = rpc_ok(
        &state_b,
        "telemetry.sessions",
        json!({ "session_id": coord_sid_b }),
    )
    .await;
    let rows_b: Vec<SessionMetrics> =
        serde_json::from_value(telem_b["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows_b.len(), 1);
    assert_eq!(rows_b[0].outcome, SessionOutcome::Error);
}

#[tokio::test]
async fn prompt_feedback_other_unknown_and_unspecified_policy_end_to_end() {
    // 1. promptFeedback.blockReason: "OTHER" -> sanitized, non-transient, usage preserved, zero tools.
    let leak_other = "SECRET_OTHER_REASON_DETAIL try again";
    let sse_other = format!(
        "{}data: [DONE]\r\n\r\n",
        sse_frame(&json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": "OTHER",
                "blockReasonMessage": leak_other
            },
            "usageMetadata": { "promptTokenCount": 13, "totalTokenCount": 13 }
        }))
    );
    let server_other = FakeGeminiSseServer::start(vec![sse_other]).await;
    let (_tmp_o, state_o, process_o, coord_sid_o) =
        setup_project_swarm_session(server_other.base_url(), "p4-block-other").await;

    let err_o = rpc_err(
        &state_o,
        "session.prompt",
        json!({ "session_id": coord_sid_o, "text": "Other block", "wait": true }),
    )
    .await;
    assert_eq!(err_o.code, error_codes::MODEL_ERROR);
    assert!(
        err_o.message.contains("Gemini blocked prompt: OTHER"),
        "got: {}",
        err_o.message
    );
    assert!(!err_o.message.contains(leak_other));
    assert!(!is_transient_model_error(&CoreError::Model(
        err_o.message.clone()
    )));
    assert!(process_o.commands().is_empty());
    assert_eq!(server_other.request_count(), 1);
    let proj_o = rpc_ok(&state_o, "project.get", json!({ "slug": "p4-block-other" })).await;
    assert_eq!(proj_o["project"]["token_budget"]["spent_total_tokens"], 13);
    let telem_o = rpc_ok(
        &state_o,
        "telemetry.sessions",
        json!({ "session_id": coord_sid_o }),
    )
    .await;
    let rows_o: Vec<SessionMetrics> =
        serde_json::from_value(telem_o["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows_o.len(), 1);
    assert_eq!(rows_o[0].outcome, SessionOutcome::Error);

    // 2. Unknown explicit non-empty promptFeedback.blockReason with contradictory STOP + bash tool
    //    -> fails closed as static "Gemini blocked prompt: UNKNOWN" (never leaks custom string).
    let custom_reason = "CUSTOM_TRY_AGAIN_503";
    let custom_msg = "CUSTOM_SECRET_FREEFORM";
    let sse_unknown = sse_frame(&json!({
        "promptFeedback": {
            "blockReason": custom_reason,
            "blockReasonMessage": custom_msg
        },
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {
                        "id": "fc-unk-stop",
                        "name": "bash",
                        "args": { "command": "echo must_never_execute" }
                    }
                }]
            },
            "finishReason": "STOP"
        }],
        "usageMetadata": { "promptTokenCount": 21, "totalTokenCount": 21 }
    }));
    let server_u = FakeGeminiSseServer::start(vec![sse_unknown]).await;
    let (_tmp_u, state_u, process_u, coord_sid_u) =
        setup_project_swarm_session(server_u.base_url(), "p4-block-unknown").await;

    let err_u = rpc_err(
        &state_u,
        "session.prompt",
        json!({ "session_id": coord_sid_u, "text": "Unknown block", "wait": true }),
    )
    .await;
    assert_eq!(err_u.code, error_codes::MODEL_ERROR);
    assert!(
        err_u.message.contains("Gemini blocked prompt: UNKNOWN"),
        "got: {}",
        err_u.message
    );
    assert!(!err_u.message.contains(custom_reason));
    assert!(!err_u.message.contains(custom_msg));
    assert!(!is_transient_model_error(&CoreError::Model(
        err_u.message.clone()
    )));
    assert!(process_u.commands().is_empty());
    assert_eq!(server_u.request_count(), 1);
    let proj_u = rpc_ok(
        &state_u,
        "project.get",
        json!({ "slug": "p4-block-unknown" }),
    )
    .await;
    assert_eq!(proj_u["project"]["token_budget"]["spent_total_tokens"], 21);
    let telem_u = rpc_ok(
        &state_u,
        "telemetry.sessions",
        json!({ "session_id": coord_sid_u }),
    )
    .await;
    let rows_u: Vec<SessionMetrics> =
        serde_json::from_value(telem_u["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows_u.len(), 1);
    assert_eq!(rows_u[0].outcome, SessionOutcome::Error);

    // 3. BLOCK_REASON_UNSPECIFIED on an ordinary valid STOP candidate succeeds cleanly.
    let sse_unspec = sse_frame(&json!({
        "promptFeedback": { "blockReason": "BLOCK_REASON_UNSPECIFIED" },
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "All good." }] },
            "finishReason": "STOP"
        }],
        "usageMetadata": { "promptTokenCount": 7, "candidatesTokenCount": 3, "totalTokenCount": 10 }
    }));
    let server_ok = FakeGeminiSseServer::start(vec![sse_unspec]).await;
    let (_tmp_ok, state_ok, process_ok, coord_sid_ok) =
        setup_project_swarm_session(server_ok.base_url(), "p4-block-unspec").await;

    rpc_ok(
        &state_ok,
        "session.prompt",
        json!({ "session_id": coord_sid_ok, "text": "Valid prompt", "wait": true }),
    )
    .await;
    assert!(process_ok.commands().is_empty());
    assert_eq!(server_ok.request_count(), 1);
    let proj_ok = rpc_ok(
        &state_ok,
        "project.get",
        json!({ "slug": "p4-block-unspec" }),
    )
    .await;
    assert_eq!(proj_ok["project"]["token_budget"]["spent_total_tokens"], 10);
    let telem_ok = rpc_ok(
        &state_ok,
        "telemetry.sessions",
        json!({ "session_id": coord_sid_ok }),
    )
    .await;
    let rows_ok: Vec<SessionMetrics> =
        serde_json::from_value(telem_ok["sessions"].clone()).expect("Vec<SessionMetrics>");
    assert_eq!(rows_ok.len(), 1);
    assert_eq!(rows_ok[0].outcome, SessionOutcome::Completed);
}

#[tokio::test]
async fn three_frame_split_prompt_block_with_buffered_tool_and_late_usage_end_to_end() {
    for with_done in [false, true] {
        let leak_msg = "SPLIT_PROMPT_BLOCK_SECRET please try again";
        let mut sse = format!(
            "{}{}{}",
            sse_frame(&json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": {
                                "id": "fc-split-early",
                                "name": "bash",
                                "args": { "command": "echo must_not_execute_split" }
                            }
                        }]
                    }
                }]
            })),
            sse_frame(&json!({
                "candidates": [],
                "promptFeedback": {
                    "blockReason": "SAFETY",
                    "blockReasonMessage": leak_msg
                }
            })),
            sse_frame(&json!({
                "candidates": [],
                "usageMetadata": {
                    "promptTokenCount": 23,
                    "cachedContentTokenCount": 0,
                    "thoughtsTokenCount": 0,
                    "candidatesTokenCount": 0,
                    "totalTokenCount": 23
                }
            }))
        );
        if with_done {
            sse.push_str("data: [DONE]\r\n\r\n");
        }

        let server = FakeGeminiSseServer::start(vec![sse]).await;
        let slug = if with_done {
            "p4-split-block-done"
        } else {
            "p4-split-block-eof"
        };
        let (_tmp, state, process, coord_sid) =
            setup_project_swarm_session(server.base_url(), slug).await;

        let err = rpc_err(
            &state,
            "session.prompt",
            json!({ "session_id": coord_sid, "text": "Split prompt block", "wait": true }),
        )
        .await;

        assert_eq!(err.code, error_codes::MODEL_ERROR);
        assert!(
            err.message.contains("Gemini blocked prompt: SAFETY"),
            "done={with_done} got: {}",
            err.message
        );
        assert!(
            !err.message.contains(leak_msg),
            "must not leak blockReasonMessage: {}",
            err.message
        );
        assert!(!is_transient_model_error(&CoreError::Model(
            err.message.clone()
        )));
        assert!(
            process.commands().is_empty(),
            "3-frame split prompt block must NEVER execute earlier buffered tool; executed: {:?}",
            process.commands()
        );
        assert_eq!(
            server.request_count(),
            1,
            "3-frame split prompt block must make strictly 1 model call"
        );

        let proj = rpc_ok(&state, "project.get", json!({ "slug": slug })).await;
        assert_eq!(
            proj["project"]["token_budget"]["spent_total_tokens"], 23,
            "Frame 3 late usageMetadata (23 tokens) must be recorded exact-once (done={with_done})"
        );

        let telem = rpc_ok(
            &state,
            "telemetry.sessions",
            json!({ "session_id": coord_sid }),
        )
        .await;
        let rows: Vec<SessionMetrics> =
            serde_json::from_value(telem["sessions"].clone()).expect("Vec<SessionMetrics>");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].outcome, SessionOutcome::Error);
    }
}
