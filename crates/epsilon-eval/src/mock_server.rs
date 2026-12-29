//! Built-in loopback scripted HTTP+SSE OpenAI Responses & Gemini fault/trajectory server.
//!
//! Zero external network calls: binds strictly to `127.0.0.1:0` and records every
//! incoming HTTP request for fail-closed black-box contract assertions.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use super::schema::MockReplySpec;

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub body: String,
    pub json: Option<Value>,
}

#[derive(Debug, Clone)]
pub enum MockAction {
    HttpError {
        status: u16,
        message: String,
        retry_after: Option<u64>,
    },
    OpenAiText {
        text: String,
        delay_ms: u64,
        prompt_tokens: u64,
        output_tokens: u64,
    },
    OpenAiBashCall {
        call_id: String,
        command: String,
        background: bool,
        delay_ms: u64,
        prompt_tokens: u64,
        output_tokens: u64,
    },
    /// For `background: true` Persistent responses: returns a queued/in-progress JSON response
    /// on `POST /v1/responses`, then transitions to `completed` on `GET /v1/responses/{id}`.
    OpenAiPersistent {
        response_id: String,
        final_text: String,
        fail_first_poll_503: bool,
        prompt_tokens: u64,
        output_tokens: u64,
    },
    GeminiText {
        text: String,
        prompt_tokens: u64,
        output_tokens: u64,
    },
}

#[derive(Debug, Clone, Default)]
pub struct OpenAiUsageExtras {
    pub cached_input_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub reasoning_tokens: Option<u64>,
    pub omit_usage: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ExtendedMockMetrics {
    pub retries_by_role: BTreeMap<String, u64>,
    pub cache_write_by_role: BTreeMap<String, u64>,
}

impl ExtendedMockMetrics {
    pub fn record_cache_write(&mut self, role: String, tokens: u64) {
        let total = self.cache_write_by_role.entry(role).or_default();
        *total = total.saturating_add(tokens);
    }
}

pub fn classify_swarm_member_role(member_name: &str) -> &'static str {
    let lower = member_name.trim().to_ascii_lowercase();
    if lower == "coordinator"
        || lower.starts_with("coordinator-")
        || lower.ends_with("-coordinator")
    {
        "coordinator"
    } else if lower == "reviewer"
        || lower.starts_with("reviewer-")
        || lower.ends_with("-reviewer")
        || lower.contains("review")
    {
        "reviewer"
    } else {
        "worker"
    }
}

pub fn infer_role_from_body(explicit: Option<&str>, body: &str) -> String {
    if let Some(r) = explicit {
        return classify_swarm_member_role(r).to_owned();
    }
    if body.contains("FRESH_REVIEW") || body.contains("reviewer") {
        "reviewer".to_owned()
    } else if body.contains("COORD_") || body.contains("coordinator") {
        "coordinator".to_owned()
    } else {
        "worker".to_owned()
    }
}

#[derive(Debug, Clone)]
pub struct ScriptedRule {
    pub match_contains: Option<String>,
    pub action: MockAction,
    pub usage_extras: OpenAiUsageExtras,
    pub remaining_retries: u64,
    pub role: Option<String>,
}

impl ScriptedRule {
    pub fn any(action: MockAction) -> Self {
        Self {
            match_contains: None,
            action,
            usage_extras: OpenAiUsageExtras::default(),
            remaining_retries: 0,
            role: None,
        }
    }

    pub fn when_contains(needle: impl Into<String>, action: MockAction) -> Self {
        Self {
            match_contains: Some(needle.into()),
            action,
            usage_extras: OpenAiUsageExtras::default(),
            remaining_retries: 0,
            role: None,
        }
    }
}

#[derive(Debug)]
struct PersistentJob {
    final_text: String,
    fail_first_poll_503: bool,
    polls: u64,
    cancelled: bool,
    prompt_tokens: u64,
    output_tokens: u64,
}

struct SharedMockState {
    rules: Vec<ScriptedRule>,
    requests: Vec<RecordedRequest>,
    persistent_jobs: BTreeMap<String, PersistentJob>,
    call_seq: u64,
    default_fallback_text: String,
    metrics: ExtendedMockMetrics,
}

pub struct LoopbackMockServer {
    addr: SocketAddr,
    state: Arc<Mutex<SharedMockState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl LoopbackMockServer {
    pub async fn start(rules: Vec<ScriptedRule>) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind mock server: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("mock server local_addr: {e}"))?;

        let state = Arc::new(Mutex::new(SharedMockState {
            rules,
            requests: Vec::new(),
            persistent_jobs: BTreeMap::new(),
            call_seq: 0,
            default_fallback_text: "Mock turn completed.".to_owned(),
            metrics: ExtendedMockMetrics::default(),
        }));

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let accept_state = Arc::clone(&state);

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let conn_state = Arc::clone(&accept_state);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let req_state = Arc::clone(&conn_state);
                                async move { Ok::<_, Infallible>(handle_request(req, req_state).await) }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    pub fn from_mock_replies(replies: &[MockReplySpec]) -> Vec<ScriptedRule> {
        Self::from_trajectory_replies("", replies)
    }

    pub fn from_trajectory_replies(workflow: &str, replies: &[MockReplySpec]) -> Vec<ScriptedRule> {
        // A single worker can mention other roles in its prompt.
        let default_role = match workflow {
            "single" | "compaction" | "background" | "budget" | "steer" => Some("worker"),
            _ => None,
        };
        let mut rules = Vec::with_capacity(replies.len());
        for (idx, spec) in replies.iter().enumerate() {
            let action = if let Some(cmd) = &spec.bash_command {
                MockAction::OpenAiBashCall {
                    call_id: format!("call_eval_{}", idx + 1),
                    command: cmd.clone(),
                    background: spec.bash_background,
                    delay_ms: spec.delay_ms.unwrap_or(0),
                    prompt_tokens: spec.prompt_tokens,
                    output_tokens: spec.output_tokens,
                }
            } else {
                MockAction::OpenAiText {
                    text: spec
                        .text
                        .clone()
                        .unwrap_or_else(|| "Task completed.".to_owned()),
                    delay_ms: spec.delay_ms.unwrap_or(0),
                    prompt_tokens: spec.prompt_tokens,
                    output_tokens: spec.output_tokens,
                }
            };
            rules.push(ScriptedRule {
                match_contains: spec.match_contains.clone(),
                action,
                usage_extras: OpenAiUsageExtras {
                    cached_input_tokens: spec.cached_input_tokens,
                    cache_write_tokens: spec.cache_write_tokens,
                    reasoning_tokens: spec.reasoning_tokens,
                    omit_usage: spec.omit_usage,
                },
                remaining_retries: spec.retry_before_success,
                role: spec.role.as_deref().or(default_role).map(str::to_owned),
            });
        }
        rules
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn extended_metrics(&self) -> ExtendedMockMetrics {
        self.state.lock().unwrap().metrics.clone()
    }

    pub fn push_rule(&self, rule: ScriptedRule) {
        self.state.lock().unwrap().rules.push(rule);
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for LoopbackMockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<Mutex<SharedMockState>>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
    let parsed_json = serde_json::from_str::<Value>(&body_str).ok();

    {
        let mut guard = state.lock().unwrap();
        guard.requests.push(RecordedRequest {
            method: method.as_str().to_owned(),
            path: path.clone(),
            body: body_str.clone(),
            json: parsed_json.clone(),
        });
    }

    // Handle OpenAI Persistent cancel: POST /v1/responses/{id}/cancel
    if method == Method::POST
        && let Some(rest) = path.strip_prefix("/v1/responses/")
        && let Some(resp_id) = rest.strip_suffix("/cancel")
    {
        let mut guard = state.lock().unwrap();
        if let Some(job) = guard.persistent_jobs.get_mut(resp_id) {
            job.cancelled = true;
        }
        return json_response(
            StatusCode::OK,
            json!({
                "id": resp_id,
                "object": "response",
                "status": "cancelled",
                "output": []
            }),
        );
    }

    // Handle OpenAI Persistent poll: GET /v1/responses/{id}
    if method == Method::GET
        && let Some(resp_id) = path.strip_prefix("/v1/responses/")
    {
        let poll_outcome = {
            let mut guard = state.lock().unwrap();
            if let Some(job) = guard.persistent_jobs.get_mut(resp_id) {
                job.polls += 1;
                if job.fail_first_poll_503 && job.polls == 1 {
                    Some(Err(503u16))
                } else if job.cancelled {
                    Some(Ok(json!({
                        "id": resp_id,
                        "object": "response",
                        "status": "cancelled",
                        "output": []
                    })))
                } else {
                    Some(Ok(build_openai_completed_response_obj(
                        resp_id,
                        &job.final_text,
                        None,
                        job.prompt_tokens,
                        job.output_tokens,
                        &OpenAiUsageExtras::default(),
                    )))
                }
            } else {
                None
            }
        };
        return match poll_outcome {
            Some(Err(code)) => error_response(
                StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                "transient poll error",
                Some(0),
            ),
            Some(Ok(payload)) => json_response(StatusCode::OK, payload),
            None => error_response(StatusCode::NOT_FOUND, "unknown response id", None),
        };
    }

    // Handle Gemini streamGenerateContent
    if method == Method::POST && path.contains(":streamGenerateContent") {
        let (action, _) = pop_matching_action(&state, &body_str);
        return match action {
            MockAction::HttpError {
                status,
                message,
                retry_after,
            } => error_response(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                &message,
                retry_after,
            ),
            MockAction::GeminiText {
                text,
                prompt_tokens,
                output_tokens,
            }
            | MockAction::OpenAiText {
                text,
                prompt_tokens,
                output_tokens,
                ..
            } => {
                let chunk = json!({
                    "candidates": [{
                        "content": {
                            "role": "model",
                            "parts": [{ "text": text }]
                        },
                        "finishReason": "STOP"
                    }],
                    "usageMetadata": {
                        "promptTokenCount": prompt_tokens,
                        "candidatesTokenCount": output_tokens,
                        "totalTokenCount": prompt_tokens + output_tokens
                    }
                });
                let sse = format!("data: {}\n\n", chunk);
                sse_response(sse)
            }
            _ => error_response(
                StatusCode::BAD_REQUEST,
                "unsupported mock action on Gemini endpoint",
                None,
            ),
        };
    }

    // Handle OpenAI POST /v1/responses
    if method == Method::POST && path == "/v1/responses" {
        let is_background = parsed_json
            .as_ref()
            .and_then(|v| v.get("background"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        // If this looks like a compaction summary request and no explicit rule matches "compact",
        // synthesize a faithful deterministic summary preserving all structured tokens/markers.
        let is_compaction = is_compaction_request(&body_str);
        let (action, extras) =
            pop_matching_action_with_compaction(&state, &body_str, is_compaction);

        match action {
            MockAction::HttpError {
                status,
                message,
                retry_after,
            } => error_response(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                &message,
                retry_after,
            ),
            MockAction::OpenAiPersistent {
                response_id,
                final_text,
                fail_first_poll_503,
                prompt_tokens,
                output_tokens,
            } => {
                {
                    let mut guard = state.lock().unwrap();
                    guard.persistent_jobs.insert(
                        response_id.clone(),
                        PersistentJob {
                            final_text,
                            fail_first_poll_503,
                            polls: 0,
                            cancelled: false,
                            prompt_tokens,
                            output_tokens,
                        },
                    );
                }
                json_response(
                    StatusCode::OK,
                    json!({
                        "id": response_id,
                        "object": "response",
                        "status": "in_progress",
                        "output": []
                    }),
                )
            }
            MockAction::OpenAiText {
                text,
                delay_ms,
                prompt_tokens,
                output_tokens,
            } => {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let resp_id = next_resp_id(&state);
                if is_background {
                    return json_response(
                        StatusCode::OK,
                        build_openai_completed_response_obj(
                            &resp_id,
                            &text,
                            None,
                            prompt_tokens,
                            output_tokens,
                            &extras,
                        ),
                    );
                }
                sse_response(build_openai_text_sse(
                    &resp_id,
                    &text,
                    prompt_tokens,
                    output_tokens,
                    &extras,
                ))
            }
            MockAction::OpenAiBashCall {
                call_id,
                command,
                background,
                delay_ms,
                prompt_tokens,
                output_tokens,
            } => {
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let resp_id = next_resp_id(&state);
                let mut args_obj = serde_json::Map::new();
                args_obj.insert("command".to_owned(), Value::String(command));
                if background {
                    args_obj.insert("background".to_owned(), Value::Bool(true));
                }
                let args_str = Value::Object(args_obj).to_string();
                if is_background {
                    return json_response(
                        StatusCode::OK,
                        build_openai_completed_response_obj(
                            &resp_id,
                            "",
                            Some((&call_id, "bash", &args_str)),
                            prompt_tokens,
                            output_tokens,
                            &extras,
                        ),
                    );
                }
                sse_response(build_openai_tool_call_sse(
                    &resp_id,
                    &call_id,
                    "bash",
                    &args_str,
                    prompt_tokens,
                    output_tokens,
                    &extras,
                ))
            }
            MockAction::GeminiText {
                text,
                prompt_tokens,
                output_tokens,
            } => {
                let resp_id = next_resp_id(&state);
                sse_response(build_openai_text_sse(
                    &resp_id,
                    &text,
                    prompt_tokens,
                    output_tokens,
                    &extras,
                ))
            }
        }
    } else if method == Method::GET && path == "/v1/models" {
        json_response(
            StatusCode::OK,
            json!({
                "object": "list",
                "data": [{ "id": "gpt-5", "object": "model" }]
            }),
        )
    } else {
        error_response(
            StatusCode::NOT_FOUND,
            &format!("mock server unhandled route {method} {path}"),
            None,
        )
    }
}

fn next_resp_id(state: &Arc<Mutex<SharedMockState>>) -> String {
    let mut guard = state.lock().unwrap();
    guard.call_seq += 1;
    format!("resp_eval_{}", guard.call_seq)
}

fn is_compaction_request(body: &str) -> bool {
    body.contains("Summarize the conversation history")
        || body.contains("compaction summary")
        || body.contains("Preserve key facts, decisions, file paths")
        || body.contains("<compaction_summary>")
        || body.contains("compact the earlier conversation")
}

fn synthesize_compaction_summary(body: &str) -> String {
    // Extract salient lines/tokens so real compaction preserves exact user constraints & markers.
    let mut preserved = Vec::new();
    for token in body
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '{' | '}' | '[' | ']'))
    {
        let clean = token.trim_matches(|c: char| matches!(c, '.' | ';' | ':' | '(' | ')'));
        let looks_like_marker = clean.starts_with("EPS_")
            || clean.starts_with("INVARIANT_")
            || clean.starts_with("API_VERSION")
            || clean.starts_with("EXIT_CODE")
            || clean.starts_with("OUTPUT_FILE")
            || clean.starts_with("SORT_ORDER")
            || (clean.contains('=')
                && clean.chars().next().is_some_and(|c| c.is_ascii_uppercase()));
        if looks_like_marker && !preserved.iter().any(|p| p == clean) {
            preserved.push(clean.to_owned());
        }
    }
    if preserved.is_empty() {
        "Compaction summary: preserved earlier workspace context and constraints.".to_owned()
    } else {
        format!(
            "Compaction summary preserving required constraints and markers: {}",
            preserved.join(", ")
        )
    }
}

fn dispatch_rule_at(
    guard: &mut SharedMockState,
    pos: usize,
    body: &str,
) -> (MockAction, OpenAiUsageExtras) {
    let role = infer_role_from_body(guard.rules[pos].role.as_deref(), body);
    if guard.rules[pos].remaining_retries > 0 {
        guard.rules[pos].remaining_retries -= 1;
        *guard.metrics.retries_by_role.entry(role).or_insert(0) += 1;
        return (
            MockAction::HttpError {
                status: 503,
                message: "simulated transient 503 for retry accounting".to_owned(),
                retry_after: Some(0),
            },
            OpenAiUsageExtras::default(),
        );
    }
    let rule = guard.rules.remove(pos);
    if let Some(cw) = rule.usage_extras.cache_write_tokens {
        guard.metrics.record_cache_write(role, cw);
    }
    (rule.action, rule.usage_extras)
}

fn pop_matching_action(
    state: &Arc<Mutex<SharedMockState>>,
    body: &str,
) -> (MockAction, OpenAiUsageExtras) {
    pop_matching_action_with_compaction(state, body, false)
}

fn pop_matching_action_with_compaction(
    state: &Arc<Mutex<SharedMockState>>,
    body: &str,
    is_compaction: bool,
) -> (MockAction, OpenAiUsageExtras) {
    let mut guard = state.lock().unwrap();
    // First prefer an explicit match_contains rule whose needle is present in body.
    if let Some(pos) = guard.rules.iter().position(|r| {
        r.match_contains
            .as_deref()
            .is_some_and(|needle| body.contains(needle))
    }) {
        return dispatch_rule_at(&mut guard, pos, body);
    }
    // If this is a daemon compaction turn without an explicit compaction rule, synthesize
    // a summary without consuming the session's next normal turn rule.
    if is_compaction {
        return (
            MockAction::OpenAiText {
                text: synthesize_compaction_summary(body),
                delay_ms: 0,
                prompt_tokens: 90,
                output_tokens: 40,
            },
            OpenAiUsageExtras::default(),
        );
    }
    // Otherwise pop the first unconditioned rule (`match_contains == None`).
    if let Some(pos) = guard.rules.iter().position(|r| r.match_contains.is_none()) {
        return dispatch_rule_at(&mut guard, pos, body);
    }
    (
        MockAction::OpenAiText {
            text: guard.default_fallback_text.clone(),
            delay_ms: 0,
            prompt_tokens: 60,
            output_tokens: 20,
        },
        OpenAiUsageExtras::default(),
    )
}

fn build_openai_completed_response_obj(
    resp_id: &str,
    text: &str,
    tool_call: Option<(&str, &str, &str)>,
    prompt_tokens: u64,
    output_tokens: u64,
    extras: &OpenAiUsageExtras,
) -> Value {
    let mut output = Vec::new();
    if !text.is_empty() {
        output.push(json!({
            "type": "message",
            "id": format!("msg_{resp_id}"),
            "role": "assistant",
            "status": "completed",
            "content": [{
                "type": "output_text",
                "text": text
            }]
        }));
    }
    if let Some((call_id, name, arguments)) = tool_call {
        output.push(json!({
            "type": "function_call",
            "id": format!("fc_{resp_id}"),
            "call_id": call_id,
            "name": name,
            "arguments": arguments,
            "status": "completed"
        }));
    }
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_owned(), json!(resp_id));
    obj.insert("object".to_owned(), json!("response"));
    obj.insert("status".to_owned(), json!("completed"));
    obj.insert("output".to_owned(), Value::Array(output));

    if !extras.omit_usage {
        let mut usage = serde_json::Map::new();
        usage.insert("input_tokens".to_owned(), json!(prompt_tokens));
        usage.insert("output_tokens".to_owned(), json!(output_tokens));
        usage.insert(
            "total_tokens".to_owned(),
            json!(prompt_tokens.saturating_add(output_tokens)),
        );
        if let Some(cached) = extras.cached_input_tokens {
            usage.insert(
                "input_tokens_details".to_owned(),
                json!({ "cached_tokens": cached }),
            );
        }
        if let Some(reasoning) = extras.reasoning_tokens {
            usage.insert(
                "output_tokens_details".to_owned(),
                json!({ "reasoning_tokens": reasoning }),
            );
        }
        obj.insert("usage".to_owned(), Value::Object(usage));
    }
    Value::Object(obj)
}

fn build_openai_text_sse(
    resp_id: &str,
    text: &str,
    prompt_tokens: u64,
    output_tokens: u64,
    extras: &OpenAiUsageExtras,
) -> String {
    let created = json!({
        "type": "response.created",
        "response": { "id": resp_id, "status": "in_progress" }
    });
    let delta = json!({
        "type": "response.output_text.delta",
        "item_id": format!("msg_{resp_id}"),
        "output_index": 0,
        "delta": text
    });
    let completed = json!({
        "type": "response.completed",
        "response": build_openai_completed_response_obj(
            resp_id,
            text,
            None,
            prompt_tokens,
            output_tokens,
            extras
        )
    });
    format!(
        "event: response.created\ndata: {created}\n\n\
         event: response.output_text.delta\ndata: {delta}\n\n\
         event: response.completed\ndata: {completed}\n\n\
         data: [DONE]\n\n"
    )
}

fn build_openai_tool_call_sse(
    resp_id: &str,
    call_id: &str,
    name: &str,
    arguments: &str,
    prompt_tokens: u64,
    output_tokens: u64,
    extras: &OpenAiUsageExtras,
) -> String {
    let created = json!({
        "type": "response.created",
        "response": { "id": resp_id, "status": "in_progress" }
    });
    let item_added = json!({
        "type": "response.output_item.added",
        "output_index": 0,
        "item": {
            "type": "function_call",
            "id": format!("fc_{resp_id}"),
            "call_id": call_id,
            "name": name,
            "arguments": "",
            "status": "in_progress"
        }
    });
    let args_done = json!({
        "type": "response.function_call_arguments.done",
        "item_id": format!("fc_{resp_id}"),
        "output_index": 0,
        "arguments": arguments
    });
    let item_done = json!({
        "type": "response.output_item.done",
        "output_index": 0,
        "item": {
            "type": "function_call",
            "id": format!("fc_{resp_id}"),
            "call_id": call_id,
            "name": name,
            "arguments": arguments,
            "status": "completed"
        }
    });
    let completed = json!({
        "type": "response.completed",
        "response": build_openai_completed_response_obj(
            resp_id,
            "",
            Some((call_id, name, arguments)),
            prompt_tokens,
            output_tokens,
            extras
        )
    });
    format!(
        "event: response.created\ndata: {created}\n\n\
         event: response.output_item.added\ndata: {item_added}\n\n\
         event: response.function_call_arguments.done\ndata: {args_done}\n\n\
         event: response.output_item.done\ndata: {item_done}\n\n\
         event: response.completed\ndata: {completed}\n\n\
         data: [DONE]\n\n"
    )
}

fn sse_response(body: String) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, payload: Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(payload.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn error_response(
    status: StatusCode,
    message: &str,
    retry_after: Option<u64>,
) -> Response<Full<Bytes>> {
    let mut resp = json_response(
        status,
        json!({
            "error": {
                "message": message,
                "type": "eval_fault_injection"
            }
        }),
    );
    if let Some(secs) = retry_after
        && let Ok(val) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}
