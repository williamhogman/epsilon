use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use epsilon_core::{
    AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashOutputEvent, BashRunRequest, BashRunResult,
    Clock, CoreError, CoreResult, ModelClient, ModelMessage, ModelMessageRole, ModelPart,
    ModelRequest, ModelStreamEvent, ProcessRunner, RngSource, ToolRegistry, TurnRunSummary,
    WorkspaceFs,
};
use epsilon_openai::{
    DEFAULT_OPENAI_BASE_URL, ENV_OPENAI_API_KEY, ENV_OPENAI_BASE_URL, MAX_PROMPT_CACHE_KEY_LEN,
    OpenAiAuth, OpenAiClient, PROMPT_CACHE_KEY_PREFIX, PromptCacheRetention, ResponseStatus,
    ResponsesRequest, RetryPolicy, SseFrame, SseParser, WireReasoningEffort, WireTool,
    derive_prompt_cache_key, is_retryable_status, parse_retry_after, validate_response_id,
};
use epsilon_proto::{
    CoreTool, ImageAttachment, ModelConfig, PromptMode, SessionId, TaskId, TaskInfo, ThinkingLevel,
    TokenUsage, ToolCall, ToolDefinition, ToolResult,
};
use futures::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// Deterministic Loopback HTTP Mock Server (zero live API calls, [D8])
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Debug, Clone)]
struct MockHttpResponse {
    status_line: &'static str,
    headers: Vec<(&'static str, String)>,
    chunks: Vec<Vec<u8>>,
}

impl MockHttpResponse {
    fn json(status_line: &'static str, value: &Value) -> Self {
        Self {
            status_line,
            headers: vec![("Content-Type", "application/json".to_owned())],
            chunks: vec![serde_json::to_vec(value).expect("serialize mock json")],
        }
    }

    fn sse(body: impl Into<String>) -> Self {
        Self {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream".to_owned())],
            chunks: vec![body.into().into_bytes()],
        }
    }

    fn sse_chunks(chunks: Vec<Vec<u8>>) -> Self {
        Self {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream".to_owned())],
            chunks,
        }
    }

    fn text(status_line: &'static str, body: impl Into<String>) -> Self {
        Self {
            status_line,
            headers: vec![("Content-Type", "text/plain".to_owned())],
            chunks: vec![body.into().into_bytes()],
        }
    }

    fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> CapturedHttpRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = socket.read(&mut tmp).await.expect("read request bytes");
        assert!(n > 0, "unexpected EOF while reading HTTP headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().expect("request line");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().expect("method").to_owned();
    let path = parts.next().expect("path").to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while buf.len() < header_end + content_length {
        let n = socket.read(&mut tmp).await.expect("read request body");
        assert!(n > 0, "unexpected EOF while reading HTTP body");
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();

    CapturedHttpRequest {
        method,
        path,
        headers,
        body,
    }
}

async fn spawn_mock_server(
    responses: Vec<MockHttpResponse>,
) -> (
    String,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<Vec<CapturedHttpRequest>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);

    let handle = tokio::spawn(async move {
        let mut captured = Vec::new();
        for resp in responses {
            let (mut socket, _) = listener.accept().await.expect("accept connection");
            let req = read_http_request(&mut socket).await;
            count_clone.fetch_add(1, Ordering::SeqCst);
            captured.push(req);

            let total_len: usize = resp.chunks.iter().map(Vec::len).sum();
            let mut header_block = format!("HTTP/1.1 {}\r\n", resp.status_line);
            for (k, v) in &resp.headers {
                header_block.push_str(&format!("{k}: {v}\r\n"));
            }
            header_block.push_str(&format!(
                "Content-Length: {total_len}\r\nConnection: close\r\n\r\n"
            ));
            socket
                .write_all(header_block.as_bytes())
                .await
                .expect("write response headers");
            for chunk in &resp.chunks {
                socket
                    .write_all(chunk)
                    .await
                    .expect("write response body chunk");
                socket.flush().await.expect("flush chunk");
            }
            let _ = socket.shutdown().await;
        }
        captured
    });

    (format!("http://{addr}"), count, handle)
}

fn sample_request(model: ModelConfig) -> ModelRequest {
    ModelRequest {
        model,
        system_instruction: Some("Be deterministic and concise.".to_owned()),
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "Inspect the workspace.".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: ToolRegistry::tool_definitions(),
    }
}

fn sse_frame(event: &str, data: &Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

// ---------------------------------------------------------------------------
// 1. Auth, Config, URL & Fail-Closed response_id Validation
// ---------------------------------------------------------------------------

#[test]
fn auth_env_lookup_redaction_and_fail_closed_validation() {
    let secret = "sk-proj-SuperSecretOpenAiKey98765";

    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let err = OpenAiAuth::from_env_lookup(|k| empty.get(k).map(|v| (*v).to_owned())).unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains(ENV_OPENAI_API_KEY)));

    let mut env = BTreeMap::new();
    env.insert(ENV_OPENAI_API_KEY, secret);
    let auth =
        OpenAiAuth::from_env_lookup(|k| env.get(k).map(|v| (*v).to_owned())).expect("default auth");
    assert_eq!(auth.base_url(), DEFAULT_OPENAI_BASE_URL);
    assert_eq!(
        auth.responses_url(None).expect("responses url").as_str(),
        "https://api.openai.com/v1/responses"
    );
    assert_eq!(
        auth.response_url("resp_abc123", None)
            .expect("response url")
            .as_str(),
        "https://api.openai.com/v1/responses/resp_abc123"
    );
    assert_eq!(
        auth.cancel_response_url("resp_abc123", None)
            .expect("cancel url")
            .as_str(),
        "https://api.openai.com/v1/responses/resp_abc123/cancel"
    );

    let debug_str = format!("{auth:?}");
    assert!(!debug_str.contains(secret));
    assert!(debug_str.contains("[REDACTED]"));

    let client = OpenAiClient::new(auth).expect("build client");
    let client_debug = format!("{client:?}");
    assert!(!client_debug.contains(secret));
    assert!(client_debug.contains("[REDACTED]"));

    // Custom base URL with or without `/v1` avoids `/v1/v1/responses`.
    env.insert(ENV_OPENAI_BASE_URL, "https://gateway.example.test/v1/");
    let gw =
        OpenAiAuth::from_env_lookup(|k| env.get(k).map(|v| (*v).to_owned())).expect("gateway auth");
    assert_eq!(
        gw.responses_url(None).expect("gateway url").as_str(),
        "https://gateway.example.test/v1/responses"
    );

    // Reject invalid base URLs (query strings, fragments, non-http schemes, embedded credentials).
    for bad_base in [
        "ftp://api.openai.com",
        "https://api.openai.com?key=leak",
        "https://api.openai.com#frag",
        "https://user:pass@api.openai.com",
    ] {
        assert!(
            OpenAiAuth::with_base_url(secret, bad_base).is_err(),
            "expected invalid base URL '{bad_base}' to fail closed"
        );
    }
}

#[tokio::test]
async fn fail_closed_response_id_validation_blocks_requests_before_network() {
    let auth = OpenAiAuth::with_base_url("sk-test-key", "http://127.0.0.1:1").expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    for bad_id in [
        "",
        ".",
        "..",
        "../v1/models",
        "resp/cancel",
        "resp\\cancel",
        "resp?include=all",
        "resp#frag",
        "resp%2f123",
        "resp 123",
        "resp\t123",
        "resp\r\n",
        "resp:123",
        "resp;123",
        "resp@evil.com",
        "resp_é",
        "resp_🔥",
    ] {
        assert!(validate_response_id(bad_id).is_err());
        let get_err = client.get_response(bad_id).await.unwrap_err();
        assert!(
            matches!(get_err, CoreError::Model(ref msg) if msg.contains("invalid OpenAI response_id")),
            "get_response should fail closed for '{bad_id}', got {get_err:?}"
        );
        let cancel_err = client.cancel_response(bad_id).await.unwrap_err();
        assert!(
            matches!(cancel_err, CoreError::Model(ref msg) if msg.contains("invalid OpenAI response_id")),
            "cancel_response should fail closed for '{bad_id}', got {cancel_err:?}"
        );
        let poll_err = client
            .poll_background_response(bad_id, Duration::ZERO, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(poll_err, CoreError::Model(ref msg) if msg.contains("invalid OpenAI response_id")),
            "poll_background_response should fail closed for '{bad_id}', got {poll_err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Wire Request Conversion (ThinkingLevel, Persistent mode, Tools, History)
// ---------------------------------------------------------------------------

#[test]
fn wire_request_thinking_levels_web_search_and_pr03_enforcement() {
    // ThinkingLevel::Off omits `reasoning`.
    let mut off_model = ModelConfig::new("gpt-6.3-astra");
    off_model.thinking_level = ThinkingLevel::Off;
    let off_wire =
        ResponsesRequest::from_model_request(&sample_request(off_model)).expect("off wire request");
    let off_json = serde_json::to_value(&off_wire).expect("serialize off");
    assert!(off_json.get("reasoning").is_none());
    assert_eq!(off_json["stream"], json!(true));
    assert!(off_json.get("background").is_none());

    // Non-persistent levels map to reasoning.effort + summary: "auto".
    for (level, expected_effort, expected_str) in [
        (
            ThinkingLevel::Minimal,
            WireReasoningEffort::Minimal,
            "minimal",
        ),
        (ThinkingLevel::Low, WireReasoningEffort::Low, "low"),
        (ThinkingLevel::Medium, WireReasoningEffort::Medium, "medium"),
        (ThinkingLevel::High, WireReasoningEffort::High, "high"),
        (ThinkingLevel::XHigh, WireReasoningEffort::XHigh, "xhigh"),
        (ThinkingLevel::Max, WireReasoningEffort::Max, "max"),
    ] {
        let mut model = ModelConfig::new("gpt-6.3-astra");
        model.thinking_level = level;
        let wire = ResponsesRequest::from_model_request(&sample_request(model))
            .expect("streaming wire request");
        let reasoning = wire.reasoning.as_ref().expect("reasoning present");
        assert_eq!(reasoning.effort, Some(expected_effort));
        assert_eq!(reasoning.summary.as_deref(), Some("auto"));
        let v = serde_json::to_value(&wire).expect("serialize");
        assert_eq!(v["reasoning"]["effort"], json!(expected_str));
        assert_eq!(v["reasoning"]["summary"], json!("auto"));
    }

    // `google_search: true` appends native `{ "type": "web_search" }` alongside bash & view_image.
    let mut search_model = ModelConfig::new("gpt-6.3-astra");
    search_model.google_search = true;
    let search_wire = ResponsesRequest::from_model_request(&sample_request(search_model))
        .expect("web_search wire request");
    assert_eq!(search_wire.tools.len(), 3);
    assert!(matches!(search_wire.tools[2], WireTool::WebSearch));
    let search_json = serde_json::to_value(&search_wire).expect("serialize");
    let serialized_tools = search_json["tools"].as_array().expect("tools array");
    let fn_tools: Vec<&Value> = serialized_tools
        .iter()
        .filter(|tool| tool["type"] == "function")
        .collect();
    assert_eq!(fn_tools.len(), 2);
    for tool in fn_tools {
        assert_eq!(
            tool["strict"],
            json!(false),
            "every OpenAI function tool must serialize strict: false, got {tool}"
        );
    }
    assert_eq!(search_json["tools"][2], json!({ "type": "web_search" }));

    // PR-03: unknown tools are rejected fail-closed.
    let mut bad_req = sample_request(ModelConfig::new("gpt-6.3-astra"));
    bad_req.tools.push(ToolDefinition {
        tool: CoreTool::Bash,
        name: "read_file".to_owned(),
        description: "disallowed".to_owned(),
        parameters_schema: json!({}),
    });
    let err = ResponsesRequest::from_model_request(&bad_req).unwrap_err();
    assert!(matches!(err, CoreError::UnknownTool(ref name) if name == "read_file"));
}

#[test]
fn wire_request_roundtrips_history_tool_results_images_and_reasoning_signatures() {
    let req = ModelRequest {
        model: ModelConfig::new("gpt-6.3-astra"),
        system_instruction: Some("System rules.".to_owned()),
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![
                    ModelPart::Text {
                        text: "Check screenshot".to_owned(),
                        thought_signature: None,
                    },
                    ModelPart::InlineImage(ImageAttachment {
                        mime_type: "image/png".to_owned(),
                        base64_data: "AAAA".to_owned(),
                        path: Some("a.png".to_owned()),
                        artifact_sha256: None,
                    }),
                ],
            },
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    ModelPart::Thought {
                        text: "Checking file first.".to_owned(),
                        thought_signature: Some(
                            r#"{"id":"rs_01","encrypted_content":"enc_opaque_blob"}"#.to_owned(),
                        ),
                    },
                    ModelPart::FunctionCall(ToolCall {
                        id: "call_view_1".to_owned(),
                        tool: CoreTool::ViewImage,
                        arguments: json!({ "path": "shot.png" }),
                        thought_signature: None,
                    }),
                ],
            },
            ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![ModelPart::FunctionResponse(ToolResult {
                    call_id: "call_view_1".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: "loaded shot.png".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: Some(TaskId::from("task-1")),
                    image: Some(ImageAttachment {
                        mime_type: "image/jpeg".to_owned(),
                        base64_data: "BBBB".to_owned(),
                        path: Some("shot.png".to_owned()),
                        artifact_sha256: None,
                    }),
                })],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = ResponsesRequest::from_model_request(&req).expect("convert history");
    let v = serde_json::to_value(&wire).expect("serialize");
    let items = v["input"].as_array().expect("input array");
    assert_eq!(items.len(), 5);
    assert_eq!(items[0]["type"], "message");
    assert_eq!(items[0]["role"], "user");
    assert_eq!(
        items[0]["content"][1]["image_url"],
        "data:image/png;base64,AAAA"
    );
    assert_eq!(items[1]["type"], "reasoning");
    assert_eq!(items[1]["id"], "rs_01");
    assert_eq!(items[1]["encrypted_content"], "enc_opaque_blob");
    assert_eq!(items[2]["type"], "function_call");
    assert_eq!(items[2]["call_id"], "call_view_1");
    assert_eq!(items[2]["name"], "view_image");
    assert_eq!(items[3]["type"], "function_call_output");
    assert_eq!(items[3]["call_id"], "call_view_1");
    assert_eq!(items[4]["type"], "message");
    assert_eq!(
        items[4]["content"][0]["image_url"],
        "data:image/jpeg;base64,BBBB"
    );
}

// ---------------------------------------------------------------------------
// 3. Normal SSE Streaming Loopback Tests (gpt-6.3-astra, Reasoning, Multi-Tool,
//    web_search + url_citation, TokenUsage, Chunked UTF-8, Errors)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loopback_streaming_sse_reasoning_text_web_search_multi_tool_and_usage() {
    let secret = "sk-test-stream-secret-42";

    let sse_stream_body = [
        sse_frame(
            "response.created",
            &json!({
                "type": "response.created",
                "response": { "id": "resp_stream_1", "status": "in_progress", "model": "gpt-6.3-astra" }
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": { "id": "rs_item_1", "type": "reasoning", "summary": [] }
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_item_1",
                "output_index": 0,
                "delta": "Inspecting "
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_item_1",
                "output_index": 0,
                "delta": "git status."
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "id": "rs_item_1",
                    "type": "reasoning",
                    "summary": [{ "type": "summary_text", "text": "Inspecting git status." }],
                    "encrypted_content": "gAAAA_opaque_reasoning_sig"
                }
            }),
        ),
        // Server-side web_search_call item must be handled cleanly without failing.
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 1,
                "item": { "id": "ws_1", "type": "web_search_call", "status": "in_progress" }
            }),
        ),
        sse_frame(
            "response.web_search_call.completed",
            &json!({
                "type": "response.web_search_call.completed",
                "item_id": "ws_1",
                "output_index": 1
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 1,
                "item": {
                    "id": "ws_1",
                    "type": "web_search_call",
                    "status": "completed",
                    "action": { "type": "search", "query": "rust edition 2024" }
                }
            }),
        ),
        // Assistant text with url_citation annotation.
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 2,
                "item": { "id": "msg_1", "type": "message", "role": "assistant", "content": [] }
            }),
        ),
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 2,
                "delta": "Running checks — "
            }),
        ),
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 2,
                "delta": "see docs."
            }),
        ),
        sse_frame(
            "response.output_text.annotation.added",
            &json!({
                "type": "response.output_text.annotation.added",
                "item_id": "msg_1",
                "output_index": 2,
                "annotation": {
                    "type": "url_citation",
                    "url": "https://doc.rust-lang.org/edition-guide/",
                    "title": "Rust Edition Guide",
                    "start_index": 17,
                    "end_index": 26
                }
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 2,
                "item": {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{
                        "type": "output_text",
                        "text": "Running checks — see docs.",
                        "annotations": [{
                            "type": "url_citation",
                            "url": "https://doc.rust-lang.org/edition-guide/",
                            "title": "Rust Edition Guide"
                        }]
                    }]
                }
            }),
        ),
        // Two tool calls in the same turn (`bash` + `view_image`).
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 3,
                "item": {
                    "id": "fc_1",
                    "type": "function_call",
                    "call_id": "call_bash_1",
                    "name": "bash",
                    "arguments": ""
                }
            }),
        ),
        sse_frame(
            "response.function_call_arguments.delta",
            &json!({
                "type": "response.function_call_arguments.delta",
                "item_id": "fc_1",
                "output_index": 3,
                "delta": "{\"command\":\"git "
            }),
        ),
        sse_frame(
            "response.function_call_arguments.delta",
            &json!({
                "type": "response.function_call_arguments.delta",
                "item_id": "fc_1",
                "output_index": 3,
                "delta": "status\"}"
            }),
        ),
        sse_frame(
            "response.function_call_arguments.done",
            &json!({
                "type": "response.function_call_arguments.done",
                "item_id": "fc_1",
                "output_index": 3,
                "arguments": "{\"command\":\"git status\"}"
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 4,
                "item": {
                    "id": "fc_2",
                    "type": "function_call",
                    "call_id": "call_img_2",
                    "name": "view_image",
                    "arguments": ""
                }
            }),
        ),
        sse_frame(
            "response.function_call_arguments.done",
            &json!({
                "type": "response.function_call_arguments.done",
                "item_id": "fc_2",
                "output_index": 4,
                "arguments": "{\"path\":\"ui.png\"}"
            }),
        ),
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_stream_1",
                    "status": "completed",
                    "model": "gpt-6.3-astra",
                    "output": [
                        {
                            "id": "rs_item_1",
                            "type": "reasoning",
                            "summary": [{ "type": "summary_text", "text": "Inspecting git status." }],
                            "encrypted_content": "gAAAA_opaque_reasoning_sig"
                        },
                        { "id": "ws_1", "type": "web_search_call", "status": "completed" },
                        {
                            "id": "msg_1",
                            "type": "message",
                            "role": "assistant",
                            "content": [{
                                "type": "output_text",
                                "text": "Running checks — see docs.",
                                "annotations": [{
                                    "type": "url_citation",
                                    "url": "https://doc.rust-lang.org/edition-guide/"
                                }]
                            }]
                        },
                        {
                            "id": "fc_1",
                            "type": "function_call",
                            "call_id": "call_bash_1",
                            "name": "bash",
                            "arguments": "{\"command\":\"git status\"}"
                        },
                        {
                            "id": "fc_2",
                            "type": "function_call",
                            "call_id": "call_img_2",
                            "name": "view_image",
                            "arguments": "{\"path\":\"ui.png\"}"
                        }
                    ],
                    "usage": {
                        "input_tokens": 1200,
                        "input_tokens_details": { "cached_tokens": 400 },
                        "output_tokens": 350,
                        "output_tokens_details": { "reasoning_tokens": 190 },
                        "total_tokens": 1550
                    }
                }
            }),
        ),
    ]
    .concat();

    // Split across awkward 17-byte chunks (splitting multi-byte UTF-8 em-dash & CRLF boundaries).
    let chunks: Vec<Vec<u8>> = sse_stream_body
        .as_bytes()
        .chunks(17)
        .map(<[u8]>::to_vec)
        .collect();

    let (base_url, _count, handle) =
        spawn_mock_server(vec![MockHttpResponse::sse_chunks(chunks)]).await;
    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let mut model = ModelConfig::new("gpt-6.3-astra");
    model.thinking_level = ThinkingLevel::XHigh;
    model.google_search = true;
    let req = sample_request(model);

    let mut stream = client.stream_turn(req).await.expect("start stream");
    let mut events = Vec::new();
    while let Some(item) = stream.next().await {
        events.push(item.expect("stream event"));
    }

    let captured = handle.await.expect("join server");
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].path, "/v1/responses");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-test-stream-secret-42")
    );
    let sent_body: Value = serde_json::from_str(&captured[0].body).expect("parse request json");
    assert_eq!(sent_body["model"], "gpt-6.3-astra");
    assert_eq!(sent_body["stream"], true);
    assert_eq!(sent_body["reasoning"]["effort"], "xhigh");
    assert_eq!(sent_body["reasoning"]["summary"], "auto");
    assert!(sent_body.get("background").is_none());
    assert_eq!(sent_body["tools"][2], json!({ "type": "web_search" }));

    // Verify StreamProgress liveness events were emitted for reasoning, server-side web_search_call,
    // and buffered function_call_arguments.delta frames.
    use epsilon_proto::StreamWatchdogPhase;
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::StreamingThinking,
                is_comment_only: false,
                ..
            }
        )),
        "expected StreamingThinking StreamProgress, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::ServerToolInProgress,
                is_comment_only: false,
                ..
            }
        )),
        "expected ServerToolInProgress StreamProgress, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::StreamingToolCallArgs,
                is_comment_only: false,
                ..
            }
        )),
        "expected StreamingToolCallArgs StreamProgress, got: {events:?}"
    );

    // Verify exact semantic event sequence: reasoning deltas + signature, text deltas, 2 tool calls, usage, done.
    let semantic_events: Vec<ModelStreamEvent> = events
        .into_iter()
        .filter(|ev| !matches!(ev, ModelStreamEvent::StreamProgress { .. }))
        .collect();
    let expected_usage = TokenUsage {
        prompt_tokens: 1200,
        cached_tokens: 400,
        thought_tokens: 190,
        output_tokens: 350,
        total_tokens: 1550,
    };
    assert_eq!(
        semantic_events,
        vec![
            ModelStreamEvent::ThoughtDelta {
                text: "Inspecting ".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::ThoughtDelta {
                text: "git status.".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::ThoughtDelta {
                text: String::new(),
                thought_signature: Some(
                    r#"{"id":"rs_item_1","encrypted_content":"gAAAA_opaque_reasoning_sig"}"#
                        .to_owned()
                ),
            },
            ModelStreamEvent::TextDelta {
                text: "Running checks — ".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::TextDelta {
                text: "see docs.".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::ToolCall(ToolCall {
                id: "call_bash_1".to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({ "command": "git status" }),
                thought_signature: None,
            }),
            ModelStreamEvent::ToolCall(ToolCall {
                id: "call_img_2".to_owned(),
                tool: CoreTool::ViewImage,
                arguments: json!({ "path": "ui.png" }),
                thought_signature: None,
            }),
            ModelStreamEvent::Usage(expected_usage),
            ModelStreamEvent::Done {
                usage: Some(expected_usage),
                finish_reason: Some("completed".to_owned()),
            },
        ]
    );
}

#[tokio::test]
async fn loopback_sse_error_and_truncated_stream_fail_closed_with_redaction() {
    let secret = "sk-redact-sse-key-777";
    let failed_sse = sse_frame(
        "response.failed",
        &json!({
            "type": "response.failed",
            "response": {
                "id": "resp_fail_1",
                "status": "failed",
                "error": {
                    "code": "server_error",
                    "message": format!("upstream failed for key {secret}")
                }
            }
        }),
    );
    let truncated_sse = sse_frame(
        "response.output_text.delta",
        &json!({
            "type": "response.output_text.delta",
            "item_id": "msg_trunc",
            "output_index": 0,
            "delta": "partial"
        }),
    );

    let (base_url, _count, handle) = spawn_mock_server(vec![
        MockHttpResponse::sse(failed_sse),
        MockHttpResponse::sse(truncated_sse),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    // 1. response.failed surfaces redacted CoreError::Model.
    let mut s1 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s1");
    let err1 = s1.next().await.expect("first item").unwrap_err();
    let msg1 = err1.to_string();
    assert!(msg1.contains("server_error"), "got: {msg1}");
    assert!(!msg1.contains(secret), "secret leaked: {msg1}");
    assert!(
        msg1.contains("[REDACTED]"),
        "expected redaction marker: {msg1}"
    );

    // 2. Truncated stream without response.completed fails closed on EOF.
    let mut s2 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s2");
    assert_eq!(
        s2.next().await.expect("delta").expect("ok delta"),
        ModelStreamEvent::TextDelta {
            text: "partial".to_owned(),
            thought_signature: None,
        }
    );
    let err2 = s2.next().await.expect("eof err").unwrap_err();
    assert!(
        matches!(err2, CoreError::Model(ref m) if m.contains("before response.completed")),
        "expected truncated stream error, got {err2:?}"
    );

    let _ = handle.await.expect("join server");
}

// ---------------------------------------------------------------------------
// 4. Persistent Mode ([D48]): Create, Poll, Resume, Cancel, Stream Turn,
//    Failed/Incomplete, Max-Polls Bound
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loopback_persistent_mode_create_poll_resume_and_cancel() {
    let secret = "sk-persistent-secret-99";
    let (base_url, _count, handle) = spawn_mock_server(vec![
        // 1. POST /v1/responses -> queued
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_bg_001",
                "status": "queued",
                "model": "gpt-6.3-astra",
                "background": true
            }),
        ),
        // 2. GET /v1/responses/resp_bg_001 -> in_progress
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_bg_001",
                "status": "in_progress",
                "model": "gpt-6.3-astra",
                "background": true
            }),
        ),
        // 3. GET /v1/responses/resp_bg_001 -> completed
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_bg_001",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": [{
                    "id": "msg_bg",
                    "type": "message",
                    "role": "assistant",
                    "content": [{ "type": "output_text", "text": "Deep analysis complete." }]
                }],
                "usage": {
                    "input_tokens": 500,
                    "input_tokens_details": { "cached_tokens": 100 },
                    "output_tokens": 200,
                    "output_tokens_details": { "reasoning_tokens": 120 },
                    "total_tokens": 700
                }
            }),
        ),
        // 4. GET /v1/responses/resp_bg_001 -> direct resume fetch
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_bg_001",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": []
            }),
        ),
        // 5. POST /v1/responses/resp_bg_002/cancel -> cancelled
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_bg_002",
                "status": "cancelled",
                "model": "gpt-6.3-astra"
            }),
        ),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let mut model = ModelConfig::new("gpt-6.3-astra");
    model.thinking_level = ThinkingLevel::Max;
    model.persistent_mode = true;
    let req = sample_request(model);

    // Create background response.
    let bg = client
        .create_background_response(&req)
        .await
        .expect("create background");
    assert_eq!(bg.response_id, "resp_bg_001");
    assert_eq!(bg.status, ResponseStatus::Queued);
    assert_eq!(bg.model.as_deref(), Some("gpt-6.3-astra"));

    // Poll queued/in_progress -> completed.
    let completed = client
        .poll_background_response(&bg.response_id, Duration::ZERO, 5)
        .await
        .expect("poll to completion");
    assert_eq!(completed.status, ResponseStatus::Completed);
    assert_eq!(completed.id, "resp_bg_001");

    // Resume via direct get_response.
    let resumed = client
        .get_response("resp_bg_001")
        .await
        .expect("resume response");
    assert_eq!(resumed.status, ResponseStatus::Completed);

    // Cancel a background response.
    let cancelled = client
        .cancel_response("resp_bg_002")
        .await
        .expect("cancel response");
    assert_eq!(cancelled.status, ResponseStatus::Cancelled);

    let captured = handle.await.expect("join server");
    assert_eq!(captured.len(), 5);
    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].path, "/v1/responses");
    let create_body: Value = serde_json::from_str(&captured[0].body).expect("parse create body");
    assert_eq!(create_body["background"], json!(true));
    assert_eq!(create_body["store"], json!(true));
    assert!(create_body.get("stream").is_none());
    assert!(
        create_body
            .get("reasoning")
            .and_then(|r| r.get("effort"))
            .is_none(),
        "[D48]: reasoning.effort must be strictly omitted in Persistent mode"
    );

    assert_eq!(captured[1].method, "GET");
    assert_eq!(captured[1].path, "/v1/responses/resp_bg_001");
    assert_eq!(captured[2].method, "GET");
    assert_eq!(captured[2].path, "/v1/responses/resp_bg_001");
    assert_eq!(captured[3].method, "GET");
    assert_eq!(captured[3].path, "/v1/responses/resp_bg_001");
    assert_eq!(captured[4].method, "POST");
    assert_eq!(captured[4].path, "/v1/responses/resp_bg_002/cancel");
}

#[tokio::test]
async fn loopback_persistent_mode_stream_turn_emits_canonical_event_sequence() {
    let (base_url, _count, handle) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_turn",
                "status": "queued",
                "model": "gpt-6.3-astra",
                "background": true
            }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_turn",
                "status": "in_progress",
                "model": "gpt-6.3-astra"
            }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_turn",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": [
                    {
                        "id": "rs_p1",
                        "type": "reasoning",
                        "summary": [{ "type": "summary_text", "text": "Long horizon plan." }],
                        "encrypted_content": "enc_persist_blob"
                    },
                    {
                        "id": "ws_p1",
                        "type": "web_search_call",
                        "status": "completed"
                    },
                    {
                        "id": "msg_p1",
                        "type": "message",
                        "role": "assistant",
                        "content": [{
                            "type": "output_text",
                            "text": "Verified with citation.",
                            "annotations": [{
                                "type": "url_citation",
                                "url": "https://example.com",
                                "title": "Example"
                            }]
                        }]
                    },
                    {
                        "id": "fc_p1",
                        "type": "function_call",
                        "call_id": "call_bg_bash",
                        "name": "bash",
                        "arguments": "{\"command\":\"cargo test\"}"
                    }
                ],
                "usage": {
                    "input_tokens": 2000,
                    "input_tokens_details": { "cached_tokens": 800 },
                    "output_tokens": 600,
                    "output_tokens_details": { "reasoning_tokens": 450 },
                    "total_tokens": 2600
                }
            }),
        ),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url("sk-persist-key", &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::ZERO, 10);

    let mut model = ModelConfig::new("gpt-6.3-astra");
    model.thinking_level = ThinkingLevel::Max;
    model.persistent_mode = true;
    model.google_search = true;

    let mut stream = client
        .stream_turn(sample_request(model))
        .await
        .expect("persistent stream_turn");
    let mut events = Vec::new();
    while let Some(item) = stream.next().await {
        events.push(item.expect("event"));
    }

    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: epsilon_proto::StreamWatchdogPhase::PersistentPolling,
                is_comment_only: false,
                ..
            }
        )),
        "expected PersistentPolling StreamProgress while polling background response, got: {events:?}"
    );
    let semantic_events: Vec<_> = events
        .into_iter()
        .filter(|ev| !matches!(ev, ModelStreamEvent::StreamProgress { .. }))
        .collect();

    let expected_usage = TokenUsage {
        prompt_tokens: 2000,
        cached_tokens: 800,
        thought_tokens: 450,
        output_tokens: 600,
        total_tokens: 2600,
    };
    assert_eq!(
        semantic_events,
        vec![
            ModelStreamEvent::ThoughtDelta {
                text: "Long horizon plan.".to_owned(),
                thought_signature: Some(
                    r#"{"id":"rs_p1","encrypted_content":"enc_persist_blob"}"#.to_owned()
                ),
            },
            ModelStreamEvent::TextDelta {
                text: "Verified with citation.".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::ToolCall(ToolCall {
                id: "call_bg_bash".to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({ "command": "cargo test" }),
                thought_signature: None,
            }),
            ModelStreamEvent::Usage(expected_usage),
            ModelStreamEvent::Done {
                usage: Some(expected_usage),
                finish_reason: Some("completed".to_owned()),
            },
        ]
    );

    let captured = handle.await.expect("join server");
    let body: Value = serde_json::from_str(&captured[0].body).expect("parse json");
    assert_eq!(body["background"], json!(true));
    assert_eq!(body["store"], json!(true));
    assert!(
        body.get("reasoning")
            .and_then(|r| r.get("effort"))
            .is_none()
    );
    assert_eq!(body["tools"][2], json!({ "type": "web_search" }));
}

#[tokio::test]
async fn loopback_persistent_mode_failed_incomplete_and_max_polls_bound() {
    let (base_url, _count, handle) = spawn_mock_server(vec![
        // Case 1: poll returns terminal `failed` cleanly; stream_turn surfaces CoreError::Model.
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_failed",
                "status": "queued"
            }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_failed",
                "status": "failed",
                "error": { "code": "rate_limit_exceeded", "message": "quota exhausted" }
            }),
        ),
        // Case 2: stream_turn receives terminal `incomplete` -> partial text + finish_reason.
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_inc",
                "status": "queued"
            }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_inc",
                "status": "incomplete",
                "incomplete_details": { "reason": "max_output_tokens" },
                "output": [{
                    "id": "msg_inc",
                    "type": "message",
                    "role": "assistant",
                    "content": [{ "type": "output_text", "text": "Partial answer." }]
                }],
                "usage": { "input_tokens": 100, "output_tokens": 50, "total_tokens": 150 }
            }),
        ),
        // Case 3: poll_background_response exceeds max_polls (2 polls both still in_progress).
        MockHttpResponse::json("200 OK", &json!({ "id": "resp_stuck", "status": "queued" })),
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_stuck", "status": "in_progress" }),
        ),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url("sk-bound-key", &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::ZERO, 4);

    let mut persistent_model = ModelConfig::new("gpt-6.3-astra");
    persistent_model.persistent_mode = true;

    // 1. Failed background turn surfaces CoreError::Model.
    let mut s_fail = client
        .stream_turn(sample_request(persistent_model.clone()))
        .await
        .expect("create failed stream");
    let fail_err = s_fail.next().await.expect("err item").unwrap_err();
    assert!(
        matches!(fail_err, CoreError::Model(ref m) if m.contains("rate_limit_exceeded") && m.contains("quota exhausted")),
        "got {fail_err:?}"
    );

    // 2. Incomplete background turn emits partial text + usage + Done(incomplete:max_output_tokens).
    let mut s_inc = client
        .stream_turn(sample_request(persistent_model))
        .await
        .expect("create incomplete stream");
    let mut inc_events = Vec::new();
    while let Some(item) = s_inc.next().await {
        inc_events.push(item.expect("inc event"));
    }
    assert_eq!(inc_events.len(), 3);
    assert_eq!(
        inc_events[0],
        ModelStreamEvent::TextDelta {
            text: "Partial answer.".to_owned(),
            thought_signature: None,
        }
    );
    assert!(matches!(
        inc_events[2],
        ModelStreamEvent::Done {
            finish_reason: Some(ref r),
            ..
        } if r == "incomplete:max_output_tokens"
    ));

    // 3. Exceeding max_polls fails closed, and max_polls == 0 fails closed before network.
    assert!(
        client
            .poll_background_response("resp_stuck", Duration::ZERO, 0)
            .await
            .is_err()
    );
    let timeout_err = client
        .poll_background_response("resp_stuck", Duration::ZERO, 2)
        .await
        .unwrap_err();
    assert!(
        matches!(timeout_err, CoreError::Model(ref m) if m.contains("did not reach a terminal state after 2 polls") && m.contains("in_progress")),
        "got {timeout_err:?}"
    );

    let _ = handle.await.expect("join server");
}

// ---------------------------------------------------------------------------
// 5. Retries (GET polling retries vs no blind POST retry), Redirects,
//    and Strict Secret Redaction across HTTP & Transport Errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loopback_get_polling_retries_429_503_but_background_post_never_blind_retries() {
    let secret = "sk-retry-secret-key-555";
    let (base_url, count, handle) = spawn_mock_server(vec![
        // 1. Background POST returns 503 -> MUST NOT retry!
        MockHttpResponse::json(
            "503 Service Unavailable",
            &json!({
                "error": {
                    "type": "server_error",
                    "message": format!("temporary outage for {secret}")
                }
            }),
        ),
        // 2. GET /v1/responses/resp_retry -> 429 (with Retry-After), 503, then 200 OK!
        MockHttpResponse::json(
            "429 Too Many Requests",
            &json!({ "error": { "type": "rate_limit_error", "message": "slow down" } }),
        )
        .with_header("Retry-After", "1"),
        MockHttpResponse::text("503 Service Unavailable", "upstream busy"),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_retry",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": []
            }),
        ),
        // 3. Redirect 302 MUST NOT be followed.
        MockHttpResponse::text("302 Found", "redirected")
            .with_header("Location", "http://127.0.0.1:9/evil"),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_delay(3));

    // 1. Non-idempotent POST background creation fails immediately on 503 with zero retries + redacted secret.
    let mut bg_model = ModelConfig::new("gpt-6.3-astra");
    bg_model.persistent_mode = true;
    let post_err = client
        .create_background_response(&sample_request(bg_model))
        .await
        .unwrap_err();
    let post_err_str = post_err.to_string();
    assert!(post_err_str.contains("503"), "got: {post_err_str}");
    assert!(
        !post_err_str.contains(secret),
        "secret leaked: {post_err_str}"
    );
    assert!(post_err_str.contains("[REDACTED]"));
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "create_background_response must not blindly retry non-idempotent POST"
    );

    // 2. Idempotent GET polling retries 429 + 503 and succeeds on attempt 3.
    let polled = client
        .poll_background_response("resp_retry", Duration::ZERO, 2)
        .await
        .expect("GET poll should recover after transient 429/503");
    assert_eq!(polled.status, ResponseStatus::Completed);
    assert_eq!(count.load(Ordering::SeqCst), 4);

    // 3. 302 Redirect is rejected (redirects disabled).
    let redirect_err = client.get_response("resp_redir").await.unwrap_err();
    assert!(
        matches!(redirect_err, CoreError::Model(ref m) if m.contains("302")),
        "expected 302 non-followed error, got {redirect_err:?}"
    );

    let _ = handle.await.expect("join server");
}

#[tokio::test]
async fn loopback_transport_error_redacts_api_key_and_sse_parser_handles_edge_cases() {
    // Bind and immediately drop a loopback port to trigger a deterministic connection-refused error.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let dead_addr = listener.local_addr().expect("addr");
    drop(listener);

    let secret = "sk-transport-secret-999";
    let auth = OpenAiAuth::with_base_url(secret, format!("http://{dead_addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let err = client.get_response("resp_dead").await.unwrap_err();
    let err_str = err.to_string();
    assert!(err_str.contains("OpenAI transport error"), "got: {err_str}");
    assert!(!err_str.contains(secret), "secret leaked: {err_str}");

    // Verify retry helpers and SSE parser edge cases (BOM, CRLF, comments, [DONE], invalid UTF-8).
    assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
    assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
    assert!(!is_retryable_status(StatusCode::BAD_REQUEST));
    assert_eq!(parse_retry_after(" 5 "), Some(Duration::from_secs(5)));
    assert_eq!(parse_retry_after("not-a-number"), None);

    let mut parser = SseParser::new();
    let raw = b"\xEF\xBB\xBF: keepalive\r\nevent: response.output_text.delta\r\ndata: {\"a\":1}\r\n\r\ndata: [DONE]\r\n\r\n";
    let mut frames = Vec::new();
    for byte in raw {
        frames.extend(parser.push_bytes(&[*byte]).expect("byte chunk"));
    }
    frames.extend(parser.finish().expect("finish"));
    assert_eq!(
        frames,
        vec![
            SseFrame::Comment("keepalive".to_owned()),
            SseFrame::Event {
                event: Some("response.output_text.delta".to_owned()),
                data: "{\"a\":1}".to_owned(),
            },
            SseFrame::Done,
        ]
    );

    let mut bad_parser = SseParser::new();
    assert!(bad_parser.push_bytes(&[0xFF, 0xFE, b'\n']).is_err());
}

#[tokio::test]
async fn loopback_streaming_pre_emit_retry_and_pr03_unknown_tool_fail_closed() {
    let secret = "sk-stream-retry-secret-88";
    let ok_sse = [
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_ok",
                "output_index": 0,
                "delta": "Recovered!"
            }),
        ),
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_rec",
                    "status": "completed",
                    "output": [{
                        "id": "msg_ok",
                        "type": "message",
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": "Recovered!" }]
                    }],
                    "usage": { "input_tokens": 10, "output_tokens": 5, "total_tokens": 15 }
                }
            }),
        ),
    ]
    .concat();

    let unknown_tool_sse = sse_frame(
        "response.output_item.added",
        &json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": {
                "id": "fc_bad",
                "type": "function_call",
                "call_id": "call_bad",
                "name": "write_file",
                "arguments": "{}"
            }
        }),
    );

    let sse_error_event = sse_frame(
        "error",
        &json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "code": "bad_payload",
                "message": format!("bad payload with {secret}")
            }
        }),
    );

    let (base_url, count, handle) = spawn_mock_server(vec![
        // 1. Pre-stream 429 -> 503 -> 200 SSE recovery.
        MockHttpResponse::json(
            "429 Too Many Requests",
            &json!({ "error": { "type": "rate_limit_error", "message": "retry" } }),
        ),
        MockHttpResponse::text("503 Service Unavailable", "busy"),
        MockHttpResponse::sse(ok_sse),
        // 2. PR-03 unknown tool in SSE stream -> CoreError::UnknownTool.
        MockHttpResponse::sse(unknown_tool_sse),
        // 3. Top-level SSE `error` event -> CoreError::Model with redaction.
        MockHttpResponse::sse(sse_error_event),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_delay(3));

    // 1. Safe pre-stream retry recovery.
    let mut s1 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("pre-stream retry should succeed");
    let mut events = Vec::new();
    while let Some(item) = s1.next().await {
        events.push(item.expect("event"));
    }
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert_eq!(
        events[0],
        ModelStreamEvent::TextDelta {
            text: "Recovered!".to_owned(),
            thought_signature: None,
        }
    );

    // 2. Unknown tool fails closed (`PR-03`).
    let mut s2 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s2");
    let err2 = s2.next().await.expect("err2").unwrap_err();
    assert!(matches!(err2, CoreError::UnknownTool(ref name) if name == "write_file"));

    // 3. SSE `error` event fails closed with redacted secret.
    let mut s3 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s3");
    let err3 = s3.next().await.expect("err3").unwrap_err();
    let msg3 = err3.to_string();
    assert!(msg3.contains("bad_payload"), "got: {msg3}");
    assert!(!msg3.contains(secret), "secret leaked: {msg3}");
    assert!(msg3.contains("[REDACTED]"));

    let _ = handle.await.expect("join server");
}

#[tokio::test]
async fn loopback_poll_background_response_returns_cleanly_on_all_terminal_states() {
    let (base_url, _count, handle) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_t_fail", "status": "failed", "error": { "message": "boom" } }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_t_cancel", "status": "cancelled" }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_t_inc",
                "status": "incomplete",
                "incomplete_details": { "reason": "content_filter" }
            }),
        ),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url("sk-term-key", &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let r_fail = client
        .poll_background_response("resp_t_fail", Duration::ZERO, 3)
        .await
        .expect("terminal failed returned cleanly");
    assert_eq!(r_fail.status, ResponseStatus::Failed);

    let r_cancel = client
        .poll_background_response("resp_t_cancel", Duration::ZERO, 3)
        .await
        .expect("terminal cancelled returned cleanly");
    assert_eq!(r_cancel.status, ResponseStatus::Cancelled);

    let r_inc = client
        .poll_background_response("resp_t_inc", Duration::ZERO, 3)
        .await
        .expect("terminal incomplete returned cleanly");
    assert_eq!(r_inc.status, ResponseStatus::Incomplete);
    assert_eq!(r_inc.terminal_finish_reason(), "incomplete:content_filter");

    let _ = handle.await.expect("join server");
}

#[test]
fn wire_tool_batch_keeps_function_call_outputs_contiguous_and_deduplicates_projected_image() {
    let view_img = ImageAttachment {
        mime_type: "image/png".to_owned(),
        base64_data: "iVBORw0KGgoAAAANSUhEUg==".to_owned(),
        path: Some("screen.png".to_owned()),
        artifact_sha256: None,
    };
    let standalone_img = ImageAttachment {
        mime_type: "image/jpeg".to_owned(),
        base64_data: "/9j/4AAQSkZJRg==".to_owned(),
        path: Some("extra.jpg".to_owned()),
        artifact_sha256: None,
    };

    // Exact batch shape emitted by AgentLoop::project_model_request():
    // [FunctionResponse(with_image), InlineImage(same_image), FunctionResponse(bash)]
    let req = ModelRequest {
        model: ModelConfig::new("gpt-6.3-astra"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::Tool,
            parts: vec![
                ModelPart::FunctionResponse(ToolResult {
                    call_id: "call_view_img".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: "loaded screen.png".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: Some(view_img.clone()),
                }),
                ModelPart::InlineImage(view_img.clone()),
                ModelPart::FunctionResponse(ToolResult {
                    call_id: "call_bash_1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "ok".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ],
        }],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = ResponsesRequest::from_model_request(&req).expect("convert tool batch");
    let v = serde_json::to_value(&wire).expect("serialize");
    let items = v["input"].as_array().expect("input array");
    assert_eq!(
        items.len(),
        3,
        "expected 2 contiguous function_call_output items + 1 trailing user image message, got {items:?}"
    );
    assert_eq!(items[0]["type"], "function_call_output");
    assert_eq!(items[0]["call_id"], "call_view_img");
    assert_eq!(items[1]["type"], "function_call_output");
    assert_eq!(items[1]["call_id"], "call_bash_1");
    assert_eq!(items[2]["type"], "message");
    assert_eq!(items[2]["role"], "user");
    let content = items[2]["content"].as_array().expect("user content array");
    assert_eq!(
        content.len(),
        1,
        "projected view_image must not be duplicated"
    );
    assert_eq!(
        content[0],
        json!({
            "type": "input_image",
            "image_url": format!("data:{};base64,{}", view_img.mime_type, view_img.base64_data)
        })
    );

    // Distinct standalone InlineImage parts inside ModelMessageRole::Tool must still be preserved.
    let req_with_standalone = ModelRequest {
        model: ModelConfig::new("gpt-6.3-astra"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::Tool,
            parts: vec![
                ModelPart::FunctionResponse(ToolResult {
                    call_id: "call_view_img".to_owned(),
                    tool: CoreTool::ViewImage,
                    output: "loaded screen.png".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: None,
                    spilled_log_path: None,
                    task_id: None,
                    image: Some(view_img.clone()),
                }),
                ModelPart::InlineImage(view_img.clone()),
                ModelPart::InlineImage(standalone_img.clone()),
                ModelPart::FunctionResponse(ToolResult {
                    call_id: "call_bash_2".to_owned(),
                    tool: CoreTool::Bash,
                    output: "done".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ],
        }],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire2 = ResponsesRequest::from_model_request(&req_with_standalone)
        .expect("convert with standalone");
    let v2 = serde_json::to_value(&wire2).expect("serialize");
    let items2 = v2["input"].as_array().expect("input array");
    assert_eq!(items2.len(), 3);
    assert_eq!(items2[0]["type"], "function_call_output");
    assert_eq!(items2[0]["call_id"], "call_view_img");
    assert_eq!(items2[1]["type"], "function_call_output");
    assert_eq!(items2[1]["call_id"], "call_bash_2");
    assert_eq!(items2[2]["type"], "message");
    assert_eq!(items2[2]["role"], "user");
    let content2 = items2[2]["content"].as_array().expect("user content array");
    assert_eq!(content2.len(), 2);
    assert_eq!(
        content2[0]["image_url"],
        format!(
            "data:{};base64,{}",
            view_img.mime_type, view_img.base64_data
        )
    );
    assert_eq!(
        content2[1]["image_url"],
        format!(
            "data:{};base64,{}",
            standalone_img.mime_type, standalone_img.base64_data
        )
    );
}

#[tokio::test]
async fn loopback_sse_cancelled_premature_done_and_mismatched_terminal_status_fail_closed() {
    let secret = "sk-sse-status-secret-42";

    // 1. response.cancelled maps cleanly to CoreError::Cancelled.
    let cancelled_sse = sse_frame(
        "response.cancelled",
        &json!({
            "type": "response.cancelled",
            "response": { "id": "resp_cancel_1", "status": "cancelled" }
        }),
    );

    // 2. [DONE] without response.completed fails closed.
    let premature_done_sse = format!(
        "{}data: [DONE]\n\n",
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 0,
                "delta": "partial"
            })
        )
    );

    // 3. response.completed carrying status: "failed" fails closed with redacted error.
    let completed_with_failed_status_sse = sse_frame(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp_bad_status_1",
                "status": "failed",
                "error": {
                    "code": "internal_failure",
                    "message": format!("upstream failed for {secret}")
                }
            }
        }),
    );

    // 4. response.completed carrying non-terminal status: "in_progress" fails closed.
    let completed_with_in_progress_sse = sse_frame(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp_bad_status_2",
                "status": "in_progress"
            }
        }),
    );

    // 5. Valid response.completed followed by trailing [DONE] stays compatible.
    let completed_then_done_sse = format!(
        "{}data: [DONE]\n\n",
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_ok_done",
                    "status": "completed",
                    "output": [
                        {
                            "type": "message",
                            "id": "msg_ok",
                            "role": "assistant",
                            "status": "completed",
                            "content": [{ "type": "output_text", "text": "hello" }]
                        }
                    ]
                }
            })
        )
    );

    let (base_url, _count, handle) = spawn_mock_server(vec![
        MockHttpResponse::sse(cancelled_sse),
        MockHttpResponse::sse(premature_done_sse),
        MockHttpResponse::sse(completed_with_failed_status_sse),
        MockHttpResponse::sse(completed_with_in_progress_sse),
        MockHttpResponse::sse(completed_then_done_sse),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    // 1. response.cancelled -> CoreError::Cancelled
    let mut s1 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s1");
    let err1 = s1.next().await.expect("cancelled item").unwrap_err();
    assert!(
        matches!(err1, CoreError::Cancelled),
        "expected CoreError::Cancelled, got {err1:?}"
    );

    // 2. [DONE] without response.completed -> CoreError::Model
    let mut s2 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s2");
    assert_eq!(
        s2.next().await.expect("delta").expect("ok delta"),
        ModelStreamEvent::TextDelta {
            text: "partial".to_owned(),
            thought_signature: None,
        }
    );
    let err2 = s2.next().await.expect("premature done err").unwrap_err();
    assert!(
        matches!(err2, CoreError::Model(ref m) if m.contains("[DONE] before terminal response event")),
        "expected premature [DONE] error, got {err2:?}"
    );

    // 3. response.completed with status: "failed" -> redacted CoreError::Model
    let mut s3 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s3");
    let err3 = s3.next().await.expect("failed status err").unwrap_err();
    let msg3 = err3.to_string();
    assert!(msg3.contains("internal_failure"), "got: {msg3}");
    assert!(!msg3.contains(secret), "secret leaked: {msg3}");
    assert!(msg3.contains("[REDACTED]"), "expected redaction: {msg3}");

    // 4. response.completed with status: "in_progress" -> CoreError::Model
    let mut s4 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s4");
    let err4 = s4.next().await.expect("in_progress err").unwrap_err();
    assert!(
        matches!(err4, CoreError::Model(ref m) if m.contains("not terminal")),
        "expected non-terminal status error, got {err4:?}"
    );

    // 5. response.completed followed by trailing [DONE] succeeds cleanly.
    let mut s5 = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open s5");
    let mut events5 = Vec::new();
    while let Some(item) = s5.next().await {
        events5.push(item.expect("valid event"));
    }
    assert_eq!(
        events5,
        vec![
            ModelStreamEvent::TextDelta {
                text: "hello".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("completed".to_owned()),
            },
        ]
    );

    let _ = handle.await.expect("join server");
}

#[tokio::test]
async fn loopback_persistent_mode_persists_response_id_before_polling_on_failure_and_cancel() {
    use epsilon_openai::{
        BackgroundResponseObserver, FileBackgroundResponseStore, PendingBackgroundResponse,
    };
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    struct RecordingObserver {
        inner: FileBackgroundResponseStore,
        created: Mutex<Vec<PendingBackgroundResponse>>,
        finished: Mutex<Vec<(String, ResponseStatus)>>,
    }

    impl BackgroundResponseObserver for RecordingObserver {
        fn on_created(&self, pending: &PendingBackgroundResponse) {
            self.inner.on_created(pending);
            self.created.lock().unwrap().push(pending.clone());
        }

        fn on_finished(&self, response_id: &str, terminal_status: ResponseStatus) {
            self.inner.on_finished(response_id, terminal_status);
            self.finished
                .lock()
                .unwrap()
                .push((response_id.to_owned(), terminal_status));
        }
    }

    let (base_url, count, handle) = spawn_mock_server(vec![
        // Scenario 1: POST creates resp_persist_fail, 1 GET poll still in_progress -> fails max_polls=1.
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_fail",
                "status": "queued",
                "model": "gpt-6.3-astra",
                "background": true
            }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_fail",
                "status": "in_progress",
                "model": "gpt-6.3-astra"
            }),
        ),
        // Scenario 1b: Resume polling resp_persist_fail -> completed.
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_fail",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": [{
                    "id": "msg_resumed",
                    "type": "message",
                    "role": "assistant",
                    "content": [{ "type": "output_text", "text": "Resumed cleanly." }]
                }]
            }),
        ),
        // Scenario 2: POST creates resp_persist_cancel; stream dropped BEFORE polling -> best-effort /cancel!
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_cancel",
                "status": "queued",
                "model": "gpt-6.3-astra",
                "background": true
            }),
        ),
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": "resp_persist_cancel",
                "status": "cancelled",
                "model": "gpt-6.3-astra"
            }),
        ),
    ])
    .await;

    let tmp_dir =
        std::env::temp_dir().join(format!("epsilon-openai-bg-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let pending_path = tmp_dir.join("pending_responses.json");

    let observer = Arc::new(RecordingObserver {
        inner: FileBackgroundResponseStore::new(&pending_path),
        created: Mutex::new(Vec::new()),
        finished: Mutex::new(Vec::new()),
    });

    let auth = OpenAiAuth::with_base_url("sk-persist-obs", &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::ZERO, 1)
        .with_background_observer(Arc::clone(&observer) as Arc<dyn BackgroundResponseObserver>);

    let mut model = ModelConfig::new("gpt-6.3-astra");
    model.persistent_mode = true;

    // 1. Call stream_turn() -> POST returns immediately; response_id MUST be persisted BEFORE any GET poll!
    let mut stream = client
        .stream_turn(sample_request(model.clone()))
        .await
        .expect("create persistent stream");
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

    let on_disk_before_poll = observer.inner.load_pending().expect("load pending");
    assert_eq!(on_disk_before_poll.len(), 1);
    assert_eq!(on_disk_before_poll[0].response_id, "resp_persist_fail");
    assert_eq!(client.in_flight_background_responses().len(), 1);
    assert_eq!(
        client.in_flight_background_responses()[0].response_id,
        "resp_persist_fail"
    );

    // Poll fails (max_polls=1, still in_progress) -> response_id MUST remain persisted on disk!
    let poll_err = stream.next().await.expect("poll err item").unwrap_err();
    assert!(
        matches!(poll_err, CoreError::Model(ref m) if m.contains("did not reach a terminal state")),
        "unexpected error: {poll_err:?}"
    );
    drop(stream);

    let on_disk_after_fail = observer.inner.load_pending().expect("load after fail");
    assert_eq!(on_disk_after_fail.len(), 1);
    assert_eq!(on_disk_after_fail[0].response_id, "resp_persist_fail");

    // 1b. Resume polling the persisted response_id -> completes cleanly and clears persisted entry.
    let mut resumed = client
        .resume_background_stream("resp_persist_fail", BTreeSet::new())
        .expect("resume stream");
    let mut resumed_events = Vec::new();
    while let Some(item) = resumed.next().await {
        resumed_events.push(item.expect("resumed event"));
    }
    assert_eq!(
        resumed_events[0],
        ModelStreamEvent::TextDelta {
            text: "Resumed cleanly.".to_owned(),
            thought_signature: None,
        }
    );
    assert!(observer.inner.load_pending().expect("cleared").is_empty());
    assert!(client.in_flight_background_responses().is_empty());

    // 2. Create a second persistent stream and drop it BEFORE polling completes ->
    //    response_id is persisted before drop, and Drop fires best-effort POST .../cancel.
    let stream2 = client
        .stream_turn(sample_request(model))
        .await
        .expect("create second persistent stream");
    let on_disk_before_cancel = observer.inner.load_pending().expect("load before cancel");
    assert_eq!(on_disk_before_cancel.len(), 1);
    assert_eq!(on_disk_before_cancel[0].response_id, "resp_persist_cancel");

    drop(stream2);

    // Wait for the spawned best-effort cancel request to finish cleanly on the loopback server.
    let captured = handle.await.expect("join server");
    assert_eq!(captured.len(), 5);
    assert_eq!(captured[4].method, "POST");
    assert_eq!(captured[4].path, "/v1/responses/resp_persist_cancel/cancel");

    // Once /cancel confirms terminal `cancelled`, persisted store is cleaned up.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if observer
            .inner
            .load_pending()
            .expect("load final")
            .is_empty()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "persisted response_id was not cleared after confirmed cancel"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let created = observer.created.lock().unwrap().clone();
    assert_eq!(created.len(), 2);
    assert_eq!(created[0].response_id, "resp_persist_fail");
    assert_eq!(created[1].response_id, "resp_persist_cancel");

    let finished = observer.finished.lock().unwrap().clone();
    assert_eq!(
        finished,
        vec![
            ("resp_persist_fail".to_owned(), ResponseStatus::Completed),
            ("resp_persist_cancel".to_owned(), ResponseStatus::Cancelled),
        ]
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn openai_buffered_50kib_tool_args_and_sse_comments_emit_stream_progress() {
    use epsilon_openai::client::HttpTransportConfig;
    use epsilon_proto::StreamWatchdogPhase;

    let mut frames = Vec::new();
    frames.push(": proxy-heartbeat\n".to_owned());
    frames.push(sse_frame(
        "response.output_item.added",
        &json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": {
                "id": "rs_silent",
                "type": "reasoning",
                "summary": []
            }
        }),
    ));
    frames.push(sse_frame(
        "response.web_search_call.searching",
        &json!({
            "type": "response.web_search_call.searching",
            "item_id": "ws_live",
            "output_index": 1
        }),
    ));
    frames.push(sse_frame(
        "response.output_item.added",
        &json!({
            "type": "response.output_item.added",
            "output_index": 2,
            "item": {
                "id": "fc_big",
                "type": "function_call",
                "call_id": "call_big_patch",
                "name": "bash",
                "arguments": ""
            }
        }),
    ));

    // Stream ~50 KiB of buffered function_call_arguments.delta chunks.
    let payload_chunk = "x".repeat(1024);
    let mut full_cmd = String::with_capacity(52 * 1024);
    frames.push(sse_frame(
        "response.function_call_arguments.delta",
        &json!({
            "type": "response.function_call_arguments.delta",
            "item_id": "fc_big",
            "output_index": 2,
            "delta": "{\"command\":\"echo "
        }),
    ));
    full_cmd.push_str("echo ");
    for _ in 0..50 {
        frames.push(sse_frame(
            "response.function_call_arguments.delta",
            &json!({
                "type": "response.function_call_arguments.delta",
                "item_id": "fc_big",
                "output_index": 2,
                "delta": payload_chunk
            }),
        ));
        full_cmd.push_str(&payload_chunk);
    }
    frames.push(sse_frame(
        "response.function_call_arguments.delta",
        &json!({
            "type": "response.function_call_arguments.delta",
            "item_id": "fc_big",
            "output_index": 2,
            "delta": "\"}"
        }),
    ));
    let full_args = json!({ "command": full_cmd }).to_string();
    frames.push(sse_frame(
        "response.function_call_arguments.done",
        &json!({
            "type": "response.function_call_arguments.done",
            "item_id": "fc_big",
            "output_index": 2,
            "arguments": full_args
        }),
    ));
    frames.push(sse_frame(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp_big_args",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": [{
                    "id": "fc_big",
                    "type": "function_call",
                    "call_id": "call_big_patch",
                    "name": "bash",
                    "arguments": full_args
                }],
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 500,
                    "total_tokens": 600
                }
            }
        }),
    ));

    let sse_body = frames.concat();
    let (base_url, _hits, _handle) = spawn_mock_server(vec![MockHttpResponse::sse(sse_body)]).await;
    let auth = OpenAiAuth::with_base_url("sk-big-args", &base_url).expect("auth");
    let cfg = HttpTransportConfig {
        progress_emit_interval: Duration::ZERO,
        ..HttpTransportConfig::default()
    };
    let client = OpenAiClient::with_transport_config(auth, cfg)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_request(ModelConfig::new("gpt-6.3-astra")))
        .await
        .expect("open stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("ok event"))
        .collect();

    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::StreamProgress {
            is_comment_only: true,
            ..
        }
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::StreamProgress {
            phase: StreamWatchdogPhase::StreamingThinking,
            is_comment_only: false,
            ..
        }
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::StreamProgress {
            phase: StreamWatchdogPhase::ServerToolInProgress,
            is_comment_only: false,
            ..
        }
    )));
    let tool_arg_progress_count = events
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                ModelStreamEvent::StreamProgress {
                    phase: StreamWatchdogPhase::StreamingToolCallArgs,
                    is_comment_only: false,
                    ..
                }
            )
        })
        .count();
    assert!(
        tool_arg_progress_count >= 50,
        "expected continuous StreamingToolCallArgs progress over 50 KiB payload, got {tool_arg_progress_count}"
    );
    let max_wire_bytes = events
        .iter()
        .filter_map(|ev| match ev {
            ModelStreamEvent::StreamProgress {
                wire_bytes_received,
                ..
            } => Some(*wire_bytes_received),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    assert!(
        max_wire_bytes >= 50 * 1024,
        "expected >= 50 KiB wire bytes tracked, got {max_wire_bytes}"
    );
}

#[test]
fn prompt_cache_key_is_stable_across_growing_multiturn_input_and_sensitive_to_prefix_fields() {
    let mut turn1 = sample_request(ModelConfig::new("gpt-5.4"));
    turn1.system_instruction = Some("You are epsilon. Follow AGENTS.md.".to_owned());

    let mut turn2 = turn1.clone();
    turn2.contents.push(ModelMessage {
        role: ModelMessageRole::Model,
        parts: vec![ModelPart::Text {
            text: "Running tests now.".to_owned(),
            thought_signature: None,
        }],
    });
    turn2.contents.push(ModelMessage {
        role: ModelMessageRole::User,
        parts: vec![ModelPart::Text {
            text: "Now inspect the image.".to_owned(),
            thought_signature: None,
        }],
    });

    let mut turn3 = turn2.clone();
    turn3.contents.push(ModelMessage {
        role: ModelMessageRole::Model,
        parts: vec![ModelPart::FunctionCall(ToolCall {
            id: "call_1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "ls" }),
            thought_signature: None,
        })],
    });
    turn3.contents.push(ModelMessage {
        role: ModelMessageRole::Tool,
        parts: vec![ModelPart::FunctionResponse(ToolResult {
            call_id: "call_1".to_owned(),
            tool: CoreTool::Bash,
            output: "Cargo.toml\n".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        })],
    });

    let wire1 = ResponsesRequest::from_model_request(&turn1).expect("turn1 wire");
    let wire2 = ResponsesRequest::from_model_request(&turn2).expect("turn2 wire");
    let wire3 = ResponsesRequest::from_model_request(&turn3).expect("turn3 wire");

    let key1 = wire1
        .prompt_cache_key
        .as_deref()
        .expect("turn1 prompt_cache_key");
    assert!(key1.starts_with(PROMPT_CACHE_KEY_PREFIX));
    assert!(key1.is_ascii());
    assert!(key1.len() <= MAX_PROMPT_CACHE_KEY_LEN);
    assert_eq!(wire1.prompt_cache_key, wire2.prompt_cache_key);
    assert_eq!(wire2.prompt_cache_key, wire3.prompt_cache_key);
    assert_eq!(wire1.prompt_cache_retention, None);

    // Model change rotates key.
    let mut diff_model = turn1.clone();
    diff_model.model.model = "gpt-5.4-mini".to_owned();
    let wire_model = ResponsesRequest::from_model_request(&diff_model).expect("diff model wire");
    assert_ne!(wire1.prompt_cache_key, wire_model.prompt_cache_key);

    // System instruction change rotates key.
    let mut diff_instr = turn1.clone();
    diff_instr.system_instruction = Some("Different instructions.".to_owned());
    let wire_instr = ResponsesRequest::from_model_request(&diff_instr).expect("diff instr wire");
    assert_ne!(wire1.prompt_cache_key, wire_instr.prompt_cache_key);

    // Tool set change (e.g. enabling web_search or omitting a tool) rotates key.
    let mut diff_tools = turn1.clone();
    diff_tools.model.google_search = true;
    let wire_tools = ResponsesRequest::from_model_request(&diff_tools).expect("diff tools wire");
    assert_ne!(wire1.prompt_cache_key, wire_tools.prompt_cache_key);

    // Salt change rotates key and matches derive_prompt_cache_key directly.
    let direct = derive_prompt_cache_key(
        &wire1.model,
        wire1.instructions.as_deref(),
        &wire1.tools,
        Some("session-42"),
    );
    assert_ne!(direct, key1);
    assert!(direct.is_ascii());
    assert!(direct.len() <= MAX_PROMPT_CACHE_KEY_LEN);

    // disable_implicit_cache omits BOTH key and retention.
    let mut disabled = turn1;
    disabled.model.disable_implicit_cache = true;
    let wire_disabled = ResponsesRequest::from_model_request_with_cache(
        &disabled,
        epsilon_openai::RequestMode::Streaming,
        Some(PromptCacheRetention::TwentyFourHours),
        Some("session-42"),
    )
    .expect("disabled wire");
    assert!(wire_disabled.prompt_cache_key.is_none());
    assert!(wire_disabled.prompt_cache_retention.is_none());
    let serialized = serde_json::to_value(&wire_disabled).expect("serialize disabled");
    assert!(serialized.get("prompt_cache_key").is_none());
    assert!(serialized.get("prompt_cache_retention").is_none());
}

#[tokio::test]
async fn loopback_streaming_and_background_prompt_cache_key_retention_salt_and_disable_implicit_cache()
 {
    let completed_sse = || {
        MockHttpResponse::sse(sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_cache_stream",
                    "status": "completed",
                    "model": "gpt-5.4",
                    "output": [
                        {
                            "type": "message",
                            "id": "msg_1",
                            "role": "assistant",
                            "content": [{ "type": "output_text", "text": "ok" }]
                        }
                    ]
                }
            }),
        ))
    };

    let bg_completed = |id: &str| {
        MockHttpResponse::json(
            "200 OK",
            &json!({
                "id": id,
                "status": "completed",
                "model": "gpt-5.4",
                "background": true,
                "output": [
                    {
                        "type": "message",
                        "id": "msg_bg",
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": "done" }]
                    }
                ]
            }),
        )
    };

    // 7 wire POSTs:
    // 0: streaming default (retention omitted, key present)
    // 1: streaming turn 2 with grown input (same key!)
    // 2: streaming with InMemory retention + salt
    // 3: streaming with TwentyFourHours retention + same salt (same key as #2, retention = "24h")
    // 4: streaming with disable_implicit_cache = true despite TwentyFourHours retention + salt -> BOTH omitted
    // 5: background/persistent mode with TwentyFourHours retention + salt -> BOTH sent
    // 6: background/persistent mode with disable_implicit_cache = true despite retention + salt -> BOTH omitted
    let (base_url, _count, server_handle) = spawn_mock_server(vec![
        completed_sse(),
        completed_sse(),
        completed_sse(),
        completed_sse(),
        completed_sse(),
        bg_completed("resp_bg_cached"),
        bg_completed("resp_bg_disabled"),
    ])
    .await;

    let auth = OpenAiAuth::new("sk-cache-test-secret").expect("auth");
    let base_client = OpenAiClient::new(auth)
        .expect("client")
        .with_base_url_override(&base_url)
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::from_millis(1), 5);
    assert_eq!(base_client.prompt_cache_retention(), None);
    assert_eq!(base_client.prompt_cache_key_salt(), None);

    // Whitespace-only salt is ignored.
    let blank_salt_client = base_client.clone().with_prompt_cache_key_salt("   \t ");
    assert_eq!(blank_salt_client.prompt_cache_key_salt(), None);

    let turn1 = sample_request(ModelConfig::new("gpt-5.4"));
    let mut turn2 = turn1.clone();
    turn2.contents.push(ModelMessage {
        role: ModelMessageRole::Model,
        parts: vec![ModelPart::Text {
            text: "ok".to_owned(),
            thought_signature: None,
        }],
    });
    turn2.contents.push(ModelMessage {
        role: ModelMessageRole::User,
        parts: vec![ModelPart::Text {
            text: "next question".to_owned(),
            thought_signature: None,
        }],
    });

    // 0 & 1: Default streaming multi-turn
    let events0: Vec<_> = base_client
        .stream_turn(turn1.clone())
        .await
        .expect("turn1 stream")
        .collect()
        .await;
    assert!(events0.iter().all(Result::is_ok));

    let events1: Vec<_> = base_client
        .stream_turn(turn2)
        .await
        .expect("turn2 stream")
        .collect()
        .await;
    assert!(events1.iter().all(Result::is_ok));

    // 2: Streaming with InMemory retention + trimmed salt
    let in_memory_client = base_client
        .clone()
        .with_prompt_cache_retention(Some(PromptCacheRetention::InMemory))
        .with_prompt_cache_key_salt("  scope-workspace-a  ");
    assert_eq!(
        in_memory_client.prompt_cache_retention(),
        Some(PromptCacheRetention::InMemory)
    );
    assert_eq!(
        in_memory_client.prompt_cache_key_salt(),
        Some("scope-workspace-a")
    );
    let events2: Vec<_> = in_memory_client
        .stream_turn(turn1.clone())
        .await
        .expect("in_memory stream")
        .collect()
        .await;
    assert!(events2.iter().all(Result::is_ok));

    // 3: Streaming with 24h retention + same salt
    let retention_24h_client = base_client
        .clone()
        .with_prompt_cache_retention(Some(PromptCacheRetention::TwentyFourHours))
        .with_prompt_cache_key_salt("scope-workspace-a");
    let events3: Vec<_> = retention_24h_client
        .stream_turn(turn1.clone())
        .await
        .expect("24h stream")
        .collect()
        .await;
    assert!(events3.iter().all(Result::is_ok));

    // 4: Streaming with disable_implicit_cache = true overrides client retention & salt
    let mut disabled_stream_req = turn1.clone();
    disabled_stream_req.model.disable_implicit_cache = true;
    let events4: Vec<_> = retention_24h_client
        .stream_turn(disabled_stream_req)
        .await
        .expect("disabled stream")
        .collect()
        .await;
    assert!(events4.iter().all(Result::is_ok));

    // 5: Persistent / background mode with 24h retention + salt
    let mut bg_req = turn1.clone();
    bg_req.model.persistent_mode = true;
    let handle = retention_24h_client
        .create_background_response(&bg_req)
        .await
        .expect("create bg cached");
    assert_eq!(handle.response_id, "resp_bg_cached");

    // 6: Persistent / background mode with disable_implicit_cache = true via stream_turn
    let mut bg_disabled_req = bg_req;
    bg_disabled_req.model.disable_implicit_cache = true;
    let events6: Vec<_> = retention_24h_client
        .stream_turn(bg_disabled_req)
        .await
        .expect("bg disabled stream")
        .collect()
        .await;
    assert!(events6.iter().all(Result::is_ok));

    let captured = server_handle.await.expect("server join");
    assert_eq!(captured.len(), 7);
    let bodies: Vec<Value> = captured
        .iter()
        .map(|req| serde_json::from_str::<Value>(&req.body).expect("parse captured json"))
        .collect();

    // Verify 0 & 1: identical prompt_cache_key across turns, no prompt_cache_retention
    let key0 = bodies[0]["prompt_cache_key"]
        .as_str()
        .expect("body 0 prompt_cache_key");
    let key1 = bodies[1]["prompt_cache_key"]
        .as_str()
        .expect("body 1 prompt_cache_key");
    assert_eq!(key0, key1);
    assert!(key0.is_ascii());
    assert!(key0.len() <= MAX_PROMPT_CACHE_KEY_LEN);
    assert!(bodies[0].get("prompt_cache_retention").is_none());
    assert!(bodies[1].get("prompt_cache_retention").is_none());

    // Verify 2 & 3: salted key differs from unsalted, matches each other, and retentions serialize
    let key2 = bodies[2]["prompt_cache_key"]
        .as_str()
        .expect("body 2 prompt_cache_key");
    let key3 = bodies[3]["prompt_cache_key"]
        .as_str()
        .expect("body 3 prompt_cache_key");
    assert_ne!(key2, key0);
    assert_eq!(key2, key3);
    assert_eq!(bodies[2]["prompt_cache_retention"], json!("in_memory"));
    assert_eq!(bodies[3]["prompt_cache_retention"], json!("24h"));

    // Verify 4: streaming disable_implicit_cache omits BOTH fields
    assert!(bodies[4].get("prompt_cache_key").is_none());
    assert!(bodies[4].get("prompt_cache_retention").is_none());

    // Verify 5: background mode sends identical salted key + 24h retention + background:true/store:true
    assert_eq!(bodies[5]["background"], json!(true));
    assert_eq!(bodies[5]["store"], json!(true));
    assert_eq!(bodies[5]["prompt_cache_key"], json!(key3));
    assert_eq!(bodies[5]["prompt_cache_retention"], json!("24h"));

    // Verify 6: background mode with disable_implicit_cache omits BOTH fields
    assert_eq!(bodies[6]["background"], json!(true));
    assert!(bodies[6].get("prompt_cache_key").is_none());
    assert!(bodies[6].get("prompt_cache_retention").is_none());
}

// ---------------------------------------------------------------------------
// 11. MODEL-01 / MODEL-02 / MODEL-03 Deterministic Offline Regression Tests
// ---------------------------------------------------------------------------

struct TestStubClock;

impl Clock for TestStubClock {
    fn now_ms(&self) -> u64 {
        1_000
    }
}

struct TestStubRng(std::sync::atomic::AtomicU64);

impl RngSource for TestStubRng {
    fn next_u64(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

#[derive(Default)]
struct TestMemoryFs(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);

#[async_trait::async_trait]
impl WorkspaceFs for TestMemoryFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        self.0
            .lock()
            .expect("lock fs")
            .get(path)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(path.to_owned()))
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        let bytes = self.read_bytes(path).await?;
        String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        self.0
            .lock()
            .expect("lock fs")
            .insert(path.to_owned(), data.to_vec());
        Ok(())
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        let mut guard = self.0.lock().expect("lock fs");
        let entry = guard.entry(path.to_owned()).or_default();
        entry.extend_from_slice(line.as_bytes());
        entry.push(b'\n');
        Ok(())
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        Ok(self.0.lock().expect("lock fs").contains_key(path))
    }

    async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
        Ok(Vec::new())
    }

    async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        self.0.lock().expect("lock fs").remove(path);
        Ok(())
    }
}

#[derive(Default)]
struct CountingStubProcess {
    dispatches: AtomicUsize,
}

impl CountingStubProcess {
    fn dispatches(&self) -> usize {
        self.dispatches.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl ProcessRunner for CountingStubProcess {
    async fn run_bash(
        &self,
        _req: BashRunRequest,
        _events: Option<futures::channel::mpsc::UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        self.dispatches.fetch_add(1, Ordering::SeqCst);
        Ok(BashRunResult {
            exit_code: Some(0),
            tail_output: "unexpected execution".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        })
    }

    async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
        self.dispatches.fetch_add(1, Ordering::SeqCst);
        Err(CoreError::Io("unexpected background dispatch".to_owned()))
    }

    async fn task_status(&self, _task_id: &TaskId) -> CoreResult<TaskInfo> {
        Err(CoreError::Io("unused".to_owned()))
    }

    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
        Err(CoreError::Io("unused".to_owned()))
    }

    async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
        Err(CoreError::Io("unused".to_owned()))
    }

    async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }
}

async fn make_agent_loop_for_openai_test(
    client: OpenAiClient,
    model: ModelConfig,
) -> (AgentLoop, Arc<CountingStubProcess>) {
    let process = Arc::new(CountingStubProcess::default());
    let deps = AgentRuntimeDeps {
        clock: Arc::new(TestStubClock),
        rng: Arc::new(TestStubRng(std::sync::atomic::AtomicU64::new(1))),
        fs: Arc::new(TestMemoryFs::default()),
        process: Arc::clone(&process) as Arc<dyn ProcessRunner>,
        model: Arc::new(client),
    };
    let config = AgentLoopConfig::new(
        "/state/sessions/openai-regression.jsonl",
        "/work",
        "/state/logs",
        "/state/daemon.sock",
    );
    let agent = AgentLoop::create(deps, config, None, "proj", model, None)
        .await
        .expect("create agent loop");
    (agent, process)
}

fn incomplete_tool_call_sse(include_args_done: bool, secret: &str) -> String {
    let mut frames = vec![
        sse_frame(
            "response.created",
            &json!({
                "type": "response.created",
                "response": { "id": "resp_inc_fc", "status": "in_progress" }
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {
                    "id": "fc_inc_1",
                    "type": "function_call",
                    "call_id": "call_inc_1",
                    "name": "bash",
                    "arguments": "",
                    "status": "in_progress"
                }
            }),
        ),
        sse_frame(
            "response.function_call_arguments.delta",
            &json!({
                "type": "response.function_call_arguments.delta",
                "item_id": "fc_inc_1",
                "output_index": 0,
                "delta": "{\"command\":\"git status\"}"
            }),
        ),
    ];
    if include_args_done {
        frames.push(sse_frame(
            "response.function_call_arguments.done",
            &json!({
                "type": "response.function_call_arguments.done",
                "item_id": "fc_inc_1",
                "output_index": 0,
                "arguments": "{\"command\":\"git status\"}"
            }),
        ));
    }
    frames.push(sse_frame(
        "response.output_item.done",
        &json!({
            "type": "response.output_item.done",
            "output_index": 0,
            "item": {
                "id": "fc_inc_1",
                "type": "function_call",
                "call_id": "call_inc_1",
                "name": "bash",
                "arguments": "{\"command\":\"git status\"}",
                "status": "incomplete"
            }
        }),
    ));
    frames.push(sse_frame(
        "response.incomplete",
        &json!({
            "type": "response.incomplete",
            "response": {
                "id": "resp_inc_fc",
                "status": "incomplete",
                "incomplete_details": { "reason": format!("max_output_tokens {secret}") },
                "output": [{
                    "id": "fc_inc_1",
                    "type": "function_call",
                    "call_id": "call_inc_1",
                    "name": "bash",
                    "arguments": "{\"command\":\"git status\"}",
                    "status": "incomplete"
                }],
                "usage": {
                    "input_tokens": 25,
                    "output_tokens": 12,
                    "total_tokens": 37
                }
            }
        }),
    ));
    frames.concat()
}

#[tokio::test]
async fn model_01_incomplete_tool_call_never_dispatches_in_sse_or_persistent_mode() {
    let secret = "sk-model01-secret-999";
    let persistent_incomplete_fc = json!({
        "id": "resp_pers_inc_fc",
        "status": "incomplete",
        "incomplete_details": { "reason": format!("max_output_tokens {secret}") },
        "output": [{
            "id": "fc_pers_1",
            "type": "function_call",
            "call_id": "call_pers_1",
            "name": "bash",
            "arguments": "{\"command\":\"git status\"}",
            "status": "incomplete"
        }],
        "usage": {
            "input_tokens": 25,
            "output_tokens": 12,
            "total_tokens": 37
        }
    });

    let (base_url, _hits, handle) = spawn_mock_server(vec![
        // 1. Direct stream: SSE with function_call_arguments.done
        MockHttpResponse::sse(incomplete_tool_call_sse(true, secret)),
        // 2. Direct stream: SSE without function_call_arguments.done
        MockHttpResponse::sse(incomplete_tool_call_sse(false, secret)),
        // 3. Direct stream: Persistent mode (queued -> incomplete)
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_pers_inc_fc", "status": "queued" }),
        ),
        MockHttpResponse::json("200 OK", &persistent_incomplete_fc),
        // 4. AgentLoop: SSE with function_call_arguments.done
        MockHttpResponse::sse(incomplete_tool_call_sse(true, secret)),
        // 5. AgentLoop: SSE without function_call_arguments.done
        MockHttpResponse::sse(incomplete_tool_call_sse(false, secret)),
        // 6. AgentLoop: Persistent mode
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_pers_inc_fc", "status": "queued" }),
        ),
        MockHttpResponse::json("200 OK", &persistent_incomplete_fc),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::ZERO, 4);

    let expected_usage = TokenUsage {
        prompt_tokens: 25,
        cached_tokens: 0,
        thought_tokens: 0,
        output_tokens: 12,
        total_tokens: 37,
    };

    // Direct stream assertions across SSE (with & without args.done) and Persistent mode.
    for persistent_mode in [false, false, true] {
        let mut model = ModelConfig::new("gpt-6.3-astra");
        model.persistent_mode = persistent_mode;
        let mut stream = client
            .stream_turn(sample_request(model))
            .await
            .expect("open stream");

        let mut seen_usage = None;
        let mut seen_err = None;
        while let Some(item) = stream.next().await {
            match item {
                Ok(ModelStreamEvent::StreamProgress { .. }) => {}
                Ok(ModelStreamEvent::Usage(u)) => {
                    assert!(seen_err.is_none(), "Usage must arrive before Err");
                    seen_usage = Some(u);
                }
                Ok(ModelStreamEvent::ToolCall(call)) => {
                    panic!(
                        "incomplete tool call must NEVER emit ModelStreamEvent::ToolCall: {call:?}"
                    );
                }
                Ok(ModelStreamEvent::Done { .. }) => {
                    panic!("incomplete tool call must NEVER emit ModelStreamEvent::Done");
                }
                Ok(other) => {
                    panic!("unexpected event on incomplete tool call: {other:?}");
                }
                Err(err) => {
                    seen_err = Some(err);
                    break;
                }
            }
        }
        assert_eq!(seen_usage, Some(expected_usage));
        let err = seen_err.expect("expected CoreError::Model for incomplete tool call");
        match err {
            CoreError::Model(msg) => {
                assert!(msg.contains("bash"), "error should mention tool: {msg}");
                assert!(
                    msg.contains("incomplete"),
                    "error should mention incomplete status: {msg}"
                );
                assert!(
                    !msg.contains(secret),
                    "error must redact secret, got: {msg}"
                );
            }
            other => panic!("expected CoreError::Model, got {other:?}"),
        }
    }

    // Drive BOTH SSE (with & without args.done) and Persistent mode through AgentLoop
    // and assert 0 tool dispatches + Usage retained in TurnRunSummary.
    for persistent_mode in [false, false, true] {
        let mut model = ModelConfig::new("gpt-6.3-astra");
        model.persistent_mode = persistent_mode;
        let (mut agent, process) = make_agent_loop_for_openai_test(client.clone(), model).await;
        let mut summary = TurnRunSummary::default();
        let err = agent
            .submit_prompt_into("run git status", PromptMode::Normal, &mut summary)
            .await
            .expect_err("incomplete tool call must fail turn");
        assert!(
            matches!(err, CoreError::Model(ref m) if m.contains("incomplete") && !m.contains(secret)),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            process.dispatches(),
            0,
            "incomplete tool call must have 0 ProcessRunner dispatches (persistent={persistent_mode})"
        );
        assert_eq!(summary.tool_calls_executed, 0);
        assert_eq!(summary.total_usage, expected_usage);
    }

    let _ = handle.await.expect("join server");
}

#[tokio::test]
async fn model_02_refusal_retains_token_usage_in_sse_and_persistent_mode() {
    let secret = "sk-model02-refusal-secret-888";
    let refusal_text = format!("No. (ref {secret})");
    let refusal_sse = [
        sse_frame(
            "response.created",
            &json!({
                "type": "response.created",
                "response": { "id": "resp_refusal_sse", "status": "in_progress" }
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {
                    "id": "msg_refusal_1",
                    "type": "message",
                    "role": "assistant",
                    "content": []
                }
            }),
        ),
        sse_frame(
            "response.refusal.delta",
            &json!({
                "type": "response.refusal.delta",
                "item_id": "msg_refusal_1",
                "output_index": 0,
                "content_index": 0,
                "delta": "No. "
            }),
        ),
        sse_frame(
            "response.refusal.done",
            &json!({
                "type": "response.refusal.done",
                "item_id": "msg_refusal_1",
                "output_index": 0,
                "content_index": 0,
                "refusal": refusal_text
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "id": "msg_refusal_1",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{ "type": "refusal", "refusal": refusal_text }]
                }
            }),
        ),
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_refusal_sse",
                    "status": "completed",
                    "output": [{
                        "id": "msg_refusal_1",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{ "type": "refusal", "refusal": refusal_text }]
                    }],
                    "usage": {
                        "input_tokens": 10,
                        "output_tokens": 5,
                        "total_tokens": 15
                    }
                }
            }),
        ),
    ]
    .concat();

    let persistent_refusal = json!({
        "id": "resp_refusal_pers",
        "status": "completed",
        "output": [{
            "id": "msg_refusal_pers",
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [{ "type": "refusal", "refusal": refusal_text }]
        }],
        "usage": {
            "input_tokens": 10,
            "output_tokens": 5,
            "total_tokens": 15
        }
    });

    let (base_url, _hits, handle) = spawn_mock_server(vec![
        // 1. Direct SSE stream
        MockHttpResponse::sse(refusal_sse.clone()),
        // 2. Direct Persistent stream
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_refusal_pers", "status": "queued" }),
        ),
        MockHttpResponse::json("200 OK", &persistent_refusal),
        // 3. AgentLoop::run_pending_into SSE
        MockHttpResponse::sse(refusal_sse),
        // 4. AgentLoop::run_pending_into Persistent
        MockHttpResponse::json(
            "200 OK",
            &json!({ "id": "resp_refusal_pers", "status": "queued" }),
        ),
        MockHttpResponse::json("200 OK", &persistent_refusal),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url(secret, &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::ZERO, 4);

    let expected_usage = TokenUsage {
        prompt_tokens: 10,
        cached_tokens: 0,
        thought_tokens: 0,
        output_tokens: 5,
        total_tokens: 15,
    };

    for persistent_mode in [false, true] {
        let mut model = ModelConfig::new("gpt-6.3-astra");
        model.persistent_mode = persistent_mode;
        let mut stream = client
            .stream_turn(sample_request(model))
            .await
            .expect("open stream");

        let mut semantic_results = Vec::new();
        while let Some(item) = stream.next().await {
            if matches!(item, Ok(ModelStreamEvent::StreamProgress { .. })) {
                continue;
            }
            semantic_results.push(item);
        }

        assert_eq!(
            semantic_results.len(),
            2,
            "expected [Ok(Usage), Err(refusal)] with zero Done/ToolCall (persistent={persistent_mode}), got {semantic_results:?}"
        );
        assert_eq!(
            semantic_results[0]
                .as_ref()
                .expect("first item must be Ok(Usage)"),
            &ModelStreamEvent::Usage(expected_usage)
        );
        match semantic_results[1]
            .as_ref()
            .expect_err("second item must be Err")
        {
            CoreError::Model(msg) => {
                assert!(
                    msg.contains("No."),
                    "expected refusal text 'No.', got: {msg}"
                );
                assert!(
                    !msg.contains(secret),
                    "refusal error must redact secret, got: {msg}"
                );
            }
            other => panic!("expected CoreError::Model refusal, got {other:?}"),
        }
    }

    // Drive BOTH SSE and Persistent mode through AgentLoop::run_pending_into.
    for persistent_mode in [false, true] {
        let mut model = ModelConfig::new("gpt-6.3-astra");
        model.persistent_mode = persistent_mode;
        let (mut agent, process) = make_agent_loop_for_openai_test(client.clone(), model).await;
        let mut summary = TurnRunSummary::default();
        let err = agent
            .run_pending_into(&mut summary)
            .await
            .expect_err("refusal must return Err from run_pending_into");
        assert!(
            matches!(err, CoreError::Model(ref m) if m.contains("No.") && !m.contains(secret)),
            "unexpected refusal error: {err:?}"
        );
        assert_eq!(
            summary.total_usage, expected_usage,
            "refusal must preserve usage in TurnRunSummary (persistent={persistent_mode})"
        );
        assert_eq!(summary.total_usage.total_tokens, 15);
        assert_eq!(process.dispatches(), 0);
    }

    let _ = handle.await.expect("join server");
}

#[tokio::test]
async fn model_03_sse_reasoning_summary_boundaries_and_multipart_message_parity() {
    // Case A: Two streamed reasoning summary parts (summary_index 0 & 1) +
    //         Multi-part message where content_index 0 streams via delta and content_index 1
    //         ("see docs.") arrives prefilled + output_text.done + response.completed with NO delta.
    let sse_case_a = [
        sse_frame(
            "response.created",
            &json!({
                "type": "response.created",
                "response": { "id": "resp_m03_a", "status": "in_progress" }
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": { "id": "rs_m03_a", "type": "reasoning", "summary": [] }
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_m03_a",
                "output_index": 0,
                "summary_index": 0,
                "delta": "Check "
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_m03_a",
                "output_index": 0,
                "summary_index": 0,
                "delta": "logs"
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.done",
            &json!({
                "type": "response.reasoning_summary_text.done",
                "item_id": "rs_m03_a",
                "output_index": 0,
                "summary_index": 0,
                "text": "Check logs"
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_m03_a",
                "output_index": 0,
                "summary_index": 1,
                "delta": "Run tests"
            }),
        ),
        sse_frame(
            "response.reasoning_summary_part.done",
            &json!({
                "type": "response.reasoning_summary_part.done",
                "item_id": "rs_m03_a",
                "output_index": 0,
                "summary_index": 1,
                "part": { "type": "summary_text", "text": "Run tests" }
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "id": "rs_m03_a",
                    "type": "reasoning",
                    "summary": [
                        { "type": "summary_text", "text": "Check logs" },
                        { "type": "summary_text", "text": "Run tests" }
                    ]
                }
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 1,
                "item": {
                    "id": "msg_m03_a",
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        { "type": "output_text", "text": "" },
                        { "type": "output_text", "text": "see docs." }
                    ]
                }
            }),
        ),
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_m03_a",
                "output_index": 1,
                "content_index": 0,
                "delta": "Summary: "
            }),
        ),
        sse_frame(
            "response.output_text.done",
            &json!({
                "type": "response.output_text.done",
                "item_id": "msg_m03_a",
                "output_index": 1,
                "content_index": 0,
                "text": "Summary: "
            }),
        ),
        sse_frame(
            "response.output_text.done",
            &json!({
                "type": "response.output_text.done",
                "item_id": "msg_m03_a",
                "output_index": 1,
                "content_index": 1,
                "text": "see docs."
            }),
        ),
        sse_frame(
            "response.content_part.done",
            &json!({
                "type": "response.content_part.done",
                "item_id": "msg_m03_a",
                "output_index": 1,
                "content_index": 1,
                "part": { "type": "output_text", "text": "see docs." }
            }),
        ),
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_m03_a",
                    "status": "completed",
                    "output": [
                        {
                            "id": "rs_m03_a",
                            "type": "reasoning",
                            "summary": [
                                { "type": "summary_text", "text": "Check logs" },
                                { "type": "summary_text", "text": "Run tests" }
                            ]
                        },
                        {
                            "id": "msg_m03_a",
                            "type": "message",
                            "role": "assistant",
                            "content": [
                                { "type": "output_text", "text": "Summary: " },
                                { "type": "output_text", "text": "see docs." }
                            ]
                        }
                    ],
                    "usage": { "input_tokens": 20, "output_tokens": 10, "total_tokens": 30 }
                }
            }),
        ),
    ]
    .concat();

    let persistent_case_a = json!({
        "id": "resp_m03_a",
        "status": "completed",
        "output": [
            {
                "id": "rs_m03_a",
                "type": "reasoning",
                "summary": [
                    { "type": "summary_text", "text": "Check logs" },
                    { "type": "summary_text", "text": "Run tests" }
                ]
            },
            {
                "id": "msg_m03_a",
                "type": "message",
                "role": "assistant",
                "content": [
                    { "type": "output_text", "text": "Summary: " },
                    { "type": "output_text", "text": "see docs." }
                ]
            }
        ],
        "usage": { "input_tokens": 20, "output_tokens": 10, "total_tokens": 30 }
    });

    // Case B: Second reasoning summary has NO delta (only output_item.done / response.completed) +
    //         Multi-part message where BOTH content_index 0 and content_index 1 stream via deltas
    //         (neither dropped nor duplicated).
    let sse_case_b = [
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": { "id": "rs_m03_b", "type": "reasoning", "summary": [] }
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_m03_b",
                "output_index": 0,
                "summary_index": 0,
                "delta": "Check logs"
            }),
        ),
        sse_frame(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 1,
                "item": { "id": "msg_m03_b", "type": "message", "role": "assistant", "content": [] }
            }),
        ),
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_m03_b",
                "output_index": 1,
                "content_index": 0,
                "delta": "Part 0: "
            }),
        ),
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_m03_b",
                "output_index": 1,
                "content_index": 1,
                "delta": "Part 1."
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 1,
                "item": {
                    "id": "msg_m03_b",
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        { "type": "output_text", "text": "Part 0: " },
                        { "type": "output_text", "text": "Part 1." }
                    ]
                }
            }),
        ),
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_m03_b",
                    "status": "completed",
                    "output": [
                        {
                            "id": "rs_m03_b",
                            "type": "reasoning",
                            "summary": [
                                { "type": "summary_text", "text": "Check logs" },
                                { "type": "summary_text", "text": "Run tests" }
                            ]
                        },
                        {
                            "id": "msg_m03_b",
                            "type": "message",
                            "role": "assistant",
                            "content": [
                                { "type": "output_text", "text": "Part 0: " },
                                { "type": "output_text", "text": "Part 1." }
                            ]
                        }
                    ],
                    "usage": { "input_tokens": 12, "output_tokens": 8, "total_tokens": 20 }
                }
            }),
        ),
    ]
    .concat();

    let persistent_case_b = json!({
        "id": "resp_m03_b",
        "status": "completed",
        "output": [
            {
                "id": "rs_m03_b",
                "type": "reasoning",
                "summary": [
                    { "type": "summary_text", "text": "Check logs" },
                    { "type": "summary_text", "text": "Run tests" }
                ]
            },
            {
                "id": "msg_m03_b",
                "type": "message",
                "role": "assistant",
                "content": [
                    { "type": "output_text", "text": "Part 0: " },
                    { "type": "output_text", "text": "Part 1." }
                ]
            }
        ],
        "usage": { "input_tokens": 12, "output_tokens": 8, "total_tokens": 20 }
    });

    let (base_url, _hits, handle) = spawn_mock_server(vec![
        MockHttpResponse::sse(sse_case_a),
        MockHttpResponse::json("200 OK", &persistent_case_a),
        MockHttpResponse::sse(sse_case_b),
        MockHttpResponse::json("200 OK", &persistent_case_b),
    ])
    .await;

    let auth = OpenAiAuth::with_base_url("sk-model03-test", &base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_poll_config(Duration::ZERO, 4);

    let collect_thought_and_text = |events: Vec<ModelStreamEvent>| -> (String, String) {
        let mut thought = String::new();
        let mut text = String::new();
        for ev in events {
            match ev {
                ModelStreamEvent::ThoughtDelta { text: t, .. } => thought.push_str(&t),
                ModelStreamEvent::TextDelta { text: t, .. } => text.push_str(&t),
                _ => {}
            }
        }
        (thought, text)
    };

    for (expected_thought, expected_text) in [
        ("Check logs\nRun tests", "Summary: see docs."),
        ("Check logs\nRun tests", "Part 0: Part 1."),
    ] {
        let mut sse_model = ModelConfig::new("gpt-6.3-astra");
        sse_model.persistent_mode = false;
        let sse_events: Vec<ModelStreamEvent> = client
            .stream_turn(sample_request(sse_model))
            .await
            .expect("open sse stream")
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.expect("sse event"))
            .collect();
        let (sse_thought, sse_text) = collect_thought_and_text(sse_events);

        let mut pers_model = ModelConfig::new("gpt-6.3-astra");
        pers_model.persistent_mode = true;
        let pers_events: Vec<ModelStreamEvent> = client
            .stream_turn(sample_request(pers_model))
            .await
            .expect("open persistent stream")
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.expect("persistent event"))
            .collect();
        let (pers_thought, pers_text) = collect_thought_and_text(pers_events);

        assert_eq!(sse_thought, expected_thought);
        assert_eq!(pers_thought, expected_thought);
        assert_eq!(sse_thought, pers_thought);

        assert_eq!(sse_text, expected_text);
        assert_eq!(pers_text, expected_text);
        assert_eq!(sse_text, pers_text);
    }

    let _ = handle.await.expect("join server");
}

#[tokio::test]
async fn model04_agent_loop_openai_sse_thought_deltas_and_trailing_signature_roundtrip_with_summary()
 {
    let sse_body = [
        sse_frame(
            "response.created",
            &json!({
                "type": "response.created",
                "response": { "id": "resp_m04", "status": "in_progress" }
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_m04",
                "output_index": 0,
                "summary_index": 0,
                "delta": "Inspecting "
            }),
        ),
        sse_frame(
            "response.reasoning_summary_text.delta",
            &json!({
                "type": "response.reasoning_summary_text.delta",
                "item_id": "rs_m04",
                "output_index": 0,
                "summary_index": 0,
                "delta": "git status."
            }),
        ),
        sse_frame(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "id": "rs_m04",
                    "type": "reasoning",
                    "summary": [{ "type": "summary_text", "text": "Inspecting git status." }],
                    "encrypted_content": "gAAAA_m04_encrypted"
                }
            }),
        ),
        sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_m04",
                "output_index": 1,
                "content_index": 0,
                "delta": "All clean."
            }),
        ),
        sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_m04",
                    "status": "completed",
                    "model": "gpt-6.3-astra",
                    "output": [
                        {
                            "id": "rs_m04",
                            "type": "reasoning",
                            "summary": [{ "type": "summary_text", "text": "Inspecting git status." }],
                            "encrypted_content": "gAAAA_m04_encrypted"
                        },
                        {
                            "id": "msg_m04",
                            "type": "message",
                            "role": "assistant",
                            "content": [{ "type": "output_text", "text": "All clean." }]
                        }
                    ],
                    "usage": { "input_tokens": 10, "output_tokens": 5, "total_tokens": 15 }
                }
            }),
        ),
    ]
    .concat();

    let (base_url, _captured, handle) =
        spawn_mock_server(vec![MockHttpResponse::sse(sse_body)]).await;
    let auth = OpenAiAuth::with_base_url("sk-test-m04", base_url).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let (mut agent, _process) =
        make_agent_loop_for_openai_test(client, ModelConfig::new("gpt-6.3-astra")).await;

    agent
        .submit_prompt("Check status", PromptMode::Normal)
        .await
        .expect("submit turn");
    let _ = handle.await.expect("join server");

    // Verify AgentLoop preserved unsigned coalesced summary thought + distinct signed empty thought.
    let assistant_parts = agent
        .tree()
        .active_branch()
        .expect("active branch")
        .into_iter()
        .find_map(|entry| match &entry.kind {
            epsilon_proto::EntryKind::AssistantTurn { parts, .. } => Some(parts.clone()),
            _ => None,
        })
        .expect("assistant turn");
    assert_eq!(
        assistant_parts,
        vec![
            epsilon_proto::AssistantPart::Thought {
                text: "Inspecting git status.".to_owned(),
                thought_signature: None,
            },
            epsilon_proto::AssistantPart::Thought {
                text: String::new(),
                thought_signature: Some(
                    r#"{"id":"rs_m04","encrypted_content":"gAAAA_m04_encrypted"}"#.to_owned()
                ),
            },
            epsilon_proto::AssistantPart::Text {
                text: "All clean.".to_owned(),
                thought_signature: None,
            },
        ]
    );

    // Replaying through project_model_request -> ResponsesRequest::from_model_request MUST attach
    // the immediately-preceding unsigned summary to the OpenAI Reasoning item losslessly!
    let next_req = agent
        .project_model_request()
        .expect("project_model_request");
    let wire = ResponsesRequest::from_model_request(&next_req).expect("serialize wire");
    let wire_json = serde_json::to_value(&wire).expect("wire json");
    let input = wire_json["input"].as_array().expect("input array");

    // input[0] = user message, input[1] = reasoning item with summary + encrypted_content, input[2] = assistant message
    assert_eq!(
        input[1],
        json!({
            "type": "reasoning",
            "id": "rs_m04",
            "summary": [{ "type": "summary_text", "text": "Inspecting git status." }],
            "encrypted_content": "gAAAA_m04_encrypted"
        })
    );
    assert_eq!(
        input[2],
        json!({
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": "All clean." }]
        })
    );
}

#[test]
fn model06_openai_wire_renders_gemini_executable_code_and_result_as_plain_output_text() {
    let req = ModelRequest {
        model: ModelConfig::new("gpt-6.3-astra"),
        system_instruction: None,
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![ModelPart::Text {
                    text: "Compute 2+2".to_owned(),
                    thought_signature: None,
                }],
            },
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    ModelPart::ExecutableCode {
                        language: "PYTHON".to_owned(),
                        code: "print(2+2)".to_owned(),
                        thought_signature: Some("sig-gemini-exec-opaque==".to_owned()),
                    },
                    ModelPart::CodeExecutionResult {
                        outcome: "OUTCOME_OK".to_owned(),
                        output: Some("4\n".to_owned()),
                        thought_signature: Some("sig-gemini-res-opaque==".to_owned()),
                    },
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = ResponsesRequest::from_model_request(&req).expect("serialize wire");
    let wire_json = serde_json::to_value(&wire).expect("wire json");
    let wire_str = wire_json.to_string();
    assert!(!wire_str.contains("sig-gemini-exec-opaque=="));
    assert!(!wire_str.contains("sig-gemini-res-opaque=="));
    assert_eq!(
        wire_json["input"][1],
        json!({
            "type": "message",
            "role": "assistant",
            "content": [
                { "type": "output_text", "text": "```python\nprint(2+2)\n```\n" },
                { "type": "output_text", "text": "[code_execution:OUTCOME_OK]\n4\n" }
            ]
        })
    );
}

#[test]
fn model07_openai_wire_rejects_foreign_gemini_thought_signature_on_direct_request() {
    let req = ModelRequest {
        model: ModelConfig::new("gpt-6.3-astra"),
        system_instruction: None,
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![ModelPart::Text {
                    text: "Hello".to_owned(),
                    thought_signature: None,
                }],
            },
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    ModelPart::Thought {
                        text: "Unsigned pre-thought".to_owned(),
                        thought_signature: None,
                    },
                    ModelPart::Thought {
                        text: "Gemini thought".to_owned(),
                        thought_signature: Some("sig-gemini-base64==".to_owned()),
                    },
                    ModelPart::Text {
                        text: "Final answer".to_owned(),
                        thought_signature: Some("sig-gemini-text==".to_owned()),
                    },
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = ResponsesRequest::from_model_request(&req).expect("serialize wire");
    let wire_json = serde_json::to_value(&wire).expect("wire json");
    let wire_str = wire_json.to_string();
    assert!(
        !wire_str.contains("encrypted_content"),
        "foreign Gemini signature must never become OpenAI encrypted_content: {wire_json}"
    );
    assert!(
        !wire_str.contains("sig-gemini-base64=="),
        "foreign Gemini signature leaked: {wire_json}"
    );
    assert!(
        !wire_str.contains(r#""type":"reasoning""#),
        "foreign Gemini thought must not emit OpenAI reasoning item: {wire_json}"
    );
    assert_eq!(
        wire_json["input"][1],
        json!({
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": "Final answer" }]
        })
    );
}
