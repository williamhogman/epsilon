use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelMessage, ModelMessageRole, ModelPart, ModelRequest,
    ModelStreamEvent, ToolRegistry,
};
use epsilon_gemini::{
    GeminiAuth, GeminiClient, GeminiModelInfo, GenerateContentResponse, MAX_MODEL_LIST_PAGES,
    QUOTA_PROJECT_HEADER, RetryPolicy, StaticTokenProvider, StreamChunkConverter, TokenProvider,
    WireCodeExecutionResult, WireExecutableCode, WireGroundingChunk, WireGroundingMetadata,
    WireGroundingWebChunk, WirePart, WireSearchEntryPoint,
};
use epsilon_proto::{CoreTool, ModelConfig, ToolCall};
use futures::StreamExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockHttpResponse {
    status_line: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockHttpResponse {
    fn json(status_line: &'static str, body: impl Into<String>) -> Self {
        Self {
            status_line,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: body.into().into_bytes(),
        }
    }
}

#[derive(Debug)]
struct CapturedHttpRequest {
    request_line: String,
    headers: BTreeMap<String, String>,
    _body: Vec<u8>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> CapturedHttpRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.expect("read request bytes");
        if n == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.expect("read request body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..header_end + content_length].to_vec();
    CapturedHttpRequest {
        request_line,
        headers,
        _body: body,
    }
}

async fn spawn_mock_server_with_addr<F>(
    build_responses: F,
) -> (
    String,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<Vec<CapturedHttpRequest>>,
)
where
    F: FnOnce(&str) -> Vec<MockHttpResponse>,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let responses = build_responses(&base_url);
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);

    let handle = tokio::spawn(async move {
        let mut captured = Vec::new();
        for resp in responses {
            let (mut socket, _) = listener.accept().await.expect("accept connection");
            let req = read_http_request(&mut socket).await;
            count_clone.fetch_add(1, Ordering::SeqCst);
            captured.push(req);

            let mut raw_head = format!("HTTP/1.1 {}\r\n", resp.status_line);
            for (k, v) in &resp.headers {
                raw_head.push_str(&format!("{k}: {v}\r\n"));
            }
            raw_head.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                resp.body.len()
            ));
            socket
                .write_all(raw_head.as_bytes())
                .await
                .expect("write mock headers");
            socket.write_all(&resp.body).await.expect("write mock body");
            let _ = socket.shutdown().await;
        }
        captured
    });

    (base_url, count, handle)
}

async fn spawn_mock_server(
    responses: Vec<MockHttpResponse>,
) -> (
    String,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<Vec<CapturedHttpRequest>>,
) {
    spawn_mock_server_with_addr(|_| responses).await
}

#[derive(Debug)]
struct RefreshingTokenProvider {
    tokens: Vec<String>,
    index: AtomicUsize,
    invalidations: AtomicUsize,
}

impl RefreshingTokenProvider {
    fn new(tokens: Vec<&str>) -> Self {
        Self {
            tokens: tokens.into_iter().map(str::to_owned).collect(),
            index: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl TokenProvider for RefreshingTokenProvider {
    async fn access_token(&self) -> CoreResult<String> {
        let idx = self
            .index
            .load(Ordering::SeqCst)
            .min(self.tokens.len().saturating_sub(1));
        Ok(self.tokens[idx].clone())
    }

    async fn invalidate_token(&self, _failed_token: &str) -> bool {
        self.invalidations.fetch_add(1, Ordering::SeqCst);
        self.index.fetch_add(1, Ordering::SeqCst);
        true
    }
}

// ---------------------------------------------------------------------------
// 3. Model Discovery API (AI Studio + Vertex AI + Bounded Pagination Guards)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn models_list_and_all_pagination_ai_studio_and_vertex_ai() {
    // AI Studio paginated list_all_models across 3 pages.
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "200 OK",
            json!({
                "models": [
                    {
                        "name": "models/gemini-4-neon",
                        "baseModelId": "gemini-4-neon",
                        "version": "001",
                        "displayName": "Gemini 4 Neon",
                        "description": "Default reasoning model",
                        "inputTokenLimit": 1048576,
                        "outputTokenLimit": 65536,
                        "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
                        "thinking": true,
                        "temperature": 1.0,
                        "maxTemperature": 2.0,
                        "topP": 0.95,
                        "topK": 64
                    }
                ],
                "nextPageToken": "page-2"
            })
            .to_string(),
        ),
        MockHttpResponse::json(
            "200 OK",
            json!({
                "models": [
                    { "name": "models/gemini-2.5-pro", "thinking": true }
                ],
                "nextPageToken": "page-3"
            })
            .to_string(),
        ),
        MockHttpResponse::json(
            "200 OK",
            json!({
                "models": [
                    { "name": "models/gemini-2.5-flash", "thinking": true }
                ]
            })
            .to_string(),
        ),
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k-models", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let models: Vec<GeminiModelInfo> = client.list_all_models().await.expect("list_all_models");
    assert_eq!(models.len(), 3);
    assert_eq!(models[0].name, "models/gemini-4-neon");
    assert_eq!(models[0].base_model_id.as_deref(), Some("gemini-4-neon"));
    assert_eq!(models[0].version.as_deref(), Some("001"));
    assert_eq!(models[0].display_name.as_deref(), Some("Gemini 4 Neon"));
    assert_eq!(
        models[0].description.as_deref(),
        Some("Default reasoning model")
    );
    assert_eq!(models[0].input_token_limit, Some(1_048_576));
    assert_eq!(models[0].output_token_limit, Some(65_536));
    assert_eq!(
        models[0].supported_generation_methods,
        vec!["generateContent", "streamGenerateContent"]
    );
    assert_eq!(models[0].thinking, Some(true));
    assert_eq!(models[0].temperature, Some(1.0));
    assert_eq!(models[0].max_temperature, Some(2.0));
    assert_eq!(models[0].top_p, Some(0.95));
    assert_eq!(models[0].top_k, Some(64));
    assert_eq!(models[1].name, "models/gemini-2.5-pro");
    assert_eq!(models[2].name, "models/gemini-2.5-flash");

    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let captured = server_task.await.expect("server join");
    assert_eq!(captured[0].request_line, "GET /v1beta/models HTTP/1.1");
    assert_eq!(
        captured[1].request_line,
        "GET /v1beta/models?pageToken=page-2 HTTP/1.1"
    );
    assert_eq!(
        captured[2].request_line,
        "GET /v1beta/models?pageToken=page-3 HTTP/1.1"
    );

    // Vertex AI publisherModels field handling + URL + x-goog-user-project header.
    let (v_base, v_hits, v_task) = spawn_mock_server(vec![MockHttpResponse::json(
        "200 OK",
        json!({
            "publisherModels": [
                {
                    "name": "publishers/google/models/gemini-4-neon",
                    "version": "1",
                    "displayName": "Gemini 4 Neon Vertex"
                }
            ]
        })
        .to_string(),
    )])
    .await;

    let v_auth = GeminiAuth::vertex_ai(
        "proj-m",
        "global",
        Arc::new(StaticTokenProvider::new("ya29.models-tok")),
    )
    .with_quota_project("proj-m");
    let v_client = GeminiClient::new(v_auth)
        .expect("vertex client")
        .with_base_url_override(v_base)
        .with_retry_policy(RetryPolicy::no_retries());

    let v_page = v_client
        .list_models(Some(50), None)
        .await
        .expect("vertex list_models");
    assert_eq!(v_page.models.len(), 1);
    assert_eq!(
        v_page.models[0].name,
        "publishers/google/models/gemini-4-neon"
    );
    assert_eq!(v_hits.load(Ordering::SeqCst), 1);
    let v_captured = v_task.await.expect("vertex server join");
    assert_eq!(
        v_captured[0].request_line,
        "GET /v1beta1/projects/proj-m/locations/global/publishers/google/models?pageSize=50 HTTP/1.1"
    );
    assert_eq!(
        v_captured[0]
            .headers
            .get(QUOTA_PROJECT_HEADER)
            .map(String::as_str),
        Some("proj-m")
    );
}

#[tokio::test]
async fn models_list_all_infinite_loop_guards_fail_closed() {
    // Guard 1: repeated nextPageToken cycle detected immediately.
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "200 OK",
            json!({"models": [{"name": "models/a"}], "nextPageToken": "loop-tok"}).to_string(),
        ),
        MockHttpResponse::json(
            "200 OK",
            json!({"models": [{"name": "models/b"}], "nextPageToken": "loop-tok"}).to_string(),
        ),
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let err = client.list_all_models().await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("pagination loop")));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let _ = server_task.await.expect("server join");

    // Guard 2: distinct nextPageTokens exceeding MAX_MODEL_LIST_PAGES fails closed at exact bound.
    let responses: Vec<MockHttpResponse> = (0..MAX_MODEL_LIST_PAGES)
        .map(|i| {
            MockHttpResponse::json(
                "200 OK",
                json!({
                    "models": [{"name": format!("models/m-{i}")}],
                    "nextPageToken": format!("unique-page-{}", i + 1)
                })
                .to_string(),
            )
        })
        .collect();

    let (base_url, hits, server_task) = spawn_mock_server(responses).await;
    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let err = client.list_all_models().await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("maximum page guard")));
    assert_eq!(hits.load(Ordering::SeqCst), MAX_MODEL_LIST_PAGES);
    let _ = server_task.await.expect("server join");
}

// ---------------------------------------------------------------------------
// 4. 401 ADC Refresh Retry, Non-Idempotent Safety, and Secret Redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_401_adc_refresh_retry_and_secret_redaction() {
    // 1. 401 on GET list_models refreshes ADC token once and succeeds.
    let provider = Arc::new(RefreshingTokenProvider::new(vec![
        "ya29.stale-secret-token",
        "ya29.fresh-secret-token",
    ]));
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "401 Unauthorized",
            json!({"error": {"code": 401, "status": "UNAUTHENTICATED", "message": "expired"}})
                .to_string(),
        ),
        MockHttpResponse::json(
            "200 OK",
            json!({
                "models": [{"name": "models/gemini-4-neon", "displayName": "Gemini 4 Neon"}]
            })
            .to_string(),
        ),
    ])
    .await;

    let auth = GeminiAuth::vertex_ai(
        "proj-r",
        "global",
        Arc::clone(&provider) as Arc<dyn TokenProvider>,
    )
    .with_quota_project("proj-r");
    let client = GeminiClient::new(auth)
        .expect("vertex client")
        .with_base_url_override(base_url)
        .with_retry_policy(RetryPolicy::no_delay(3));

    let page = client
        .list_models(None, None)
        .await
        .expect("401 refresh should recover GET list_models once");
    assert_eq!(page.models.len(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(provider.invalidations.load(Ordering::SeqCst), 1);
    let captured = server_task.await.expect("server join");
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer ya29.stale-secret-token")
    );
    assert_eq!(
        captured[1].headers.get("authorization").map(String::as_str),
        Some("Bearer ya29.fresh-secret-token")
    );

    // 2. Echoed API key in HTTP error bodies is redacted.
    let secret_key = "AIzaSuperSecretNeverLeak999";
    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse::json(
        "400 Bad Request",
        format!(
            "{{\"error\":{{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"bad key {secret_key}\"}}}}"
        ),
    )])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(secret_key, base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_delay(3));

    let err = client
        .list_models(None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(!err.contains(secret_key));
    assert!(err.contains("[REDACTED]"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = server_task.await.expect("server join");

    // 3. Double 401 fails closed after single refresh and redacts bearer token.
    let double_401_token = "ya29.secret-double-401";
    let provider2 = Arc::new(RefreshingTokenProvider::new(vec![
        "ya29.first-401",
        double_401_token,
    ]));
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json("401 Unauthorized", "unauthorized first"),
        MockHttpResponse::json(
            "401 Unauthorized",
            format!("still unauthorized for {double_401_token}"),
        ),
    ])
    .await;
    let auth2 = GeminiAuth::vertex_ai(
        "proj-r",
        "global",
        Arc::clone(&provider2) as Arc<dyn TokenProvider>,
    );
    let client2 = GeminiClient::new(auth2)
        .expect("vertex client")
        .with_base_url_override(base_url)
        .with_retry_policy(RetryPolicy::no_delay(3));
    let err = client2
        .list_models(None, None)
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(provider2.invalidations.load(Ordering::SeqCst), 1);
    assert!(!err.contains(double_401_token));
    assert!(err.contains("[REDACTED]"));
    let _ = server_task.await.expect("server join");
}

// ---------------------------------------------------------------------------
// 5. Server-Side Tool Wire Parts, Grounding Metadata, and SSE Streaming (PR-07)
// ---------------------------------------------------------------------------

#[test]
fn wire_server_side_code_execution_and_grounding_metadata_roundtrip() {
    let exec_part = WirePart {
        thought_signature: Some("sig-exec-1".to_owned()),
        ..WirePart::executable_code("PYTHON", "print(6 * 7)")
    };
    let exec_json = serde_json::to_value(&exec_part).expect("serialize executableCode");
    assert_eq!(
        exec_json,
        json!({
            "thoughtSignature": "sig-exec-1",
            "executableCode": {
                "language": "PYTHON",
                "code": "print(6 * 7)"
            }
        })
    );
    let roundtrip_exec: WirePart =
        serde_json::from_value(exec_json).expect("deserialize executableCode");
    assert_eq!(roundtrip_exec, exec_part);

    let result_part = WirePart {
        thought_signature: Some("sig-res-1".to_owned()),
        ..WirePart::code_execution_result("OUTCOME_OK", Some("42\n".to_owned()))
    };
    let result_json = serde_json::to_value(&result_part).expect("serialize codeExecutionResult");
    assert_eq!(
        result_json,
        json!({
            "thoughtSignature": "sig-res-1",
            "codeExecutionResult": {
                "outcome": "OUTCOME_OK",
                "output": "42\n"
            }
        })
    );
    let roundtrip_res: WirePart =
        serde_json::from_value(result_json).expect("deserialize codeExecutionResult");
    assert_eq!(roundtrip_res, result_part);

    // Deserialize candidate groundingMetadata and urlContextMetadata without dropping fields.
    let raw_response = json!({
        "candidates": [
            {
                "content": {
                    "role": "model",
                    "parts": [
                        {
                            "executableCode": { "language": "PYTHON", "code": "print(42)" },
                            "thoughtSignature": "sig-code"
                        },
                        {
                            "codeExecutionResult": { "outcome": "OUTCOME_OK", "output": "42\n" },
                            "thoughtSignature": "sig-out"
                        },
                        {
                            "text": "The answer is 42."
                        }
                    ]
                },
                "groundingMetadata": {
                    "webSearchQueries": ["rust gemini api", "answer to everything"],
                    "groundingChunks": [
                        {
                            "web": {
                                "uri": "https://ai.google.dev/gemini-api/docs",
                                "title": "Gemini API Docs"
                            }
                        }
                    ],
                    "searchEntryPoint": {
                        "renderedContent": "<div>Google Search</div>"
                    }
                },
                "urlContextMetadata": {
                    "urlMetadata": [
                        {
                            "retrievedUrl": "https://ai.google.dev/gemini-api/docs",
                            "urlRetrievalStatus": "URL_RETRIEVAL_STATUS_SUCCESS"
                        }
                    ]
                },
                "finishReason": "STOP"
            }
        ]
    });

    let parsed: GenerateContentResponse =
        serde_json::from_value(raw_response).expect("deserialize grounded response");
    let candidate = &parsed.candidates[0];
    assert_eq!(
        candidate.grounding_metadata,
        Some(WireGroundingMetadata {
            web_search_queries: vec![
                "rust gemini api".to_owned(),
                "answer to everything".to_owned(),
            ],
            grounding_chunks: vec![WireGroundingChunk {
                web: Some(WireGroundingWebChunk {
                    uri: Some("https://ai.google.dev/gemini-api/docs".to_owned()),
                    title: Some("Gemini API Docs".to_owned()),
                }),
                retrieved_context: None,
            }],
            search_entry_point: Some(WireSearchEntryPoint {
                rendered_content: Some("<div>Google Search</div>".to_owned()),
                sdk_blob: None,
            }),
        })
    );
    assert_eq!(
        candidate
            .url_context_metadata
            .as_ref()
            .and_then(|v| v["urlMetadata"][0]["retrievedUrl"].as_str()),
        Some("https://ai.google.dev/gemini-api/docs")
    );

    // StreamChunkConverter surfaces executableCode and codeExecutionResult natively while
    // preserving thought_signature verbatim (PR-07).
    let mut converter = StreamChunkConverter::new();
    let events = converter.push_chunk(parsed).expect("convert chunk");
    assert_eq!(
        events,
        vec![
            ModelStreamEvent::ExecutableCode {
                language: "PYTHON".to_owned(),
                code: "print(42)".to_owned(),
                thought_signature: Some("sig-code".to_owned()),
            },
            ModelStreamEvent::CodeExecutionResult {
                outcome: "OUTCOME_OK".to_owned(),
                output: Some("42\n".to_owned()),
                thought_signature: Some("sig-out".to_owned()),
            },
            ModelStreamEvent::TextDelta {
                text: "The answer is 42.".to_owned(),
                thought_signature: None,
            },
        ]
    );
    assert_eq!(
        WireExecutableCode {
            language: "PYTHON".to_owned(),
            code: "print(6 * 7)".to_owned(),
        },
        exec_part.executable_code.unwrap()
    );
    assert_eq!(
        WireCodeExecutionResult {
            outcome: "OUTCOME_OK".to_owned(),
            output: Some("42\n".to_owned()),
        },
        result_part.code_execution_result.unwrap()
    );
}

#[tokio::test]
async fn loopback_sse_executable_code_grounding_and_thought_signature_pr07() {
    let sse_body = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"run python\",\"thoughtSignature\":\"sig-thought-1\"},{\"executableCode\":{\"language\":\"PYTHON\",\"code\":\"print(2+2)\"},\"thoughtSignature\":\"sig-exec-2\"}]}}]}\r\n\r\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"codeExecutionResult\":{\"outcome\":\"OUTCOME_OK\",\"output\":\"4\\n\"}},{\"functionCall\":{\"id\":\"call-1\",\"name\":\"bash\",\"args\":{\"command\":\"echo 4\"}},\"thoughtSignature\":\"sig-fc-3\"}]},\"groundingMetadata\":{\"webSearchQueries\":[\"2+2\"]},\"urlContextMetadata\":{\"urlMetadata\":[]},\"finishReason\":\"STOP\"}]}\r\n\r\n"
    );

    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type".to_owned(), "text/event-stream".to_owned())],
        body: sse_body.as_bytes().to_vec(),
    }])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("sse-key", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let mut model = ModelConfig::new("gemini-4-neon");
    model.google_search = true;
    model.url_context = true;
    model.code_execution = true;

    let req = ModelRequest {
        model,
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "Compute 2+2".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: ToolRegistry::tool_definitions(),
    };

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(req)
        .await
        .expect("stream_turn")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("ok event"))
        .collect();

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = server_task.await.expect("server join");

    let mut watchdog = epsilon_core::StreamWatchdog::new(
        epsilon_core::StreamWatchdogConfig::default(),
        0,
        epsilon_proto::ThinkingLevel::High,
        0,
    );
    let mut saw_server_tool_phase = false;
    for (idx, ev) in events.iter().enumerate() {
        watchdog.on_stream_event(ev, (idx as u64 + 1) * 10);
        if matches!(
            ev,
            ModelStreamEvent::ExecutableCode { .. } | ModelStreamEvent::CodeExecutionResult { .. }
        ) {
            assert_eq!(
                watchdog.phase(),
                epsilon_proto::StreamWatchdogPhase::ServerToolInProgress
            );
            saw_server_tool_phase = true;
        }
    }
    assert!(
        saw_server_tool_phase,
        "expected native ExecutableCode/CodeExecutionResult to enter ServerToolInProgress, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: epsilon_proto::StreamWatchdogPhase::AwaitingDone,
                is_comment_only: false,
                ..
            }
        )),
        "expected AwaitingDone StreamProgress after finishReason chunk, got: {events:?}"
    );

    let semantic_events: Vec<ModelStreamEvent> = events
        .into_iter()
        .filter(|ev| !matches!(ev, ModelStreamEvent::StreamProgress { .. }))
        .collect();
    assert_eq!(
        semantic_events,
        vec![
            ModelStreamEvent::ThoughtDelta {
                text: "run python".to_owned(),
                thought_signature: Some("sig-thought-1".to_owned()),
            },
            ModelStreamEvent::ExecutableCode {
                language: "PYTHON".to_owned(),
                code: "print(2+2)".to_owned(),
                thought_signature: Some("sig-exec-2".to_owned()),
            },
            ModelStreamEvent::CodeExecutionResult {
                outcome: "OUTCOME_OK".to_owned(),
                output: Some("4\n".to_owned()),
                thought_signature: None,
            },
            ModelStreamEvent::ToolCall(ToolCall {
                id: "call-1".to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({"command": "echo 4"}),
                thought_signature: Some("sig-fc-3".to_owned()),
            }),
            ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        ]
    );
}
