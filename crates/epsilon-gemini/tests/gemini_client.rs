use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use epsilon_core::{
    CoreError, ModelClient, ModelMessage, ModelMessageRole, ModelPart, ModelRequest,
    ModelStreamEvent, ToolRegistry,
};
use epsilon_gemini::{
    AdcAuthorizedUserCredentials, AdcAuthorizedUserTokenProvider, DEFAULT_AI_STUDIO_BASE_URL,
    DEFAULT_VERTEX_LOCATION, ENV_CLOUDSDK_CONFIG, ENV_GEMINI_API_BASE_URL, ENV_GEMINI_API_KEY,
    ENV_GOOGLE_APPLICATION_CREDENTIALS, ENV_GOOGLE_CLOUD_LOCATION, ENV_GOOGLE_CLOUD_PROJECT,
    ENV_GOOGLE_OAUTH_ACCESS_TOKEN, GcloudAdcTokenProvider, GeminiAuth, GeminiClient,
    GenerateContentRequest, QUOTA_PROJECT_HEADER, RetryPolicy, SYNTHETIC_CALL_ID_PREFIX, SseFrame,
    SseParser, StaticTokenProvider, StreamChunkConverter, ThinkingConfig, TokenProvider, WireBlob,
    WireFunctionResponse, WireFunctionResponsePart, WirePart, WireThinkingLevel,
    collect_request_call_ids, is_retryable_status, parse_retry_after, parse_sse_json_chunk,
};
use epsilon_proto::{
    CoreTool, ImageAttachment, ModelConfig, TaskId, ThinkingLevel, TokenUsage, ToolCall,
    ToolDefinition, ToolResult,
};
use futures::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// 1. Auth & Endpoint Resolution Tests
// ---------------------------------------------------------------------------

#[test]
fn auth_ai_studio_url_and_redacted_debug() {
    let secret = "AIzaSySecretKeyDoNotLeak12345";
    let auth = GeminiAuth::api_key(secret);
    let url = auth
        .stream_endpoint_url("gemini-2.5-pro", None)
        .expect("build AI Studio endpoint");
    assert_eq!(
        url.as_str(),
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
    assert!(
        !url.as_str().contains(secret),
        "API key must never appear in endpoint URL"
    );

    // Optional `models/` prefix is normalized cleanly.
    let prefixed = auth
        .stream_endpoint_url("models/gemini-3.1-pro-preview", None)
        .expect("normalize models/ prefix");
    assert_eq!(
        prefixed.as_str(),
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-pro-preview:streamGenerateContent?alt=sse"
    );

    // Debug output must never leak the API key.
    let debug = format!("{auth:?}");
    assert!(!debug.contains(secret));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn auth_vertex_ai_urls_and_redacted_token_provider_debug() {
    let secret = "ya29.super-secret-oauth-token";
    let provider = Arc::new(StaticTokenProvider::new(secret));
    let auth = GeminiAuth::vertex_ai("proj-epsilon", "us-central1", provider);

    let url = auth
        .stream_endpoint_url("gemini-2.5-pro", None)
        .expect("build regional Vertex AI endpoint");
    assert_eq!(
        url.as_str(),
        "https://us-central1-aiplatform.googleapis.com/v1/projects/proj-epsilon/locations/us-central1/publishers/google/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );

    let global_auth = GeminiAuth::vertex_adc("proj-epsilon", "global");
    let global_url = global_auth
        .stream_endpoint_url("gemini-2.5-pro", None)
        .expect("build global Vertex AI endpoint");
    assert_eq!(
        global_url.as_str(),
        "https://aiplatform.googleapis.com/v1/projects/proj-epsilon/locations/global/publishers/google/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );

    let debug = format!("{auth:?}");
    assert!(!debug.contains(secret));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn auth_from_env_lookup_modes_and_fail_closed_pr08() {
    // 1. Neither configured -> fail closed.
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let err = GeminiAuth::from_env_lookup(|k| empty.get(k).map(|v| (*v).to_owned())).unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("configuration error")));

    // 2. API key with default base URL.
    let mut api_env = BTreeMap::new();
    api_env.insert(ENV_GEMINI_API_KEY, "test-api-key");
    let auth =
        GeminiAuth::from_env_lookup(|k| api_env.get(k).map(|v| (*v).to_owned())).expect("api key");
    match auth {
        GeminiAuth::ApiKey { api_key, base_url } => {
            assert_eq!(api_key, "test-api-key");
            assert_eq!(base_url, DEFAULT_AI_STUDIO_BASE_URL);
        }
        other => panic!("expected ApiKey, got {other:?}"),
    }

    // 3. API key with custom base URL override.
    api_env.insert(ENV_GEMINI_API_BASE_URL, "http://127.0.0.1:9999");
    let auth = GeminiAuth::from_env_lookup(|k| api_env.get(k).map(|v| (*v).to_owned()))
        .expect("api key custom base");
    match auth {
        GeminiAuth::ApiKey { base_url, .. } => assert_eq!(base_url, "http://127.0.0.1:9999"),
        other => panic!("expected ApiKey, got {other:?}"),
    }

    // 4. Vertex project without explicit location defaults to `global` ([D38]).
    let mut project_only_vertex = BTreeMap::new();
    project_only_vertex.insert(ENV_GOOGLE_CLOUD_PROJECT, "my-proj");
    let auth = GeminiAuth::from_env_lookup(|k| project_only_vertex.get(k).map(|v| (*v).to_owned()))
        .expect("GOOGLE_CLOUD_PROJECT alone should default location to global");
    assert!(matches!(
        auth,
        GeminiAuth::VertexAi {
            ref project,
            ref location,
            ref quota_project,
            ..
        } if project == "my-proj"
            && location == DEFAULT_VERTEX_LOCATION
            && quota_project.as_deref() == Some("my-proj")
    ));

    // 5. Partial Vertex config (location without project or ADC) -> fail closed.
    let mut partial_vertex_loc = BTreeMap::new();
    partial_vertex_loc.insert(ENV_GOOGLE_CLOUD_LOCATION, "europe-west4");
    let err = GeminiAuth::from_env_lookup(|k| partial_vertex_loc.get(k).map(|v| (*v).to_owned()))
        .unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains(ENV_GOOGLE_CLOUD_PROJECT)));

    // 6. Complete Vertex config with explicit OAuth token.
    let mut full_vertex = BTreeMap::new();
    full_vertex.insert(ENV_GOOGLE_CLOUD_PROJECT, "my-proj");
    full_vertex.insert(ENV_GOOGLE_CLOUD_LOCATION, "us-central1");
    full_vertex.insert(ENV_GOOGLE_OAUTH_ACCESS_TOKEN, "tok-from-env");
    let auth = GeminiAuth::from_env_lookup(|k| full_vertex.get(k).map(|v| (*v).to_owned()))
        .expect("vertex env");
    assert!(matches!(
        auth,
        GeminiAuth::VertexAi {
            ref project,
            ref location,
            ..
        } if project == "my-proj" && location == "us-central1"
    ));

    // 7. Reject path traversal or empty model IDs fail closed.
    let bad = auth.stream_endpoint_url("../evil/model", None);
    assert!(bad.is_err());
    let empty_model = auth.stream_endpoint_url("   ", None);
    assert!(empty_model.is_err());
}

#[tokio::test]
async fn gcloud_adc_token_provider_executes_command_and_fails_closed() {
    let ok_provider =
        GcloudAdcTokenProvider::with_command("/bin/sh", ["-c", "printf '  ya29.adc-token  \\n'"]);
    let tok = ok_provider.access_token().await.expect("adc token");
    assert_eq!(tok, "ya29.adc-token");

    let fail_provider =
        GcloudAdcTokenProvider::with_command("/bin/sh", ["-c", "echo 'not logged in' >&2; exit 1"]);
    let err = fail_provider.access_token().await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("not logged in")));

    let empty_provider = GcloudAdcTokenProvider::with_command("/bin/sh", ["-c", "printf '   \\n'"]);
    let err = empty_provider.access_token().await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("empty access token")));
}

// ---------------------------------------------------------------------------
// 2. Request Serialization Golden Tests (PR-03, PR-07, PR-08)
// ---------------------------------------------------------------------------

#[test]
fn golden_request_preserves_thought_signatures_multimodal_caching_and_native_tools() {
    let mut model = ModelConfig::new("gemini-3.1-pro-preview");
    model.thinking_level = ThinkingLevel::High;
    model.temperature = Some(0.25);
    model.max_output_tokens = Some(8192);
    model.cached_content = Some("cachedContents/epsilon-prefix-001".to_owned());
    model.google_search = true;
    model.url_context = true;
    model.code_execution = true;

    let req = ModelRequest {
        model,
        system_instruction: Some("You are epsilon.".to_owned()),
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![
                    ModelPart::Text {
                        text: "Inspect repo and screenshot.".to_owned(),
                        thought_signature: None,
                    },
                    ModelPart::InlineImage(ImageAttachment {
                        mime_type: "image/png".to_owned(),
                        base64_data: "iVBORw0KGgo=".to_owned(),
                        path: Some("initial.png".to_owned()),
                        artifact_sha256: None,
                    }),
                ],
            },
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    ModelPart::Thought {
                        text: "Need git status and screenshot.".to_owned(),
                        thought_signature: Some("sig-thought-abc==".to_owned()),
                    },
                    ModelPart::Text {
                        text: "Checking both now.".to_owned(),
                        thought_signature: Some("sig-text-def==".to_owned()),
                    },
                    ModelPart::FunctionCall(ToolCall {
                        id: "fc-1".to_owned(),
                        tool: CoreTool::Bash,
                        arguments: json!({ "command": "git status -sb" }),
                        thought_signature: Some("sig-call-primary==".to_owned()),
                    }),
                    ModelPart::FunctionCall(ToolCall {
                        id: "fc-2".to_owned(),
                        tool: CoreTool::ViewImage,
                        arguments: json!({ "path": "ui.png" }),
                        thought_signature: None,
                    }),
                ],
            },
            ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: "fc-1".to_owned(),
                        tool: CoreTool::Bash,
                        output: "## main\n".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: Some(0),
                        spilled_log_path: Some("/tmp/bash-1.log".to_owned()),
                        task_id: Some(TaskId::from("task-1")),
                        image: None,
                    }),
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: "fc-2".to_owned(),
                        tool: CoreTool::ViewImage,
                        output: "Loaded ui.png".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: Some(ImageAttachment {
                            mime_type: "image/webp".to_owned(),
                            base64_data: "UklGRg==".to_owned(),
                            path: Some("ui.png".to_owned()),
                            artifact_sha256: None,
                        }),
                    }),
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = GenerateContentRequest::from_model_request(&req).expect("serialize wire request");
    let json_val: Value = serde_json::to_value(&wire).expect("to_value");

    // System instruction
    assert_eq!(
        json_val["systemInstruction"],
        json!({ "parts": [{ "text": "You are epsilon." }] })
    );

    // Cached content resource name
    assert_eq!(
        json_val["cachedContent"],
        json!("cachedContents/epsilon-prefix-001")
    );

    // Generation config & thinkingConfig
    assert_eq!(
        json_val["generationConfig"],
        json!({
            "temperature": 0.25,
            "maxOutputTokens": 8192,
            "thinkingConfig": {
                "includeThoughts": true,
                "thinkingLevel": "HIGH"
            }
        })
    );

    // Tools: strictly bash + view_image declarations plus toggled native server tools.
    let tools = json_val["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 4);
    let fn_decls = tools[0]["functionDeclarations"]
        .as_array()
        .expect("functionDeclarations");
    assert_eq!(fn_decls.len(), 2);
    assert_eq!(fn_decls[0]["name"], "bash");
    assert_eq!(fn_decls[1]["name"], "view_image");
    assert_eq!(tools[1], json!({ "googleSearch": {} }));
    assert_eq!(tools[2], json!({ "urlContext": {} }));
    assert_eq!(tools[3], json!({ "codeExecution": {} }));

    // Contents: exact ordered parts and verbatim thoughtSignature placement.
    let contents = json_val["contents"].as_array().expect("contents");
    assert_eq!(contents.len(), 3);

    // User turn with inlineData
    assert_eq!(contents[0]["role"], "user");
    assert_eq!(
        contents[0]["parts"],
        json!([
            { "text": "Inspect repo and screenshot." },
            { "inlineData": { "mimeType": "image/png", "data": "iVBORw0KGgo=" } }
        ])
    );

    // Model turn with thought, text, and parallel functionCalls
    assert_eq!(contents[1]["role"], "model");
    assert_eq!(
        contents[1]["parts"],
        json!([
            {
                "text": "Need git status and screenshot.",
                "thought": true,
                "thoughtSignature": "sig-thought-abc=="
            },
            {
                "text": "Checking both now.",
                "thoughtSignature": "sig-text-def=="
            },
            {
                "functionCall": {
                    "id": "fc-1",
                    "name": "bash",
                    "args": { "command": "git status -sb" }
                },
                "thoughtSignature": "sig-call-primary=="
            },
            {
                "functionCall": {
                    "id": "fc-2",
                    "name": "view_image",
                    "args": { "path": "ui.png" }
                }
            }
        ])
    );
    // Verify second parallel call explicitly omits thoughtSignature.
    assert!(
        contents[1]["parts"][3].get("thoughtSignature").is_none(),
        "second parallel functionCall must not fabricate thoughtSignature"
    );

    // Tool turn mapped to role "user", with multimodal view_image nested inside
    // `functionResponse.parts` and bash omitting `parts` cleanly (zero top-level `inlineData`).
    assert_eq!(contents[2]["role"], "user");
    assert_eq!(
        contents[2]["parts"],
        json!([
            {
                "functionResponse": {
                    "id": "fc-1",
                    "name": "bash",
                    "response": {
                        "exit_code": 0,
                        "output": "## main\n",
                        "spilled_log_path": "/tmp/bash-1.log",
                        "task_id": "task-1"
                    }
                }
            },
            {
                "functionResponse": {
                    "id": "fc-2",
                    "name": "view_image",
                    "response": {
                        "output": "Loaded ui.png"
                    },
                    "parts": [
                        {
                            "inlineData": {
                                "mimeType": "image/webp",
                                "data": "UklGRg=="
                            }
                        }
                    ]
                }
            }
        ])
    );

    // File API headroom wire part serialization (`[D29]`).
    let file_part = WirePart::file_data(
        Some("application/pdf".to_owned()),
        "https://generativelanguage.googleapis.com/v1beta/files/abc123",
    );
    assert_eq!(
        serde_json::to_value(&file_part).expect("serialize fileData"),
        json!({
            "fileData": {
                "mimeType": "application/pdf",
                "fileUri": "https://generativelanguage.googleapis.com/v1beta/files/abc123"
            }
        })
    );
}

#[test]
fn thinking_config_mapping_covers_all_levels_and_budgets_exclusively() {
    assert_eq!(
        ThinkingConfig::from_level_and_budget(ThinkingLevel::Off, None),
        ThinkingConfig {
            include_thoughts: Some(false),
            thinking_budget: Some(0),
            thinking_level: None,
        }
    );
    for (level, expected_wire, expected_json) in [
        (
            ThinkingLevel::Minimal,
            WireThinkingLevel::Minimal,
            "MINIMAL",
        ),
        (ThinkingLevel::Low, WireThinkingLevel::Low, "LOW"),
        (ThinkingLevel::Medium, WireThinkingLevel::Medium, "MEDIUM"),
        (ThinkingLevel::High, WireThinkingLevel::High, "HIGH"),
        (ThinkingLevel::XHigh, WireThinkingLevel::XHigh, "XHIGH"),
    ] {
        let cfg = ThinkingConfig::from_level_and_budget(level, None);
        assert_eq!(cfg.include_thoughts, Some(true));
        assert_eq!(cfg.thinking_level, Some(expected_wire));
        assert_eq!(cfg.thinking_budget, None);
        assert_eq!(
            serde_json::to_value(&cfg).expect("serialize ThinkingConfig"),
            json!({
                "includeThoughts": true,
                "thinkingLevel": expected_json
            })
        );
    }

    // Explicit thinking_budget overrides thinking_level cleanly without setting both.
    let budgeted = ThinkingConfig::from_level_and_budget(ThinkingLevel::High, Some(4096));
    assert_eq!(budgeted.include_thoughts, Some(true));
    assert_eq!(budgeted.thinking_budget, Some(4096));
    assert_eq!(budgeted.thinking_level, None);

    let zero_budget = ThinkingConfig::from_level_and_budget(ThinkingLevel::High, Some(0));
    assert_eq!(zero_budget.include_thoughts, Some(false));
    assert_eq!(zero_budget.thinking_budget, Some(0));
    assert_eq!(zero_budget.thinking_level, None);
}

#[test]
fn request_builder_rejects_unknown_or_duplicate_tools_fail_closed_pr03() {
    let bad_tool_req = ModelRequest {
        model: ModelConfig::new("gemini-2.5-pro"),
        system_instruction: None,
        contents: Vec::new(),
        tools: vec![ToolDefinition {
            tool: CoreTool::Bash,
            name: "read_file".to_owned(),
            description: "forbidden".to_owned(),
            parameters_schema: json!({ "type": "object" }),
        }],
    };
    assert!(matches!(
        GenerateContentRequest::from_model_request(&bad_tool_req),
        Err(CoreError::UnknownTool(ref name)) if name == "read_file"
    ));

    let mut dup_tools = ToolRegistry::tool_definitions();
    dup_tools.push(dup_tools[0].clone());
    let dup_req = ModelRequest {
        model: ModelConfig::new("gemini-2.5-pro"),
        system_instruction: None,
        contents: Vec::new(),
        tools: dup_tools,
    };
    assert!(matches!(
        GenerateContentRequest::from_model_request(&dup_req),
        Err(CoreError::Model(ref msg)) if msg.contains("duplicate tool")
    ));
}

// ---------------------------------------------------------------------------
// 3. Recorded SSE Stream Golden & Arbitrary Chunk Split Tests (PR-07, PR-08)
// ---------------------------------------------------------------------------

const RECORDED_SSE_GOLDEN: &str = concat!(
    "\u{FEFF}",
    ": keep-alive comment\r\n",
    "\r\n",
    "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"Plan: check repo 🦀\",\"thoughtSignature\":\"sig-thought-1==\"}]}}]}\r\n",
    "\r\n",
    "data: {\n",
    "data:   \"candidates\": [\n",
    "data:     {\n",
    "data:       \"content\": {\n",
    "data:         \"role\": \"model\",\n",
    "data:         \"parts\": [\n",
    "data:           {\"text\": \"Running tools 日本語\", \"thoughtSignature\": \"sig-text-1==\"}\n",
    "data:         ]\n",
    "data:       }\n",
    "data:     }\n",
    "data:   ]\n",
    "data: }\n",
    "\n",
    "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"id\":\"fc-1\",\"name\":\"bash\",\"args\":{\"command\":\"cargo test\"}},\"thoughtSignature\":\"sig-parallel-first==\"},{\"functionCall\":{\"name\":\"view_image\",\"args\":{\"path\":\"screen.png\"}}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":1200,\"cachedContentTokenCount\":800,\"thoughtsTokenCount\":95,\"candidatesTokenCount\":42,\"totalTokenCount\":1337}}\r\n",
    "\r\n",
    "data: [DONE]\r\n",
    "\r\n"
);

fn run_sse_fixture_with_splits(raw: &[u8], chunk_sizes: &[usize]) -> Vec<ModelStreamEvent> {
    let mut parser = SseParser::new();
    let mut converter = StreamChunkConverter::new();
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut size_idx = 0usize;
    let mut done_seen = false;

    while offset < raw.len() {
        let len = chunk_sizes[size_idx % chunk_sizes.len()].max(1);
        size_idx += 1;
        let end = (offset + len).min(raw.len());
        let frames = parser.push_bytes(&raw[offset..end]).expect("push bytes");
        for frame in frames {
            match frame {
                SseFrame::Event { data, .. } => {
                    let chunk = parse_sse_json_chunk(&data, "").expect("parse chunk");
                    out.extend(converter.push_chunk(chunk).expect("convert chunk"));
                }
                SseFrame::Comment(_) => {}
                SseFrame::Done => {
                    out.push(converter.finish().expect("finish converter"));
                    done_seen = true;
                }
            }
        }
        offset = end;
    }

    for frame in parser.finish().expect("finish parser") {
        match frame {
            SseFrame::Event { data, .. } => {
                let chunk = parse_sse_json_chunk(&data, "").expect("parse tail chunk");
                out.extend(converter.push_chunk(chunk).expect("convert tail chunk"));
            }
            SseFrame::Comment(_) => {}
            SseFrame::Done => {
                out.push(converter.finish().expect("finish converter tail"));
                done_seen = true;
            }
        }
    }
    if !done_seen {
        out.push(converter.finish().expect("finish converter eof"));
    }
    out
}

fn deterministic_split_sizes(seed: u64, count: usize) -> Vec<usize> {
    let mut state = seed;
    let mut sizes = Vec::with_capacity(count);
    for _ in 0..count {
        // Deterministic xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        sizes.push(((val % 19) + 1) as usize);
    }
    sizes
}

#[test]
fn golden_sse_stream_is_identical_across_1byte_7byte_and_random_splits() {
    let expected_usage = TokenUsage {
        prompt_tokens: 1200,
        cached_tokens: 800,
        thought_tokens: 95,
        output_tokens: 42,
        total_tokens: 1337,
    };
    let expected = vec![
        ModelStreamEvent::ThoughtDelta {
            text: "Plan: check repo 🦀".to_owned(),
            thought_signature: Some("sig-thought-1==".to_owned()),
        },
        ModelStreamEvent::TextDelta {
            text: "Running tools 日本語".to_owned(),
            thought_signature: Some("sig-text-1==".to_owned()),
        },
        ModelStreamEvent::ToolCall(ToolCall {
            id: "fc-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test" }),
            thought_signature: Some("sig-parallel-first==".to_owned()),
        }),
        ModelStreamEvent::ToolCall(ToolCall {
            id: format!("{SYNTHETIC_CALL_ID_PREFIX}0"),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "screen.png" }),
            thought_signature: None,
        }),
        ModelStreamEvent::Usage(expected_usage),
        ModelStreamEvent::Done {
            usage: Some(expected_usage),
            finish_reason: Some("STOP".to_owned()),
        },
    ];

    let bytes = RECORDED_SSE_GOLDEN.as_bytes();
    assert_eq!(run_sse_fixture_with_splits(bytes, &[bytes.len()]), expected);
    assert_eq!(run_sse_fixture_with_splits(bytes, &[1]), expected);
    assert_eq!(run_sse_fixture_with_splits(bytes, &[7]), expected);
    for seed in [42u64, 1337, 9999] {
        let splits = deterministic_split_sizes(seed, 64);
        assert_eq!(
            run_sse_fixture_with_splits(bytes, &splits),
            expected,
            "mismatch for deterministic split seed {seed}"
        );
    }
}

#[test]
fn sse_and_chunk_parser_fail_closed_on_corrupt_payloads_pr08() {
    // 1. Corrupt JSON fails closed.
    let err = parse_sse_json_chunk("{not valid json", "secret-key").unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("corrupt JSON")));

    // 2. Unrecognized JSON object fails closed instead of silently decoding empty response.
    let err = parse_sse_json_chunk("{\"unrelated\": 123}", "").unwrap_err();
    assert!(
        matches!(err, CoreError::Model(ref msg) if msg.contains("missing recognized response fields"))
    );

    // 3. Inline Gemini error envelope inside SSE fails closed with redacted message.
    let err = parse_sse_json_chunk(
        "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"backend failed for secret-key\"}}",
        "secret-key",
    )
    .unwrap_err();
    match err {
        CoreError::Model(msg) => {
            assert!(msg.contains("503"));
            assert!(msg.contains("UNAVAILABLE"));
            assert!(!msg.contains("secret-key"));
            assert!(msg.contains("[REDACTED]"));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    // 4. Unknown functionCall tool fails closed with UnknownTool (PR-03).
    let chunk = parse_sse_json_chunk(
        "{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"write_file\",\"args\":{}}}]}}]}",
        "",
    )
    .expect("valid JSON envelope");
    let mut converter = StreamChunkConverter::new();
    let err = converter.push_chunk(chunk).unwrap_err();
    assert!(matches!(err, CoreError::UnknownTool(ref name) if name == "write_file"));

    // 5. Prompt blocked by safety filter fails closed.
    let blocked = parse_sse_json_chunk(
        "{\"candidates\":[],\"promptFeedback\":{\"blockReason\":\"SAFETY\"}}",
        "",
    )
    .expect("valid blocked chunk");
    let mut converter = StreamChunkConverter::new();
    let err = converter.push_chunk(blocked).unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("SAFETY")));

    // 6. Invalid UTF-8 bytes in SSE fail closed.
    let mut parser = SseParser::new();
    let err = parser.push_bytes(b"data: \xFF\xFE\n\n").unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("invalid UTF-8")));

    // 7. Truncated multi-byte UTF-8 at EOF fails closed on finish().
    let mut parser = SseParser::new();
    assert!(parser.push_bytes(b"data: \xF0\x9F").unwrap().is_empty());
    let err = parser.finish().unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("invalid UTF-8")));

    // 8. Empty stream with zero chunks fails closed.
    let converter = StreamChunkConverter::new();
    assert!(converter.finish().is_err());
}

#[test]
fn retry_policy_backoff_and_retry_after_classification() {
    assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS));
    assert!(is_retryable_status(StatusCode::INTERNAL_SERVER_ERROR));
    assert!(is_retryable_status(StatusCode::BAD_GATEWAY));
    assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE));
    assert!(is_retryable_status(StatusCode::GATEWAY_TIMEOUT));

    assert!(!is_retryable_status(StatusCode::BAD_REQUEST));
    assert!(!is_retryable_status(StatusCode::UNAUTHORIZED));
    assert!(!is_retryable_status(StatusCode::FORBIDDEN));
    assert!(!is_retryable_status(StatusCode::NOT_FOUND));

    assert_eq!(parse_retry_after("5"), Some(Duration::from_secs(5)));
    assert_eq!(parse_retry_after(" 0 "), Some(Duration::from_secs(0)));
    assert_eq!(parse_retry_after("not-a-number"), None);

    let policy = RetryPolicy {
        max_retries: 4,
        initial_backoff: Duration::from_millis(200),
        max_backoff: Duration::from_secs(1),
        respect_retry_after: true,
    };
    assert_eq!(
        policy.delay_for_attempt(0, None),
        Duration::from_millis(200)
    );
    assert_eq!(
        policy.delay_for_attempt(1, None),
        Duration::from_millis(400)
    );
    assert_eq!(
        policy.delay_for_attempt(2, None),
        Duration::from_millis(800)
    );
    assert_eq!(policy.delay_for_attempt(3, None), Duration::from_secs(1));
    // Retry-After honored and capped at max_backoff.
    assert_eq!(
        policy.delay_for_attempt(0, Some(Duration::from_millis(750))),
        Duration::from_millis(750)
    );
    assert_eq!(
        policy.delay_for_attempt(0, Some(Duration::from_secs(30))),
        Duration::from_secs(1)
    );
}

// ---------------------------------------------------------------------------
// 4. Local Loopback Mock HTTP Server Tests (`tokio::net::TcpListener`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    request_line: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Debug, Clone)]
struct MockHttpResponse {
    status_line: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    body: String,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> CapturedHttpRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.expect("read request bytes");
        assert!(n > 0, "unexpected EOF while reading mock HTTP request");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).expect("utf8 headers");
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.expect("read request body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();

    CapturedHttpRequest {
        request_line,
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

            let mut raw_resp = format!("HTTP/1.1 {}\r\n", resp.status_line);
            for (k, v) in &resp.headers {
                raw_resp.push_str(&format!("{k}: {v}\r\n"));
            }
            raw_resp.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.body.len(),
                resp.body
            ));
            socket
                .write_all(raw_resp.as_bytes())
                .await
                .expect("write mock response");
            let _ = socket.shutdown().await;
        }
        captured
    });

    (format!("http://{addr}"), count, handle)
}

fn sample_model_request() -> ModelRequest {
    ModelRequest {
        model: ModelConfig::new("gemini-2.5-pro"),
        system_instruction: Some("Stay concise.".to_owned()),
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "Say hello.".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: ToolRegistry::tool_definitions(),
    }
}

#[tokio::test]
async fn loopback_429_and_503_retry_recovery_and_api_key_header() {
    let api_key = "AIzaTestLoopbackKey987654";
    let sse_body = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"brief thought\",\"thoughtSignature\":\"sig-t1\"}]}}]}\r\n\r\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Hello!\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":12,\"cachedContentTokenCount\":0,\"thoughtsTokenCount\":4,\"candidatesTokenCount\":2,\"totalTokenCount\":18}}\r\n\r\n"
    )
    .to_owned();

    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "429 Too Many Requests",
            headers: vec![("Content-Type", "application/json"), ("Retry-After", "0")],
            body:
                "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"quota\"}}"
                    .to_owned(),
        },
        MockHttpResponse {
            status_line: "503 Service Unavailable",
            headers: vec![("Content-Type", "application/json")],
            body:
                "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"overloaded\"}}"
                    .to_owned(),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: sse_body,
        },
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy {
            max_retries: 3,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::from_secs(1),
            respect_retry_after: true,
        });

    let stream = client
        .stream_turn(sample_model_request())
        .await
        .expect("stream_turn should recover after 429 + 503");
    let events: Vec<ModelStreamEvent> = stream
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|res| res.expect("ok event"))
        .collect();

    assert_eq!(hits.load(Ordering::SeqCst), 3);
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
                text: "brief thought".to_owned(),
                thought_signature: Some("sig-t1".to_owned()),
            },
            ModelStreamEvent::TextDelta {
                text: "Hello!".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::Usage(TokenUsage {
                prompt_tokens: 12,
                cached_tokens: 0,
                thought_tokens: 4,
                output_tokens: 2,
                total_tokens: 18,
            }),
            ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 12,
                    cached_tokens: 0,
                    thought_tokens: 4,
                    output_tokens: 2,
                    total_tokens: 18,
                }),
                finish_reason: Some("STOP".to_owned()),
            },
        ]
    );

    let captured = server_task.await.expect("join mock server");
    assert_eq!(captured.len(), 3);
    for req in &captured {
        assert_eq!(
            req.request_line,
            "POST /v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse HTTP/1.1"
        );
        assert!(!req.request_line.contains(api_key));
        assert_eq!(
            req.headers.get("x-goog-api-key").map(String::as_str),
            Some(api_key)
        );
        assert!(!req.headers.contains_key("authorization"));
        let parsed_body: Value = serde_json::from_str(&req.body).expect("valid JSON request body");
        assert_eq!(
            parsed_body["systemInstruction"]["parts"][0]["text"],
            "Stay concise."
        );
    }
}

#[tokio::test]
async fn loopback_400_fails_fast_without_retry_and_never_leaks_api_key() {
    let api_key = "AIzaSuperSecretNeverLeak999";
    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "400 Bad Request",
        headers: vec![("Content-Type", "application/json")],
        body: format!(
            "{{\"error\":{{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"bad request echoed {api_key}\"}}}}"
        ),
    }])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_delay(3));

    let err = match client.stream_turn(sample_model_request()).await {
        Ok(_) => panic!("400 Bad Request must fail immediately"),
        Err(err) => err,
    };
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "400 must fail fast on the first attempt without retrying"
    );

    match err {
        CoreError::Model(msg) => {
            assert!(msg.contains("400"));
            assert!(msg.contains("INVALID_ARGUMENT"));
            assert!(
                !msg.contains(api_key),
                "API key must be redacted from error message: {msg}"
            );
            assert!(msg.contains("[REDACTED]"));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    let captured = server_task.await.expect("join server");
    assert_eq!(captured.len(), 1);
}

#[tokio::test]
async fn loopback_vertex_ai_sends_bearer_header_and_vertex_endpoint_path() {
    let bearer_token = "ya29.vertex-secret-bearer-token";
    let sse_body = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"id\":\"v-call-1\",\"name\":\"bash\",\"args\":{\"command\":\"pwd\"}},\"thoughtSignature\":\"sig-vertex-1==\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"cachedContentTokenCount\":5,\"thoughtsTokenCount\":7,\"candidatesTokenCount\":3,\"totalTokenCount\":30}}\r\n\r\n".to_owned();

    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_body,
    }])
    .await;

    let auth = GeminiAuth::vertex_ai(
        "proj-epsilon",
        "us-central1",
        Arc::new(StaticTokenProvider::new(bearer_token)),
    );
    let client = GeminiClient::new(auth)
        .expect("build vertex client")
        .with_base_url_override(base_url)
        .with_retry_policy(RetryPolicy::no_retries());

    let stream = client
        .stream_turn(sample_model_request())
        .await
        .expect("vertex stream_turn");
    let events: Vec<ModelStreamEvent> = stream
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|r| r.expect("ok event"))
        .collect();

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let semantic_events: Vec<ModelStreamEvent> = events
        .into_iter()
        .filter(|ev| !matches!(ev, ModelStreamEvent::StreamProgress { .. }))
        .collect();
    assert_eq!(semantic_events.len(), 3);
    assert_eq!(
        semantic_events[0],
        ModelStreamEvent::ToolCall(ToolCall {
            id: "v-call-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "pwd" }),
            thought_signature: Some("sig-vertex-1==".to_owned()),
        })
    );

    let captured = server_task.await.expect("join server");
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].request_line,
        "POST /v1/projects/proj-epsilon/locations/us-central1/publishers/google/models/gemini-2.5-pro:streamGenerateContent?alt=sse HTTP/1.1"
    );
    assert_eq!(
        captured[0].headers.get("authorization").map(String::as_str),
        Some("Bearer ya29.vertex-secret-bearer-token")
    );
    assert!(!captured[0].headers.contains_key("x-goog-api-key"));
}

#[tokio::test]
async fn loopback_401_vertex_fails_fast_and_redacts_bearer_token() {
    let bearer_token = "ya29.secret-bearer-never-leak";
    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "401 Unauthorized",
        headers: vec![("Content-Type", "application/json")],
        body: format!(
            "{{\"error\":{{\"code\":401,\"status\":\"UNAUTHENTICATED\",\"message\":\"invalid token {bearer_token}\"}}}}"
        ),
    }])
    .await;

    let auth = GeminiAuth::vertex_ai(
        "proj-epsilon",
        "us-central1",
        Arc::new(StaticTokenProvider::new(bearer_token)),
    );
    let client = GeminiClient::new(auth)
        .expect("build vertex client")
        .with_base_url_override(base_url)
        .with_retry_policy(RetryPolicy::no_delay(3));

    let err = match client.stream_turn(sample_model_request()).await {
        Ok(_) => panic!("401 Unauthorized must fail immediately"),
        Err(err) => err,
    };
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    match err {
        CoreError::Model(msg) => {
            assert!(msg.contains("401"));
            assert!(msg.contains("UNAUTHENTICATED"));
            assert!(!msg.contains(bearer_token));
            assert!(msg.contains("[REDACTED]"));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }
    let _ = server_task.await;
}

#[tokio::test]
async fn loopback_429_exhausts_retries_and_returns_rate_limit_error() {
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "429 Too Many Requests",
            headers: vec![("Content-Type", "application/json"), ("Retry-After", "0")],
            body: "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"limit 1\"}}".to_owned(),
        },
        MockHttpResponse {
            status_line: "429 Too Many Requests",
            headers: vec![("Content-Type", "application/json"), ("Retry-After", "0")],
            body: "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"limit 2\"}}".to_owned(),
        },
        MockHttpResponse {
            status_line: "429 Too Many Requests",
            headers: vec![("Content-Type", "application/json"), ("Retry-After", "0")],
            body: "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"limit 3\"}}".to_owned(),
        },
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_delay(2));

    let err = match client.stream_turn(sample_model_request()).await {
        Ok(_) => panic!("exhausted 429 retries must fail"),
        Err(err) => err,
    };
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("429") && msg.contains("limit 3")
    ));
    let _ = server_task.await;
}

#[test]
fn golden_trailing_signature_only_part_and_multi_turn_roundtrip() {
    let raw = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Answer.\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"\",\"thoughtSignature\":\"sig-trailing-only==\"}]},\"finishReason\":\"STOP\"}]}\n\n"
    );
    let events = run_sse_fixture_with_splits(raw.as_bytes(), &[3]);
    assert_eq!(
        events,
        vec![
            ModelStreamEvent::TextDelta {
                text: "Answer.".to_owned(),
                thought_signature: None,
            },
            ModelStreamEvent::TextDelta {
                text: String::new(),
                thought_signature: Some("sig-trailing-only==".to_owned()),
            },
            ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        ]
    );

    // Round-trip those events back into a subsequent ModelRequest and verify verbatim preservation.
    let model_parts: Vec<ModelPart> = events
        .into_iter()
        .filter_map(|ev| match ev {
            ModelStreamEvent::TextDelta {
                text,
                thought_signature,
            } => Some(ModelPart::Text {
                text,
                thought_signature,
            }),
            ModelStreamEvent::ThoughtDelta {
                text,
                thought_signature,
            } => Some(ModelPart::Thought {
                text,
                thought_signature,
            }),
            ModelStreamEvent::ToolCall(call) => Some(ModelPart::FunctionCall(call)),
            _ => None,
        })
        .collect();

    let next_req = ModelRequest {
        model: ModelConfig::new("gemini-2.5-pro"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::Model,
            parts: model_parts,
        }],
        tools: ToolRegistry::tool_definitions(),
    };
    let wire = GenerateContentRequest::from_model_request(&next_req).expect("build next request");
    let json_val: Value = serde_json::to_value(&wire).expect("to_value");
    assert_eq!(
        json_val["contents"][0]["parts"][1],
        json!({ "text": "", "thoughtSignature": "sig-trailing-only==" })
    );
}

#[tokio::test]
async fn loopback_corrupt_midstream_sse_fails_closed() {
    let sse_body = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"partial\"}]}}]}\r\n\r\n",
        "data: {broken-json\r\n\r\n"
    )
    .to_owned();

    let (base_url, _hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_body,
    }])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    let stream = client
        .stream_turn(sample_model_request())
        .await
        .expect("stream starts");
    let results: Vec<_> = stream.collect().await;
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].as_ref().expect("first delta"),
        &ModelStreamEvent::TextDelta {
            text: "partial".to_owned(),
            thought_signature: None,
        }
    );
    assert!(matches!(
        results[1],
        Err(CoreError::Model(ref msg)) if msg.contains("corrupt JSON")
    ));

    let _ = server_task.await;
}

#[tokio::test]
async fn loopback_truncated_eof_without_finish_reason_fails_closed() {
    // Clean HTTP/SSE EOF after a partial text delta with NO finishReason MUST return Err,
    // NEVER Ok(ModelStreamEvent::Done { finish_reason: None }) (PR-07, PR-08, S0.2).
    let sse_body = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"half-finished\"}]}}]}\r\n\r\n"
        .to_owned();

    let (base_url, _hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_body,
    }])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    let stream = client
        .stream_turn(sample_model_request())
        .await
        .expect("stream starts");
    let results: Vec<_> = stream.collect().await;
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].as_ref().expect("partial text delta"),
        &ModelStreamEvent::TextDelta {
            text: "half-finished".to_owned(),
            thought_signature: None,
        }
    );
    assert!(
        matches!(
            results[1],
            Err(CoreError::Model(ref msg)) if msg.contains("finishReason")
        ),
        "expected truncated-EOF fail-closed error, got {:?}",
        results[1]
    );
    assert!(
        !results
            .iter()
            .any(|item| matches!(item, Ok(ModelStreamEvent::Done { .. }))),
        "truncated stream must NEVER yield Ok(ModelStreamEvent::Done)"
    );

    // Even an explicit `[DONE]` sentinel without a prior `finishReason` must fail closed.
    let sse_done_without_reason = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"partial\"}]}}]}\r\n\r\n",
        "data: [DONE]\r\n\r\n"
    )
    .to_owned();
    let (base_url2, _hits2, server_task2) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_done_without_reason,
    }])
    .await;
    let client2 = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url2))
        .expect("build client2")
        .with_retry_policy(RetryPolicy::no_retries());
    let results2: Vec<_> = client2
        .stream_turn(sample_model_request())
        .await
        .expect("stream2 starts")
        .collect()
        .await;
    assert!(matches!(
        results2.last(),
        Some(Err(CoreError::Model(msg))) if msg.contains("finishReason")
    ));

    let _ = server_task.await;
    let _ = server_task2.await;
}

#[cfg(unix)]
#[tokio::test]
async fn gcloud_adc_token_provider_kills_hung_command_on_timeout_and_drop() {
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Poll;
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn create_exclusive() -> Self {
            let temp_root = std::env::temp_dir();
            let pid = std::process::id();
            for _ in 0..64 {
                let candidate = temp_root.join(format!(
                    "epsilon-gcloud-test-{pid}-{}",
                    COUNTER.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                    Ok(()) => return Self(candidate),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!(
                        "failed to exclusively create temp test dir {}: {err}",
                        candidate.display()
                    ),
                }
            }
            panic!(
                "exhausted exclusive temp test dir attempts under {}",
                temp_root.display()
            );
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);
    impl<T> AbortOnDrop<T> {
        fn new(handle: tokio::task::JoinHandle<T>) -> Self {
            Self(Some(handle))
        }

        async fn abort_and_wait(mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum ChildStatus {
        /// Verified gone via `kill -0`, dead zombie (`Z`), or proven owned by another parent.
        Terminated,
        /// Confirmed live child owned by this test process (`kill -0` ok, `ppid == self`, not `Z`).
        AliveOurs,
        /// `kill -0` succeeded, but `ps` failed or returned unparseable output: fail closed and
        /// never send fallback signals to an uncertain identity.
        Uncertain(String),
    }

    async fn wait_for_pid_file(path: &Path) -> u32 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match std::fs::read_to_string(path) {
                Ok(raw) => {
                    let trimmed = raw.trim();
                    let pid = trimmed.parse::<u32>().unwrap_or_else(|err| {
                        panic!("invalid child pid '{trimmed}' in {}: {err}", path.display())
                    });
                    assert!(
                        pid > 1,
                        "expected child pid > 1 in {}, got {pid}",
                        path.display()
                    );
                    return pid;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    panic!("failed to read child pid file {}: {err}", path.display());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for child pid file {}", path.display());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn pid_exists(pid: u32) -> bool {
        tokio::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .expect("run kill -0 to probe child process")
            .success()
    }

    async fn inspect_child(pid: u32) -> ChildStatus {
        assert!(pid > 1, "refusing to inspect unsafe pid {pid}");
        if !pid_exists(pid).await {
            return ChildStatus::Terminated;
        }
        let output = match tokio::process::Command::new("ps")
            .args(["-o", "ppid=,stat=", "-p", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .output()
            .await
        {
            Ok(output) => output,
            Err(err) => return ChildStatus::Uncertain(format!("failed to run ps: {err}")),
        };
        if !output.status.success() {
            return if !pid_exists(pid).await {
                ChildStatus::Terminated
            } else {
                ChildStatus::Uncertain(format!("ps exited with {}", output.status))
            };
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let Some(line) = stdout
            .lines()
            .next()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        else {
            return if !pid_exists(pid).await {
                ChildStatus::Terminated
            } else {
                ChildStatus::Uncertain(
                    "ps returned empty stdout while kill -0 succeeded".to_owned(),
                )
            };
        };
        let mut fields = line.split_whitespace();
        let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            return ChildStatus::Uncertain(format!("malformed ps ppid in '{line}'"));
        };
        let Some(stat) = fields.next() else {
            return ChildStatus::Uncertain(format!("missing ps stat in '{line}'"));
        };
        if ppid != std::process::id() || stat.starts_with('Z') {
            return ChildStatus::Terminated;
        }
        ChildStatus::AliveOurs
    }

    async fn assert_pid_terminated(pid: u32) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut last_status;
        loop {
            last_status = inspect_child(pid).await;
            if last_status == ChildStatus::Terminated {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        match last_status {
            ChildStatus::Terminated => {}
            ChildStatus::AliveOurs => {
                let _ = tokio::process::Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .stderr(std::process::Stdio::null())
                    .status()
                    .await;
                panic!("hung child pid {pid} survived kill_on_drop/timeout");
            }
            ChildStatus::Uncertain(reason) => {
                panic!(
                    "could not verify termination of child pid {pid} (no fallback signal sent): {reason}"
                );
            }
        }
    }

    let temp_dir = TempDirGuard::create_exclusive();
    let base_dir = temp_dir.path();

    let shell_script = r#"printf '%s\n' "$$" > "$1" && mv "$1" "$2" && exec sleep 60"#;

    // 1. Timeout path: hung command must time out and be killed via kill_on_drop(true).
    // Pin and poll once to spawn `/bin/sh` without dropping the future, then observe the live
    // child PID before driving the exact same future to its real 200ms timeout.
    let timeout_pid_tmp = base_dir.join("timeout.pid.tmp");
    let timeout_pid_file = base_dir.join("timeout.pid");
    let timeout_provider = GcloudAdcTokenProvider::with_command(
        "/bin/sh",
        [
            "-c",
            shell_script,
            "epsilon-adc-test",
            timeout_pid_tmp
                .to_str()
                .expect("utf-8 temp timeout pid path"),
            timeout_pid_file.to_str().expect("utf-8 timeout pid path"),
        ],
    )
    .with_timeout(Duration::from_millis(200));

    let mut timeout_fut = Box::pin(timeout_provider.access_token());
    assert!(
        matches!(futures::poll!(timeout_fut.as_mut()), Poll::Pending),
        "timeout_provider.access_token() should be pending immediately after spawning hung child"
    );
    let timeout_pid = wait_for_pid_file(&timeout_pid_file).await;
    assert_eq!(
        inspect_child(timeout_pid).await,
        ChildStatus::AliveOurs,
        "expected live child pid {timeout_pid} before awaiting timeout"
    );
    let err = timeout_fut
        .await
        .expect_err("hung gcloud command must fail with timeout");
    assert!(
        matches!(err, CoreError::Model(ref msg) if msg.contains("timed out")),
        "expected timeout error, got {err:?}"
    );
    assert_pid_terminated(timeout_pid).await;

    // 2. Drop/cancellation path: dropping the in-flight future must kill the child immediately.
    let drop_pid_tmp = base_dir.join("drop.pid.tmp");
    let drop_pid_file = base_dir.join("drop.pid");
    let drop_provider = GcloudAdcTokenProvider::with_command(
        "/bin/sh",
        [
            "-c",
            shell_script,
            "epsilon-adc-test",
            drop_pid_tmp.to_str().expect("utf-8 temp drop pid path"),
            drop_pid_file.to_str().expect("utf-8 drop pid path"),
        ],
    )
    .with_timeout(Duration::from_secs(30));

    let drop_task = AbortOnDrop::new(tokio::spawn(
        async move { drop_provider.access_token().await },
    ));
    let drop_pid = wait_for_pid_file(&drop_pid_file).await;
    assert_eq!(
        inspect_child(drop_pid).await,
        ChildStatus::AliveOurs,
        "expected live child pid {drop_pid} before aborting task"
    );
    drop_task.abort_and_wait().await;
    assert_pid_terminated(drop_pid).await;
}

// ---------------------------------------------------------------------------
// 5. FunctionCall ID Uniqueness, Wire Omission, and Security Hardening Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn loopback_multi_turn_omitted_function_call_ids_are_distinct_and_omitted_on_wire_pr07() {
    let turn1_sse = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"bash\",\"args\":{\"command\":\"echo one\"}},\"thoughtSignature\":\"sig-turn-1==\"}]},\"finishReason\":\"STOP\"}]}\r\n\r\n".to_owned();
    let turn2_sse = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"name\":\"view_image\",\"args\":{\"path\":\"out.png\"}},\"thoughtSignature\":\"sig-turn-2==\"}]},\"finishReason\":\"STOP\"}]}\r\n\r\n".to_owned();
    let turn3_sse = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"All done.\"}]},\"finishReason\":\"STOP\"}]}\r\n\r\n".to_owned();

    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: turn1_sse,
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: turn2_sse,
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: turn3_sse,
        },
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    // Turn 1: initial user prompt, Gemini omits functionCall.id.
    let mut contents = vec![ModelMessage {
        role: ModelMessageRole::User,
        parts: vec![ModelPart::Text {
            text: "Run step 1 and step 2.".to_owned(),
            thought_signature: None,
        }],
    }];
    let turn1_events: Vec<ModelStreamEvent> = client
        .stream_turn(ModelRequest {
            model: ModelConfig::new("gemini-2.5-pro"),
            system_instruction: None,
            contents: contents.clone(),
            tools: ToolRegistry::tool_definitions(),
        })
        .await
        .expect("turn 1 stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|res| res.expect("turn 1 event"))
        .collect();

    let turn1_call = match &turn1_events[0] {
        ModelStreamEvent::ToolCall(call) => call.clone(),
        other => panic!("expected ToolCall in turn 1, got {other:?}"),
    };
    assert_eq!(turn1_call.id, format!("{SYNTHETIC_CALL_ID_PREFIX}0"));
    assert_eq!(turn1_call.tool, CoreTool::Bash);

    // Append Turn 1 functionCall + functionResponse and execute Turn 2.
    contents.push(ModelMessage {
        role: ModelMessageRole::Model,
        parts: vec![ModelPart::FunctionCall(turn1_call.clone())],
    });
    contents.push(ModelMessage {
        role: ModelMessageRole::Tool,
        parts: vec![ModelPart::FunctionResponse(ToolResult {
            call_id: turn1_call.id.clone(),
            tool: CoreTool::Bash,
            output: "one\n".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: Some(0),
            spilled_log_path: None,
            task_id: None,
            image: None,
        })],
    });

    let turn2_events: Vec<ModelStreamEvent> = client
        .stream_turn(ModelRequest {
            model: ModelConfig::new("gemini-2.5-pro"),
            system_instruction: None,
            contents: contents.clone(),
            tools: ToolRegistry::tool_definitions(),
        })
        .await
        .expect("turn 2 stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|res| res.expect("turn 2 event"))
        .collect();

    let turn2_call = match &turn2_events[0] {
        ModelStreamEvent::ToolCall(call) => call.clone(),
        other => panic!("expected ToolCall in turn 2, got {other:?}"),
    };
    assert_eq!(turn2_call.id, format!("{SYNTHETIC_CALL_ID_PREFIX}1"));
    assert_ne!(
        turn1_call.id, turn2_call.id,
        "multi-turn synthetic functionCall IDs must never collide"
    );

    // Append Turn 2 functionCall + functionResponse and execute Turn 3.
    contents.push(ModelMessage {
        role: ModelMessageRole::Model,
        parts: vec![ModelPart::FunctionCall(turn2_call.clone())],
    });
    contents.push(ModelMessage {
        role: ModelMessageRole::Tool,
        parts: vec![ModelPart::FunctionResponse(ToolResult {
            call_id: turn2_call.id.clone(),
            tool: CoreTool::ViewImage,
            output: "loaded".to_owned(),
            is_error: false,
            skipped: false,
            exit_code: None,
            spilled_log_path: None,
            task_id: None,
            image: None,
        })],
    });

    let turn3_events: Vec<ModelStreamEvent> = client
        .stream_turn(ModelRequest {
            model: ModelConfig::new("gemini-2.5-pro"),
            system_instruction: None,
            contents,
            tools: ToolRegistry::tool_definitions(),
        })
        .await
        .expect("turn 3 stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|res| res.expect("turn 3 event"))
        .collect();
    assert_eq!(
        turn3_events[0],
        ModelStreamEvent::TextDelta {
            text: "All done.".to_owned(),
            thought_signature: None,
        }
    );

    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let captured = server_task.await.expect("join mock server");
    assert_eq!(captured.len(), 3);

    // Verify Turn 2 and Turn 3 wire JSON NEVER emit a fabricated "id" field.
    let turn2_wire: Value = serde_json::from_str(&captured[1].body).expect("turn 2 wire json");
    assert!(
        turn2_wire["contents"][1]["parts"][0]["functionCall"]
            .get("id")
            .is_none(),
        "Turn 2 must omit synthetic functionCall.id on wire: {turn2_wire}"
    );
    assert!(
        turn2_wire["contents"][2]["parts"][0]["functionResponse"]
            .get("id")
            .is_none(),
        "Turn 2 must omit synthetic functionResponse.id on wire: {turn2_wire}"
    );
    assert_eq!(
        turn2_wire["contents"][1]["parts"][0]["thoughtSignature"],
        json!("sig-turn-1==")
    );

    let turn3_wire: Value = serde_json::from_str(&captured[2].body).expect("turn 3 wire json");
    for idx in [1usize, 3usize] {
        assert!(
            turn3_wire["contents"][idx]["parts"][0]["functionCall"]
                .get("id")
                .is_none(),
            "Turn 3 must omit synthetic functionCall.id at contents[{idx}]: {turn3_wire}"
        );
    }
    for idx in [2usize, 4usize] {
        assert!(
            turn3_wire["contents"][idx]["parts"][0]["functionResponse"]
                .get("id")
                .is_none(),
            "Turn 3 must omit synthetic functionResponse.id at contents[{idx}]: {turn3_wire}"
        );
    }
}

#[test]
fn same_turn_mixed_explicit_and_omitted_function_call_ids_never_collide_and_roundtrip_pr07() {
    // Case A: explicit "__epsilon_synth_call_0" followed by omitted ID in same turn.
    let chunk_a = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"__epsilon_synth_call_0","name":"bash","args":{"command":"a"}}},{"functionCall":{"name":"view_image","args":{"path":"b.png"}}}]}}]}"#,
        "",
    )
    .expect("parse chunk_a");
    let mut converter_a = StreamChunkConverter::new();
    let events_a = converter_a.push_chunk(chunk_a).expect("convert chunk_a");
    let calls_a: Vec<ToolCall> = events_a
        .into_iter()
        .map(|ev| match ev {
            ModelStreamEvent::ToolCall(call) => call,
            other => panic!("expected ToolCall, got {other:?}"),
        })
        .collect();
    assert_eq!(calls_a.len(), 2);
    assert_ne!(calls_a[0].id, calls_a[1].id);
    assert_eq!(calls_a[1].id, format!("{SYNTHETIC_CALL_ID_PREFIX}0"));

    let replay_a = GenerateContentRequest::from_model_request(&ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    ModelPart::FunctionCall(calls_a[0].clone()),
                    ModelPart::FunctionCall(calls_a[1].clone()),
                ],
            },
            ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: calls_a[0].id.clone(),
                        tool: CoreTool::Bash,
                        output: "ok-a".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: Some(0),
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: calls_a[1].id.clone(),
                        tool: CoreTool::ViewImage,
                        output: "ok-b".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    })
    .expect("serialize replay_a");
    let wire_a = serde_json::to_value(&replay_a).expect("value replay_a");
    assert_eq!(
        wire_a["contents"][0]["parts"][0]["functionCall"]["id"],
        "__epsilon_synth_call_0"
    );
    assert!(
        wire_a["contents"][0]["parts"][1]["functionCall"]
            .get("id")
            .is_none(),
        "omitted call must stay ID-less on wire: {wire_a}"
    );
    assert_eq!(
        wire_a["contents"][1]["parts"][0]["functionResponse"]["id"],
        "__epsilon_synth_call_0"
    );
    assert!(
        wire_a["contents"][1]["parts"][1]["functionResponse"]
            .get("id")
            .is_none(),
        "omitted response must stay ID-less on wire: {wire_a}"
    );

    // Case B: omitted ID followed by explicit "__epsilon_synth_call_0" in the same chunk.
    let chunk_b = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"bash","args":{"command":"a"}}},{"functionCall":{"id":"__epsilon_synth_call_0","name":"view_image","args":{"path":"b.png"}}}]}}]}"#,
        "",
    )
    .expect("parse chunk_b");
    let mut converter_b = StreamChunkConverter::new();
    let events_b = converter_b.push_chunk(chunk_b).expect("convert chunk_b");
    let calls_b: Vec<ToolCall> = events_b
        .into_iter()
        .map(|ev| match ev {
            ModelStreamEvent::ToolCall(call) => call,
            other => panic!("expected ToolCall, got {other:?}"),
        })
        .collect();
    assert_eq!(calls_b.len(), 2);
    assert_ne!(calls_b[0].id, calls_b[1].id);
    assert_eq!(calls_b[0].id, format!("{SYNTHETIC_CALL_ID_PREFIX}0"));

    let replay_b = GenerateContentRequest::from_model_request(&ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    ModelPart::FunctionCall(calls_b[0].clone()),
                    ModelPart::FunctionCall(calls_b[1].clone()),
                ],
            },
            ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: calls_b[0].id.clone(),
                        tool: CoreTool::Bash,
                        output: "ok-a".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: Some(0),
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: calls_b[1].id.clone(),
                        tool: CoreTool::ViewImage,
                        output: "ok-b".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    })
    .expect("serialize replay_b");
    let wire_b = serde_json::to_value(&replay_b).expect("value replay_b");
    assert!(
        wire_b["contents"][0]["parts"][0]["functionCall"]
            .get("id")
            .is_none(),
        "omitted call must stay ID-less on wire: {wire_b}"
    );
    assert_eq!(
        wire_b["contents"][0]["parts"][1]["functionCall"]["id"],
        "__epsilon_synth_call_0"
    );
    assert!(
        wire_b["contents"][1]["parts"][0]["functionResponse"]
            .get("id")
            .is_none(),
        "omitted response must stay ID-less on wire: {wire_b}"
    );
    assert_eq!(
        wire_b["contents"][1]["parts"][1]["functionResponse"]["id"],
        "__epsilon_synth_call_0"
    );

    // Case C: mixed explicit Gemini ID + omitted ID round-trip on the wire.
    let chunk_c = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"fc-gemini-42","name":"bash","args":{"command":"ls"}},"thoughtSignature":"sig-explicit=="},{"functionCall":{"name":"view_image","args":{"path":"ui.png"}}}]}}]}"#,
        "",
    )
    .expect("parse chunk_c");
    let mut converter_c = StreamChunkConverter::new();
    let events_c = converter_c.push_chunk(chunk_c).expect("convert chunk_c");
    let calls_c: Vec<ToolCall> = events_c
        .into_iter()
        .map(|ev| match ev {
            ModelStreamEvent::ToolCall(call) => call,
            other => panic!("expected ToolCall, got {other:?}"),
        })
        .collect();
    assert_eq!(calls_c[0].id, "fc-gemini-42");
    assert_eq!(calls_c[1].id, format!("{SYNTHETIC_CALL_ID_PREFIX}0"));

    // Serialize back into a follow-up request: explicit ID round-trips verbatim; synthetic is omitted.
    let followup_req = ModelRequest {
        model: ModelConfig::new("gemini-2.5-pro"),
        system_instruction: None,
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: calls_c
                    .iter()
                    .cloned()
                    .map(ModelPart::FunctionCall)
                    .collect(),
            },
            ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: calls_c[0].id.clone(),
                        tool: CoreTool::Bash,
                        output: "ok".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: Some(0),
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                    ModelPart::FunctionResponse(ToolResult {
                        call_id: calls_c[1].id.clone(),
                        tool: CoreTool::ViewImage,
                        output: "ok".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: None,
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    }),
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = GenerateContentRequest::from_model_request(&followup_req).expect("serialize wire");
    let wire_json: Value = serde_json::to_value(&wire).expect("to_value");
    assert_eq!(
        wire_json["contents"][0]["parts"][0]["functionCall"]["id"],
        json!("fc-gemini-42")
    );
    assert!(
        wire_json["contents"][0]["parts"][1]["functionCall"]
            .get("id")
            .is_none(),
        "synthetic functionCall.id must be omitted on wire"
    );
    assert_eq!(
        wire_json["contents"][1]["parts"][0]["functionResponse"]["id"],
        json!("fc-gemini-42")
    );
    assert!(
        wire_json["contents"][1]["parts"][1]["functionResponse"]
            .get("id")
            .is_none(),
        "synthetic functionResponse.id must be omitted on wire"
    );

    // Seeding a subsequent converter with collect_request_call_ids skips already-used synthetic IDs.
    let used = collect_request_call_ids(&followup_req);
    assert!(used.contains("fc-gemini-42"));
    assert!(used.contains(&format!("{SYNTHETIC_CALL_ID_PREFIX}0")));
    let mut next_converter = StreamChunkConverter::with_used_call_ids(used);
    let next_chunk = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"bash","args":{"command":"pwd"}}}]}}]}"#,
        "",
    )
    .expect("parse next_chunk");
    let next_events = next_converter
        .push_chunk(next_chunk)
        .expect("convert next_chunk");
    assert_eq!(
        next_events,
        vec![ModelStreamEvent::ToolCall(ToolCall {
            id: format!("{SYNTHETIC_CALL_ID_PREFIX}1"),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "pwd" }),
            thought_signature: None,
        })]
    );
}

#[tokio::test]
async fn loopback_3xx_redirect_is_not_followed_and_fails_closed() {
    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "302 Found",
        headers: vec![("Location", "http://127.0.0.1:1/steal-headers")],
        body: "redirecting".to_owned(),
    }])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("secret-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    let err = match client.stream_turn(sample_model_request()).await {
        Ok(_) => panic!("302 redirect must fail closed without following"),
        Err(err) => err,
    };
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("302")));
    let _ = server_task.await;
}

#[test]
fn validate_base_url_redacts_trimmed_api_key() {
    let auth = GeminiAuth::api_key_with_base_url("  secret-key-trim  ", "secret-key-trim://bad");
    let err = auth
        .stream_endpoint_url("gemini-2.5-pro", None)
        .unwrap_err();
    match err {
        CoreError::Model(msg) => {
            assert!(
                !msg.contains("secret-key-trim"),
                "trimmed API key must be redacted from base_url errors: {msg}"
            );
            assert!(msg.contains("[REDACTED]"));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 6. Native gcloud ADC `authorized_user` OAuth2 & Workspace Discovery ([D38])
// ---------------------------------------------------------------------------

struct TempTestDir {
    path: std::path::PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "epsilon-gemini-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sample_adc_credentials(quota_project: Option<&str>) -> AdcAuthorizedUserCredentials {
    AdcAuthorizedUserCredentials {
        client_id: "764086051850-testclient.apps.googleusercontent.com".to_owned(),
        client_secret: "d-SUPER_SECRET_CLIENT_SECRET_XYZ".to_owned(),
        refresh_token: "1//0gSUPER_SECRET_REFRESH_TOKEN_ABC".to_owned(),
        quota_project_id: quota_project.map(ToOwned::to_owned),
        universe_domain: Some("googleapis.com".to_owned()),
    }
}

fn sample_neon_request() -> ModelRequest {
    ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: Some("Stay concise.".to_owned()),
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "Ping Vertex AI.".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: ToolRegistry::tool_definitions(),
    }
}

#[tokio::test]
async fn loopback_adc_oauth2_exchange_caches_and_refreshes_when_expired() {
    // Part A: Token with expires_in=3600 is cached across 2 calls (endpoint hit ONCE).
    let (token_base, token_hits, token_server) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "application/json")],
        body: r#"{"access_token":"ya29.cached-token-1","expires_in":3600,"token_type":"Bearer"}"#
            .to_owned(),
    }])
    .await;

    let creds = sample_adc_credentials(Some("proj-cache"));
    let provider = AdcAuthorizedUserTokenProvider::with_token_url(
        creds.clone(),
        format!("{token_base}/token"),
    )
    .expect("build adc provider");

    let tok1 = provider.access_token().await.expect("first token");
    let tok2 = provider.access_token().await.expect("second cached token");
    assert_eq!(tok1, "ya29.cached-token-1");
    assert_eq!(tok2, "ya29.cached-token-1");
    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        1,
        "OAuth2 token endpoint must be called once while token is cached"
    );

    let captured = token_server.await.expect("join token server");
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].request_line, "POST /token HTTP/1.1");
    assert_eq!(
        captured[0].headers.get("content-type").map(String::as_str),
        Some("application/x-www-form-urlencoded")
    );
    let form_pairs: BTreeMap<String, String> =
        url::form_urlencoded::parse(captured[0].body.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        form_pairs.get("client_id").map(String::as_str),
        Some(creds.client_id.as_str())
    );
    assert_eq!(
        form_pairs.get("client_secret").map(String::as_str),
        Some(creds.client_secret.as_str())
    );
    assert_eq!(
        form_pairs.get("refresh_token").map(String::as_str),
        Some(creds.refresh_token.as_str())
    );
    assert_eq!(
        form_pairs.get("grant_type").map(String::as_str),
        Some("refresh_token")
    );

    // Part B: Token within 60-second refresh margin (expires_in=30) refreshes automatically.
    let (refresh_base, refresh_hits, refresh_server) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: r#"{"access_token":"ya29.short-lived","expires_in":30,"token_type":"Bearer"}"#
                .to_owned(),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body:
                r#"{"access_token":"ya29.fresh-refreshed","expires_in":3600,"token_type":"Bearer"}"#
                    .to_owned(),
        },
    ])
    .await;

    let refresh_provider =
        AdcAuthorizedUserTokenProvider::with_token_url(creds, format!("{refresh_base}/token"))
            .expect("build refresh provider");

    let first = refresh_provider
        .access_token()
        .await
        .expect("initial token");
    let second = refresh_provider
        .access_token()
        .await
        .expect("refreshed token");
    let third = refresh_provider
        .access_token()
        .await
        .expect("cached refreshed token");
    assert_eq!(first, "ya29.short-lived");
    assert_eq!(second, "ya29.fresh-refreshed");
    assert_eq!(third, "ya29.fresh-refreshed");
    assert_eq!(
        refresh_hits.load(Ordering::SeqCst),
        2,
        "provider must refresh when within 60s of expiry and cache the refreshed token"
    );
    let _ = refresh_server.await;
}

#[tokio::test]
async fn loopback_vertex_adc_global_neon_sends_bearer_and_quota_project_header() {
    let bearer = "ya29.vertex-adc-neon-token";
    let sse_body = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Vertex ADC OK\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":10,\"cachedContentTokenCount\":0,\"thoughtsTokenCount\":2,\"candidatesTokenCount\":3,\"totalTokenCount\":15}}\r\n\r\n".to_owned();

    let (token_base, token_hits, token_server) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "application/json")],
        body: format!(r#"{{"access_token":"{bearer}","expires_in":3600,"token_type":"Bearer"}}"#),
    }])
    .await;

    let (vertex_base, vertex_hits, vertex_server) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: sse_body.clone(),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: sse_body,
        },
    ])
    .await;

    let provider = Arc::new(
        AdcAuthorizedUserTokenProvider::with_token_url(
            sample_adc_credentials(Some("proj-epsilon-adc")),
            format!("{token_base}/token"),
        )
        .expect("build adc provider"),
    );
    let auth = GeminiAuth::vertex_ai("proj-epsilon-adc", DEFAULT_VERTEX_LOCATION, provider)
        .with_quota_project("proj-epsilon-adc");
    let client = GeminiClient::new(auth)
        .expect("build vertex adc client")
        .with_base_url_override(vertex_base)
        .with_retry_policy(RetryPolicy::no_retries());

    for _ in 0..2 {
        let events: Vec<ModelStreamEvent> = client
            .stream_turn(sample_neon_request())
            .await
            .expect("vertex adc stream_turn")
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| r.expect("ok event"))
            .collect();
        assert!(matches!(
            &events[0],
            ModelStreamEvent::TextDelta { text, .. } if text == "Vertex ADC OK"
        ));
    }

    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        1,
        "ADC token must be exchanged once and reused across two Vertex AI requests"
    );
    assert_eq!(vertex_hits.load(Ordering::SeqCst), 2);

    let captured_vertex = vertex_server.await.expect("join vertex server");
    assert_eq!(captured_vertex.len(), 2);
    for req in &captured_vertex {
        assert_eq!(
            req.request_line,
            "POST /v1/projects/proj-epsilon-adc/locations/global/publishers/google/models/gemini-4-neon:streamGenerateContent?alt=sse HTTP/1.1"
        );
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer ya29.vertex-adc-neon-token")
        );
        assert_eq!(
            req.headers.get(QUOTA_PROJECT_HEADER).map(String::as_str),
            Some("proj-epsilon-adc")
        );
        assert!(!req.headers.contains_key("x-goog-api-key"));
    }
    let _ = token_server.await;
}

#[tokio::test]
async fn adc_secrets_are_redacted_in_debug_and_error_paths() {
    let creds = sample_adc_credentials(Some("proj-redact"));
    let client_secret = creds.client_secret.clone();
    let refresh_token = creds.refresh_token.clone();
    let echoed_access = "ya29.leaked-access-secret-999";

    // 1. OAuth2 HTTP error redacts client_secret, refresh_token, and access_token.
    let (token_base, token_hits, token_server) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "400 Bad Request",
            headers: vec![("Content-Type", "application/json")],
            body: format!(
                r#"{{"error":"invalid_grant","error_description":"rejected secret={client_secret} refresh={refresh_token} tok={echoed_access}","access_token":"{echoed_access}"}}"#
            ),
        },
        MockHttpResponse {
            status_line: "302 Found",
            headers: vec![("Location", "http://127.0.0.1:1/steal")],
            body: "redirect".to_owned(),
        },
    ])
    .await;

    let provider = AdcAuthorizedUserTokenProvider::with_token_url(
        creds.clone(),
        format!("{token_base}/token"),
    )
    .expect("build adc provider");
    let auth = GeminiAuth::vertex_ai(
        "proj-redact",
        DEFAULT_VERTEX_LOCATION,
        Arc::new(provider.clone()),
    )
    .with_quota_project("proj-redact");

    // Debug representations must NEVER print client_secret or refresh_token.
    for dbg in [
        format!("{creds:?}"),
        format!("{provider:?}"),
        format!("{auth:?}"),
    ] {
        assert!(
            !dbg.contains(&client_secret),
            "Debug leaked client_secret: {dbg}"
        );
        assert!(
            !dbg.contains(&refresh_token),
            "Debug leaked refresh_token: {dbg}"
        );
        assert!(
            dbg.contains("[REDACTED]"),
            "Debug should show [REDACTED]: {dbg}"
        );
    }

    let err = provider.access_token().await.unwrap_err();
    match err {
        CoreError::Model(msg) => {
            assert!(msg.contains("400"), "expected HTTP 400 in error: {msg}");
            assert!(
                !msg.contains(&client_secret),
                "error leaked client_secret: {msg}"
            );
            assert!(
                !msg.contains(&refresh_token),
                "error leaked refresh_token: {msg}"
            );
            assert!(
                !msg.contains(echoed_access),
                "error leaked access_token: {msg}"
            );
            assert!(
                msg.contains("[REDACTED]"),
                "expected [REDACTED] in error: {msg}"
            );
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    // 2. OAuth2 3xx redirect must NOT be followed and must fail closed.
    let redir_err = provider.access_token().await.unwrap_err();
    assert!(matches!(redir_err, CoreError::Model(ref msg) if msg.contains("302")));
    assert_eq!(token_hits.load(Ordering::SeqCst), 2);
    let _ = token_server.await;

    // 3. Vertex AI HTTP error redacts exchanged access_token.
    let (ok_token_base, _ok_hits, ok_token_server) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "application/json")],
        body: format!(
            r#"{{"access_token":"{echoed_access}","expires_in":3600,"token_type":"Bearer"}}"#
        ),
    }])
    .await;
    let (err_vertex_base, _ev_hits, err_vertex_server) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "403 Forbidden",
        headers: vec![("Content-Type", "application/json")],
        body: format!(
            r#"{{"error":{{"code":403,"status":"PERMISSION_DENIED","message":"denied for {echoed_access}"}}}}"#
        ),
    }])
    .await;

    let ok_provider = Arc::new(
        AdcAuthorizedUserTokenProvider::with_token_url(creds, format!("{ok_token_base}/token"))
            .expect("build ok provider"),
    );
    let client = GeminiClient::new(
        GeminiAuth::vertex_ai("proj-redact", DEFAULT_VERTEX_LOCATION, ok_provider)
            .with_quota_project("proj-redact"),
    )
    .expect("build client")
    .with_base_url_override(err_vertex_base)
    .with_retry_policy(RetryPolicy::no_retries());

    let vertex_err = match client.stream_turn(sample_neon_request()).await {
        Ok(_) => panic!("403 must fail closed"),
        Err(err) => err,
    };
    match vertex_err {
        CoreError::Model(msg) => {
            assert!(msg.contains("403"));
            assert!(
                !msg.contains(echoed_access),
                "Vertex error leaked access_token: {msg}"
            );
            assert!(msg.contains("[REDACTED]"));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }
    let _ = ok_token_server.await;
    let _ = err_vertex_server.await;
}

#[test]
fn gcloud_workspace_autodiscovery_zero_env_and_explicit_overrides() {
    let gcloud_dir = TempTestDir::new("gcloud-autodiscovery");
    let configs_dir = gcloud_dir.path().join("configurations");
    std::fs::create_dir_all(&configs_dir).expect("mkdir configurations");

    // Write config_default with `[core] project = gcloud-default-proj`.
    std::fs::write(
        configs_dir.join("config_default"),
        "# gcloud default config\n[core]\naccount = dev@example.com\nproject = gcloud-default-proj\n\n[compute]\nregion = us-east1\n",
    )
    .expect("write config_default");

    // 1. config_default WITHOUT ADC file and WITHOUT GOOGLE_CLOUD_PROJECT must fail closed.
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let err = GeminiAuth::from_env_with_paths(
        |k| empty.get(k).map(|v| (*v).to_owned()),
        Some(gcloud_dir.path()),
    )
    .unwrap_err();
    assert!(
        matches!(err, CoreError::Model(ref msg) if msg.contains("not configured")),
        "gcloud config without ADC file must not pretend auth is configured: {err:?}"
    );

    // 2. Write ADC authorized_user WITHOUT quota_project_id -> discovers project from config_default
    //    and defaults location to `global` with ZERO env vars set!
    std::fs::write(
        gcloud_dir
            .path()
            .join("application_default_credentials.json"),
        r#"{
            "type": "authorized_user",
            "client_id": "test-client-id",
            "client_secret": "test-client-secret",
            "refresh_token": "1//test-refresh-token"
        }"#,
    )
    .expect("write adc without quota_project");

    let auth_zero_env = GeminiAuth::from_env_with_paths(
        |k| empty.get(k).map(|v| (*v).to_owned()),
        Some(gcloud_dir.path()),
    )
    .expect("zero-env gcloud workspace discovery should succeed");
    assert!(matches!(
        auth_zero_env,
        GeminiAuth::VertexAi {
            ref project,
            ref location,
            ref quota_project,
            ..
        } if project == "gcloud-default-proj"
            && location == "global"
            && quota_project.as_deref() == Some("gcloud-default-proj")
    ));
    let url = auth_zero_env
        .stream_endpoint_url("gemini-4-neon", None)
        .expect("build global neon URL");
    assert_eq!(
        url.as_str(),
        "https://aiplatform.googleapis.com/v1/projects/gcloud-default-proj/locations/global/publishers/google/models/gemini-4-neon:streamGenerateContent?alt=sse"
    );

    // 3. active_config selects a non-default configuration profile (`config_work`).
    std::fs::write(gcloud_dir.path().join("active_config"), "work\n").expect("write active_config");
    std::fs::write(
        configs_dir.join("config_work"),
        "[core]\nproject = gcloud-work-proj\n",
    )
    .expect("write config_work");

    let mut cloudsdk_env = BTreeMap::new();
    cloudsdk_env.insert(
        ENV_CLOUDSDK_CONFIG,
        gcloud_dir.path().to_string_lossy().into_owned(),
    );
    let auth_work =
        GeminiAuth::from_env_lookup(|k| cloudsdk_env.get(k).cloned()).expect("CLOUDSDK_CONFIG");
    assert!(matches!(
        auth_work,
        GeminiAuth::VertexAi {
            ref project,
            ref location,
            ref quota_project,
            ..
        } if project == "gcloud-work-proj"
            && location == "global"
            && quota_project.as_deref() == Some("gcloud-work-proj")
    ));

    // 4. ADC `quota_project_id` takes precedence over gcloud `[core] project`.
    std::fs::write(
        gcloud_dir
            .path()
            .join("application_default_credentials.json"),
        r#"{
            "type": "authorized_user",
            "client_id": "test-client-id",
            "client_secret": "test-client-secret",
            "refresh_token": "1//test-refresh-token",
            "quota_project_id": "adc-quota-proj",
            "universe_domain": "googleapis.com"
        }"#,
    )
    .expect("write adc with quota_project_id");

    let auth_adc_quota =
        GeminiAuth::from_env_lookup(|k| cloudsdk_env.get(k).cloned()).expect("adc quota_project");
    assert!(matches!(
        auth_adc_quota,
        GeminiAuth::VertexAi {
            ref project,
            ref location,
            ref quota_project,
            ..
        } if project == "adc-quota-proj"
            && location == "global"
            && quota_project.as_deref() == Some("adc-quota-proj")
    ));

    // 5. Explicit GOOGLE_CLOUD_PROJECT & GOOGLE_CLOUD_LOCATION override defaults while preserving
    //    ADC quota_project_id for x-goog-user-project.
    cloudsdk_env.insert(ENV_GOOGLE_CLOUD_PROJECT, "env-override-proj".to_owned());
    cloudsdk_env.insert(ENV_GOOGLE_CLOUD_LOCATION, "europe-west4".to_owned());
    let auth_override = GeminiAuth::from_env_lookup(|k| cloudsdk_env.get(k).cloned())
        .expect("explicit env overrides");
    assert!(matches!(
        auth_override,
        GeminiAuth::VertexAi {
            ref project,
            ref location,
            ref quota_project,
            ..
        } if project == "env-override-proj"
            && location == "europe-west4"
            && quota_project.as_deref() == Some("adc-quota-proj")
    ));
    let regional_url = auth_override
        .stream_endpoint_url("gemini-4-neon", None)
        .expect("regional neon url");
    assert_eq!(
        regional_url.as_str(),
        "https://europe-west4-aiplatform.googleapis.com/v1/projects/env-override-proj/locations/europe-west4/publishers/google/models/gemini-4-neon:streamGenerateContent?alt=sse"
    );

    // 6. GEMINI_API_KEY takes precedence over local gcloud workspace ADC.
    cloudsdk_env.insert(ENV_GEMINI_API_KEY, "explicit-ai-studio-key".to_owned());
    let auth_api_key = GeminiAuth::from_env_lookup(|k| cloudsdk_env.get(k).cloned())
        .expect("GEMINI_API_KEY precedence");
    assert!(matches!(
        auth_api_key,
        GeminiAuth::ApiKey { ref api_key, .. } if api_key == "explicit-ai-studio-key"
    ));
}

#[tokio::test]
async fn malformed_google_application_credentials_and_bad_quota_project_fail_closed_pr08() {
    let dir = TempTestDir::new("gcloud-fail-closed");

    // 1. Nonexistent GOOGLE_APPLICATION_CREDENTIALS -> fail closed.
    let missing_path = dir.path().join("does-not-exist.json");
    let mut env = BTreeMap::new();
    env.insert(
        ENV_GOOGLE_APPLICATION_CREDENTIALS,
        missing_path.to_string_lossy().into_owned(),
    );
    let err = GeminiAuth::from_env_lookup(|k| env.get(k).cloned()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("configuration error") && msg.contains("failed to read")
    ));

    // 2. Malformed JSON in GOOGLE_APPLICATION_CREDENTIALS -> fail closed.
    let corrupt_path = dir.path().join("corrupt.json");
    std::fs::write(&corrupt_path, "{not valid json").expect("write corrupt");
    env.insert(
        ENV_GOOGLE_APPLICATION_CREDENTIALS,
        corrupt_path.to_string_lossy().into_owned(),
    );
    let err = GeminiAuth::from_env_lookup(|k| env.get(k).cloned()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("malformed ADC JSON")
    ));

    // 3. Missing refresh_token -> fail closed.
    let incomplete_path = dir.path().join("incomplete.json");
    std::fs::write(
        &incomplete_path,
        r#"{"type":"authorized_user","client_id":"cid","client_secret":"sec"}"#,
    )
    .expect("write incomplete");
    env.insert(
        ENV_GOOGLE_APPLICATION_CREDENTIALS,
        incomplete_path.to_string_lossy().into_owned(),
    );
    let err = GeminiAuth::from_env_lookup(|k| env.get(k).cloned()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("refresh_token")
    ));

    // 4. Unsupported credential type -> fail closed.
    let sa_path = dir.path().join("service_account.json");
    std::fs::write(&sa_path, r#"{"type":"service_account","project_id":"p"}"#).expect("write sa");
    env.insert(
        ENV_GOOGLE_APPLICATION_CREDENTIALS,
        sa_path.to_string_lossy().into_owned(),
    );
    let err = GeminiAuth::from_env_lookup(|k| env.get(k).cloned()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("unsupported ADC credential type")
    ));

    // 5. Path traversal inside gcloud `active_config` -> fail closed.
    let traversal_dir = TempTestDir::new("gcloud-traversal");
    std::fs::write(
        traversal_dir
            .path()
            .join("application_default_credentials.json"),
        r#"{"type":"authorized_user","client_id":"cid","client_secret":"sec","refresh_token":"1//rt"}"#,
    )
    .expect("write valid adc");
    std::fs::write(
        traversal_dir.path().join("active_config"),
        "../../etc/passwd\n",
    )
    .expect("write bad active_config");
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let err = GeminiAuth::from_env_with_paths(
        |k| empty.get(k).map(|v| (*v).to_owned()),
        Some(traversal_dir.path()),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("invalid gcloud active_config")
    ));

    // 6. Unsafe header characters in quota_project fail closed before sending HTTP request.
    let bad_quota_auth = GeminiAuth::vertex_ai(
        "valid-proj",
        DEFAULT_VERTEX_LOCATION,
        Arc::new(StaticTokenProvider::new("ya29.tok")),
    )
    .with_quota_project("bad\r\nheader-inject");
    let client = GeminiClient::new(bad_quota_auth)
        .expect("build client")
        .with_base_url_override("http://127.0.0.1:1")
        .with_retry_policy(RetryPolicy::no_retries());
    let err = match client.stream_turn(sample_neon_request()).await {
        Ok(_) => panic!("invalid quota_project header must fail closed"),
        Err(err) => err,
    };
    assert!(matches!(
        err,
        CoreError::Model(ref msg) if msg.contains("invalid Vertex AI quota project")
    ));
}

#[tokio::test]
async fn loopback_adc_oauth2_rejects_overflowing_expires_in_and_invalid_token_chars() {
    // 1. Untrusted u64::MAX expires_in must fail closed with CoreError::Model (never panic).
    // 2. Tokens with whitespace or non-ASCII characters must fail closed without leaking token.
    let (token_base, token_hits, token_server) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: r#"{"access_token":"ya29.tok","expires_in":18446744073709551615}"#.to_owned(),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: r#"{"access_token":"ya29.bad token","expires_in":3600}"#.to_owned(),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: "{\"access_token\":\"ya29.nonascii-\u{00e9}\",\"expires_in\":3600}".to_owned(),
        },
    ])
    .await;

    let provider = AdcAuthorizedUserTokenProvider::with_token_url(
        sample_adc_credentials(Some("proj-overflow")),
        format!("{token_base}/token"),
    )
    .expect("build adc provider");

    let overflow_err = provider.access_token().await.unwrap_err();
    assert!(
        matches!(
            overflow_err,
            CoreError::Model(ref msg) if msg.contains("out-of-range expires_in")
        ),
        "expected out-of-range expires_in error, got: {overflow_err:?}"
    );

    let ws_err = provider.access_token().await.unwrap_err();
    match ws_err {
        CoreError::Model(msg) => {
            assert!(msg.contains("invalid characters"), "got: {msg}");
            assert!(!msg.contains("ya29.bad token"), "token leaked: {msg}");
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    let non_ascii_err = provider.access_token().await.unwrap_err();
    match non_ascii_err {
        CoreError::Model(msg) => {
            assert!(msg.contains("invalid characters"), "got: {msg}");
            assert!(!msg.contains("ya29.nonascii"), "token leaked: {msg}");
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    assert_eq!(token_hits.load(Ordering::SeqCst), 3);
    let _ = token_server.await;

    // 3. Invalid UTF-8 response body on 200 OK fails closed cleanly.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind raw listener");
    let addr = listener.local_addr().expect("raw addr");
    let raw_server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept raw");
        let _ = read_http_request(&mut socket).await;
        let bad_body: &[u8] = b"{\"access_token\":\"\xff\xfe\",\"expires_in\":3600}";
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bad_body.len()
        );
        socket
            .write_all(header.as_bytes())
            .await
            .expect("write header");
        socket.write_all(bad_body).await.expect("write bad utf8");
        let _ = socket.shutdown().await;
    });

    let utf8_provider = AdcAuthorizedUserTokenProvider::with_token_url(
        sample_adc_credentials(Some("proj-utf8")),
        format!("http://{addr}/token"),
    )
    .expect("build utf8 provider");
    let utf8_err = utf8_provider.access_token().await.unwrap_err();
    assert!(
        matches!(utf8_err, CoreError::Model(ref msg) if msg.contains("invalid UTF-8")),
        "expected invalid UTF-8 error, got: {utf8_err:?}"
    );
    let _ = raw_server.await;
}

#[tokio::test]
async fn loopback_vertex_adc_401_invalidates_cached_token_and_retries_once() {
    let stale_token = "ya29.stale-cached-token-1";
    let refreshed_token = "ya29.fresh-refreshed-token-2";
    let sse_body = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Recovered After 401\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":8,\"cachedContentTokenCount\":0,\"thoughtsTokenCount\":1,\"candidatesTokenCount\":3,\"totalTokenCount\":12}}\r\n\r\n".to_owned();

    // Part A: 401 on cached token -> invalidate -> refresh -> single retry succeeds (200 OK),
    // even with RetryPolicy::no_retries().
    let (token_base, token_hits, token_server) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: format!(
                r#"{{"access_token":"{stale_token}","expires_in":3600,"token_type":"Bearer"}}"#
            ),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: format!(
                r#"{{"access_token":"{refreshed_token}","expires_in":3600,"token_type":"Bearer"}}"#
            ),
        },
    ])
    .await;

    let (vertex_base, vertex_hits, vertex_server) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "401 Unauthorized",
            headers: vec![("Content-Type", "application/json")],
            body: format!(
                r#"{{"error":{{"code":401,"status":"UNAUTHENTICATED","message":"revoked {stale_token}"}}}}"#
            ),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: sse_body,
        },
    ])
    .await;

    let provider = Arc::new(
        AdcAuthorizedUserTokenProvider::with_token_url(
            sample_adc_credentials(Some("proj-retry-401")),
            format!("{token_base}/token"),
        )
        .expect("build adc provider"),
    );

    // Warm the cache first so the initial Vertex request uses the cached token.
    let warmed = provider.access_token().await.expect("warm cached token");
    assert_eq!(warmed, stale_token);
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    let auth = GeminiAuth::vertex_ai("proj-retry-401", DEFAULT_VERTEX_LOCATION, provider)
        .with_quota_project("proj-retry-401");
    let client = GeminiClient::new(auth)
        .expect("build vertex client")
        .with_base_url_override(vertex_base)
        .with_retry_policy(RetryPolicy::no_retries());

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_neon_request())
        .await
        .expect("stream_turn should recover after single 401 refresh retry")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|r| r.expect("ok event"))
        .collect();
    assert!(matches!(
        &events[0],
        ModelStreamEvent::TextDelta { text, .. } if text == "Recovered After 401"
    ));

    assert_eq!(token_hits.load(Ordering::SeqCst), 2);
    assert_eq!(vertex_hits.load(Ordering::SeqCst), 2);

    let captured_vertex = vertex_server.await.expect("join vertex server");
    assert_eq!(captured_vertex.len(), 2);
    assert_eq!(
        captured_vertex[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer ya29.stale-cached-token-1")
    );
    assert_eq!(
        captured_vertex[1]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer ya29.fresh-refreshed-token-2")
    );
    let _ = token_server.await;

    // Part B: Persistent 401 after refresh MUST stop after exactly 1 retry (no infinite loop)
    // and redact the refreshed bearer token in the returned error.
    let second_rejected = "ya29.still-unauthorized-2";
    let (token_base2, token_hits2, token_server2) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: r#"{"access_token":"ya29.first-401","expires_in":3600}"#.to_owned(),
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "application/json")],
            body: format!(r#"{{"access_token":"{second_rejected}","expires_in":3600}}"#),
        },
    ])
    .await;
    let (vertex_base2, vertex_hits2, vertex_server2) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "401 Unauthorized",
            headers: vec![("Content-Type", "application/json")],
            body: r#"{"error":{"code":401,"status":"UNAUTHENTICATED","message":"first 401"}}"#
                .to_owned(),
        },
        MockHttpResponse {
            status_line: "401 Unauthorized",
            headers: vec![("Content-Type", "application/json")],
            body: format!(
                r#"{{"error":{{"code":401,"status":"UNAUTHENTICATED","message":"rejected {second_rejected}"}}}}"#
            ),
        },
    ])
    .await;

    let provider2 = Arc::new(
        AdcAuthorizedUserTokenProvider::with_token_url(
            sample_adc_credentials(Some("proj-retry-401-bound")),
            format!("{token_base2}/token"),
        )
        .expect("build adc provider 2"),
    );
    let client2 = GeminiClient::new(GeminiAuth::vertex_ai(
        "proj-retry-401-bound",
        DEFAULT_VERTEX_LOCATION,
        provider2,
    ))
    .expect("build vertex client 2")
    .with_base_url_override(vertex_base2)
    .with_retry_policy(RetryPolicy::no_delay(3));

    let err = match client2.stream_turn(sample_neon_request()).await {
        Ok(_) => panic!("persistent 401 must fail closed after single refresh retry"),
        Err(err) => err,
    };
    assert_eq!(token_hits2.load(Ordering::SeqCst), 2);
    assert_eq!(vertex_hits2.load(Ordering::SeqCst), 2);
    match err {
        CoreError::Model(msg) => {
            assert!(msg.contains("401"), "expected 401 in error: {msg}");
            assert!(!msg.contains(second_rejected), "token leaked: {msg}");
            assert!(msg.contains("[REDACTED]"));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }
    let _ = token_server2.await;
    let _ = vertex_server2.await;
}

// ---------------------------------------------------------------------------
// 7. Regression Tests: Gemini Multimodal `functionResponse.parts` & Deduplication
// ---------------------------------------------------------------------------

fn view_image_result(call_id: &str, output: &str, image: Option<ImageAttachment>) -> ToolResult {
    ToolResult {
        call_id: call_id.to_owned(),
        tool: CoreTool::ViewImage,
        output: output.to_owned(),
        is_error: false,
        skipped: false,
        exit_code: None,
        spilled_log_path: None,
        task_id: None,
        image,
    }
}

fn bash_result(call_id: &str, output: &str) -> ToolResult {
    ToolResult {
        call_id: call_id.to_owned(),
        tool: CoreTool::Bash,
        output: output.to_owned(),
        is_error: false,
        skipped: false,
        exit_code: Some(0),
        spilled_log_path: None,
        task_id: None,
        image: None,
    }
}

#[test]
fn single_projected_view_image_turn_nests_inline_data_inside_function_response_without_duplication()
{
    let img = ImageAttachment {
        mime_type: "image/png".to_owned(),
        base64_data: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB".to_owned(),
        path: Some("screenshot.png".to_owned()),
        artifact_sha256: None,
    };

    // Exact projection emitted by `epsilon_core::agent_loop`:
    // `[ModelPart::FunctionResponse(result with image), ModelPart::InlineImage(same image)]`.
    let req = ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: Some("You are epsilon.".to_owned()),
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![ModelPart::Text {
                    text: "Check screenshot.png".to_owned(),
                    thought_signature: None,
                }],
            },
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![ModelPart::FunctionCall(ToolCall {
                    id: "call_view_1".to_owned(),
                    tool: CoreTool::ViewImage,
                    arguments: json!({ "path": "screenshot.png" }),
                    thought_signature: Some("sig-neon-1==".to_owned()),
                })],
            },
            ModelMessage {
                role: ModelMessageRole::Tool,
                parts: vec![
                    ModelPart::FunctionResponse(view_image_result(
                        "call_view_1",
                        "Loaded screenshot.png (image/png)",
                        Some(img.clone()),
                    )),
                    ModelPart::InlineImage(img.clone()),
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = GenerateContentRequest::from_model_request(&req).expect("serialize wire request");
    let raw_json = serde_json::to_string(&wire).expect("serialize json string");
    assert_eq!(
        raw_json.matches(&img.base64_data).count(),
        1,
        "base64 payload must appear exactly once on the wire (zero duplication): {raw_json}"
    );

    let json_val: Value = serde_json::to_value(&wire).expect("to_value");
    let contents = json_val["contents"].as_array().expect("contents array");
    assert_eq!(contents.len(), 3, "must not emit extra trailing content");

    let last = contents.last().expect("last content");
    assert_eq!(last["role"], "user");
    let parts = last["parts"].as_array().expect("last parts array");
    assert_eq!(parts.len(), 1, "tool turn must have exactly 1 part: {last}");
    assert!(
        parts[0].get("inlineData").is_none(),
        "must not emit top-level inlineData on tool turn: {last}"
    );
    assert_eq!(
        parts[0],
        json!({
            "functionResponse": {
                "id": "call_view_1",
                "name": "view_image",
                "response": {
                    "output": "Loaded screenshot.png (image/png)"
                },
                "parts": [
                    {
                        "inlineData": {
                            "mimeType": "image/png",
                            "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"
                        }
                    }
                ]
            }
        })
    );

    // Confirm public export and struct equality of WireFunctionResponse + WireFunctionResponsePart.
    let expected_fr = WireFunctionResponse {
        id: Some("call_view_1".to_owned()),
        name: "view_image".to_owned(),
        response: json!({ "output": "Loaded screenshot.png (image/png)" }),
        parts: vec![WireFunctionResponsePart {
            inline_data: Some(WireBlob {
                mime_type: img.mime_type,
                data: img.base64_data,
            }),
        }],
    };
    assert_eq!(
        wire.contents[2].parts[0].function_response.as_ref(),
        Some(&expected_fr)
    );
}

#[test]
fn parallel_view_image_and_mixed_tool_turns_keep_function_responses_contiguous_and_deduplicated() {
    let img_1 = ImageAttachment {
        mime_type: "image/png".to_owned(),
        base64_data: "SU1HXzFfQkFTRTY0".to_owned(),
        path: Some("one.png".to_owned()),
        artifact_sha256: None,
    };
    let img_2 = ImageAttachment {
        mime_type: "image/jpeg".to_owned(),
        base64_data: "SU1HXzJfQkFTRTY0".to_owned(),
        path: Some("two.jpg".to_owned()),
        artifact_sha256: None,
    };
    let img_3 = ImageAttachment {
        mime_type: "image/webp".to_owned(),
        base64_data: "SU1HXzNfQkFTRTY0".to_owned(),
        path: Some("three.webp".to_owned()),
        artifact_sha256: None,
    };

    // Case 1: 2 parallel view_image calls (projected by agent_loop as interleaved pairs).
    let req_two = ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::Tool,
            parts: vec![
                ModelPart::FunctionResponse(view_image_result(
                    "call_1",
                    "one.png",
                    Some(img_1.clone()),
                )),
                ModelPart::InlineImage(img_1.clone()),
                ModelPart::FunctionResponse(view_image_result(
                    "call_2",
                    "two.jpg",
                    Some(img_2.clone()),
                )),
                ModelPart::InlineImage(img_2.clone()),
            ],
        }],
        tools: ToolRegistry::tool_definitions(),
    };
    let wire_two =
        GenerateContentRequest::from_model_request(&req_two).expect("convert 2 parallel");
    let raw_two = serde_json::to_string(&wire_two).expect("json 2 parallel");
    assert_eq!(raw_two.matches(&img_1.base64_data).count(), 1);
    assert_eq!(raw_two.matches(&img_2.base64_data).count(), 1);
    let val_two: Value = serde_json::to_value(&wire_two).expect("val 2 parallel");
    let contents_two = val_two["contents"].as_array().expect("contents");
    assert_eq!(contents_two.len(), 1);
    assert_eq!(contents_two[0]["role"], "user");
    let parts_two = contents_two[0]["parts"].as_array().expect("parts");
    assert_eq!(parts_two.len(), 2);
    assert_eq!(parts_two[0]["functionResponse"]["id"], "call_1");
    assert_eq!(
        parts_two[0]["functionResponse"]["parts"],
        json!([{ "inlineData": { "mimeType": "image/png", "data": "SU1HXzFfQkFTRTY0" } }])
    );
    assert!(parts_two[0].get("inlineData").is_none());
    assert_eq!(parts_two[1]["functionResponse"]["id"], "call_2");
    assert_eq!(
        parts_two[1]["functionResponse"]["parts"],
        json!([{ "inlineData": { "mimeType": "image/jpeg", "data": "SU1HXzJfQkFTRTY0" } }])
    );
    assert!(parts_two[1].get("inlineData").is_none());

    // Case 2: 3 parallel view_image calls (including two calls reading the exact same image).
    let req_three = ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::Tool,
            parts: vec![
                ModelPart::FunctionResponse(view_image_result(
                    "call_a",
                    "one.png",
                    Some(img_1.clone()),
                )),
                ModelPart::InlineImage(img_1.clone()),
                ModelPart::FunctionResponse(view_image_result(
                    "call_b",
                    "one.png again",
                    Some(img_1.clone()),
                )),
                ModelPart::InlineImage(img_1.clone()),
                ModelPart::FunctionResponse(view_image_result(
                    "call_c",
                    "three.webp",
                    Some(img_3.clone()),
                )),
                ModelPart::InlineImage(img_3.clone()),
            ],
        }],
        tools: ToolRegistry::tool_definitions(),
    };
    let wire_three =
        GenerateContentRequest::from_model_request(&req_three).expect("convert 3 parallel");
    let raw_three = serde_json::to_string(&wire_three).expect("json 3 parallel");
    // img_1 appears once per functionResponse (2 total, not 4); img_3 appears once (not 2).
    assert_eq!(raw_three.matches(&img_1.base64_data).count(), 2);
    assert_eq!(raw_three.matches(&img_3.base64_data).count(), 1);
    let val_three: Value = serde_json::to_value(&wire_three).expect("val 3 parallel");
    assert_eq!(val_three["contents"].as_array().expect("contents").len(), 1);
    let parts_three = val_three["contents"][0]["parts"].as_array().expect("parts");
    assert_eq!(parts_three.len(), 3);
    for (idx, expected_id) in ["call_a", "call_b", "call_c"].iter().enumerate() {
        assert_eq!(parts_three[idx]["functionResponse"]["id"], *expected_id);
        assert!(parts_three[idx].get("inlineData").is_none());
        assert_eq!(
            parts_three[idx]["functionResponse"]["parts"]
                .as_array()
                .expect("fr parts")
                .len(),
            1
        );
    }

    // Case 3: Mixed `view_image + bash` and `bash + view_image`.
    for (label, tool_parts, expected_order) in [
        (
            "view_image + bash",
            vec![
                ModelPart::FunctionResponse(view_image_result(
                    "call_v",
                    "one.png",
                    Some(img_1.clone()),
                )),
                ModelPart::InlineImage(img_1.clone()),
                ModelPart::FunctionResponse(bash_result("call_b", "ok\n")),
            ],
            ["call_v", "call_b"],
        ),
        (
            "bash + view_image",
            vec![
                ModelPart::FunctionResponse(bash_result("call_b", "ok\n")),
                ModelPart::FunctionResponse(view_image_result(
                    "call_v",
                    "one.png",
                    Some(img_1.clone()),
                )),
                ModelPart::InlineImage(img_1.clone()),
            ],
            ["call_b", "call_v"],
        ),
    ] {
        let req_mixed = ModelRequest {
            model: ModelConfig::new("gemini-4-neon"),
            system_instruction: None,
            contents: vec![ModelMessage {
                role: ModelMessageRole::Tool,
                parts: tool_parts,
            }],
            tools: ToolRegistry::tool_definitions(),
        };
        let wire_mixed =
            GenerateContentRequest::from_model_request(&req_mixed).expect("convert mixed");
        let raw_mixed = serde_json::to_string(&wire_mixed).expect("serialize mixed");
        assert_eq!(
            raw_mixed.matches(&img_1.base64_data).count(),
            1,
            "{label}: image must not be duplicated"
        );
        let val_mixed: Value = serde_json::to_value(&wire_mixed).expect("val mixed");
        let contents = val_mixed["contents"].as_array().expect("contents");
        assert_eq!(contents.len(), 1, "{label}: single user content");
        assert_eq!(contents[0]["role"], "user");
        let parts = contents[0]["parts"].as_array().expect("parts");
        assert_eq!(
            parts.len(),
            2,
            "{label}: strictly 2 contiguous functionResponses"
        );
        assert_eq!(parts[0]["functionResponse"]["id"], expected_order[0]);
        assert_eq!(parts[1]["functionResponse"]["id"], expected_order[1]);
        for part in parts {
            assert!(
                part.get("inlineData").is_none(),
                "{label}: zero top-level inlineData"
            );
            let fr = &part["functionResponse"];
            if fr["name"] == "bash" {
                assert!(
                    fr.get("parts").is_none(),
                    "{label}: bash functionResponse must omit parts field"
                );
            } else {
                assert_eq!(
                    fr["parts"],
                    json!([{ "inlineData": { "mimeType": "image/png", "data": "SU1HXzFfQkFTRTY0" } }])
                );
            }
        }
    }
}

#[test]
fn user_role_inline_image_remains_top_level_inline_data() {
    let req = ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![
                ModelPart::Text {
                    text: "What is in this diagram?".to_owned(),
                    thought_signature: None,
                },
                ModelPart::InlineImage(ImageAttachment {
                    mime_type: "image/png".to_owned(),
                    base64_data: "VVNFUl9JTUFHRV9CQU5L".to_owned(),
                    path: Some("diagram.png".to_owned()),
                    artifact_sha256: None,
                }),
            ],
        }],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = GenerateContentRequest::from_model_request(&req).expect("convert user image req");
    let json_val: Value = serde_json::to_value(&wire).expect("to_value");
    assert_eq!(json_val["contents"].as_array().expect("contents").len(), 1);
    assert_eq!(json_val["contents"][0]["role"], "user");
    assert_eq!(
        json_val["contents"][0]["parts"],
        json!([
            { "text": "What is in this diagram?" },
            { "inlineData": { "mimeType": "image/png", "data": "VVNFUl9JTUFHRV9CQU5L" } }
        ])
    );
}

#[test]
fn unpaired_inline_image_in_tool_message_moves_to_separate_trailing_user_content() {
    let unpaired_img = ImageAttachment {
        mime_type: "image/png".to_owned(),
        base64_data: "VU5QQUlSRURfSU1BR0U=".to_owned(),
        path: Some("manual.png".to_owned()),
        artifact_sha256: None,
    };

    // Manually constructed Tool message where an unpaired InlineImage sits between two
    // FunctionResponses (neither of which carries `result.image`).
    let req = ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::Tool,
            parts: vec![
                ModelPart::FunctionResponse(view_image_result("call_1", "Loaded manual.png", None)),
                ModelPart::InlineImage(unpaired_img.clone()),
                ModelPart::FunctionResponse(bash_result("call_2", "done")),
            ],
        }],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = GenerateContentRequest::from_model_request(&req).expect("convert unpaired tool req");
    let json_val: Value = serde_json::to_value(&wire).expect("to_value");
    let contents = json_val["contents"].as_array().expect("contents");
    assert_eq!(
        contents.len(),
        2,
        "expected contiguous functionResponse content + separate trailing user content: {json_val}"
    );

    // Content 0: strictly contiguous functionResponse parts with zero interleaved inlineData.
    assert_eq!(contents[0]["role"], "user");
    let tool_parts = contents[0]["parts"].as_array().expect("tool parts");
    assert_eq!(tool_parts.len(), 2);
    assert_eq!(tool_parts[0]["functionResponse"]["id"], "call_1");
    assert!(tool_parts[0]["functionResponse"].get("parts").is_none());
    assert!(tool_parts[0].get("inlineData").is_none());
    assert_eq!(tool_parts[1]["functionResponse"]["id"], "call_2");
    assert!(tool_parts[1]["functionResponse"].get("parts").is_none());
    assert!(tool_parts[1].get("inlineData").is_none());

    // Content 1: separate trailing user Content carrying the unpaired inlineData.
    assert_eq!(contents[1]["role"], "user");
    assert_eq!(
        contents[1]["parts"],
        json!([
            {
                "inlineData": {
                    "mimeType": "image/png",
                    "data": "VU5QQUlSRURfSU1BR0U="
                }
            }
        ])
    );
}

#[tokio::test]
async fn gemini_sse_comments_and_server_tool_grounding_emit_stream_progress() {
    use epsilon_gemini::client::HttpTransportConfig;
    use epsilon_proto::StreamWatchdogPhase;

    let sse_body = concat!(
        ": proxy-keepalive\n",
        "data: {\"candidates\":[{\"groundingMetadata\":{\"webSearchQueries\":[\"rust h2 ping\"]}}]}\n\n",
        ": post-search-keepalive\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Done.\"}]},\"finishReason\":\"STOP\"}]}\n\n"
    )
    .to_owned();

    let (base_url, _hits, _server) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_body,
    }])
    .await;

    let cfg = HttpTransportConfig {
        progress_emit_interval: Duration::ZERO,
        ..HttpTransportConfig::default()
    };
    let auth = GeminiAuth::api_key_with_base_url("test-key-progress", base_url);
    let client = GeminiClient::with_transport_config(auth, cfg)
        .expect("build client with transport config")
        .with_retry_policy(RetryPolicy::no_retries());

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_model_request())
        .await
        .expect("open stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|item| item.expect("ok event"))
        .collect();

    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::AwaitingFirstByte,
                is_comment_only: true,
                wire_bytes_received,
            } if *wire_bytes_received > 0
        )),
        "expected initial comment-only StreamProgress, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::ServerToolInProgress,
                is_comment_only: false,
                wire_bytes_received,
            } if *wire_bytes_received > 0
        )),
        "expected ServerToolInProgress StreamProgress, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::ServerToolInProgress,
                is_comment_only: true,
                ..
            }
        )),
        "expected post-search comment StreamProgress, got: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::TextDelta { text, .. } if text == "Done."
        )),
        "expected semantic TextDelta, got: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. })),
        "expected terminal Done, got: {events:?}"
    );
}

#[tokio::test]
async fn gemini_executable_code_and_finish_reason_emit_divergent_stream_progress() {
    use epsilon_gemini::client::HttpTransportConfig;
    use epsilon_proto::StreamWatchdogPhase;

    let sse_body = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"executableCode\":{\"language\":\"PYTHON\",\"code\":\"print(6*7)\"}}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"codeExecutionResult\":{\"outcome\":\"OUTCOME_OK\",\"output\":\"42\\n\"}}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"The answer is 42.\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":5,\"totalTokenCount\":15}}\n\n"
    )
    .to_owned();

    let (base_url, _hits, _server) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_body,
    }])
    .await;

    let auth = GeminiAuth::api_key_with_base_url("test-key-exec", base_url);
    let client = GeminiClient::with_transport_config(auth, HttpTransportConfig::default())
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_model_request())
        .await
        .expect("open stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|item| item.expect("ok event"))
        .collect();

    // Native ExecutableCode and CodeExecutionResult events transition StreamWatchdog directly
    // into ServerToolInProgress (using the 120s server-tool idle budget without needing a
    // corrective StreamProgress event).
    let mut watchdog = epsilon_core::StreamWatchdog::new(
        epsilon_core::StreamWatchdogConfig::default(),
        0,
        epsilon_proto::ThinkingLevel::High,
        0,
    );
    let mut server_tool_transitions = 0usize;
    for (idx, ev) in events.iter().enumerate() {
        watchdog.on_stream_event(ev, (idx as u64 + 1) * 10);
        if matches!(
            ev,
            ModelStreamEvent::ExecutableCode { .. } | ModelStreamEvent::CodeExecutionResult { .. }
        ) {
            assert_eq!(
                watchdog.phase(),
                StreamWatchdogPhase::ServerToolInProgress,
                "expected ServerToolInProgress after {ev:?}"
            );
            server_tool_transitions += 1;
        }
    }
    assert_eq!(
        server_tool_transitions, 2,
        "expected both ExecutableCode and CodeExecutionResult to enter ServerToolInProgress, got: {events:?}"
    );

    // Final chunk with TextDelta + Usage + finishReason emits StreamProgress { phase: AwaitingDone }
    // right before Done.
    let awaiting_done_pos = events
        .iter()
        .position(|ev| {
            matches!(
                ev,
                ModelStreamEvent::StreamProgress {
                    phase: StreamWatchdogPhase::AwaitingDone,
                    is_comment_only: false,
                    ..
                }
            )
        })
        .expect("expected AwaitingDone StreamProgress after finishReason chunk");
    let done_pos = events
        .iter()
        .position(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
        .expect("expected terminal Done");
    assert!(
        awaiting_done_pos < done_pos,
        "AwaitingDone StreamProgress must precede Done: {events:?}"
    );
}

// ---------------------------------------------------------------------------
// MODEL-04, MODEL-05, MODEL-06, MODEL-07 Deterministic Offline Regressions
// ---------------------------------------------------------------------------

struct GeminiTestClock;
impl epsilon_core::Clock for GeminiTestClock {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

struct GeminiTestRng(std::sync::atomic::AtomicU64);
impl epsilon_core::RngSource for GeminiTestRng {
    fn next_u64(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Default)]
struct GeminiTestMemoryFs(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);
#[async_trait::async_trait]
impl epsilon_core::WorkspaceFs for GeminiTestMemoryFs {
    async fn read_bytes(&self, path: &str) -> epsilon_core::CoreResult<Vec<u8>> {
        self.0
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| CoreError::Io(format!("not found: {path}")))
    }
    async fn read_to_string(&self, path: &str) -> epsilon_core::CoreResult<String> {
        let bytes = self.read_bytes(path).await?;
        String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
    }
    async fn write_bytes(&self, path: &str, data: &[u8]) -> epsilon_core::CoreResult<()> {
        self.0
            .lock()
            .unwrap()
            .insert(path.to_owned(), data.to_vec());
        Ok(())
    }
    async fn append_line(&self, path: &str, line: &str) -> epsilon_core::CoreResult<()> {
        let mut guard = self.0.lock().unwrap();
        let entry = guard.entry(path.to_owned()).or_default();
        entry.extend_from_slice(line.as_bytes());
        entry.push(b'\n');
        Ok(())
    }
    async fn exists(&self, path: &str) -> epsilon_core::CoreResult<bool> {
        Ok(self.0.lock().unwrap().contains_key(path))
    }
    async fn list_dir(&self, _path: &str) -> epsilon_core::CoreResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn create_dir_all(&self, _path: &str) -> epsilon_core::CoreResult<()> {
        Ok(())
    }
    async fn remove_file(&self, path: &str) -> epsilon_core::CoreResult<()> {
        self.0.lock().unwrap().remove(path);
        Ok(())
    }
}

struct GeminiTestProcess;
#[async_trait::async_trait]
impl epsilon_core::ProcessRunner for GeminiTestProcess {
    async fn run_bash(
        &self,
        _req: epsilon_core::BashRunRequest,
        _events: Option<futures::channel::mpsc::UnboundedSender<epsilon_core::BashOutputEvent>>,
    ) -> epsilon_core::CoreResult<epsilon_core::BashRunResult> {
        Ok(epsilon_core::BashRunResult {
            exit_code: Some(0),
            tail_output: "ok\n".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        })
    }
    async fn spawn_background(
        &self,
        _req: epsilon_core::BashRunRequest,
    ) -> epsilon_core::CoreResult<epsilon_proto::TaskInfo> {
        unreachable!("no background tasks in Gemini replay tests")
    }
    async fn task_status(
        &self,
        _task_id: &TaskId,
    ) -> epsilon_core::CoreResult<epsilon_proto::TaskInfo> {
        unreachable!()
    }
    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> epsilon_core::CoreResult<()> {
        unreachable!()
    }
    async fn kill_task(&self, _task_id: &TaskId) -> epsilon_core::CoreResult<()> {
        unreachable!()
    }
    async fn cancel_foreground(
        &self,
        _session_id: &epsilon_proto::SessionId,
    ) -> epsilon_core::CoreResult<bool> {
        Ok(false)
    }
}

async fn make_gemini_test_agent(
    client: GeminiClient,
    model: ModelConfig,
    events_tx: Option<futures::channel::mpsc::UnboundedSender<epsilon_proto::DaemonEvent>>,
) -> epsilon_core::AgentLoop {
    let deps = epsilon_core::AgentRuntimeDeps {
        clock: Arc::new(GeminiTestClock),
        rng: Arc::new(GeminiTestRng(std::sync::atomic::AtomicU64::new(1))),
        fs: Arc::new(GeminiTestMemoryFs::default()),
        process: Arc::new(GeminiTestProcess),
        model: Arc::new(client),
    };
    let config = epsilon_core::AgentLoopConfig::new(
        "/state/sessions/gemini-replay.jsonl",
        "/work",
        "/state/logs",
        "/state/daemon.sock",
    );
    let mut agent = epsilon_core::AgentLoop::create(deps, config, None, "proj", model, None)
        .await
        .expect("create gemini test agent");
    agent.set_event_sink(events_tx);
    agent
}

#[tokio::test]
async fn model04_agent_loop_preserves_unsigned_text_and_trailing_signed_empty_part_for_gemini_replay()
 {
    // Turn 1: two unsigned streaming text chunks must still coalesce into ONE unsigned text part.
    let sse_turn_1 = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Hello \"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"world\"}]},\"finishReason\":\"STOP\"}]}\n\n"
    )
    .to_owned();

    // Turn 2: unsigned "Answer." followed by trailing signature-only empty "" part MUST stay TWO
    // distinct parts through AgentLoop -> SessionTree -> project_model_request -> GenerateContentRequest.
    let sse_turn_2 = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Answer.\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"\",\"thoughtSignature\":\"sig-trailing-only==\"}]},\"finishReason\":\"STOP\"}]}\n\n"
    )
    .to_owned();

    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: sse_turn_1,
        },
        MockHttpResponse {
            status_line: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: sse_turn_2,
        },
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    let mut agent = make_gemini_test_agent(client, ModelConfig::new("gemini-4-neon"), None).await;

    agent
        .submit_prompt("Say hi", epsilon_proto::PromptMode::Normal)
        .await
        .expect("turn 1");
    agent
        .submit_prompt("Give final answer", epsilon_proto::PromptMode::Normal)
        .await
        .expect("turn 2");

    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let _ = server_task.await.expect("server join");

    // Verify JSONL persistence round-trip preserves exact parts.
    let jsonl = agent.tree().to_jsonl().expect("serialize jsonl");
    let reloaded = epsilon_core::SessionTree::from_jsonl(&jsonl).expect("reload jsonl");
    assert_eq!(&reloaded, agent.tree());

    let next_req = agent
        .project_model_request()
        .expect("project_model_request");
    let wire_req =
        GenerateContentRequest::from_model_request(&next_req).expect("serialize wire request");
    let wire_json = serde_json::to_value(&wire_req).expect("wire json");

    // contents[0]: User "Say hi"
    // contents[1]: Model coalesced "Hello world" (unsigned)
    // contents[2]: User "Give final answer"
    // contents[3]: Model ["Answer." unsigned, "" signed with "sig-trailing-only=="]
    assert_eq!(
        wire_json["contents"][1]["parts"],
        json!([{ "text": "Hello world" }])
    );
    assert_eq!(
        wire_json["contents"][3]["parts"],
        json!([
            { "text": "Answer." },
            { "text": "", "thoughtSignature": "sig-trailing-only==" }
        ])
    );
}

#[test]
fn model05_separate_sse_events_reserved_and_duplicate_explicit_call_ids_never_collide_and_roundtrip()
 {
    // 1. Separate SSE events: event 1 has ID-less `bash`, event 2 has explicit
    //    `id: "__epsilon_synth_call_0"` on `view_image`.
    let chunk_1 = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"bash","args":{"command":"ls"}}}]}}]}"#,
        "",
    )
    .expect("parse chunk_1");
    let chunk_2 = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"__epsilon_synth_call_0","name":"view_image","args":{"path":"ui.png"}}}]}}]}"#,
        "",
    )
    .expect("parse chunk_2");

    let mut converter = StreamChunkConverter::new();
    let ev1 = converter.push_chunk(chunk_1).expect("convert chunk_1");
    let ev2 = converter.push_chunk(chunk_2).expect("convert chunk_2");
    let calls: Vec<ToolCall> = ev1
        .into_iter()
        .chain(ev2)
        .map(|ev| match ev {
            ModelStreamEvent::ToolCall(call) => call,
            other => panic!("expected ToolCall, got {other:?}"),
        })
        .collect();
    assert_eq!(calls.len(), 2);
    assert_ne!(
        calls[0].id, calls[1].id,
        "separate SSE events must never produce colliding internal call IDs: {calls:?}"
    );

    let wire = serde_json::to_value(
        GenerateContentRequest::from_model_request(&ModelRequest {
            model: ModelConfig::new("gemini-4-neon"),
            system_instruction: None,
            contents: vec![
                ModelMessage {
                    role: ModelMessageRole::Model,
                    parts: vec![
                        ModelPart::FunctionCall(calls[0].clone()),
                        ModelPart::FunctionCall(calls[1].clone()),
                    ],
                },
                ModelMessage {
                    role: ModelMessageRole::Tool,
                    parts: vec![
                        ModelPart::FunctionResponse(ToolResult {
                            call_id: calls[0].id.clone(),
                            tool: CoreTool::Bash,
                            output: "files".to_owned(),
                            is_error: false,
                            skipped: false,
                            exit_code: Some(0),
                            spilled_log_path: None,
                            task_id: None,
                            image: None,
                        }),
                        ModelPart::FunctionResponse(ToolResult {
                            call_id: calls[1].id.clone(),
                            tool: CoreTool::ViewImage,
                            output: "loaded".to_owned(),
                            is_error: false,
                            skipped: false,
                            exit_code: None,
                            spilled_log_path: None,
                            task_id: None,
                            image: None,
                        }),
                    ],
                },
            ],
            tools: ToolRegistry::tool_definitions(),
        })
        .expect("serialize separate-event replay"),
    )
    .expect("json value");

    assert!(
        wire["contents"][0]["parts"][0]["functionCall"]
            .get("id")
            .is_none(),
        "ID-less bash functionCall must omit id: {wire}"
    );
    assert_eq!(
        wire["contents"][0]["parts"][1]["functionCall"]["id"],
        "__epsilon_synth_call_0"
    );
    assert!(
        wire["contents"][1]["parts"][0]["functionResponse"]
            .get("id")
            .is_none(),
        "ID-less bash functionResponse must omit id: {wire}"
    );
    assert_eq!(
        wire["contents"][1]["parts"][1]["functionResponse"]["id"],
        "__epsilon_synth_call_0"
    );

    // 2. Full bijection: explicit ID starting with `__epsilon_wire_call_` round-trips verbatim.
    let chunk_wire_prefix = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"__epsilon_wire_call_0_literal","name":"bash","args":{"command":"pwd"}}}]}}]}"#,
        "",
    )
    .expect("parse wire-prefix chunk");
    let mut conv_bijection = StreamChunkConverter::new();
    let ev_bijection = conv_bijection
        .push_chunk(chunk_wire_prefix)
        .expect("convert wire-prefix chunk");
    let call_bijection = match &ev_bijection[0] {
        ModelStreamEvent::ToolCall(call) => call.clone(),
        other => panic!("expected ToolCall, got {other:?}"),
    };
    assert_ne!(call_bijection.id, "__epsilon_wire_call_0_literal");
    let wire_bijection = serde_json::to_value(
        GenerateContentRequest::from_model_request(&ModelRequest {
            model: ModelConfig::new("gemini-4-neon"),
            system_instruction: None,
            contents: vec![
                ModelMessage {
                    role: ModelMessageRole::Model,
                    parts: vec![ModelPart::FunctionCall(call_bijection.clone())],
                },
                ModelMessage {
                    role: ModelMessageRole::Tool,
                    parts: vec![ModelPart::FunctionResponse(ToolResult {
                        call_id: call_bijection.id.clone(),
                        tool: CoreTool::Bash,
                        output: "/work".to_owned(),
                        is_error: false,
                        skipped: false,
                        exit_code: Some(0),
                        spilled_log_path: None,
                        task_id: None,
                        image: None,
                    })],
                },
            ],
            tools: ToolRegistry::tool_definitions(),
        })
        .expect("serialize bijection replay"),
    )
    .expect("json value");
    assert_eq!(
        wire_bijection["contents"][0]["parts"][0]["functionCall"]["id"],
        "__epsilon_wire_call_0_literal"
    );
    assert_eq!(
        wire_bijection["contents"][1]["parts"][0]["functionResponse"]["id"],
        "__epsilon_wire_call_0_literal"
    );

    // 3. Duplicate explicit ID across two separate SSE events produces distinct internal IDs
    //    and replays the exact explicit wire ID for both calls and responses.
    let dup_1 = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"fc-dup","name":"bash","args":{"command":"echo 1"}}}]}}]}"#,
        "",
    )
    .expect("parse dup_1");
    let dup_2 = parse_sse_json_chunk(
        r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"fc-dup","name":"bash","args":{"command":"echo 2"}}}]}}]}"#,
        "",
    )
    .expect("parse dup_2");
    let mut conv_dup = StreamChunkConverter::new();
    let dup_calls: Vec<ToolCall> = conv_dup
        .push_chunk(dup_1)
        .expect("conv dup_1")
        .into_iter()
        .chain(conv_dup.push_chunk(dup_2).expect("conv dup_2"))
        .map(|ev| match ev {
            ModelStreamEvent::ToolCall(call) => call,
            other => panic!("expected ToolCall, got {other:?}"),
        })
        .collect();
    assert_eq!(dup_calls.len(), 2);
    assert_eq!(dup_calls[0].id, "fc-dup");
    assert_ne!(dup_calls[0].id, dup_calls[1].id);
    let wire_dup = serde_json::to_value(
        GenerateContentRequest::from_model_request(&ModelRequest {
            model: ModelConfig::new("gemini-4-neon"),
            system_instruction: None,
            contents: vec![
                ModelMessage {
                    role: ModelMessageRole::Model,
                    parts: vec![
                        ModelPart::FunctionCall(dup_calls[0].clone()),
                        ModelPart::FunctionCall(dup_calls[1].clone()),
                    ],
                },
                ModelMessage {
                    role: ModelMessageRole::Tool,
                    parts: vec![
                        ModelPart::FunctionResponse(ToolResult {
                            call_id: dup_calls[0].id.clone(),
                            tool: CoreTool::Bash,
                            output: "1".to_owned(),
                            is_error: false,
                            skipped: false,
                            exit_code: Some(0),
                            spilled_log_path: None,
                            task_id: None,
                            image: None,
                        }),
                        ModelPart::FunctionResponse(ToolResult {
                            call_id: dup_calls[1].id.clone(),
                            tool: CoreTool::Bash,
                            output: "2".to_owned(),
                            is_error: false,
                            skipped: false,
                            exit_code: Some(0),
                            spilled_log_path: None,
                            task_id: None,
                            image: None,
                        }),
                    ],
                },
            ],
            tools: ToolRegistry::tool_definitions(),
        })
        .expect("serialize dup replay"),
    )
    .expect("json value");
    assert_eq!(
        wire_dup["contents"][0]["parts"][0]["functionCall"]["id"],
        "fc-dup"
    );
    assert_eq!(
        wire_dup["contents"][0]["parts"][1]["functionCall"]["id"],
        "fc-dup"
    );
    assert_eq!(
        wire_dup["contents"][1]["parts"][0]["functionResponse"]["id"],
        "fc-dup"
    );
    assert_eq!(
        wire_dup["contents"][1]["parts"][1]["functionResponse"]["id"],
        "fc-dup"
    );
}

#[tokio::test]
async fn model06_agent_loop_preserves_native_executable_code_and_result_on_gemini_replay_while_streaming_display()
 {
    let sse_body = concat!(
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"executableCode\":{\"language\":\"PYTHON\",\"code\":\"print(2+2)\"},\"thoughtSignature\":\"sig-exec-2\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"codeExecutionResult\":{\"outcome\":\"OUTCOME_OK\",\"output\":\"4\\n\"}}]},\"finishReason\":\"STOP\"}]}\n\n"
    )
    .to_owned();

    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse {
        status_line: "200 OK",
        headers: vec![("Content-Type", "text/event-stream")],
        body: sse_body,
    }])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_retries());

    let (events_tx, mut events_rx) = futures::channel::mpsc::unbounded();
    let mut model = ModelConfig::new("gemini-4-neon");
    model.code_execution = true;
    let mut agent = make_gemini_test_agent(client, model, Some(events_tx)).await;

    agent
        .submit_prompt("Run python 2+2", epsilon_proto::PromptMode::Normal)
        .await
        .expect("turn 1");

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = server_task.await.expect("server join");

    // 1. Live DaemonEvent::TurnTextDelta still streamed the human-readable Markdown + result display.
    let mut streamed_deltas = Vec::new();
    while let Ok(ev) = events_rx.try_recv() {
        if let epsilon_proto::DaemonEvent::TurnTextDelta { delta, .. } = ev {
            streamed_deltas.push(delta);
        }
    }
    assert_eq!(
        streamed_deltas,
        vec![
            "```python\nprint(2+2)\n```\n".to_owned(),
            "[code_execution:OUTCOME_OK]\n4\n".to_owned(),
        ]
    );

    // 2. SessionTree JSONL persistence preserves native ExecutableCode and CodeExecutionResult.
    let jsonl = agent.tree().to_jsonl().expect("to_jsonl");
    let reloaded = epsilon_core::SessionTree::from_jsonl(&jsonl).expect("from_jsonl");
    assert_eq!(&reloaded, agent.tree());

    // 3. Replaying through project_model_request -> GenerateContentRequest preserves native
    //    executableCode (with verbatim thoughtSignature) and codeExecutionResult without Markdown.
    let next_req = agent
        .project_model_request()
        .expect("project_model_request");
    let wire_req =
        GenerateContentRequest::from_model_request(&next_req).expect("serialize wire request");
    let wire_json = serde_json::to_value(&wire_req).expect("wire json");

    assert_eq!(
        wire_json["contents"][1]["parts"],
        json!([
            {
                "executableCode": {
                    "language": "PYTHON",
                    "code": "print(2+2)"
                },
                "thoughtSignature": "sig-exec-2"
            },
            {
                "codeExecutionResult": {
                    "outcome": "OUTCOME_OK",
                    "output": "4\n"
                }
            }
        ])
    );
}

#[test]
fn model07_gemini_wire_strips_foreign_openai_reasoning_signatures_and_empty_thoughts() {
    let openai_both = r#"{"id":"rs_1","encrypted_content":"gAAAA_blob"}"#;
    let openai_id_only = r#"{"id":"rs_only"}"#;
    let openai_enc_only = r#"{"encrypted_content":"gAAAA_only"}"#;

    let req = ModelRequest {
        model: ModelConfig::new("gemini-4-neon"),
        system_instruction: None,
        contents: vec![
            ModelMessage {
                role: ModelMessageRole::User,
                parts: vec![ModelPart::Text {
                    text: "hello".to_owned(),
                    thought_signature: None,
                }],
            },
            ModelMessage {
                role: ModelMessageRole::Model,
                parts: vec![
                    // Empty OpenAI signature-only thought must be omitted completely.
                    ModelPart::Thought {
                        text: String::new(),
                        thought_signature: Some(openai_both.to_owned()),
                    },
                    // Non-empty thought with OpenAI signature keeps text, strips signature.
                    ModelPart::Thought {
                        text: "summary text".to_owned(),
                        thought_signature: Some(openai_enc_only.to_owned()),
                    },
                    // Empty text with OpenAI signature must be omitted.
                    ModelPart::Text {
                        text: String::new(),
                        thought_signature: Some(openai_id_only.to_owned()),
                    },
                    // Normal text keeps text, strips foreign OpenAI signature.
                    ModelPart::Text {
                        text: "visible reply".to_owned(),
                        thought_signature: Some(openai_both.to_owned()),
                    },
                    // FunctionCall, ExecutableCode, CodeExecutionResult strip foreign OpenAI sigs.
                    ModelPart::FunctionCall(ToolCall {
                        id: "call_1".to_owned(),
                        tool: CoreTool::Bash,
                        arguments: json!({"command": "echo hi"}),
                        thought_signature: Some(openai_both.to_owned()),
                    }),
                    ModelPart::ExecutableCode {
                        language: "PYTHON".to_owned(),
                        code: "print(1)".to_owned(),
                        thought_signature: Some(openai_both.to_owned()),
                    },
                    ModelPart::CodeExecutionResult {
                        outcome: "OUTCOME_OK".to_owned(),
                        output: Some("1\n".to_owned()),
                        thought_signature: Some(openai_both.to_owned()),
                    },
                    // Native Gemini signature remains intact.
                    ModelPart::Text {
                        text: "native".to_owned(),
                        thought_signature: Some("sig-gemini-native==".to_owned()),
                    },
                ],
            },
        ],
        tools: ToolRegistry::tool_definitions(),
    };

    let wire = GenerateContentRequest::from_model_request(&req).expect("serialize wire");
    let wire_json = serde_json::to_value(&wire).expect("json value");
    let wire_str = wire_json.to_string();
    assert!(!wire_str.contains("rs_1"), "must strip rs_1: {wire_json}");
    assert!(
        !wire_str.contains("gAAAA_blob"),
        "must strip gAAAA_blob: {wire_json}"
    );
    assert!(
        !wire_str.contains("gAAAA_only"),
        "must strip gAAAA_only: {wire_json}"
    );
    assert!(
        !wire_str.contains("rs_only"),
        "must strip rs_only: {wire_json}"
    );
    assert_eq!(
        wire_json["contents"][1]["parts"],
        json!([
            { "text": "summary text", "thought": true },
            { "text": "visible reply" },
            { "functionCall": { "id": "call_1", "name": "bash", "args": { "command": "echo hi" } } },
            { "executableCode": { "language": "PYTHON", "code": "print(1)" } },
            { "codeExecutionResult": { "outcome": "OUTCOME_OK", "output": "1\n" } },
            { "text": "native", "thoughtSignature": "sig-gemini-native==" }
        ])
    );
}
