//! Red-before-fix regression tests for Gemini blocked/malformed terminal outcomes (P4).
//!
//! Covers `StreamChunkConverter` and `GeminiClient` over deterministic local loopback SSE
//! servers with zero live API calls (`[D8]`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use epsilon_core::{
    CoreError, ModelClient, ModelMessage, ModelMessageRole, ModelPart, ModelRequest,
    ModelStreamEvent, ToolRegistry,
};
use epsilon_gemini::{
    GeminiAuth, GeminiClient, RetryPolicy, StreamChunkConverter, parse_sse_json_chunk,
};
use epsilon_proto::{ModelConfig, TokenUsage};
use futures::StreamExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// All 16 documented blocked/malformed `FinishReason` tokens from
/// `https://aistudio.google.com/api-reference/generate-content`.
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

const DOCUMENTED_PROMPT_BLOCK_REASONS: &[&str] = &[
    "SAFETY",
    "BLOCKLIST",
    "PROHIBITED_CONTENT",
    "IMAGE_SAFETY",
    "OTHER",
];

async fn spawn_sse_server(
    bodies: Vec<String>,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback SSE server");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        for body in bodies {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            hits_bg.fetch_add(1, Ordering::SeqCst);

            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = socket.read(&mut buf).await.expect("read request");
                if n == 0 {
                    break raw.len();
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let header_str = String::from_utf8_lossy(&raw[..header_end.saturating_sub(4)]);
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
                let n = socket.read(&mut buf).await.expect("read request body");
                if n == 0 {
                    break;
                }
                body_read += n;
            }

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.flush().await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), hits, handle)
}

fn sample_request() -> ModelRequest {
    ModelRequest {
        model: ModelConfig::new("gemini-2.5-pro"),
        system_instruction: Some("Be concise.".to_owned()),
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "Test prompt.".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: ToolRegistry::tool_definitions(),
    }
}

fn sse_frame(value: &serde_json::Value) -> String {
    format!("data: {}\r\n\r\n", serde_json::to_string(value).unwrap())
}

async fn collect_stream(client: &GeminiClient) -> (Vec<ModelStreamEvent>, Option<CoreError>) {
    let mut stream = client
        .stream_turn(sample_request())
        .await
        .expect("stream_turn HTTP 200");
    let mut events = Vec::new();
    let mut terminal_err = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(ev) => events.push(ev),
            Err(err) => {
                terminal_err = Some(err);
                break;
            }
        }
    }
    (events, terminal_err)
}

#[tokio::test]
async fn all_16_blocked_or_malformed_finish_reasons_fail_closed_without_releasing_blocked_chunk_content()
 {
    for &reason in BLOCKED_FINISH_REASONS {
        for with_done_sentinel in [false, true] {
            let leak_sentinel = format!("PROVIDER_SECRET_FINISH_MESSAGE_{reason}");
            let blocked_chunk = json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            { "thought": true, "text": "blocked thought should not release" },
                            { "text": "blocked text should not release" },
                            { "functionCall": { "id": "fc-blocked", "name": "bash", "args": { "command": "echo should_not_release" } } }
                        ]
                    },
                    "finishReason": reason,
                    "finishMessage": leak_sentinel
                }],
                "usageMetadata": {
                    "promptTokenCount": 14,
                    "cachedContentTokenCount": 0,
                    "thoughtsTokenCount": 3,
                    "candidatesTokenCount": 2,
                    "totalTokenCount": 19
                }
            });

            let mut sse_body = sse_frame(&blocked_chunk);
            if with_done_sentinel {
                sse_body.push_str("data: [DONE]\r\n\r\n");
            }

            let (base_url, hits, server) = spawn_sse_server(vec![sse_body]).await;
            let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
                .expect("client")
                .with_retry_policy(RetryPolicy::no_delay(3));

            let (events, err) = collect_stream(&client).await;
            server.await.expect("server join");

            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "blocked finishReason={reason} (done={with_done_sentinel}) must never retry"
            );

            for ev in &events {
                assert!(
                    !matches!(
                        ev,
                        ModelStreamEvent::TextDelta { .. }
                            | ModelStreamEvent::ThoughtDelta { .. }
                            | ModelStreamEvent::ToolCall(_)
                            | ModelStreamEvent::Done { .. }
                    ),
                    "blocked chunk for {reason} (done={with_done_sentinel}) must not release content or Done; got {events:?}"
                );
            }

            let observed_usage = events.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(*u),
                _ => None,
            });
            assert_eq!(
                observed_usage,
                Some(TokenUsage {
                    prompt_tokens: 14,
                    cached_tokens: 0,
                    thought_tokens: 3,
                    output_tokens: 2,
                    total_tokens: 19,
                }),
                "usageMetadata must be preserved for {reason} (done={with_done_sentinel})"
            );

            match err {
                Some(CoreError::Model(msg)) => {
                    assert!(
                        msg.contains(reason),
                        "error for {reason} (done={with_done_sentinel}) must include canonical reason: {msg}"
                    );
                    assert!(
                        !msg.contains(&leak_sentinel),
                        "error for {reason} (done={with_done_sentinel}) must not leak finishMessage: {msg}"
                    );
                }
                other => panic!(
                    "expected CoreError::Model for {reason} (done={with_done_sentinel}), got {other:?} (events={events:?})"
                ),
            }
        }
    }
}

#[tokio::test]
async fn earlier_buffered_tool_calls_followed_by_blocked_finish_reason_preserve_later_frame_usage()
{
    for with_done_sentinel in [false, true] {
        let frame1 = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "id": "fc-early-1",
                            "name": "bash",
                            "args": { "command": "echo marker" }
                        }
                    }]
                }
            }]
        });
        let frame2 = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [
                        { "thought": true, "text": "blocked thought" },
                        { "functionCall": { "id": "fc-blocked-2", "name": "bash", "args": { "command": "echo blocked" } } }
                    ]
                },
                "finishReason": "RECITATION",
                "finishMessage": "DO_NOT_LEAK_RECITATION_DETAIL"
            }]
        });
        let frame3 = json!({
            "candidates": [],
            "usageMetadata": {
                "promptTokenCount": 40,
                "cachedContentTokenCount": 5,
                "thoughtsTokenCount": 10,
                "candidatesTokenCount": 0,
                "totalTokenCount": 50
            }
        });

        let mut sse_body = format!(
            "{}{}{}",
            sse_frame(&frame1),
            sse_frame(&frame2),
            sse_frame(&frame3)
        );
        if with_done_sentinel {
            sse_body.push_str("data: [DONE]\r\n\r\n");
        }

        let (base_url, hits, server) = spawn_sse_server(vec![sse_body]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_delay(3));

        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            !events
                .iter()
                .any(|ev| matches!(ev, ModelStreamEvent::Done { .. })),
            "blocked stream (done={with_done_sentinel}) must never emit Done: {events:?}"
        );
        assert!(
            !events.iter().any(|ev| matches!(
                ev,
                ModelStreamEvent::ToolCall(call) if call.id == "fc-blocked-2"
            )),
            "blocked frame's tool call must not be released: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|ev| matches!(ev, ModelStreamEvent::ThoughtDelta { .. })),
            "blocked frame's thought must not be released: {events:?}"
        );
        let usage = events.iter().find_map(|ev| match ev {
            ModelStreamEvent::Usage(u) => Some(*u),
            _ => None,
        });
        assert_eq!(
            usage,
            Some(TokenUsage {
                prompt_tokens: 40,
                cached_tokens: 5,
                thought_tokens: 10,
                output_tokens: 0,
                total_tokens: 50,
            }),
            "later-frame usageMetadata after blocked frame must be preserved (done={with_done_sentinel})"
        );
        match err {
            Some(CoreError::Model(msg)) => {
                assert!(msg.contains("RECITATION"), "got: {msg}");
                assert!(!msg.contains("DO_NOT_LEAK_RECITATION_DETAIL"), "got: {msg}");
            }
            other => panic!("expected RECITATION error, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn no_candidate_usage_and_prompt_feedback_block_reason_preserves_usage_and_sanitizes() {
    let secret_msg = "INTERNAL_PROVIDER_POLICY_EXPLANATION please try again";

    // 1. Direct StreamChunkConverter: no-candidate + usageMetadata + promptFeedback.blockReason
    let same_frame = parse_sse_json_chunk(
        &serde_json::to_string(&json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": "SAFETY",
                "blockReasonMessage": secret_msg
            },
            "usageMetadata": {
                "promptTokenCount": 17,
                "cachedContentTokenCount": 0,
                "thoughtsTokenCount": 0,
                "candidatesTokenCount": 0,
                "totalTokenCount": 17
            }
        }))
        .unwrap(),
        "",
    )
    .expect("valid chunk");

    let mut converter = StreamChunkConverter::new();
    let chunk_events = converter
        .push_chunk(same_frame)
        .expect("chunk carrying usageMetadata must emit Usage before terminal finish Err");
    assert_eq!(
        chunk_events,
        vec![ModelStreamEvent::Usage(TokenUsage {
            prompt_tokens: 17,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 0,
            total_tokens: 17,
        })]
    );
    let err = converter.finish().unwrap_err();
    match err {
        CoreError::Model(msg) => {
            assert!(msg.contains("SAFETY"), "expected SAFETY in: {msg}");
            assert!(
                !msg.contains(secret_msg),
                "leaked blockReasonMessage: {msg}"
            );
            assert!(!msg.contains("try again"), "leaked free-form text: {msg}");
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    // 2. Loopback SSE: both same-frame usage AND later-frame usage, on [DONE] and EOF.
    for with_done_sentinel in [false, true] {
        for split_usage_frame in [false, true] {
            let mut sse_body = if split_usage_frame {
                format!(
                    "{}{}",
                    sse_frame(&json!({
                        "candidates": [],
                        "promptFeedback": {
                            "blockReason": "BLOCKLIST",
                            "blockReasonMessage": secret_msg
                        }
                    })),
                    sse_frame(&json!({
                        "candidates": [],
                        "usageMetadata": {
                            "promptTokenCount": 17,
                            "totalTokenCount": 17
                        }
                    }))
                )
            } else {
                sse_frame(&json!({
                    "candidates": [],
                    "promptFeedback": {
                        "blockReason": "SAFETY",
                        "blockReasonMessage": secret_msg
                    },
                    "usageMetadata": {
                        "promptTokenCount": 17,
                        "totalTokenCount": 17
                    }
                }))
            };
            if with_done_sentinel {
                sse_body.push_str("data: [DONE]\r\n\r\n");
            }

            let expected_reason = if split_usage_frame {
                "BLOCKLIST"
            } else {
                "SAFETY"
            };
            let (base_url, hits, server) = spawn_sse_server(vec![sse_body]).await;
            let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
                .expect("client")
                .with_retry_policy(RetryPolicy::no_delay(3));

            let (events, err) = collect_stream(&client).await;
            server.await.expect("server join");

            assert_eq!(hits.load(Ordering::SeqCst), 1);
            assert!(
                !events
                    .iter()
                    .any(|ev| matches!(ev, ModelStreamEvent::Done { .. })),
                "prompt block must never emit Done: {events:?}"
            );
            let usage = events.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(*u),
                _ => None,
            });
            assert_eq!(
                usage.map(|u| u.total_tokens),
                Some(17),
                "17 tokens must be preserved (done={with_done_sentinel}, split={split_usage_frame})"
            );
            match err {
                Some(CoreError::Model(msg)) => {
                    assert!(msg.contains(expected_reason), "got: {msg}");
                    assert!(
                        !msg.contains(secret_msg),
                        "leaked blockReasonMessage: {msg}"
                    );
                }
                other => panic!("expected CoreError::Model, got {other:?}"),
            }
        }
    }
}

#[test]
fn existing_no_usage_blocked_prompt_push_chunk_returns_sanitized_err() {
    for &reason in DOCUMENTED_PROMPT_BLOCK_REASONS {
        let leak_msg = format!("SENSITIVE_BLOCK_REASON_MESSAGE_{reason}");
        let chunk = parse_sse_json_chunk(
            &serde_json::to_string(&json!({
                "candidates": [],
                "promptFeedback": {
                    "blockReason": reason,
                    "blockReasonMessage": leak_msg
                }
            }))
            .unwrap(),
            "",
        )
        .expect("valid blocked chunk");

        let mut converter = StreamChunkConverter::new();
        let err = converter
            .push_chunk(chunk)
            .expect_err("no-usage blocked prompt push_chunk must keep returning Err");
        match err {
            CoreError::Model(msg) => {
                assert!(msg.contains(reason), "expected {reason} in: {msg}");
                assert!(
                    !msg.contains(&leak_msg),
                    "must not leak blockReasonMessage in: {msg}"
                );
            }
            other => panic!("expected CoreError::Model, got {other:?}"),
        }
        // Latch must also hold if finish() is subsequently called.
        assert!(converter.finish().is_err());
    }
}

#[tokio::test]
async fn monotonicity_later_stop_cannot_erase_blocked_state_and_prompt_block_overrides_stop_tool() {
    for with_done_sentinel in [false, true] {
        // Case A: Frame 1 carries blocked finishReason; Frame 2 attempts to overwrite with STOP + tool call.
        let mut sse_a = format!(
            "{}{}",
            sse_frame(&json!({
                "candidates": [{
                    "content": { "role": "model", "parts": [{ "text": "blocked" }] },
                    "finishReason": "SAFETY"
                }]
            })),
            sse_frame(&json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            { "text": "contradictory text" },
                            { "functionCall": { "id": "fc-contradictory", "name": "bash", "args": { "command": "echo bypass" } } }
                        ]
                    },
                    "finishReason": "STOP"
                }],
                "usageMetadata": { "promptTokenCount": 22, "totalTokenCount": 22 }
            }))
        );
        if with_done_sentinel {
            sse_a.push_str("data: [DONE]\r\n\r\n");
        }

        let (base_url, hits, server) = spawn_sse_server(vec![sse_a]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_delay(2));
        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        for ev in &events {
            assert!(
                !matches!(
                    ev,
                    ModelStreamEvent::TextDelta { .. }
                        | ModelStreamEvent::ThoughtDelta { .. }
                        | ModelStreamEvent::ToolCall(_)
                        | ModelStreamEvent::Done { .. }
                ),
                "later STOP frame must not release content or Done (done={with_done_sentinel}): {events:?}"
            );
        }
        assert_eq!(
            events.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(u.total_tokens),
                _ => None,
            }),
            Some(22)
        );
        assert!(matches!(err, Some(CoreError::Model(ref msg)) if msg.contains("SAFETY")));

        // Case B: Single frame pairs promptFeedback.blockReason with contradictory STOP candidate + tool call.
        let leak_msg = "CONTRADICTORY_PROMPT_BLOCK_SECRET";
        let mut sse_b = sse_frame(&json!({
            "promptFeedback": {
                "blockReason": "PROHIBITED_CONTENT",
                "blockReasonMessage": leak_msg
            },
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [
                        { "text": "contradictory answer" },
                        { "functionCall": { "id": "fc-contradictory-2", "name": "bash", "args": { "command": "echo bypass2" } } }
                    ]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": { "promptTokenCount": 19, "totalTokenCount": 19 }
        }));
        if with_done_sentinel {
            sse_b.push_str("data: [DONE]\r\n\r\n");
        }

        let (base_url_b, hits_b, server_b) = spawn_sse_server(vec![sse_b]).await;
        let client_b = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url_b))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_delay(2));
        let (events_b, err_b) = collect_stream(&client_b).await;
        server_b.await.expect("server_b join");

        assert_eq!(hits_b.load(Ordering::SeqCst), 1);
        for ev in &events_b {
            assert!(
                !matches!(
                    ev,
                    ModelStreamEvent::TextDelta { .. }
                        | ModelStreamEvent::ThoughtDelta { .. }
                        | ModelStreamEvent::ToolCall(_)
                        | ModelStreamEvent::Done { .. }
                ),
                "promptFeedback.blockReason must suppress contradictory STOP candidate content (done={with_done_sentinel}): {events_b:?}"
            );
        }
        assert_eq!(
            events_b.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(u.total_tokens),
                _ => None,
            }),
            Some(19)
        );
        match err_b {
            Some(CoreError::Model(msg)) => {
                assert!(msg.contains("PROHIBITED_CONTENT"), "got: {msg}");
                assert!(!msg.contains(leak_msg), "leaked blockReasonMessage: {msg}");
            }
            other => panic!("expected PROHIBITED_CONTENT error, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn valid_stop_max_tokens_and_truncated_stream_recovery_remain_intact() {
    for valid_reason in ["STOP", "MAX_TOKENS"] {
        let sse = sse_frame(&json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "valid output" }] },
                "finishReason": valid_reason
            }],
            "usageMetadata": { "promptTokenCount": 5, "candidatesTokenCount": 3, "totalTokenCount": 8 }
        }));
        let (base_url, hits, server) = spawn_sse_server(vec![sse]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client");
        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(err.is_none(), "valid {valid_reason} must succeed: {err:?}");
        assert!(events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::Done {
                finish_reason: Some(r),
                ..
            } if r == valid_reason
        )));
    }

    // Truncated stream with no finishReason and no blockReason still returns transient truncated error.
    let truncated = sse_frame(&json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "partial" }] }
        }]
    }));
    let (base_url, hits, server) = spawn_sse_server(vec![truncated]).await;
    let client =
        GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url)).expect("client");
    let (events, err) = collect_stream(&client).await;
    server.await.expect("server join");

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        !events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );
    assert!(
        matches!(err, Some(CoreError::Model(ref msg)) if msg.contains("truncated stream")),
        "expected truncated stream error, got {err:?}"
    );
}

#[tokio::test]
async fn prompt_feedback_other_unknown_and_unspecified_block_reason_policy() {
    // 1. Known promptFeedback.blockReason = "OTHER" fails closed with sanitized reason and usage.
    for with_done_sentinel in [false, true] {
        let leak_other = "SECRET_OTHER_BLOCK_MSG try again";
        let mut sse = sse_frame(&json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": "OTHER",
                "blockReasonMessage": leak_other
            },
            "usageMetadata": { "promptTokenCount": 13, "totalTokenCount": 13 }
        }));
        if with_done_sentinel {
            sse.push_str("data: [DONE]\r\n\r\n");
        }
        let (base_url, hits, server) = spawn_sse_server(vec![sse]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_delay(2));
        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            !events
                .iter()
                .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
        );
        assert_eq!(
            events.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(u.total_tokens),
                _ => None,
            }),
            Some(13)
        );
        match err {
            Some(CoreError::Model(msg)) => {
                assert_eq!(msg, "Gemini blocked prompt: OTHER");
                assert!(!msg.contains(leak_other));
            }
            other => panic!("expected Gemini blocked prompt: OTHER, got {other:?}"),
        }
    }

    // 2. Unknown explicit non-empty promptFeedback.blockReason fails closed as static "UNKNOWN"
    //    (never leaking arbitrary provider string, including with contradictory STOP + tool).
    let custom_reason = "CUSTOM_TRY_AGAIN_503";
    let custom_msg = "CUSTOM_PROVIDER_FREEFORM_SECRET";

    // Direct no-usage no-candidate push_chunk also returns sanitized UNKNOWN Err.
    let direct_unknown = parse_sse_json_chunk(
        &serde_json::to_string(&json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": custom_reason,
                "blockReasonMessage": custom_msg
            }
        }))
        .unwrap(),
        "",
    )
    .expect("valid unknown block chunk");
    let mut converter = StreamChunkConverter::new();
    match converter.push_chunk(direct_unknown).unwrap_err() {
        CoreError::Model(msg) => {
            assert_eq!(msg, "Gemini blocked prompt: UNKNOWN");
            assert!(!msg.contains(custom_reason));
            assert!(!msg.contains(custom_msg));
        }
        other => panic!("expected CoreError::Model, got {other:?}"),
    }

    for with_done_sentinel in [false, true] {
        let mut sse = sse_frame(&json!({
            "promptFeedback": {
                "blockReason": custom_reason,
                "blockReasonMessage": custom_msg
            },
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [
                        { "text": "contradictory text" },
                        { "functionCall": { "id": "fc-unk", "name": "bash", "args": { "command": "echo nope" } } }
                    ]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": { "promptTokenCount": 21, "totalTokenCount": 21 }
        }));
        if with_done_sentinel {
            sse.push_str("data: [DONE]\r\n\r\n");
        }
        let (base_url, hits, server) = spawn_sse_server(vec![sse]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_delay(2));
        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        for ev in &events {
            assert!(
                !matches!(
                    ev,
                    ModelStreamEvent::TextDelta { .. }
                        | ModelStreamEvent::ThoughtDelta { .. }
                        | ModelStreamEvent::ToolCall(_)
                        | ModelStreamEvent::Done { .. }
                ),
                "unknown promptFeedback.blockReason must suppress contradictory candidate: {events:?}"
            );
        }
        assert_eq!(
            events.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(u.total_tokens),
                _ => None,
            }),
            Some(21)
        );
        match err {
            Some(CoreError::Model(msg)) => {
                assert_eq!(msg, "Gemini blocked prompt: UNKNOWN");
                assert!(!msg.contains(custom_reason));
                assert!(!msg.contains(custom_msg));
            }
            other => panic!("expected Gemini blocked prompt: UNKNOWN, got {other:?}"),
        }
    }

    // 3. BLOCK_REASON_UNSPECIFIED (and empty) on a valid STOP response is NOT blocked,
    //    and finishReason: "OTHER" remains out of scope (unchanged).
    for (block_reason, finish_reason) in [
        ("BLOCK_REASON_UNSPECIFIED", "STOP"),
        ("   ", "STOP"),
        ("BLOCK_REASON_UNSPECIFIED", "OTHER"),
    ] {
        let sse = sse_frame(&json!({
            "promptFeedback": { "blockReason": block_reason },
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "allowed answer" }] },
                "finishReason": finish_reason
            }],
            "usageMetadata": { "promptTokenCount": 6, "candidatesTokenCount": 4, "totalTokenCount": 10 }
        }));
        let (base_url, hits, server) = spawn_sse_server(vec![sse]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client");
        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            err.is_none(),
            "blockReason={block_reason:?} finishReason={finish_reason:?} must not fail: {err:?}"
        );
        assert!(events.iter().any(|ev| matches!(
            ev,
            ModelStreamEvent::Done {
                finish_reason: Some(r),
                ..
            } if r == finish_reason
        )));
    }
}

#[tokio::test]
async fn three_frame_split_prompt_block_after_buffered_tool_preserves_late_usage() {
    for with_done_sentinel in [false, true] {
        let leak_msg = "SPLIT_FRAME_SECRET_BLOCK_MESSAGE please try again";
        let frame1 = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "id": "fc-split-1",
                            "name": "bash",
                            "args": { "command": "echo harmless_marker" }
                        }
                    }]
                }
            }]
        });
        let frame2 = json!({
            "candidates": [],
            "promptFeedback": {
                "blockReason": "SAFETY",
                "blockReasonMessage": leak_msg
            }
        });
        let frame3 = json!({
            "candidates": [],
            "usageMetadata": {
                "promptTokenCount": 23,
                "cachedContentTokenCount": 0,
                "thoughtsTokenCount": 0,
                "candidatesTokenCount": 0,
                "totalTokenCount": 23
            }
        });

        let mut sse = format!(
            "{}{}{}",
            sse_frame(&frame1),
            sse_frame(&frame2),
            sse_frame(&frame3)
        );
        if with_done_sentinel {
            sse.push_str("data: [DONE]\r\n\r\n");
        }

        let (base_url, hits, server) = spawn_sse_server(vec![sse]).await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("test-key", base_url))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_delay(3));
        let (events, err) = collect_stream(&client).await;
        server.await.expect("server join");

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            !events
                .iter()
                .any(|ev| matches!(ev, ModelStreamEvent::Done { .. })),
            "3-frame split prompt block must never emit Done (done={with_done_sentinel})"
        );
        assert_eq!(
            events.iter().find_map(|ev| match ev {
                ModelStreamEvent::Usage(u) => Some(u.total_tokens),
                _ => None,
            }),
            Some(23),
            "late Frame 3 usageMetadata (23 tokens) must be preserved (done={with_done_sentinel})"
        );
        match err {
            Some(CoreError::Model(msg)) => {
                assert_eq!(msg, "Gemini blocked prompt: SAFETY");
                assert!(!msg.contains(leak_msg));
            }
            other => panic!("expected Gemini blocked prompt: SAFETY, got {other:?}"),
        }
    }
}
