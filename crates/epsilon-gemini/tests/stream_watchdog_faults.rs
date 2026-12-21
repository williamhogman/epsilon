//! Deterministic fault-injection tests for `GeminiClient`'s per-phase stream stall watchdog,
//! comment-only keepalive cap, post-`finishReason` EOF stall, partial multi-chunk frames, and
//! bounded error-body reads.

use std::time::Duration;

use epsilon_core::{
    ModelClient, ModelMessage, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    StreamWatchdogConfig, WatchdogEnforcement,
};
use epsilon_gemini::{GeminiAuth, GeminiClient, HttpTransportConfig, RetryPolicy};
use epsilon_proto::{ModelConfig, ThinkingLevel};
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_request(thinking_level: ThinkingLevel) -> ModelRequest {
    let mut model = ModelConfig::new("gemini-4-neon");
    model.thinking_level = thinking_level;
    ModelRequest {
        model,
        system_instruction: None,
        contents: vec![ModelMessage {
            role: ModelMessageRole::User,
            parts: vec![ModelPart::Text {
                text: "Hello".to_owned(),
                thought_signature: None,
            }],
        }],
        tools: Vec::new(),
    }
}

fn fast_watchdog_config() -> StreamWatchdogConfig {
    let mut cfg = StreamWatchdogConfig::enforced_default();
    cfg.connect_timeout_ms = 2_000;
    cfg.ttft_base_ms = 200;
    cfg.ttft_per_100k_prompt_tokens_ms = 0;
    cfg.ttft_reasoning_bonus_ms.clear();
    cfg.think_wire_idle_ms = 250;
    cfg.content_idle_ms = 80;
    cfg.tool_args_idle_ms = 80;
    cfg.server_tool_idle_ms = 200;
    cfg.await_done_idle_ms = 80;
    cfg.comment_only_cap_ms = 140;
    cfg
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
}

#[tokio::test]
async fn gemini_mid_stream_stall_aborts_cleanly_in_streaming_content() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Cache-Control: no-cache\r\n",
            "Connection: keep-alive\r\n\r\n",
        );
        socket.write_all(headers.as_bytes()).await.expect("headers");
        let chunk1 = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Hello \"}]}}]}\n\n";
        let chunk2 = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"world\"}]}}]}\n\n";
        socket.write_all(chunk1.as_bytes()).await.expect("chunk1");
        socket.write_all(chunk2.as_bytes()).await.expect("chunk2");
        socket.flush().await.expect("flush");
        // Keep TCP socket open and stall silently until client aborts.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let cfg = fast_watchdog_config();
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream");

    let mut text = String::new();
    let mut err_msg = None;
    let deadline = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = stream.next().await {
            match item {
                Ok(ModelStreamEvent::TextDelta { text: t, .. }) => text.push_str(&t),
                Ok(_) => {}
                Err(err) => {
                    err_msg = Some(err.to_string());
                    break;
                }
            }
        }
    })
    .await;

    server.abort();
    assert!(
        deadline.is_ok(),
        "stream must abort quickly instead of hanging"
    );
    assert_eq!(text, "Hello world");
    let err = err_msg.expect("expected stall error");
    assert!(
        err.contains("stalled") && err.contains("StreamingContent"),
        "expected StreamingContent stall error, got: {err}"
    );
}

#[tokio::test]
async fn gemini_pre_first_token_and_thinking_pauses_succeed_without_false_abort() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        // Pause 140ms BEFORE first byte (> content_idle_ms=60ms, < ttft_base_ms=400ms).
        tokio::time::sleep(Duration::from_millis(140)).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
        );
        socket.write_all(headers.as_bytes()).await.expect("headers");
        let think1 = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"Plan \"}]}}]}\n\n";
        socket.write_all(think1.as_bytes()).await.expect("think1");
        socket.flush().await.expect("flush");
        // Pause 120ms between thinking chunks (> content_idle_ms=60ms, < think_wire_idle_ms=350ms).
        tokio::time::sleep(Duration::from_millis(120)).await;
        let think2 = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"done\"}]}}]}\n\n";
        let final_chunk = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Answer\"}]},\"finishReason\":\"STOP\"}]}\n\n";
        socket.write_all(think2.as_bytes()).await.expect("think2");
        socket
            .write_all(final_chunk.as_bytes())
            .await
            .expect("final");
        socket.flush().await.expect("flush");
    });

    let mut cfg = fast_watchdog_config();
    cfg.ttft_base_ms = 400;
    cfg.think_wire_idle_ms = 350;
    cfg.content_idle_ms = 60;
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_request(ThinkingLevel::High))
        .await
        .expect("open stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("healthy stream must not false-abort"))
        .collect();

    server.await.expect("server");
    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::TextDelta { text, .. } if text == "Answer"
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );
}

#[tokio::test]
async fn gemini_header_stall_aborts_in_awaiting_first_byte() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        // Accept connection, read request, never send HTTP response headers.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let mut cfg = fast_watchdog_config();
    cfg.ttft_base_ms = 100;
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let res = tokio::time::timeout(
        Duration::from_secs(3),
        client.stream_turn(sample_request(ThinkingLevel::Off)),
    )
    .await
    .expect("must not hang");
    server.abort();

    let err = match res {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected AwaitingFirstByte header timeout"),
    };
    assert!(
        err.contains("AwaitingFirstByte") && err.contains("stalled"),
        "expected AwaitingFirstByte stall error, got: {err}"
    );
}

#[tokio::test]
async fn gemini_infinite_comment_keepalive_loop_hits_comment_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: keep-alive\r\n\r\n",
        );
        socket.write_all(headers.as_bytes()).await.expect("headers");
        let first = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"start\"}]}}]}\n\n";
        socket.write_all(first.as_bytes()).await.expect("first");
        socket.flush().await.expect("flush");
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if socket.write_all(b": keep-alive\n\n").await.is_err() {
                break;
            }
            if socket.flush().await.is_err() {
                break;
            }
        }
    });

    let mut cfg = fast_watchdog_config();
    cfg.content_idle_ms = 80;
    cfg.comment_only_cap_ms = 140;
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream");

    let mut err_msg = None;
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = stream.next().await {
            if let Err(err) = item {
                err_msg = Some(err.to_string());
                break;
            }
        }
    })
    .await;
    server.abort();
    assert!(res.is_ok(), "comment-only loop must abort cleanly");
    let err = err_msg.expect("expected comment-only cap error");
    assert!(
        err.contains("comment-only keepalive cap"),
        "expected comment-only keepalive cap error, got: {err}"
    );
}

#[tokio::test]
async fn gemini_post_finish_reason_stalled_eof_aborts_in_awaiting_done() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: keep-alive\r\n\r\n",
        );
        socket.write_all(headers.as_bytes()).await.expect("headers");
        let chunk = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Final\"}]},\"finishReason\":\"STOP\"}]}\n\n";
        socket.write_all(chunk.as_bytes()).await.expect("chunk");
        socket.flush().await.expect("flush");
        // Never send EOF or [DONE]: stall in AwaitingDone.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let mut cfg = fast_watchdog_config();
    cfg.content_idle_ms = 500;
    cfg.await_done_idle_ms = 80;
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream");

    let mut err_msg = None;
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(item) = stream.next().await {
            if let Err(err) = item {
                err_msg = Some(err.to_string());
                break;
            }
        }
    })
    .await;
    server.abort();
    assert!(res.is_ok(), "post-finishReason stall must abort cleanly");
    let err = err_msg.expect("expected AwaitingDone stall error");
    assert!(
        err.contains("AwaitingDone") && err.contains("stalled"),
        "expected AwaitingDone stall error, got: {err}"
    );
}

#[tokio::test]
async fn gemini_partial_multi_chunk_sse_frame_does_not_false_abort() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
        );
        socket.write_all(headers.as_bytes()).await.expect("headers");
        // Send a single SSE frame split across 6 small chunks spaced 30ms apart (180ms total >
        // content_idle_ms=80ms) with NO blank line until the very end.
        let payload = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"multi-chunk-ok\"}]},\"finishReason\":\"STOP\"}]}\n\n";
        let bytes = payload.as_bytes();
        let step = bytes.len().div_ceil(6);
        for slice in bytes.chunks(step) {
            socket.write_all(slice).await.expect("slice");
            socket.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    });

    let mut cfg = fast_watchdog_config();
    cfg.ttft_base_ms = 80;
    cfg.content_idle_ms = 80;
    cfg.await_done_idle_ms = 80;
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_progress_emit_interval(Duration::from_millis(20))
        .with_stream_watchdog_config(cfg);

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("partial multi-chunk SSE frame must not false-abort"))
        .collect();
    server.await.expect("server");

    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::TextDelta { text, .. } if text == "multi-chunk-ok"
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );
}

#[tokio::test]
async fn gemini_trailing_sse_frame_flushes_at_eof_and_truncated_stream_fails_closed() {
    // 1. Trailing SSE frame WITHOUT final blank line flushes cleanly at EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"flushed\"}]},\"finishReason\":\"STOP\"}]}"
        );
        socket.write_all(resp.as_bytes()).await.expect("resp");
        socket.shutdown().await.expect("shutdown");
    });

    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(fast_watchdog_config());
    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("ok"))
        .collect();
    server.await.expect("server");
    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::TextDelta { text, .. } if text == "flushed"
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );

    // 2. Truncated stream without finishReason fails closed at EOF.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr2 = listener2.local_addr().expect("addr");
    let server2 = tokio::spawn(async move {
        let (mut socket, _) = listener2.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"partial\"}]}}]}\n\n"
        );
        socket.write_all(resp.as_bytes()).await.expect("resp");
        socket.shutdown().await.expect("shutdown");
    });

    let auth2 = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr2}"));
    let client2 = GeminiClient::new(auth2)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(
            fast_watchdog_config().with_enforcement(WatchdogEnforcement::Enforce),
        );
    let items: Vec<_> = client2
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open")
        .collect()
        .await;
    server2.await.expect("server2");
    let err = items
        .into_iter()
        .find_map(|r| r.err())
        .expect("truncated stream without finishReason must fail closed")
        .to_string();
    assert!(
        err.to_ascii_lowercase().contains("truncated")
            || err.to_ascii_lowercase().contains("prematurely")
            || err.to_ascii_lowercase().contains("finishreason"),
        "expected truncated stream error, got: {err}"
    );
}

#[tokio::test]
async fn gemini_hung_502_error_body_read_is_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        // 502 with Content-Length: 10000, but never sends the body!
        let resp = concat!(
            "HTTP/1.1 502 Bad Gateway\r\n",
            "Content-Type: text/plain\r\n",
            "Content-Length: 10000\r\n\r\n"
        );
        socket.write_all(resp.as_bytes()).await.expect("resp");
        socket.flush().await.expect("flush");
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let transport = HttpTransportConfig {
        error_body_read_timeout: Duration::from_millis(100),
        ..HttpTransportConfig::default()
    };
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::with_transport_config(auth, transport)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());

    let res = tokio::time::timeout(
        Duration::from_secs(3),
        client.stream_turn(sample_request(ThinkingLevel::Off)),
    )
    .await
    .expect("hung 502 error body must not block forever");
    server.abort();
    let err = match res {
        Err(e) => e.to_string(),
        Ok(_) => panic!("expected 502 error"),
    };
    assert!(
        err.contains("HTTP 502"),
        "expected HTTP 502 error, got: {err}"
    );
}

#[tokio::test]
async fn gemini_blank_line_keepalives_and_split_comments_still_hit_comment_only_cap() {
    for (label, mode) in [("blank-lines", 0u8), ("split-comments", 1u8)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            read_http_request(&mut socket).await;
            let headers = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "Connection: keep-alive\r\n\r\n",
            );
            socket.write_all(headers.as_bytes()).await.expect("headers");
            let first = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"hi\"}]}}]}\n\n";
            socket.write_all(first.as_bytes()).await.expect("first");
            socket.flush().await.expect("flush");

            // Continuously send blank-line keepalives OR split `:` comment chunks faster than
            // `content_idle_ms` (80ms) so wire silence never triggers, while never delivering any
            // semantic SSE event. Must hit `comment_only_cap_ms` (140ms).
            for i in 0..40 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                if mode == 0 {
                    let blank: &[u8] = if i % 2 == 0 { b"\r\n" } else { b"\n" };
                    if socket.write_all(blank).await.is_err() {
                        break;
                    }
                } else {
                    if socket.write_all(b": ").await.is_err() {
                        break;
                    }
                    let _ = socket.flush().await;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    if socket.write_all(b"ping\n").await.is_err() {
                        break;
                    }
                }
                if socket.flush().await.is_err() {
                    break;
                }
            }
        });

        let cfg = fast_watchdog_config();
        let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
        let client = GeminiClient::new(auth)
            .expect("client")
            .with_retry_policy(RetryPolicy::no_retries())
            .with_stream_watchdog_config(cfg);

        let mut stream = client
            .stream_turn(sample_request(ThinkingLevel::Off))
            .await
            .expect("open stream");

        let mut err_msg = None;
        let bounded = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(item) = stream.next().await {
                if let Err(err) = item {
                    err_msg = Some(err.to_string());
                    break;
                }
            }
        })
        .await;

        server.abort();
        assert!(
            bounded.is_ok(),
            "{label}: stream must abort on comment_only_cap_ms instead of hanging"
        );
        let err = err_msg.expect("expected comment-only cap abort error");
        assert!(
            err.contains("comment-only keepalive cap"),
            "{label}: expected comment-only keepalive cap error, got: {err}"
        );
    }
}

#[tokio::test]
async fn gemini_in_order_event_then_comment_in_same_chunk_does_not_false_abort() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let headers = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
        );
        socket.write_all(headers.as_bytes()).await.expect("headers");
        let first = "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"hello \"}]}}]}\n\n";
        socket.write_all(first.as_bytes()).await.expect("first");
        socket.flush().await.expect("flush");

        // Wait until client has consumed the first delta, then send a single TCP chunk containing
        // `[Event(TextDelta), Comment(": ping"), Event(finishReason=STOP)]` together.
        let _ = ready_rx.await;
        let combined = concat!(
            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"world\"}]}}]}\n\n",
            ": ping\n",
            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[]},\"finishReason\":\"STOP\"}]}\n\n",
        );
        socket
            .write_all(combined.as_bytes())
            .await
            .expect("combined");
        socket.flush().await.expect("flush");
        socket.shutdown().await.expect("shutdown");
    });

    let cfg = fast_watchdog_config(); // content_idle_ms = 80, comment_only_cap_ms = 140
    let auth = GeminiAuth::api_key_with_base_url("test-key", format!("http://{addr}"));
    let client = GeminiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream");

    // Consume the first TextDelta so watchdog enters StreamingContent at t ~= 0.
    let mut text = String::new();
    while let Some(item) = stream.next().await {
        if let ModelStreamEvent::TextDelta { text: t, .. } = item.expect("first delta must succeed")
        {
            text.push_str(&t);
            break;
        }
    }
    assert_eq!(text, "hello ");

    // Have the server push `[Event(TextDelta("world")), Comment(": ping"), STOP]` into the kernel
    // socket buffer, then wait past `comment_only_cap_ms` (140ms) before polling again so the
    // biased `select!` reads the ready chunk right past `comment_only_cap_ms`.
    ready_tx.send(()).expect("signal server");
    tokio::time::sleep(Duration::from_millis(180)).await;

    let mut saw_done = false;
    while let Some(item) = stream.next().await {
        match item.expect("in-order TextDelta before Comment must NOT false-abort") {
            ModelStreamEvent::TextDelta { text: t, .. } => text.push_str(&t),
            ModelStreamEvent::Done { .. } => saw_done = true,
            _ => {}
        }
    }
    server.await.expect("server join");
    assert_eq!(text, "hello world");
    assert!(saw_done);
}
