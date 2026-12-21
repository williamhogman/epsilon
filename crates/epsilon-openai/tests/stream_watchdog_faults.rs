//! Deterministic fault-injection tests for `OpenAiClient`'s per-phase stream stall watchdog,
//! comment-only keepalive cap, `response.output_item.done` phase retention, partial multi-chunk
//! SSE frames, trailing-frame EOF flush, and bounded error-body reads.

use std::time::Duration;

use epsilon_core::{
    ModelClient, ModelMessage, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    StreamWatchdogConfig,
};
use epsilon_openai::{HttpTransportConfig, OpenAiAuth, OpenAiClient, RetryPolicy};
use epsilon_proto::{ModelConfig, ThinkingLevel};
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_request(thinking_level: ThinkingLevel) -> ModelRequest {
    let mut model = ModelConfig::new("gpt-5");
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
    cfg.think_wire_idle_ms = 300;
    cfg.content_idle_ms = 80;
    cfg.tool_args_idle_ms = 80;
    cfg.server_tool_idle_ms = 200;
    cfg.await_done_idle_ms = 50;
    cfg.comment_only_cap_ms = 140;
    cfg
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
}

#[tokio::test]
async fn openai_mid_stream_stall_aborts_cleanly_in_streaming_content() {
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
        let ev1 = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Hello \"}\n\n";
        let ev2 = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"world\"}\n\n";
        socket.write_all(ev1.as_bytes()).await.expect("ev1");
        socket.write_all(ev2.as_bytes()).await.expect("ev2");
        socket.flush().await.expect("flush");
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(fast_watchdog_config());

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream");

    let mut text = String::new();
    let mut err_msg = None;
    let res = tokio::time::timeout(Duration::from_secs(3), async {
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
    assert!(res.is_ok(), "stalled OpenAI SSE stream must abort cleanly");
    assert_eq!(text, "Hello world");
    let err = err_msg.expect("expected stall error");
    assert!(
        err.contains("stalled") && err.contains("StreamingContent"),
        "expected StreamingContent stall error, got: {err}"
    );
}

#[tokio::test]
async fn openai_pre_first_token_and_output_item_done_multi_item_pauses_succeed() {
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
        // Reasoning item completes with `response.output_item.done`.
        let ev_think = concat!(
            "event: response.reasoning_summary_text.delta\n",
            "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"Thinking...\"}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs_1\",\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"Thinking...\"}]}}\n\n",
        );
        socket
            .write_all(ev_think.as_bytes())
            .await
            .expect("ev_think");
        socket.flush().await.expect("flush");
        // Pause 110ms between reasoning `output_item.done` and next message item.
        // Because `await_done_idle_ms = 40ms` and `think_wire_idle_ms = 350ms`, this would have
        // FALSE-ABORTED if `output_item.done` prematurely collapsed phase to `AwaitingDone`!
        tokio::time::sleep(Duration::from_millis(110)).await;
        let ev_done = concat!(
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Final answer\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n",
        );
        socket.write_all(ev_done.as_bytes()).await.expect("ev_done");
        socket.flush().await.expect("flush");
    });

    let mut cfg = fast_watchdog_config();
    cfg.ttft_base_ms = 400;
    cfg.think_wire_idle_ms = 350;
    cfg.content_idle_ms = 60;
    cfg.await_done_idle_ms = 40;
    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_request(ThinkingLevel::High))
        .await
        .expect("open")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("must not false-abort"))
        .collect();
    server.await.expect("server");

    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::TextDelta { text, .. } if text == "Final answer"
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );
}

#[tokio::test]
async fn openai_header_stall_aborts_in_awaiting_first_byte() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let mut cfg = fast_watchdog_config();
    cfg.ttft_base_ms = 100;
    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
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
        Ok(_) => panic!("expected header timeout"),
    };
    assert!(
        err.contains("AwaitingFirstByte") && err.contains("stalled"),
        "expected AwaitingFirstByte stall error, got: {err}"
    );
}

#[tokio::test]
async fn openai_infinite_comment_keepalive_loop_hits_comment_cap() {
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
        let first = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n";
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
    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(cfg);

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open");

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
async fn openai_partial_multi_chunk_sse_frame_does_not_false_abort() {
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
        let payload = concat!(
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"multi-chunk-openai\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_mc\",\"status\":\"completed\",\"output\":[]}}\n\n",
        );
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
    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_progress_emit_interval(Duration::from_millis(20))
        .with_stream_watchdog_config(cfg);

    let events: Vec<ModelStreamEvent> = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open")
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(|ev| ev.expect("partial multi-chunk SSE frame must not false-abort"))
        .collect();
    server.await.expect("server");

    assert!(events.iter().any(|ev| matches!(
        ev,
        ModelStreamEvent::TextDelta { text, .. } if text == "multi-chunk-openai"
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );
}

#[tokio::test]
async fn openai_trailing_frame_flushes_at_eof_and_truncated_stream_fails_closed() {
    // 1. Trailing response.completed frame without final blank line flushes cleanly at EOF.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"flushed\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_eof\",\"status\":\"completed\",\"output\":[]}}"
        );
        socket.write_all(resp.as_bytes()).await.expect("resp");
        socket.shutdown().await.expect("shutdown");
    });

    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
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
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, ModelStreamEvent::Done { .. }))
    );

    // 2. Truncated stream without response.completed fails closed at EOF.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr2 = listener2.local_addr().expect("addr");
    let server2 = tokio::spawn(async move {
        let (mut socket, _) = listener2.accept().await.expect("accept");
        read_http_request(&mut socket).await;
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n"
        );
        socket.write_all(resp.as_bytes()).await.expect("resp");
        socket.shutdown().await.expect("shutdown");
    });

    let auth2 = OpenAiAuth::with_base_url("sk-test", format!("http://{addr2}")).expect("auth");
    let client2 = OpenAiClient::new(auth2)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(fast_watchdog_config());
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
        .expect("truncated stream must fail closed")
        .to_string();
    assert!(
        err.to_ascii_lowercase().contains("ended unexpectedly")
            || err.to_ascii_lowercase().contains("truncated")
            || err.to_ascii_lowercase().contains("prematurely"),
        "expected truncated stream error, got: {err}"
    );
}

#[tokio::test]
async fn openai_hung_502_error_body_read_is_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        read_http_request(&mut socket).await;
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
    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::with_transport_config(auth, transport)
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
async fn openai_blank_line_keepalives_and_split_comments_still_hit_comment_only_cap() {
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
            let first = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n";
            socket.write_all(first.as_bytes()).await.expect("first");
            socket.flush().await.expect("flush");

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

        let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
        let client = OpenAiClient::new(auth)
            .expect("client")
            .with_retry_policy(RetryPolicy::no_retries())
            .with_stream_watchdog_config(fast_watchdog_config());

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
async fn openai_in_order_event_then_comment_in_same_chunk_does_not_false_abort() {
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
        let first = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hello \"}\n\n";
        socket.write_all(first.as_bytes()).await.expect("first");
        socket.flush().await.expect("flush");

        let _ = ready_rx.await;
        let combined = concat!(
            "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"world\"}\n\n",
            ": ping\n",
            "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n",
        );
        socket
            .write_all(combined.as_bytes())
            .await
            .expect("combined");
        socket.flush().await.expect("flush");
        socket.shutdown().await.expect("shutdown");
    });

    let auth = OpenAiAuth::with_base_url("sk-test", format!("http://{addr}")).expect("auth");
    let client = OpenAiClient::new(auth)
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries())
        .with_stream_watchdog_config(fast_watchdog_config());

    let mut stream = client
        .stream_turn(sample_request(ThinkingLevel::Off))
        .await
        .expect("open stream");

    let mut text = String::new();
    while let Some(item) = stream.next().await {
        if let ModelStreamEvent::TextDelta { text: t, .. } = item.expect("first delta must succeed")
        {
            text.push_str(&t);
            break;
        }
    }
    assert_eq!(text, "hello ");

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
