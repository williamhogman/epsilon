//! Loopback security and functional integration tests for `epsilon-web` (`[D55]`, `PR-08`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use epsilon_proto::{
    DaemonEvent, EventEnvelope, EventScope, RpcRequest, RpcResponse, ServerFrame, SessionId,
    SessionState,
};
use epsilon_web::{
    BoxedDaemonStream, CapabilityToken, DaemonStreamConnector, WebServer, WebServerConfig,
    WebServerError,
};
use futures::{SinkExt, StreamExt};
use http::StatusCode;
use http::header::{AUTHORIZATION, COOKIE, ORIGIN};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::oneshot;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::http::HeaderValue;

/// Minimal raw HTTP/1.1 GET helper returning `(status_code, headers_lower, body)`.
async fn http_get(
    addr: SocketAddr,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
    let mut req = format!("GET {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = raw[split + 4..].to_vec();
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, head.to_ascii_lowercase(), body)
}

fn ws_request(url: &str, origin: Option<&str>, bearer: Option<&str>) -> http::Request<()> {
    let mut req = url.into_client_request().expect("valid ws url");
    if let Some(o) = origin {
        req.headers_mut()
            .insert(ORIGIN, HeaderValue::from_str(o).expect("origin header"));
    }
    if let Some(tok) = bearer {
        req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).expect("auth header"),
        );
    }
    req
}

async fn assert_ws_rejected_status(req: http::Request<()>, expected: StatusCode) {
    let err = connect_async(req)
        .await
        .expect_err("WS upgrade must fail closed");
    match err {
        WsError::Http(resp) => assert_eq!(
            resp.status(),
            expected,
            "unexpected HTTP status on rejected WS upgrade"
        ),
        other => panic!("expected HTTP {expected}, got {other:?}"),
    }
}

#[tokio::test]
async fn non_loopback_bind_is_rejected_fail_closed() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let cfg = WebServerConfig::loopback(0, sock)
        .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let err = match WebServer::bind(cfg).await {
        Err(err) => err,
        Ok(_) => panic!("0.0.0.0 bind must fail closed"),
    };
    assert!(matches!(err, WebServerError::NonLoopbackBindForbidden(_)));
}

#[tokio::test]
async fn http_bootstrap_enforces_token_security_headers_and_wasm_magic() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let cfg = WebServerConfig::loopback(0, sock).without_wasm();
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let tok = server.token().expose_secret().to_owned();

    // Missing token -> 401
    let (status, headers, _) = http_get(addr, "/", &[]).await;
    assert_eq!(status, 401);
    assert!(headers.contains("www-authenticate: bearer"));

    // Wrong token -> 401
    let (status, _, _) = http_get(addr, "/?token=wrong", &[]).await;
    assert_eq!(status, 401);

    // Valid query token -> 200 with security headers
    let (status, headers, body) = http_get(addr, &format!("/?token={tok}"), &[]).await;
    assert_eq!(status, 200);
    assert!(headers.contains("x-frame-options: deny"));
    assert!(headers.contains("x-content-type-options: nosniff"));
    assert!(headers.contains("cache-control: no-store"));
    assert!(headers.contains("content-security-policy:"));
    assert!(String::from_utf8_lossy(&body).contains("/app.js"));

    // Valid Bearer header -> 200
    let auth_val = format!("Bearer {tok}");
    let (status, _, _) = http_get(addr, "/", &[("Authorization", &auth_val)]).await;
    assert_eq!(status, 200);

    // Unavailable WASM -> fail-closed 503 with diagnostic
    let (status, _, body) = http_get(addr, "/epsilon_web_ui.wasm", &[]).await;
    assert_eq!(status, 503);
    assert!(String::from_utf8_lossy(&body).contains("wasm32-unknown-unknown"));
    server.shutdown().await;

    // Corrupt (non-\0asm) WASM bytes -> fail-closed 503
    let bad_cfg = WebServerConfig::loopback(0, dir.path().join("daemon2.sock"))
        .with_wasm_bytes(b"not-a-wasm-binary".to_vec());
    let bad_server = WebServer::bind(bad_cfg).await.expect("bind");
    let (status, _, _) = http_get(bad_server.addr(), "/epsilon_web_ui.wasm", &[]).await;
    assert_eq!(status, 503);
    bad_server.shutdown().await;

    // Valid \0asm header -> 200 application/wasm
    let good_wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    let ok_cfg = WebServerConfig::loopback(0, dir.path().join("daemon3.sock"))
        .with_wasm_bytes(good_wasm.clone());
    let ok_server = WebServer::bind(ok_cfg).await.expect("bind");
    let (status, headers, body) = http_get(ok_server.addr(), "/epsilon_web_ui.wasm", &[]).await;
    assert_eq!(status, 200);
    assert!(headers.contains("content-type: application/wasm"));
    assert_eq!(body, good_wasm);
    ok_server.shutdown().await;
}

#[tokio::test]
async fn websocket_rejects_missing_wrong_token_and_cswsh_origins_before_touching_daemon() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&sock).expect("bind mock unix socket");
    let daemon_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&daemon_hits);
    let daemon_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let server = WebServer::bind(WebServerConfig::loopback(0, &sock).without_wasm())
        .await
        .expect("bind");
    let port = server.port();
    let valid_origin = format!("http://127.0.0.1:{port}");
    let tok = server.token().expose_secret().to_owned();
    let ws_base = server.ws_url();
    let ws_with_tok = format!("{ws_base}?token={tok}");

    // 1. Missing token -> 401
    assert_ws_rejected_status(
        ws_request(&ws_base, Some(&valid_origin), None),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    // 2. Wrong query token -> 401
    assert_ws_rejected_status(
        ws_request(&format!("{ws_base}?token=0000"), Some(&valid_origin), None),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    // 3. Wrong bearer token -> 401
    assert_ws_rejected_status(
        ws_request(&ws_base, Some(&valid_origin), Some("bad-bearer")),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    // 4. Cross-origin https://evil.example -> 403
    assert_ws_rejected_status(
        ws_request(&ws_with_tok, Some("https://evil.example"), None),
        StatusCode::FORBIDDEN,
    )
    .await;

    // 5. Wrong-port Origin: http://127.0.0.1:9999 -> 403
    let wrong_port = if port == 9999 { 9998 } else { 9999 };
    assert_ws_rejected_status(
        ws_request(
            &ws_with_tok,
            Some(&format!("http://127.0.0.1:{wrong_port}")),
            None,
        ),
        StatusCode::FORBIDDEN,
    )
    .await;

    // 6. Subdomain spoof Origin -> 403
    assert_ws_rejected_status(
        ws_request(
            &ws_with_tok,
            Some(&format!("http://localhost.evil.example:{port}")),
            None,
        ),
        StatusCode::FORBIDDEN,
    )
    .await;

    // 7. Missing Origin header on WS upgrade -> 403
    assert_ws_rejected_status(ws_request(&ws_with_tok, None, None), StatusCode::FORBIDDEN).await;

    // 8. Valid session cookie + cross-origin or missing Origin -> 403 before touching daemon!
    let cookie_pair = format!("{}={tok}", epsilon_web::auth::SESSION_COOKIE_NAME);
    assert_ws_rejected_status(
        ws_request_with_cookie(
            &ws_base,
            Some("https://evil.example"),
            Some(&cookie_pair),
            None,
        ),
        StatusCode::FORBIDDEN,
    )
    .await;
    assert_ws_rejected_status(
        ws_request_with_cookie(&ws_base, None, Some(&cookie_pair), None),
        StatusCode::FORBIDDEN,
    )
    .await;

    // Mock daemon socket was NEVER contacted by any rejected request!
    assert_eq!(daemon_hits.load(Ordering::SeqCst), 0);

    server.shutdown().await;
    daemon_task.abort();
}

async fn spawn_mock_rpc_daemon(
    sock: &Path,
) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
    let listener = UnixListener::bind(sock).expect("bind mock unix daemon");
    let (eof_tx, eof_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut eof_tx = Some(eof_tx);
        while let Ok((stream, _)) = listener.accept().await {
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => {
                        if let Some(tx) = eof_tx.take() {
                            let _ = tx.send(());
                        }
                        break;
                    }
                    Ok(_) => {
                        let req: RpcRequest =
                            serde_json::from_str(line.trim()).expect("valid forwarded RpcRequest");
                        let resp = ServerFrame::Response(RpcResponse::ok(
                            req.id.clone(),
                            json!({ "echo_method": req.method, "ok": true }),
                        ));
                        let mut out = serde_json::to_string(&resp).unwrap();
                        out.push('\n');
                        write_half.write_all(out.as_bytes()).await.unwrap();

                        // Also push a streaming DaemonEvent back to verify bidirectional multiplexing!
                        let ev = ServerFrame::event(EventEnvelope {
                            seq: 42,
                            scope: EventScope::Session(SessionId::from("sess-bridge")),
                            event: DaemonEvent::SessionStateChanged {
                                session_id: SessionId::from("sess-bridge"),
                                state: SessionState::Streaming,
                            },
                        });
                        let mut ev_line = serde_json::to_string(&ev).unwrap();
                        ev_line.push('\n');
                        write_half.write_all(ev_line.as_bytes()).await.unwrap();
                        write_half.flush().await.unwrap();
                    }
                }
            }
        }
    });
    (handle, eof_rx)
}

#[tokio::test]
async fn authenticated_ws_bridges_rpc_and_streaming_events_and_cleans_up_on_disconnect() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let (daemon_task, eof_rx) = spawn_mock_rpc_daemon(&sock).await;

    let server = WebServer::bind(
        WebServerConfig::loopback(0, &sock)
            .with_token(CapabilityToken::from_secret("abcdef0123456789").unwrap())
            .without_wasm(),
    )
    .await
    .expect("bind");
    let port = server.port();

    // Connect with valid Origin: http://localhost:<port> + Authorization: Bearer
    let req = ws_request(
        &server.ws_url(),
        Some(&format!("http://localhost:{port}")),
        Some("abcdef0123456789"),
    );
    let (mut ws, resp) = connect_async(req).await.expect("valid WS upgrade");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    // Send JSON-RPC request
    let rpc = RpcRequest::new(7u64, "session.list", json!({}));
    ws.send(Message::Text(serde_json::to_string(&rpc).unwrap().into()))
        .await
        .expect("send rpc");

    // Expect RpcResponse frame
    let first = ws.next().await.expect("response frame").expect("ok ws msg");
    let first_text = first.into_text().expect("text frame");
    let decoded_resp: ServerFrame = serde_json::from_str(&first_text).expect("valid ServerFrame");
    match decoded_resp {
        ServerFrame::Response(r) => {
            assert_eq!(r.id, rpc.id);
            assert_eq!(r.result().unwrap()["echo_method"], json!("session.list"));
        }
        other => panic!("expected Response, got {other:?}"),
    }

    // Expect streamed DaemonEvent frame
    let second = ws.next().await.expect("event frame").expect("ok ws msg");
    let second_text = second.into_text().expect("text frame");
    let decoded_ev: ServerFrame = serde_json::from_str(&second_text).expect("valid ServerFrame");
    match decoded_ev {
        ServerFrame::Event(env) => {
            assert_eq!(env.seq, 42);
            assert!(matches!(
                env.event,
                DaemonEvent::SessionStateChanged {
                    state: SessionState::Streaming,
                    ..
                }
            ));
        }
        other => panic!("expected Event, got {other:?}"),
    }

    // Close WebSocket -> daemon Unix stream MUST observe EOF cleanly (zero leaked tasks!).
    ws.close(None).await.expect("close ws");
    drop(ws);
    tokio::time::timeout(Duration::from_secs(2), eof_rx)
        .await
        .expect("daemon must see EOF promptly after WS disconnect")
        .expect("eof signal");

    // Active connection counter drops back to 0.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while server.active_connections() != 0 && tokio::time::Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
    assert_eq!(server.active_connections(), 0);

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn bridge_rejects_oversized_frames_and_binary_frames_fail_closed_pr08() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&sock).expect("bind mock daemon");
    let daemon_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            if let Ok(n) = reader.read_line(&mut line).await
                && n > 0
                && line.contains("trigger_huge_reply")
            {
                // Daemon sends an oversized 4 KiB frame (above our test's 1024-byte limit).
                let huge = format!("{}\n", "x".repeat(4096));
                let _ = write_half.write_all(huge.as_bytes()).await;
                let _ = write_half.flush().await;
            }
        }
    });

    // Configure 1024-byte max_frame_bytes to verify PR-08 enforcement fast and deterministically.
    let server = WebServer::bind(
        WebServerConfig::loopback(0, &sock)
            .with_max_frame_bytes(1024)
            .without_wasm(),
    )
    .await
    .expect("bind");
    let port = server.port();
    let url = format!(
        "{}?token={}",
        server.ws_url(),
        server.token().expose_secret()
    );
    let origin = format!("http://127.0.0.1:{port}");

    // 1. Oversized client->daemon text frame fails closed!
    let (mut ws1, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws1");
    let oversized_req =
        RpcRequest::new(1u64, "session.prompt", json!({ "text": "a".repeat(2048) }));
    let _ = ws1
        .send(Message::Text(
            serde_json::to_string(&oversized_req).unwrap().into(),
        ))
        .await;
    let next1 = tokio::time::timeout(Duration::from_secs(2), ws1.next())
        .await
        .expect("server must close oversized connection promptly");
    assert!(
        matches!(next1, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
        "expected close/error on oversized client frame, got {next1:?}"
    );

    // 2. Oversized daemon->client line fails closed!
    let (mut ws2, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws2");
    let trigger = RpcRequest::new(2u64, "trigger_huge_reply", json!({}));
    ws2.send(Message::Text(
        serde_json::to_string(&trigger).unwrap().into(),
    ))
    .await
    .expect("send trigger");
    let next2 = tokio::time::timeout(Duration::from_secs(2), ws2.next())
        .await
        .expect("server must close on oversized daemon frame");
    assert!(
        matches!(next2, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
        "expected close/error on oversized daemon frame, got {next2:?}"
    );

    // 3. Binary WebSocket frame fails closed!
    let (mut ws3, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws3");
    ws3.send(Message::Binary(vec![1, 2, 3, 4].into()))
        .await
        .expect("send binary");
    let next3 = tokio::time::timeout(Duration::from_secs(2), ws3.next())
        .await
        .expect("server must close on binary frame");
    assert!(
        matches!(next3, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
        "expected close/error on binary frame, got {next3:?}"
    );

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn bridge_rejects_malformed_jsonrpc_newline_injection_and_missing_daemon() {
    let dir = TempDir::new().unwrap();
    let missing_sock = dir.path().join("does-not-exist.sock");

    // 1. Missing daemon socket fails closed with 502 Bad Gateway BEFORE 101 upgrade.
    let no_daemon_server =
        WebServer::bind(WebServerConfig::loopback(0, &missing_sock).without_wasm())
            .await
            .expect("bind");
    let nd_port = no_daemon_server.port();
    let nd_url = format!(
        "{}?token={}",
        no_daemon_server.ws_url(),
        no_daemon_server.token().expose_secret()
    );
    assert_ws_rejected_status(
        ws_request(&nd_url, Some(&format!("http://127.0.0.1:{nd_port}")), None),
        StatusCode::BAD_GATEWAY,
    )
    .await;
    assert_eq!(no_daemon_server.active_connections(), 0);
    no_daemon_server.shutdown().await;

    // 2. Malformed JSON-RPC and newline-injection frames fail closed without forwarding.
    let sock = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&sock).expect("bind mock daemon");
    let forwarded_lines = Arc::new(AtomicUsize::new(0));
    let fwd_clone = Arc::clone(&forwarded_lines);
    let daemon_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while let Ok(n) = reader.read_line(&mut line).await {
                if n == 0 {
                    break;
                }
                fwd_clone.fetch_add(1, Ordering::SeqCst);
                line.clear();
            }
        }
    });

    let server = WebServer::bind(WebServerConfig::loopback(0, &sock).without_wasm())
        .await
        .expect("bind");
    let port = server.port();
    let url = format!(
        "{}?token={}",
        server.ws_url(),
        server.token().expose_secret()
    );
    let origin = format!("http://127.0.0.1:{port}");

    // Embedded newline framing injection -> closed fail-closed
    let (mut ws1, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws1");
    ws1.send(Message::Text(
        "{\"id\":1,\"method\":\"session.list\",\"params\":{}}\n{\"id\":2,\"method\":\"session.list\",\"params\":{}}".into(),
    ))
    .await
    .expect("send injection");
    let next1 = tokio::time::timeout(Duration::from_secs(2), ws1.next())
        .await
        .expect("must close on newline injection");
    assert!(matches!(
        next1,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    // Malformed RpcRequest (missing required `method` field; ADR 0024 tolerates unknown fields) -> closed fail-closed
    let (mut ws2, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws2");
    ws2.send(Message::Text(r#"{"id":1,"params":{}}"#.into()))
        .await
        .expect("send malformed");
    let next2 = tokio::time::timeout(Duration::from_secs(2), ws2.next())
        .await
        .expect("must close on malformed RpcRequest");
    assert!(matches!(
        next2,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    server.shutdown().await;
    daemon_task.abort();
    assert_eq!(forwarded_lines.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bridge_handles_fragmented_large_daemon_line_with_concurrent_ws_frames_and_rejects_multichunk_overflow()
 {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&sock).expect("bind mock daemon");

    // Payload > 16 KiB (~20 KiB serialized JSON-RPC response) under a 24 KiB frame cap.
    let large_payload = "0123456789abcdef".repeat(1280); // 20,480 bytes
    let expected_resp =
        ServerFrame::Response(RpcResponse::ok(99u64, json!({ "blob": large_payload })));
    let serialized_valid = format!("{}\n", serde_json::to_string(&expected_resp).unwrap());
    assert!(
        serialized_valid.len() > 16 * 1024,
        "valid fragmented line must exceed 16 KiB"
    );
    let max_frame_bytes = 24 * 1024;
    assert!(serialized_valid.len() < max_frame_bytes);

    let daemon_valid_line = serialized_valid.clone();
    let daemon_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let valid_line = daemon_valid_line.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut req_line = String::new();
                while let Ok(n) = reader.read_line(&mut req_line).await {
                    if n == 0 {
                        break;
                    }
                    let req: RpcRequest = serde_json::from_str(req_line.trim()).unwrap();
                    req_line.clear();

                    if req.method == "start_fragmented_valid" {
                        // Split the >16 KiB JSON-RPC line into 4 chunks and gate each chunk
                        // on receiving a client Text RPC request through the bridge so
                        // `tokio::select!` MUST cancel `next_line` mid-line on both Ping
                        // and Text frames.
                        let bytes = valid_line.as_bytes();
                        let chunk_size = bytes.len() / 4;
                        let chunks = [
                            &bytes[..chunk_size],
                            &bytes[chunk_size..chunk_size * 2],
                            &bytes[chunk_size * 2..chunk_size * 3],
                            &bytes[chunk_size * 3..],
                        ];
                        for (idx, chunk) in chunks.iter().enumerate() {
                            if write_half.write_all(chunk).await.is_err()
                                || write_half.flush().await.is_err()
                            {
                                return;
                            }
                            if idx + 1 < chunks.len() {
                                // Wait for the next Text RPC frame from client before sending
                                // the next chunk of the same JSON-RPC line.
                                let mut gate_line = String::new();
                                match reader.read_line(&mut gate_line).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => {
                                        let gate_req: RpcRequest =
                                            serde_json::from_str(gate_line.trim()).unwrap();
                                        assert_eq!(gate_req.method, format!("next_chunk_{idx}"));
                                    }
                                }
                            }
                        }
                    } else if req.method == "start_fragmented_oversized" {
                        // Send 7 x 4 KiB = 28 KiB (> 24 KiB max_frame_bytes) with NO newline,
                        // gating each chunk on a client Text RPC request so every individual
                        // chunk is well below the limit while the cumulative line overflows.
                        let chunk = vec![b'z'; 4096];
                        for idx in 0..7 {
                            if write_half.write_all(&chunk).await.is_err()
                                || write_half.flush().await.is_err()
                            {
                                return;
                            }
                            if idx < 6 {
                                let mut gate_line = String::new();
                                match reader.read_line(&mut gate_line).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => {}
                                }
                            }
                        }
                        let _ = write_half.write_all(b"\n").await;
                        let _ = write_half.flush().await;
                    }
                }
            });
        }
    });

    let server = WebServer::bind(
        WebServerConfig::loopback(0, &sock)
            .with_max_frame_bytes(max_frame_bytes)
            .without_wasm(),
    )
    .await
    .expect("bind");
    let port = server.port();
    let url = format!(
        "{}?token={}",
        server.ws_url(),
        server.token().expose_secret()
    );
    let origin = format!("http://127.0.0.1:{port}");

    // 1. Valid >16 KiB fragmented daemon JSON-RPC line interleaved with WS Ping + Text frames.
    let (mut ws1, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws1");
    ws1.send(Message::Text(
        serde_json::to_string(&RpcRequest::new(1u64, "start_fragmented_valid", json!({})))
            .unwrap()
            .into(),
    ))
    .await
    .expect("trigger valid fragmented line");

    for idx in 0..3usize {
        // Send a WebSocket Ping and await its Pong, then send a Text RPC frame to unlock the
        // next chunk of the fragmented daemon line.
        let ping_payload = format!("ping-{idx}").into_bytes();
        ws1.send(Message::Ping(ping_payload.clone().into()))
            .await
            .expect("send ping");
        let pong = tokio::time::timeout(Duration::from_secs(2), ws1.next())
            .await
            .expect("pong timeout")
            .expect("pong stream item")
            .expect("pong ok");
        assert_eq!(pong, Message::Pong(ping_payload.into()));

        ws1.send(Message::Text(
            serde_json::to_string(&RpcRequest::new(
                (idx + 10) as u64,
                format!("next_chunk_{idx}"),
                json!({}),
            ))
            .unwrap()
            .into(),
        ))
        .await
        .expect("send chunk gate text");
    }

    let frame = tokio::time::timeout(Duration::from_secs(2), ws1.next())
        .await
        .expect("fragmented line timeout")
        .expect("fragmented line item")
        .expect("fragmented line ok");
    let text = frame.into_text().expect("text frame");
    let decoded: ServerFrame =
        serde_json::from_str(&text).expect("full >16 KiB JSON-RPC line must arrive intact");
    assert_eq!(decoded, expected_resp);

    ws1.close(None).await.expect("close ws1");

    // 2. Oversized multi-chunk daemon line interleaved with WS Ping + Text frames fails closed!
    let (mut ws2, _) = connect_async(ws_request(&url, Some(&origin), None))
        .await
        .expect("connect ws2");
    ws2.send(Message::Text(
        serde_json::to_string(&RpcRequest::new(
            2u64,
            "start_fragmented_oversized",
            json!({}),
        ))
        .unwrap()
        .into(),
    ))
    .await
    .expect("trigger oversized fragmented line");

    let mut closed_fail_closed = false;
    for idx in 0..7usize {
        if ws2
            .send(Message::Ping(format!("ovf-{idx}").into_bytes().into()))
            .await
            .is_err()
        {
            closed_fail_closed = true;
            break;
        }
        match tokio::time::timeout(Duration::from_secs(2), ws2.next())
            .await
            .expect("ws2 response timeout")
        {
            Some(Ok(Message::Pong(_))) => {
                // Still below limit; send Text RPC to release next 4 KiB chunk.
                if ws2
                    .send(Message::Text(
                        serde_json::to_string(&RpcRequest::new(
                            (idx + 100) as u64,
                            format!("ovf_next_{idx}"),
                            json!({}),
                        ))
                        .unwrap()
                        .into(),
                    ))
                    .await
                    .is_err()
                {
                    closed_fail_closed = true;
                    break;
                }
            }
            Some(Ok(Message::Close(frame))) => {
                if let Some(cf) = frame {
                    assert_eq!(
                        cf.code,
                        tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Size
                    );
                }
                closed_fail_closed = true;
                break;
            }
            None | Some(Err(_)) => {
                closed_fail_closed = true;
                break;
            }
            other => panic!("unexpected frame during multi-chunk overflow: {other:?}"),
        }
    }
    if !closed_fail_closed {
        // All 7 x 4 KiB chunks (28 KiB > 24 KiB) have been unlocked; the bridge must
        // now close the WebSocket fail-closed with CloseCode::Size.
        match tokio::time::timeout(Duration::from_secs(2), ws2.next())
            .await
            .expect("ws2 final close timeout")
        {
            Some(Ok(Message::Close(frame))) => {
                if let Some(cf) = frame {
                    assert_eq!(
                        cf.code,
                        tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Size
                    );
                }
                closed_fail_closed = true;
            }
            None | Some(Err(_)) => {
                closed_fail_closed = true;
            }
            other => panic!("expected Close(Size) after 28 KiB multi-chunk line, got {other:?}"),
        }
    }
    assert!(
        closed_fail_closed,
        "oversized multi-chunk daemon line must fail closed even when interleaved with Ping/Text frames"
    );

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn csp_allows_inline_data_images_while_preserving_strict_directives_and_offline_assets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = WebServerConfig::loopback(0, tmp.path().join("daemon.sock"));
    let server = WebServer::bind(cfg).await.expect("bind");
    let port = server.port();

    let (status, headers, index_body) = http_get(
        server.addr(),
        &format!("/?token={}", server.token().expose_secret()),
        &[],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        headers.contains("default-src 'none'"),
        "missing hardened default-src 'none' in CSP: {headers}"
    );
    assert!(
        headers.contains("script-src 'self' 'wasm-unsafe-eval'"),
        "missing script-src in CSP: {headers}"
    );
    assert!(
        headers.contains("style-src 'self'"),
        "missing strict style-src 'self' in CSP: {headers}"
    );
    assert!(
        headers.contains("img-src 'self' data: blob:"),
        "missing img-src 'self' data: blob: in CSP for image previews: {headers}"
    );
    assert!(
        headers.contains("font-src 'self'"),
        "missing font-src 'self' in CSP: {headers}"
    );
    assert!(
        headers.contains(&format!(
            "connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}"
        )),
        "missing loopback connect-src in CSP: {headers}"
    );
    assert!(
        headers.contains("object-src 'none'"),
        "missing object-src 'none' in CSP: {headers}"
    );
    assert!(
        headers.contains("base-uri 'none'"),
        "missing base-uri 'none' in CSP: {headers}"
    );
    assert!(
        headers.contains("form-action 'none'"),
        "missing form-action 'none' in CSP: {headers}"
    );
    assert!(
        headers.contains("frame-ancestors 'none'"),
        "missing frame-ancestors 'none' in CSP: {headers}"
    );
    assert!(
        headers.contains("cross-origin-opener-policy: same-origin"),
        "missing COOP header: {headers}"
    );
    assert!(
        headers.contains("cross-origin-resource-policy: same-origin"),
        "missing CORP header: {headers}"
    );
    assert!(
        headers.contains("permissions-policy: camera=()"),
        "missing Permissions-Policy header: {headers}"
    );

    let (css_status, _, css_body) = http_get(server.addr(), "/style.css", &[]).await;
    assert_eq!(css_status, 200);
    let (js_status, _, js_body) = http_get(server.addr(), "/app.js", &[]).await;
    assert_eq!(js_status, 200);

    // 100% offline assets: zero external CDN links, zero eval / new Function.
    for (name, body) in [
        ("index.html", index_body),
        ("style.css", css_body),
        ("app.js", js_body),
    ] {
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("http://") && !text.contains("https://"),
            "{name} must not reference external URLs or CDNs"
        );
        assert!(
            !text.contains("eval(") && !text.contains("new Function("),
            "{name} must not use dynamic code evaluation"
        );
    }

    server.shutdown().await;
}

#[tokio::test]
async fn custom_duplex_stream_connector_bridges_rpc_events_and_holds_guard_without_unix_socket() {
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;

    struct GuardFlag(Arc<AtomicBool>);
    impl Drop for GuardFlag {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    struct DuplexConnector {
        guard_alive: Arc<AtomicBool>,
        open_count: Arc<AtomicUsize>,
    }

    impl DaemonStreamConnector for DuplexConnector {
        fn open_stream(
            &self,
        ) -> Pin<Box<dyn Future<Output = io::Result<BoxedDaemonStream>> + Send + '_>> {
            let guard_alive = Arc::clone(&self.guard_alive);
            let open_count = Arc::clone(&self.open_count);
            Box::pin(async move {
                open_count.fetch_add(1, Ordering::SeqCst);
                let (client_side, daemon_side) = tokio::io::duplex(64 * 1024);

                tokio::spawn(async move {
                    let (read_half, mut write_half) = tokio::io::split(daemon_side);
                    let mut lines = BufReader::new(read_half).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let req: RpcRequest = serde_json::from_str(&line).expect("valid rpc req");
                        let resp = ServerFrame::Response(RpcResponse::ok(
                            req.id.clone(),
                            json!({ "ok": true, "transport": "in_memory_duplex", "method": req.method }),
                        ));
                        let mut encoded = serde_json::to_vec(&resp).expect("encode resp");
                        encoded.push(b'\n');
                        if write_half.write_all(&encoded).await.is_err() {
                            break;
                        }
                        if req.method == "events.subscribe" {
                            let ev = ServerFrame::event(EventEnvelope {
                                seq: 7,
                                scope: EventScope::Global,
                                event: DaemonEvent::SessionStateChanged {
                                    session_id: SessionId::from("sess-mesh-duplex"),
                                    state: SessionState::Streaming,
                                },
                            });
                            let mut ev_bytes = serde_json::to_vec(&ev).expect("encode ev");
                            ev_bytes.push(b'\n');
                            if write_half.write_all(&ev_bytes).await.is_err() {
                                break;
                            }
                        }
                        let _ = write_half.flush().await;
                    }
                });

                guard_alive.store(true, Ordering::SeqCst);
                let (reader, writer) = tokio::io::split(client_side);
                Ok(BoxedDaemonStream {
                    reader: Box::new(reader),
                    writer: Box::new(writer),
                    _guard: Some(Box::new(GuardFlag(guard_alive))),
                })
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let nonexistent_sock = tmp.path().join("does-not-exist-daemon.sock");
    let guard_alive = Arc::new(AtomicBool::new(false));
    let open_count = Arc::new(AtomicUsize::new(0));
    let connector = Arc::new(DuplexConnector {
        guard_alive: Arc::clone(&guard_alive),
        open_count: Arc::clone(&open_count),
    });

    let cfg = WebServerConfig::loopback(0, &nonexistent_sock)
        .without_wasm()
        .with_stream_connector(connector)
        .with_initial_target_node("orcrist");
    assert_eq!(cfg.initial_target_node.as_deref(), Some("orcrist"));
    let dbg_str = format!("{cfg:?}");
    assert!(
        !dbg_str.contains(cfg.token.expose_secret()),
        "WebServerConfig Debug must redact token"
    );

    let server = WebServer::bind(cfg).await.expect("bind");
    let origin = format!("http://127.0.0.1:{}", server.port());
    let req = ws_request(
        &server.ws_url(),
        Some(&origin),
        Some(server.token().expose_secret()),
    );
    let (mut ws, _resp) = connect_async(req)
        .await
        .expect("WS upgrade via DuplexConnector must succeed without Unix socket");

    assert_eq!(open_count.load(Ordering::SeqCst), 1);
    assert!(
        guard_alive.load(Ordering::SeqCst),
        "BoxedDaemonStream::_guard must remain alive while WS bridge is active"
    );

    // 1. Unary RPC over in-memory duplex connector.
    ws.send(Message::Text(
        serde_json::to_string(&RpcRequest::new("1", "daemon.ping", json!({})))
            .unwrap()
            .into(),
    ))
    .await
    .expect("send ping");
    let reply_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("reply timeout")
        .expect("ws item")
        .expect("ws ok");
    let Message::Text(reply_text) = reply_msg else {
        panic!("expected text reply, got {reply_msg:?}");
    };
    let reply_frame: ServerFrame = serde_json::from_str(reply_text.as_str()).expect("parse frame");
    match reply_frame {
        ServerFrame::Response(resp) => {
            let result = resp.result().expect("ok result");
            assert_eq!(result["ok"], true);
            assert_eq!(result["transport"], "in_memory_duplex");
            assert_eq!(result["method"], "daemon.ping");
        }
        other => panic!("expected Response frame, got {other:?}"),
    }

    // 2. Live event streaming over in-memory duplex connector.
    ws.send(Message::Text(
        serde_json::to_string(&RpcRequest::new(
            "2",
            "events.subscribe",
            json!({ "scope": "global", "since_seq": 0 }),
        ))
        .unwrap()
        .into(),
    ))
    .await
    .expect("send subscribe");

    let mut saw_resp = false;
    let mut saw_event = false;
    for _ in 0..2 {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("stream frame timeout")
            .expect("ws item")
            .expect("ws ok");
        let Message::Text(text) = msg else {
            panic!("expected text frame, got {msg:?}");
        };
        match serde_json::from_str::<ServerFrame>(text.as_str()).expect("parse frame") {
            ServerFrame::Response(r) if r.id == "2".into() => saw_resp = true,
            ServerFrame::Event(env) if env.seq == 7 => saw_event = true,
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert!(
        saw_resp && saw_event,
        "must receive both subscribe response and live event"
    );
    assert!(guard_alive.load(Ordering::SeqCst));

    // 3. Closing WebSocket tears down bridge and drops _guard cleanly.
    let _ = ws.close(None).await;
    drop(ws);
    tokio::time::timeout(Duration::from_secs(2), async {
        while guard_alive.load(Ordering::SeqCst) || server.active_connections() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("_guard must be dropped promptly on WS disconnect");

    server.shutdown().await;
}

#[tokio::test]
async fn failing_stream_connector_returns_bad_gateway_fail_closed() {
    use std::future::Future;
    use std::io;
    use std::pin::Pin;

    struct FailingConnector;
    impl DaemonStreamConnector for FailingConnector {
        fn open_stream(
            &self,
        ) -> Pin<Box<dyn Future<Output = io::Result<BoxedDaemonStream>> + Send + '_>> {
            Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "peer offline",
                ))
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let cfg = WebServerConfig::loopback(0, tmp.path().join("unused.sock"))
        .without_wasm()
        .with_stream_connector(Arc::new(FailingConnector));
    let server = WebServer::bind(cfg).await.expect("bind");
    let origin = format!("http://127.0.0.1:{}", server.port());
    let req = ws_request(
        &server.ws_url(),
        Some(&origin),
        Some(server.token().expose_secret()),
    );
    assert_ws_rejected_status(req, StatusCode::BAD_GATEWAY).await;
    server.shutdown().await;
}

/// Raw HTTP/1.1 GET helper preserving exact header value casing (for `Set-Cookie` / `ETag` checks).
async fn http_get_exact(
    addr: SocketAddr,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
    let mut req = format!("GET {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = raw[split + 4..].to_vec();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, headers, body)
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn ws_request_with_cookie(
    url: &str,
    origin: Option<&str>,
    cookie: Option<&str>,
    bearer: Option<&str>,
) -> http::Request<()> {
    let mut req = ws_request(url, origin, bearer);
    if let Some(c) = cookie {
        req.headers_mut()
            .insert(COOKIE, HeaderValue::from_str(c).expect("cookie header"));
    }
    req
}

#[tokio::test]
async fn session_cookie_enables_f5_reload_with_strict_precedence_and_cswsh_protection() {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("daemon.sock");
    let (daemon_task, _eof_rx) = spawn_mock_rpc_daemon(&sock).await;

    let server = WebServer::bind(WebServerConfig::loopback(0, &sock).without_wasm())
        .await
        .expect("bind");
    let addr = server.addr();
    let port = server.port();
    let tok = server.token().expose_secret().to_owned();
    let cookie_pair = format!("{}={tok}", epsilon_web::auth::SESSION_COOKIE_NAME);

    // 1. Authenticated GET /?token=<valid> returns 200 OK with HttpOnly; SameSite=Strict; Path=/
    let (status, headers, body) = http_get_exact(addr, &format!("/?token={tok}"), &[]).await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("/app.js"));
    let set_cookie = find_header(&headers, "set-cookie").expect("Set-Cookie header on GET /");
    assert!(
        set_cookie.contains(&cookie_pair),
        "Set-Cookie must carry epsilon_session token: {set_cookie}"
    );
    assert!(
        set_cookie.contains("HttpOnly"),
        "missing HttpOnly: {set_cookie}"
    );
    assert!(
        set_cookie.contains("SameSite=Strict"),
        "missing SameSite=Strict: {set_cookie}"
    );
    assert!(
        set_cookie.contains("Path=/"),
        "missing Path=/: {set_cookie}"
    );
    assert!(
        !set_cookie.contains("Secure"),
        "plain loopback HTTP must omit Secure attribute: {set_cookie}"
    );
    assert_eq!(find_header(&headers, "cache-control"), Some("no-store"));

    // 1b. Proxied HTTPS request adds `; Secure`.
    let (https_status, https_headers, _) = http_get_exact(
        addr,
        &format!("/?token={tok}"),
        &[("X-Forwarded-Proto", "https")],
    )
    .await;
    assert_eq!(https_status, 200);
    let https_cookie =
        find_header(&https_headers, "set-cookie").expect("Set-Cookie on HTTPS GET /");
    assert!(
        https_cookie.contains("; Secure"),
        "HTTPS request should include Secure cookie flag: {https_cookie}"
    );

    // 2. Subsequent F5 reload: GET / with Cookie only (no ?token=) returns 200 OK.
    let (reload_status, _, reload_body) =
        http_get_exact(addr, "/", &[("Cookie", &cookie_pair)]).await;
    assert_eq!(reload_status, 200);
    assert!(String::from_utf8_lossy(&reload_body).contains("/app.js"));

    // 3. Fail-closed precedence: wrong/empty ?token= or wrong Authorization with valid Cookie -> 401!
    let (wrong_q_status, _, _) =
        http_get_exact(addr, "/?token=wrong", &[("Cookie", &cookie_pair)]).await;
    assert_eq!(wrong_q_status, 401);

    let (empty_q_status, _, _) =
        http_get_exact(addr, "/?token=", &[("Cookie", &cookie_pair)]).await;
    assert_eq!(empty_q_status, 401);

    let (wrong_auth_status, _, _) = http_get_exact(
        addr,
        "/",
        &[("Authorization", "Bearer wrong"), ("Cookie", &cookie_pair)],
    )
    .await;
    assert_eq!(wrong_auth_status, 401);

    // Valid ?token= overrides a stale cookie from an earlier launch and refreshes Set-Cookie.
    let (refresh_status, refresh_headers, _) = http_get_exact(
        addr,
        &format!("/?token={tok}"),
        &[("Cookie", "epsilon_session=stale_old_token")],
    )
    .await;
    assert_eq!(refresh_status, 200);
    assert!(
        find_header(&refresh_headers, "set-cookie")
            .expect("refreshed Set-Cookie")
            .contains(&cookie_pair)
    );

    // 4. Malformed or duplicate epsilon_session cookies -> 401 Unauthorized.
    let dup_cookie = format!("{cookie_pair}; {cookie_pair}");
    for bad_cookie in [
        dup_cookie.as_str(),
        "epsilon_session=",
        "epsilon_session",
        "epsilon_session=bad value",
        "epsilon_session=wrong_token",
        "other=1; foo=2",
    ] {
        let (bad_status, _, _) = http_get_exact(addr, "/", &[("Cookie", bad_cookie)]).await;
        assert_eq!(
            bad_status, 401,
            "GET / with bad/missing Cookie {bad_cookie:?} must fail closed with 401"
        );
    }

    // 5. WebSocket upgrade with valid Cookie + valid same-origin Origin -> 101 Switching Protocols!
    let valid_origin = format!("http://127.0.0.1:{port}");
    let ws_ok_req = ws_request_with_cookie(
        &server.ws_url(),
        Some(&valid_origin),
        Some(&cookie_pair),
        None,
    );
    let (mut ws, resp) = connect_async(ws_ok_req)
        .await
        .expect("cookie-authenticated same-origin WS upgrade must succeed");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    // Confirm bridged JSON-RPC actually flows over cookie-authenticated WS.
    let rpc = RpcRequest::new(11u64, "daemon.ping", json!({}));
    ws.send(Message::Text(serde_json::to_string(&rpc).unwrap().into()))
        .await
        .expect("send rpc over cookie ws");
    let reply = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("rpc reply timeout")
        .expect("ws frame")
        .expect("ws ok");
    let decoded: ServerFrame =
        serde_json::from_str(&reply.into_text().expect("text")).expect("valid frame");
    assert!(matches!(decoded, ServerFrame::Response(r) if r.id == rpc.id));
    let _ = ws.close(None).await;

    // 6. CRITICAL CSWSH PROTECTION: valid Cookie + cross-origin Origin -> 403 Forbidden!
    assert_ws_rejected_status(
        ws_request_with_cookie(
            &server.ws_url(),
            Some("https://evil.example"),
            Some(&cookie_pair),
            None,
        ),
        StatusCode::FORBIDDEN,
    )
    .await;

    // 7. CRITICAL CSWSH PROTECTION: valid Cookie + missing Origin -> 403 Forbidden!
    assert_ws_rejected_status(
        ws_request_with_cookie(&server.ws_url(), None, Some(&cookie_pair), None),
        StatusCode::FORBIDDEN,
    )
    .await;

    // 8. WS with duplicate cookie or wrong ?token= + valid Cookie -> 401 Unauthorized!
    assert_ws_rejected_status(
        ws_request_with_cookie(
            &server.ws_url(),
            Some(&valid_origin),
            Some(&dup_cookie),
            None,
        ),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert_ws_rejected_status(
        ws_request_with_cookie(
            &format!("{}?token=wrong", server.ws_url()),
            Some(&valid_origin),
            Some(&cookie_pair),
            None,
        ),
        StatusCode::UNAUTHORIZED,
    )
    .await;

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn favicon_routes_and_wasm_etag_caching_return_expected_status_and_headers() {
    let dir = TempDir::new().unwrap();
    let wasm_path = dir.path().join("epsilon_web_ui.wasm");
    let wasm_v1 = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, 0xaa];
    std::fs::write(&wasm_path, &wasm_v1).expect("write wasm v1");

    let cfg =
        WebServerConfig::loopback(0, dir.path().join("daemon.sock")).with_wasm_path(&wasm_path);
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();

    // 1. GET /favicon.ico -> 200 OK with ICO header, Cache-Control, ETag, and security headers.
    let (ico_status, ico_headers, ico_body) = http_get_exact(addr, "/favicon.ico", &[]).await;
    assert_eq!(ico_status, 200);
    assert_eq!(
        find_header(&ico_headers, "content-type"),
        Some("image/x-icon")
    );
    assert_eq!(
        find_header(&ico_headers, "cache-control"),
        Some("public, max-age=86400")
    );
    assert_eq!(
        find_header(&ico_headers, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(find_header(&ico_headers, "x-frame-options"), Some("DENY"));
    assert!(
        ico_body.starts_with(&[0x00, 0x00, 0x01, 0x00]),
        "favicon.ico must start with ICO magic"
    );
    let ico_etag = find_header(&ico_headers, "etag")
        .expect("favicon.ico ETag")
        .to_owned();
    let (ico_304, _, ico_304_body) =
        http_get_exact(addr, "/favicon.ico", &[("If-None-Match", &ico_etag)]).await;
    assert_eq!(ico_304, 304);
    assert!(ico_304_body.is_empty());

    // 2. GET /favicon.svg -> 200 OK with SVG icon and cache header.
    let (svg_status, svg_headers, svg_body) = http_get_exact(addr, "/favicon.svg", &[]).await;
    assert_eq!(svg_status, 200);
    assert_eq!(
        find_header(&svg_headers, "content-type"),
        Some("image/svg+xml")
    );
    assert_eq!(
        find_header(&svg_headers, "cache-control"),
        Some("public, max-age=86400")
    );
    assert_eq!(
        find_header(&svg_headers, "content-security-policy"),
        Some("default-src 'none'; sandbox"),
        "GAP-6: /favicon.svg MUST override main WebUI CSP with sandbox"
    );
    assert!(String::from_utf8_lossy(&svg_body).contains("<svg"));

    // 3. GET /epsilon_web_ui.wasm -> 200 OK with strong ETag and Cache-Control: no-cache (not no-store).
    let (wasm_status, wasm_headers, wasm_body) =
        http_get_exact(addr, "/epsilon_web_ui.wasm", &[]).await;
    assert_eq!(wasm_status, 200);
    assert_eq!(
        find_header(&wasm_headers, "content-type"),
        Some("application/wasm")
    );
    assert_eq!(
        find_header(&wasm_headers, "cache-control"),
        Some("no-cache")
    );
    assert_eq!(wasm_body, wasm_v1);
    let etag_v1 = find_header(&wasm_headers, "etag")
        .expect("WASM ETag header")
        .to_owned();
    assert!(
        etag_v1.starts_with('"') && etag_v1.ends_with('"'),
        "ETag must be a quoted strong ETag: {etag_v1}"
    );

    // 4. Repeat request with matching If-None-Match -> 304 Not Modified with empty body.
    let (status_304, headers_304, body_304) =
        http_get_exact(addr, "/epsilon_web_ui.wasm", &[("If-None-Match", &etag_v1)]).await;
    assert_eq!(status_304, 304);
    assert!(body_304.is_empty());
    assert_eq!(find_header(&headers_304, "etag"), Some(etag_v1.as_str()));
    assert_eq!(find_header(&headers_304, "cache-control"), Some("no-cache"));

    // 4b. Multi-value / weak If-None-Match list also matches per RFC 9110.
    let weak_list = format!("\"stale-etag\", W/{etag_v1}");
    let (status_weak_304, _, body_weak_304) = http_get_exact(
        addr,
        "/epsilon_web_ui.wasm",
        &[("If-None-Match", &weak_list)],
    )
    .await;
    assert_eq!(status_weak_304, 304);
    assert!(body_weak_304.is_empty());

    // 5. Mismatched If-None-Match -> 200 OK with full WASM payload.
    let (status_miss, _, body_miss) = http_get_exact(
        addr,
        "/epsilon_web_ui.wasm",
        &[("If-None-Match", "\"different-etag\"")],
    )
    .await;
    assert_eq!(status_miss, 200);
    assert_eq!(body_miss, wasm_v1);

    // 6. Updating WASM bytes on disk produces a new ETag so old If-None-Match returns 200 OK.
    let wasm_v2 = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, 0xbb, 0xcc];
    std::fs::write(&wasm_path, &wasm_v2).expect("write wasm v2");
    let (status_v2, headers_v2, body_v2) =
        http_get_exact(addr, "/epsilon_web_ui.wasm", &[("If-None-Match", &etag_v1)]).await;
    assert_eq!(status_v2, 200);
    assert_eq!(body_v2, wasm_v2);
    let etag_v2 = find_header(&headers_v2, "etag").expect("WASM v2 ETag");
    assert_ne!(etag_v2, etag_v1);

    server.shutdown().await;
}
