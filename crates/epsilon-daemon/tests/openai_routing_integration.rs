//! Deterministic loopback integration tests for `MultiProviderModelClient` routing across native
//! Gemini (`epsilon-gemini`) and native OpenAI Responses API (`epsilon-openai`), mid-session model
//! switching, Persistent mode background polling (`reasoning.effort` omitted), fail-closed missing
//! credential errors, and `persistent_mode` RPC/JSONL plumbing (`[D46]`, `[D48]`, `[D51]`, ADR 0013).
//!
//! Zero live API calls (`[D8]`): all HTTP interactions hit local loopback mock servers.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use epsilon_core::SessionTree;
use epsilon_daemon::{
    DaemonConfig, DaemonServer, RpcClient, RpcClientError, error_codes, project_key_for_workspace,
};
use epsilon_gemini::{GeminiAuth, GeminiClient, RetryPolicy as GeminiRetryPolicy};
use epsilon_openai::{OpenAiAuth, OpenAiClient, RetryPolicy as OpenAiRetryPolicy};
use epsilon_proto::{AssistantPart, EntryKind, ModelConfig, SessionEntry, ThinkingLevel};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

// -----------------------------------------------------------------------------
// Shared Deterministic Loopback HTTP Helpers
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedHttpRequest> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = socket.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end - 4]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let n = socket.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_length);

    Some(RecordedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn write_http_response(
    socket: &mut tokio::net::TcpStream,
    status: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.flush().await?;
    Ok(())
}

fn sse_frame(event: &str, payload: &Value) -> String {
    format!(
        "event: {event}\ndata: {}\n\n",
        serde_json::to_string(payload).expect("serialize sse payload")
    )
}

// -----------------------------------------------------------------------------
// Loopback Mock Gemini Server
// -----------------------------------------------------------------------------

struct MockGeminiServer {
    base_url: String,
    recorded: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockGeminiServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock gemini server");
        let addr = listener.local_addr().expect("local addr");
        let base_url = format!("http://{addr}");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept = listener.accept() => {
                        let Ok((mut socket, _)) = accept else { break };
                        let recorded_req = Arc::clone(&recorded_bg);
                        tokio::spawn(async move {
                            if let Some(req) = read_http_request(&mut socket).await {
                                let (status, headers, body) = handle_mock_gemini(&req);
                                recorded_req.lock().unwrap().push(req);
                                let _ = write_http_response(&mut socket, status, &headers, &body).await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            base_url,
            recorded,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Drop for MockGeminiServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn handle_mock_gemini(
    req: &RecordedHttpRequest,
) -> (&'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let path = req.target.split('?').next().unwrap_or(&req.target);

    if req.method == "GET" && path == "/v1beta/models" {
        let payload = json!({
            "models": [
                {
                    "name": "models/gemini-4-neon",
                    "displayName": "Gemini 4 Neon",
                    "inputTokenLimit": 1048576,
                    "outputTokenLimit": 65536,
                    "thinking": true
                }
            ]
        });
        return (
            "200 OK",
            vec![("content-type", "application/json".to_owned())],
            serde_json::to_vec(&payload).unwrap(),
        );
    }

    if req.method == "POST" && path.ends_with(":streamGenerateContent") {
        let chunk = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{ "text": "Gemini Neon reply" }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 14,
                "thoughtsTokenCount": 0,
                "candidatesTokenCount": 4,
                "totalTokenCount": 18
            }
        });
        let sse = format!("data: {}\r\n\r\n", serde_json::to_string(&chunk).unwrap());
        return (
            "200 OK",
            vec![("content-type", "text/event-stream".to_owned())],
            sse.into_bytes(),
        );
    }

    (
        "404 Not Found",
        vec![("content-type", "application/json".to_owned())],
        format!(
            "{{\"error\":{{\"code\":404,\"message\":\"unhandled {}\"}}}}",
            req.target
        )
        .into_bytes(),
    )
}

// -----------------------------------------------------------------------------
// Loopback Mock OpenAI Responses API Server (SSE + Persistent Background Polling)
// -----------------------------------------------------------------------------

struct MockOpenAiServer {
    base_url: String,
    recorded: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    bg_poll_count: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockOpenAiServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock openai server");
        let addr = listener.local_addr().expect("local addr");
        let base_url = format!("http://{addr}");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let bg_poll_count = Arc::new(AtomicUsize::new(0));
        let recorded_bg = Arc::clone(&recorded);
        let poll_bg = Arc::clone(&bg_poll_count);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept = listener.accept() => {
                        let Ok((mut socket, _)) = accept else { break };
                        let recorded_req = Arc::clone(&recorded_bg);
                        let poll_counter = Arc::clone(&poll_bg);
                        tokio::spawn(async move {
                            if let Some(req) = read_http_request(&mut socket).await {
                                let (status, headers, body) = handle_mock_openai(&req, &poll_counter);
                                recorded_req.lock().unwrap().push(req);
                                let _ = write_http_response(&mut socket, status, &headers, &body).await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            base_url,
            recorded,
            bg_poll_count,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.recorded.lock().unwrap().clone()
    }

    fn background_polls(&self) -> usize {
        self.bg_poll_count.load(Ordering::SeqCst)
    }
}

impl Drop for MockOpenAiServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn handle_mock_openai(
    req: &RecordedHttpRequest,
    bg_poll_count: &AtomicUsize,
) -> (&'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let path = req.target.split('?').next().unwrap_or(&req.target);

    if req.method == "POST" && path == "/v1/responses" {
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let is_background = body
            .get("background")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if is_background {
            let queued = json!({
                "id": "resp_bg_001",
                "status": "queued",
                "model": body.get("model").cloned().unwrap_or_else(|| json!("gpt-6.3-astra")),
                "output": []
            });
            return (
                "200 OK",
                vec![("content-type", "application/json".to_owned())],
                serde_json::to_vec(&queued).unwrap(),
            );
        }

        let model_name = body
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("gpt-6.3-astra");
        let reply_text = format!("OpenAI SSE reply from {model_name}");
        let mut sse = String::new();
        sse.push_str(&sse_frame(
            "response.created",
            &json!({
                "type": "response.created",
                "response": {
                    "id": "resp_sse_001",
                    "status": "in_progress",
                    "model": model_name,
                    "output": []
                }
            }),
        ));
        sse.push_str(&sse_frame(
            "response.output_text.delta",
            &json!({
                "type": "response.output_text.delta",
                "item_id": "msg_sse_1",
                "output_index": 0,
                "delta": reply_text
            }),
        ));
        sse.push_str(&sse_frame(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_sse_001",
                    "status": "completed",
                    "model": model_name,
                    "output": [{
                        "id": "msg_sse_1",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{
                            "type": "output_text",
                            "text": reply_text,
                            "annotations": []
                        }]
                    }],
                    "usage": {
                        "input_tokens": 22,
                        "output_tokens": 8,
                        "total_tokens": 30
                    }
                }
            }),
        ));
        return (
            "200 OK",
            vec![("content-type", "text/event-stream".to_owned())],
            sse.into_bytes(),
        );
    }

    if req.method == "GET" && path == "/v1/responses/resp_bg_001" {
        let poll_idx = bg_poll_count.fetch_add(1, Ordering::SeqCst);
        let payload = if poll_idx == 0 {
            json!({
                "id": "resp_bg_001",
                "status": "in_progress",
                "model": "gpt-6.3-astra",
                "output": []
            })
        } else {
            json!({
                "id": "resp_bg_001",
                "status": "completed",
                "model": "gpt-6.3-astra",
                "output": [{
                    "id": "msg_bg_1",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{
                        "type": "output_text",
                        "text": "OpenAI Persistent Astra reply",
                        "annotations": []
                    }]
                }],
                "usage": {
                    "input_tokens": 40,
                    "output_tokens": 12,
                    "total_tokens": 52
                }
            })
        };
        return (
            "200 OK",
            vec![("content-type", "application/json".to_owned())],
            serde_json::to_vec(&payload).unwrap(),
        );
    }

    (
        "404 Not Found",
        vec![("content-type", "application/json".to_owned())],
        format!(
            "{{\"error\":{{\"message\":\"unhandled {}\",\"type\":\"invalid_request_error\"}}}}",
            req.target
        )
        .into_bytes(),
    )
}

fn loopback_gemini_client(base_url: &str) -> Arc<GeminiClient> {
    let auth = GeminiAuth::api_key("test-loopback-gemini-key");
    Arc::new(
        GeminiClient::new(auth)
            .expect("gemini client")
            .with_base_url_override(base_url)
            .with_retry_policy(GeminiRetryPolicy::no_retries()),
    )
}

fn loopback_openai_client(base_url: &str) -> Arc<OpenAiClient> {
    let auth =
        OpenAiAuth::with_base_url("sk-test-loopback-openai-key", base_url).expect("openai auth");
    Arc::new(
        OpenAiClient::new(auth)
            .expect("openai client")
            .with_retry_policy(OpenAiRetryPolicy::no_retries())
            .with_poll_config(Duration::from_millis(5), 20),
    )
}

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@epsilon.local"][..],
        &["config", "user.name", "Epsilon Test"][..],
        &["commit", "--allow-empty", "-q", "-m", "initial commit"][..],
    ] {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {:?} failed", args);
    }
}

async fn latest_assistant_text(client: &RpcClient, session_id: &str) -> String {
    let opened = client
        .call("session.open", json!({ "session_id": session_id }))
        .await
        .expect("session.open");
    let entries: Vec<SessionEntry> =
        serde_json::from_value(opened["active_branch"].clone()).expect("parse active_branch");
    for entry in entries.into_iter().rev() {
        if let EntryKind::AssistantTurn { parts, .. } = entry.kind {
            let mut out = String::new();
            for part in parts {
                if let AssistantPart::Text { text, .. } = part {
                    out.push_str(&text);
                }
            }
            return out;
        }
    }
    panic!("no AssistantTurn found in session '{session_id}'");
}

// -----------------------------------------------------------------------------
// Integration Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn multi_provider_routes_gemini_and_openai_sse_and_persistent_mode_inside_same_daemon() {
    let gemini_mock = MockGeminiServer::start().await;
    let openai_mock = MockOpenAiServer::start().await;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).expect("mkdir ws");

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_gemini_client(loopback_gemini_client(gemini_mock.base_url()))
        .with_openai_client(loopback_openai_client(openai_mock.base_url()));

    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect rpc");

    // 1. Default session uses `gemini-4-neon` ([D37], [D51]) and routes to Gemini mock.
    let created = client
        .call(
            "session.create",
            json!({
                "session_id": "sess-multi",
                "workspace_path": ws.to_string_lossy(),
            }),
        )
        .await
        .expect("session.create");
    assert_eq!(created["model"]["model"], json!("gemini-4-neon"));
    assert_eq!(created["model"]["persistent_mode"], json!(false));

    let turn_gemini = client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-multi",
                "text": "hello gemini",
                "wait": true,
            }),
        )
        .await
        .expect("gemini prompt");
    assert_eq!(turn_gemini["summary"]["model_turns"], json!(1));
    assert_eq!(
        latest_assistant_text(&client, "sess-multi").await,
        "Gemini Neon reply"
    );
    assert_eq!(gemini_mock.requests().len(), 1);
    assert!(openai_mock.requests().is_empty());

    // 2. Mid-session switch to `gpt-6.3-astra` (ThinkingLevel::Max, google_search: true) via SSE.
    let switched_sse = client
        .call(
            "session.set_model",
            json!({
                "session_id": "sess-multi",
                "model": {
                    "model": "gpt-6.3-astra",
                    "thinking_level": "max",
                    "google_search": true,
                    "persistent_mode": false
                }
            }),
        )
        .await
        .expect("switch to gpt-6.3-astra");
    assert_eq!(switched_sse["model"]["model"], json!("gpt-6.3-astra"));
    assert_eq!(switched_sse["model"]["thinking_level"], json!("max"));
    assert_eq!(switched_sse["model"]["google_search"], json!(true));
    assert_eq!(switched_sse["model"]["persistent_mode"], json!(false));

    let turn_openai_sse = client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-multi",
                "text": "hello astra sse",
                "wait": true,
            }),
        )
        .await
        .expect("openai sse prompt");
    assert_eq!(turn_openai_sse["summary"]["model_turns"], json!(1));
    assert_eq!(
        latest_assistant_text(&client, "sess-multi").await,
        "OpenAI SSE reply from gpt-6.3-astra"
    );
    assert_eq!(gemini_mock.requests().len(), 1);

    let openai_reqs_after_sse = openai_mock.requests();
    assert_eq!(openai_reqs_after_sse.len(), 1);
    let sse_req = &openai_reqs_after_sse[0];
    assert_eq!(sse_req.method, "POST");
    assert_eq!(sse_req.target, "/v1/responses");
    assert_eq!(
        sse_req.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-test-loopback-openai-key")
    );
    let sse_body: Value = serde_json::from_slice(&sse_req.body).expect("parse sse body");
    assert_eq!(sse_body["model"], json!("gpt-6.3-astra"));
    assert_eq!(sse_body["stream"], json!(true));
    assert_eq!(sse_body["reasoning"]["effort"], json!("max"));
    let tools = sse_body["tools"].as_array().expect("openai tools");
    assert!(tools.iter().any(|t| t["type"] == json!("web_search")));

    // 3. Enable Persistent mode via `session.set_tools` and verify background polling + omitted `reasoning.effort` ([D48]).
    let enabled_persistent = client
        .call(
            "session.set_tools",
            json!({
                "session_id": "sess-multi",
                "persistent_mode": true,
            }),
        )
        .await
        .expect("enable persistent_mode");
    assert_eq!(enabled_persistent["model"]["model"], json!("gpt-6.3-astra"));
    assert_eq!(enabled_persistent["model"]["thinking_level"], json!("max"));
    assert_eq!(enabled_persistent["model"]["google_search"], json!(true));
    assert_eq!(enabled_persistent["model"]["persistent_mode"], json!(true));

    let turn_persistent = client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-multi",
                "text": "run long-horizon task",
                "wait": true,
            }),
        )
        .await
        .expect("openai persistent prompt");
    assert_eq!(turn_persistent["summary"]["model_turns"], json!(1));
    assert_eq!(
        latest_assistant_text(&client, "sess-multi").await,
        "OpenAI Persistent Astra reply"
    );
    assert_eq!(openai_mock.background_polls(), 2);

    let openai_reqs = openai_mock.requests();
    let bg_create_req = openai_reqs
        .iter()
        .skip(1)
        .find(|r| r.method == "POST" && r.target == "/v1/responses")
        .expect("background POST /v1/responses");
    let bg_body: Value = serde_json::from_slice(&bg_create_req.body).expect("parse bg body");
    assert_eq!(bg_body["model"], json!("gpt-6.3-astra"));
    assert_eq!(bg_body["background"], json!(true));
    assert_eq!(bg_body["store"], json!(true));
    assert!(
        bg_body.get("stream").is_none() || bg_body["stream"] == json!(false),
        "persistent mode must not set stream=true: {bg_body}"
    );
    assert!(
        bg_body
            .get("reasoning")
            .and_then(|r| r.get("effort"))
            .is_none(),
        "Persistent mode MUST omit reasoning.effort ([D48]), got: {bg_body}"
    );

    // 4. Explicit `openai/` prefix is stripped cleanly before forwarding to OpenAI.
    client
        .call(
            "session.set_model",
            json!({
                "session_id": "sess-multi",
                "model": "openai/gpt-6.3-astra",
                "persistent_mode": false,
            }),
        )
        .await
        .expect("set openai/ prefixed model");
    let turn_prefixed = client
        .call(
            "session.prompt",
            json!({
                "session_id": "sess-multi",
                "text": "prefixed turn",
                "wait": true,
            }),
        )
        .await
        .expect("prefixed openai prompt");
    assert_eq!(turn_prefixed["summary"]["model_turns"], json!(1));
    assert_eq!(
        latest_assistant_text(&client, "sess-multi").await,
        "OpenAI SSE reply from gpt-6.3-astra"
    );
    let last_openai_post = openai_mock
        .requests()
        .into_iter()
        .rev()
        .find(|r| r.method == "POST" && r.target == "/v1/responses")
        .expect("last openai post");
    let prefixed_body: Value = serde_json::from_slice(&last_openai_post.body).expect("json");
    assert_eq!(prefixed_body["model"], json!("gpt-6.3-astra"));

    // 5. Native Gemini REST RPC (`models.list`) remains wired on the same multi-provider daemon.
    let models = client
        .call("models.list", json!({}))
        .await
        .expect("models.list");
    assert_eq!(models["models"][0]["name"], json!("models/gemini-4-neon"));

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn multi_provider_fails_closed_when_openai_or_gemini_unconfigured() {
    let gemini_mock = MockGeminiServer::start().await;
    let openai_mock = MockOpenAiServer::start().await;

    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).expect("mkdir ws");

    // Case A: Gemini-only daemon (simulating absent OPENAI_API_KEY).
    {
        let home = tmp.path().join("home-gemini-only");
        let cfg = DaemonConfig::for_home_dir(&home)
            .with_gemini_client(loopback_gemini_client(gemini_mock.base_url()));
        let daemon = DaemonServer::bind(cfg)
            .await
            .expect("bind gemini-only")
            .spawn();
        let client = RpcClient::connect_unix(daemon.socket_path())
            .await
            .expect("connect");

        client
            .call(
                "session.create",
                json!({
                    "session_id": "sess-fail-openai",
                    "workspace_path": ws.to_string_lossy(),
                }),
            )
            .await
            .expect("create");

        let ok_turn = client
            .call(
                "session.prompt",
                json!({
                    "session_id": "sess-fail-openai",
                    "text": "gemini works",
                    "wait": true,
                }),
            )
            .await
            .expect("gemini turn");
        assert_eq!(ok_turn["summary"]["model_turns"], json!(1));
        assert_eq!(
            latest_assistant_text(&client, "sess-fail-openai").await,
            "Gemini Neon reply"
        );
        let gemini_count_before = gemini_mock.requests().len();

        // Mid-session switch to gpt-6.3-astra (Max + persistent_mode).
        client
            .call(
                "session.set_model",
                json!({
                    "session_id": "sess-fail-openai",
                    "model": {
                        "model": "gpt-6.3-astra",
                        "thinking_level": "max",
                        "persistent_mode": true
                    }
                }),
            )
            .await
            .expect("set_model to gpt-6.3-astra");

        let err = client
            .call(
                "session.prompt",
                json!({
                    "session_id": "sess-fail-openai",
                    "text": "should fail closed",
                    "wait": true,
                }),
            )
            .await
            .expect_err("missing OpenAI client must fail closed");
        match err {
            RpcClientError::Rpc { code, message, .. } => {
                assert_eq!(code, error_codes::MODEL_ERROR);
                assert!(
                    message.contains("not configured") && message.contains("OPENAI_API_KEY"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected Rpc MODEL_ERROR, got {other:?}"),
        }
        assert_eq!(
            gemini_mock.requests().len(),
            gemini_count_before,
            "OpenAI model must never fall back to Gemini"
        );

        daemon.shutdown().await.expect("shutdown");
    }

    // Case B: OpenAI-only daemon (simulating OPENAI_API_KEY without Gemini credentials).
    {
        let home = tmp.path().join("home-openai-only");
        let cfg = DaemonConfig::for_home_dir(&home)
            .with_openai_client(loopback_openai_client(openai_mock.base_url()));
        let daemon = DaemonServer::bind(cfg)
            .await
            .expect("bind openai-only")
            .spawn();
        let client = RpcClient::connect_unix(daemon.socket_path())
            .await
            .expect("connect");

        // OpenAI session succeeds.
        client
            .call(
                "session.create",
                json!({
                    "session_id": "sess-openai-ok",
                    "workspace_path": ws.to_string_lossy(),
                    "model": "gpt-6.3-astra",
                }),
            )
            .await
            .expect("create openai session");
        let ok_turn = client
            .call(
                "session.prompt",
                json!({
                    "session_id": "sess-openai-ok",
                    "text": "hello openai only",
                    "wait": true,
                }),
            )
            .await
            .expect("openai turn");
        assert_eq!(ok_turn["summary"]["model_turns"], json!(1));
        assert_eq!(
            latest_assistant_text(&client, "sess-openai-ok").await,
            "OpenAI SSE reply from gpt-6.3-astra"
        );

        // daemon.info reports OpenAI fallback default model and accurate per-provider readiness.
        let info = client
            .call("daemon.info", json!({}))
            .await
            .expect("daemon.info");
        assert_eq!(
            info["default_model"]["model"],
            json!(epsilon_daemon::DEFAULT_OPENAI_FALLBACK_MODEL)
        );
        assert_eq!(info["default_provider"], json!("openai"));
        assert_eq!(info["model_configured"], json!(true));
        assert_eq!(info["providers"]["openai"]["configured"], json!(true));
        assert_eq!(info["providers"]["gemini"]["configured"], json!(false));

        // Default session (omitting model) on OpenAI-only daemon succeeds on Turn 1 via fallback!
        client
            .call(
                "session.create",
                json!({
                    "session_id": "sess-openai-default",
                    "workspace_path": ws.to_string_lossy(),
                }),
            )
            .await
            .expect("create default session on openai-only daemon");
        let default_turn = client
            .call(
                "session.prompt",
                json!({
                    "session_id": "sess-openai-default",
                    "text": "hello default openai fallback",
                    "wait": true,
                }),
            )
            .await
            .expect("default turn on openai-only daemon must succeed");
        assert_eq!(default_turn["summary"]["model_turns"], json!(1));

        // Explicit Gemini session fails closed naming GEMINI_API_KEY / GOOGLE_API_KEY / gcloud ADC.
        client
            .call(
                "session.create",
                json!({
                    "session_id": "sess-fail-gemini",
                    "workspace_path": ws.to_string_lossy(),
                    "model": "gemini-4-neon",
                }),
            )
            .await
            .expect("create explicit gemini session");
        let err = client
            .call(
                "session.prompt",
                json!({
                    "session_id": "sess-fail-gemini",
                    "text": "should fail closed",
                    "wait": true,
                }),
            )
            .await
            .expect_err("missing Gemini client must fail closed");
        match err {
            RpcClientError::Rpc { code, message, .. } => {
                assert_eq!(code, error_codes::MODEL_ERROR);
                assert!(
                    message.contains("not configured")
                        && message.contains("GEMINI_API_KEY")
                        && message.contains("GOOGLE_API_KEY")
                        && message.contains("gcloud ADC"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected Rpc MODEL_ERROR, got {other:?}"),
        }

        // models.list succeeds on OpenAI-only daemon (falling back to curated OpenAI models
        // when the loopback mock does not serve /v1/models) and tags entries with provider=openai.
        let models_val = client
            .call("models.list", json!({}))
            .await
            .expect("models.list must succeed on openai-only daemon");
        let models_arr = models_val["models"].as_array().expect("models array");
        assert!(!models_arr.is_empty());
        assert!(models_arr.iter().all(|m| m["provider"] == json!("openai")));

        // Native Gemini-specific REST RPCs still fail closed cleanly.
        let rest_err = client
            .call("gemini.file.list", json!({}))
            .await
            .expect_err("gemini.file.list without gemini must fail closed");
        match rest_err {
            RpcClientError::Rpc { code, message, .. } => {
                assert_eq!(code, error_codes::MODEL_ERROR);
                assert!(message.contains("Gemini REST API unavailable"));
            }
            other => panic!("expected Rpc MODEL_ERROR, got {other:?}"),
        }

        daemon.shutdown().await.expect("shutdown");
    }
}

#[tokio::test]
async fn persistent_mode_plumbing_preserved_and_persisted_across_session_and_swarm_rpcs() {
    let openai_mock = MockOpenAiServer::start().await;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_openai_client(loopback_openai_client(openai_mock.base_url()));
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // 1. session.create with top-level persistent_mode: true
    let created = client
        .call(
            "session.create",
            json!({
                "session_id": "sess-persist",
                "workspace_path": repo.to_string_lossy(),
                "model": "gpt-6.3-astra",
                "persistent_mode": true,
            }),
        )
        .await
        .expect("session.create");
    assert_eq!(created["model"]["model"], json!("gpt-6.3-astra"));
    assert_eq!(created["model"]["persistent_mode"], json!(true));

    // 2. Partial session.set_model (string model name) preserves persistent_mode: true.
    let renamed = client
        .call(
            "session.set_model",
            json!({
                "session_id": "sess-persist",
                "model": "o3-pro",
            }),
        )
        .await
        .expect("session.set_model by name");
    assert_eq!(renamed["model"]["model"], json!("o3-pro"));
    assert_eq!(renamed["model"]["persistent_mode"], json!(true));

    // 3. Partial session.set_model (config object omitting persistent_mode) preserves persistent_mode: true.
    let partial_cfg = client
        .call(
            "session.set_model",
            json!({
                "session_id": "sess-persist",
                "model": {
                    "model": "gpt-6.3-astra",
                    "thinking_level": "max"
                }
            }),
        )
        .await
        .expect("session.set_model partial config");
    assert_eq!(partial_cfg["model"]["model"], json!("gpt-6.3-astra"));
    assert_eq!(partial_cfg["model"]["thinking_level"], json!("max"));
    assert_eq!(partial_cfg["model"]["persistent_mode"], json!(true));

    // 4. session.set_tools updating google_search preserves persistent_mode: true.
    let search_on = client
        .call(
            "session.set_tools",
            json!({
                "session_id": "sess-persist",
                "google_search": true,
            }),
        )
        .await
        .expect("session.set_tools google_search");
    assert_eq!(search_on["model"]["google_search"], json!(true));
    assert_eq!(search_on["model"]["persistent_mode"], json!(true));

    // 5. session.set_tools explicitly disabling persistent_mode persists ModelChange in JSONL.
    let persist_off = client
        .call(
            "session.set_tools",
            json!({
                "session_id": "sess-persist",
                "persistent_mode": false,
            }),
        )
        .await
        .expect("session.set_tools persistent_mode false");
    assert_eq!(persist_off["model"]["persistent_mode"], json!(false));
    assert_eq!(persist_off["model"]["google_search"], json!(true));

    let project_key = project_key_for_workspace(repo.to_string_lossy().as_ref());
    let session_path = home
        .join("sessions")
        .join(project_key)
        .join("sess-persist.jsonl");
    let raw_jsonl = std::fs::read_to_string(&session_path).expect("read session jsonl");
    let tree = SessionTree::from_jsonl(&raw_jsonl).expect("parse session tree");
    let model_changes: Vec<&ModelConfig> = tree
        .active_branch()
        .expect("active branch")
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ModelChange { model } => Some(model),
            _ => None,
        })
        .collect();
    assert_eq!(model_changes.len(), 4);
    assert!(model_changes[0].persistent_mode);
    assert!(model_changes[1].persistent_mode);
    assert_eq!(model_changes[1].thinking_level, ThinkingLevel::Max);
    assert!(model_changes[2].persistent_mode);
    assert!(model_changes[2].google_search);
    assert!(!model_changes[3].persistent_mode);

    // 6. Swarm RPCs: swarm.create, swarm.add, swarm.model preserve and update persistent_mode.
    let sw_created = client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-persist",
                "title": "persistent swarm",
                "base_repo_path": repo.to_string_lossy(),
                "coordinator_model": {
                    "model": "gpt-6.3-astra",
                    "thinking_level": "max"
                },
                "persistent_mode": true,
            }),
        )
        .await
        .expect("swarm.create");
    assert_eq!(
        sw_created["roster"]["members"]["coordinator"]["model"]["persistent_mode"],
        json!(true)
    );

    // Worker inheriting coordinator's persistent_mode: true.
    let w_inherit = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-persist",
                "name": "worker-inherit",
                "workspace_mode": "inherit",
                "start": false,
            }),
        )
        .await
        .expect("swarm.add inherit");
    assert_eq!(
        w_inherit["members"][0]["model"]["persistent_mode"],
        json!(true)
    );

    // Worker overriding persistent_mode: false while inheriting coordinator model.
    let w_override = client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-persist",
                "name": "worker-fast",
                "workspace_mode": "inherit",
                "persistent_mode": false,
                "start": false,
            }),
        )
        .await
        .expect("swarm.add override");
    assert_eq!(
        w_override["members"][0]["model"]["model"],
        json!("gpt-6.3-astra")
    );
    assert_eq!(
        w_override["members"][0]["model"]["persistent_mode"],
        json!(false)
    );

    // swarm.model turns persistent_mode on, then partial model-name update preserves it.
    let m_on = client
        .call(
            "swarm.model",
            json!({
                "swarm_id": "sw-persist",
                "member": "worker-fast",
                "persistent_mode": true,
            }),
        )
        .await
        .expect("swarm.model enable persistent_mode");
    assert_eq!(m_on["member"]["model"]["persistent_mode"], json!(true));

    let m_keep = client
        .call(
            "swarm.model",
            json!({
                "swarm_id": "sw-persist",
                "member": "worker-fast",
                "model": "o3",
            }),
        )
        .await
        .expect("swarm.model preserve persistent_mode");
    assert_eq!(m_keep["member"]["model"]["model"], json!("o3"));
    assert_eq!(m_keep["member"]["model"]["persistent_mode"], json!(true));

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn model07_agent_loop_model_switch_scopes_opaque_signatures_both_directions_and_roundtrips() {
    use epsilon_core::{
        AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashOutputEvent, BashRunRequest,
        BashRunResult, Clock, CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest,
        ModelStreamEvent, ProcessRunner, RngSource, WorkspaceFs,
    };
    use epsilon_gemini::GenerateContentRequest;
    use epsilon_openai::ResponsesRequest;
    use epsilon_proto::{CoreTool, PromptMode, SessionId, TaskId, TaskInfo, ToolCall};
    use std::collections::VecDeque;

    struct StubClock;
    impl Clock for StubClock {
        fn now_ms(&self) -> u64 {
            1_700_000_000_000
        }
    }

    struct StubRng(std::sync::atomic::AtomicU64);
    impl RngSource for StubRng {
        fn next_u64(&self) -> u64 {
            self.0.fetch_add(1, Ordering::Relaxed)
        }
    }

    #[derive(Default)]
    struct MemoryFs(Mutex<BTreeMap<String, Vec<u8>>>);
    #[async_trait::async_trait]
    impl WorkspaceFs for MemoryFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::Io(format!("not found: {path}")))
        }
        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes).map_err(|e| CoreError::InvalidEntry(e.to_string()))
        }
        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.0
                .lock()
                .unwrap()
                .insert(path.to_owned(), data.to_vec());
            Ok(())
        }
        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.0.lock().unwrap();
            let entry = guard.entry(path.to_owned()).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }
        async fn exists(&self, path: &str) -> CoreResult<bool> {
            Ok(self.0.lock().unwrap().contains_key(path))
        }
        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }
        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }
        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.0.lock().unwrap().remove(path);
            Ok(())
        }
    }

    struct OkBashProcess;
    #[async_trait::async_trait]
    impl ProcessRunner for OkBashProcess {
        async fn run_bash(
            &self,
            _req: BashRunRequest,
            _events: Option<futures::channel::mpsc::UnboundedSender<BashOutputEvent>>,
        ) -> CoreResult<BashRunResult> {
            Ok(BashRunResult {
                exit_code: Some(0),
                tail_output: "status ok\n".to_owned(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: false,
                direnv_notice: None,
            })
        }
        async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
            unreachable!()
        }
        async fn task_status(&self, _task_id: &TaskId) -> CoreResult<TaskInfo> {
            unreachable!()
        }
        async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
            unreachable!()
        }
        async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
            unreachable!()
        }
        async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
            Ok(false)
        }
    }

    struct ScriptedModel {
        turns: Mutex<VecDeque<Vec<CoreResult<ModelStreamEvent>>>>,
    }
    #[async_trait::async_trait]
    impl ModelClient for ScriptedModel {
        async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
            let events = self
                .turns
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted turn");
            Ok(Box::pin(futures::stream::iter(events)))
        }
    }

    let scripted = Arc::new(ScriptedModel {
        turns: Mutex::new(VecDeque::from([
            // Turn 1a (Gemini): signed thought + signed tool call -> bash executes.
            vec![
                Ok(ModelStreamEvent::ThoughtDelta {
                    text: "Gemini reasoning".to_owned(),
                    thought_signature: Some("sig-gem-thought==".to_owned()),
                }),
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call_gem_1".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({"command": "echo hi"}),
                    thought_signature: Some("sig-gem-fc==".to_owned()),
                })),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ],
            // Turn 1b (Gemini): unsigned text + trailing signature-only empty text + signed executableCode.
            vec![
                Ok(ModelStreamEvent::ExecutableCode {
                    language: "PYTHON".to_owned(),
                    code: "print(42)".to_owned(),
                    thought_signature: Some("sig-gem-exec==".to_owned()),
                }),
                Ok(ModelStreamEvent::TextDelta {
                    text: "Gemini answer.".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::TextDelta {
                    text: String::new(),
                    thought_signature: Some("sig-gem-trailing==".to_owned()),
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ],
            // Turn 2 (OpenAI): unsigned summary thought + trailing OpenAI-signed empty thought + text.
            vec![
                Ok(ModelStreamEvent::ThoughtDelta {
                    text: "OpenAI reasoning summary.".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::ThoughtDelta {
                    text: String::new(),
                    thought_signature: Some(
                        r#"{"id":"rs_oai_2","encrypted_content":"gAAAA_oai_2"}"#.to_owned(),
                    ),
                }),
                Ok(ModelStreamEvent::TextDelta {
                    text: "OpenAI answer.".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("completed".to_owned()),
                }),
            ],
        ])),
    });

    let deps = AgentRuntimeDeps {
        clock: Arc::new(StubClock),
        rng: Arc::new(StubRng(std::sync::atomic::AtomicU64::new(1))),
        fs: Arc::new(MemoryFs::default()),
        process: Arc::new(OkBashProcess),
        model: scripted,
    };
    let config = AgentLoopConfig::new(
        "/state/sessions/model07-switch.jsonl",
        "/work",
        "/state/logs",
        "/state/daemon.sock",
    );
    let mut agent = AgentLoop::create(
        deps,
        config,
        None,
        "proj",
        ModelConfig::new("gemini-4-neon"),
        None,
    )
    .await
    .expect("create agent");

    // 1. Run Gemini turn (tool call + final answer).
    agent
        .submit_prompt("Start on Gemini", PromptMode::Normal)
        .await
        .expect("gemini turn");

    // 2. Switch /model Gemini -> OpenAI (`gpt-6.3-astra`) and project next OpenAI request.
    agent
        .set_model(ModelConfig::new("gpt-6.3-astra"))
        .await
        .expect("switch to openai");
    let req_to_openai = agent
        .project_model_request()
        .expect("project request for openai");
    let openai_wire = ResponsesRequest::from_model_request(&req_to_openai)
        .expect("serialize ResponsesRequest after Gemini->OpenAI switch");
    let openai_json = serde_json::to_value(&openai_wire).expect("openai json");
    let openai_str = openai_json.to_string();

    for forbidden in [
        "encrypted_content",
        "sig-gem-thought==",
        "sig-gem-fc==",
        "sig-gem-exec==",
        "sig-gem-trailing==",
        r#""type":"reasoning""#,
    ] {
        assert!(
            !openai_str.contains(forbidden),
            "Gemini->OpenAI switch must not leak '{forbidden}' into ResponsesRequest: {openai_json}"
        );
    }
    // Verify signature-only empty text from Gemini was dropped rather than emitted as empty output_text.
    assert!(
        !openai_str.contains(r#""text":"""#),
        "signature-only empty Gemini text must be dropped on cross-provider projection: {openai_json}"
    );

    // 3. Run Turn 2 on OpenAI.
    agent
        .submit_prompt("Continue on OpenAI", PromptMode::Normal)
        .await
        .expect("openai turn");

    // 4. Switch /model OpenAI -> Gemini (`gemini-4-neon`) and project Turn 3 Gemini request.
    agent
        .set_model(ModelConfig::new("gemini-4-neon"))
        .await
        .expect("switch back to gemini");
    let req_back_to_gemini = agent
        .project_model_request()
        .expect("project request back on gemini");
    let gemini_wire = GenerateContentRequest::from_model_request(&req_back_to_gemini)
        .expect("serialize GenerateContentRequest after OpenAI->Gemini switch");
    let gemini_json = serde_json::to_value(&gemini_wire).expect("gemini json");
    let gemini_str = gemini_json.to_string();

    // OpenAI opaque reasoning state MUST be stripped completely on Gemini replay.
    for forbidden in ["rs_oai_2", "gAAAA_oai_2", "encrypted_content"] {
        assert!(
            !gemini_str.contains(forbidden),
            "OpenAI->Gemini switch must not leak '{forbidden}' into GenerateContentRequest: {gemini_json}"
        );
    }

    // Meanwhile Turn 1's Gemini signatures MUST survive intact in append-only JSONL and reappear
    // verbatim on the Turn 3 Gemini request!
    for required in [
        "sig-gem-thought==",
        "sig-gem-fc==",
        "sig-gem-exec==",
        "sig-gem-trailing==",
    ] {
        assert!(
            gemini_str.contains(required),
            "Gemini->OpenAI->Gemini round-trip must preserve native Gemini signature '{required}': {gemini_json}"
        );
    }

    // Verify no empty unsigned thought part was emitted for Turn 2's stripped OpenAI signature-only thought.
    let contents = gemini_json["contents"].as_array().expect("contents");
    for msg in contents {
        for part in msg["parts"].as_array().expect("parts") {
            if part.get("thought") == Some(&json!(true)) && part.get("thoughtSignature").is_none() {
                assert!(
                    !part["text"].as_str().unwrap_or("").is_empty(),
                    "must not emit empty unsigned thought part: {gemini_json}"
                );
            }
        }
    }

    // Verify JSONL persistence round-trip kept BOTH providers' raw entries intact on disk.
    let raw_jsonl = agent.tree().to_jsonl().expect("to_jsonl");
    assert!(raw_jsonl.contains("sig-gem-thought=="));
    assert!(raw_jsonl.contains("gAAAA_oai_2"));
    let reloaded = SessionTree::from_jsonl(&raw_jsonl).expect("reload jsonl");
    assert_eq!(&reloaded, agent.tree());
}
