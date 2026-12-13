//! Deterministic integration tests for Post-M1 native Gemini RPCs (`models.list`,
//! `gemini.cache.*`, `gemini.file.*`), toggleable server-side tools (`google_search`,
//! `url_context`, `code_execution`), and shared swarm `CachedContent` prefix inheritance (`[D29]`).
//!
//! Zero live Gemini API calls (`[D8]`): all HTTP interactions hit a local loopback mock server.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent, SessionTree,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, RpcClientError, error_codes};
use epsilon_gemini::{GeminiAuth, GeminiClient, RetryPolicy};
use epsilon_proto::{EntryKind, ModelConfig, ThinkingLevel, TokenUsage};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

// -----------------------------------------------------------------------------
// Deterministic Loopback Mock Gemini Server (AI Studio REST + SSE)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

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
        let base_url_bg = base_url.clone();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept = listener.accept() => {
                        let Ok((mut socket, _)) = accept else { break };
                        let recorded_req = Arc::clone(&recorded_bg);
                        let base_url_req = base_url_bg.clone();
                        tokio::spawn(async move {
                            if let Some(req) = read_http_request(&mut socket).await {
                                let (status, headers, body) =
                                    handle_mock_gemini_request(&req, &base_url_req);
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
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut resp = format!("HTTP/1.1 {status}\r\n");
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct {
        resp.push_str("content-type: application/json\r\n");
    }
    resp.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    ));
    socket.write_all(resp.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.flush().await
}

fn handle_mock_gemini_request(
    req: &RecordedHttpRequest,
    base_url: &str,
) -> (&'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));

    // 1. Paginated Model Discovery (`GET /v1beta/models`)
    if req.method == "GET" && path == "/v1beta/models" {
        if query.contains("pageToken=page-2") {
            let body = serde_json::to_vec(&json!({
                "models": [
                    {
                        "name": "models/gemini-2.5-flash",
                        "displayName": "Gemini 2.5 Flash",
                        "inputTokenLimit": 1048576,
                        "outputTokenLimit": 65536,
                        "thinking": true
                    }
                ]
            }))
            .unwrap();
            return ("200 OK", vec![], body);
        }
        let body = serde_json::to_vec(&json!({
            "models": [
                {
                    "name": "models/gemini-2.5-pro",
                    "displayName": "Gemini 2.5 Pro",
                    "inputTokenLimit": 2097152,
                    "outputTokenLimit": 65536,
                    "thinking": true
                }
            ],
            "nextPageToken": "page-2"
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }

    // 2. Explicit CachedContent CRUD
    if req.method == "POST" && path == "/v1beta/cachedContents" {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_default();
        let body = serde_json::to_vec(&json!({
            "name": "cachedContents/cache-001",
            "model": parsed.get("model").cloned().unwrap_or(json!("models/gemini-2.5-pro")),
            "displayName": parsed.get("displayName").cloned().unwrap_or(json!("prefix")),
            "expireTime": "2026-12-12T01:00:00Z",
            "usageMetadata": { "totalTokenCount": 4096 }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path == "/v1beta/cachedContents" {
        let body = serde_json::to_vec(&json!({
            "cachedContents": [
                {
                    "name": "cachedContents/cache-001",
                    "model": "models/gemini-2.5-pro",
                    "displayName": "repo-prefix",
                    "expireTime": "2026-12-12T01:00:00Z",
                    "usageMetadata": { "totalTokenCount": 4096 }
                }
            ]
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path.starts_with("/v1beta/cachedContents/") {
        let name = path.trim_start_matches("/v1beta/");
        let body = serde_json::to_vec(&json!({
            "name": name,
            "model": "models/gemini-2.5-pro",
            "displayName": "repo-prefix",
            "expireTime": "2026-12-12T01:00:00Z",
            "usageMetadata": { "totalTokenCount": 4096 }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "PATCH" && path.starts_with("/v1beta/cachedContents/") {
        let name = path.trim_start_matches("/v1beta/");
        let body = serde_json::to_vec(&json!({
            "name": name,
            "model": "models/gemini-2.5-pro",
            "displayName": "repo-prefix",
            "expireTime": "2026-12-12T03:00:00Z",
            "usageMetadata": { "totalTokenCount": 4096 }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "DELETE" && path.starts_with("/v1beta/cachedContents/") {
        return ("200 OK", vec![], b"{}".to_vec());
    }

    // 3. Gemini File API (2-step resumable upload + get/list/delete)
    if req.method == "POST" && path == "/upload/v1beta/files" {
        let cmd = req
            .headers
            .get("x-goog-upload-command")
            .map(String::as_str)
            .unwrap_or("");
        if cmd == "start" {
            let upload_url = format!("{base_url}/upload/v1beta/files?upload_id=tok-001");
            return (
                "200 OK",
                vec![("x-goog-upload-url", upload_url)],
                Vec::new(),
            );
        }
        let mime = req
            .headers
            .get("content-type")
            .cloned()
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let body = serde_json::to_vec(&json!({
            "file": {
                "name": "files/file-001",
                "displayName": "uploaded-asset",
                "mimeType": mime,
                "sizeBytes": req.body.len().to_string(),
                "uri": format!("{base_url}/v1beta/files/file-001"),
                "state": "ACTIVE"
            }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path == "/v1beta/files" {
        let body = serde_json::to_vec(&json!({
            "files": [
                {
                    "name": "files/file-001",
                    "displayName": "uploaded-asset",
                    "mimeType": "image/png",
                    "sizeBytes": "12",
                    "uri": format!("{base_url}/v1beta/files/file-001"),
                    "state": "ACTIVE"
                }
            ]
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path.starts_with("/v1beta/files/") {
        let name = path.trim_start_matches("/v1beta/");
        let body = serde_json::to_vec(&json!({
            "name": name,
            "displayName": "uploaded-asset",
            "mimeType": "image/png",
            "sizeBytes": "12",
            "uri": format!("{base_url}/v1beta/{name}"),
            "state": "ACTIVE"
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "DELETE" && path.starts_with("/v1beta/files/") {
        return ("200 OK", vec![], b"{}".to_vec());
    }

    // 4. Streaming generateContent SSE
    if req.method == "POST" && path.ends_with(":streamGenerateContent") {
        let chunk = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{ "text": "mock-gemini-ok" }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 20,
                "cachedContentTokenCount": 10,
                "thoughtsTokenCount": 0,
                "candidatesTokenCount": 5,
                "totalTokenCount": 25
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
        vec![],
        format!(
            "{{\"error\":{{\"code\":404,\"message\":\"unhandled {}\"}}}}",
            req.target
        )
        .into_bytes(),
    )
}

struct DummyModelClient;

#[async_trait]
impl ModelClient for DummyModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Ok(Box::pin(stream::iter(vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "dummy".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage::default()),
                finish_reason: Some("STOP".to_owned()),
            }),
        ])))
    }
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

fn loopback_gemini_client(base_url: &str) -> Arc<GeminiClient> {
    let auth = GeminiAuth::ApiKey {
        api_key: "test-api-key".to_owned(),
        base_url: base_url.to_owned(),
    };
    Arc::new(
        GeminiClient::new(auth)
            .expect("build loopback GeminiClient")
            .with_retry_policy(RetryPolicy::no_delay(0)),
    )
}

#[tokio::test]
async fn models_list_cache_and_file_apis_roundtrip_via_loopback_gemini_mock() {
    let mock = MockGeminiServer::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_gemini_client(loopback_gemini_client(mock.base_url()));
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // 1. models.list aggregates both paginated responses.
    let models_resp = client
        .call("models.list", json!({}))
        .await
        .expect("models.list");
    let models = models_resp["models"].as_array().expect("models array");
    assert_eq!(models.len(), 2);
    assert_eq!(models[0]["name"], json!("models/gemini-2.5-pro"));
    assert_eq!(models[1]["name"], json!("models/gemini-2.5-flash"));

    // 2. gemini.cache.create -> get -> list -> update_ttl -> delete.
    let created_cache = client
        .call(
            "gemini.cache.create",
            json!({
                "model": "gemini-2.5-pro",
                "display_name": "repo-prefix",
                "system_instruction": "Read-only architecture digest",
                "contents": ["File A contents", "File B contents"],
                "ttl": "3600s"
            }),
        )
        .await
        .expect("gemini.cache.create");
    assert_eq!(created_cache["name"], json!("cachedContents/cache-001"));
    assert_eq!(created_cache["model"], json!("models/gemini-2.5-pro"));

    let fetched_cache = client
        .call(
            "gemini.cache.get",
            json!({ "name": "cachedContents/cache-001" }),
        )
        .await
        .expect("gemini.cache.get");
    assert_eq!(fetched_cache["name"], json!("cachedContents/cache-001"));

    let listed_caches = client
        .call("gemini.cache.list", json!({ "page_size": 10 }))
        .await
        .expect("gemini.cache.list");
    assert_eq!(listed_caches["cachedContents"].as_array().unwrap().len(), 1);

    let updated_cache = client
        .call(
            "gemini.cache.update_ttl",
            json!({ "name": "cachedContents/cache-001", "ttl": "7200s" }),
        )
        .await
        .expect("gemini.cache.update_ttl");
    assert_eq!(updated_cache["expireTime"], json!("2026-12-12T03:00:00Z"));

    let deleted_cache = client
        .call(
            "gemini.cache.delete",
            json!({ "name": "cachedContents/cache-001" }),
        )
        .await
        .expect("gemini.cache.delete");
    assert_eq!(deleted_cache["deleted"], json!(true));

    // 3. gemini.file.upload (magic-byte PNG detection + markdown extension) -> get -> list -> delete.
    let png_path = tmp.path().join("diagram.bin");
    std::fs::write(&png_path, b"\x89PNG\r\n\x1a\nfake-png-data").expect("write png");

    let uploaded_png = client
        .call(
            "gemini.file.upload",
            json!({
                "path": png_path.to_string_lossy(),
                "display_name": "arch-diagram"
            }),
        )
        .await
        .expect("gemini.file.upload png");
    assert_eq!(uploaded_png["name"], json!("files/file-001"));
    assert_eq!(uploaded_png["mimeType"], json!("image/png"));

    let md_path = tmp.path().join("notes.md");
    std::fs::write(&md_path, "# Notes\nHello world\n").expect("write md");
    let uploaded_md = client
        .call(
            "gemini.file.upload",
            json!({ "path": md_path.to_string_lossy() }),
        )
        .await
        .expect("gemini.file.upload md");
    assert_eq!(uploaded_md["mimeType"], json!("text/markdown"));

    let fetched_file = client
        .call("gemini.file.get", json!({ "name": "files/file-001" }))
        .await
        .expect("gemini.file.get");
    assert_eq!(fetched_file["state"], json!("ACTIVE"));

    let listed_files = client
        .call("gemini.file.list", json!({}))
        .await
        .expect("gemini.file.list");
    assert_eq!(listed_files["files"].as_array().unwrap().len(), 1);

    let deleted_file = client
        .call("gemini.file.delete", json!({ "name": "files/file-001" }))
        .await
        .expect("gemini.file.delete");
    assert_eq!(deleted_file["deleted"], json!(true));

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn gemini_rest_rpcs_fail_closed_when_unconfigured_and_file_upload_enforces_bounds() {
    let tmp = TempDir::new().expect("tempdir");

    // A. Daemon with only a non-Gemini ModelClient -> all Gemini REST RPCs fail closed with MODEL_ERROR.
    let home_unconf = tmp.path().join("home-unconf");
    let cfg_unconf =
        DaemonConfig::for_home_dir(&home_unconf).with_model(Arc::new(DummyModelClient));
    let daemon_unconf = DaemonServer::bind(cfg_unconf).await.expect("bind").spawn();
    let client_unconf = RpcClient::connect_unix(daemon_unconf.socket_path())
        .await
        .expect("connect");

    for (method, params) in [
        ("models.list", json!({})),
        ("gemini.cache.list", json!({})),
        ("gemini.cache.get", json!({ "name": "cachedContents/x" })),
        ("gemini.file.list", json!({})),
        ("gemini.file.upload", json!({ "path": "/nonexistent" })),
    ] {
        let err = client_unconf
            .call(method, params)
            .await
            .expect_err(&format!(
                "{method} should fail closed when GeminiClient is absent"
            ));
        match err {
            RpcClientError::Rpc { code, message, .. } => {
                assert_eq!(
                    code,
                    error_codes::MODEL_ERROR,
                    "{method} returned unexpected code {code}: {message}"
                );
            }
            other => panic!("expected RpcError for {method}, got {other:?}"),
        }
    }
    daemon_unconf.shutdown().await.expect("shutdown");

    // B. Bounded upload size + regular file + unknown binary MIME fail-closed checks.
    let mock = MockGeminiServer::start().await;
    let home_bounded = tmp.path().join("home-bounded");
    let cfg_bounded = DaemonConfig::for_home_dir(&home_bounded)
        .with_gemini_client(loopback_gemini_client(mock.base_url()))
        .with_max_file_upload_bytes(16);
    let daemon_bounded = DaemonServer::bind(cfg_bounded).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon_bounded.socket_path())
        .await
        .expect("connect");

    let oversized = tmp.path().join("big.txt");
    std::fs::write(&oversized, vec![b'a'; 32]).expect("write big");
    let err = client
        .call(
            "gemini.file.upload",
            json!({ "path": oversized.to_string_lossy() }),
        )
        .await
        .expect_err("oversized file must fail closed");
    assert!(
        err.to_string().contains("exceeds maximum allowed size"),
        "unexpected err: {err}"
    );

    let dir_err = client
        .call(
            "gemini.file.upload",
            json!({ "path": tmp.path().to_string_lossy() }),
        )
        .await
        .expect_err("directory upload must fail closed");
    assert!(
        dir_err.to_string().contains("regular file"),
        "unexpected err: {dir_err}"
    );

    let binary_unknown = tmp.path().join("mystery.dat");
    std::fs::write(&binary_unknown, [0x00, 0x01, 0xFE, 0xFF]).expect("write mystery");
    let mime_err = client
        .call(
            "gemini.file.upload",
            json!({ "path": binary_unknown.to_string_lossy() }),
        )
        .await
        .expect_err("unknown binary without explicit mime_type must fail closed");
    assert!(
        mime_err.to_string().contains("MIME type"),
        "unexpected err: {mime_err}"
    );

    daemon_bounded.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn session_tools_and_partial_model_updates_persist_in_jsonl_and_reach_gemini_wire() {
    let mock = MockGeminiServer::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).expect("mkdir ws");

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_gemini_client(loopback_gemini_client(mock.base_url()));
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    let initial_model = ModelConfig {
        thinking_level: ThinkingLevel::XHigh,
        cached_content: Some("cachedContents/prefix-1".to_owned()),
        ..ModelConfig::new("gemini-2.5-pro")
    };
    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": ws.to_string_lossy(),
                "model": initial_model,
            }),
        )
        .await
        .expect("session.create");
    let session_id = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    // Toggle google_search via session.set_tools: MUST preserve thinking_level=xhigh & cached_content!
    let toggled = client
        .call(
            "session.set_tools",
            json!({
                "session_id": session_id,
                "google_search": true,
                "url_context": true
            }),
        )
        .await
        .expect("session.set_tools");
    assert_eq!(toggled["model"]["model"], json!("gemini-2.5-pro"));
    assert_eq!(toggled["model"]["thinking_level"], json!("xhigh"));
    assert_eq!(toggled["model"]["google_search"], json!(true));
    assert_eq!(toggled["model"]["url_context"], json!(true));
    assert_eq!(toggled["model"]["code_execution"], json!(false));
    assert_eq!(
        toggled["model"]["cached_content"],
        json!("cachedContents/prefix-1")
    );

    // Partial update via session.set_model (string name + code_execution): MUST preserve prior flags!
    let updated = client
        .call(
            "session.set_model",
            json!({
                "session_id": session_id,
                "model": "gemini-2.5-flash",
                "code_execution": true
            }),
        )
        .await
        .expect("session.set_model");
    assert_eq!(updated["model"]["model"], json!("gemini-2.5-flash"));
    assert_eq!(updated["model"]["thinking_level"], json!("xhigh"));
    assert_eq!(updated["model"]["google_search"], json!(true));
    assert_eq!(updated["model"]["url_context"], json!(true));
    assert_eq!(updated["model"]["code_execution"], json!(true));
    assert_eq!(
        updated["model"]["cached_content"],
        json!("cachedContents/prefix-1")
    );

    // Verify durable ModelChange entries were persisted in JSONL.
    let raw_jsonl = std::fs::read_to_string(&session_path).expect("read jsonl");
    let tree = SessionTree::from_jsonl(&raw_jsonl).expect("parse tree");
    let model_changes: Vec<&ModelConfig> = tree
        .active_branch()
        .expect("branch")
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ModelChange { model } => Some(model),
            _ => None,
        })
        .collect();
    assert_eq!(model_changes.len(), 2);
    assert!(model_changes[1].google_search);
    assert!(model_changes[1].url_context);
    assert!(model_changes[1].code_execution);
    assert_eq!(
        model_changes[1].cached_content.as_deref(),
        Some("cachedContents/prefix-1")
    );

    // Submit a prompt and assert the outgoing Gemini generateContent JSON carries all 3 tools + cachedContent!
    client
        .call(
            "session.prompt",
            json!({
                "session_id": session_id,
                "text": "test wire payload",
                "wait": true
            }),
        )
        .await
        .expect("session.prompt");

    let gen_req = mock
        .requests()
        .into_iter()
        .find(|r| r.target.contains(":streamGenerateContent"))
        .expect("expected streamGenerateContent HTTP request");
    assert!(gen_req.target.contains("gemini-2.5-flash"));
    let body_json: Value = serde_json::from_slice(&gen_req.body).expect("parse wire body");
    assert_eq!(body_json["cachedContent"], json!("cachedContents/prefix-1"));
    let tools = body_json["tools"].as_array().expect("tools array");
    assert!(tools.iter().any(|t| t.get("googleSearch").is_some()));
    assert!(tools.iter().any(|t| t.get("urlContext").is_some()));
    assert!(tools.iter().any(|t| t.get("codeExecution").is_some()));

    // Clear cached_content via explicit JSON null.
    let cleared = client
        .call(
            "session.set_tools",
            json!({
                "session_id": session_id,
                "cached_content": null
            }),
        )
        .await
        .expect("clear cached_content");
    assert!(cleared["model"].get("cached_content").is_none());

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn swarm_shared_cached_content_inherits_across_workers_and_survives_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    // Phase 1: Create swarm with shared_cached_content and spawn workers with various overrides.
    {
        let cfg = DaemonConfig::for_home_dir(&home).with_model(Arc::new(DummyModelClient));
        let daemon = DaemonServer::bind(cfg).await.expect("bind 1").spawn();
        let client = RpcClient::connect_unix(daemon.socket_path())
            .await
            .expect("connect 1");

        let created = client
            .call(
                "swarm.create",
                json!({
                    "swarm_id": "sw-cache",
                    "title": "shared cache swarm",
                    "base_repo_path": repo.to_string_lossy(),
                    "shared_cached_content": "cachedContents/shared-repo",
                    "google_search": true
                }),
            )
            .await
            .expect("swarm.create");
        assert_eq!(
            created["shared_cached_content"],
            json!("cachedContents/shared-repo")
        );
        assert_eq!(
            created["roster"]["members"]["coordinator"]["model"]["cached_content"],
            json!("cachedContents/shared-repo")
        );
        assert_eq!(
            created["roster"]["members"]["coordinator"]["model"]["google_search"],
            json!(true)
        );

        // Worker inheriting default model + shared prefix.
        let w1 = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "sw-cache",
                    "name": "worker-inherit",
                    "start": false
                }),
            )
            .await
            .expect("add worker-inherit");
        assert_eq!(
            w1["members"][0]["model"]["cached_content"],
            json!("cachedContents/shared-repo")
        );

        // Worker specifying a different model name STILL inherits swarm shared prefix!
        let w2 = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "sw-cache",
                    "name": "worker-flash",
                    "model": "gemini-2.5-flash",
                    "code_execution": true,
                    "start": false
                }),
            )
            .await
            .expect("add worker-flash");
        assert_eq!(
            w2["members"][0]["model"]["model"],
            json!("gemini-2.5-flash")
        );
        assert_eq!(w2["members"][0]["model"]["code_execution"], json!(true));
        assert_eq!(
            w2["members"][0]["model"]["cached_content"],
            json!("cachedContents/shared-repo")
        );

        // Worker explicitly overriding cached_content.
        let w3 = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "sw-cache",
                    "name": "worker-override",
                    "cached_content": "cachedContents/custom-1",
                    "start": false
                }),
            )
            .await
            .expect("add worker-override");
        assert_eq!(
            w3["members"][0]["model"]["cached_content"],
            json!("cachedContents/custom-1")
        );

        // Worker explicitly opting out via cached_content: null.
        let w4 = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "sw-cache",
                    "name": "worker-nocache",
                    "cached_content": null,
                    "start": false
                }),
            )
            .await
            .expect("add worker-nocache");
        assert!(w4["members"][0]["model"].get("cached_content").is_none());

        // Partial tool update via swarm.model preserves model, thinking_level, and cached_content!
        let updated = client
            .call(
                "swarm.model",
                json!({
                    "swarm_id": "sw-cache",
                    "member": "worker-flash",
                    "url_context": true
                }),
            )
            .await
            .expect("swarm.model partial update");
        assert_eq!(
            updated["member"]["model"]["model"],
            json!("gemini-2.5-flash")
        );
        assert_eq!(updated["member"]["model"]["url_context"], json!(true));
        assert_eq!(updated["member"]["model"]["code_execution"], json!(true));
        assert_eq!(
            updated["member"]["model"]["cached_content"],
            json!("cachedContents/shared-repo")
        );

        daemon.shutdown().await.expect("shutdown 1");
    }

    // Phase 2: Restart daemon over the same home_dir and verify shared_cached_content persisted!
    {
        let cfg = DaemonConfig::for_home_dir(&home).with_model(Arc::new(DummyModelClient));
        let daemon = DaemonServer::bind(cfg).await.expect("bind 2").spawn();
        let client = RpcClient::connect_unix(daemon.socket_path())
            .await
            .expect("connect 2");

        let status = client
            .call("swarm.status", json!({ "swarm_id": "sw-cache" }))
            .await
            .expect("swarm.status after restart");
        assert_eq!(
            status["shared_cached_content"],
            json!("cachedContents/shared-repo")
        );

        let w5 = client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": "sw-cache",
                    "name": "worker-post-restart",
                    "model": "gemini-2.5-pro",
                    "start": false
                }),
            )
            .await
            .expect("add worker after restart");
        assert_eq!(
            w5["members"][0]["model"]["cached_content"],
            json!("cachedContents/shared-repo")
        );

        daemon.shutdown().await.expect("shutdown 2");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn gemini_file_upload_rejects_fifo_and_symlink_to_fifo_without_blocking_and_accepts_regular_symlink()
 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    let mock = MockGeminiServer::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-fifo");
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_gemini_client(loopback_gemini_client(mock.base_url()));
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // 1. Create a real FIFO via mkfifo(2) with no writer (an unbounded open(O_RDONLY) would hang).
    let fifo_path = tmp.path().join("blocked.fifo");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).expect("CString fifo");
    // SAFETY: c_fifo is a valid NUL-terminated path pointer for mkfifo(2).
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let fifo_err = tokio::time::timeout(
        Duration::from_secs(2),
        client.call(
            "gemini.file.upload",
            json!({ "path": fifo_path.to_string_lossy() }),
        ),
    )
    .await
    .expect("gemini.file.upload on FIFO must not block")
    .expect_err("FIFO upload must fail closed");
    match fifo_err {
        RpcClientError::Rpc { code, message, .. } => {
            assert_eq!(code, epsilon_proto::RpcError::INVALID_PARAMS);
            assert!(
                message.contains("regular file"),
                "unexpected FIFO error message: {message}"
            );
        }
        other => panic!("expected Rpc error for FIFO, got {other:?}"),
    }

    // 2. Create a symlink pointing to that FIFO; must also fail closed promptly without hanging.
    let fifo_link = tmp.path().join("link-to-fifo");
    symlink(&fifo_path, &fifo_link).expect("symlink to fifo");
    let link_fifo_err = tokio::time::timeout(
        Duration::from_secs(2),
        client.call(
            "gemini.file.upload",
            json!({ "path": fifo_link.to_string_lossy() }),
        ),
    )
    .await
    .expect("gemini.file.upload on symlink-to-FIFO must not block")
    .expect_err("symlink-to-FIFO upload must fail closed");
    match link_fifo_err {
        RpcClientError::Rpc { code, message, .. } => {
            assert_eq!(code, epsilon_proto::RpcError::INVALID_PARAMS);
            assert!(
                message.contains("regular file"),
                "unexpected symlink-to-FIFO error message: {message}"
            );
        }
        other => panic!("expected Rpc error for symlink-to-FIFO, got {other:?}"),
    }

    // Zero HTTP calls should have reached the mock Gemini server from the rejected non-regular files.
    assert!(
        mock.requests().is_empty(),
        "rejected FIFO uploads must not call Gemini HTTP: {:?}",
        mock.requests()
    );

    // 3. A symlink pointing to a regular file must still succeed cleanly.
    let target_file = tmp.path().join("real.txt");
    std::fs::write(&target_file, b"hello via symlink").expect("write real file");
    let regular_link = tmp.path().join("link-to-real.txt");
    symlink(&target_file, &regular_link).expect("symlink to regular file");

    let uploaded = tokio::time::timeout(
        Duration::from_secs(2),
        client.call(
            "gemini.file.upload",
            json!({ "path": regular_link.to_string_lossy() }),
        ),
    )
    .await
    .expect("gemini.file.upload on regular symlink timed out")
    .expect("symlink to regular file should upload cleanly");
    assert_eq!(uploaded["mimeType"], json!("text/plain"));
    assert_eq!(uploaded["sizeBytes"], json!("17"));

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn gemini_cache_create_rejects_out_of_scope_and_malformed_models_before_http() {
    let mock = MockGeminiServer::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-model-norm");
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_gemini_client(loopback_gemini_client(mock.base_url()));
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    for bad_model in [
        "projects/other/locations/us-central1/publishers/google/models/gemini-2.5-pro",
        "models/",
        "../gemini-2.5-pro",
        "foo/bar",
        "models/gemini-2.5-pro?x=1",
    ] {
        let err = client
            .call(
                "gemini.cache.create",
                json!({
                    "model": bad_model,
                    "contents": ["hello"]
                }),
            )
            .await
            .expect_err(&format!("expected model '{bad_model}' to fail closed"));
        match err {
            RpcClientError::Rpc { code, .. } => {
                assert_eq!(
                    code,
                    epsilon_proto::RpcError::INVALID_PARAMS,
                    "unexpected code for '{bad_model}': {err:?}"
                );
            }
            other => panic!("expected Rpc error for '{bad_model}', got {other:?}"),
        }
    }

    assert!(
        mock.requests().is_empty(),
        "rejected cache.create requests must not reach Gemini HTTP: {:?}",
        mock.requests()
    );

    daemon.shutdown().await.expect("shutdown");
}
