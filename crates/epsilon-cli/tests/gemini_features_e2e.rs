//! End-to-end CLI tests for Post-M1 native Gemini features (`[D29]`):
//! `epsilon models`, `epsilon cache`, `epsilon file`, `--google-search` / `--url-context` /
//! `--code-execution` / `--cached-content`, `epsilon session tools`, and shared swarm prefix caching.
//!
//! Strictly hermetic: strips inherited `EPSILON_*`, `GEMINI_*`, `GOOGLE_*`, and `CLOUDSDK_CONFIG`
//! env vars, and targets only a local loopback mock Gemini HTTP server (`[D8]`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use epsilon_daemon::RpcClient;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::oneshot;

const DAEMON_READINESS_TIMEOUT: Duration = Duration::from_secs(20);

const HERMETIC_STRIP_ENV_VARS: &[&str] = &[
    "EPSILON_SOCK",
    "EPSILON_HOME",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_SSH_BIN",
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_BASE_URL",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
];

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

fn socket_tempdir() -> TempDir {
    use std::os::unix::fs::PermissionsExt;

    // A long TMPDIR can exceed the Unix socket path limit. Keep the repo under
    // the caller's TMPDIR so its ancestor AGENTS.md discovery stays unchanged.
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("create private socket directory")
}

fn hermetic_tokio_cmd() -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd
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

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct LoopbackGeminiMock {
    base_url: String,
    recorded: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackGeminiMock {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock");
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
                    accepted = listener.accept() => {
                        let Ok((mut socket, _)) = accepted else { break };
                        let rec = Arc::clone(&recorded_bg);
                        let base = base_url_bg.clone();
                        tokio::spawn(async move {
                            if let Some(req) = read_http_request(&mut socket).await {
                                let (status, headers, body) = handle_mock(&req, &base);
                                rec.lock().unwrap().push(req);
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

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Drop for LoopbackGeminiMock {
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
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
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

fn handle_mock(
    req: &RecordedHttpRequest,
    base_url: &str,
) -> (&'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, _query) = req.target.split_once('?').unwrap_or((&req.target, ""));

    if req.method == "GET" && path == "/v1beta/models" {
        let body = serde_json::to_vec(&json!({
            "models": [
                {
                    "name": "models/gemini-2.5-pro",
                    "displayName": "Gemini 2.5 Pro",
                    "inputTokenLimit": 2097152,
                    "outputTokenLimit": 65536,
                    "thinking": true
                },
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

    if req.method == "POST" && path == "/v1beta/cachedContents" {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap_or_default();
        let body = serde_json::to_vec(&json!({
            "name": "cachedContents/cache-e2e",
            "model": parsed.get("model").cloned().unwrap_or(json!("models/gemini-2.5-pro")),
            "displayName": parsed.get("displayName").cloned().unwrap_or(json!("repo-cache")),
            "expireTime": "2026-12-12T01:00:00Z",
            "usageMetadata": { "totalTokenCount": 8192 }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path == "/v1beta/cachedContents" {
        let body = serde_json::to_vec(&json!({
            "cachedContents": [{
                "name": "cachedContents/cache-e2e",
                "model": "models/gemini-2.5-pro",
                "displayName": "repo-cache",
                "expireTime": "2026-12-12T01:00:00Z",
                "usageMetadata": { "totalTokenCount": 8192 }
            }]
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path == "/v1beta/cachedContents/cache-e2e" {
        let body = serde_json::to_vec(&json!({
            "name": "cachedContents/cache-e2e",
            "model": "models/gemini-2.5-pro",
            "displayName": "repo-cache",
            "expireTime": "2026-12-12T01:00:00Z",
            "usageMetadata": { "totalTokenCount": 8192 }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "PATCH" && path == "/v1beta/cachedContents/cache-e2e" {
        let body = serde_json::to_vec(&json!({
            "name": "cachedContents/cache-e2e",
            "model": "models/gemini-2.5-pro",
            "displayName": "repo-cache",
            "expireTime": "2026-12-12T04:00:00Z",
            "usageMetadata": { "totalTokenCount": 8192 }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "DELETE" && path == "/v1beta/cachedContents/cache-e2e" {
        return ("200 OK", vec![], b"{}".to_vec());
    }

    if req.method == "POST" && path == "/upload/v1beta/files" {
        let cmd = req
            .headers
            .get("x-goog-upload-command")
            .map(String::as_str)
            .unwrap_or("");
        if cmd == "start" {
            return (
                "200 OK",
                vec![(
                    "x-goog-upload-url",
                    format!("{base_url}/upload/v1beta/files?upload_id=e2e-tok"),
                )],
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
                "name": "files/e2e-file-1",
                "displayName": "arch-diagram",
                "mimeType": mime,
                "sizeBytes": req.body.len().to_string(),
                "uri": format!("{base_url}/v1beta/files/e2e-file-1"),
                "state": "ACTIVE"
            }
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path == "/v1beta/files" {
        let body = serde_json::to_vec(&json!({
            "files": [{
                "name": "files/e2e-file-1",
                "displayName": "arch-diagram",
                "mimeType": "image/png",
                "sizeBytes": "16",
                "uri": format!("{base_url}/v1beta/files/e2e-file-1"),
                "state": "ACTIVE"
            }]
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "GET" && path == "/v1beta/files/e2e-file-1" {
        let body = serde_json::to_vec(&json!({
            "name": "files/e2e-file-1",
            "displayName": "arch-diagram",
            "mimeType": "image/png",
            "sizeBytes": "16",
            "uri": format!("{base_url}/v1beta/files/e2e-file-1"),
            "state": "ACTIVE"
        }))
        .unwrap();
        return ("200 OK", vec![], body);
    }
    if req.method == "DELETE" && path == "/v1beta/files/e2e-file-1" {
        return ("200 OK", vec![], b"{}".to_vec());
    }

    if req.method == "POST" && path.ends_with(":streamGenerateContent") {
        let chunk = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{ "text": "e2e-gemini-reply" }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 30,
                "cachedContentTokenCount": 20,
                "thoughtsTokenCount": 0,
                "candidatesTokenCount": 6,
                "totalTokenCount": 36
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

async fn run_cli(home: &Path, sock: &Path, args: &[&str]) -> (String, String) {
    let out = hermetic_tokio_cmd()
        .env("EPSILON_HOME", home)
        .env("EPSILON_SOCK", sock)
        .arg("--no-autostart")
        .args(args)
        .output()
        .await
        .expect("spawn epsilon cli");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "epsilon {:?} failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        args,
        out.status
    );
    (stdout, stderr)
}

#[tokio::test]
async fn cli_gemini_models_cache_file_tools_and_swarm_shared_prefix_e2e() {
    let mock = LoopbackGeminiMock::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let socket_dir = socket_tempdir();
    let sock = socket_dir.path().join("daemon.sock");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    init_git_repo(&repo);

    // Spawn foreground `epsilon daemon` wired to our local loopback mock Gemini server.
    let mut daemon_child = hermetic_tokio_cmd()
        .env("EPSILON_HOME", &home)
        .env("EPSILON_SOCK", &sock)
        .env("GEMINI_API_KEY", "e2e-test-key")
        .env("GEMINI_API_BASE_URL", &mock.base_url)
        .env("CLOUDSDK_CONFIG", tmp.path().join("empty-gcloud"))
        .arg("daemon")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epsilon daemon");

    let daemon_stdout = daemon_child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(daemon_stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("daemon readiness timeout")
        .expect("read daemon readiness");
    assert!(
        ready_line.contains("epsilon daemon listening on"),
        "unexpected daemon ready line: {ready_line}"
    );

    // Confirm daemon RPC is responsive and model_configured == true.
    let rpc = RpcClient::connect_unix(&sock).await.expect("connect rpc");
    let info = rpc
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info["model_configured"], json!(true));
    drop(rpc);

    // 1. `epsilon models` (table + --json)
    let (models_table, _) = run_cli(&home, &sock, &["models"]).await;
    assert!(models_table.contains("MODEL"), "table={models_table}");
    assert!(
        models_table.contains("gemini-2.5-pro"),
        "table={models_table}"
    );
    assert!(
        models_table.contains("gemini-2.5-flash"),
        "table={models_table}"
    );

    let (models_json_raw, _) = run_cli(&home, &sock, &["models", "--json"]).await;
    let models_json: Value = serde_json::from_str(&models_json_raw).expect("parse models json");
    assert_eq!(models_json["models"].as_array().unwrap().len(), 2);

    // 2. `epsilon cache create|get|list|ttl|delete`
    let sys_file = tmp.path().join("system.txt");
    let ctx_file = tmp.path().join("context.txt");
    fs::write(&sys_file, "Shared system guidelines").expect("write sys");
    fs::write(&ctx_file, "Large repository snapshot").expect("write ctx");

    let (cache_create_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "cache",
            "create",
            "--model",
            "gemini-2.5-pro",
            "--ttl",
            "3600s",
            "--display-name",
            "repo-cache",
            "--system-file",
            sys_file.to_str().unwrap(),
            "--file",
            ctx_file.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    let cache_created: Value = serde_json::from_str(&cache_create_raw).expect("parse cache create");
    assert_eq!(cache_created["name"], json!("cachedContents/cache-e2e"));

    let (cache_get_raw, _) = run_cli(
        &home,
        &sock,
        &["cache", "get", "cachedContents/cache-e2e", "--json"],
    )
    .await;
    let cache_got: Value = serde_json::from_str(&cache_get_raw).expect("parse cache get");
    assert_eq!(cache_got["name"], json!("cachedContents/cache-e2e"));

    let (cache_list_raw, _) = run_cli(&home, &sock, &["cache", "list", "--json"]).await;
    let cache_list: Value = serde_json::from_str(&cache_list_raw).expect("parse cache list");
    assert_eq!(cache_list["cachedContents"].as_array().unwrap().len(), 1);

    let (cache_ttl_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "cache",
            "ttl",
            "cachedContents/cache-e2e",
            "7200s",
            "--json",
        ],
    )
    .await;
    let cache_ttl: Value = serde_json::from_str(&cache_ttl_raw).expect("parse cache ttl");
    assert_eq!(cache_ttl["expireTime"], json!("2026-12-12T04:00:00Z"));

    let (cache_del_raw, _) = run_cli(
        &home,
        &sock,
        &["cache", "delete", "cachedContents/cache-e2e", "--json"],
    )
    .await;
    let cache_del: Value = serde_json::from_str(&cache_del_raw).expect("parse cache delete");
    assert_eq!(cache_del["deleted"], json!(true));

    // 3. `epsilon file upload|get|list|delete`
    let png_file = tmp.path().join("diagram.png");
    fs::write(&png_file, b"\x89PNG\r\n\x1a\npng-payload-1234").expect("write png");

    let (file_up_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "file",
            "upload",
            png_file.to_str().unwrap(),
            "--display-name",
            "arch-diagram",
            "--json",
        ],
    )
    .await;
    let file_up: Value = serde_json::from_str(&file_up_raw).expect("parse file upload");
    assert_eq!(file_up["name"], json!("files/e2e-file-1"));
    assert_eq!(file_up["mimeType"], json!("image/png"));

    let (file_get_raw, _) =
        run_cli(&home, &sock, &["file", "get", "files/e2e-file-1", "--json"]).await;
    let file_got: Value = serde_json::from_str(&file_get_raw).expect("parse file get");
    assert_eq!(file_got["state"], json!("ACTIVE"));

    let (file_list_raw, _) = run_cli(&home, &sock, &["file", "list", "--json"]).await;
    let file_list: Value = serde_json::from_str(&file_list_raw).expect("parse file list");
    assert_eq!(file_list["files"].as_array().unwrap().len(), 1);

    let (file_del_raw, _) = run_cli(
        &home,
        &sock,
        &["file", "delete", "files/e2e-file-1", "--json"],
    )
    .await;
    let file_del: Value = serde_json::from_str(&file_del_raw).expect("parse file delete");
    assert_eq!(file_del["deleted"], json!(true));

    // 4. `epsilon prompt` (alias for `run`) with `--google-search`, `--url-context`,
    //    `--code-execution`, and `--cached-content`, verifying wire request reaches mock server!
    let (prompt_out, _) = run_cli(
        &home,
        &sock,
        &[
            "prompt",
            "--cwd",
            repo.to_str().unwrap(),
            "--model",
            "gemini-2.5-pro",
            "--google-search",
            "--url-context",
            "--code-execution",
            "--cached-content",
            "cachedContents/cache-e2e",
            "--json",
            "Check latest docs",
        ],
    )
    .await;
    let last_line = prompt_out.lines().last().expect("prompt json summary");
    let prompt_summary: Value = serde_json::from_str(last_line).expect("parse prompt summary");
    let created_session_id = prompt_summary["session_id"].as_str().unwrap().to_owned();

    let gen_req = mock
        .requests()
        .into_iter()
        .find(|r| r.target.contains(":streamGenerateContent"))
        .expect("expected streamGenerateContent HTTP request");
    let wire_body: Value = serde_json::from_slice(&gen_req.body).expect("parse wire body");
    assert_eq!(
        wire_body["cachedContent"],
        json!("cachedContents/cache-e2e")
    );
    let wire_tools = wire_body["tools"].as_array().expect("wire tools");
    assert!(wire_tools.iter().any(|t| t.get("googleSearch").is_some()));
    assert!(wire_tools.iter().any(|t| t.get("urlContext").is_some()));
    assert!(wire_tools.iter().any(|t| t.get("codeExecution").is_some()));

    // 5. `epsilon session tools` toggles google_search off while preserving other tools & cache.
    let (tools_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "session",
            "tools",
            "--session",
            &created_session_id,
            "--no-google-search",
            "--json",
        ],
    )
    .await;
    let tools_json: Value = serde_json::from_str(&tools_raw).expect("parse session tools");
    assert_eq!(tools_json["model"]["google_search"], json!(false));
    assert_eq!(tools_json["model"]["url_context"], json!(true));
    assert_eq!(tools_json["model"]["code_execution"], json!(true));
    assert_eq!(
        tools_json["model"]["cached_content"],
        json!("cachedContents/cache-e2e")
    );

    // 6. `epsilon swarm create --cached-content ...` -> `swarm add` inherits -> `swarm model` toggles tools.
    let (sw_create_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "swarm",
            "create",
            "cache-swarm",
            "--id",
            "sw-e2e",
            "--repo",
            repo.to_str().unwrap(),
            "--cached-content",
            "cachedContents/shared-e2e",
            "--google-search",
            "--json",
        ],
    )
    .await;
    let sw_created: Value = serde_json::from_str(&sw_create_raw).expect("parse swarm create");
    assert_eq!(
        sw_created["shared_cached_content"],
        json!("cachedContents/shared-e2e")
    );

    let (sw_add_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "swarm",
            "add",
            "worker-1",
            "--swarm",
            "sw-e2e",
            "--model",
            "gemini-2.5-flash",
            "--no-start",
            "--json",
        ],
    )
    .await;
    let sw_added: Value = serde_json::from_str(&sw_add_raw).expect("parse swarm add");
    assert_eq!(
        sw_added["members"][0]["model"]["model"],
        json!("gemini-2.5-flash")
    );
    assert_eq!(
        sw_added["members"][0]["model"]["cached_content"],
        json!("cachedContents/shared-e2e")
    );

    let (sw_model_raw, _) = run_cli(
        &home,
        &sock,
        &[
            "swarm",
            "model",
            "worker-1",
            "--swarm",
            "sw-e2e",
            "--code-execution",
            "--json",
        ],
    )
    .await;
    let sw_model: Value = serde_json::from_str(&sw_model_raw).expect("parse swarm model");
    assert_eq!(
        sw_model["member"]["model"]["model"],
        json!("gemini-2.5-flash")
    );
    assert_eq!(sw_model["member"]["model"]["code_execution"], json!(true));
    assert_eq!(
        sw_model["member"]["model"]["cached_content"],
        json!("cachedContents/shared-e2e")
    );

    // 7. Stop daemon cleanly via `epsilon daemon stop`.
    let (stop_out, _) = run_cli(&home, &sock, &["daemon", "stop"]).await;
    assert!(
        stop_out.contains("stopped epsilon daemon"),
        "stop_out={stop_out}"
    );
    let exit_status = tokio::time::timeout(Duration::from_secs(5), daemon_child.wait())
        .await
        .expect("daemon exit timeout")
        .expect("daemon wait");
    assert!(exit_status.success(), "daemon exited with {exit_status:?}");
}

async fn run_cli_expect_fail(home: &Path, sock: &Path, args: &[&str]) -> String {
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        hermetic_tokio_cmd()
            .env("EPSILON_HOME", home)
            .env("EPSILON_SOCK", sock)
            .arg("--no-autostart")
            .args(args)
            .output(),
    )
    .await
    .expect("epsilon cli command timed out (must not hang)")
    .expect("spawn epsilon cli");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        !out.status.success(),
        "expected epsilon {:?} to fail closed, but it succeeded
stdout:
{stdout}
stderr:
{stderr}",
        args
    );
    stderr
}

#[tokio::test]
async fn cli_cache_create_rejects_empty_directory_fifo_and_oversized_inputs_fail_closed() {
    let mock = LoopbackGeminiMock::start().await;
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-cache-bounds");
    let socket_dir = socket_tempdir();
    let sock = socket_dir.path().join("daemon.sock");

    let mut daemon_child = hermetic_tokio_cmd()
        .env("EPSILON_HOME", &home)
        .env("EPSILON_SOCK", &sock)
        .env("GEMINI_API_KEY", "e2e-test-key")
        .env("GEMINI_API_BASE_URL", &mock.base_url)
        .env("CLOUDSDK_CONFIG", tmp.path().join("empty-gcloud"))
        .arg("daemon")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn epsilon daemon");

    let daemon_stdout = daemon_child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(daemon_stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("daemon readiness timeout")
        .expect("read daemon readiness");
    assert!(ready_line.contains("epsilon daemon listening on"));

    // 1. Empty / whitespace-only --file and --system-file paths fail closed.
    let err_empty_file =
        run_cli_expect_fail(&home, &sock, &["cache", "create", "--file", ""]).await;
    assert!(
        err_empty_file.contains("value is required")
            || err_empty_file.contains("must not be empty"),
        "stderr={err_empty_file}"
    );
    let err_ws_file =
        run_cli_expect_fail(&home, &sock, &["cache", "create", "--file", "   "]).await;
    assert!(
        err_ws_file.contains("must not be empty"),
        "stderr={err_ws_file}"
    );
    let err_empty_sys =
        run_cli_expect_fail(&home, &sock, &["cache", "create", "--system-file", ""]).await;
    assert!(
        err_empty_sys.contains("must not be empty"),
        "stderr={err_empty_sys}"
    );

    // 2. Directory passed to --file / --system-file fails closed.
    let dir_str = tmp.path().to_str().expect("utf-8 tmp dir");
    let err_dir = run_cli_expect_fail(&home, &sock, &["cache", "create", "--file", dir_str]).await;
    assert!(err_dir.contains("regular file"), "stderr={err_dir}");

    // 3. Oversized sparse file (> 12 MiB) fails closed immediately on stat without reading.
    let huge_path = tmp.path().join("huge.txt");
    {
        let f = fs::File::create(&huge_path).expect("create sparse file");
        f.set_len(12 * 1024 * 1024 + 1)
            .expect("set sparse file length");
    }
    let huge_str = huge_path.to_str().expect("utf-8 huge path");
    let err_huge_file =
        run_cli_expect_fail(&home, &sock, &["cache", "create", "--file", huge_str]).await;
    assert!(
        err_huge_file.contains("exceeds remaining cache create payload budget"),
        "stderr={err_huge_file}"
    );
    let err_huge_sys = run_cli_expect_fail(
        &home,
        &sock,
        &["cache", "create", "--system-file", huge_str],
    )
    .await;
    assert!(
        err_huge_sys.contains("exceeds remaining cache create payload budget"),
        "stderr={err_huge_sys}"
    );

    // 4. Unix FIFO and symlink-to-FIFO fail closed promptly without hanging.
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let fifo_path = tmp.path().join("e2e.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).expect("CString");
        // SAFETY: c_fifo is a valid NUL-terminated path pointer for mkfifo(2).
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_link = tmp.path().join("e2e-fifo-link");
        symlink(&fifo_path, &fifo_link).expect("symlink to fifo");

        let fifo_str = fifo_path.to_str().expect("utf-8 fifo");
        let fifo_link_str = fifo_link.to_str().expect("utf-8 fifo link");

        let err_fifo =
            run_cli_expect_fail(&home, &sock, &["cache", "create", "--file", fifo_str]).await;
        assert!(err_fifo.contains("regular file"), "stderr={err_fifo}");

        let err_fifo_link = run_cli_expect_fail(
            &home,
            &sock,
            &["cache", "create", "--system-file", fifo_link_str],
        )
        .await;
        assert!(
            err_fifo_link.contains("regular file"),
            "stderr={err_fifo_link}"
        );
    }

    // None of the rejected invocations should have reached the mock Gemini HTTP server.
    assert!(
        mock.requests().is_empty(),
        "rejected cache create commands must not call Gemini HTTP: {:?}",
        mock.requests()
    );

    // Stop daemon cleanly.
    let (stop_out, _) = run_cli(&home, &sock, &["daemon", "stop"]).await;
    assert!(stop_out.contains("stopped epsilon daemon"));
    let exit_status = tokio::time::timeout(Duration::from_secs(5), daemon_child.wait())
        .await
        .expect("daemon exit timeout")
        .expect("daemon wait");
    assert!(exit_status.success(), "daemon exited with {exit_status:?}");
}
