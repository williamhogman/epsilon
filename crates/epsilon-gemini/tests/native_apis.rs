use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelMessage, ModelMessageRole, ModelPart, ModelRequest,
    ModelStreamEvent, ToolRegistry,
};
use epsilon_gemini::{
    CachedContentUsageMetadata, CreateCachedContentRequest, EmptyObject, GeminiAuth, GeminiClient,
    GeminiFileState, GeminiModelInfo, GenerateContentResponse, MAX_MODEL_LIST_PAGES,
    QUOTA_PROJECT_HEADER, RetryPolicy, StaticTokenProvider, StreamChunkConverter, TokenProvider,
    WireCodeExecutionResult, WireContent, WireExecutableCode, WireGroundingChunk,
    WireGroundingMetadata, WireGroundingWebChunk, WirePart, WireSearchEntryPoint, WireTool,
};
use epsilon_proto::{CoreTool, ModelConfig, ToolCall};
use futures::StreamExt;
use serde_json::{Value, json};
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

    fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }
}

#[derive(Debug)]
struct CapturedHttpRequest {
    request_line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl CapturedHttpRequest {
    fn body_json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("captured request body should be valid JSON")
    }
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
        body,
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
// 1. CachedContent CRUD (AI Studio + Vertex AI + Fail-Closed Validation)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cached_content_crud_ai_studio_loopback() {
    let api_key = "AIzaCacheStudioKey123";
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        // 1. create_cached_content
        MockHttpResponse::json(
            "200 OK",
            json!({
                "name": "cachedContents/cache-001",
                "displayName": "repo-prefix",
                "model": "models/gemini-2.5-pro",
                "createTime": "2026-12-12T00:00:00Z",
                "updateTime": "2026-12-12T00:00:00Z",
                "expireTime": "2026-12-12T01:00:00Z",
                "usageMetadata": { "totalTokenCount": 4096 }
            })
            .to_string(),
        ),
        // 2. get_cached_content -> transient 503 followed by 200 OK
        MockHttpResponse::json(
            "503 Service Unavailable",
            json!({"error": {"code": 503, "status": "UNAVAILABLE", "message": "try again"}})
                .to_string(),
        ),
        MockHttpResponse::json(
            "200 OK",
            json!({
                "name": "cachedContents/cache-001",
                "displayName": "repo-prefix",
                "model": "models/gemini-2.5-pro",
                "expireTime": "2026-12-12T01:00:00Z",
                "usageMetadata": { "totalTokenCount": 4096 }
            })
            .to_string(),
        ),
        // 3. list_cached_contents
        MockHttpResponse::json(
            "200 OK",
            json!({
                "cachedContents": [
                    { "name": "cachedContents/cache-001", "model": "models/gemini-2.5-pro" }
                ],
                "nextPageToken": "next-cache-page"
            })
            .to_string(),
        ),
        // 4. update_cached_content_ttl
        MockHttpResponse::json(
            "200 OK",
            json!({
                "name": "cachedContents/cache-001",
                "model": "models/gemini-2.5-pro",
                "expireTime": "2026-12-12T02:00:00Z"
            })
            .to_string(),
        ),
        // 5. delete_cached_content
        MockHttpResponse::json("200 OK", "{}"),
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_delay(2));

    let created = client
        .create_cached_content(&CreateCachedContentRequest {
            model: "models/gemini-2.5-pro".to_owned(),
            display_name: Some("repo-prefix".to_owned()),
            system_instruction: Some(WireContent {
                role: None,
                parts: vec![WirePart::text("Shared system prompt")],
            }),
            contents: vec![WireContent {
                role: Some("user".to_owned()),
                parts: vec![WirePart::text("Large read-only repository snapshot")],
            }],
            tools: vec![WireTool {
                google_search: Some(EmptyObject {}),
                ..WireTool::default()
            }],
            ttl: Some("3600s".to_owned()),
            expire_time: None,
        })
        .await
        .expect("create_cached_content");
    assert_eq!(created.name, "cachedContents/cache-001");
    assert_eq!(
        created.usage_metadata,
        Some(CachedContentUsageMetadata {
            total_token_count: 4096
        })
    );

    let fetched = client
        .get_cached_content("cachedContents/cache-001")
        .await
        .expect("get_cached_content recovers after 503");
    assert_eq!(fetched.name, "cachedContents/cache-001");

    let listed = client
        .list_cached_contents(Some(10), Some("tok-1"))
        .await
        .expect("list_cached_contents");
    assert_eq!(listed.cached_contents.len(), 1);
    assert_eq!(listed.next_page_token.as_deref(), Some("next-cache-page"));

    let updated = client
        .update_cached_content_ttl("cachedContents/cache-001", "7200s")
        .await
        .expect("update_cached_content_ttl");
    assert_eq!(updated.expire_time.as_deref(), Some("2026-12-12T02:00:00Z"));

    client
        .delete_cached_content("cachedContents/cache-001")
        .await
        .expect("delete_cached_content");

    assert_eq!(hits.load(Ordering::SeqCst), 6);
    let captured = server_task.await.expect("server join");

    assert_eq!(
        captured[0].request_line,
        "POST /v1beta/cachedContents HTTP/1.1"
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-api-key")
            .map(String::as_str),
        Some(api_key)
    );
    let create_json = captured[0].body_json();
    assert_eq!(create_json["model"], "models/gemini-2.5-pro");
    assert_eq!(create_json["displayName"], "repo-prefix");
    assert_eq!(create_json["ttl"], "3600s");
    assert!(create_json.get("expireTime").is_none());

    assert_eq!(
        captured[1].request_line,
        "GET /v1beta/cachedContents/cache-001 HTTP/1.1"
    );
    assert_eq!(
        captured[2].request_line,
        "GET /v1beta/cachedContents/cache-001 HTTP/1.1"
    );
    assert_eq!(
        captured[3].request_line,
        "GET /v1beta/cachedContents?pageSize=10&pageToken=tok-1 HTTP/1.1"
    );
    assert_eq!(
        captured[4].request_line,
        "PATCH /v1beta/cachedContents/cache-001?updateMask=ttl HTTP/1.1"
    );
    assert_eq!(captured[4].body_json(), json!({"ttl": "7200s"}));
    assert_eq!(
        captured[5].request_line,
        "DELETE /v1beta/cachedContents/cache-001 HTTP/1.1"
    );
}

#[tokio::test]
async fn cached_content_crud_vertex_ai_loopback() {
    let bearer = "ya29.vertex-cache-token";
    let vertex_name = "projects/proj-vertex/locations/us-central1/cachedContents/cache-v1";
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "200 OK",
            json!({"name": vertex_name, "usageMetadata": {"totalTokenCount": 8192}}).to_string(),
        ),
        MockHttpResponse::json("200 OK", json!({"name": vertex_name}).to_string()),
        MockHttpResponse::json(
            "200 OK",
            json!({"cachedContents": [{"name": vertex_name}]}).to_string(),
        ),
        MockHttpResponse::json(
            "200 OK",
            json!({"name": vertex_name, "expireTime": "2026-12-12T04:00:00Z"}).to_string(),
        ),
        MockHttpResponse::json("200 OK", "{}"),
    ])
    .await;

    let auth = GeminiAuth::vertex_ai(
        "proj-vertex",
        "us-central1",
        Arc::new(StaticTokenProvider::new(bearer)),
    )
    .with_quota_project("quota-billing-proj");
    let client = GeminiClient::new(auth)
        .expect("build vertex client")
        .with_base_url_override(base_url)
        .with_retry_policy(RetryPolicy::no_retries());

    let created = client
        .create_cached_content(&CreateCachedContentRequest {
            model:
                "projects/proj-vertex/locations/us-central1/publishers/google/models/gemini-2.5-pro"
                    .to_owned(),
            ttl: Some("1800s".to_owned()),
            ..CreateCachedContentRequest::default()
        })
        .await
        .expect("vertex create_cached_content");
    assert_eq!(created.name, vertex_name);

    let fetched = client
        .get_cached_content(vertex_name)
        .await
        .expect("vertex get_cached_content");
    assert_eq!(fetched.name, vertex_name);

    let listed = client
        .list_cached_contents(None, None)
        .await
        .expect("vertex list_cached_contents");
    assert_eq!(listed.cached_contents.len(), 1);

    let updated = client
        .update_cached_content_ttl(vertex_name, "3600s")
        .await
        .expect("vertex update_cached_content_ttl");
    assert_eq!(updated.expire_time.as_deref(), Some("2026-12-12T04:00:00Z"));

    client
        .delete_cached_content(vertex_name)
        .await
        .expect("vertex delete_cached_content");

    assert_eq!(hits.load(Ordering::SeqCst), 5);
    let captured = server_task.await.expect("server join");

    assert_eq!(
        captured[0].request_line,
        "POST /v1beta1/projects/proj-vertex/locations/us-central1/cachedContents HTTP/1.1"
    );
    assert_eq!(
        captured[1].request_line,
        format!("GET /v1beta1/{vertex_name} HTTP/1.1")
    );
    assert_eq!(
        captured[2].request_line,
        "GET /v1beta1/projects/proj-vertex/locations/us-central1/cachedContents HTTP/1.1"
    );
    assert_eq!(
        captured[3].request_line,
        format!("PATCH /v1beta1/{vertex_name}?updateMask=ttl HTTP/1.1")
    );
    assert_eq!(
        captured[4].request_line,
        format!("DELETE /v1beta1/{vertex_name} HTTP/1.1")
    );
    for req in &captured {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer ya29.vertex-cache-token")
        );
        assert_eq!(
            req.headers.get(QUOTA_PROJECT_HEADER).map(String::as_str),
            Some("quota-billing-proj")
        );
    }
}

#[tokio::test]
async fn cached_content_validation_fails_closed() {
    let ai_studio = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", "http://127.0.0.1:1"))
        .expect("ai studio client");
    let vertex = GeminiClient::new(GeminiAuth::vertex_ai(
        "proj",
        "us-central1",
        Arc::new(StaticTokenProvider::new("tok")),
    ))
    .expect("vertex client")
    .with_base_url_override("http://127.0.0.1:1");

    // Malformed / traversal resource names on AI Studio.
    for bad in [
        "",
        "   ",
        "../etc/passwd",
        "cachedContents/",
        "cachedContents/..",
        "cachedContents/a/b",
        "cachedContents/id?evil=1",
        "cachedContents/id#frag",
        "files/abc",
        "projects/p/locations/l/cachedContents/1",
    ] {
        assert!(
            ai_studio.get_cached_content(bad).await.is_err(),
            "AI Studio should reject invalid cache name '{bad}'"
        );
        assert!(
            ai_studio.delete_cached_content(bad).await.is_err(),
            "AI Studio delete should reject '{bad}'"
        );
    }

    // Malformed, traversal, cross-location, and cross-project resource names on Vertex AI.
    for bad in [
        "",
        "cachedContents/1",
        "projects/../locations/us-central1/cachedContents/1",
        "projects/proj/locations/us-central1/cachedContents/..",
        "projects/proj/locations/us-central1/cachedContents/1/extra",
        "projects/proj/locations/us-central1/models/1",
        // Cross-location (same string project or numeric project number).
        "projects/proj/locations/europe-west4/cachedContents/1",
        "projects/proj/locations/global/cachedContents/1",
        "projects/123456789012/locations/europe-west4/cachedContents/1",
        // Mismatched string project ID.
        "projects/other-proj/locations/us-central1/cachedContents/1",
        "projects/12345abc/locations/us-central1/cachedContents/1",
    ] {
        assert!(
            vertex.get_cached_content(bad).await.is_err(),
            "Vertex AI should reject invalid cache name '{bad}'"
        );
        assert!(
            vertex.update_cached_content_ttl(bad, "60s").await.is_err(),
            "Vertex AI patch should reject '{bad}'"
        );
        assert!(
            vertex.delete_cached_content(bad).await.is_err(),
            "Vertex AI delete should reject '{bad}'"
        );
    }

    // Configured numeric project ID must reject mismatched numeric project numbers and string project IDs.
    let vertex_numeric = GeminiClient::new(GeminiAuth::vertex_ai(
        "123456789012",
        "us-central1",
        Arc::new(StaticTokenProvider::new("tok")),
    ))
    .expect("numeric vertex client")
    .with_base_url_override("http://127.0.0.1:1");
    for bad_numeric in [
        "projects/999999999999/locations/us-central1/cachedContents/1",
        "projects/proj/locations/us-central1/cachedContents/1",
        "projects/123456789012/locations/global/cachedContents/1",
    ] {
        assert!(
            vertex_numeric
                .get_cached_content(bad_numeric)
                .await
                .is_err(),
            "numeric Vertex AI client should reject '{bad_numeric}'"
        );
    }

    // Real GCP Vertex AI returns a numeric project number even when configured with a string project ID.
    let canonical_numeric_name = "projects/123456789012/locations/us-central1/cachedContents/c-num";
    let (base_url, hits, server_task) = spawn_mock_server(vec![MockHttpResponse::json(
        "200 OK",
        json!({"name": canonical_numeric_name}).to_string(),
    )])
    .await;
    let vertex_string_proj = GeminiClient::new(GeminiAuth::vertex_ai(
        "proj",
        "us-central1",
        Arc::new(StaticTokenProvider::new("tok")),
    ))
    .expect("vertex string client")
    .with_base_url_override(base_url)
    .with_retry_policy(RetryPolicy::no_retries());
    let fetched = vertex_string_proj
        .get_cached_content(canonical_numeric_name)
        .await
        .expect("numeric GCP project number with matching location should succeed");
    assert_eq!(fetched.name, canonical_numeric_name);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let captured = server_task.await.expect("server join");
    assert_eq!(
        captured[0].request_line,
        format!("GET /v1beta1/{canonical_numeric_name} HTTP/1.1")
    );

    // Invalid CreateCachedContentRequest fields.
    assert!(
        ai_studio
            .create_cached_content(&CreateCachedContentRequest {
                model: "   ".to_owned(),
                ..CreateCachedContentRequest::default()
            })
            .await
            .is_err()
    );
    assert!(
        ai_studio
            .create_cached_content(&CreateCachedContentRequest {
                model: "models/gemini-2.5-pro".to_owned(),
                ttl: Some("60s".to_owned()),
                expire_time: Some("2026-12-12T01:00:00Z".to_owned()),
                ..CreateCachedContentRequest::default()
            })
            .await
            .is_err()
    );
    assert!(
        ai_studio
            .update_cached_content_ttl("cachedContents/ok", "   ")
            .await
            .is_err()
    );
    assert!(ai_studio.list_cached_contents(Some(0), None).await.is_err());
    assert!(
        ai_studio
            .list_cached_contents(None, Some("   "))
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// 2. Gemini File API Resumable Upload + CRUD + Fail-Closed Checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn file_api_resumable_upload_and_crud_ai_studio_loopback() {
    let api_key = "AIzaFileApiSecretKey";
    let binary_payload: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF];

    let (base_url, hits, server_task) = spawn_mock_server_with_addr(|base| {
        vec![
            // Step 1: start resumable upload -> returns x-goog-upload-url on same loopback origin.
            MockHttpResponse::json("200 OK", "").with_header(
                "X-Goog-Upload-URL",
                format!("{base}/upload/v1beta/files?upload_id=resumable-42"),
            ),
            // Step 2: upload, finalize -> returns wrapped {"file": {...}} with string sizeBytes.
            MockHttpResponse::json(
                "200 OK",
                json!({
                    "file": {
                        "name": "files/file-42",
                        "displayName": "diagram.png",
                        "mimeType": "image/png",
                        "sizeBytes": "10",
                        "uri": "https://generativelanguage.googleapis.com/v1beta/files/file-42",
                        "state": "ACTIVE",
                        "createTime": "2026-12-12T00:00:00Z",
                        "expirationTime": "2026-12-14T00:00:00Z",
                        "sha256Hash": "deadbeef"
                    }
                })
                .to_string(),
            ),
            // 3. get_file: 429 retry recovery -> 200 OK
            MockHttpResponse::json(
                "429 Too Many Requests",
                json!({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "slow down"}})
                    .to_string(),
            ),
            MockHttpResponse::json(
                "200 OK",
                json!({
                    "name": "files/file-42",
                    "displayName": "diagram.png",
                    "mimeType": "image/png",
                    "sizeBytes": 10,
                    "state": "ACTIVE"
                })
                .to_string(),
            ),
            // 4. list_files
            MockHttpResponse::json(
                "200 OK",
                json!({
                    "files": [
                        { "name": "files/file-42", "mimeType": "image/png", "state": "ACTIVE" }
                    ],
                    "nextPageToken": "files-page-2"
                })
                .to_string(),
            ),
            // 5. delete_file
            MockHttpResponse::json("200 OK", "{}"),
        ]
    })
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("build client")
        .with_retry_policy(RetryPolicy::no_delay(2));

    let uploaded = client
        .upload_file("image/png", Some("diagram.png"), binary_payload.clone())
        .await
        .expect("upload_file");
    assert_eq!(uploaded.name, "files/file-42");
    assert_eq!(uploaded.display_name.as_deref(), Some("diagram.png"));
    assert_eq!(uploaded.mime_type.as_deref(), Some("image/png"));
    assert_eq!(uploaded.size_bytes, Some(10));
    assert_eq!(uploaded.state, Some(GeminiFileState::Active));
    assert_eq!(uploaded.sha256_hash.as_deref(), Some("deadbeef"));

    let fetched = client
        .get_file("files/file-42")
        .await
        .expect("get_file recovers after 429");
    assert_eq!(fetched.name, "files/file-42");
    assert_eq!(fetched.size_bytes, Some(10));

    let listed = client
        .list_files(Some(25), Some("page-1"))
        .await
        .expect("list_files");
    assert_eq!(listed.files.len(), 1);
    assert_eq!(listed.next_page_token.as_deref(), Some("files-page-2"));

    client
        .delete_file("files/file-42")
        .await
        .expect("delete_file");

    assert_eq!(hits.load(Ordering::SeqCst), 6);
    let captured = server_task.await.expect("server join");

    // Verify Step 1 resumable start request.
    assert_eq!(
        captured[0].request_line,
        "POST /upload/v1beta/files HTTP/1.1"
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-api-key")
            .map(String::as_str),
        Some(api_key)
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-upload-protocol")
            .map(String::as_str),
        Some("resumable")
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-upload-command")
            .map(String::as_str),
        Some("start")
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-upload-header-content-length")
            .map(String::as_str),
        Some("10")
    );
    assert_eq!(
        captured[0]
            .headers
            .get("x-goog-upload-header-content-type")
            .map(String::as_str),
        Some("image/png")
    );
    assert_eq!(
        captured[0].body_json(),
        json!({"file": {"displayName": "diagram.png"}})
    );

    // Verify Step 2 resumable upload + finalize request preserves raw binary bytes verbatim.
    assert_eq!(
        captured[1].request_line,
        "POST /upload/v1beta/files?upload_id=resumable-42 HTTP/1.1"
    );
    assert_eq!(
        captured[1]
            .headers
            .get("x-goog-upload-command")
            .map(String::as_str),
        Some("upload, finalize")
    );
    assert_eq!(
        captured[1]
            .headers
            .get("x-goog-upload-offset")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(captured[1].body, binary_payload);

    assert_eq!(
        captured[2].request_line,
        "GET /v1beta/files/file-42 HTTP/1.1"
    );
    assert_eq!(
        captured[3].request_line,
        "GET /v1beta/files/file-42 HTTP/1.1"
    );
    assert_eq!(
        captured[4].request_line,
        "GET /v1beta/files?pageSize=25&pageToken=page-1 HTTP/1.1"
    );
    assert_eq!(
        captured[5].request_line,
        "DELETE /v1beta/files/file-42 HTTP/1.1"
    );
}

#[tokio::test]
async fn file_api_vertex_ai_fails_closed() {
    let vertex = GeminiClient::new(GeminiAuth::vertex_ai(
        "proj-v",
        "global",
        Arc::new(StaticTokenProvider::new("tok")),
    ))
    .expect("vertex client")
    .with_base_url_override("http://127.0.0.1:1");

    let err = vertex
        .upload_file("text/plain", None, b"hello".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("Vertex AI")));

    let err = vertex.get_file("files/abc").await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("Vertex AI")));

    let err = vertex.list_files(None, None).await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("Vertex AI")));

    let err = vertex.delete_file("files/abc").await.unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("Vertex AI")));
}

#[tokio::test]
async fn file_api_upload_url_and_input_validation_fails_closed() {
    // 1. Missing x-goog-upload-url header fails closed.
    let (base_url, hits, server_task) =
        spawn_mock_server(vec![MockHttpResponse::json("200 OK", "{}")]).await;
    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let err = client
        .upload_file("text/plain", None, b"abc".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("x-goog-upload-url")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = server_task.await.expect("server join");

    // 2. Cross-origin x-goog-upload-url fails closed without issuing Step 2.
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json("200 OK", "")
            .with_header("x-goog-upload-url", "http://evil.example.com/steal"),
    ])
    .await;
    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let err = client
        .upload_file("text/plain", None, b"abc".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("origin")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = server_task.await.expect("server join");

    // 3. Non-HTTP(S) scheme x-goog-upload-url fails closed.
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json("200 OK", "").with_header("x-goog-upload-url", "file:///etc/passwd"),
    ])
    .await;
    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let err = client
        .upload_file("text/plain", None, b"abc".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Model(ref msg) if msg.contains("scheme")));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = server_task.await.expect("server join");

    // 3b. Same-origin non-upload paths and prefix-confusion paths fail closed without issuing Step 2.
    for (suffix, expected_substr) in [
        ("/v1beta/cachedContents", "path"),
        ("/upload/v1beta/files_evil?upload_id=tok", "path"),
        ("/upload/v1beta/files?upload_id=tok#frag", "fragment"),
    ] {
        let (base_url, hits, server_task) = spawn_mock_server_with_addr(|base| {
            vec![
                MockHttpResponse::json("200 OK", "")
                    .with_header("x-goog-upload-url", format!("{base}{suffix}")),
            ]
        })
        .await;
        let client = GeminiClient::new(GeminiAuth::api_key_with_base_url("k", base_url))
            .expect("client")
            .with_retry_policy(RetryPolicy::no_retries());
        let err = client
            .upload_file("text/plain", None, b"abc".to_vec())
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::Model(ref msg) if msg.contains(expected_substr)),
            "expected error containing '{expected_substr}' for suffix '{suffix}', got: {err}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "Step 2 must never be issued for rejected x-goog-upload-url suffix '{suffix}'"
        );
        let _ = server_task.await.expect("server join");
    }

    // 4. Invalid file names and MIME types fail closed locally.
    let local_client =
        GeminiClient::new(GeminiAuth::api_key_with_base_url("k", "http://127.0.0.1:1"))
            .expect("client");
    for bad_name in ["", "../secret", "files/", "files/a/b", "cachedContents/1"] {
        assert!(local_client.get_file(bad_name).await.is_err());
        assert!(local_client.delete_file(bad_name).await.is_err());
    }
    for bad_mime in ["", "   ", "plain", "text/plain\r\nX-Evil: 1"] {
        assert!(
            local_client
                .upload_file(bad_mime, None, b"x".to_vec())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn file_api_step2_redacts_upload_url_query_secrets() {
    let upload_token = "SECRET_UPLOAD_TOKEN";
    let query_key = "SECRET_QUERY_KEY";
    let api_key = "AIzaUploadPrimaryKey";

    // 1. Step 2 HTTP error body echoing x-goog-upload-url and standalone query tokens must redact them.
    let (base_url, hits, server_task) = spawn_mock_server_with_addr(|base| {
        let upload_url =
            format!("{base}/upload/v1beta/files?upload_id={upload_token}&key={query_key}");
        vec![
            MockHttpResponse::json("200 OK", "").with_header("x-goog-upload-url", &upload_url),
            MockHttpResponse::json(
                "500 Internal Server Error",
                json!({
                    "error": {
                        "code": 500,
                        "status": "INTERNAL",
                        "message": format!(
                            "upload failed for {upload_url} (token {upload_token}, key {query_key})"
                        )
                    }
                })
                .to_string(),
            ),
        ]
    })
    .await;
    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let http_err = client
        .upload_file("text/plain", None, b"payload".to_vec())
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        !http_err.contains(upload_token),
        "Step 2 HTTP error leaked upload_id token: {http_err}"
    );
    assert!(
        !http_err.contains(query_key),
        "Step 2 HTTP error leaked key query token: {http_err}"
    );
    assert!(
        !http_err.contains(api_key),
        "Step 2 HTTP error leaked API key: {http_err}"
    );
    assert!(
        http_err.contains("[REDACTED]"),
        "Step 2 HTTP error should include [REDACTED] marker: {http_err}"
    );
    let _ = server_task.await.expect("server join");

    // 2. Step 2 transport error (premature socket close before response headers) must not leak
    //    `?upload_id=SECRET_UPLOAD_TOKEN` from reqwest::Error.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let upload_url = format!("{base_url}/upload/v1beta/files?upload_id={upload_token}");
    let server_task = tokio::spawn(async move {
        // Step 1: respond with x-goog-upload-url.
        let (mut sock1, _) = listener.accept().await.expect("accept step 1");
        let _ = read_http_request(&mut sock1).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nX-Goog-Upload-URL: {upload_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock1
            .write_all(head.as_bytes())
            .await
            .expect("write step 1");
        let _ = sock1.shutdown().await;

        // Step 2: accept and immediately drop socket without writing HTTP headers.
        let (mut sock2, _) = listener.accept().await.expect("accept step 2");
        let _ = read_http_request(&mut sock2).await;
        drop(sock2);
    });

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let transport_err = client
        .upload_file("text/plain", None, b"payload".to_vec())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !transport_err.contains(upload_token),
        "Step 2 transport error leaked upload_id token: {transport_err}"
    );
    assert!(
        !transport_err.contains("upload_id="),
        "Step 2 transport error leaked query string: {transport_err}"
    );
    server_task.await.expect("server join");

    // 3. Step 2 mid-body read transport error (truncated response body in read_bounded_bytes)
    //    must also not leak `?upload_id=SECRET_UPLOAD_TOKEN`.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let upload_url = format!("{base_url}/upload/v1beta/files?upload_id={upload_token}");
    let server_task = tokio::spawn(async move {
        let (mut sock1, _) = listener.accept().await.expect("accept step 1");
        let _ = read_http_request(&mut sock1).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nX-Goog-Upload-URL: {upload_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock1
            .write_all(head.as_bytes())
            .await
            .expect("write step 1");
        let _ = sock1.shutdown().await;

        let (mut sock2, _) = listener.accept().await.expect("accept step 2");
        let _ = read_http_request(&mut sock2).await;
        let truncated = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n{\"file\":{";
        sock2
            .write_all(truncated.as_bytes())
            .await
            .expect("write truncated step 2");
        drop(sock2);
    });

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(api_key, base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_retries());
    let body_err = client
        .upload_file("text/plain", None, b"payload".to_vec())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !body_err.contains(upload_token),
        "Step 2 mid-body read error leaked upload_id token: {body_err}"
    );
    assert!(
        !body_err.contains("upload_id="),
        "Step 2 mid-body read error leaked query string: {body_err}"
    );
    server_task.await.expect("server join");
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
async fn rest_401_adc_refresh_retry_and_non_idempotent_safety_and_secret_redaction() {
    // 1. 401 on POST create_cached_content refreshes ADC token once and succeeds.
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
                "name": "projects/proj-r/locations/global/cachedContents/cache-refreshed"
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

    let created = client
        .create_cached_content(&CreateCachedContentRequest {
            model: "projects/proj-r/locations/global/publishers/google/models/gemini-2.5-pro"
                .to_owned(),
            ..CreateCachedContentRequest::default()
        })
        .await
        .expect("401 refresh should recover POST create_cached_content once");
    assert_eq!(
        created.name,
        "projects/proj-r/locations/global/cachedContents/cache-refreshed"
    );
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

    // 2. Non-idempotent POST/PATCH/DELETE do NOT blindly retry on 503 even with max_retries = 3,
    //    AND echoed secrets in HTTP error bodies are redacted.
    let secret_key = "AIzaSuperSecretNeverLeak999";
    let (base_url, hits, server_task) = spawn_mock_server(vec![
        MockHttpResponse::json(
            "503 Service Unavailable",
            format!(
                "{{\"error\":{{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"bad key {secret_key}\"}}}}"
            ),
        ),
        MockHttpResponse::json(
            "503 Service Unavailable",
            format!("upstream error echoing {secret_key}"),
        ),
        MockHttpResponse::json(
            "500 Internal Server Error",
            format!("delete failed with {secret_key}"),
        ),
    ])
    .await;

    let client = GeminiClient::new(GeminiAuth::api_key_with_base_url(secret_key, base_url))
        .expect("client")
        .with_retry_policy(RetryPolicy::no_delay(3));

    let post_err = client
        .create_cached_content(&CreateCachedContentRequest {
            model: "models/gemini-2.5-pro".to_owned(),
            ..CreateCachedContentRequest::default()
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(!post_err.contains(secret_key));
    assert!(post_err.contains("[REDACTED]"));

    let patch_err = client
        .update_cached_content_ttl("cachedContents/c1", "60s")
        .await
        .unwrap_err()
        .to_string();
    assert!(!patch_err.contains(secret_key));
    assert!(patch_err.contains("[REDACTED]"));

    let del_err = client
        .delete_cached_content("cachedContents/c1")
        .await
        .unwrap_err()
        .to_string();
    assert!(!del_err.contains(secret_key));
    assert!(del_err.contains("[REDACTED]"));

    // Exactly 1 request per non-idempotent call (3 total, zero blind 5xx retries).
    assert_eq!(hits.load(Ordering::SeqCst), 3);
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
