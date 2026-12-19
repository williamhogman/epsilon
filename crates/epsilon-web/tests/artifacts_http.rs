//! Integration tests for `GAP-4` / `GAP-6` security hardening, authenticated binary
//! artifact/file HTTP streaming, and two-tier sandboxed HTML preview endpoints.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use epsilon_proto::{
    ArtifactBlobMeta, ArtifactReadResponse, FileReadResponse, LiveFileStatus, Sha256Digest,
};
use epsilon_web::{
    BoxedDaemonStream, CapabilityToken, DaemonStreamConnector, WebServer, WebServerConfig,
};
use http::StatusCode;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

const TEST_SHA: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const TEST_SHA_2: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

/// Encode bytes into standard RFC 4648 base64 for test fixtures.
fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Raw HTTP/1.1 request helper allowing full control over `Host` and extra headers.
async fn raw_http_request(
    addr: SocketAddr,
    method: &str,
    path_and_query: &str,
    host_headers: &[&str],
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
    let mut req = format!("{method} {path_and_query} HTTP/1.1\r\n");
    for h in host_headers {
        req.push_str(&format!("Host: {h}\r\n"));
    }
    req.push_str("Connection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response headers");
    let header_str = String::from_utf8_lossy(&resp[..split]);
    let mut lines = header_str.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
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
    (status, headers, resp[split + 4..].to_vec())
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let target = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k == &target)
        .map(|(_, v)| v.as_str())
}

fn sample_meta(sha: &str, filename: &str, media_type: &str, size_bytes: u64) -> ArtifactBlobMeta {
    ArtifactBlobMeta {
        sha256: Sha256Digest::parse(sha).unwrap(),
        size_bytes,
        declared_media_type: media_type.to_owned(),
        detected_media_type: media_type.to_owned(),
        filename: filename.to_owned(),
        created_at_ms: 1_700_000_000_000,
        retention: Default::default(),
        provenance: Default::default(),
        chunk_hashes: Vec::new(),
        preview_sha256: None,
        preview_media_type: None,
        labels: Default::default(),
    }
}

/// Spawn a mock Unix-socket JSON-RPC 2.0 daemon handled by `handler`.
fn spawn_mock_unix_daemon<F>(
    sock_path: std::path::PathBuf,
    handler: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(&str, &Value) -> Result<Value, (i32, String)> + Send + Sync + 'static,
{
    let listener = UnixListener::bind(&sock_path).expect("bind mock unix daemon");
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let (rd, mut wr) = stream.into_split();
                let mut reader = BufReader::new(rd);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).expect("valid rpc req");
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let params = req.get("params").cloned().unwrap_or(json!({}));
                    let reply = match handler(&method, &params) {
                        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                        Err((code, message)) => {
                            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
                        }
                    };
                    let mut encoded = serde_json::to_string(&reply).unwrap();
                    encoded.push('\n');
                    if wr.write_all(encoded.as_bytes()).await.is_err() {
                        break;
                    }
                    line.clear();
                }
            });
        }
    })
}

#[tokio::test]
async fn host_header_dns_rebinding_rejected_on_all_main_routes() {
    let dir = TempDir::new().unwrap();
    let tok = CapabilityToken::from_secret("0123456789abcdef0123456789abcdef").unwrap();
    let cfg = WebServerConfig::loopback(0, dir.path().join("daemon.sock")).with_token(tok.clone());
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let port = server.port();
    let preview_port = server.preview_port();
    let auth = format!("Bearer {}", tok.expose_secret());

    // Missing Host -> 400 Bad Request
    let (status, _, _) = raw_http_request(addr, "GET", "/style.css", &[], &[]).await;
    assert_eq!(status, 400);

    // Duplicate Host -> 400 Bad Request
    let valid_host = format!("127.0.0.1:{port}");
    let (status, _, _) =
        raw_http_request(addr, "GET", "/style.css", &[&valid_host, &valid_host], &[]).await;
    assert_eq!(status, 400);

    // DNS rebinding & cross-origin Host vectors -> 403 Forbidden
    for evil_host in [
        format!("evil.com:{port}"),
        format!("127.0.0.1.evil.com:{port}"),
        format!("preview.localhost:{port}"),
        format!("preview.localhost:{preview_port}"),
        "127.0.0.1:9999".to_owned(),
        "localhost".to_owned(),
    ] {
        let (status, _, _) =
            raw_http_request(addr, "GET", "/", &[&evil_host], &[("Authorization", &auth)]).await;
        assert_eq!(status, 403, "expected 403 for Host: {evil_host}");
    }

    // Valid loopback Host (case-insensitive localhost) -> 200 OK
    let (status, headers, _) = raw_http_request(
        addr,
        "GET",
        "/",
        &[&format!("LOCALHOST:{port}")],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status, 200);
    let csp = find_header(&headers, "content-security-policy").expect("CSP header");
    assert!(
        csp.contains(&format!(
            "frame-src 'self' http://preview.localhost:{preview_port}"
        )),
        "main CSP must allow framing the bound preview.localhost origin: {csp}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn ws_origin_rejects_null_and_preview_localhost() {
    let dir = TempDir::new().unwrap();
    let tok = CapabilityToken::from_secret("fedcba9876543210fedcba9876543210").unwrap();
    let cfg = WebServerConfig::loopback(0, dir.path().join("daemon.sock")).with_token(tok.clone());
    let server = WebServer::bind(cfg).await.expect("bind");
    let main_port = server.port();
    let preview_port = server.preview_port();
    let ws_url = format!("{}?token={}", server.ws_url(), tok.expose_secret());

    for bad_origin in [
        "null".to_owned(),
        format!("http://preview.localhost:{main_port}"),
        format!("http://preview.localhost:{preview_port}"),
    ] {
        let mut req = ws_url.as_str().into_client_request().expect("ws req");
        req.headers_mut()
            .insert("Origin", HeaderValue::from_str(&bad_origin).unwrap());
        let err = connect_async(req)
            .await
            .expect_err("expected WS rejection for untrusted Origin");
        match err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(
                    resp.status(),
                    StatusCode::FORBIDDEN,
                    "expected 403 for Origin: {bad_origin}"
                );
            }
            other => panic!("unexpected WS error for Origin {bad_origin}: {other:?}"),
        }
    }

    server.shutdown().await;
}

#[tokio::test]
async fn artifacts_download_streams_chunked_bytes_sanitizes_filename_and_honors_etag_304() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("daemon.sock");
    let full_payload = b"chunk-one-bytes-||-chunk-two-bytes-end";
    let split_at = 16usize;

    let daemon_task = spawn_mock_unix_daemon(sock_path.clone(), move |method, params| {
        assert_eq!(method, "artifact.get");
        assert_eq!(
            params.get("card_id").and_then(Value::as_str),
            Some("art_demo1234")
        );
        let offset = params["slice"]["offset"].as_u64().unwrap() as usize;
        let (chunk, eof) = if offset == 0 {
            (&full_payload[..split_at], false)
        } else {
            (&full_payload[offset..], true)
        };
        let resp = ArtifactReadResponse {
            sha256: Sha256Digest::parse(TEST_SHA).unwrap(),
            meta: sample_meta(
                TEST_SHA,
                "../../evil\"\r\n\u{202E}report.pdf",
                "application/pdf",
                full_payload.len() as u64,
            ),
            data_b64: encode_b64(chunk),
            offset: offset as u64,
            total_bytes: full_payload.len() as u64,
            eof,
            total_lines: None,
        };
        Ok(serde_json::to_value(resp).unwrap())
    });

    let tok = CapabilityToken::from_secret("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let cfg = WebServerConfig::loopback(0, sock_path).with_token(tok.clone());
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let host = addr.to_string();
    let auth = format!("Bearer {}", tok.expose_secret());

    // Unauthenticated -> 401
    let (status, _, _) =
        raw_http_request(addr, "GET", "/api/artifacts/art_demo1234", &[&host], &[]).await;
    assert_eq!(status, 401);

    // Invalid card_id / idx -> 400
    for bad_path in [
        "/api/artifacts/-leading",
        "/api/artifacts/a..b",
        "/api/artifacts/art_demo1234/0",
        "/api/artifacts/art_demo1234/01",
        "/api/artifacts/art_demo1234/33",
    ] {
        let (status, _, _) =
            raw_http_request(addr, "GET", bad_path, &[&host], &[("Authorization", &auth)]).await;
        assert_eq!(status, 400, "expected 400 for {bad_path}");
    }

    // Valid chunked download -> 200 OK with strict headers + sanitized Content-Disposition
    let (status, headers, body) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_demo1234/1",
        &[&host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body.as_slice(), full_payload);
    assert_eq!(
        find_header(&headers, "content-type"),
        Some("application/pdf")
    );
    assert_eq!(
        find_header(&headers, "content-disposition"),
        Some("attachment; filename=\"evilreport.pdf\"")
    );
    assert_eq!(
        find_header(&headers, "content-security-policy"),
        Some("default-src 'none'; sandbox")
    );
    assert_eq!(
        find_header(&headers, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(find_header(&headers, "x-frame-options"), Some("DENY"));
    assert_eq!(
        find_header(&headers, "cache-control"),
        Some("private, no-cache")
    );
    assert_eq!(
        find_header(&headers, "cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        find_header(&headers, "cross-origin-resource-policy"),
        Some("same-origin")
    );
    let expected_etag = format!("\"sha256:{TEST_SHA}\"");
    assert_eq!(find_header(&headers, "etag"), Some(expected_etag.as_str()));

    // Conditional GET with matching If-None-Match -> 304 Not Modified
    let (status_304, headers_304, body_304) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_demo1234/1",
        &[&host],
        &[("Authorization", &auth), ("If-None-Match", &expected_etag)],
    )
    .await;
    assert_eq!(status_304, 304);
    assert!(body_304.is_empty());
    assert_eq!(
        find_header(&headers_304, "etag"),
        Some(expected_etag.as_str())
    );
    assert_eq!(
        find_header(&headers_304, "content-security-policy"),
        Some("default-src 'none'; sandbox")
    );

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn artifacts_download_falls_back_to_card_show_and_artifact_read() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("daemon.sock");
    let item2_bytes = b"# Second Bundled Report\nAll checks green.\n";

    let daemon_task =
        spawn_mock_unix_daemon(sock_path.clone(), move |method, params| match method {
            "artifact.get" => Err((-32601, "method not found".to_owned())),
            "card.show" => Ok(json!({
                "card": {
                    "card_id": "art_bundle99",
                    "title": "Release Bundle",
                    "kind": {
                        "card_kind": "artifact",
                        "title": "Release Bundle",
                        "media_type": "text/markdown",
                        "files": [
                            {
                                "title": "first.txt",
                                "disposition": "primary",
                                "reference": {
                                    "ref_kind": "artifact",
                                    "sha256": TEST_SHA,
                                    "size_bytes": 5,
                                    "media_type": "text/plain",
                                    "filename": "first.txt"
                                }
                            },
                            {
                                "title": "second.md",
                                "disposition": "supplementary",
                                "reference": {
                                    "ref_kind": "artifact",
                                    "sha256": TEST_SHA_2,
                                    "size_bytes": item2_bytes.len(),
                                    "media_type": "text/markdown",
                                    "filename": "second.md"
                                }
                            }
                        ]
                    }
                }
            })),
            "artifact.read" => {
                assert_eq!(
                    params.get("sha256").and_then(Value::as_str),
                    Some(TEST_SHA_2)
                );
                let resp = ArtifactReadResponse {
                    sha256: Sha256Digest::parse(TEST_SHA_2).unwrap(),
                    meta: sample_meta(
                        TEST_SHA_2,
                        "second.md",
                        "text/markdown",
                        item2_bytes.len() as u64,
                    ),
                    data_b64: encode_b64(item2_bytes),
                    offset: 0,
                    total_bytes: item2_bytes.len() as u64,
                    eof: true,
                    total_lines: Some(2),
                };
                Ok(serde_json::to_value(resp).unwrap())
            }
            other => panic!("unexpected rpc method: {other}"),
        });

    let tok = CapabilityToken::from_secret("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let cfg = WebServerConfig::loopback(0, sock_path).with_token(tok.clone());
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let host = addr.to_string();
    let auth = format!("Bearer {}", tok.expose_secret());

    let (status, headers, body) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_bundle99/2",
        &[&host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body.as_slice(), item2_bytes);
    assert_eq!(find_header(&headers, "content-type"), Some("text/markdown"));
    assert_eq!(
        find_header(&headers, "content-disposition"),
        Some("attachment; filename=\"second.md\"")
    );

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn files_api_validates_inputs_streams_live_files_and_handles_304_and_missing() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("daemon.sock");
    let file_bytes = b"fn main() { println!(\"hello\"); }\n";

    let daemon_task = spawn_mock_unix_daemon(sock_path.clone(), move |method, params| {
        assert_eq!(method, "file.read");
        let rel_path = params["file"]["rel_path"].as_str().unwrap();
        if rel_path == "missing.rs" {
            let resp = FileReadResponse {
                status: LiveFileStatus::Missing,
                not_modified: false,
                media_type: None,
                is_binary: false,
                etag: None,
                sha256: None,
                data_b64: String::new(),
                offset: 0,
                total_bytes: 0,
                eof: true,
                total_lines: None,
            };
            return Ok(serde_json::to_value(resp).unwrap());
        }
        let etag = format!("\"sha256:{TEST_SHA}\"");
        if params.get("if_none_match").and_then(Value::as_str) == Some(etag.as_str()) {
            let resp = FileReadResponse {
                status: LiveFileStatus::Fresh,
                not_modified: true,
                media_type: Some("text/x-rust".to_owned()),
                is_binary: false,
                etag: Some(etag),
                sha256: Some(Sha256Digest::parse(TEST_SHA).unwrap()),
                data_b64: String::new(),
                offset: 0,
                total_bytes: file_bytes.len() as u64,
                eof: true,
                total_lines: Some(1),
            };
            return Ok(serde_json::to_value(resp).unwrap());
        }
        let resp = FileReadResponse {
            status: LiveFileStatus::Fresh,
            not_modified: false,
            media_type: Some("text/x-rust".to_owned()),
            is_binary: false,
            etag: Some(etag),
            sha256: Some(Sha256Digest::parse(TEST_SHA).unwrap()),
            data_b64: encode_b64(file_bytes),
            offset: 0,
            total_bytes: file_bytes.len() as u64,
            eof: true,
            total_lines: Some(1),
        };
        Ok(serde_json::to_value(resp).unwrap())
    });

    let tok = CapabilityToken::from_secret("cccccccccccccccccccccccccccccccc").unwrap();
    let cfg = WebServerConfig::loopback(0, sock_path).with_token(tok.clone());
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let host = addr.to_string();
    let auth = format!("Bearer {}", tok.expose_secret());

    // Fail-closed 400 on bad root_kind, missing fields, path traversal, invalid git rev
    for bad_url in [
        "/api/files",
        "/api/files?root_kind=unknown&path=src/main.rs",
        "/api/files?root_kind=project&path=src/main.rs",
        "/api/files?root_kind=swarm_worktree&swarm_id=sw1&path=src/main.rs",
        "/api/files?root_kind=session_workspace&path=src/main.rs",
        "/api/files?root_kind=project&slug=demo&path=../secret.env",
        "/api/files?root_kind=project&slug=demo&path=/etc/passwd",
        "/api/files?root_kind=project&slug=demo&path=src/main.rs&rev=NOT_HEX",
    ] {
        let (status, _, _) =
            raw_http_request(addr, "GET", bad_url, &[&host], &[("Authorization", &auth)]).await;
        assert_eq!(status, 400, "expected 400 for {bad_url}");
    }

    // Valid project file read -> 200 OK
    let valid_oid = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    let (status, headers, body) = raw_http_request(
        addr,
        "GET",
        &format!("/api/files?root_kind=project&slug=demo&path=src/main.rs&rev={valid_oid}"),
        &[&host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body.as_slice(), file_bytes);
    assert_eq!(
        find_header(&headers, "content-disposition"),
        Some("attachment; filename=\"main.rs\"")
    );
    assert_eq!(
        find_header(&headers, "content-security-policy"),
        Some("default-src 'none'; sandbox")
    );
    let etag = find_header(&headers, "etag").expect("ETag").to_owned();

    // If-None-Match forwarded to daemon -> 304 Not Modified
    let (status_304, _, body_304) = raw_http_request(
        addr,
        "GET",
        "/api/files?root_kind=session_workspace&session_id=sess-1&path=src/main.rs",
        &[&host],
        &[("Authorization", &auth), ("If-None-Match", &etag)],
    )
    .await;
    assert_eq!(status_304, 304);
    assert!(body_304.is_empty());

    // LiveFileStatus::Missing -> 404 Not Found
    let (status_404, _, _) = raw_http_request(
        addr,
        "GET",
        "/api/files?root_kind=swarm_worktree&swarm_id=sw-1&member=m1&path=missing.rs",
        &[&host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(status_404, 404);

    server.shutdown().await;
    daemon_task.abort();
}

#[tokio::test]
async fn route_a_and_route_b_sandboxed_html_previews_enforce_strict_isolation() {
    let dir = TempDir::new().unwrap();
    let sock_path = dir.path().join("daemon.sock");
    let html_bytes =
        b"<!doctype html><html><body><h1>Dashboard</h1><script>alert(1)</script></body></html>";

    let daemon_task = spawn_mock_unix_daemon(sock_path.clone(), move |method, _params| {
        assert_eq!(method, "artifact.get");
        let resp = ArtifactReadResponse {
            sha256: Sha256Digest::parse(TEST_SHA).unwrap(),
            meta: sample_meta(TEST_SHA, "dash.html", "text/html", html_bytes.len() as u64),
            data_b64: encode_b64(html_bytes),
            offset: 0,
            total_bytes: html_bytes.len() as u64,
            eof: true,
            total_lines: Some(1),
        };
        Ok(serde_json::to_value(resp).unwrap())
    });

    let tok = CapabilityToken::from_secret("dddddddddddddddddddddddddddddddd").unwrap();
    let cfg = WebServerConfig::loopback(0, sock_path).with_token(tok.clone());
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let main_port = server.port();
    let preview_port = server.preview_port();
    let preview_addr = SocketAddr::from(([127, 0, 0, 1], preview_port));
    let main_host = addr.to_string();
    let preview_host = format!("preview.localhost:{preview_port}");
    let auth = format!("Bearer {}", tok.expose_secret());

    assert_eq!(
        server.preview_origin(),
        format!("http://preview.localhost:{preview_port}")
    );

    // --- Route A: /api/artifacts/{card_id}/{idx}/preview ---
    // Invalid ?mode= -> 400
    let (bad_mode_status, _, _) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_dash/1/preview?mode=unsafe",
        &[&main_host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(bad_mode_status, 400);

    // Static default (omitted ?mode=)
    let (st, headers, body) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_dash/1/preview",
        &[&main_host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(body.as_slice(), html_bytes);
    assert_eq!(
        find_header(&headers, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(find_header(&headers, "content-disposition"), Some("inline"));
    assert_eq!(find_header(&headers, "x-frame-options"), None);
    assert_eq!(find_header(&headers, "cache-control"), Some("no-store"));
    assert_eq!(
        find_header(&headers, "cross-origin-resource-policy"),
        Some("same-origin")
    );
    let csp_static = find_header(&headers, "content-security-policy").unwrap();
    assert!(csp_static.contains("sandbox; script-src 'none'"));
    assert!(csp_static.contains("connect-src 'none'"));
    assert!(csp_static.contains(&format!(
        "frame-ancestors 'self' http://127.0.0.1:{main_port} http://localhost:{main_port}"
    )));
    assert!(
        !csp_static.contains("allow-same-origin"),
        "preview CSP must NEVER contain allow-same-origin: {csp_static}"
    );
    assert!(
        find_header(&headers, "permissions-policy")
            .unwrap()
            .contains("clipboard-read=()")
    );

    // Interactive mode on Route A
    let (st_int, headers_int, _) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_dash/preview?mode=interactive",
        &[&main_host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st_int, 200);
    let csp_int = find_header(&headers_int, "content-security-policy").unwrap();
    assert!(csp_int.contains("sandbox allow-scripts;"));
    assert!(csp_int.contains("connect-src 'none'"));
    assert!(!csp_int.contains("allow-same-origin"));

    // --- Route B: /api/preview-ticket + dedicated preview.localhost listener ---
    // Unauthenticated ticket mint -> 401
    let (unauth, _, _) = raw_http_request(
        addr,
        "GET",
        "/api/preview-ticket?card_id=art_dash&idx=1&mode=static",
        &[&main_host],
        &[],
    )
    .await;
    assert_eq!(unauth, 401);

    // Mint static ticket
    let (mint_st, _, mint_body) = raw_http_request(
        addr,
        "GET",
        "/api/preview-ticket?card_id=art_dash&idx=1&mode=static",
        &[&main_host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(mint_st, 200);
    let minted: Value = serde_json::from_slice(&mint_body).expect("json ticket");
    let ticket = minted["ticket"].as_str().unwrap();
    assert_eq!(ticket.len(), 64);
    assert_eq!(minted["mode"].as_str(), Some("static"));
    assert_eq!(
        minted["url"].as_str(),
        Some(format!("http://preview.localhost:{preview_port}/preview/{ticket}").as_str())
    );
    let preview_path = format!("/preview/{ticket}");

    // Preview listener rejects non-preview.localhost Host BEFORE consuming ticket!
    let (bad_host_st, _, _) = raw_http_request(
        preview_addr,
        "GET",
        &preview_path,
        &[&format!("127.0.0.1:{preview_port}")],
        &[],
    )
    .await;
    assert_eq!(bad_host_st, 403);

    let (missing_host_st, _, _) =
        raw_http_request(preview_addr, "GET", &preview_path, &[], &[]).await;
    assert_eq!(missing_host_st, 400);

    // Valid preview.localhost Host succeeds even with bogus Cookie/Authorization (completely ignored!)
    let (prev_st, prev_headers, prev_body) = raw_http_request(
        preview_addr,
        "GET",
        &preview_path,
        &[&preview_host],
        &[
            ("Cookie", "epsilon_session=bogus_ignored"),
            ("Authorization", "Bearer bogus_ignored"),
        ],
    )
    .await;
    assert_eq!(prev_st, 200);
    assert_eq!(prev_body.as_slice(), html_bytes);
    assert_eq!(find_header(&prev_headers, "x-frame-options"), None);
    assert_eq!(
        find_header(&prev_headers, "cross-origin-resource-policy"),
        Some("same-site")
    );
    assert_eq!(
        find_header(&prev_headers, "cross-origin-opener-policy"),
        Some("same-origin")
    );
    let tier_b_csp = find_header(&prev_headers, "content-security-policy").unwrap();
    assert!(tier_b_csp.contains("sandbox; script-src 'none'"));
    assert!(tier_b_csp.contains(&format!(
        "frame-ancestors http://127.0.0.1:{main_port} http://localhost:{main_port}"
    )));
    assert!(!tier_b_csp.contains("allow-same-origin"));

    // Replay of consumed single-use ticket -> 404 Not Found!
    let (replay_st, _, _) =
        raw_http_request(preview_addr, "GET", &preview_path, &[&preview_host], &[]).await;
    assert_eq!(replay_st, 404);

    // Mint and consume interactive ticket on preview listener
    let (mint2_st, _, mint2_body) = raw_http_request(
        addr,
        "GET",
        "/api/preview-ticket?card_id=art_dash&mode=interactive",
        &[&main_host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(mint2_st, 200);
    let minted2: Value = serde_json::from_slice(&mint2_body).unwrap();
    let ticket2 = minted2["ticket"].as_str().unwrap();
    let (prev2_st, prev2_headers, _) = raw_http_request(
        preview_addr,
        "GET",
        &format!("/preview/{ticket2}"),
        &[&preview_host],
        &[],
    )
    .await;
    assert_eq!(prev2_st, 200);
    let tier_b_int_csp = find_header(&prev2_headers, "content-security-policy").unwrap();
    assert!(tier_b_int_csp.contains("sandbox allow-scripts;"));
    assert!(!tier_b_int_csp.contains("allow-same-origin"));

    server.shutdown().await;
    daemon_task.abort();
}

struct MockRemoteConnector;

impl DaemonStreamConnector for MockRemoteConnector {
    fn open_stream(
        &self,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedDaemonStream>> + Send + '_>> {
        Box::pin(async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (rd, mut wr) = tokio::io::split(server_io);
                let mut reader = BufReader::new(rd);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req["method"].as_str().unwrap_or("");
                    let result = match method {
                        "artifact.get" => serde_json::to_value(ArtifactReadResponse {
                            sha256: Sha256Digest::parse(TEST_SHA).unwrap(),
                            meta: sample_meta(TEST_SHA, "orcrist.txt", "text/plain", 16),
                            data_b64: encode_b64(b"from-remote-node"),
                            offset: 0,
                            total_bytes: 16,
                            eof: true,
                            total_lines: Some(1),
                        })
                        .unwrap(),
                        "file.read" => serde_json::to_value(FileReadResponse {
                            status: LiveFileStatus::Fresh,
                            not_modified: false,
                            media_type: Some("text/markdown".to_owned()),
                            is_binary: false,
                            etag: Some(format!("\"sha256:{TEST_SHA_2}\"")),
                            sha256: Some(Sha256Digest::parse(TEST_SHA_2).unwrap()),
                            data_b64: encode_b64(b"# Remote File"),
                            offset: 0,
                            total_bytes: 13,
                            eof: true,
                            total_lines: Some(1),
                        })
                        .unwrap(),
                        other => panic!("unexpected method on remote connector: {other}"),
                    };
                    let mut out =
                        serde_json::to_string(&json!({"jsonrpc":"2.0","id":id,"result":result}))
                            .unwrap();
                    out.push('\n');
                    if wr.write_all(out.as_bytes()).await.is_err() {
                        break;
                    }
                    line.clear();
                }
            });
            let (client_rd, client_wr) = tokio::io::split(client_io);
            Ok(BoxedDaemonStream {
                reader: Box::new(client_rd),
                writer: Box::new(client_wr),
                _guard: None,
            })
        })
    }
}

#[tokio::test]
async fn remote_stream_connector_streams_artifacts_and_files_without_unix_socket() {
    let dir = TempDir::new().unwrap();
    let tok = CapabilityToken::from_secret("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee").unwrap();
    // Intentionally point daemon_socket_path to a nonexistent path to prove stream_connector is used.
    let cfg = WebServerConfig::loopback(0, dir.path().join("does-not-exist.sock"))
        .with_token(tok.clone())
        .with_stream_connector(Arc::new(MockRemoteConnector));
    let server = WebServer::bind(cfg).await.expect("bind");
    let addr = server.addr();
    let host = addr.to_string();
    let auth = format!("Bearer {}", tok.expose_secret());

    let (st1, _, body1) = raw_http_request(
        addr,
        "GET",
        "/api/artifacts/art_orcrist/1",
        &[&host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st1, 200);
    assert_eq!(body1.as_slice(), b"from-remote-node");

    let (st2, _, body2) = raw_http_request(
        addr,
        "GET",
        "/api/files?root_kind=project&slug=orcrist-proj&path=notes.md",
        &[&host],
        &[("Authorization", &auth)],
    )
    .await;
    assert_eq!(st2, 200);
    assert_eq!(body2.as_slice(), b"# Remote File");

    server.shutdown().await;
}
