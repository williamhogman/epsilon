//! Integration tests for `epsilon-coord --serve-ui <DIR>` static PWA hosting, strict CSP,
//! startup allowlist + symlink/WASM validation, and `Private`-mode auth boundary.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, CoordServerInfo, DEFAULT_UI_LOOPBACK_PORT,
    FAVICON_SVG_CSP, HostingMode, ManualClock, PERMISSIONS_POLICY_UI, PrivateModeConfig,
    RELAY_CLIENT_WS_PATH, UiServeConfig,
};
use futures::StreamExt;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

fn valid_wasm_bytes() -> Vec<u8> {
    // Minimal valid WebAssembly binary header (`\0asm` + version 1).
    vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00]
}

fn populate_ui_dir(dir: &Path) {
    fs::write(
        dir.join("index.html"),
        "<!doctype html><html><body>epsilon</body></html>",
    )
    .expect("write index.html");
    fs::write(dir.join("app.js"), "console.log('epsilon');").expect("write app.js");
    fs::write(dir.join("style.css"), "body { margin: 0; }").expect("write style.css");
    fs::write(dir.join("epsilon_web_ui.wasm"), valid_wasm_bytes()).expect("write wasm");
    fs::write(
        dir.join("favicon.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    )
    .expect("write favicon.svg");
    fs::write(
        dir.join("manifest.webmanifest"),
        r#"{"name":"epsilon","start_url":"/","display":"standalone"}"#,
    )
    .expect("write manifest");
    fs::write(
        dir.join("sw.js"),
        "self.addEventListener('fetch', () => {});",
    )
    .expect("write sw.js");
    fs::create_dir_all(dir.join("icons")).expect("mkdir icons");
    fs::write(
        dir.join("icons/icon-192.png"),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR",
    )
    .expect("write icon");
    // Unlisted extra file MUST NOT be served even though it sits inside dir.
    fs::write(dir.join("secret.txt"), "top-secret-not-allowlisted").expect("write secret.txt");
}

fn assert_common_security_headers(headers: &reqwest::header::HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        headers
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        headers
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert_eq!(
        headers
            .get("permissions-policy")
            .and_then(|v| v.to_str().ok()),
        Some(PERMISSIONS_POLICY_UI)
    );
}

#[tokio::test]
async fn serve_ui_serves_allowlisted_assets_etags_304_head_and_strict_csp() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate_ui_dir(tmp.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = CoordServerConfig {
        ui_serve: UiServeConfig {
            dir: Some(tmp.path().to_path_buf()),
            loopback_port: DEFAULT_UI_LOOPBACK_PORT,
            allow_relays: vec!["wss://relay.example.com:8443".to_owned()],
            allow_any_wss: true,
        },
        ..CoordServerConfig::default()
    };
    let handle = CoordServerHandle::bind(cfg, clock)
        .await
        .expect("bind coord with --serve-ui");
    let client = reqwest::Client::new();

    // 1. GET /v1/info surfaces ui_hosted=true and relay_ws_path.
    let info: CoordServerInfo = client
        .get(format!("{}/v1/info", handle.base_url()))
        .send()
        .await
        .expect("get /v1/info")
        .json()
        .await
        .expect("parse CoordServerInfo");
    assert!(info.ui_hosted);
    assert_eq!(info.relay_ws_path, RELAY_CLIENT_WS_PATH);

    // 2. GET / serves index.html with strict CSP (and NEVER upgrade-insecure-requests) + SHA-256 ETag.
    let resp = client
        .get(format!("{}/", handle.base_url()))
        .send()
        .await
        .expect("get /");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_common_security_headers(resp.headers());
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    let csp = resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("CSP header present")
        .to_owned();
    assert!(csp.contains("style-src 'self'"), "csp={csp}");
    assert!(csp.contains("worker-src 'self'"), "csp={csp}");
    assert!(csp.contains("manifest-src 'self'"), "csp={csp}");
    assert!(
        csp.contains("ws://127.0.0.1:29471 ws://127.0.0.1:29472 ws://127.0.0.1:29473"),
        "csp={csp}"
    );
    assert!(csp.contains("wss://relay.example.com:8443"), "csp={csp}");
    assert!(csp.contains(" wss:;"), "csp={csp}");
    assert!(
        !csp.to_ascii_lowercase()
            .contains("upgrade-insecure-requests"),
        "CSP MUST NEVER contain upgrade-insecure-requests: {csp}"
    );
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("ETag present")
        .to_owned();
    assert!(etag.starts_with("\"sha256-"), "unexpected etag={etag}");
    let body = resp.text().await.expect("index body");
    assert!(body.contains("epsilon"));

    // 3. If-None-Match returns 304 Not Modified while preserving all security headers.
    let resp_304 = client
        .get(format!("{}/index.html", handle.base_url()))
        .header("if-none-match", &etag)
        .send()
        .await
        .expect("get /index.html 304");
    assert_eq!(resp_304.status(), reqwest::StatusCode::NOT_MODIFIED);
    assert_common_security_headers(resp_304.headers());
    assert_eq!(
        resp_304
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(csp.as_str())
    );
    assert!(resp_304.bytes().await.expect("304 empty").is_empty());

    // 4. HEAD /app.js returns 200 with Content-Length and empty body.
    let head_resp = client
        .head(format!("{}/app.js", handle.base_url()))
        .send()
        .await
        .expect("head /app.js");
    assert_eq!(head_resp.status(), reqwest::StatusCode::OK);
    assert_common_security_headers(head_resp.headers());
    assert!(head_resp.headers().contains_key("content-length"));
    assert!(head_resp.bytes().await.expect("head empty").is_empty());

    // 5. Core assets: /style.css, /epsilon_web_ui.wasm, /manifest.webmanifest, /sw.js, /icons/icon-192.png.
    let wasm_resp = client
        .get(format!("{}/epsilon_web_ui.wasm", handle.base_url()))
        .send()
        .await
        .expect("get wasm");
    assert_eq!(wasm_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        wasm_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/wasm")
    );
    assert_eq!(
        wasm_resp.bytes().await.expect("wasm bytes").as_ref(),
        &valid_wasm_bytes()[..]
    );

    let manifest_resp = client
        .get(format!("{}/manifest.webmanifest", handle.base_url()))
        .send()
        .await
        .expect("get manifest");
    assert_eq!(manifest_resp.status(), reqwest::StatusCode::OK);

    let sw_resp = client
        .get(format!("{}/sw.js", handle.base_url()))
        .send()
        .await
        .expect("get sw.js");
    assert_eq!(sw_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        sw_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        sw_resp
            .headers()
            .get("service-worker-allowed")
            .and_then(|v| v.to_str().ok()),
        Some("/")
    );

    // 6. /favicon.svg overrides CSP to opaque sandbox.
    let svg_resp = client
        .get(format!("{}/favicon.svg", handle.base_url()))
        .send()
        .await
        .expect("get favicon.svg");
    assert_eq!(svg_resp.status(), reqwest::StatusCode::OK);
    assert_common_security_headers(svg_resp.headers());
    assert_eq!(
        svg_resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(FAVICON_SVG_CSP)
    );

    // 7. Non-allowlisted files inside <DIR> return 404 (strict allowlist, zero runtime FS reads).
    let unlisted = client
        .get(format!("{}/secret.txt", handle.base_url()))
        .send()
        .await
        .expect("get unlisted");
    assert_eq!(unlisted.status(), reqwest::StatusCode::NOT_FOUND);

    handle.shutdown().await;
}

#[tokio::test]
async fn disabled_serve_ui_returns_404_and_reports_ui_hosted_false() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let handle = CoordServerHandle::bind(CoordServerConfig::default(), clock)
        .await
        .expect("bind default coord");
    let client = reqwest::Client::new();

    let info: CoordServerInfo = client
        .get(format!("{}/v1/info", handle.base_url()))
        .send()
        .await
        .expect("get /v1/info")
        .json()
        .await
        .expect("parse info");
    assert!(!info.ui_hosted);
    assert_eq!(info.relay_ws_path, RELAY_CLIENT_WS_PATH);

    for path in ["/", "/index.html", "/app.js", "/epsilon_web_ui.wasm"] {
        let resp = client
            .get(format!("{}{path}", handle.base_url()))
            .send()
            .await
            .expect("get disabled ui path");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "path {path} MUST return 404 when --serve-ui is None"
        );
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn invalid_wasm_magic_fails_startup_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate_ui_dir(tmp.path());
    fs::write(tmp.path().join("epsilon_web_ui.wasm"), b"NOT_WASM_BYTES").expect("corrupt wasm");

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = CoordServerConfig {
        ui_serve: UiServeConfig {
            dir: Some(tmp.path().to_path_buf()),
            ..UiServeConfig::default()
        },
        ..CoordServerConfig::default()
    };
    let err = CoordServerHandle::bind(cfg, clock)
        .await
        .err()
        .expect("invalid wasm magic MUST fail startup closed");
    assert!(
        err.to_string().contains("magic"),
        "expected wasm magic error, got: {err}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_escape_outside_serve_ui_root_fails_startup_closed() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().expect("root dir");
    let outside = tempfile::tempdir().expect("outside dir");
    populate_ui_dir(root.path());

    let outside_secret = outside.path().join("outside.js");
    fs::write(&outside_secret, "alert('escaped')").expect("write outside");
    fs::remove_file(root.path().join("app.js")).expect("remove app.js");
    symlink(&outside_secret, root.path().join("app.js")).expect("create escape symlink");

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = CoordServerConfig {
        ui_serve: UiServeConfig {
            dir: Some(root.path().to_path_buf()),
            ..UiServeConfig::default()
        },
        ..CoordServerConfig::default()
    };
    let err = CoordServerHandle::bind(cfg, clock)
        .await
        .err()
        .expect("symlink escape MUST fail startup closed");
    assert!(
        err.to_string().contains("escapes root"),
        "expected symlink escape error, got: {err}"
    );
}

#[tokio::test]
async fn private_mode_serves_static_ui_without_auth_while_v1_endpoints_remain_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    populate_ui_dir(tmp.path());

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Private(PrivateModeConfig {
            access_token: Some("super-secret-coord-token".to_owned()),
            ..PrivateModeConfig::default()
        }),
        ui_serve: UiServeConfig {
            dir: Some(tmp.path().to_path_buf()),
            loopback_port: 0,
            allow_relays: Vec::new(),
            allow_any_wss: false,
        },
        ..CoordServerConfig::default()
    };
    let handle = CoordServerHandle::bind(cfg, clock)
        .await
        .expect("bind private coord with --serve-ui");
    let client = reqwest::Client::new();

    // 1. Static UI GET / and /app.js succeed WITHOUT X-Epsilon-* or Bearer headers!
    let ui_root = client
        .get(format!("{}/", handle.base_url()))
        .send()
        .await
        .expect("get /");
    assert_eq!(ui_root.status(), reqwest::StatusCode::OK);
    let csp = ui_root
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("csp");
    assert!(
        !csp.contains("127.0.0.1"),
        "loopback_port=0 MUST omit loopback from connect-src: {csp}"
    );
    assert!(
        !csp.to_ascii_lowercase()
            .contains("upgrade-insecure-requests"),
        "CSP must never contain upgrade-insecure-requests"
    );

    let app_js = client
        .get(format!("{}/app.js", handle.base_url()))
        .send()
        .await
        .expect("get /app.js");
    assert_eq!(app_js.status(), reqwest::StatusCode::OK);

    // 2. /v1/dir/* and /v1/mailbox/* STILL fail closed with 401 Unauthorized without auth!
    let dir_resp = client
        .get(format!(
            "{}/v1/dir/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            handle.base_url()
        ))
        .send()
        .await
        .expect("get /v1/dir unauth");
    assert_eq!(dir_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    let mbox_resp = client
        .get(format!(
            "{}/v1/mailbox/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/head",
            handle.base_url()
        ))
        .send()
        .await
        .expect("get /v1/mailbox unauth");
    assert_eq!(mbox_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. /v1/relay/client/ws STILL fails closed under Private mode without valid auth!
    let (mut ws, _) = connect_async(handle.ws_url("/v1/relay/client/ws"))
        .await
        .expect("connect ws");
    // Send a non-auth frame (e.g. RelayOp::Open) without authenticating first -> must close 1008!
    use futures::SinkExt;
    ws.send(Message::Binary(vec![0, 0, 0, 1, 0x01].into()))
        .await
        .expect("send unauth open");
    let mut saw_policy_close = false;
    while let Some(msg) = ws.next().await {
        match msg {
            Ok(Message::Close(Some(cf))) if cf.code == CloseCode::Policy => {
                saw_policy_close = true;
                break;
            }
            Ok(Message::Close(_)) | Err(_) => {
                saw_policy_close = true;
                break;
            }
            _ => {}
        }
    }
    assert!(
        saw_policy_close,
        "/v1/relay/client/ws MUST fail closed (1008 Policy) without auth in Private mode"
    );

    handle.shutdown().await;
}

#[test]
fn validate_relay_origin_rejects_percent_encoded_and_wildcard_csp_injection_vectors() {
    for bad in [
        "https://a%3bdefault-src",
        "https://a%3bupgrade-insecure-requests",
        "https://a%2cb",
        "https://a%27b",
        "https://*.example.com",
        "wss://*",
        "https://%2a",
        "https://-bad.example.com",
        "https://bad-.example.com",
        "https://bad..example.com",
    ] {
        assert!(
            epsilon_coord::validate_relay_origin(bad).is_err(),
            "percent-encoded or wildcard relay origin '{bad}' MUST fail closed"
        );
    }

    // Valid IPv4, IPv6, and RFC-1123 ASCII domains still pass.
    assert_eq!(
        epsilon_coord::validate_relay_origin("wss://relay-1.example.com:8443").unwrap(),
        "wss://relay-1.example.com:8443"
    );
    assert_eq!(
        epsilon_coord::validate_relay_origin("https://192.0.2.10").unwrap(),
        "https://192.0.2.10"
    );
    assert_eq!(
        epsilon_coord::validate_relay_origin("wss://[2001:db8::1]:9443").unwrap(),
        "wss://[2001:db8::1]:9443"
    );
}
