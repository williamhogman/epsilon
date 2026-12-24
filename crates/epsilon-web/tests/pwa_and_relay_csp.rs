//! Integration tests for `epsilon-web` Phase 2 PWA asset routes (`/manifest.webmanifest`,
//! `/sw.js`, `/icons/*.png`) and `--allow-relay` / `--allow-any-wss` Blind-Relay-Only CSP.

use std::path::PathBuf;

use epsilon_web::{WebServer, WebServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_get(port: u16, path: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect web server");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let headers = String::from_utf8_lossy(&buf[..split]).to_string();
    let body = buf[split + 4..].to_vec();
    (headers, body)
}

fn find_header_value(raw_headers: &str, name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    for line in raw_headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(&lower)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

#[tokio::test]
async fn pwa_assets_and_allow_relay_csp_are_served_cleanly_without_upgrade_insecure_requests() {
    let cfg = WebServerConfig::loopback(0, PathBuf::from("/tmp/nonexistent-daemon.sock"))
        .with_allow_relays(vec![
            "https://coord.example.com".to_owned(),
            "wss://relay.example.com:8443".to_owned(),
        ])
        .with_allow_any_wss(true);
    let handle = WebServer::bind(cfg).await.expect("bind epsilon-web");
    let port = handle.port();

    // 1. /manifest.webmanifest
    let (hdrs, body) = http_get(port, "/manifest.webmanifest").await;
    assert!(hdrs.starts_with("HTTP/1.1 200 OK"), "hdrs={hdrs}");
    assert_eq!(
        find_header_value(&hdrs, "content-type").as_deref(),
        Some("application/manifest+json; charset=utf-8")
    );
    let manifest: serde_json::Value = serde_json::from_slice(&body).expect("valid manifest json");
    assert_eq!(manifest["display"], "standalone");
    assert_eq!(manifest["start_url"], "/");

    let csp = find_header_value(&hdrs, "content-security-policy").expect("CSP present");
    assert!(csp.contains("worker-src 'self'"), "csp={csp}");
    assert!(csp.contains("manifest-src 'self'"), "csp={csp}");
    assert!(csp.contains("style-src 'self'"), "csp={csp}");
    assert!(
        csp.contains(&format!(
            "connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port} https://coord.example.com wss://relay.example.com:8443 wss:"
        )),
        "csp={csp}"
    );
    assert!(
        !csp.to_ascii_lowercase()
            .contains("upgrade-insecure-requests"),
        "epsilon-web CSP MUST NEVER emit upgrade-insecure-requests: {csp}"
    );

    // 2. /sw.js
    let (sw_hdrs, sw_body) = http_get(port, "/sw.js").await;
    assert!(sw_hdrs.starts_with("HTTP/1.1 200 OK"), "sw_hdrs={sw_hdrs}");
    assert_eq!(
        find_header_value(&sw_hdrs, "cache-control").as_deref(),
        Some("no-cache")
    );
    assert_eq!(
        find_header_value(&sw_hdrs, "service-worker-allowed").as_deref(),
        Some("/")
    );
    let sw_text = String::from_utf8(sw_body).expect("utf8 sw.js");
    assert!(sw_text.contains("epsilon-shell-v3"));
    assert!(
        sw_text.contains("url.search"),
        "sw.js MUST bypass requests with query parameters (such as /?token=...)"
    );
    assert!(
        sw_text.contains("no-store"),
        "sw.js MUST refuse to cache any response carrying Cache-Control: no-store"
    );
    assert!(
        sw_text.contains("release-manifest.json"),
        "sw.js MUST verify /release-manifest.json + .sig against TOFU pin"
    );
    assert!(
        sw_text.contains("EPS_PWA_UPDATE_AVAILABLE") && sw_text.contains("EPS_PWA_SKIP_WAITING"),
        "sw.js MUST notify clients for explicit user-confirmed upgrade instead of silent skipWaiting()"
    );
    assert!(
        sw_text.contains("pin_missing_manifest"),
        "sw.js MUST fail closed when a pinned origin's manifest disappears (MUST-2)"
    );
    assert!(
        sw_text.contains("ensureLoadedTofuState")
            && sw_text.contains("Object.prototype.hasOwnProperty.call(manifest.files")
            && sw_text.contains("PWA integrity verification failed")
            && sw_text.contains("status: 502"),
        "sw.js MUST reload persisted manifest across restarts and never serve tampered responses (MUST-3)"
    );
    assert!(
        sw_text.contains("-epoch-${verifiedManifest.epoch}")
            && sw_text.contains("throw new Error(`PWA release manifest verification failed:")
            && sw_text.contains("throw new Error(`PWA asset SHA-256 verification failed:"),
        "sw.js MUST stage verified assets atomically into versioned epoch cache and reject install on failure (MUST-4)"
    );

    // 3. /icons/*.png all carry valid PNG magic header.
    for icon_path in [
        "/icons/icon-192.png",
        "/icons/icon-512.png",
        "/icons/apple-touch-icon.png",
    ] {
        let (icon_hdrs, icon_body) = http_get(port, icon_path).await;
        assert!(
            icon_hdrs.starts_with("HTTP/1.1 200 OK"),
            "{icon_path}: {icon_hdrs}"
        );
        assert_eq!(
            find_header_value(&icon_hdrs, "content-type").as_deref(),
            Some("image/png")
        );
        assert!(
            icon_body.starts_with(b"\x89PNG\r\n\x1a\n"),
            "{icon_path} missing PNG magic"
        );
    }

    // 4. Authenticated index.html links manifest.webmanifest with zero inline style/script.
    let token = handle.token().expose_secret().to_owned();
    let (idx_hdrs, idx_body) = http_get(port, &format!("/?token={token}")).await;
    assert!(idx_hdrs.starts_with("HTTP/1.1 200 OK"));
    let idx_html = String::from_utf8(idx_body).expect("utf8 index");
    assert!(idx_html.contains(r#"<link rel="manifest" href="/manifest.webmanifest" />"#));
    assert!(!idx_html.contains("style=\""));

    handle.shutdown().await;
}

#[tokio::test]
async fn invalid_allow_relay_origin_fails_web_server_bind_closed() {
    for bad in [
        "http://insecure.example.com",
        "https://relay.example.com; script-src 'unsafe-inline'",
        "https://relay.example.com/path",
        "ws://127.0.0.1:29471",
        "https://a%3bdefault-src",
        "https://a%3bupgrade-insecure-requests",
        "https://a%2cb",
        "https://a%27b",
        "https://*.example.com",
        "wss://*",
        "https://%2a",
    ] {
        let cfg = WebServerConfig::loopback(0, PathBuf::from("/tmp/nonexistent-daemon.sock"))
            .with_allow_relays(vec![bad.to_owned()]);
        assert!(
            WebServer::bind(cfg).await.is_err(),
            "malformed --allow-relay '{bad}' MUST fail closed"
        );
    }
}

#[test]
fn app_js_scrubs_pair_fragment_synchronously_preserves_csp_and_never_persists_pin() {
    let app_js = include_str!("../assets/app.js");

    // 1. `#pair=` scrub MUST happen synchronously via `history.replaceState` BEFORE
    //    `initialBootHash` and BEFORE `async function boot()`.
    let pair_idx = app_js
        .find(r##"rawBootHash.startsWith("#pair=")"##)
        .expect("app.js must parse #pair= at boot");
    let replace_idx = app_js[pair_idx..]
        .find("window.history.replaceState")
        .map(|off| pair_idx + off)
        .expect("app.js must immediately scrub #pair= via history.replaceState");
    let initial_hash_idx = app_js
        .find("let initialBootHash = window.location.hash")
        .expect("initialBootHash present");
    let boot_fn_idx = app_js
        .find("async function boot()")
        .expect("boot() present");
    assert!(
        pair_idx < replace_idx && replace_idx < initial_hash_idx && initial_hash_idx < boot_fn_idx,
        "#pair= scrub MUST run synchronously before initialBootHash and boot()"
    );

    // 2. Rejects trust-override keys in `#pair=` JSON payload fail-closed.
    for forbidden in [
        "mesh_ca_public_key_hex",
        "release_pubkey_hex",
        "bound_origin",
        "rp_id",
        "slot_claim_token",
    ] {
        assert!(
            app_js.contains(forbidden),
            "app.js #pair= parser must explicitly guard against '{forbidden}'"
        );
    }

    // 3. Hard Browser CSP invariant: ZERO `/.well-known` cross-origin fetches in app.js!
    assert!(
        !app_js.contains(".well-known"),
        "Hosted PWA app.js MUST NEVER fetch /.well-known (connect-src 'self' invariant)"
    );

    // 4. MUST-5: `bootPairInvite` / `ephemeralBootInvite` NEVER passed to localStorage or sessionStorage!
    assert!(
        !app_js.contains("localStorage.setItem(\"bootPair")
            && !app_js.contains("sessionStorage.setItem")
            && !app_js.contains("JSON.stringify(bootPairInvite")
            && !app_js.contains("JSON.stringify(ephemeralBootInvite"),
        "app.js MUST NEVER persist #pair= payload or PIN in Web Storage"
    );

    // 5. MUST-FIX #3: Browser SPAKE2 pairing client is wired end-to-end to live transport,
    //    displays SAS, verifies host X25519 key binding, and persists issued peer bundle!
    for required_symbol in [
        "runBrowserWebPairHandshake",
        "wasm.spake2_begin_web_pair",
        "wasm.spake2_finish_web_pair",
        "step1.sas_display",
        "host_x25519_pubkey_hex",
        "persistPairedPeerBundle",
        "E2EE_PEERS_STORAGE_KEY",
    ] {
        assert!(
            app_js.contains(required_symbol),
            "app.js must wire live SPAKE2 web pairing symbol '{required_symbol}'"
        );
    }
}
