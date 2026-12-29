//! Hermetic end-to-end CLI tests for `epsilon web` (`[D55]`, ADR 0017, `PR-08`).
//!
//! Zero live API calls (`[D8]`): all `EPSILON_*`, `GEMINI_*`, `GOOGLE_*`, `OPENAI_*`,
//! and `CLOUDSDK_CONFIG` environment variables are stripped from every spawned subprocess.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command as TokioCommand;

const READINESS_TIMEOUT: Duration = Duration::from_secs(20);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

/// Strip every `EPSILON_*`, `GEMINI_*`, `GOOGLE_*`, `OPENAI_*`, and `CLOUDSDK_CONFIG`
/// variable from a child command for strict hermetic isolation (`[D8]`).
fn strip_hermetic_env(cmd: &mut TokioCommand) {
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if k.starts_with("EPSILON_")
            || k.starts_with("GEMINI_")
            || k.starts_with("GOOGLE_")
            || k.starts_with("OPENAI_")
            || k == "CLOUDSDK_CONFIG"
        {
            cmd.env_remove(&key);
        }
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
}

/// Minimal raw HTTP/1.1 GET helper returning `(status_code, headers_lower, body)`.
async fn http_get(
    addr: SocketAddr,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect loopback tcp");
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

#[tokio::test]
async fn web_subcommand_serves_bridge_enforces_security_and_exits_cleanly_on_sigterm() {
    let tmp = TempDir::new().expect("temp dir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("create home dir");
    let sock = home.join("daemon.sock");

    let wasm_path = tmp.path().join("epsilon_web_ui.wasm");
    let expected_wasm: &[u8] = b"\0asm\x01\x00\x00\x00";
    std::fs::write(&wasm_path, expected_wasm).expect("write temp wasm");

    // 1. Start isolated temp daemon.
    let mut daemon_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut daemon_cmd);
    daemon_cmd
        .arg("--home")
        .arg(&home)
        .arg("--sock")
        .arg(&sock)
        .arg("daemon")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut daemon_child = daemon_cmd.spawn().expect("spawn temp daemon");
    let daemon_stdout = daemon_child.stdout.take().expect("daemon stdout");
    let mut daemon_reader = BufReader::new(daemon_stdout);
    let mut daemon_ready = String::new();
    tokio::time::timeout(
        READINESS_TIMEOUT,
        daemon_reader.read_line(&mut daemon_ready),
    )
    .await
    .expect("daemon readiness timeout")
    .expect("read daemon readiness line");
    assert!(
        daemon_ready.contains("listening"),
        "unexpected daemon readiness line: {daemon_ready}"
    );

    // 2. Spawn `epsilon web --home <tmp> --port 0 --wasm <tmp_valid_wasm> --json`.
    let mut web_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut web_cmd);
    web_cmd
        .arg("web")
        .arg("--home")
        .arg(&home)
        .arg("--port")
        .arg("0")
        .arg("--wasm")
        .arg(&wasm_path)
        .arg("--json")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut web_child = web_cmd.spawn().expect("spawn epsilon web");
    let web_stdout = web_child.stdout.take().expect("web stdout");
    let mut web_reader = BufReader::new(web_stdout);
    let mut web_ready = String::new();
    tokio::time::timeout(READINESS_TIMEOUT, web_reader.read_line(&mut web_ready))
        .await
        .expect("epsilon web readiness timeout")
        .expect("read epsilon web readiness line");

    let meta: Value = serde_json::from_str(web_ready.trim())
        .unwrap_or_else(|e| panic!("invalid JSON readiness line '{web_ready}': {e}"));
    let url = meta["url"].as_str().expect("url string in JSON");
    let port = meta["port"].as_u64().expect("port number in JSON") as u16;
    assert_ne!(port, 0, "ephemeral port must be resolved non-zero");
    assert_eq!(meta["wasm_loaded"].as_bool(), Some(true));
    assert_eq!(
        meta["daemon_socket"].as_str(),
        Some(sock.to_string_lossy().as_ref())
    );

    let expected_prefix = format!("http://127.0.0.1:{port}/?token=");
    let token = url.strip_prefix(&expected_prefix).unwrap_or_else(|| {
        panic!("unexpected launch URL '{url}', expected prefix '{expected_prefix}'")
    });
    assert!(
        token.len() >= 32,
        "capability token should be a 256-bit encoded secret, got len {}",
        token.len()
    );

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    // 3. Verify GET / without token fails 401, and GET /?token=<token> returns 200 with CSP headers.
    let (unauth_status, _, _) = http_get(addr, "/", &[]).await;
    assert_eq!(unauth_status, 401, "unauthenticated GET / must fail closed");

    let (index_status, index_headers, index_body) =
        http_get(addr, &format!("/?token={token}"), &[]).await;
    assert_eq!(index_status, 200, "authenticated GET / must return 200");
    assert!(
        index_headers.contains("content-security-policy:"),
        "missing CSP header in: {index_headers}"
    );
    assert!(
        index_headers.contains("wasm-unsafe-eval"),
        "expected wasm-unsafe-eval in CSP header: {index_headers}"
    );
    assert!(
        index_headers.contains("x-frame-options: deny"),
        "missing X-Frame-Options: DENY header in: {index_headers}"
    );
    assert!(
        !index_body.is_empty(),
        "GET / response body must not be empty"
    );

    // 4. Verify GET /epsilon_web_ui.wasm returns 200 with exact `\0asm` bytes.
    let (wasm_status, wasm_headers, wasm_body) = http_get(addr, "/epsilon_web_ui.wasm", &[]).await;
    assert_eq!(wasm_status, 200, "GET /epsilon_web_ui.wasm must return 200");
    assert!(
        wasm_headers.contains("content-type: application/wasm"),
        "missing application/wasm content-type: {wasm_headers}"
    );
    assert_eq!(
        wasm_body.as_slice(),
        expected_wasm,
        "WASM bytes must match exact \\0asm payload"
    );

    // 5. Verify WS upgrade without token fails 401 and with bad Origin fails 403.
    let ws_base_headers = [
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ];
    let (ws_no_token_status, _, _) = http_get(addr, "/ws", &ws_base_headers).await;
    assert_eq!(
        ws_no_token_status, 401,
        "WS upgrade without capability token must fail 401"
    );

    let ws_bad_origin_headers = [
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ("Origin", "https://evil.example"),
    ];
    let (ws_bad_origin_status, _, _) =
        http_get(addr, &format!("/ws?token={token}"), &ws_bad_origin_headers).await;
    assert_eq!(
        ws_bad_origin_status, 403,
        "WS upgrade with foreign Origin must fail 403 (CSWSH protection)"
    );

    // 6. Send SIGTERM and verify `epsilon web` shuts down cleanly with exit code 0.
    #[cfg(unix)]
    {
        let web_pid = web_child.id().expect("epsilon web pid") as libc::pid_t;
        // SAFETY: `web_pid` is our own live child process spawned above.
        let rc = unsafe { libc::kill(web_pid, libc::SIGTERM) };
        assert_eq!(rc, 0, "failed to send SIGTERM to epsilon web");
    }

    let web_status = tokio::time::timeout(SHUTDOWN_TIMEOUT, web_child.wait())
        .await
        .expect("epsilon web SIGTERM shutdown timeout")
        .expect("wait epsilon web");
    assert_eq!(
        web_status.code(),
        Some(0),
        "epsilon web must exit cleanly with code 0 on SIGTERM, got: {web_status:?}"
    );

    // Tear down temp daemon cleanly.
    let _ = daemon_child.kill().await;
    let _ = daemon_child.wait().await;
}

#[tokio::test]
async fn web_subcommand_fails_closed_on_conflicting_transport_and_invalid_wasm() {
    let tmp = TempDir::new().expect("temp dir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("create home dir");

    // 1. Conflicting `--ssh` + `--node` (and injected SSH host) fail closed on `web`.
    let mut conflict_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut conflict_cmd);
    let conflict_out = tokio::time::timeout(
        READINESS_TIMEOUT,
        conflict_cmd
            .args(["--ssh", "remote-host", "--node", "orcrist", "web"])
            .output(),
    )
    .await
    .expect("conflict web timeout")
    .expect("run conflict web");
    assert!(
        !conflict_out.status.success(),
        "--ssh + --node web must fail closed with non-zero exit"
    );
    let conflict_stderr = String::from_utf8_lossy(&conflict_out.stderr);
    assert!(
        conflict_stderr.contains("--node") && conflict_stderr.contains("--ssh"),
        "unexpected stderr: {conflict_stderr}"
    );

    // 2. Missing `--wasm` fails closed with usage error.
    let missing_wasm = tmp.path().join("missing.wasm");
    let mut missing_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut missing_cmd);
    let missing_out = tokio::time::timeout(
        READINESS_TIMEOUT,
        missing_cmd
            .arg("--home")
            .arg(&home)
            .arg("--no-autostart")
            .arg("web")
            .arg("--wasm")
            .arg(&missing_wasm)
            .output(),
    )
    .await
    .expect("missing wasm timeout")
    .expect("run missing wasm");
    assert!(
        !missing_out.status.success(),
        "missing --wasm must fail closed"
    );

    // 3. Invalid `\0asm` header fails closed with usage error.
    let corrupt_wasm = tmp.path().join("corrupt.wasm");
    std::fs::write(&corrupt_wasm, b"not-a-wasm-binary").expect("write corrupt wasm");
    let mut corrupt_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut corrupt_cmd);
    let corrupt_out = tokio::time::timeout(
        READINESS_TIMEOUT,
        corrupt_cmd
            .arg("--home")
            .arg(&home)
            .arg("--no-autostart")
            .arg("web")
            .arg("--wasm")
            .arg(&corrupt_wasm)
            .output(),
    )
    .await
    .expect("corrupt wasm timeout")
    .expect("run corrupt wasm");
    assert!(
        !corrupt_out.status.success(),
        "corrupt --wasm must fail closed"
    );
    let corrupt_stderr = String::from_utf8_lossy(&corrupt_out.stderr);
    assert!(
        corrupt_stderr.contains("magic"),
        "expected magic header diagnostic, got: {corrupt_stderr}"
    );
}

#[tokio::test]
async fn web_subcommand_fails_closed_when_wasm_missing_and_allows_explicit_headless_mode() {
    let tmp = TempDir::new().expect("temp dir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("create home dir");
    let sock = home.join("daemon.sock");

    // Copy the test binary into an isolated temp directory so `resolve_web_wasm_source`
    // is guaranteed to find no stray `epsilon_web_ui.wasm` regardless of build artifacts.
    let isolated_bin_dir = tmp.path().join("isolated").join("nested").join("bin");
    std::fs::create_dir_all(&isolated_bin_dir).expect("create isolated bin dir");
    let isolated_bin = isolated_bin_dir.join("epsilon");
    std::fs::copy(epsilon_bin(), &isolated_bin).expect("copy epsilon binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&isolated_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod isolated binary");
    }

    // 1. Without WASM and without `--allow-missing-wasm`, `epsilon web` must fail closed BEFORE
    //    connecting to the daemon or binding a port, printing concrete next steps.
    let mut missing_cmd = TokioCommand::new(&isolated_bin);
    strip_hermetic_env(&mut missing_cmd);
    let missing_out = tokio::time::timeout(
        READINESS_TIMEOUT,
        missing_cmd
            .arg("--home")
            .arg(&home)
            .arg("--sock")
            .arg(&sock)
            .arg("--no-autostart")
            .arg("web")
            .arg("--port")
            .arg("0")
            .output(),
    )
    .await
    .expect("missing-wasm web timeout")
    .expect("run missing-wasm web");
    assert!(
        !missing_out.status.success(),
        "epsilon web without WASM asset must fail closed"
    );
    let missing_stderr = String::from_utf8_lossy(&missing_out.stderr);
    for needle in [
        "cargo build",
        "nix profile install",
        "epsilon pair web",
        "--allow-missing-wasm",
    ] {
        assert!(
            missing_stderr.contains(needle),
            "expected '{needle}' in missing-WASM error, got: {missing_stderr}"
        );
    }

    // 2. Start isolated daemon and verify `--allow-missing-wasm --json --port 0` binds cleanly
    //    and reports `wasm_loaded: false`.
    let mut daemon_cmd = TokioCommand::new(&isolated_bin);
    strip_hermetic_env(&mut daemon_cmd);
    daemon_cmd
        .arg("--home")
        .arg(&home)
        .arg("--sock")
        .arg(&sock)
        .arg("daemon")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut daemon_child = daemon_cmd.spawn().expect("spawn temp daemon");
    let daemon_stdout = daemon_child.stdout.take().expect("daemon stdout");
    let mut daemon_reader = BufReader::new(daemon_stdout);
    let mut daemon_ready = String::new();
    tokio::time::timeout(
        READINESS_TIMEOUT,
        daemon_reader.read_line(&mut daemon_ready),
    )
    .await
    .expect("daemon readiness timeout")
    .expect("read daemon readiness line");
    assert!(
        daemon_ready.contains("listening"),
        "unexpected daemon readiness line: {daemon_ready}"
    );

    let mut headless_cmd = TokioCommand::new(&isolated_bin);
    strip_hermetic_env(&mut headless_cmd);
    headless_cmd
        .arg("--home")
        .arg(&home)
        .arg("--sock")
        .arg(&sock)
        .arg("--no-autostart")
        .arg("web")
        .arg("--port")
        .arg("0")
        .arg("--json")
        .arg("--allow-missing-wasm")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut web_child = headless_cmd.spawn().expect("spawn headless epsilon web");
    let web_stdout = web_child.stdout.take().expect("web stdout");
    let mut web_reader = BufReader::new(web_stdout);
    let mut web_ready = String::new();
    tokio::time::timeout(READINESS_TIMEOUT, web_reader.read_line(&mut web_ready))
        .await
        .expect("headless epsilon web readiness timeout")
        .expect("read headless epsilon web readiness line");

    let meta: Value = serde_json::from_str(web_ready.trim())
        .unwrap_or_else(|e| panic!("invalid JSON readiness line '{web_ready}': {e}"));
    assert_eq!(meta["wasm_loaded"].as_bool(), Some(false));
    let port = meta["port"].as_u64().expect("port number in JSON") as u16;
    assert_ne!(port, 0, "ephemeral port must be resolved non-zero");

    #[cfg(unix)]
    {
        let web_pid = web_child.id().expect("epsilon web pid") as libc::pid_t;
        // SAFETY: `web_pid` is our own live child process spawned above.
        let rc = unsafe { libc::kill(web_pid, libc::SIGTERM) };
        assert_eq!(rc, 0, "failed to send SIGTERM to headless epsilon web");
    }

    let web_status = tokio::time::timeout(SHUTDOWN_TIMEOUT, web_child.wait())
        .await
        .expect("headless epsilon web shutdown timeout")
        .expect("wait headless epsilon web");
    assert_eq!(
        web_status.code(),
        Some(0),
        "headless epsilon web must exit 0 on SIGTERM, got: {web_status:?}"
    );

    let _ = daemon_child.kill().await;
    let _ = daemon_child.wait().await;
}
