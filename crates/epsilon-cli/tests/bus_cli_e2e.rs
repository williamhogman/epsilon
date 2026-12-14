//! Hermetic offline loopback end-to-end CLI tests for `epsilon bus`
//! (`[D8]`, `[D39]`, `[D40]`, `[D49]`, `[D50]`, `[D52]`, `[D59]`, `PR-08`, ADR 0016).
//!
//! All tests bind strictly to `127.0.0.1:0` with stripped hermetic environment variables,
//! deterministic stdout readiness lines (zero sleeps), and clean SIGTERM shutdown.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use epsilon_core::encode_base64;
use epsilon_proto::SignedJoinCert;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command as TokioCommand};

const READINESS_TIMEOUT: Duration = Duration::from_secs(20);
const CMD_TIMEOUT: Duration = Duration::from_secs(20);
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

/// Drop guard ensuring spawned background subprocesses are never leaked on panic.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    #[cfg(unix)]
    async fn stop_with_sigterm(mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().expect("child already taken");
        let pid = child.id().expect("child pid") as libc::pid_t;
        // SAFETY: `pid` is our own live child process spawned in this test.
        let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(rc, 0, "failed to send SIGTERM to pid {pid}");
        tokio::time::timeout(SHUTDOWN_TIMEOUT, child.wait())
            .await
            .expect("SIGTERM shutdown timeout")
            .expect("wait child after SIGTERM")
    }

    async fn kill_and_wait(mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

struct IsolatedDaemon {
    home: PathBuf,
    sock: PathBuf,
    guard: ChildGuard,
}

impl IsolatedDaemon {
    async fn spawn(root: &Path, name: &str) -> Self {
        let home = root.join(name);
        fs::create_dir_all(&home).expect("create daemon home");
        let sock = home.join("daemon.sock");

        let mut cmd = TokioCommand::new(epsilon_bin());
        strip_hermetic_env(&mut cmd);
        cmd.arg("--home")
            .arg(&home)
            .arg("--sock")
            .arg(&sock)
            .arg("daemon")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn isolated daemon");
        let stdout = child.stdout.take().expect("daemon stdout");
        let mut reader = BufReader::new(stdout);
        let mut ready = String::new();
        tokio::time::timeout(READINESS_TIMEOUT, reader.read_line(&mut ready))
            .await
            .expect("daemon readiness timeout")
            .expect("read daemon readiness");
        assert!(
            ready.contains("listening"),
            "unexpected daemon readiness line: {ready}"
        );

        Self {
            home,
            sock,
            guard: ChildGuard::new(child),
        }
    }

    async fn run(&self, args: &[&str]) -> std::process::Output {
        self.run_with_env_and_stdin(args, &[], None).await
    }

    async fn run_with_env_and_stdin(
        &self,
        args: &[&str],
        envs: &[(&str, &str)],
        stdin_bytes: Option<&[u8]>,
    ) -> std::process::Output {
        let mut cmd = TokioCommand::new(epsilon_bin());
        strip_hermetic_env(&mut cmd);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.arg("--home")
            .arg(&self.home)
            .arg("--sock")
            .arg(&self.sock)
            .arg("--no-autostart")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(input) = stdin_bytes {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn epsilon cli with stdin");
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(input).await.expect("write stdin");
                drop(stdin);
            }
            tokio::time::timeout(CMD_TIMEOUT, child.wait_with_output())
                .await
                .expect("cli command timeout")
                .expect("wait cli output")
        } else {
            cmd.stdin(Stdio::null());
            tokio::time::timeout(CMD_TIMEOUT, cmd.output())
                .await
                .expect("cli command timeout")
                .expect("run cli command")
        }
    }
}

async fn run_local_cli(args: &[&str]) -> std::process::Output {
    let mut cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut cmd);
    cmd.arg("--no-autostart")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    tokio::time::timeout(CMD_TIMEOUT, cmd.output())
        .await
        .expect("local cli timeout")
        .expect("run local cli")
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect tcp");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status, raw[split + 4..].to_vec())
}

fn is_64_lower_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[tokio::test]
async fn bus_serve_rendezvous_binds_loopback_serves_health_and_shuts_down_on_sigterm() {
    // 1. `--json` readiness line + `/v1/health` + SIGTERM exit 0.
    let mut cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut cmd);
    cmd.args([
        "--no-autostart",
        "bus",
        "serve-rendezvous",
        "--bind",
        "127.0.0.1:0",
        "--max-swarms",
        "16",
        "--max-peers-per-swarm",
        "32",
        "--max-envelopes-per-swarm",
        "64",
        "--max-concurrent-connections",
        "16",
        "--json",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn serve-rendezvous --json");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("serve-rendezvous readiness timeout")
        .expect("read readiness line");

    let guard = ChildGuard::new(child);
    let meta: Value = serde_json::from_str(ready_line.trim())
        .unwrap_or_else(|e| panic!("expected JSON readiness line, got '{ready_line}': {e}"));
    let addr: SocketAddr = meta["addr"]
        .as_str()
        .expect("addr string")
        .parse()
        .expect("valid SocketAddr");
    let base_url = meta["base_url"].as_str().expect("base_url string");
    assert_ne!(addr.port(), 0, "ephemeral port must be resolved");
    assert_eq!(base_url, format!("http://{addr}"));

    let (status, body) = http_get(addr, "/v1/health").await;
    assert_eq!(status, 200, "/v1/health must return 200");
    let health: Value = serde_json::from_slice(&body).expect("health JSON");
    assert_eq!(health["ok"].as_bool(), Some(true));

    #[cfg(unix)]
    {
        let exit_status = guard.stop_with_sigterm().await;
        assert_eq!(
            exit_status.code(),
            Some(0),
            "serve-rendezvous must exit cleanly with 0 on SIGTERM, got: {exit_status:?}"
        );
    }
    #[cfg(not(unix))]
    {
        guard.kill_and_wait().await;
    }

    // 2. Human readiness mode prints base_url cleanly on a single line.
    let mut human_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut human_cmd);
    human_cmd
        .args(["--no-autostart", "bus", "serve-rendezvous"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut human_child = human_cmd.spawn().expect("spawn serve-rendezvous human");
    let human_stdout = human_child.stdout.take().expect("human stdout");
    let mut human_reader = BufReader::new(human_stdout);
    let mut human_line = String::new();
    tokio::time::timeout(READINESS_TIMEOUT, human_reader.read_line(&mut human_line))
        .await
        .expect("human readiness timeout")
        .expect("read human readiness");
    let human_guard = ChildGuard::new(human_child);
    let trimmed = human_line.trim();
    assert!(
        trimmed.starts_with("http://127.0.0.1:"),
        "expected loopback base_url, got: '{trimmed}'"
    );
    #[cfg(unix)]
    {
        let st = human_guard.stop_with_sigterm().await;
        assert_eq!(st.code(), Some(0));
    }
    #[cfg(not(unix))]
    {
        human_guard.kill_and_wait().await;
    }

    // 3. Reject `--ssh` fail-closed and reject invalid config (`--max-swarms 0`).
    let ssh_out = run_local_cli(&["--ssh", "remote-host", "bus", "serve-rendezvous"]).await;
    assert!(!ssh_out.status.success(), "--ssh must be rejected");
    assert!(
        String::from_utf8_lossy(&ssh_out.stderr).contains("--ssh"),
        "expected --ssh diagnostic"
    );

    let bad_cfg = run_local_cli(&["bus", "serve-rendezvous", "--max-swarms", "0"]).await;
    assert!(
        !bad_cfg.status.success(),
        "--max-swarms 0 must fail closed before binding"
    );
}

#[tokio::test]
async fn bus_keygen_generates_keys_sets_0600_refuses_symlinks_and_keeps_stdout_clean() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Plain stdout mode emits 64 lowercase hex chars.
    let plain = run_local_cli(&["bus", "keygen"]).await;
    assert!(plain.status.success(), "keygen failed: {:?}", plain.stderr);
    let key1 = String::from_utf8(plain.stdout).expect("utf8");
    let key1 = key1.trim();
    assert!(
        is_64_lower_hex(key1),
        "expected 64 lowercase hex key, got len={}",
        key1.len()
    );

    // 2. `--json` stdout mode emits {"key_hex": "..."} and is distinct from key1.
    let json_out = run_local_cli(&["bus", "keygen", "--json"]).await;
    assert!(json_out.status.success());
    let json_val: Value = serde_json::from_slice(&json_out.stdout).expect("keygen JSON");
    let key2 = json_val["key_hex"].as_str().expect("key_hex");
    assert!(is_64_lower_hex(key2));
    assert_ne!(key1, key2, "OS CSPRNG keys must not repeat");

    // 3. `--out <PATH>` writes atomic 0600 file and NEVER prints secret key to stdout or stderr.
    let out_path = tmp.path().join("keys").join("swarm.key");
    let out_str = out_path.to_string_lossy().into_owned();
    let file_out = run_local_cli(&["bus", "keygen", "--out", &out_str]).await;
    assert!(
        file_out.status.success(),
        "keygen --out failed: {}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let disk_key = fs::read_to_string(&out_path).expect("read key file");
    assert!(disk_key.ends_with('\n'));
    let disk_key_trimmed = disk_key.trim();
    assert!(is_64_lower_hex(disk_key_trimmed));

    let stdout_str = String::from_utf8_lossy(&file_out.stdout);
    let stderr_str = String::from_utf8_lossy(&file_out.stderr);
    assert!(stdout_str.contains("wrote key to"));
    assert!(
        !stdout_str.contains(disk_key_trimmed),
        "keygen --out must NEVER leak raw key to stdout"
    );
    assert!(
        !stderr_str.contains(disk_key_trimmed),
        "keygen --out must NEVER leak raw key to stderr"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_path)
            .expect("key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "key file must be strictly 0600");
    }

    // 4. `--out <PATH> --json` emits {"key_path": ...} without leaking raw key.
    let out_json_path = tmp.path().join("swarm-json.key");
    let out_json_str = out_json_path.to_string_lossy().into_owned();
    let file_json_out = run_local_cli(&["bus", "keygen", "--out", &out_json_str, "--json"]).await;
    assert!(file_json_out.status.success());
    let disk_key2 = fs::read_to_string(&out_json_path)
        .expect("read key2")
        .trim()
        .to_owned();
    assert!(is_64_lower_hex(&disk_key2));
    let meta: Value = serde_json::from_slice(&file_json_out.stdout).expect("json");
    assert_eq!(meta["key_path"].as_str(), Some(out_json_str.as_str()));
    assert!(meta.get("key_hex").is_none());
    assert!(
        !String::from_utf8_lossy(&file_json_out.stdout).contains(&disk_key2),
        "keygen --out --json must NEVER leak raw key"
    );

    // 5. Reject symlink `--out` fail-closed without clobbering target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let decoy = tmp.path().join("decoy.txt");
        fs::write(&decoy, b"do-not-overwrite").expect("write decoy");
        let link = tmp.path().join("symlink.key");
        symlink(&decoy, &link).expect("create symlink");
        let link_str = link.to_string_lossy().into_owned();

        let sym_out = run_local_cli(&["bus", "keygen", "--out", &link_str]).await;
        assert!(!sym_out.status.success(), "symlink --out must fail closed");
        assert_eq!(
            fs::read(&decoy).expect("read decoy"),
            b"do-not-overwrite",
            "symlink target must remain untouched"
        );
    }

    // 6. Reject `--ssh` fail-closed.
    let ssh_out = run_local_cli(&["--ssh", "remote-host", "bus", "keygen"]).await;
    assert!(!ssh_out.status.success(), "--ssh keygen must fail closed");
}

#[tokio::test]
async fn bus_cli_full_two_daemon_offline_loopback_e2e_workflow() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Spawn two isolated daemons (Peer A & Peer B) + one local `epsilon bus serve-rendezvous`.
    let peer_a = IsolatedDaemon::spawn(tmp.path(), "peer-a").await;
    let peer_b = IsolatedDaemon::spawn(tmp.path(), "peer-b").await;

    let mut rv_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut rv_cmd);
    rv_cmd
        .args([
            "--no-autostart",
            "bus",
            "serve-rendezvous",
            "--bind",
            "127.0.0.1:0",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut rv_child = rv_cmd.spawn().expect("spawn serve-rendezvous");
    let rv_stdout = rv_child.stdout.take().expect("rv stdout");
    let mut rv_reader = BufReader::new(rv_stdout);
    let mut rv_ready = String::new();
    tokio::time::timeout(READINESS_TIMEOUT, rv_reader.read_line(&mut rv_ready))
        .await
        .expect("rv readiness timeout")
        .expect("read rv readiness");
    let rv_guard = ChildGuard::new(rv_child);
    let rv_meta: Value = serde_json::from_str(rv_ready.trim()).expect("rv ready JSON");
    let rv_url = rv_meta["base_url"]
        .as_str()
        .expect("rv base_url")
        .to_owned();

    // 2. `epsilon bus id` on both daemons (--json + human mode).
    let id_a_out = peer_a.run(&["bus", "id", "--json"]).await;
    assert!(
        id_a_out.status.success(),
        "peer A bus id failed: {}",
        String::from_utf8_lossy(&id_a_out.stderr)
    );
    let id_a: Value = serde_json::from_slice(&id_a_out.stdout).expect("peer A id JSON");
    let peer_a_id = id_a["peer_id"].as_str().expect("peer_a id").to_owned();
    assert!(is_64_lower_hex(&peer_a_id));
    assert_eq!(id_a["public_key_hex"].as_str(), Some(peer_a_id.as_str()));
    assert!(
        id_a["key_path"]
            .as_str()
            .expect("key_path")
            .ends_with("bus.key")
    );

    let id_a_human = peer_a.run(&["bus", "id"]).await;
    assert!(id_a_human.status.success());
    let id_a_human_str = String::from_utf8_lossy(&id_a_human.stdout);
    assert!(id_a_human_str.contains(&format!("peer_id: {peer_a_id}")));
    assert!(id_a_human_str.contains(&format!("public_key_hex: {peer_a_id}")));
    assert!(id_a_human_str.contains("key_path: "));

    let id_b_out = peer_b.run(&["bus", "id", "--json"]).await;
    assert!(id_b_out.status.success());
    let id_b: Value = serde_json::from_slice(&id_b_out.stdout).expect("peer B id JSON");
    let peer_b_id = id_b["peer_id"].as_str().expect("peer_b id").to_owned();
    assert!(is_64_lower_hex(&peer_b_id));
    assert_ne!(peer_a_id, peer_b_id);

    // 3. `epsilon bus cert issue` (Peer A CA issues scoped worker cert for Peer B).
    let cert_path = tmp.path().join("peer-b.cert.json");
    let cert_path_str = cert_path.to_string_lossy().into_owned();
    let issue_out = peer_a
        .run(&[
            "bus",
            "cert",
            "issue",
            "--swarm",
            "alpha-swarm",
            "--peer",
            &peer_b_id,
            "--role",
            "worker",
            "--project",
            "epsilon",
            "--ttl",
            "1h",
            "--out",
            &cert_path_str,
            "--json",
        ])
        .await;
    assert!(
        issue_out.status.success(),
        "cert issue failed: {}",
        String::from_utf8_lossy(&issue_out.stderr)
    );
    let issue_json: Value = serde_json::from_slice(&issue_out.stdout).expect("issue JSON");
    let ca_pubkey = issue_json["ca_public_key_hex"]
        .as_str()
        .expect("ca_public_key_hex")
        .to_owned();
    assert!(is_64_lower_hex(&ca_pubkey));

    // Cert file must be 0600 and parse directly as SignedJoinCert.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cert_path)
            .expect("cert meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "cert file must be 0600");
    }
    let cert_raw = fs::read_to_string(&cert_path).expect("read cert file");
    let parsed_cert: SignedJoinCert =
        serde_json::from_str(&cert_raw).expect("valid SignedJoinCert on disk");
    assert_eq!(parsed_cert.claims.peer_id.as_str(), peer_b_id);

    // Invalid TTLs (0s and >7d) fail closed.
    let bad_ttl_zero = peer_a
        .run(&[
            "bus",
            "cert",
            "issue",
            "--swarm",
            "alpha-swarm",
            "--peer",
            &peer_b_id,
            "--role",
            "worker",
            "--ttl",
            "0s",
        ])
        .await;
    assert!(!bad_ttl_zero.status.success());

    let bad_ttl_over = peer_a
        .run(&[
            "bus",
            "cert",
            "issue",
            "--swarm",
            "alpha-swarm",
            "--peer",
            &peer_b_id,
            "--role",
            "worker",
            "--ttl",
            "8d",
        ])
        .await;
    assert!(!bad_ttl_over.status.success());

    // 4. `epsilon bus cert verify` positive cases:
    //    (a) Peer A using local CA via `--cert-file <path>` and `$EPSILON_SWARM` env fallback.
    let verify_a = peer_a
        .run_with_env_and_stdin(
            &[
                "bus",
                "cert",
                "verify",
                "--cert-file",
                &cert_path_str,
                "--transport-peer",
                &peer_b_id,
                "--project",
                "epsilon",
                "--json",
            ],
            &[("EPSILON_SWARM", "alpha-swarm")],
            None,
        )
        .await;
    assert!(
        verify_a.status.success(),
        "verify on CA daemon failed: {}",
        String::from_utf8_lossy(&verify_a.stderr)
    );
    let verify_a_json: Value = serde_json::from_slice(&verify_a.stdout).expect("verify JSON");
    assert_eq!(verify_a_json["valid"].as_bool(), Some(true));
    assert_eq!(verify_a_json["role"].as_str(), Some("worker"));

    //    (b) Peer B verifying via `--cert-file -` (stdin) + explicit `--ca-pubkey`.
    let verify_b_stdin = peer_b
        .run_with_env_and_stdin(
            &[
                "bus",
                "cert",
                "verify",
                "--cert-file",
                "-",
                "--transport-peer",
                &peer_b_id,
                "--swarm",
                "alpha-swarm",
                "--project",
                "epsilon",
                "--ca-pubkey",
                &ca_pubkey,
            ],
            &[],
            Some(cert_raw.as_bytes()),
        )
        .await;
    assert!(
        verify_b_stdin.status.success(),
        "verify via stdin failed: {}",
        String::from_utf8_lossy(&verify_b_stdin.stderr)
    );
    let verify_human = String::from_utf8_lossy(&verify_b_stdin.stdout);
    assert!(verify_human.contains("valid=true"));
    assert!(verify_human.contains("role=worker"));

    //    (c) Inline `--cert <JSON>`.
    let verify_inline = peer_b
        .run(&[
            "bus",
            "cert",
            "verify",
            "--cert",
            &cert_raw,
            "--transport-peer",
            &peer_b_id,
            "--swarm",
            "alpha-swarm",
            "--project",
            "epsilon",
            "--ca-pubkey",
            &ca_pubkey,
            "--json",
        ])
        .await;
    assert!(verify_inline.status.success());

    // 5. `epsilon bus cert verify` negative fail-closed cases:
    //    wrong peer, wrong swarm, wrong project, tampered cert, wrong CA pubkey.
    let wrong_peer = peer_a
        .run(&[
            "bus",
            "cert",
            "verify",
            "--cert-file",
            &cert_path_str,
            "--transport-peer",
            &peer_a_id,
            "--swarm",
            "alpha-swarm",
            "--project",
            "epsilon",
        ])
        .await;
    assert!(!wrong_peer.status.success(), "wrong peer must fail closed");

    let wrong_swarm = peer_a
        .run(&[
            "bus",
            "cert",
            "verify",
            "--cert-file",
            &cert_path_str,
            "--transport-peer",
            &peer_b_id,
            "--swarm",
            "beta-swarm",
            "--project",
            "epsilon",
            "--ca-pubkey",
            &ca_pubkey,
        ])
        .await;
    assert!(
        !wrong_swarm.status.success(),
        "wrong swarm must fail closed"
    );

    let wrong_project = peer_a
        .run(&[
            "bus",
            "cert",
            "verify",
            "--cert-file",
            &cert_path_str,
            "--transport-peer",
            &peer_b_id,
            "--swarm",
            "alpha-swarm",
            "--project",
            "other-proj",
        ])
        .await;
    assert!(
        !wrong_project.status.success(),
        "wrong project must fail closed"
    );

    let tampered_raw = cert_raw.replace("\"worker\"", "\"owner\"");
    let tampered = peer_a
        .run(&[
            "bus",
            "cert",
            "verify",
            "--cert",
            &tampered_raw,
            "--transport-peer",
            &peer_b_id,
            "--swarm",
            "alpha-swarm",
            "--project",
            "epsilon",
        ])
        .await;
    assert!(!tampered.status.success(), "tampered cert must fail closed");

    let wrong_ca = "ff".repeat(32);
    let bad_ca = peer_b
        .run(&[
            "bus",
            "cert",
            "verify",
            "--cert-file",
            &cert_path_str,
            "--transport-peer",
            &peer_b_id,
            "--swarm",
            "alpha-swarm",
            "--project",
            "epsilon",
            "--ca-pubkey",
            &wrong_ca,
        ])
        .await;
    assert!(!bad_ca.status.success(), "wrong CA key must fail closed");

    // 6. `epsilon bus rendezvous announce` + `discover` between Peer A and Peer B.
    let empty_disc = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "discover",
            "--url",
            &rv_url,
            "--swarm",
            "empty-swarm",
        ])
        .await;
    assert!(empty_disc.status.success());
    assert!(
        String::from_utf8_lossy(&empty_disc.stdout).contains("(no active peers)"),
        "empty swarm discovery should print (no active peers)"
    );

    let ann_a = peer_a
        .run(&[
            "bus",
            "rendezvous",
            "announce",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--relay-url",
            "http://127.0.0.1:41999",
            "--direct-addr",
            "127.0.0.1:41001",
            "--direct-addr",
            "127.0.0.1:41002",
            "--ttl",
            "5m",
            "--json",
        ])
        .await;
    assert!(
        ann_a.status.success(),
        "announce A failed: {}",
        String::from_utf8_lossy(&ann_a.stderr)
    );
    let ann_a_json: Value = serde_json::from_slice(&ann_a.stdout).expect("ann_a JSON");
    assert_eq!(ann_a_json["ok"].as_bool(), Some(true));

    let ann_b = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "announce",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--direct-addr",
            "127.0.0.1:42001",
        ])
        .await;
    assert!(
        ann_b.status.success(),
        "announce B failed: {}",
        String::from_utf8_lossy(&ann_b.stderr)
    );
    assert!(String::from_utf8_lossy(&ann_b.stdout).contains(&peer_b_id));

    let disc_json_out = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "discover",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--json",
        ])
        .await;
    assert!(disc_json_out.status.success());
    let disc_json: Value = serde_json::from_slice(&disc_json_out.stdout).expect("disc JSON");
    let peers = disc_json["peers"].as_array().expect("peers array");
    assert_eq!(peers.len(), 2, "expected both Peer A and Peer B discovered");
    assert!(
        peers
            .iter()
            .any(|p| p["peer_id"].as_str() == Some(peer_a_id.as_str()))
    );
    assert!(
        peers
            .iter()
            .any(|p| p["peer_id"].as_str() == Some(peer_b_id.as_str()))
    );

    let disc_human = peer_a
        .run(&[
            "bus",
            "rendezvous",
            "discover",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
        ])
        .await;
    assert!(disc_human.status.success());
    let disc_human_str = String::from_utf8_lossy(&disc_human.stdout);
    assert!(disc_human_str.contains(&peer_a_id));
    assert!(disc_human_str.contains("http://127.0.0.1:41999"));
    assert!(disc_human_str.contains("127.0.0.1:41001,127.0.0.1:41002"));
    assert!(disc_human_str.contains(&peer_b_id));

    // 7. Zero-knowledge `epsilon bus rendezvous post` & `poll` across all key & payload modes.
    let key_file = tmp.path().join("shared.key");
    let key_file_str = key_file.to_string_lossy().into_owned();
    let kg = run_local_cli(&["bus", "keygen", "--out", &key_file_str]).await;
    assert!(kg.status.success());
    let shared_key_hex = fs::read_to_string(&key_file)
        .expect("read key")
        .trim()
        .to_owned();

    // Post #1: `--key-file` + `--text`
    let post1 = peer_a
        .run(&[
            "bus",
            "rendezvous",
            "post",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-file",
            &key_file_str,
            "--text",
            "hello-from-peer-a",
            "--json",
        ])
        .await;
    assert!(
        post1.status.success(),
        "post1 failed: {}",
        String::from_utf8_lossy(&post1.stderr)
    );
    let post1_json: Value = serde_json::from_slice(&post1.stdout).expect("post1 JSON");
    assert_eq!(post1_json["seq"].as_u64(), Some(1));

    // Post #2: `--key-env` (with trailing CRLF!) + `--file`
    let payload_file = tmp.path().join("msg.txt");
    fs::write(&payload_file, b"file-payload-content").expect("write payload file");
    let payload_file_str = payload_file.to_string_lossy().into_owned();
    let key_with_crlf = format!("{shared_key_hex}\r\n");
    let post2 = peer_a
        .run_with_env_and_stdin(
            &[
                "bus",
                "rendezvous",
                "post",
                "--url",
                &rv_url,
                "--swarm",
                "alpha-swarm",
                "--key-env",
                "TEST_BUS_SWARM_KEY",
                "--file",
                &payload_file_str,
            ],
            &[("TEST_BUS_SWARM_KEY", &key_with_crlf)],
            None,
        )
        .await;
    assert!(
        post2.status.success(),
        "post2 failed: {}",
        String::from_utf8_lossy(&post2.stderr)
    );
    assert!(String::from_utf8_lossy(&post2.stdout).contains("seq=2"));

    // Post #3: `--key-hex` + `--payload-b64`
    let msg3_b64 = encode_base64(b"base64-payload-three");
    let post3 = peer_a
        .run(&[
            "bus",
            "rendezvous",
            "post",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-hex",
            &shared_key_hex,
            "--payload-b64",
            &msg3_b64,
            "--json",
        ])
        .await;
    assert!(post3.status.success());
    let post3_json: Value = serde_json::from_slice(&post3.stdout).expect("post3 JSON");
    assert_eq!(post3_json["seq"].as_u64(), Some(3));

    // Post #4: `--key-file -` (stdin) + `--text`
    let post4 = peer_a
        .run_with_env_and_stdin(
            &[
                "bus",
                "rendezvous",
                "post",
                "--url",
                &rv_url,
                "--swarm",
                "alpha-swarm",
                "--key-file",
                "-",
                "--text",
                "via-stdin-key",
                "--json",
            ],
            &[],
            Some(format!("{shared_key_hex}\n").as_bytes()),
        )
        .await;
    assert!(
        post4.status.success(),
        "post4 failed: {}",
        String::from_utf8_lossy(&post4.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&post4.stdout).expect("post4 json")["seq"].as_u64(),
        Some(4)
    );

    // Post #5: `--key-file <path>` + `--file -` (stdin)
    let post5 = peer_a
        .run_with_env_and_stdin(
            &[
                "bus",
                "rendezvous",
                "post",
                "--url",
                &rv_url,
                "--swarm",
                "alpha-swarm",
                "--key-file",
                &key_file_str,
                "--file",
                "-",
                "--json",
            ],
            &[],
            Some(b"via-stdin-payload"),
        )
        .await;
    assert!(
        post5.status.success(),
        "post5 failed: {}",
        String::from_utf8_lossy(&post5.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&post5.stdout).expect("post5 json")["seq"].as_u64(),
        Some(5)
    );

    // Poll from Peer B (`--json`): all 5 envelopes decrypted with Peer A's sender_peer.
    let poll_all = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "poll",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-file",
            &key_file_str,
            "--json",
        ])
        .await;
    assert!(
        poll_all.status.success(),
        "poll_all failed: {}",
        String::from_utf8_lossy(&poll_all.stderr)
    );
    let poll_json: Value = serde_json::from_slice(&poll_all.stdout).expect("poll JSON");
    let envelopes = poll_json["envelopes"].as_array().expect("envelopes array");
    assert_eq!(envelopes.len(), 5);
    assert_eq!(envelopes[0]["seq"].as_u64(), Some(1));
    assert_eq!(
        envelopes[0]["sender_peer"].as_str(),
        Some(peer_a_id.as_str())
    );
    assert_eq!(
        envelopes[0]["payload_b64"].as_str(),
        Some(encode_base64(b"hello-from-peer-a").as_str())
    );
    assert_eq!(
        envelopes[4]["payload_b64"].as_str(),
        Some(encode_base64(b"via-stdin-payload").as_str())
    );

    // Incremental poll (`--after-seq 3`) human mode.
    let poll_inc = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "poll",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-hex",
            &shared_key_hex,
            "--after-seq",
            "3",
        ])
        .await;
    assert!(poll_inc.status.success());
    let poll_inc_str = String::from_utf8_lossy(&poll_inc.stdout);
    assert!(poll_inc_str.contains(&format!("#4 {peer_a_id}: via-stdin-key")));
    assert!(poll_inc_str.contains(&format!("#5 {peer_a_id}: via-stdin-payload")));
    assert!(!poll_inc_str.contains("#3 "));

    // `--raw` human mode prints base64 payload.
    let poll_raw = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "poll",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-file",
            &key_file_str,
            "--after-seq",
            "4",
            "--raw",
        ])
        .await;
    assert!(poll_raw.status.success());
    let poll_raw_str = String::from_utf8_lossy(&poll_raw.stdout);
    assert!(poll_raw_str.contains(&encode_base64(b"via-stdin-payload")));

    // Empty poll prints `(no envelopes)`.
    let poll_empty = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "poll",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-file",
            &key_file_str,
            "--after-seq",
            "5",
        ])
        .await;
    assert!(poll_empty.status.success());
    assert!(String::from_utf8_lossy(&poll_empty.stdout).contains("(no envelopes)"));

    // Wrong key fails closed during AEAD decryption.
    let wrong_key = "11".repeat(32);
    let poll_wrong_key = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "poll",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-hex",
            &wrong_key,
        ])
        .await;
    assert!(
        !poll_wrong_key.status.success(),
        "polling with wrong key must fail closed"
    );

    // 8. Fail-closed CLI security & hygiene edge cases:
    //    (a) Both `--key-file -` and `--file -` rejected.
    let both_stdin = peer_a
        .run(&[
            "bus",
            "rendezvous",
            "post",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-file",
            "-",
            "--file",
            "-",
        ])
        .await;
    assert!(!both_stdin.status.success());
    assert!(String::from_utf8_lossy(&both_stdin.stderr).contains("stdin"));

    //    (b) Uppercase key rejected and NEVER echoed in stderr.
    let bad_upper = "AB".repeat(32);
    let upper_out = peer_a
        .run(&[
            "bus",
            "rendezvous",
            "post",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-hex",
            &bad_upper,
            "--text",
            "nope",
        ])
        .await;
    assert!(!upper_out.status.success());
    let upper_stderr = String::from_utf8_lossy(&upper_out.stderr);
    assert!(
        !upper_stderr.contains(&bad_upper),
        "invalid key must never be echoed in stderr: {upper_stderr}"
    );

    //    (c) Symlink `--key-file` and FIFO `--key-file` rejected without hanging.
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let link_key = tmp.path().join("link-shared.key");
        symlink(&key_file, &link_key).expect("symlink key");
        let link_key_str = link_key.to_string_lossy().into_owned();
        let sym_poll = peer_b
            .run(&[
                "bus",
                "rendezvous",
                "poll",
                "--url",
                &rv_url,
                "--swarm",
                "alpha-swarm",
                "--key-file",
                &link_key_str,
            ])
            .await;
        assert!(
            !sym_poll.status.success(),
            "symlink --key-file must fail closed"
        );

        let fifo_key = tmp.path().join("key.fifo");
        let c_fifo = CString::new(fifo_key.as_os_str().as_bytes()).expect("cstring");
        // SAFETY: `c_fifo` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let fifo_key_str = fifo_key.to_string_lossy().into_owned();
        let fifo_poll = peer_b
            .run(&[
                "bus",
                "rendezvous",
                "poll",
                "--url",
                &rv_url,
                "--swarm",
                "alpha-swarm",
                "--key-file",
                &fifo_key_str,
            ])
            .await;
        assert!(
            !fifo_poll.status.success(),
            "FIFO --key-file must fail closed without hanging"
        );
    }

    //    (d) Conflicting key flags rejected by Clap.
    let conflict_out = peer_b
        .run(&[
            "bus",
            "rendezvous",
            "poll",
            "--url",
            &rv_url,
            "--swarm",
            "alpha-swarm",
            "--key-hex",
            &shared_key_hex,
            "--key-file",
            &key_file_str,
        ])
        .await;
    assert!(!conflict_out.status.success());

    // 9. Clean teardown of rendezvous server & both daemons.
    #[cfg(unix)]
    {
        let rv_status = rv_guard.stop_with_sigterm().await;
        assert_eq!(rv_status.code(), Some(0));
    }
    #[cfg(not(unix))]
    {
        rv_guard.kill_and_wait().await;
    }
    peer_a.guard.kill_and_wait().await;
    peer_b.guard.kill_and_wait().await;
}
