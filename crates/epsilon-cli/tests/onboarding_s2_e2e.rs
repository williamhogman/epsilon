//! Disposable `$EPSILON_HOME` E2E tests for Slice 2 onboarding:
//! - Bulletproof `epsilon setup` (env detection, Vertex ADC+project, OpenAI auto-default,
//!   multi-provider merge, reload error propagation, fail-closed verification, `--init`)
//! - Unified `epsilon init` (scaffold + idempotent auto-registration + `--no-register`)
//! - Clean detached-daemon -> OS service handoff (`handoff_detached_daemon`)
//! - Crisp stopped `epsilon daemon status` message (no phantom `--no-autostart` hint)
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Output, Stdio};
use std::time::Duration;

use epsilon_cli::commands::service::{HandoffOutcome, handoff_detached_daemon};
use epsilon_daemon::RpcClient;
use epsilon_proto::{RpcError, RpcRequest, RpcResponse, ServerFrame};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};

/// Guard that guarantees any isolated daemon spawned inside a disposable `$EPSILON_HOME` is
/// stopped when the test finishes (even on panic).
struct IsolatedHome {
    _root: TempDir,
    user_home: PathBuf,
    eps_home: PathBuf,
    sock: PathBuf,
}

impl IsolatedHome {
    fn new() -> Self {
        let root = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
        let user_home = root.path().join("u");
        let eps_home = root.path().join("e");
        fs::create_dir_all(&user_home).expect("mkdir user_home");
        fs::create_dir_all(&eps_home).expect("mkdir eps_home");
        let sock = eps_home.join("daemon.sock");
        Self {
            _root: root,
            user_home,
            eps_home,
            sock,
        }
    }

    fn path(&self) -> &Path {
        self._root.path()
    }

    fn base_cmd(&self) -> StdCommand {
        let mut cmd = StdCommand::new(env!("CARGO_BIN_EXE_epsilon"));
        cmd.env_clear();
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        cmd.env("HOME", &self.user_home)
            .env("EPSILON_HOME", &self.eps_home)
            .env("EPSILON_SOCK", &self.sock)
            .env("EPSILON_IROH_RELAY", "local")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn run(&self, args: &[&str], extra_env: &[(&str, &str)], cwd: Option<&Path>) -> Output {
        let mut cmd = self.base_cmd();
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.args(args);
        cmd.output().expect("spawn epsilon")
    }

    async fn run_async(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
        cwd: Option<&Path>,
    ) -> Output {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_epsilon"));
        cmd.env_clear();
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        cmd.env("HOME", &self.user_home)
            .env("EPSILON_HOME", &self.eps_home)
            .env("EPSILON_SOCK", &self.sock)
            .env("EPSILON_IROH_RELAY", "local")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.args(args);
        tokio::time::timeout(Duration::from_secs(20), cmd.output())
            .await
            .expect("epsilon command timed out")
            .expect("spawn epsilon")
    }

    fn stop_daemon(&self) {
        let _ = self.run(&["daemon", "stop"], &[], None);
    }
}

impl Drop for IsolatedHome {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    let out = StdCommand::new("git")
        .arg("init")
        .arg("-q")
        .current_dir(dir)
        .output()
        .expect("git init");
    assert!(out.status.success(), "git init failed: {out:?}");
}

#[test]
fn setup_non_interactive_with_empty_env_fails_closed_human_and_json() {
    let iso = IsolatedHome::new();

    // Human mode
    let human = iso.run(
        &["setup", "--non-interactive"],
        &[],
        Some(iso.user_home.as_path()),
    );
    assert_eq!(
        human.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8_lossy(&human.stdout);
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        !stdout.contains("epsilon setup complete"),
        "stdout={stdout}"
    );
    assert!(stderr.contains("GEMINI_API_KEY"), "stderr={stderr}");
    assert!(stderr.contains("GOOGLE_API_KEY"), "stderr={stderr}");
    assert!(stderr.contains("OPENAI_API_KEY"), "stderr={stderr}");

    // JSON mode
    let json_out = iso.run(
        &["setup", "--non-interactive", "--json"],
        &[],
        Some(iso.user_home.as_path()),
    );
    assert_eq!(json_out.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("parse setup error json");
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["configured"], Value::Bool(false));
    assert!(
        parsed["next_steps"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "parsed={parsed}"
    );
}

#[test]
fn setup_with_google_api_key_only_persists_0600_and_configures_daemon() {
    let iso = IsolatedHome::new();
    let out = iso.run(
        &["setup", "--non-interactive", "--skip-verify", "--json"],
        &[("GOOGLE_API_KEY", "AIza-fake-google-only-key")],
        Some(iso.user_home.as_path()),
    );
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse setup json");
    assert_eq!(parsed["ok"], Value::Bool(true));
    assert_eq!(parsed["model_configured"], Value::Bool(true));
    assert_eq!(parsed["default_provider"], json!("gemini"));

    let env_path = iso.eps_home.join("daemon.env");
    let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "daemon.env must be mode 0600");
    let raw = fs::read_to_string(&env_path).expect("read daemon.env");
    assert!(
        raw.contains("GOOGLE_API_KEY=AIza-fake-google-only-key"),
        "raw={raw}"
    );
}

#[test]
fn setup_vertex_requires_both_adc_file_and_project() {
    let iso = IsolatedHome::new();
    let gcloud_dir = iso.user_home.join(".config").join("gcloud");
    fs::create_dir_all(&gcloud_dir).expect("mkdir gcloud");
    let adc_path = gcloud_dir.join("application_default_credentials.json");
    // Valid authorized_user ADC JSON WITHOUT quota_project_id.
    fs::write(
        &adc_path,
        r#"{
  "type": "authorized_user",
  "client_id": "test-client-id.apps.googleusercontent.com",
  "client_secret": "test-client-secret",
  "refresh_token": "1//test-refresh-token"
}"#,
    )
    .expect("write fake adc");

    // 1. Bare ADC without GOOGLE_CLOUD_PROJECT MUST fail closed!
    let fail = iso.run(
        &["setup", "--non-interactive", "--skip-verify", "--json"],
        &[],
        Some(iso.user_home.as_path()),
    );
    assert_eq!(
        fail.status.code(),
        Some(1),
        "bare ADC without project must NOT be treated as configured; stdout={} stderr={}",
        String::from_utf8_lossy(&fail.stdout),
        String::from_utf8_lossy(&fail.stderr)
    );
    let fail_json: Value = serde_json::from_slice(&fail.stdout).expect("parse fail json");
    assert_eq!(fail_json["ok"], Value::Bool(false));
    assert_eq!(fail_json["configured"], Value::Bool(false));

    // 2. ADC + GOOGLE_CLOUD_PROJECT -> Vertex IS configured!
    let ok = iso.run(
        &["setup", "--non-interactive", "--skip-verify", "--json"],
        &[("GOOGLE_CLOUD_PROJECT", "fake-vertex-project-123")],
        Some(iso.user_home.as_path()),
    );
    assert!(
        ok.status.success(),
        "ADC + project must succeed; stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok.stdout).expect("parse ok json");
    assert_eq!(ok_json["ok"], Value::Bool(true));
    assert_eq!(ok_json["model_configured"], Value::Bool(true));
    let raw = fs::read_to_string(iso.eps_home.join("daemon.env")).expect("read daemon.env");
    assert!(
        raw.contains("GOOGLE_CLOUD_PROJECT=fake-vertex-project-123"),
        "raw={raw}"
    );
}

#[test]
fn setup_openai_only_auto_defaults_model_and_adding_second_provider_preserves_both() {
    // Part A: OpenAI-only without --provider or --model -> auto-defaults cleanly.
    {
        let iso = IsolatedHome::new();
        let out = iso.run(
            &["setup", "--non-interactive", "--skip-verify", "--json"],
            &[("OPENAI_API_KEY", "sk-test-openai-only-123")],
            Some(iso.user_home.as_path()),
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse json");
        assert_eq!(parsed["ok"], Value::Bool(true));
        assert_eq!(parsed["model_configured"], Value::Bool(true));
        assert_eq!(parsed["default_provider"], json!("openai"));
        assert_eq!(parsed["default_model"], json!("gpt-5"));
        let raw = fs::read_to_string(iso.eps_home.join("daemon.env")).expect("read daemon.env");
        assert!(
            raw.contains("OPENAI_API_KEY=sk-test-openai-only-123"),
            "raw={raw}"
        );
        assert!(raw.contains("EPSILON_MODEL=gpt-5"), "raw={raw}");
    }

    // Part B: Existing GEMINI_API_KEY in daemon.env + adding --provider openai preserves BOTH keys
    // and hot-reloads the running daemon cleanly.
    {
        let iso = IsolatedHome::new();
        let first = iso.run(
            &["setup", "--non-interactive", "--skip-verify", "--json"],
            &[("GEMINI_API_KEY", "test-gemini-key-1")],
            Some(iso.user_home.as_path()),
        );
        assert!(first.status.success(), "first setup failed: {first:?}");

        let second = iso.run(
            &[
                "setup",
                "--provider",
                "openai",
                "--non-interactive",
                "--skip-verify",
                "--json",
            ],
            &[("OPENAI_API_KEY", "sk-test-openai-key-2")],
            Some(iso.user_home.as_path()),
        );
        assert!(
            second.status.success(),
            "second setup failed; stdout={} stderr={}",
            String::from_utf8_lossy(&second.stdout),
            String::from_utf8_lossy(&second.stderr)
        );
        let parsed: Value = serde_json::from_slice(&second.stdout).expect("parse json");
        assert_eq!(parsed["ok"], Value::Bool(true));
        assert_eq!(parsed["daemon_reloaded"], Value::Bool(true));
        assert_eq!(parsed["model_configured"], Value::Bool(true));
        assert_eq!(parsed["default_provider"], json!("openai"));

        let env_path = iso.eps_home.join("daemon.env");
        let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let raw = fs::read_to_string(&env_path).expect("read daemon.env");
        assert!(
            raw.contains("GEMINI_API_KEY=test-gemini-key-1"),
            "raw={raw}"
        );
        assert!(
            raw.contains("OPENAI_API_KEY=sk-test-openai-key-2"),
            "raw={raw}"
        );
    }
}

#[tokio::test]
async fn setup_live_verify_fails_closed_when_models_list_fails() {
    let iso = IsolatedHome::new();

    // Start a tiny local HTTP server that immediately returns 401 Unauthorized on any request.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock http");
    let addr = listener.local_addr().unwrap();
    let mock_http = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"error":{"code":401,"message":"API key not valid","status":"UNAUTHENTICATED"}}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let base_url = format!("http://{addr}");
    // 1. Human mode without --skip-verify must fail closed and NOT print "epsilon setup complete".
    let human = iso
        .run_async(
            &["setup", "--non-interactive"],
            &[
                ("GEMINI_API_KEY", "invalid-test-key"),
                ("GEMINI_API_BASE_URL", &base_url),
            ],
            Some(iso.user_home.as_path()),
        )
        .await;
    assert_eq!(human.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        !stdout.contains("epsilon setup complete"),
        "must not print setup complete on failed verify: {stdout}"
    );
    assert!(stdout.contains("epsilon setup failed"), "stdout={stdout}");
    assert!(stdout.contains("Fix steps:"), "stdout={stdout}");

    // 2. JSON mode without --skip-verify must exit 1 with ok: false and models_error set.
    let json_out = iso
        .run_async(
            &["setup", "--non-interactive", "--json"],
            &[
                ("GEMINI_API_KEY", "invalid-test-key"),
                ("GEMINI_API_BASE_URL", &base_url),
            ],
            Some(iso.user_home.as_path()),
        )
        .await;
    assert_eq!(json_out.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("parse json");
    assert_eq!(parsed["ok"], Value::Bool(false));
    assert_eq!(parsed["models_verified"], Value::Bool(false));
    assert!(parsed["models_error"].as_str().is_some(), "parsed={parsed}");

    mock_http.abort();
}

#[tokio::test]
async fn setup_propagates_daemon_reload_config_failure() {
    let iso = IsolatedHome::new();
    let listener = UnixListener::bind(&iso.sock).expect("bind mock daemon sock");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        if let Ok(Some(line)) = lines.next_line().await {
            let req: RpcRequest = serde_json::from_str(&line).expect("parse req");
            assert_eq!(req.method, "daemon.reload_config");
            let resp = RpcResponse::err(req.id, RpcError::new(-32000, "simulated reload failure"));
            let mut frame = serde_json::to_vec(&ServerFrame::response(resp)).unwrap();
            frame.push(b'\n');
            writer.write_all(&frame).await.unwrap();
        }
    });

    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_epsilon"));
    cmd.env_clear();
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", &iso.user_home)
        .env("EPSILON_HOME", &iso.eps_home)
        .env("EPSILON_SOCK", &iso.sock)
        .env("GEMINI_API_KEY", "test-reload-err-key")
        .current_dir(&iso.user_home)
        .args(["setup", "--non-interactive", "--skip-verify"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .expect("setup timed out")
        .expect("run setup");
    server.await.expect("mock server done");

    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("epsilon setup complete"),
        "stdout={stdout}"
    );
    assert!(stderr.contains("daemon.reload_config"), "stderr={stderr}");
    assert!(
        stderr.contains("simulated reload failure"),
        "stderr={stderr}"
    );
}

#[test]
fn init_scaffolds_and_registers_idempotently_and_supports_no_register_and_setup_init() {
    let iso = IsolatedHome::new();
    let repo1 = iso.path().join("alpha-repo");
    let repo2 = iso.path().join("beta-repo");
    let repo3 = iso.path().join("gamma-repo");
    init_git_repo(&repo1);
    init_git_repo(&repo2);
    init_git_repo(&repo3);

    // 1. `epsilon init` in repo1 writes epsilon.toml AND registers the repo automatically.
    let init1 = iso.run(&["init"], &[], Some(&repo1));
    assert!(
        init1.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&init1.stdout),
        String::from_utf8_lossy(&init1.stderr)
    );
    let init1_out = String::from_utf8_lossy(&init1.stdout);
    assert!(repo1.join("epsilon.toml").is_file());
    assert!(init1_out.contains("registered"), "out={init1_out}");
    assert!(
        !init1_out.contains("epsilon project add"),
        "already-registered init must not tell user to run epsilon project add: {init1_out}"
    );

    // Confirm `epsilon project list --json` contains alpha-repo.
    let list1 = iso.run(&["project", "list", "--json"], &[], Some(&repo1));
    assert!(list1.status.success());
    let list1_json: Value = serde_json::from_slice(&list1.stdout).expect("parse project list");
    let projects = list1_json["projects"].as_array().expect("projects array");
    assert!(
        projects.iter().any(|p| p["slug"] == "alpha-repo"),
        "alpha-repo should be registered: {list1_json}"
    );

    // 2. Re-running `epsilon init --force` in repo1 is idempotent (`already registered`).
    let init1_force = iso.run(&["init", "--force"], &[], Some(&repo1));
    assert!(init1_force.status.success());
    let init1_force_out = String::from_utf8_lossy(&init1_force.stdout);
    assert!(
        init1_force_out.contains("already registered"),
        "expected idempotent 'already registered', got: {init1_force_out}"
    );

    // 3. `epsilon init --no-register` in repo2 writes epsilon.toml WITHOUT registering.
    let init2 = iso.run(&["init", "--no-register"], &[], Some(&repo2));
    assert!(init2.status.success());
    assert!(repo2.join("epsilon.toml").is_file());
    let list2 = iso.run(&["project", "list", "--json"], &[], Some(&repo2));
    let list2_json: Value = serde_json::from_slice(&list2.stdout).expect("parse project list");
    let projects2 = list2_json["projects"].as_array().expect("projects array");
    assert!(
        !projects2.iter().any(|p| p["slug"] == "beta-repo"),
        "beta-repo must NOT be registered with --no-register: {list2_json}"
    );

    // 4. `epsilon setup --init` in repo3 scaffolds epsilon.toml + registers repo + saves auth!
    let setup_init = iso.run(
        &[
            "setup",
            "--init",
            "--non-interactive",
            "--skip-verify",
            "--json",
        ],
        &[("GEMINI_API_KEY", "test-setup-init-key")],
        Some(&repo3),
    );
    assert!(
        setup_init.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&setup_init.stdout),
        String::from_utf8_lossy(&setup_init.stderr)
    );
    assert!(repo3.join("epsilon.toml").is_file());
    let parsed: Value =
        serde_json::from_slice(&setup_init.stdout).expect("parse setup --init json");
    assert_eq!(parsed["ok"], Value::Bool(true));
    assert_eq!(parsed["init_status"], json!("created"));
    assert_eq!(parsed["project"], json!("gamma-repo"));
    assert_eq!(parsed["project_status"], json!("registered"));
}

#[test]
fn daemon_status_when_stopped_never_mentions_no_autostart() {
    let iso = IsolatedHome::new();
    let out = iso.run(&["daemon", "status"], &[], Some(iso.user_home.as_path()));
    assert_eq!(out.status.code(), Some(1));
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("no-autostart"),
        "stopped daemon status must NOT mention --no-autostart: {combined}"
    );
    assert!(
        combined.contains("local daemon is not running"),
        "combined={combined}"
    );
    assert!(combined.contains("epsilon setup"), "combined={combined}");
    assert!(combined.contains("epsilon daemon"), "combined={combined}");
}

#[tokio::test]
async fn service_handoff_stops_real_detached_daemon_and_refuses_pid_mismatch() {
    let iso = IsolatedHome::new();

    // Start a real detached daemon via `epsilon setup`.
    let out = iso.run(
        &["setup", "--non-interactive", "--skip-verify", "--json"],
        &[("GEMINI_API_KEY", "test-handoff-key")],
        Some(iso.user_home.as_path()),
    );
    assert!(out.status.success(), "setup failed: {out:?}");

    let client = RpcClient::connect_unix(&iso.sock)
        .await
        .expect("connect detached daemon");
    let info = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    let live_pid = info["pid"].as_u64().expect("live pid") as u32;
    drop(client);

    // 1. Dry-run (both helper AND full `epsilon daemon install --dry-run`) never signals the live
    //    detached daemon.
    let dry = handoff_detached_daemon(&iso.eps_home, &iso.sock, None, None, true)
        .await
        .expect("dry run");
    assert_eq!(dry, HandoffOutcome::SkippedDryRun);
    let cli_dry = iso
        .run_async(&["daemon", "install", "--dry-run", "--json"], &[], None)
        .await;
    assert!(
        cli_dry.status.success(),
        "daemon install --dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_dry.stdout),
        String::from_utf8_lossy(&cli_dry.stderr)
    );
    let cli_dry_json: Value = serde_json::from_slice(&cli_dry.stdout).expect("parse dry-run json");
    assert_eq!(cli_dry_json["dry_run"], Value::Bool(true));
    assert!(
        RpcClient::connect_unix(&iso.sock).await.is_ok(),
        "dry run must leave detached daemon running"
    );

    // 2. When OS service MainPID matches live_pid -> AlreadyManagedByService (no signal).
    let managed = handoff_detached_daemon(&iso.eps_home, &iso.sock, Some(live_pid), None, false)
        .await
        .expect("managed check");
    assert_eq!(
        managed,
        HandoffOutcome::AlreadyManagedByService { pid: live_pid }
    );
    assert!(
        RpcClient::connect_unix(&iso.sock).await.is_ok(),
        "managed service check must leave daemon running"
    );

    // 3. Spoofed socket reporting live_pid from a different process (this test process) -> kernel
    //    peer PID mismatch fails closed WITHOUT signaling!
    let mismatch_sock = iso.eps_home.join("mismatch.sock");
    let mismatch_listener = UnixListener::bind(&mismatch_sock).expect("bind mismatch sock");
    let spoofed_pid = live_pid;
    let mismatch_srv = tokio::spawn(async move {
        let (stream, _) = mismatch_listener.accept().await.expect("accept");
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        if let Ok(Some(line)) = lines.next_line().await {
            let req: RpcRequest = serde_json::from_str(&line).expect("parse req");
            let resp = RpcResponse::ok(req.id, json!({ "pid": spoofed_pid }));
            let mut frame = serde_json::to_vec(&ServerFrame::response(resp)).unwrap();
            frame.push(b'\n');
            writer.write_all(&frame).await.unwrap();
        }
    });
    let mismatch_err = handoff_detached_daemon(&iso.eps_home, &mismatch_sock, None, None, false)
        .await
        .expect_err("must refuse kernel peer PID mismatch");
    mismatch_srv.await.expect("mismatch srv done");
    assert!(
        mismatch_err.to_string().contains("kernel peer PID"),
        "expected kernel peer PID mismatch error, got: {mismatch_err}"
    );
    assert!(
        RpcClient::connect_unix(&iso.sock).await.is_ok(),
        "peer PID mismatch refusal must leave real daemon untouched"
    );

    // 4. Real detached handoff (where kernel peer PID == daemon.info PID == flock daemon.pid PID
    //    and peer UID == geteuid()) stops the detached daemon cleanly and releases daemon.pid.
    let stopped = handoff_detached_daemon(&iso.eps_home, &iso.sock, None, None, false)
        .await
        .expect("stop detached daemon");
    assert_eq!(stopped, HandoffOutcome::StoppedDetached { pid: live_pid });
    assert!(
        RpcClient::connect_unix(&iso.sock).await.is_err(),
        "detached daemon socket must no longer be listening after handoff"
    );
}
