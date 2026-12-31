//! Disposable `$EPSILON_HOME` end-to-end tests for Slice 1 (P0):
//! - Fail-closed provider-readiness validation (`epsilon swarm create`, `epsilon swarm spawn`,
//!   `epsilon swarm model`) with clean human CLI errors (zero raw `-32010: invalid state transition:`)
//! - Unconfigured auth surfacing in `epsilon status`
//! - Single deduplicated auth error in `epsilon run` mentioning `epsilon setup`
//! - Cross-swarm `epsilon swarm model --swarm <other>` with `EPSILON_AGENT=cos/epsilon`
#![cfg(unix)]

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest};
use epsilon_daemon::{DaemonConfig, DaemonServer};

struct StubModelClient;

#[async_trait]
impl ModelClient for StubModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Err(CoreError::Model("stub".to_owned()))
    }
}
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command as TokioCommand;

const DAEMON_READINESS_TIMEOUT: Duration = Duration::from_secs(20);

const AMBIENT_VARS: &[&str] = &[
    "EPSILON_HOME",
    "EPSILON_SOCK",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
    "EPSILON_MODEL",
    "EPSILON_DIRENV",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
];

fn clean_epsilon_cmd(fake_home: &Path, eps_home: &Path, empty_gcloud: &Path) -> TokioCommand {
    let mut cmd = TokioCommand::new(env!("CARGO_BIN_EXE_epsilon"));
    for var in AMBIENT_VARS {
        cmd.env_remove(var);
    }
    cmd.env("HOME", fake_home)
        .env("EPSILON_HOME", eps_home)
        .env("CLOUDSDK_CONFIG", empty_gcloud);
    cmd
}

#[tokio::test]
async fn unconfigured_home_fails_closed_on_swarm_create_surfaces_status_and_dedups_run_error() {
    let root = tempfile::tempdir_in("/tmp").expect("tempdir root");
    let fake_home = root.path().join("user-home");
    let eps_home = root.path().join("eps-home");
    let ws = root.path().join("ws");
    let empty_gcloud = root.path().join("empty-gcloud");
    std::fs::create_dir_all(&fake_home).expect("mkdir fake_home");
    std::fs::create_dir_all(&eps_home).expect("mkdir eps_home");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&empty_gcloud).expect("mkdir empty_gcloud");
    let sock = eps_home.join("daemon.sock");

    // Boot a real unconfigured daemon with zero provider credentials.
    let mut daemon_cmd = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud);
    daemon_cmd
        .arg("daemon")
        .arg("--home")
        .arg(&eps_home)
        .arg("--socket")
        .arg(&sock)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut daemon_child = daemon_cmd.spawn().expect("spawn unconfigured daemon");
    let stdout = daemon_child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("daemon readiness timeout")
        .expect("read readiness line");
    assert!(
        ready_line.contains("epsilon daemon listening on"),
        "unexpected readiness line: {ready_line:?}"
    );

    // 1. `epsilon swarm create "t" --model gpt-6.3-astra` fails closed with clean error text.
    let sw_out = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .args(["agent", "create", "t", "--model", "gpt-6.3-astra", "--repo"])
        .arg(&ws)
        .output()
        .await
        .expect("run swarm create");
    assert!(
        !sw_out.status.success(),
        "swarm create on unconfigured OpenAI must exit non-zero"
    );
    let sw_stderr = String::from_utf8_lossy(&sw_out.stderr);
    assert!(
        sw_stderr.contains("OPENAI_API_KEY")
            && sw_stderr.contains("epsilon setup")
            && sw_stderr.contains("gpt-6.3-astra"),
        "expected actionable OpenAI error, got stderr={sw_stderr:?}"
    );
    assert!(
        !sw_stderr.contains("-32010")
            && !sw_stderr.contains("invalid state transition:")
            && !sw_stderr.contains("RPC server returned error"),
        "raw JSON-RPC plumbing must be stripped from CLI error, got stderr={sw_stderr:?}"
    );

    // Confirm zero swarms persisted.
    let list_out = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .args(["agent", "list", "--include-archived", "--json"])
        .output()
        .await
        .expect("run swarm list");
    assert!(list_out.status.success(), "swarm list must succeed");
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("parse swarm list");
    assert_eq!(
        list_json["swarms"].as_array().expect("swarms array").len(),
        0,
        "failed swarm create must persist zero swarms"
    );

    // 2. `epsilon status` clearly flags unconfigured auth + `epsilon setup`.
    let status_out = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .arg("status")
        .output()
        .await
        .expect("run epsilon status");
    assert!(
        status_out.status.success(),
        "epsilon status failed: stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("NOT CONFIGURED")
            && status_stdout.contains("epsilon setup")
            && status_stdout.contains("gemini: missing")
            && status_stdout.contains("openai: missing"),
        "expected prominent unconfigured auth status, got stdout={status_stdout:?}"
    );

    // 3. `epsilon run "hello"` exits non-zero with a SINGLE deduplicated auth error mentioning
    //    `epsilon setup` (no duplicate `turn error:` + `error:` lines, no raw RPC plumbing).
    let run_out = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .args(["run", "--cwd"])
        .arg(&ws)
        .arg("hello")
        .output()
        .await
        .expect("run epsilon run");
    assert!(
        !run_out.status.success(),
        "epsilon run on unconfigured daemon must exit non-zero"
    );
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    let non_empty_lines: Vec<&str> = run_stderr
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        non_empty_lines.len(),
        1,
        "expected single deduplicated error line on stderr, got {non_empty_lines:?}"
    );
    assert!(
        run_stderr.contains("epsilon setup")
            && !run_stderr.contains("turn error:")
            && !run_stderr.contains("RPC server returned error"),
        "unexpected run stderr={run_stderr:?}"
    );

    let _ = daemon_child.kill().await;
    let _ = daemon_child.wait().await;
}

#[tokio::test]
async fn cross_swarm_model_command_resolves_cos_requester_to_coordinator_e2e() {
    let root = tempfile::tempdir_in("/tmp").expect("tempdir root");
    let fake_home = root.path().join("user-home");
    let eps_home = root.path().join("eps-home");
    let ws = root.path().join("ws");
    let empty_gcloud = root.path().join("empty-gcloud");
    std::fs::create_dir_all(&fake_home).expect("mkdir fake_home");
    std::fs::create_dir_all(&eps_home).expect("mkdir eps_home");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&empty_gcloud).expect("mkdir empty_gcloud");

    let cfg =
        DaemonConfig::for_home_dir(&eps_home).with_model(std::sync::Arc::new(StubModelClient));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = running.socket_path().to_path_buf();

    // Create target swarm `sw-target`.
    let create_out = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .args([
            "agent",
            "create",
            "Target Swarm",
            "--id",
            "sw-target",
            "--repo",
        ])
        .arg(&ws)
        .output()
        .await
        .expect("create swarm");
    assert!(
        create_out.status.success(),
        "swarm create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );

    // 1. CoS env with `EPSILON_AGENT=cos/epsilon` and NO `EPSILON_SWARM` updates target swarm!
    let mod1 = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .env("EPSILON_AGENT", "cos/epsilon")
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .args([
            "agent",
            "model",
            "--swarm",
            "sw-target",
            "coordinator",
            "gpt-5-mini",
        ])
        .output()
        .await
        .expect("cross-swarm model (no EPSILON_SWARM)");
    assert!(
        mod1.status.success(),
        "cross-swarm model without EPSILON_SWARM failed: stderr={}",
        String::from_utf8_lossy(&mod1.stderr)
    );
    assert!(String::from_utf8_lossy(&mod1.stdout).contains("gpt-5-mini"));

    // 2. Different `EPSILON_SWARM=sw-origin` + `EPSILON_AGENT=cos/epsilon` ALSO resolves to
    //    `coordinator` cleanly without `-32004 swarm member 'cos/epsilon' not found`!
    let mod2 = clean_epsilon_cmd(&fake_home, &eps_home, &empty_gcloud)
        .env("EPSILON_SWARM", "sw-origin")
        .env("EPSILON_AGENT", "cos/epsilon")
        .args(["--local", "--no-autostart", "--home"])
        .arg(&eps_home)
        .arg("--sock")
        .arg(&sock)
        .args([
            "agent",
            "model",
            "--swarm",
            "sw-target",
            "coordinator",
            "gpt-5",
        ])
        .output()
        .await
        .expect("cross-swarm model (different EPSILON_SWARM)");
    assert!(
        mod2.status.success(),
        "cross-swarm model with different EPSILON_SWARM failed: stderr={}",
        String::from_utf8_lossy(&mod2.stderr)
    );
    assert!(String::from_utf8_lossy(&mod2.stdout).contains("gpt-5"));

    running.shutdown().await.expect("shutdown daemon");
}
