//! Hermetic end-to-end CLI tests for `epsilon daemon stop --drain` and `epsilon daemon upgrade`
//! (`[D63]`, `[D8]`, `[D59]`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use epsilon_core::{BashRunRequest, ProcessRunner};
use epsilon_daemon::{
    DaemonConfig, DaemonServer, OsProcessRunner, RpcClient, SystemClock, SystemRng,
};
use epsilon_proto::SessionId;
use serde_json::{Value, json};
use tempfile::TempDir;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

const HERMETIC_STRIP_ENV_VARS: &[&str] = &[
    "EPSILON_SOCK",
    "EPSILON_HOME",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_SSH_BIN",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
];

fn hermetic_cmd(empty_gcloud_dir: &Path) -> StdCommand {
    let mut cmd = StdCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("CLOUDSDK_CONFIG", empty_gcloud_dir);
    cmd
}

/// Best-effort cleanup guard so no detached test daemon process can outlive the test even on panic.
struct DaemonCleanupGuard {
    home_dir: PathBuf,
    sock_path: PathBuf,
    empty_gcloud_dir: PathBuf,
}

impl Drop for DaemonCleanupGuard {
    fn drop(&mut self) {
        let _ = hermetic_cmd(&self.empty_gcloud_dir)
            .args([
                "--home",
                &self.home_dir.to_string_lossy(),
                "--sock",
                &self.sock_path.to_string_lossy(),
                "daemon",
                "stop",
            ])
            .output();
    }
}

async fn run_cmd(mut cmd: StdCommand) -> std::process::Output {
    tokio::task::spawn_blocking(move || cmd.output().expect("execute epsilon CLI"))
        .await
        .expect("join CLI command")
}

#[tokio::test]
async fn daemon_upgrade_and_stop_drain_e2e() {
    let home = TempDir::new().expect("home tempdir");
    let gcloud = TempDir::new().expect("gcloud tempdir");
    let sock_path = home.path().join("daemon.sock");
    let lock_path = home.path().join("daemon.lock");

    let _cleanup = DaemonCleanupGuard {
        home_dir: home.path().to_path_buf(),
        sock_path: sock_path.clone(),
        empty_gcloud_dir: gcloud.path().to_path_buf(),
    };

    // 1. `--ssh` must be rejected cleanly for `daemon upgrade` (local-only).
    let mut ssh_cmd = hermetic_cmd(gcloud.path());
    ssh_cmd.args(["--ssh", "mock-vm", "daemon", "upgrade"]);
    let ssh_out = run_cmd(ssh_cmd).await;
    assert!(
        !ssh_out.status.success(),
        "`epsilon --ssh ... daemon upgrade` must fail closed"
    );
    let ssh_stderr = String::from_utf8_lossy(&ssh_out.stderr);
    assert!(
        ssh_stderr.contains("--ssh") && ssh_stderr.contains("local-only"),
        "expected explicit local-only error for --ssh daemon upgrade, got: {ssh_stderr}"
    );

    // 2. Starting via `daemon upgrade` when NO daemon is currently running starts cleanly with `--model`.
    let mut start_upgrade = hermetic_cmd(gcloud.path());
    start_upgrade.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        epsilon_bin(),
        "--model",
        "gpt-5.4",
        "--json",
    ]);
    let start_out = run_cmd(start_upgrade).await;
    assert!(
        start_out.status.success(),
        "cold `daemon upgrade` failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr),
    );
    let start_json: Value =
        serde_json::from_slice(&start_out.stdout).expect("parse cold upgrade JSON");
    assert_eq!(start_json["old_pid"], Value::Null);
    let pid1 = start_json["new_pid"].as_u64().expect("pid1");
    assert!(pid1 > 1);
    assert_eq!(start_json["drained"], json!(true));
    assert_eq!(start_json["default_model"], json!("gpt-5.4"));

    // Confirm live `daemon.info` matches pid1 and gpt-5.4.
    let client1 = RpcClient::connect_unix(&sock_path)
        .await
        .expect("connect daemon #1");
    let info1 = client1
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info #1");
    assert_eq!(info1["pid"].as_u64(), Some(pid1));
    assert_eq!(info1["default_model"]["model"], json!("gpt-5.4"));
    assert_eq!(info1["draining"], json!(false));
    assert_eq!(info1["active_turns"], json!(0));
    assert_eq!(info1["running_tasks"], json!(0));
    drop(client1);

    // 3. Fail-closed on missing `--binary` WITHOUT stopping the running daemon!
    let missing_bin = home.path().join("does-not-exist-epsilon");
    let mut bad_missing = hermetic_cmd(gcloud.path());
    bad_missing.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        &missing_bin.to_string_lossy(),
    ]);
    let missing_out = run_cmd(bad_missing).await;
    assert!(
        !missing_out.status.success(),
        "upgrade with missing --binary must fail closed"
    );

    // 4. Fail-closed on non-executable `--binary` WITHOUT stopping the running daemon!
    let non_exec_bin = home.path().join("not-executable-bin");
    fs::write(&non_exec_bin, b"#!/bin/sh\necho hi\n").expect("write non-exec file");
    fs::set_permissions(&non_exec_bin, fs::Permissions::from_mode(0o644))
        .expect("chmod 0644 non-exec");
    let mut bad_non_exec = hermetic_cmd(gcloud.path());
    bad_non_exec.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        &non_exec_bin.to_string_lossy(),
    ]);
    let non_exec_out = run_cmd(bad_non_exec).await;
    assert!(
        !non_exec_out.status.success(),
        "upgrade with non-executable --binary must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&non_exec_out.stderr).contains("not executable"),
        "expected 'not executable' error, got: {}",
        String::from_utf8_lossy(&non_exec_out.stderr)
    );

    // Confirm daemon #1 was completely untouched (same PID, still healthy!).
    let client_check = RpcClient::connect_unix(&sock_path)
        .await
        .expect("daemon #1 must still be alive after rejected upgrades");
    let info_still = client_check
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info still alive");
    assert_eq!(info_still["pid"].as_u64(), Some(pid1));
    assert_eq!(info_still["draining"], json!(false));
    drop(client_check);

    // 5. In-place `daemon upgrade` WITHOUT `--model` must preserve running daemon's `default_model`!
    let mut in_place = hermetic_cmd(gcloud.path());
    in_place.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        epsilon_bin(),
        "--drain-timeout",
        "10s",
        "--json",
    ]);
    let upgrade_out = run_cmd(in_place).await;
    assert!(
        upgrade_out.status.success(),
        "in-place `daemon upgrade` failed: stdout={} stderr={}",
        String::from_utf8_lossy(&upgrade_out.stdout),
        String::from_utf8_lossy(&upgrade_out.stderr),
    );
    let upgrade_json: Value =
        serde_json::from_slice(&upgrade_out.stdout).expect("parse upgrade JSON");
    assert_eq!(upgrade_json["old_pid"].as_u64(), Some(pid1));
    let pid2 = upgrade_json["new_pid"].as_u64().expect("pid2");
    assert_ne!(pid2, pid1, "upgraded daemon must have a new PID");
    assert_eq!(upgrade_json["drained"], json!(true));
    assert_eq!(
        upgrade_json["default_model"],
        json!("gpt-5.4"),
        "upgrade without --model must preserve running daemon's default_model"
    );

    let client2 = RpcClient::connect_unix(&sock_path)
        .await
        .expect("connect upgraded daemon #2");
    let info2 = client2
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info #2");
    assert_eq!(info2["pid"].as_u64(), Some(pid2));
    assert_eq!(info2["default_model"]["model"], json!("gpt-5.4"));
    drop(client2);

    // 6. In-place `daemon upgrade` WITH explicit `--model` override changes default_model cleanly.
    let mut model_override = hermetic_cmd(gcloud.path());
    model_override.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        epsilon_bin(),
        "--model",
        "gemini-4-neon",
        "--json",
    ]);
    let override_out = run_cmd(model_override).await;
    assert!(
        override_out.status.success(),
        "override `daemon upgrade` failed: stdout={} stderr={}",
        String::from_utf8_lossy(&override_out.stdout),
        String::from_utf8_lossy(&override_out.stderr),
    );
    let override_json: Value =
        serde_json::from_slice(&override_out.stdout).expect("parse override JSON");
    let pid3 = override_json["new_pid"].as_u64().expect("pid3");
    assert_eq!(override_json["old_pid"].as_u64(), Some(pid2));
    assert_ne!(pid3, pid2);
    assert_eq!(override_json["default_model"], json!("gemini-4-neon"));

    let client3 = RpcClient::connect_unix(&sock_path)
        .await
        .expect("connect upgraded daemon #3");
    let info3 = client3
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info #3");
    assert_eq!(info3["pid"].as_u64(), Some(pid3));
    assert_eq!(info3["default_model"]["model"], json!("gemini-4-neon"));
    drop(client3);

    // 7. `epsilon daemon stop --drain` drains cleanly, stops the daemon, and cleans socket + lock.
    let mut stop_drain = hermetic_cmd(gcloud.path());
    stop_drain.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "stop",
        "--drain",
        "--drain-timeout",
        "10s",
    ]);
    let stop_out = run_cmd(stop_drain).await;
    assert!(
        stop_out.status.success(),
        "`daemon stop --drain` failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stop_out.stdout),
        String::from_utf8_lossy(&stop_out.stderr),
    );

    // Socket and lockfile must be cleaned up cleanly after stop.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !sock_path.exists(),
        "socket must be removed after stop --drain"
    );
    assert!(
        !lock_path.exists(),
        "lockfile must be removed after stop --drain"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_stop_drain_fails_closed_on_concurrent_cancel_and_timeout_without_stopping_daemon() {
    let home = TempDir::new().expect("home tempdir");
    let ws = TempDir::new().expect("workspace tempdir");
    let gcloud = TempDir::new().expect("empty gcloud tempdir");
    let sock_path = home.path().join("daemon.sock");

    let os_runner = Arc::new(OsProcessRunner::new(
        home.path().join("logs"),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    ));
    let cfg = DaemonConfig::for_home_dir(home.path()).with_os_process(Arc::clone(&os_runner));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let state = running.state();

    // Keep one background task running so `daemon.drain` waits cleanly until cancelled or timed out.
    // Use a generous duration (killed explicitly below) so parallel load stalls cannot expire the
    // hold task mid-test and let `daemon stop` signal this test process PID.
    let task = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from("sess-drain-cancel"),
            call_id: "call-hold-drain".to_owned(),
            command: "sleep 120".to_owned(),
            cwd: ws.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
        })
        .await
        .expect("spawn hold task");

    // Pre-connect RPC client before spawning the CLI so the in-process daemon accept loop is
    // confirmed active and `cancel_drain` can fire immediately once drain mode is entered.
    let client = RpcClient::connect_unix(&sock_path)
        .await
        .expect("connect to live daemon");
    let initial_info = client
        .call("daemon.info", json!({}))
        .await
        .expect("initial daemon.info");
    assert_eq!(initial_info["draining"], json!(false));
    assert_eq!(initial_info["running_tasks"], json!(1));

    // 1. Run `epsilon daemon stop --drain` and cancel the drain concurrently via another client.
    //    CLI MUST fail closed with a non-zero exit WITHOUT sending SIGTERM to the live daemon.
    //    Use `--drain-timeout 30s` (aborted immediately by `cancel_drain`, so 0ms extra runtime)
    //    and 30s wait ceilings so parallel `cargo nextest` cold debug binary launches (5-11s on
    //    macOS) cannot cause false timeouts or race against `cancel_drain`.
    let mut stop_cancel = hermetic_cmd(gcloud.path());
    stop_cancel.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "stop",
        "--drain",
        "--drain-timeout",
        "30s",
    ]);
    let mut cli_task = tokio::spawn(run_cmd(stop_cancel));

    let mut poll_tick = tokio::time::interval(Duration::from_millis(10));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::time::timeout(Duration::from_secs(30), async {
        while !state.is_draining() {
            tokio::select! {
                biased;
                res = &mut cli_task => {
                    let out = res.expect("join CLI");
                    panic!(
                        "CLI `daemon stop --drain` exited before entering drain mode: status={} stdout={} stderr={}",
                        out.status,
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr),
                    );
                }
                _ = poll_tick.tick() => {}
            }
        }
    })
    .await
    .expect("timed out after 30s waiting for CLI daemon stop --drain to enter drain mode");

    let cancel_resp = client
        .call("daemon.drain", json!({ "cancel_drain": true }))
        .await
        .expect("cancel_drain RPC");
    assert_eq!(cancel_resp["cancelled"], json!(true));
    assert_eq!(cancel_resp["draining"], json!(false));

    let cancel_out = tokio::time::timeout(Duration::from_secs(30), cli_task)
        .await
        .expect("CLI exited after cancel")
        .expect("join CLI");
    assert!(
        !cancel_out.status.success(),
        "daemon stop --drain must fail closed on concurrent cancel: stdout={} stderr={}",
        String::from_utf8_lossy(&cancel_out.stdout),
        String::from_utf8_lossy(&cancel_out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&cancel_out.stderr).contains("cancelled"),
        "expected cancelled error on stderr, got: {}",
        String::from_utf8_lossy(&cancel_out.stderr)
    );

    // Live daemon must still be healthy and not draining!
    let info_after_cancel = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon still alive after cancelled drain");
    assert_eq!(info_after_cancel["draining"], json!(false));
    assert_eq!(info_after_cancel["running_tasks"], json!(1));

    // 2. Run `epsilon daemon stop --drain --drain-timeout 60ms` without `--force`:
    //    CLI MUST cancel drain and fail closed WITHOUT stopping the live daemon.
    let mut stop_timeout = hermetic_cmd(gcloud.path());
    stop_timeout.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "stop",
        "--drain",
        "--drain-timeout",
        "60ms",
    ]);
    let timeout_out = run_cmd(stop_timeout).await;
    assert!(
        !timeout_out.status.success(),
        "daemon stop --drain must fail closed on timeout without --force: stdout={} stderr={}",
        String::from_utf8_lossy(&timeout_out.stdout),
        String::from_utf8_lossy(&timeout_out.stderr),
    );
    let info_after_timeout = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon still alive after drain timeout");
    assert_eq!(info_after_timeout["draining"], json!(false));
    assert_eq!(info_after_timeout["running_tasks"], json!(1));

    drop(client);
    os_runner.kill_task(&task.id).await.expect("kill hold task");
    running.shutdown().await.expect("clean shutdown");
}
