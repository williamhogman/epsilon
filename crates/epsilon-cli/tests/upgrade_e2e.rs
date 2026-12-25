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
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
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
    cmd.env("EPSILON_IROH_RELAY", "local");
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
            direnv_mode: None,
            stdin_open: None,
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

    let info = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    let active_drain_id = info["drain_id"].as_u64().expect("active drain_id");
    let cancel_resp = client
        .call(
            "daemon.drain",
            json!({ "cancel_drain": true, "drain_id": active_drain_id }),
        )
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

#[tokio::test]
async fn daemon_upgrade_synchronous_self_call_fails_closed_without_touching_daemon() {
    let home = TempDir::new().expect("home tempdir");
    let other_home = TempDir::new().expect("other home tempdir");
    let gcloud = TempDir::new().expect("gcloud tempdir");
    let sock_path = home.path().join("daemon.sock");
    let other_sock_path = other_home.path().join("other-daemon.sock");

    let _cleanup = DaemonCleanupGuard {
        home_dir: home.path().to_path_buf(),
        sock_path: sock_path.clone(),
        empty_gcloud_dir: gcloud.path().to_path_buf(),
    };

    // Start daemon #1 cleanly.
    let mut start_cmd = hermetic_cmd(gcloud.path());
    start_cmd.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        epsilon_bin(),
        "--json",
    ]);
    let start_out = run_cmd(start_cmd).await;
    assert!(
        start_out.status.success(),
        "cold daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr),
    );
    let start_json: Value = serde_json::from_slice(&start_out.stdout).expect("parse start JSON");
    let pid1 = start_json["new_pid"].as_u64().expect("pid1");

    // 1. Synchronous `epsilon daemon upgrade` with EPSILON_SESSION + matching EPSILON_SOCK
    //    MUST fail closed immediately with the actionable `--detached` message.
    let mut self_sync = hermetic_cmd(gcloud.path());
    self_sync
        .env("EPSILON_SESSION", "sess-self")
        .env("EPSILON_SOCK", &sock_path)
        .args([
            "--home",
            &home.path().to_string_lossy(),
            "--sock",
            &sock_path.to_string_lossy(),
            "daemon",
            "upgrade",
            "--binary",
            epsilon_bin(),
        ]);
    let self_out = run_cmd(self_sync).await;
    assert!(
        !self_out.status.success(),
        "synchronous self-upgrade must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&self_out.stdout),
        String::from_utf8_lossy(&self_out.stderr),
    );
    let stderr = String::from_utf8_lossy(&self_out.stderr);
    assert!(
        stderr.contains(
            "refusing synchronous 'epsilon daemon upgrade' from inside an active daemon-hosted session (would deadlock daemon.drain); re-run with '--detached' and immediately end your turn without further tool calls"
        ),
        "expected actionable --detached error, got: {stderr}"
    );

    // Daemon #1 must be completely untouched (same PID, not draining).
    let client1 = RpcClient::connect_unix(&sock_path)
        .await
        .expect("daemon #1 must remain alive");
    let info1 = client1
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info #1");
    assert_eq!(info1["pid"].as_u64(), Some(pid1));
    assert_eq!(info1["draining"], json!(false));
    drop(client1);

    // 2. Synchronous `epsilon daemon upgrade` targeting a DIFFERENT daemon socket than
    //    `EPSILON_SOCK` MUST still succeed cleanly.
    let mut other_target_sync = hermetic_cmd(gcloud.path());
    other_target_sync
        .env("EPSILON_SESSION", "sess-self")
        .env("EPSILON_SOCK", &other_sock_path)
        .args([
            "--home",
            &home.path().to_string_lossy(),
            "--sock",
            &sock_path.to_string_lossy(),
            "daemon",
            "upgrade",
            "--binary",
            epsilon_bin(),
            "--json",
        ]);
    let other_out = run_cmd(other_target_sync).await;
    assert!(
        other_out.status.success(),
        "synchronous upgrade targeting a different daemon must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&other_out.stdout),
        String::from_utf8_lossy(&other_out.stderr),
    );
    let other_json: Value = serde_json::from_slice(&other_out.stdout).expect("parse upgrade JSON");
    let pid2 = other_json["new_pid"].as_u64().expect("pid2");
    assert_eq!(other_json["old_pid"].as_u64(), Some(pid1));
    assert_ne!(pid2, pid1);
}

#[tokio::test]
async fn daemon_upgrade_detached_preflight_fails_closed_without_spawning_worker() {
    let home = TempDir::new().expect("home tempdir");
    let gcloud = TempDir::new().expect("gcloud tempdir");
    let sock_path = home.path().join("daemon.sock");
    let upgrade_log = home.path().join("logs").join("upgrade.log");

    let _cleanup = DaemonCleanupGuard {
        home_dir: home.path().to_path_buf(),
        sock_path: sock_path.clone(),
        empty_gcloud_dir: gcloud.path().to_path_buf(),
    };

    // Start daemon #1 cleanly.
    let mut start_cmd = hermetic_cmd(gcloud.path());
    start_cmd.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--binary",
        epsilon_bin(),
        "--json",
    ]);
    let start_out = run_cmd(start_cmd).await;
    assert!(start_out.status.success(), "cold daemon start failed");
    let start_json: Value = serde_json::from_slice(&start_out.stdout).expect("parse start JSON");
    let pid1 = start_json["new_pid"].as_u64().expect("pid1");

    // 1. Missing --binary fails closed immediately.
    let missing_bin = home.path().join("nonexistent-epsilon");
    let mut cmd_missing = hermetic_cmd(gcloud.path());
    cmd_missing.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--detached",
        "--binary",
        &missing_bin.to_string_lossy(),
    ]);
    let out_missing = run_cmd(cmd_missing).await;
    assert!(!out_missing.status.success());
    assert!(
        String::from_utf8_lossy(&out_missing.stderr).contains("does not exist"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out_missing.stderr)
    );

    // 2. Non-executable regular file fails closed immediately.
    let non_exec = home.path().join("non-exec-bin");
    fs::write(&non_exec, b"#!/bin/sh\nexit 0\n").expect("write non-exec");
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let mut cmd_non_exec = hermetic_cmd(gcloud.path());
    cmd_non_exec.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--detached",
        "--binary",
        &non_exec.to_string_lossy(),
    ]);
    let out_non_exec = run_cmd(cmd_non_exec).await;
    assert!(!out_non_exec.status.success());
    assert!(
        String::from_utf8_lossy(&out_non_exec.stderr).contains("not executable"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out_non_exec.stderr)
    );

    // 3. Directory passed as --binary fails closed immediately.
    let dir_bin = home.path().join("dir-not-a-file");
    fs::create_dir(&dir_bin).expect("mkdir");
    let mut cmd_dir = hermetic_cmd(gcloud.path());
    cmd_dir.args([
        "--home",
        &home.path().to_string_lossy(),
        "--sock",
        &sock_path.to_string_lossy(),
        "daemon",
        "upgrade",
        "--detached",
        "--binary",
        &dir_bin.to_string_lossy(),
    ]);
    let out_dir = run_cmd(cmd_dir).await;
    assert!(!out_dir.status.success());
    assert!(
        String::from_utf8_lossy(&out_dir.stderr).contains("not a regular file"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out_dir.stderr)
    );

    // 4. --ssh rejected fail-closed even with --detached.
    let mut cmd_ssh = hermetic_cmd(gcloud.path());
    cmd_ssh.args(["--ssh", "mock-vm", "daemon", "upgrade", "--detached"]);
    let out_ssh = run_cmd(cmd_ssh).await;
    assert!(!out_ssh.status.success());
    let ssh_stderr = String::from_utf8_lossy(&out_ssh.stderr);
    assert!(ssh_stderr.contains("--ssh") && ssh_stderr.contains("local-only"));

    // Confirm no worker spawned (upgrade.log absent) and daemon #1 completely untouched.
    assert!(
        !upgrade_log.exists(),
        "failed pre-flight checks must not create upgrade.log or spawn a worker"
    );
    let client = RpcClient::connect_unix(&sock_path)
        .await
        .expect("daemon #1 still alive");
    let info = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info["pid"].as_u64(), Some(pid1));
    assert_eq!(info["draining"], json!(false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_upgrade_detached_setsid_survives_caller_pgroup_kill_and_revives_session() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let home = TempDir::new().expect("home tempdir");
    let ws = TempDir::new().expect("workspace tempdir");
    let gcloud = TempDir::new().expect("gcloud tempdir");
    let sock_path = home.path().join("daemon.sock");
    let logs_dir = home.path().join("logs");
    let upgrade_log = logs_dir.join("upgrade.log");

    let _cleanup = DaemonCleanupGuard {
        home_dir: home.path().to_path_buf(),
        sock_path: sock_path.clone(),
        empty_gcloud_dir: gcloud.path().to_path_buf(),
    };

    // 1. Start daemon #1 with an explicit model to verify model preservation across detached upgrade.
    let mut start_cmd = hermetic_cmd(gcloud.path());
    start_cmd.args([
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
    let start_out = run_cmd(start_cmd).await;
    assert!(
        start_out.status.success(),
        "cold daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr),
    );
    let start_json: Value = serde_json::from_slice(&start_out.stdout).expect("parse start JSON");
    let pid1 = start_json["new_pid"].as_u64().expect("pid1");

    // Create a session on daemon #1 to receive the post-upgrade wake-up prompt.
    let client1 = RpcClient::connect_unix(&sock_path)
        .await
        .expect("connect daemon #1");
    let created = client1
        .call(
            "session.create",
            json!({
                "workspace_path": ws.path().to_string_lossy(),
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    drop(client1);

    // 2. Spawn `epsilon daemon upgrade --detached` inside a dedicated caller process group using
    //    command substitution (`OUT="$(...)"`) which BLOCKS until stdout reaches EOF (proving zero
    //    inherited pipe FDs in the detached worker), then IMMEDIATELY SIGTERM+SIGKILL the entire
    //    caller process group right after `--detached` returns 0!
    let mut wrapper = StdCommand::new("/bin/sh");
    for var in HERMETIC_STRIP_ENV_VARS {
        wrapper.env_remove(var);
    }
    wrapper
        .env("EPSILON_IROH_RELAY", "local")
        .env("CLOUDSDK_CONFIG", gcloud.path())
        .env("EPSILON_SESSION", &sid)
        .env("EPSILON_SOCK", &sock_path)
        .arg("-c")
        .arg(
            r#"OUT="$("$0" --home "$1" --sock "$2" daemon upgrade --detached --binary "$0" --drain-timeout 10s --revive-session "$3" --revive-message "verify-ok" --json)" || exit $?; printf '%s\n---DETACHED_EXITED---\n' "$OUT"; sleep 60"#,
        )
        .arg(epsilon_bin())
        .arg(home.path())
        .arg(&sock_path)
        .arg(&sid)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: `libc::setpgid(0, 0)` is async-signal-safe and puts the wrapper in its own PGID
    // so we can signal `-caller_pgid` without affecting the test runner process group.
    unsafe {
        wrapper.pre_exec(|| {
            if libc::setpgid(0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = wrapper.spawn().expect("spawn caller process-group wrapper");
    let caller_pgid = child.id() as libc::pid_t;
    let stdout = child.stdout.take().expect("wrapper stdout");

    let json_text = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            let reader = BufReader::new(stdout);
            let mut buf = String::new();
            for line in reader.lines() {
                let line = line.expect("read wrapper line");
                if line == "---DETACHED_EXITED---" {
                    break;
                }
                buf.push_str(&line);
                buf.push('\n');
            }
            buf
        }),
    )
    .await
    .expect(
        "detached upgrade command substitution must reach stdout EOF promptly (no leaked pipe FDs)",
    )
    .expect("join stdout reader");

    // Immediately terminate + kill the entire caller process group!
    // SAFETY: `caller_pgid` is the dedicated PGID of our spawned wrapper child.
    unsafe {
        libc::kill(-caller_pgid, libc::SIGTERM);
        libc::kill(-caller_pgid, libc::SIGKILL);
    }
    let _ = tokio::task::spawn_blocking(move || child.wait()).await;

    let scheduled: Value = serde_json::from_str(&json_text)
        .unwrap_or_else(|err| panic!("failed to parse detached JSON ({err}): {json_text}"));
    assert_eq!(scheduled["scheduled"], json!(true));
    assert_eq!(scheduled["revive_session"], json!(sid));
    assert_eq!(scheduled["log_path"], json!(upgrade_log.to_string_lossy()));

    // 3. Poll boundedly until the detached `setsid` worker completes the upgrade (`new_pid != pid1`).
    let pid2 = tokio::time::timeout(Duration::from_secs(20), async {
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if let Ok(client) = RpcClient::connect_unix(&sock_path).await
                && let Ok(info) = client.call("daemon.info", json!({})).await
                && let Some(pid) = info["pid"].as_u64()
                && pid != pid1
            {
                assert_eq!(
                    info["default_model"]["model"],
                    json!("gpt-5.4"),
                    "detached upgrade must preserve running daemon's default_model"
                );
                return pid;
            }
            tick.tick().await;
        }
    })
    .await
    .expect("timed out waiting for detached setsid worker to restart daemon with new PID");
    assert_ne!(pid2, pid1);

    // 4. Verify `<sid>` received the post-upgrade wake-up prompt on the new daemon.
    let expected_pid_transition = format!("old_pid={pid1} -> new_pid={pid2}");
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if let Ok(client) = RpcClient::connect_unix(&sock_path).await
                && let Ok(open_resp) = client
                    .call("session.open", json!({ "session_id": sid }))
                    .await
                && let Some(entries) = open_resp["entries"].as_array()
            {
                let found = entries.iter().any(|entry| {
                    let kind = &entry["kind"];
                    kind["type"].as_str() == Some("user_message")
                        && kind["text"].as_str().is_some_and(|text| {
                            text.contains("[daemon self-upgrade complete]")
                                && text.contains(&expected_pid_transition)
                                && text.contains("verify-ok")
                                && text.contains("upgrade.log")
                        })
                });
                if found {
                    return;
                }
            }
            tick.tick().await;
        }
    })
    .await
    .expect("timed out waiting for wake-up prompt on revived session");

    // 5. Verify `<home>/logs/upgrade.log` permissions (`0700` dir, `0600` file), structured entries,
    //    and `setsid` session/PGID isolation (`worker_pgid != caller_pgid && worker_pgid == worker_sid`).
    let log_contents = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if let Ok(contents) = fs::read_to_string(&upgrade_log)
                && contents.contains("stage=complete")
            {
                return contents;
            }
            tick.tick().await;
        }
    })
    .await
    .expect("timed out waiting for stage=complete in upgrade.log");

    let logs_dir_mode = fs::metadata(&logs_dir)
        .expect("logs dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(logs_dir_mode, 0o700, "logs dir must be mode 0700");

    let log_file_mode = fs::metadata(&upgrade_log)
        .expect("upgrade.log metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(log_file_mode, 0o600, "upgrade.log must be mode 0600");

    for required in [
        "stage=start",
        "stage=preflight",
        "stage=drain_done",
        "stage=stop_old_done",
        "stage=ready",
        "stage=revive_ok",
        "stage=complete",
        &format!("old_pid={pid1}"),
        &format!("new_pid={pid2}"),
    ] {
        assert!(
            log_contents.contains(required),
            "upgrade.log missing \'{required}\':\n{log_contents}"
        );
    }

    let start_line = log_contents
        .lines()
        .find(|line| line.contains("stage=start"))
        .expect("stage=start line");
    let worker_pgid: libc::pid_t = start_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("worker_pgid="))
        .expect("worker_pgid token")
        .parse()
        .expect("parse worker_pgid");
    let worker_sid: libc::pid_t = start_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("worker_sid="))
        .expect("worker_sid token")
        .parse()
        .expect("parse worker_sid");
    assert_ne!(
        worker_pgid, caller_pgid,
        "detached worker must run in a different PGID than killed caller"
    );
    assert_ne!(
        worker_sid, caller_pgid,
        "detached worker must run in a fresh Unix session"
    );
    assert_eq!(
        worker_pgid, worker_sid,
        "detached worker PGID should match its new setsid session ID"
    );
}

#[tokio::test]
async fn daemon_upgrade_strips_inherited_epsilon_env_vars_for_explicit_and_default_home() {
    let temp = TempDir::new().expect("tempdir");
    let gcloud = TempDir::new().expect("gcloud tempdir");
    let stale_home = temp.path().join("stale-home");
    let stale_sock = stale_home.join("daemon.sock");

    let write_probe_wrapper = |script_path: &Path, capture_path: &Path| {
        let script = format!(
            "#!/bin/sh\n\
             {{\n\
               printf 'EPSILON_SESSION=%s\\n' \"${{EPSILON_SESSION-UNSET}}\"\n\
               printf 'EPSILON_AGENT=%s\\n' \"${{EPSILON_AGENT-UNSET}}\"\n\
               printf 'EPSILON_SWARM=%s\\n' \"${{EPSILON_SWARM-UNSET}}\"\n\
               printf 'EPSILON_SOCK=%s\\n' \"${{EPSILON_SOCK-UNSET}}\"\n\
               printf 'EPSILON_HOME=%s\\n' \"${{EPSILON_HOME-UNSET}}\"\n\
               printf 'ARGS=%s\\n' \"$*\"\n\
             }} > '{}'\n\
             exec '{}' \"$@\"\n",
            capture_path.display(),
            epsilon_bin(),
        );
        fs::write(script_path, script).expect("write probe wrapper");
        fs::set_permissions(script_path, fs::Permissions::from_mode(0o755))
            .expect("chmod probe wrapper");
    };

    // Case 1: `explicit_home == true` (`--home <B> --sock <B>/d.sock`) with ALL 5 stale env vars set.
    let home_b = TempDir::new().expect("home_b tempdir");
    let sock_b = home_b.path().join("d.sock");
    let _cleanup_b = DaemonCleanupGuard {
        home_dir: home_b.path().to_path_buf(),
        sock_path: sock_b.clone(),
        empty_gcloud_dir: gcloud.path().to_path_buf(),
    };
    let capture_b = temp.path().join("capture_explicit.txt");
    let wrapper_b = temp.path().join("wrapper_explicit.sh");
    write_probe_wrapper(&wrapper_b, &capture_b);

    let mut cmd_b = hermetic_cmd(gcloud.path());
    cmd_b
        .env("EPSILON_SESSION", "sess-stale-caller")
        .env("EPSILON_AGENT", "agent-stale-caller")
        .env("EPSILON_SWARM", "swarm-stale-caller")
        .env("EPSILON_SOCK", &stale_sock)
        .env("EPSILON_HOME", &stale_home)
        .args([
            "--home",
            &home_b.path().to_string_lossy(),
            "--sock",
            &sock_b.to_string_lossy(),
            "daemon",
            "upgrade",
            "--binary",
            &wrapper_b.to_string_lossy(),
            "--json",
        ]);
    let out_b = run_cmd(cmd_b).await;
    assert!(
        out_b.status.success(),
        "explicit-home upgrade failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr),
    );
    let captured_b = fs::read_to_string(&capture_b).expect("read capture_b");
    for expected in [
        "EPSILON_SESSION=UNSET",
        "EPSILON_AGENT=UNSET",
        "EPSILON_SWARM=UNSET",
        "EPSILON_SOCK=UNSET",
        "EPSILON_HOME=UNSET",
    ] {
        assert!(
            captured_b.lines().any(|l| l == expected),
            "explicit_home replacement daemon leaked env ({expected} missing):\n{captured_b}"
        );
    }
    assert!(
        captured_b.contains(&format!("--home {}", home_b.path().display()))
            && captured_b.contains(&format!("--socket {}", sock_b.display())),
        "expected explicit --home and --socket args in:\n{captured_b}"
    );

    // Case 2: `explicit_home == false` (default home under fake `HOME`, explicit `--sock <C>/d.sock`)
    // with stale session/agent/swarm/sock env vars set.
    let fake_user_home = TempDir::new().expect("fake_user_home tempdir");
    let sock_dir_c = TempDir::new().expect("sock_dir_c tempdir");
    let sock_c = sock_dir_c.path().join("d.sock");
    let _cleanup_c = DaemonCleanupGuard {
        home_dir: fake_user_home.path().join(".epsilon"),
        sock_path: sock_c.clone(),
        empty_gcloud_dir: gcloud.path().to_path_buf(),
    };
    let capture_c = temp.path().join("capture_default.txt");
    let wrapper_c = temp.path().join("wrapper_default.sh");
    write_probe_wrapper(&wrapper_c, &capture_c);

    let mut cmd_c = hermetic_cmd(gcloud.path());
    cmd_c
        .env("HOME", fake_user_home.path())
        .env("EPSILON_SESSION", "sess-stale-caller")
        .env("EPSILON_AGENT", "agent-stale-caller")
        .env("EPSILON_SWARM", "swarm-stale-caller")
        .env("EPSILON_SOCK", &stale_sock)
        .args([
            "--sock",
            &sock_c.to_string_lossy(),
            "daemon",
            "upgrade",
            "--binary",
            &wrapper_c.to_string_lossy(),
            "--json",
        ]);
    let out_c = run_cmd(cmd_c).await;
    assert!(
        out_c.status.success(),
        "default-home upgrade failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_c.stdout),
        String::from_utf8_lossy(&out_c.stderr),
    );
    let captured_c = fs::read_to_string(&capture_c).expect("read capture_c");
    for expected in [
        "EPSILON_SESSION=UNSET",
        "EPSILON_AGENT=UNSET",
        "EPSILON_SWARM=UNSET",
        "EPSILON_SOCK=UNSET",
        "EPSILON_HOME=UNSET",
    ] {
        assert!(
            captured_c.lines().any(|l| l == expected),
            "default-home replacement daemon leaked env ({expected} missing):\n{captured_c}"
        );
    }
    assert!(
        !captured_c.contains("--home ")
            && captured_c.contains(&format!("--socket {}", sock_c.display())),
        "default-home replacement daemon must omit --home and pass --socket:\n{captured_c}"
    );
}

#[tokio::test]
async fn daemon_upgrade_detached_fails_closed_on_symlink_logs_without_chmodding_target() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("tempdir");
    let gcloud = TempDir::new().expect("gcloud tempdir");

    // 1. Symlink at `<home>/logs` -> victim directory (0755).
    let victim_dir = temp.path().join("victim-dir");
    fs::create_dir(&victim_dir).expect("create victim_dir");
    fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o755))
        .expect("chmod victim_dir 0755");
    let home_dir_link = temp.path().join("home-dir-link");
    fs::create_dir(&home_dir_link).expect("create home_dir_link");
    symlink(&victim_dir, home_dir_link.join("logs")).expect("symlink logs -> victim_dir");

    let mut cmd_dir_link = hermetic_cmd(gcloud.path());
    cmd_dir_link.args([
        "--home",
        &home_dir_link.to_string_lossy(),
        "--sock",
        &home_dir_link.join("d.sock").to_string_lossy(),
        "daemon",
        "upgrade",
        "--detached",
        "--no-revive",
        "--binary",
        epsilon_bin(),
    ]);
    let out_dir_link = run_cmd(cmd_dir_link).await;
    assert!(
        !out_dir_link.status.success(),
        "detached upgrade with symlinked <home>/logs must fail closed"
    );
    assert_eq!(
        fs::metadata(&victim_dir).unwrap().permissions().mode() & 0o777,
        0o755,
        "victim_dir permissions must remain untouched"
    );
    assert!(!victim_dir.join("upgrade.log").exists());

    // 2. Symlink at `<home>/logs/upgrade.log` -> victim file (0644).
    let victim_file = temp.path().join("victim-file.txt");
    fs::write(&victim_file, b"untouched").expect("write victim_file");
    fs::set_permissions(&victim_file, fs::Permissions::from_mode(0o644))
        .expect("chmod victim_file 0644");
    let home_file_link = temp.path().join("home-file-link");
    let logs_dir = home_file_link.join("logs");
    fs::create_dir_all(&logs_dir).expect("create logs_dir");
    symlink(&victim_file, logs_dir.join("upgrade.log"))
        .expect("symlink upgrade.log -> victim_file");

    let mut cmd_file_link = hermetic_cmd(gcloud.path());
    cmd_file_link.args([
        "--home",
        &home_file_link.to_string_lossy(),
        "--sock",
        &home_file_link.join("d.sock").to_string_lossy(),
        "daemon",
        "upgrade",
        "--detached",
        "--no-revive",
        "--binary",
        epsilon_bin(),
    ]);
    let out_file_link = run_cmd(cmd_file_link).await;
    assert!(
        !out_file_link.status.success(),
        "detached upgrade with symlinked <home>/logs/upgrade.log must fail closed"
    );
    assert_eq!(
        fs::metadata(&victim_file).unwrap().permissions().mode() & 0o777,
        0o644,
        "victim_file permissions must remain untouched"
    );
    assert_eq!(fs::read(&victim_file).unwrap(), b"untouched");
}
