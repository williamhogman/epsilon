//! End-to-end integration tests for the compiled `epsilon` CLI binary and `ReconnectingTransport`
//! (ADRs 0003..0010, PR-03, PR-05, PR-08, PR-09).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crossterm::event::{Event as CrosstermEvent, KeyCode, KeyEvent, KeyModifiers};
use epsilon_cli::ssh::{
    ConnectFuture, ConnectedClient, ReconnectPolicy, ReconnectingTransport, TransportConnector,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient, serve_stream};
use epsilon_proto::{DaemonEvent, EventScope, SessionId, SessionState};
use epsilon_tui::{
    AppState, ConnectionStatus, ConnectionTarget, TransportEvent, TuiTransport, WebTranscriptItem,
    run_tui_loop,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use tokio::process::Command as TokioCommand;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

/// Readiness timeout ceiling for spawning a foreground `epsilon daemon` subprocess in E2E tests.
///
/// Freshly linked debug Mach-O binaries on macOS undergo first-execution dyld/AMFI verification
/// that can exceed 5 seconds under parallel `cargo nextest` spawn bursts even though warm daemon
/// initialization itself completes in sub-second time. Because this is only a timeout ceiling on
/// `read_line`, it adds zero delay to fast runs.
const DAEMON_READINESS_TIMEOUT: Duration = Duration::from_secs(20);

/// Inherited `EPSILON_*` environment variables stripped from every `epsilon` CLI subprocess
/// spawned by E2E tests so running inside a live `epsilon` swarm session never talks to the
/// host daemon or inherits host swarm/agent/session/model/ssh defaults.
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
];

fn strip_inherited_epsilon_std_env(cmd: &mut StdCommand) {
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
}

fn strip_inherited_epsilon_tokio_env(cmd: &mut TokioCommand) {
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Build a hermetic `std::process::Command` for the compiled `epsilon` binary with all
/// inherited `EPSILON_*` variables removed before any test-specific `.env(...)` overrides.
fn epsilon_std_cmd() -> StdCommand {
    let mut cmd = StdCommand::new(epsilon_bin());
    strip_inherited_epsilon_std_env(&mut cmd);
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd
}

/// Build a hermetic `tokio::process::Command` for the compiled `epsilon` binary with all
/// inherited `EPSILON_*` variables removed before any test-specific `.env(...)` overrides.
fn epsilon_tokio_cmd() -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    strip_inherited_epsilon_tokio_env(&mut cmd);
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd
}

/// Initialize a real git repository inside a temporary directory so `CompositeWorkspaceBackend`
/// works identically to production workspaces.
fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@epsilon.local"]);
    run(&["config", "user.name", "Epsilon Test"]);
    run(&["commit", "--allow-empty", "-q", "-m", "initial commit"]);
}

/// Deterministic failing model client so in-process tests expecting unconfigured fail-closed
/// behavior never discover host credentials (such as `~/.config/gcloud` or `GEMINI_API_KEY`).
struct UnconfiguredTestModel;

impl epsilon_core::ModelClient for UnconfiguredTestModel {
    fn stream_turn<'life0, 'async_trait>(
        &'life0 self,
        _req: epsilon_core::ModelRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = epsilon_core::CoreResult<epsilon_core::ModelEventStream>,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(epsilon_core::CoreError::Model(
                "Gemini model client is not configured (isolated test)".to_owned(),
            ))
        })
    }
}

/// Helper to isolate spawned `epsilon` daemon/autostart subprocesses from host Gemini and gcloud
/// credentials (`~/.config/gcloud`, `GEMINI_API_KEY`, etc.) so E2E tests remain hermetic (`[D8]`).
fn isolate_daemon_auth_env(cmd: &mut TokioCommand, empty_gcloud_dir: &Path) {
    cmd.env_remove("GEMINI_API_KEY")
        .env_remove("GOOGLE_API_KEY")
        .env_remove("GOOGLE_CLOUD_PROJECT")
        .env_remove("GOOGLE_CLOUD_LOCATION")
        .env_remove("GOOGLE_OAUTH_ACCESS_TOKEN")
        .env_remove("GOOGLE_APPLICATION_CREDENTIALS")
        .env_remove("OPENAI_API_KEY")
        .env_remove("OPENAI_BASE_URL")
        .env("CLOUDSDK_CONFIG", empty_gcloud_dir);
}

/// Helper to terminate a detached daemon spawned in a tempdir during tests so no stray process
/// survives test completion.
fn stop_pidfile_daemon(home_dir: &Path) {
    let pid_path = home_dir.join("daemon.pid");
    if let Ok(raw) = fs::read_to_string(&pid_path)
        && let Ok(pid) = raw.trim().parse::<i32>()
    {
        // SAFETY: sending SIGTERM to the isolated test daemon PID read from our own TempDir.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        for _ in 0..40 {
            if !home_dir.join("daemon.sock").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

#[tokio::test]
async fn daemon_autostart_and_attach_stdio_rpc_roundtrip() {
    let home = tempfile::tempdir().expect("tempdir home");
    let workspace = tempfile::tempdir().expect("tempdir workspace");
    let empty_gcloud = tempfile::tempdir().expect("tempdir empty gcloud");
    let sock = home.path().join("daemon.sock");

    // 1. Spawn `epsilon attach --stdio --autostart` with NO daemon running yet.
    let mut attach1_cmd = epsilon_tokio_cmd();
    attach1_cmd
        .arg("--home")
        .arg(home.path())
        .arg("--sock")
        .arg(&sock)
        .arg("attach")
        .arg("--stdio")
        .arg("--autostart")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    isolate_daemon_auth_env(&mut attach1_cmd, empty_gcloud.path());
    let mut attach1 = attach1_cmd
        .spawn()
        .expect("spawn attach --stdio --autostart");

    let client1 = RpcClient::connect_io(
        attach1.stdout.take().expect("stdout"),
        attach1.stdin.take().expect("stdin"),
    );

    let ping = client1
        .call("daemon.ping", json!({}))
        .await
        .expect("daemon.ping over stdio");
    assert_eq!(ping["ok"], json!(true));

    let created = client1
        .call(
            "session.create",
            json!({
                "workspace_path": workspace.path().to_string_lossy(),
                "title": "stdio-e2e",
            }),
        )
        .await
        .expect("session.create over stdio");
    let session_id = created["session_id"]
        .as_str()
        .expect("session_id string")
        .to_owned();

    let listed = client1
        .call("session.list", json!({}))
        .await
        .expect("session.list over stdio");
    let sessions = listed["sessions"].as_array().expect("sessions array");
    assert!(
        sessions
            .iter()
            .any(|s| s["session_id"].as_str() == Some(session_id.as_str())),
        "created session should appear in session.list"
    );

    // Verify double-fork reparenting: the detached daemon must NOT be a direct child of `attach1`
    // (or the test process) so zero `<defunct>` zombies accumulate in long-lived callers.
    let attach1_pid = attach1.id().expect("attach1 pid");
    let daemon_pid_raw =
        fs::read_to_string(home.path().join("daemon.pid")).expect("read daemon.pid");
    let daemon_pid: u32 = daemon_pid_raw.trim().parse().expect("parse daemon pid");
    let ps_out = tokio::task::spawn_blocking(move || {
        StdCommand::new("ps")
            .args(["-o", "ppid=", "-p", &daemon_pid.to_string()])
            .output()
            .expect("run ps")
    })
    .await
    .expect("join ps");
    assert!(ps_out.status.success(), "ps failed");
    let daemon_ppid: u32 = String::from_utf8_lossy(&ps_out.stdout)
        .trim()
        .parse()
        .expect("parse daemon ppid");
    assert_ne!(
        daemon_ppid, attach1_pid,
        "detached daemon must be double-forked away from attach1 (pid={attach1_pid}, ppid={daemon_ppid})"
    );
    assert_ne!(
        daemon_ppid,
        std::process::id(),
        "detached daemon must not remain a child of the test process"
    );

    // Close first attach client cleanly.
    drop(client1);
    let status1 = tokio::time::timeout(Duration::from_secs(5), attach1.wait())
        .await
        .expect("attach1 should exit cleanly")
        .expect("wait attach1");
    assert!(status1.success(), "attach1 exit status: {status1}");

    // 2. Verify detached daemon SURVIVED first attach exiting by attaching WITHOUT --autostart!
    let mut attach2 = epsilon_tokio_cmd()
        .arg("--home")
        .arg(home.path())
        .arg("--sock")
        .arg(&sock)
        .arg("attach")
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn second attach --stdio without --autostart");

    let client2 = RpcClient::connect_io(
        attach2.stdout.take().expect("stdout2"),
        attach2.stdin.take().expect("stdin2"),
    );
    let ping2 = client2
        .call("daemon.ping", json!({}))
        .await
        .expect("second attach should reach surviving detached daemon");
    assert_eq!(ping2["ok"], json!(true));

    drop(client2);
    let _ = tokio::time::timeout(Duration::from_secs(5), attach2.wait()).await;

    // Cleanly shut down the detached test daemon.
    stop_pidfile_daemon(home.path());
}

#[tokio::test]
async fn attach_stdio_exits_cleanly_on_daemon_eof_with_open_stdin() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let home = tempfile::tempdir().expect("tempdir home");
    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let mut attach = epsilon_tokio_cmd()
        .arg("--home")
        .arg(home.path())
        .arg("--sock")
        .arg(&sock)
        .arg("attach")
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn attach --stdio");

    let mut stdin = attach.stdin.take().expect("stdin pipe");
    let stdout = attach.stdout.take().expect("stdout pipe");
    let mut stdout_reader = BufReader::new(stdout);

    // Confirm the stdio bridge is live by running a daemon.ping roundtrip while keeping stdin open.
    stdin
        .write_all(b"{\"id\":1,\"method\":\"daemon.ping\",\"params\":{}}\n")
        .await
        .expect("write ping");
    stdin.flush().await.expect("flush ping");

    let mut resp_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        stdout_reader.read_line(&mut resp_line),
    )
    .await
    .expect("ping response timeout")
    .expect("read ping response");
    let resp_val: Value = serde_json::from_str(resp_line.trim()).expect("parse ping response");
    assert_eq!(resp_val["result"]["ok"], json!(true));

    // Shut down the daemon WITHOUT closing `stdin`: `attach --stdio` MUST cancel its non-blocking
    // Unix AsyncFd stdin reader and exit cleanly within 2 seconds (no Tokio shutdown deadlock).
    running.shutdown().await.expect("shutdown daemon");

    let status = tokio::time::timeout(Duration::from_secs(2), attach.wait())
        .await
        .expect("epsilon attach --stdio hung on daemon EOF while stdin remained open")
        .expect("wait attach");
    assert!(
        status.success(),
        "attach --stdio should exit 0 on daemon EOF: {status}"
    );

    // Explicitly keep `stdin` alive until after `attach.wait()` completed.
    drop(stdin);
}

#[tokio::test]
async fn mock_ssh_e2e_swarm_board_schedule_mcp_and_host_injection_rejected() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let workspace = tempfile::tempdir().expect("workspace");
    init_git_repo(workspace.path());
    let mock_dir = tempfile::tempdir().expect("mock ssh dir");
    let marker_file = mock_dir.path().join("ssh_invoked.marker");
    let mock_ssh_path = mock_dir.path().join("mock-ssh");

    // Write mock SSH script asserting `-T -- <host> epsilon attach --stdio --autostart`
    // and exec'ing the compiled `epsilon` binary against `daemon_home`.
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         touch '{}'\n\
         if [ \"$1\" != \"-T\" ] || [ \"$2\" != \"--\" ]; then\n\
           echo \"bad ssh flags: $*\" >&2\n\
           exit 99\n\
         fi\n\
         shift 3\n\
         if [ \"$1\" != \"epsilon\" ] || [ \"$2\" != \"attach\" ] || [ \"$3\" != \"--stdio\" ]; then\n\
           echo \"bad remote command: $*\" >&2\n\
           exit 98\n\
         fi\n\
         exec '{}' --home '{}' attach --stdio\n",
        marker_file.display(),
        epsilon_bin(),
        daemon_home.path().display(),
    );
    fs::write(&mock_ssh_path, script).expect("write mock ssh");
    fs::set_permissions(&mock_ssh_path, fs::Permissions::from_mode(0o755)).expect("chmod mock ssh");

    // 1. PR-08 Host-flag injection and disallowed `--ssh` combinations MUST fail closed BEFORE
    // starting the daemon or invoking `mock-ssh` (run in `spawn_blocking` to keep Tokio clean).
    let preflight_ssh = mock_ssh_path.clone();
    let preflight_marker = marker_file.clone();
    tokio::task::spawn_blocking(move || {
        for bad_host in ["-oProxyCommand=id", "user@-host", "@host", "user@", "a@b@c"] {
            let injected = epsilon_std_cmd()
                .env("EPSILON_SSH_BIN", &preflight_ssh)
                .args(["--ssh", bad_host, "swarm", "list"])
                .output()
                .expect("run injected --ssh");
            assert!(
                !injected.status.success(),
                "invalid host '{bad_host}' must exit non-zero"
            );
            assert!(
                !preflight_marker.exists(),
                "mock ssh binary must NEVER be executed for invalid host '{bad_host}'"
            );
            let stderr = String::from_utf8_lossy(&injected.stderr);
            assert!(
                stderr.contains("option injection") || stderr.contains("invalid SSH host"),
                "expected fail-closed host error for '{bad_host}', got: {stderr}"
            );
        }

        let injected_tui = epsilon_std_cmd()
            .env("EPSILON_SSH_BIN", &preflight_ssh)
            .args(["ssh", "--version"])
            .output()
            .expect("run injected epsilon ssh");
        assert!(!injected_tui.status.success());
        assert!(!preflight_marker.exists());

        // Local-only subcommands and `--ssh swarm create` without `--repo` MUST fail closed.
        for bad_args in [
            vec!["--ssh", "mock-vm", "daemon"],
            vec!["--ssh", "mock-vm", "attach", "--stdio"],
            vec!["--ssh", "mock-vm", "ssh", "other-vm"],
            vec![
                "--ssh", "mock-vm", "patch", "--file", "x.txt", "--old", "a", "--new", "b",
            ],
            vec!["--ssh", "mock-vm", "swarm", "create", "Missing Repo"],
        ] {
            let out = epsilon_std_cmd()
                .env("EPSILON_SSH_BIN", &preflight_ssh)
                .args(&bad_args)
                .output()
                .expect("run disallowed --ssh command");
            assert!(
                !out.status.success(),
                "expected {bad_args:?} to fail closed with non-zero exit"
            );
            assert!(
                !preflight_marker.exists(),
                "mock ssh binary must NEVER be executed for {bad_args:?}"
            );
        }
    })
    .await
    .expect("join preflight ssh rejections");

    // Start an isolated real in-process DaemonServer for live SSH RPC tests.
    let cfg =
        DaemonConfig::for_home_dir(daemon_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    // Helper to execute `epsilon --ssh mock-vm ...` in a blocking thread so the tokio runtime
    // driving `running` DaemonServer stays completely responsive.
    let run_ssh_cli = |args: Vec<String>| {
        let ssh_bin = mock_ssh_path.clone();
        tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .env("EPSILON_SSH_BIN", ssh_bin)
                .arg("--ssh")
                .arg("mock-vm")
                .args(args)
                .output()
                .expect("run epsilon --ssh")
        })
    };

    // 2. `swarm create` over mock SSH
    let create_out = run_ssh_cli(vec![
        "swarm".into(),
        "create".into(),
        "Remote Swarm".into(),
        "--id".into(),
        "sw-remote".into(),
        "--repo".into(),
        workspace.path().to_string_lossy().into_owned(),
        "--json".into(),
    ])
    .await
    .expect("join create");
    assert!(
        create_out.status.success(),
        "swarm create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json: Value = serde_json::from_slice(&create_out.stdout).expect("parse create json");
    assert_eq!(create_json["roster"]["swarm_id"], json!("sw-remote"));
    let coord_sid = create_json["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coordinator session_id")
        .to_owned();

    // 3. `swarm add` + `swarm status` over mock SSH
    let add_out = run_ssh_cli(vec![
        "swarm".into(),
        "add".into(),
        "worker-a".into(),
        "--swarm".into(),
        "sw-remote".into(),
        "--workspace".into(),
        "inherit".into(),
        "--brief".into(),
        "inspect build".into(),
        "--no-start".into(),
        "--json".into(),
    ])
    .await
    .expect("join add");
    assert!(
        add_out.status.success(),
        "swarm add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    let status_out = run_ssh_cli(vec![
        "swarm".into(),
        "status".into(),
        "--swarm".into(),
        "sw-remote".into(),
        "--json".into(),
    ])
    .await
    .expect("join status");
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status json");
    assert!(status_json["roster"]["members"]["worker-a"].is_object());

    // 4. `board post` + `board tail` over mock SSH
    let post_out = run_ssh_cli(vec![
        "board".into(),
        "post".into(),
        "--swarm".into(),
        "sw-remote".into(),
        "--from".into(),
        "coordinator".into(),
        "--to".into(),
        "@worker-a".into(),
        "--json".into(),
        "hello over ssh".into(),
    ])
    .await
    .expect("join board post");
    assert!(
        post_out.status.success(),
        "board post failed: {}",
        String::from_utf8_lossy(&post_out.stderr)
    );

    let tail_out = run_ssh_cli(vec![
        "board".into(),
        "tail".into(),
        "--swarm".into(),
        "sw-remote".into(),
        "--since".into(),
        "0".into(),
        "--json".into(),
    ])
    .await
    .expect("join board tail");
    assert!(tail_out.status.success());
    let tail_json: Value = serde_json::from_slice(&tail_out.stdout).expect("tail json");
    let messages = tail_json["messages"].as_array().expect("messages array");
    assert!(
        !messages.is_empty() && messages.len() <= 3,
        "expected coordinator post (plus at most 1 P0.4 worker fault alert and 1 @user coordinator fault Alert Card), got {messages:?}"
    );
    assert_eq!(messages[0]["body"], json!("hello over ssh"));
    assert_eq!(messages[0]["from"], json!("coordinator"));
    if let Some(alert) = messages.get(1) {
        assert!(
            alert["body"]
                .as_str()
                .unwrap_or("")
                .contains("[daemon fault alert]"),
            "unexpected extra board message: {alert}"
        );
    }
    if let Some(coord_card) = messages.get(2) {
        assert!(
            coord_card["body"]
                .as_str()
                .unwrap_or("")
                .contains("[card:alert] Coordinator faulted in swarm 'sw-remote'")
                && coord_card["mentions"] == json!(["user"]),
            "unexpected third board entry: {coord_card}"
        );
    }

    // 5. `schedule once` + `schedule list` + `schedule cancel` over mock SSH
    let sched_out = run_ssh_cli(vec![
        "schedule".into(),
        "once".into(),
        "30s".into(),
        "--session".into(),
        coord_sid.clone(),
        "--prompt".into(),
        "check remote progress".into(),
        "--json".into(),
    ])
    .await
    .expect("join schedule once");
    assert!(
        sched_out.status.success(),
        "schedule once failed: {}",
        String::from_utf8_lossy(&sched_out.stderr)
    );
    let sched_json: Value = serde_json::from_slice(&sched_out.stdout).expect("sched json");
    let sched_id = sched_json["schedule"]["id"]
        .as_str()
        .expect("schedule id")
        .to_owned();

    let sched_list = run_ssh_cli(vec!["schedule".into(), "list".into(), "--json".into()])
        .await
        .expect("join schedule list");
    assert!(sched_list.status.success());
    let list_json: Value = serde_json::from_slice(&sched_list.stdout).expect("list json");
    assert!(
        list_json["schedules"]
            .as_array()
            .expect("schedules")
            .iter()
            .any(|s| s["id"].as_str() == Some(sched_id.as_str()))
    );

    let sched_cancel = run_ssh_cli(vec![
        "schedule".into(),
        "cancel".into(),
        sched_id.clone(),
        "--json".into(),
    ])
    .await
    .expect("join schedule cancel");
    assert!(sched_cancel.status.success());

    // 6. `mcp servers` over mock SSH MUST omit local cwd as `workspace_path` when `--cwd` is not
    // provided (even if local cwd contains a malformed `.epsilon/mcp.json`).
    let local_poison_cwd = tempfile::tempdir().expect("local poison cwd");
    fs::create_dir_all(local_poison_cwd.path().join(".epsilon")).expect("mkdir .epsilon");
    fs::write(
        local_poison_cwd.path().join(".epsilon/mcp.json"),
        "{not valid json",
    )
    .expect("write poisoned local mcp.json");

    let mcp_out = tokio::task::spawn_blocking({
        let ssh_bin = mock_ssh_path.clone();
        let poison_dir = local_poison_cwd.path().to_path_buf();
        move || {
            epsilon_std_cmd()
                .current_dir(&poison_dir)
                .env("EPSILON_SSH_BIN", ssh_bin)
                .args(["--ssh", "mock-vm", "mcp", "servers", "--json"])
                .output()
                .expect("run mcp servers over ssh")
        }
    })
    .await
    .expect("join mcp servers");
    assert!(
        mcp_out.status.success(),
        "mcp servers over --ssh must ignore local cwd .epsilon/mcp.json: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_json: Value = serde_json::from_slice(&mcp_out.stdout).expect("mcp json");
    assert!(mcp_json["servers"].is_array());

    // 7. `epsilon --ssh mock-vm run` without `--session`:
    //    - without `--cwd`, uses remote `daemon.info.home_dir` (NEVER local cwd);
    //    - with relative `--cwd`, forwards the relative path verbatim (NEVER joined to local cwd).
    let run_remote_default_cwd = tokio::task::spawn_blocking({
        let ssh_bin = mock_ssh_path.clone();
        let poison_dir = local_poison_cwd.path().to_path_buf();
        move || {
            epsilon_std_cmd()
                .current_dir(&poison_dir)
                .env("EPSILON_SSH_BIN", ssh_bin)
                .env_remove("GEMINI_API_KEY")
                .env_remove("GOOGLE_API_KEY")
                .env_remove("OPENAI_API_KEY")
                .env_remove("OPENAI_BASE_URL")
                .args(["--ssh", "mock-vm", "run", "hello default remote cwd"])
                .output()
                .expect("run remote default cwd")
        }
    })
    .await
    .expect("join run remote default cwd");
    assert!(
        !run_remote_default_cwd.status.success(),
        "epsilon run should fail closed when model is unconfigured"
    );

    let run_remote_rel_cwd = tokio::task::spawn_blocking({
        let ssh_bin = mock_ssh_path.clone();
        let poison_dir = local_poison_cwd.path().to_path_buf();
        move || {
            epsilon_std_cmd()
                .current_dir(&poison_dir)
                .env("EPSILON_SSH_BIN", ssh_bin)
                .env_remove("GEMINI_API_KEY")
                .env_remove("GOOGLE_API_KEY")
                .env_remove("OPENAI_API_KEY")
                .env_remove("OPENAI_BASE_URL")
                .args([
                    "--ssh",
                    "mock-vm",
                    "run",
                    "hello rel remote cwd",
                    "--cwd",
                    "remote/rel/workspace",
                ])
                .output()
                .expect("run remote rel cwd")
        }
    })
    .await
    .expect("join run remote rel cwd");
    assert!(!run_remote_rel_cwd.status.success());

    let inspect_rpc = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect inspect rpc");
    let listed_sessions = inspect_rpc
        .call("session.list", json!({}))
        .await
        .expect("session.list");
    let session_workspaces: Vec<String> = listed_sessions["sessions"]
        .as_array()
        .expect("sessions array")
        .iter()
        .filter_map(|s| s["workspace_path"].as_str().map(ToOwned::to_owned))
        .collect();
    let expected_remote_home = daemon_home.path().to_string_lossy().into_owned();
    assert!(
        session_workspaces.contains(&expected_remote_home),
        "remote `run` without --cwd must use remote daemon.info home_dir ({expected_remote_home}), got {session_workspaces:?}"
    );
    assert!(
        session_workspaces.contains(&"/remote/rel/workspace".to_owned()),
        "remote `run --cwd <rel>` must not join local cwd (daemon normalizes relative remote path to /remote/rel/workspace), got {session_workspaces:?}"
    );
    let poison_dir_str = local_poison_cwd.path().to_string_lossy().into_owned();
    assert!(
        !session_workspaces
            .iter()
            .any(|ws| ws.contains(&poison_dir_str)),
        "remote `run` must NEVER send local cwd ({poison_dir_str}), got {session_workspaces:?}"
    );
    drop(inspect_rpc);

    // 8. `epsilon run` targeting an existing session fails closed when model is unconfigured.
    let run_fail = tokio::task::spawn_blocking({
        let ssh_bin = mock_ssh_path.clone();
        let sid = coord_sid.clone();
        move || {
            epsilon_std_cmd()
                .env("EPSILON_SSH_BIN", ssh_bin)
                .env_remove("GEMINI_API_KEY")
                .env_remove("GOOGLE_API_KEY")
                .env_remove("OPENAI_API_KEY")
                .env_remove("OPENAI_BASE_URL")
                .args([
                    "--ssh",
                    "mock-vm",
                    "run",
                    "hello",
                    "--session",
                    &sid,
                    "--mode",
                    "normal",
                ])
                .output()
                .expect("run epsilon run")
        }
    })
    .await
    .expect("join run fail");
    assert!(
        !run_fail.status.success(),
        "epsilon run should fail closed when model is unconfigured"
    );

    running.shutdown().await.expect("shutdown daemon");
}

/// Deterministic test connector backed by real `DaemonServer` state over a cuttable duplex
/// relay allowing tests to abruptly sever the active pipe (simulating an SSH crash) and verify
/// automatic reconnect + `after_seq` event replay (`PR-05`).
struct DroppableDaemonConnector {
    host: String,
    state: Arc<epsilon_daemon::DaemonState>,
    connect_count: Arc<AtomicUsize>,
    active_relays: Arc<AsyncMutex<Vec<JoinHandle<()>>>>,
}

impl DroppableDaemonConnector {
    fn new(host: &str, state: Arc<epsilon_daemon::DaemonState>) -> Self {
        Self {
            host: host.to_owned(),
            state,
            connect_count: Arc::new(AtomicUsize::new(0)),
            active_relays: Arc::new(AsyncMutex::new(Vec::new())),
        }
    }

    async fn simulate_ssh_drop(&self) {
        let handles = std::mem::take(&mut *self.active_relays.lock().await);
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
    }

    fn connect_count(&self) -> usize {
        self.connect_count.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct SharedConnector(Arc<DroppableDaemonConnector>);

impl TransportConnector for SharedConnector {
    fn target(&self) -> ConnectionTarget {
        ConnectionTarget::Ssh(self.0.host.clone())
    }

    fn connect(&self) -> ConnectFuture<'_> {
        let inner = Arc::clone(&self.0);
        Box::pin(async move {
            inner.connect_count.fetch_add(1, Ordering::SeqCst);
            let (client_end, relay_client_end) = tokio::io::duplex(64 * 1024);
            let (relay_server_end, server_end) = tokio::io::duplex(64 * 1024);

            let (server_read, server_write) = tokio::io::split(server_end);
            let state = Arc::clone(&inner.state);
            let server_task = tokio::spawn(async move {
                let _ = serve_stream(state, server_read, server_write).await;
            });

            // Relay task owns both ends of the simulated SSH pipe: aborting it drops
            // `relay_client_end` and `relay_server_end`, immediately delivering EOF to `RpcClient`
            // just like an unexpected `ssh` subprocess exit.
            let relay_task = tokio::spawn(async move {
                let (mut a, mut b) = (relay_client_end, relay_server_end);
                let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
            });

            let mut guard = inner.active_relays.lock().await;
            guard.push(relay_task);
            guard.push(server_task);
            drop(guard);

            let (client_read, client_write) = tokio::io::split(client_end);
            let client = RpcClient::connect_io(client_read, client_write);
            Ok(ConnectedClient::new(client))
        })
    }
}

/// Thin spy wrapper recording every `ConnectionStatus` transition seen by `run_tui_loop`.
struct StatusSpyTransport<T> {
    inner: T,
    statuses: Arc<std::sync::Mutex<Vec<ConnectionStatus>>>,
}

impl<T: TuiTransport> TuiTransport for StatusSpyTransport<T> {
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> epsilon_tui::BoxFuture<'_, Result<Value, epsilon_tui::TransportError>> {
        self.inner.call(method, params)
    }

    fn next_event(&mut self) -> epsilon_tui::BoxFuture<'_, Option<TransportEvent>> {
        Box::pin(async move {
            let ev = self.inner.next_event().await?;
            if let TransportEvent::Status(ref st) = ev {
                self.statuses
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(st.clone());
            }
            Some(ev)
        })
    }

    fn status(&self) -> ConnectionStatus {
        self.inner.status()
    }
}

#[tokio::test]
async fn reconnecting_transport_drop_reconnect_and_after_seq_replay_pr05() {
    let home = tempfile::tempdir().expect("tempdir home");
    let workspace = tempfile::tempdir().expect("tempdir ws");

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let daemon_state = running.state();

    let connector = Arc::new(DroppableDaemonConnector::new(
        "drop-vm",
        Arc::clone(&daemon_state),
    ));
    let policy = ReconnectPolicy {
        initial_backoff: Duration::from_millis(25),
        max_backoff: Duration::from_millis(50),
        max_attempts: None,
    };

    let (mut transport, _bridge) =
        ReconnectingTransport::connect(SharedConnector(Arc::clone(&connector)), policy)
            .await
            .expect("initial connect");
    assert_eq!(connector.connect_count(), 1);

    // Create and open a session via the transport, then subscribe from seq 0.
    let created = transport
        .call(
            "session.create",
            json!({ "workspace_path": workspace.path().to_string_lossy() }),
        )
        .await
        .expect("session.create");
    let session_id = SessionId::from(created["session_id"].as_str().expect("session_id"));
    let open_val = transport
        .call("session.open", json!({ "session_id": session_id }))
        .await
        .expect("session.open");
    let snap: epsilon_tui::SessionSnapshot =
        serde_json::from_value(open_val).expect("adapted SessionSnapshot");

    let mut initial_state = AppState::new(ConnectionTarget::Ssh("drop-vm".to_owned()));
    initial_state.apply_session_snapshot(snap);

    let scope = EventScope::Session(session_id.clone());
    transport
        .call(
            "events.subscribe",
            json!({ "scope": scope, "after_seq": 0 }),
        )
        .await
        .expect("initial subscribe");

    // 1. Publish live event #1 before disconnect and verify arrival.
    daemon_state.events().publish(
        EventScope::Session(session_id.clone()),
        DaemonEvent::TurnTextDelta {
            session_id: session_id.clone(),
            delta: "before-drop ".to_owned(),
        },
    );

    let first_ev = tokio::time::timeout(Duration::from_secs(2), transport.next_event())
        .await
        .expect("receive first event")
        .expect("transport open");
    match first_ev {
        TransportEvent::Frame(epsilon_proto::ServerFrame::Event(env)) => {
            assert!(initial_state.apply_event(*env));
        }
        other => panic!("expected first event frame, got {other:?}"),
    }

    // Now drive the real `epsilon_tui::run_tui_loop` with `TestBackend` while dropping SSH!
    let recorded_statuses = Arc::new(std::sync::Mutex::new(Vec::<ConnectionStatus>::new()));
    let spy_transport = StatusSpyTransport {
        inner: transport,
        statuses: Arc::clone(&recorded_statuses),
    };
    let (input_tx, input_rx) = mpsc::unbounded_channel::<CrosstermEvent>();
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).expect("test terminal");

    let loop_handle = tokio::spawn(async move {
        run_tui_loop(&mut terminal, spy_transport, initial_state, input_rx)
            .await
            .expect("run_tui_loop")
    });

    // 2. Simulate abrupt SSH drop and publish missed event #2 while disconnected!
    connector.simulate_ssh_drop().await;
    daemon_state.events().publish(
        EventScope::Session(session_id.clone()),
        DaemonEvent::TurnTextDelta {
            session_id: session_id.clone(),
            delta: "during-drop ".to_owned(),
        },
    );
    daemon_state.events().publish(
        EventScope::Session(session_id.clone()),
        DaemonEvent::SessionStateChanged {
            session_id: session_id.clone(),
            state: SessionState::Streaming,
        },
    );

    // 3. Wait until ReconnectingTransport establishes connection #2 automatically.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while connector.connect_count() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "ReconnectingTransport did not reconnect within timeout"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Give `run_tui_loop` a brief moment to complete automatic `resubscribe_after_reconnect`,
    // then publish live event #3 after reconnect.
    tokio::time::sleep(Duration::from_millis(80)).await;
    daemon_state.events().publish(
        EventScope::Session(session_id.clone()),
        DaemonEvent::TurnTextDelta {
            session_id: session_id.clone(),
            delta: "after-reconnect".to_owned(),
        },
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Quit the TUI cleanly via Ctrl-Q and inspect the final `AppState`.
    input_tx
        .send(CrosstermEvent::Key(KeyEvent::new(
            KeyCode::Char('q'),
            KeyModifiers::CONTROL,
        )))
        .expect("send Ctrl-Q");

    let final_state = tokio::time::timeout(Duration::from_secs(3), loop_handle)
        .await
        .expect("loop exit timeout")
        .expect("loop join");

    assert_eq!(
        final_state.connection_status,
        ConnectionStatus::connected(ConnectionTarget::Ssh("drop-vm".to_owned()))
    );
    let transitions = recorded_statuses
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert!(
        transitions.iter().any(|s| matches!(
            s,
            ConnectionStatus::Reconnecting {
                target: ConnectionTarget::Ssh(host),
                attempt: 1,
                ..
            } if host == "drop-vm"
        )),
        "expected ConnectionStatus::Reconnecting transition, got {transitions:?}"
    );
    assert!(
        matches!(
            transitions.last(),
            Some(ConnectionStatus::Connected {
                target: ConnectionTarget::Ssh(host)
            }) if host == "drop-vm"
        ),
        "expected final transition to Connected, got {transitions:?}"
    );
    let combined_text: String = final_state
        .transcript()
        .iter()
        .filter_map(|item| match item {
            WebTranscriptItem::AssistantTurn(turn) => Some(turn.text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        combined_text, "before-drop during-drop after-reconnect",
        "PR-05: reconnect must replay missed events in order with zero gaps or duplicates"
    );

    running.shutdown().await.expect("shutdown daemon");
}

#[test]
fn epsilon_patch_cli_exact_multiline_ambiguous_missing_and_atomic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("code.rs");
    let original =
        "fn greet() {\n    println!(\"hello\");\n}\n\nfn other() {\n    println!(\"hello\");\n}\n";
    fs::write(&file, original).expect("write original");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).expect("set mode 0640");

    // 1. Ambiguous match without --replace-all -> fails closed, file untouched.
    let amb = epsilon_std_cmd()
        .args([
            "patch",
            "--file",
            file.to_str().unwrap(),
            "--old",
            "println!(\"hello\");",
            "--new",
            "println!(\"world\");",
        ])
        .output()
        .expect("run ambiguous patch");
    assert!(!amb.status.success(), "ambiguous patch must fail closed");
    assert!(
        String::from_utf8_lossy(&amb.stderr).contains("ambiguous"),
        "stderr should explain ambiguity"
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // 2. Missing target text -> fails closed, file untouched.
    let missing = epsilon_std_cmd()
        .args([
            "patch",
            "--file",
            file.to_str().unwrap(),
            "--old",
            "nonexistent_symbol()",
            "--new",
            "replacement()",
        ])
        .output()
        .expect("run missing patch");
    assert!(!missing.status.success(), "missing patch must fail closed");
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // 3. Exact multi-line edit via JSON on stdin -> atomic persistence.
    let spec = json!({
        "file": file,
        "old": "fn greet() {\n    println!(\"hello\");\n}",
        "new": "fn greet() {\n    println!(\"epsilon\");\n}"
    });
    let mut child = epsilon_std_cmd()
        .args(["patch", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn patch --stdin");
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(spec.to_string().as_bytes())
        .expect("write spec");
    let out = child.wait_with_output().expect("wait patch");
    assert!(
        out.status.success(),
        "stdin patch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected_after_multiline = "fn greet() {\n    println!(\"epsilon\");\n}\n\nfn other() {\n    println!(\"hello\");\n}\n";
    assert_eq!(fs::read_to_string(&file).unwrap(), expected_after_multiline);

    // Verify original permissions preserved and zero leftover temp files in directory.
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "atomic rename must preserve file permissions");
    let entries: Vec<PathBuf> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries, vec![file.clone()], "no stray temp files allowed");

    // 4. Explicit `--replace-all` succeeds on multiple matches.
    let all = epsilon_std_cmd()
        .args([
            "patch",
            "--file",
            file.to_str().unwrap(),
            "--old",
            "println!",
            "--new",
            "eprintln!",
            "--replace-all",
        ])
        .output()
        .expect("run --replace-all");
    assert!(all.status.success());
    let updated = fs::read_to_string(&file).unwrap();
    assert_eq!(updated.matches("eprintln!").count(), 2);
}

#[test]
fn epsilon_patch_cli_preserves_symlinks_and_coalesces_aliased_paths() {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let target_dir = tempfile::tempdir().expect("target dir");
    let link_dir = tempfile::tempdir().expect("link dir");
    let real_file = target_dir.path().join("target.txt");
    let link_file = link_dir.path().join("link.txt");
    fs::write(&real_file, "alpha\nbeta\n").expect("write target");
    symlink(&real_file, &link_file).expect("create symlink");

    // 1. Editing through a symlink preserves the symlink and atomically updates the target.
    let sym_out = epsilon_std_cmd()
        .args([
            "patch",
            "--file",
            link_file.to_str().unwrap(),
            "--old",
            "alpha",
            "--new",
            "ALPHA",
        ])
        .output()
        .expect("run patch on symlink");
    assert!(
        sym_out.status.success(),
        "patch through symlink failed: {}",
        String::from_utf8_lossy(&sym_out.stderr)
    );
    assert!(
        fs::symlink_metadata(&link_file)
            .expect("symlink metadata")
            .file_type()
            .is_symlink(),
        "epsilon patch must preserve symlinks"
    );
    assert_eq!(fs::read_to_string(&real_file).unwrap(), "ALPHA\nbeta\n");

    // 2. Multi-edit batch referencing `a.txt` and `./a.txt` applies BOTH edits without losing either.
    let alias_dir = tempfile::tempdir().expect("alias dir");
    let a_file = alias_dir.path().join("a.txt");
    fs::write(&a_file, "one\ntwo\n").expect("write a.txt");

    let spec = json!([
        { "file": "a.txt", "old": "one", "new": "ONE" },
        { "file": "./a.txt", "old": "two", "new": "TWO" }
    ]);
    let mut child = epsilon_std_cmd()
        .current_dir(alias_dir.path())
        .args(["patch", "--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn patch --stdin aliased");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(spec.to_string().as_bytes())
        .expect("write aliased spec");
    let alias_out = child.wait_with_output().expect("wait aliased patch");
    assert!(
        alias_out.status.success(),
        "aliased batch patch failed: {}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    assert_eq!(fs::read_to_string(&a_file).unwrap(), "ONE\nTWO\n");
    let alias_json: Value = serde_json::from_slice(&alias_out.stdout).expect("parse alias json");
    let patched = alias_json["patched"].as_array().expect("patched array");
    assert_eq!(patched.len(), 1);
    assert_eq!(patched[0]["replacements"], json!(2));
}

#[tokio::test]
async fn env_auto_discovery_sock_swarm_agent_session_without_flags() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let workspace = tempfile::tempdir().expect("workspace");
    init_git_repo(workspace.path());

    let cfg =
        DaemonConfig::for_home_dir(daemon_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let sock_path = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    // Create a swarm via direct RPC, then verify agent CLI commands inside bash work using ONLY
    // `$EPSILON_SOCK`, `$EPSILON_SWARM`, `$EPSILON_AGENT`, and `$EPSILON_SESSION`!
    let rpc = RpcClient::connect_unix(&sock_path)
        .await
        .expect("connect rpc");
    let created = rpc
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-env",
                "title": "Env Auto-Discovery",
                "base_repo_path": workspace.path().to_string_lossy(),
            }),
        )
        .await
        .expect("swarm.create");
    let coord_sid = created["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .expect("coord session id")
        .to_owned();

    let run_agent_cmd = |args: Vec<&'static str>| {
        let sock = sock_path.clone();
        let sid = coord_sid.clone();
        tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .env("EPSILON_SOCK", &sock)
                .env("EPSILON_SWARM", "sw-env")
                .env("EPSILON_AGENT", "coordinator")
                .env("EPSILON_SESSION", &sid)
                .args(args)
                .output()
                .expect("run env-discovered epsilon command")
        })
    };

    // `epsilon swarm status` (no --swarm, no --sock)
    let status = run_agent_cmd(vec!["swarm", "status", "--json"])
        .await
        .expect("join status");
    assert!(
        status.status.success(),
        "swarm status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_val: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_val["roster"]["swarm_id"], json!("sw-env"));

    // `epsilon swarm add helper` (uses $EPSILON_SWARM and $EPSILON_AGENT)
    let add = run_agent_cmd(vec![
        "swarm",
        "add",
        "helper",
        "--no-start",
        "--brief",
        "audit module",
        "--json",
    ])
    .await
    .expect("join add");
    assert!(
        add.status.success(),
        "swarm add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_val: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(add_val["members"][0]["spawned_by"], json!("coordinator"));

    // `epsilon swarm model helper gemini-2.5-flash`
    let model = run_agent_cmd(vec![
        "swarm",
        "model",
        "helper",
        "gemini-2.5-flash",
        "--json",
    ])
    .await
    .expect("join model");
    assert!(
        model.status.success(),
        "swarm model failed: {}",
        String::from_utf8_lossy(&model.stderr)
    );

    // `epsilon board post` + `epsilon board tail` (no --swarm, no --from)
    let post = run_agent_cmd(vec![
        "board",
        "post",
        "--to",
        "@helper",
        "--json",
        "env auto-discovery works",
    ])
    .await
    .expect("join board post");
    assert!(
        post.status.success(),
        "board post failed: {}",
        String::from_utf8_lossy(&post.stderr)
    );
    let post_val: Value = serde_json::from_slice(&post.stdout).unwrap();
    assert_eq!(post_val["message"]["from"], json!("coordinator"));

    let tail = run_agent_cmd(vec!["board", "tail", "--json"])
        .await
        .expect("join board tail");
    assert!(tail.status.success());
    let tail_val: Value = serde_json::from_slice(&tail.stdout).unwrap();
    assert_eq!(
        tail_val["messages"][0]["body"],
        json!("env auto-discovery works")
    );

    // `epsilon schedule once` (uses $EPSILON_SESSION)
    let sched = run_agent_cmd(vec![
        "schedule",
        "once",
        "10s",
        "--prompt",
        "wake coordinator",
        "--json",
    ])
    .await
    .expect("join schedule once");
    assert!(
        sched.status.success(),
        "schedule once failed: {}",
        String::from_utf8_lossy(&sched.stderr)
    );
    let sched_val: Value = serde_json::from_slice(&sched.stdout).unwrap();
    assert_eq!(sched_val["schedule"]["session_id"], json!(coord_sid));

    // `epsilon task list` (uses $EPSILON_SOCK)
    let tasks = run_agent_cmd(vec!["task", "list", "--json"])
        .await
        .expect("join task list");
    assert!(tasks.status.success());

    // `epsilon swarm kill helper` (uses $EPSILON_SWARM + $EPSILON_AGENT)
    let kill = run_agent_cmd(vec!["swarm", "kill", "helper", "--json"])
        .await
        .expect("join swarm kill");
    assert!(
        kill.status.success(),
        "swarm kill failed: {}",
        String::from_utf8_lossy(&kill.stderr)
    );

    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn foreground_daemon_prints_readiness_honors_model_and_cleans_up_on_sigterm() {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let home = tempfile::tempdir().expect("tempdir home");
    let empty_gcloud = tempfile::tempdir().expect("tempdir empty gcloud");
    let custom_sock = home.path().join("custom.sock");

    let mut cmd = epsilon_tokio_cmd();
    cmd.arg("daemon")
        .arg("--home")
        .arg(home.path())
        .arg("--socket")
        .arg(&custom_sock)
        .arg("--model")
        .arg("gemini-2.5-flash")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    isolate_daemon_auth_env(&mut cmd, empty_gcloud.path());
    let mut child = cmd.spawn().expect("spawn epsilon daemon");

    let stdout = child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("daemon readiness line timeout")
        .expect("read readiness line");
    assert!(
        ready_line.contains("epsilon daemon listening on"),
        "expected readiness notice, got: {ready_line}"
    );

    let client = RpcClient::connect_unix(&custom_sock)
        .await
        .expect("connect to foreground daemon");
    let info = client
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info["default_model"]["model"], json!("gemini-2.5-flash"));
    drop(client);

    // Send SIGTERM and verify clean exit + socket cleanup.
    let pid = child.id().expect("daemon pid") as i32;
    // SAFETY: sending SIGTERM to our own isolated test child process.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("daemon shutdown timeout")
        .expect("wait daemon");
    assert!(
        status.success(),
        "daemon should exit 0 on SIGTERM: {status}"
    );
    assert!(
        !custom_sock.exists(),
        "daemon socket should be cleaned up on graceful SIGTERM shutdown"
    );
}

#[tokio::test]
async fn daemon_defaults_to_gemini_4_neon_and_honors_epsilon_model_precedence() {
    use tokio::io::{AsyncBufReadExt, BufReader};

    async fn query_daemon_default_model(
        env_model: Option<&str>,
        cli_model: Option<&str>,
    ) -> serde_json::Value {
        let home = tempfile::tempdir().expect("tempdir home");
        let empty_gcloud = tempfile::tempdir().expect("tempdir empty gcloud");
        let sock = home.path().join("daemon.sock");

        let mut cmd = epsilon_tokio_cmd();
        cmd.arg("daemon")
            .arg("--home")
            .arg(home.path())
            .arg("--socket")
            .arg(&sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        isolate_daemon_auth_env(&mut cmd, empty_gcloud.path());
        if let Some(val) = env_model {
            cmd.env("EPSILON_MODEL", val);
        }
        if let Some(val) = cli_model {
            cmd.arg("--model").arg(val);
        }

        let mut child = cmd.spawn().expect("spawn epsilon daemon");
        let stdout = child.stdout.take().expect("daemon stdout");
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
            .await
            .expect("daemon readiness line timeout")
            .expect("read readiness line");
        assert!(
            ready_line.contains("epsilon daemon listening on"),
            "expected readiness notice, got: {ready_line}"
        );

        let client = RpcClient::connect_unix(&sock)
            .await
            .expect("connect to daemon");
        let info = client
            .call("daemon.info", json!({}))
            .await
            .expect("daemon.info");
        drop(client);

        let pid = child.id().expect("daemon pid") as i32;
        // SAFETY: sending SIGTERM to our own isolated test child process.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("daemon shutdown timeout")
            .expect("wait daemon");
        assert!(
            status.success(),
            "daemon should exit 0 on SIGTERM: {status}"
        );

        info["default_model"].clone()
    }

    // 1. No env var, no --model -> gemini-4-neon with high thinking ([D37]).
    let default_model = query_daemon_default_model(None, None).await;
    assert_eq!(default_model["model"], json!("gemini-4-neon"));
    assert_eq!(default_model["thinking_level"], json!("high"));

    // 2. EPSILON_MODEL overrides the built-in default.
    let env_override = query_daemon_default_model(Some("gemini-4-carbon"), None).await;
    assert_eq!(env_override["model"], json!("gemini-4-carbon"));
    assert_eq!(env_override["thinking_level"], json!("high"));

    // 3. Explicit --model overrides EPSILON_MODEL.
    let cli_override =
        query_daemon_default_model(Some("gemini-4-carbon"), Some("gemini-4-neon")).await;
    assert_eq!(cli_override["model"], json!("gemini-4-neon"));
    assert_eq!(cli_override["thinking_level"], json!("high"));
}

/// Stop the isolated daemon before its TempDir disappears, including on assertion failure.
struct DetachedLogDaemon<'a> {
    home: &'a Path,
}

impl<'a> DetachedLogDaemon<'a> {
    async fn start(home: &'a Path) -> Self {
        let guard = Self { home };
        // Exercise real autostart in a child so its default logging is independent of the
        // test runner's RUST_LOG. Mutating the test process environment would race other tests.
        let mut cmd = epsilon_tokio_cmd();
        isolate_daemon_auth_env(&mut cmd, &home.join("empty-gcloud"));
        let started = cmd
            .env_remove("RUST_LOG")
            .env_remove("EPSILON_IROH_PORT")
            .env("EPSILON_DIRENV", "off")
            .env("HOME", home)
            .args(["--local", "--home"])
            .arg(home)
            .arg("--sock")
            .arg(home.join("daemon.sock"))
            .args(["session", "list", "--json"])
            .output()
            .await
            .expect("autostart detached daemon");
        assert!(
            started.status.success(),
            "autostart failed: {}",
            String::from_utf8_lossy(&started.stderr)
        );
        guard
    }

    fn stop_command(&self) -> StdCommand {
        let mut cmd = epsilon_std_cmd();
        cmd.args(["--local", "--no-autostart", "--home"])
            .arg(self.home)
            .arg("--sock")
            .arg(self.home.join("daemon.sock"))
            .args(["daemon", "stop"]);
        cmd
    }
}

impl Drop for DetachedLogDaemon<'_> {
    fn drop(&mut self) {
        if self.home.join("daemon.pid").exists() {
            // Use the CLI's lock and PID checks even when unwinding.
            let _ = self.stop_command().output();
        }
    }
}

#[tokio::test]
async fn detached_log_daemon_is_stopped_on_unwind() {
    let home = tempfile::tempdir().expect("tempdir unwind");
    let guard = DetachedLogDaemon::start(home.path()).await;
    let pid = home.path().join("daemon.pid");
    let sock = home.path().join("daemon.sock");
    assert!(pid.exists() && sock.exists());
    let result = std::panic::catch_unwind(move || {
        let _guard = guard;
        panic!("simulated assertion failure after autostart");
    });
    assert!(result.is_err());
    assert!(!pid.exists() && !sock.exists());
}

#[tokio::test]
async fn daemon_stop_model_configured_turn_error_and_detached_log_file_e2e() {
    use epsilon_proto::{EventScope, SessionId, SessionState};
    use tokio::io::{AsyncBufReadExt, BufReader};

    // 1. Unconfigured daemon (no API keys or Vertex env vars):
    //    - `daemon.info` reports `model_configured: false` and non-empty `model_auth_error`
    //    - async `session.prompt` (`wait: false`) emits `DaemonEvent::TurnError` + `SessionState::Idle`
    //    - `epsilon daemon stop` cleanly shuts it down via SIGTERM and cleans up socket + pid file.
    {
        let home = tempfile::tempdir().expect("tempdir home");
        let ws = tempfile::tempdir().expect("tempdir ws");
        let empty_gcloud = tempfile::tempdir().expect("tempdir empty gcloud");
        let sock = home.path().join("daemon.sock");

        let mut cmd = epsilon_tokio_cmd();
        cmd.arg("daemon")
            .arg("--home")
            .arg(home.path())
            .arg("--socket")
            .arg(&sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        isolate_daemon_auth_env(&mut cmd, empty_gcloud.path());
        let mut child = cmd.spawn().expect("spawn unconfigured daemon");

        let stdout = child.stdout.take().expect("daemon stdout");
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
            .await
            .expect("daemon readiness timeout")
            .expect("read readiness line");
        assert!(ready_line.contains("epsilon daemon listening on"));

        let client = RpcClient::connect_unix(&sock)
            .await
            .expect("connect unconfigured daemon");
        let info = client
            .call("daemon.info", json!({}))
            .await
            .expect("daemon.info");
        assert_eq!(info["model_configured"], json!(false));
        let auth_err = info["model_auth_error"]
            .as_str()
            .expect("model_auth_error string");
        assert!(
            auth_err.contains("GEMINI_API_KEY") && auth_err.contains("GOOGLE_API_KEY"),
            "unexpected model_auth_error: {auth_err}"
        );

        let created = client
            .call(
                "session.create",
                json!({ "workspace_path": ws.path().to_string_lossy() }),
            )
            .await
            .expect("session.create");
        let sid = SessionId::from(created["session_id"].as_str().unwrap());
        let (_ack, mut rx) = client
            .subscribe(EventScope::Session(sid.clone()), None)
            .await
            .expect("subscribe");

        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": "hello unconfigured", "wait": false }),
            )
            .await
            .expect("async prompt accepted");

        let mut saw_turn_error = false;
        let mut saw_idle = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !(saw_turn_error && saw_idle) {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let env = tokio::time::timeout(remaining, rx.recv())
                .await
                .expect("timed out waiting for TurnError + Idle")
                .expect("event stream closed unexpectedly");
            match env.event {
                DaemonEvent::TurnError {
                    session_id,
                    message,
                } if session_id == sid => {
                    assert!(
                        message.contains("not configured"),
                        "unexpected TurnError message: {message}"
                    );
                    saw_turn_error = true;
                }
                DaemonEvent::SessionStateChanged {
                    session_id,
                    state: SessionState::Idle,
                } if session_id == sid => {
                    saw_idle = true;
                }
                _ => {}
            }
        }
        assert!(saw_turn_error && saw_idle);
        drop(client);

        // Stop the daemon using `epsilon daemon stop --home <home>`.
        let home_path = home.path().to_path_buf();
        let stop_out = tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .arg("--home")
                .arg(&home_path)
                .args(["daemon", "stop"])
                .output()
                .expect("run epsilon daemon stop")
        })
        .await
        .expect("join daemon stop");
        assert!(
            stop_out.status.success(),
            "epsilon daemon stop failed: {}",
            String::from_utf8_lossy(&stop_out.stderr)
        );
        let stop_stdout = String::from_utf8_lossy(&stop_out.stdout);
        assert!(
            stop_stdout.contains("stopped epsilon daemon"),
            "unexpected stop output: {stop_stdout}"
        );

        let child_status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("wait stopped daemon")
            .expect("wait status");
        assert!(
            child_status.success(),
            "daemon should exit 0 on stop: {child_status}"
        );
        assert!(!sock.exists(), "socket should be removed after stop");
        assert!(
            !home.path().join("daemon.pid").exists(),
            "daemon.pid should be removed after stop"
        );

        // Idempotent second stop when not running prints a clean message and exits 0.
        let home_path2 = home.path().to_path_buf();
        let stop_again = tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .arg("--home")
                .arg(&home_path2)
                .args(["daemon", "stop"])
                .output()
                .expect("run second epsilon daemon stop")
        })
        .await
        .expect("join second daemon stop");
        assert!(stop_again.status.success());
        assert!(
            String::from_utf8_lossy(&stop_again.stdout).contains("not running"),
            "expected not-running message, got: {}",
            String::from_utf8_lossy(&stop_again.stdout)
        );
    }

    // 2. Daemon with GOOGLE_API_KEY reports `model_configured: true` and `model_auth_error: null`.
    {
        let home = tempfile::tempdir().expect("tempdir home google key");
        let empty_gcloud = tempfile::tempdir().expect("tempdir empty gcloud");
        let sock = home.path().join("daemon.sock");

        let mut cmd = epsilon_tokio_cmd();
        cmd.arg("daemon")
            .arg("--home")
            .arg(home.path())
            .arg("--socket")
            .arg(&sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        isolate_daemon_auth_env(&mut cmd, empty_gcloud.path());
        cmd.env("GOOGLE_API_KEY", "test-google-key-e2e");
        let mut child = cmd.spawn().expect("spawn daemon with GOOGLE_API_KEY");

        let stdout = child.stdout.take().expect("daemon stdout");
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
            .await
            .expect("readiness timeout")
            .expect("readiness line");
        assert!(
            ready_line.contains("epsilon daemon listening on"),
            "expected readiness notice, got: {ready_line}"
        );

        let client = RpcClient::connect_unix(&sock).await.expect("connect");
        let info = client
            .call("daemon.info", json!({}))
            .await
            .expect("daemon.info");
        assert_eq!(info["model_configured"], json!(true));
        assert!(info["model_auth_error"].is_null());
        drop(client);

        let home_path = home.path().to_path_buf();
        let stop_out = tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .arg("--home")
                .arg(&home_path)
                .args(["daemon", "stop"])
                .output()
                .expect("stop google-key daemon")
        })
        .await
        .expect("join stop");
        assert!(stop_out.status.success());
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }

    // 3. Detached autostart creates `<home>/logs` (`0700`) and redirects logs to `<home>/logs/daemon.log`.
    {
        let home = tempfile::tempdir().expect("tempdir autostart log");
        let guard = DetachedLogDaemon::start(home.path()).await;
        let client = RpcClient::connect_unix(home.path().join("daemon.sock"))
            .await
            .expect("connect to autostarted daemon");
        let info = client
            .call("daemon.info", json!({}))
            .await
            .expect("daemon.info");
        assert!(info["pid"].as_u64().is_some());
        drop(client);

        let logs_dir = home.path().join("logs");
        let log_file = logs_dir.join("daemon.log");
        assert!(log_file.exists(), "expected detached daemon.log to exist");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&logs_dir)
                .expect("logs dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "logs dir must be 0700, got {:o}", mode);
        }

        // Wait briefly for the daemon to flush its startup tracing output to daemon.log.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let log_contents = loop {
            let contents = fs::read_to_string(&log_file).unwrap_or_default();
            if (contents.contains("INFO") && contents.contains("epsilon daemon listening"))
                || tokio::time::Instant::now() >= deadline
            {
                break contents;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(
            log_contents.contains("INFO") && log_contents.contains("epsilon daemon listening"),
            "expected daemon.log to contain INFO startup tracing output, got: {log_contents:?}"
        );
        assert!(
            !log_contents.contains('\x1b'),
            "non-TTY daemon.log must not contain ANSI escape codes, got: {log_contents:?}"
        );

        // Clean up detached daemon via `epsilon daemon stop`.
        let mut stop = guard.stop_command();
        let stop_out = tokio::task::spawn_blocking(move || stop.output())
            .await
            .expect("join stop detached")
            .expect("stop detached daemon");
        assert!(
            stop_out.status.success(),
            "failed to stop detached daemon: {}",
            String::from_utf8_lossy(&stop_out.stderr)
        );
        assert!(!home.path().join("daemon.pid").exists());
        assert!(!home.path().join("daemon.sock").exists());
    }

    // 4. Stale unlocked `daemon.pid` (even containing a live PID) MUST be treated as stale
    //    without signaling any process!
    {
        let home = tempfile::tempdir().expect("tempdir stale pid");
        let stale_pid_path = home.path().join("daemon.pid");
        fs::write(&stale_pid_path, format!("{}\n", std::process::id()))
            .expect("write unlocked stale daemon.pid");

        let home_path = home.path().to_path_buf();
        let stop_out = tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .arg("--home")
                .arg(&home_path)
                .args(["daemon", "stop"])
                .output()
                .expect("run epsilon daemon stop on stale pid")
        })
        .await
        .expect("join stale stop");
        assert!(
            stop_out.status.success(),
            "stale daemon stop must exit 0: {}",
            String::from_utf8_lossy(&stop_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&stop_out.stdout);
        assert!(
            stdout.contains("stale PID file"),
            "expected stale PID message, got: {stdout}"
        );
    }
}

#[tokio::test]
async fn cli_e2e_harness_strips_inherited_epsilon_env_and_preserves_explicit_overrides() {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use tokio::io::{AsyncBufReadExt, BufReader};

    // 1. Both shared command builders must explicitly strip every inherited EPSILON_* var
    //    before any test-specific overrides, while still allowing subsequent `.env(...)` overrides.
    let std_cmd = epsilon_std_cmd();
    let std_envs: HashMap<&OsStr, Option<&OsStr>> = std_cmd.get_envs().collect();
    for var in HERMETIC_STRIP_ENV_VARS {
        assert_eq!(
            std_envs.get(OsStr::new(var)),
            Some(&None),
            "epsilon_std_cmd() must strip inherited {var}"
        );
    }

    let tokio_cmd = epsilon_tokio_cmd();
    let tokio_envs: HashMap<&OsStr, Option<&OsStr>> = tokio_cmd.as_std().get_envs().collect();
    for var in HERMETIC_STRIP_ENV_VARS {
        assert_eq!(
            tokio_envs.get(OsStr::new(var)),
            Some(&None),
            "epsilon_tokio_cmd() must strip inherited {var}"
        );
    }

    let mut overridden_cmd = epsilon_std_cmd();
    overridden_cmd.env("EPSILON_SOCK", "/tmp/explicit-override.sock");
    let overridden_envs: HashMap<&OsStr, Option<&OsStr>> = overridden_cmd.get_envs().collect();
    assert_eq!(
        overridden_envs.get(OsStr::new("EPSILON_SOCK")),
        Some(&Some(OsStr::new("/tmp/explicit-override.sock"))),
        "explicit .env(...) after epsilon_std_cmd() must override baseline stripping"
    );

    // 2. End-to-end isolation proof with two live daemons:
    //    - `decoy` simulates a live host daemon reachable via inherited `EPSILON_SOCK`.
    //    - `target` is an isolated test daemon started under `--home <target_home>`.
    let decoy_home = tempfile::tempdir().expect("tempdir decoy home");
    let decoy_cfg =
        DaemonConfig::for_home_dir(decoy_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let decoy_sock = decoy_cfg.socket_path.clone();
    let decoy = DaemonServer::bind(decoy_cfg)
        .await
        .expect("bind decoy daemon")
        .spawn();

    let target_home = tempfile::tempdir().expect("tempdir target home");
    let empty_gcloud = tempfile::tempdir().expect("tempdir empty gcloud");
    let target_sock = target_home.path().join("daemon.sock");

    let mut target_cmd = epsilon_tokio_cmd();
    target_cmd
        .arg("daemon")
        .arg("--home")
        .arg(target_home.path())
        .arg("--socket")
        .arg(&target_sock)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    isolate_daemon_auth_env(&mut target_cmd, empty_gcloud.path());
    let mut target_child = target_cmd.spawn().expect("spawn target daemon");

    let target_stdout = target_child.stdout.take().expect("target stdout");
    let mut reader = BufReader::new(target_stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("target readiness timeout")
        .expect("read target readiness line");
    assert!(
        ready_line.contains("epsilon daemon listening on"),
        "unexpected target readiness line: {ready_line}"
    );

    // Probe `daemon.info` on `target_sock` so `server.serve()` and the daemon's SIGTERM handler
    // task are confirmed active before invoking `daemon stop`.
    let target_client = RpcClient::connect_unix(&target_sock)
        .await
        .expect("connect to target daemon");
    let target_info = target_client
        .call("daemon.info", json!({}))
        .await
        .expect("target daemon.info");
    assert_eq!(
        target_info["pid"].as_u64(),
        target_child.id().map(u64::from),
        "target daemon.info PID should match spawned child"
    );
    drop(target_client);

    // Negative control: if `EPSILON_SOCK` points to `decoy_sock` and is NOT stripped,
    // `epsilon --home <target_home> daemon stop` connects to `decoy_sock` and fails closed on
    // PID mismatch instead of stopping `target`.
    let target_home_for_unstripped = target_home.path().to_path_buf();
    let decoy_sock_for_unstripped = decoy_sock.clone();
    let unstripped_stop = tokio::task::spawn_blocking(move || {
        let mut cmd = epsilon_std_cmd();
        cmd.env("EPSILON_SOCK", &decoy_sock_for_unstripped)
            .arg("--home")
            .arg(&target_home_for_unstripped)
            .args(["daemon", "stop"])
            .output()
            .expect("run unstripped daemon stop")
    })
    .await
    .expect("join unstripped stop");
    assert!(
        !unstripped_stop.status.success(),
        "negative control: explicit EPSILON_SOCK pointing to decoy daemon must fail PID check"
    );
    assert!(
        String::from_utf8_lossy(&unstripped_stop.stderr).contains("mismatched daemon PID"),
        "expected PID mismatch error when EPSILON_SOCK points to decoy, got: {}",
        String::from_utf8_lossy(&unstripped_stop.stderr)
    );

    // Positive control: stripping inherited `EPSILON_*` vars (even when `EPSILON_SOCK` was set
    // to `decoy_sock` prior to stripping, or inherited from the outer test runner process) ensures
    // `--home <target_home> daemon stop` targets ONLY `<target_home>/daemon.sock` and leaves the
    // decoy daemon running and reachable.
    let target_home_for_stripped = target_home.path().to_path_buf();
    let decoy_sock_for_stripped = decoy_sock.clone();
    let stripped_stop = tokio::task::spawn_blocking(move || {
        let mut cmd = StdCommand::new(epsilon_bin());
        cmd.env("EPSILON_SOCK", &decoy_sock_for_stripped)
            .env("EPSILON_HOME", decoy_sock_for_stripped.parent().unwrap())
            .env("EPSILON_SWARM", "decoy-swarm")
            .env("EPSILON_AGENT", "decoy-agent")
            .env("EPSILON_SESSION", "decoy-session")
            .env("EPSILON_MODEL", "decoy-model");
        strip_inherited_epsilon_std_env(&mut cmd);
        cmd.env("EPSILON_IROH_RELAY", "local");
        cmd.arg("--home")
            .arg(&target_home_for_stripped)
            .args(["daemon", "stop"])
            .output()
            .expect("run stripped daemon stop")
    })
    .await
    .expect("join stripped stop");
    assert!(
        stripped_stop.status.success(),
        "stripped daemon stop must succeed against target home: {}",
        String::from_utf8_lossy(&stripped_stop.stderr)
    );
    let target_status = tokio::time::timeout(Duration::from_secs(5), target_child.wait())
        .await
        .expect("wait stopped target daemon")
        .expect("wait target status");
    assert!(
        target_status.success(),
        "target daemon should exit 0: {target_status}"
    );

    // Verify decoy daemon was NEVER touched and is still reachable via explicit `.env("EPSILON_SOCK", ...)`.
    let decoy_sock_for_override = decoy_sock.clone();
    let task_list = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .env("EPSILON_SOCK", &decoy_sock_for_override)
            .args(["task", "list", "--json"])
            .output()
            .expect("run task list with explicit EPSILON_SOCK override")
    })
    .await
    .expect("join decoy task list");
    assert!(
        task_list.status.success(),
        "explicit EPSILON_SOCK override after epsilon_std_cmd() must reach decoy daemon: {}",
        String::from_utf8_lossy(&task_list.stderr)
    );

    decoy.shutdown().await.expect("shutdown decoy daemon");
}

#[tokio::test]
async fn cli_ergonomics_board_tail_aliases_hyphen_post_task_list_and_status_tail() {
    use std::collections::BTreeMap;

    use epsilon_core::{BashRunRequest, ProcessRunner};
    use epsilon_daemon::{OsProcessRunner, SystemClock, SystemRng};

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&repo).expect("create repo");
    init_git_repo(&repo);

    let os_runner = Arc::new(
        OsProcessRunner::new(
            home.join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_kill_grace_ms(120),
    );
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(UnconfiguredTestModel))
        .with_os_process(Arc::clone(&os_runner));
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = daemon.socket_path().to_path_buf();

    let run_cli_sync = |args: Vec<String>| {
        let sock_clone = sock.clone();
        tokio::task::spawn_blocking(move || {
            epsilon_std_cmd()
                .arg("--no-autostart")
                .arg("--sock")
                .arg(&sock_clone)
                .args(&args)
                .output()
                .expect("run epsilon cli")
        })
    };

    // 1. Create a swarm, then test `board post` with hyphen-prefixed body & `board tail`/`read`/`list` with `-n`/`--limit`.
    let sw_out = run_cli_sync(vec![
        "swarm".into(),
        "create".into(),
        "CLI Ergonomics".into(),
        "--id".into(),
        "cli-erg".into(),
        "--repo".into(),
        repo.to_string_lossy().into_owned(),
    ])
    .await
    .expect("join swarm create");
    assert!(
        sw_out.status.success(),
        "swarm create failed: {}",
        String::from_utf8_lossy(&sw_out.stderr)
    );

    // Post message #1 starting with `- ` (Markdown bullet list) with flags AFTER message — must succeed!
    let post1 = run_cli_sync(vec![
        "board".into(),
        "post".into(),
        "- bullet one\n- bullet two".into(),
        "--swarm".into(),
        "cli-erg".into(),
        "--from".into(),
        "coordinator".into(),
        "--to".into(),
        "@coordinator".into(),
        "--urgent".into(),
        "--json".into(),
    ])
    .await
    .expect("join board post 1");
    assert!(
        post1.status.success(),
        "board post starting with '- ' failed: {}",
        String::from_utf8_lossy(&post1.stderr)
    );
    let post1_json: Value =
        serde_json::from_slice(&post1.stdout).expect("board post --json output");
    assert_eq!(
        post1_json["message"]["body"],
        json!("- bullet one\n- bullet two")
    );
    assert_eq!(post1_json["message"]["from"], json!("coordinator"));
    assert_eq!(post1_json["message"]["mentions"], json!(["coordinator"]));

    // Unknown flag `--urget` must fail closed without posting to the board (`PR-08`).
    let bad_post = run_cli_sync(vec![
        "board".into(),
        "post".into(),
        "--urget".into(),
        "--swarm".into(),
        "cli-erg".into(),
        "should-not-post".into(),
    ])
    .await
    .expect("join bad board post");
    assert!(
        !bad_post.status.success(),
        "unknown flag --urget must fail closed"
    );

    for body in ["msg-two", "msg-three", "msg-four"] {
        let out = run_cli_sync(vec![
            "board".into(),
            "post".into(),
            "--swarm".into(),
            "cli-erg".into(),
            "--from".into(),
            "coordinator".into(),
            body.into(),
        ])
        .await
        .expect("join board post");
        assert!(
            out.status.success(),
            "board post '{body}' failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // `board tail -n 2` returns only #3 and #4.
    let tail_2 = run_cli_sync(vec![
        "board".into(),
        "tail".into(),
        "--swarm".into(),
        "cli-erg".into(),
        "-n".into(),
        "2".into(),
    ])
    .await
    .expect("join board tail -n 2");
    assert!(tail_2.status.success());
    let tail_2_str = String::from_utf8_lossy(&tail_2.stdout);
    let tail_2_lines: Vec<&str> = tail_2_str.lines().collect();
    assert_eq!(tail_2_lines.len(), 2, "got: {tail_2_str:?}");
    assert!(tail_2_lines[0].contains("msg-three"));
    assert!(tail_2_lines[1].contains("msg-four"));

    // `board read --since 1 --limit 2` returns #3 and #4 (last 2 after `--since 1`).
    let read_out = run_cli_sync(vec![
        "board".into(),
        "read".into(),
        "--swarm".into(),
        "cli-erg".into(),
        "--since".into(),
        "1".into(),
        "--limit".into(),
        "2".into(),
    ])
    .await
    .expect("join board read");
    assert!(read_out.status.success());
    let read_str = String::from_utf8_lossy(&read_out.stdout);
    assert!(!read_str.contains("msg-two"), "got: {read_str:?}");
    assert!(read_str.contains("msg-three") && read_str.contains("msg-four"));

    // `board list --json -n 1` returns JSON with only message #4.
    let list_json = run_cli_sync(vec![
        "board".into(),
        "list".into(),
        "--json".into(),
        "--swarm".into(),
        "cli-erg".into(),
        "-n".into(),
        "1".into(),
    ])
    .await
    .expect("join board list --json");
    assert!(list_json.status.success());
    let parsed_list: Value =
        serde_json::from_slice(&list_json.stdout).expect("parse board list json");
    let msgs = parsed_list["messages"].as_array().expect("messages array");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["body"], json!("msg-four"));

    // `board tail -n 0` fails closed with non-zero exit code.
    let tail_zero = run_cli_sync(vec![
        "board".into(),
        "tail".into(),
        "--swarm".into(),
        "cli-erg".into(),
        "-n".into(),
        "0".into(),
    ])
    .await
    .expect("join board tail -n 0");
    assert!(
        !tail_zero.status.success(),
        "board tail -n 0 must fail closed"
    );

    // 2. Spawn two real background tasks: one finished multi-line >80-char script with 6 output lines,
    //    and one still-running `sleep 60` task.
    let mut exit_rx = os_runner.on_task_exit();
    let long_multiline_cmd = format!(
        "for i in 1 2 3 4 5 6; do echo \"out-row-$i\"; done\n# {}",
        "a".repeat(120)
    );
    let done_task = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from("sess-erg"),
            call_id: "call-done".to_owned(),
            command: long_multiline_cmd,
            cwd: repo.to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn done task");

    let exited = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
        .await
        .expect("timed out waiting for done task exit")
        .expect("exit channel closed");
    assert_eq!(exited.id, done_task.id);

    let running_task = os_runner
        .spawn_background(BashRunRequest {
            session_id: SessionId::from("sess-erg"),
            call_id: "call-running".to_owned(),
            command: "sleep 60".to_owned(),
            cwd: repo.to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: None,
            background: true,
            direnv_mode: None,
            stdin_open: None,
        })
        .await
        .expect("spawn running task");

    // `task list` flattens multi-line command to a single line and truncates to 80 chars with `...`.
    let list_all = run_cli_sync(vec!["task".into(), "list".into()])
        .await
        .expect("join task list");
    assert!(list_all.status.success());
    let list_all_str = String::from_utf8_lossy(&list_all.stdout);
    let all_lines: Vec<&str> = list_all_str.lines().collect();
    assert_eq!(
        all_lines.len(),
        2,
        "multi-line task command must render as one line per task, got: {list_all_str:?}"
    );
    let done_line = all_lines
        .iter()
        .find(|line| line.starts_with(done_task.id.as_str()))
        .expect("done task row");
    let cmd_col = done_line.split('\t').nth(3).expect("command column");
    assert_eq!(
        cmd_col.chars().count(),
        80,
        "truncated command column must be 80 chars, got: {cmd_col:?}"
    );
    assert!(
        cmd_col.ends_with("..."),
        "truncated command column must end with '...', got: {cmd_col:?}"
    );

    // `task list --running` and `--running --json` return ONLY the running task.
    let list_running = run_cli_sync(vec![
        "task".into(),
        "list".into(),
        "--running".into(),
        "--json".into(),
    ])
    .await
    .expect("join task list --running --json");
    assert!(list_running.status.success());
    let running_json: Value =
        serde_json::from_slice(&list_running.stdout).expect("parse running json");
    let running_arr = running_json["tasks"].as_array().expect("tasks array");
    assert_eq!(running_arr.len(), 1);
    assert_eq!(running_arr[0]["id"], json!(running_task.id.as_str()));

    // `task status <id> --tail 3` prints the last 3 lines of the task log.
    let status_tail = run_cli_sync(vec![
        "task".into(),
        "status".into(),
        done_task.id.as_str().to_owned(),
        "--tail".into(),
        "3".into(),
    ])
    .await
    .expect("join task status --tail");
    assert!(
        status_tail.status.success(),
        "task status --tail failed: {}",
        String::from_utf8_lossy(&status_tail.stderr)
    );
    let tail_stdout = String::from_utf8_lossy(&status_tail.stdout);
    let tail_section = tail_stdout
        .split("--- log tail")
        .nth(1)
        .expect("expected log tail section");
    assert!(
        tail_section.contains("out-row-4")
            && tail_section.contains("out-row-5")
            && tail_section.contains("out-row-6"),
        "expected last 3 lines in output, got: {tail_stdout:?}"
    );
    assert!(
        !tail_section.contains("out-row-1") && !tail_section.contains("out-row-3"),
        "earlier lines should not appear in --tail 3 output, got: {tail_stdout:?}"
    );

    // `task status <id> --tail 2 --json` attaches `log_tail` with last 2 lines.
    let status_tail_json = run_cli_sync(vec![
        "task".into(),
        "status".into(),
        done_task.id.as_str().to_owned(),
        "--tail".into(),
        "2".into(),
        "--json".into(),
    ])
    .await
    .expect("join task status --tail --json");
    assert!(status_tail_json.status.success());
    let parsed_status: Value =
        serde_json::from_slice(&status_tail_json.stdout).expect("parse status json");
    assert_eq!(parsed_status["log_tail"], json!(["out-row-5", "out-row-6"]));

    // `task status <id> --tail 0` fails closed.
    let status_tail_zero = run_cli_sync(vec![
        "task".into(),
        "status".into(),
        done_task.id.as_str().to_owned(),
        "--tail".into(),
        "0".into(),
    ])
    .await
    .expect("join task status --tail 0");
    assert!(
        !status_tail_zero.status.success(),
        "task status --tail 0 must fail closed"
    );

    // Clean up running background task & daemon.
    let kill_out = run_cli_sync(vec![
        "task".into(),
        "kill".into(),
        running_task.id.as_str().to_owned(),
    ])
    .await
    .expect("join task kill");
    assert!(kill_out.status.success());

    daemon.shutdown().await.expect("shutdown daemon");
}
