//! Hermetic CLI E2E tests for cross-swarm board routing and fail-closed solo
//! sender rejection (`EPS-TRIAGE-001`, `EPS-TRIAGE-003`, `PR-08`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::TokenUsage;
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::Command as TokioCommand;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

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

fn epsilon_cmd(sock: &PathBuf, home: &PathBuf) -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_SOCK", sock);
    cmd.env("EPSILON_HOME", home);
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd
}

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct StubModelClient;

#[async_trait]
impl ModelClient for StubModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: "ack".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 3,
                    total_tokens: 13,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct IsolatedDaemon {
    _tmp: TempDir,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    socket_path: PathBuf,
    running: Option<epsilon_daemon::RunningDaemon>,
}

impl IsolatedDaemon {
    async fn start() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");
        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_dir)
            .status()
            .expect("git init");
        assert!(status.success(), "git init must succeed");

        let socket_path = home_dir.join("daemon.sock");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(50_000));
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient);
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(model)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();

        let rpc = RpcClient::connect_unix(&socket_path)
            .await
            .expect("connect rpc");
        for (swarm_id, title) in [("build", "Build Swarm"), ("quality", "Quality Swarm")] {
            rpc.call(
                "swarm.create",
                json!({
                    "swarm_id": swarm_id,
                    "title": title,
                    "base_repo_path": repo_dir.to_string_lossy(),
                }),
            )
            .await
            .expect("create swarm");
        }

        Self {
            _tmp: tmp,
            home_dir,
            repo_dir,
            socket_path,
            running: Some(running),
        }
    }

    async fn shutdown(mut self) {
        if let Some(running) = self.running.take() {
            running.shutdown().await.expect("shutdown daemon");
        }
    }
}

#[tokio::test]
async fn cross_swarm_coordinator_post_routing_reply_and_same_swarm_self_echo_e2e() {
    let daemon = IsolatedDaemon::start().await;
    let _repo_ref = &daemon.repo_dir;

    // 1. Exact EPS-TRIAGE-001 repro:
    //    EPSILON_SWARM=quality EPSILON_AGENT=coordinator
    //    epsilon board post --swarm build --to @coordinator cross-lead-probe
    let post_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .env("EPSILON_SWARM", "quality")
        .env("EPSILON_AGENT", "coordinator")
        .args([
            "board",
            "post",
            "--swarm",
            "build",
            "--to",
            "@coordinator",
            "cross-lead-probe",
        ])
        .output()
        .await
        .expect("run cross-swarm board post");
    let post_stdout = String::from_utf8_lossy(&post_out.stdout);
    let post_stderr = String::from_utf8_lossy(&post_out.stderr);
    assert!(
        post_out.status.success(),
        "cross-swarm post failed: stdout={post_stdout} stderr={post_stderr}"
    );
    assert!(
        post_stdout.contains("from @swarm:quality/coordinator"),
        "expected canonical sender in stdout, got: {post_stdout}"
    );
    assert!(
        post_stdout.contains("woke=[@coordinator]"),
        "expected woke=[@coordinator] in stdout, got: {post_stdout}"
    );

    // Inspect entry #1 via unified `epsilon inbox stream --swarm build --json` before reply.
    let stream_before_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .args(["inbox", "stream", "--swarm", "build", "--json"])
        .output()
        .await
        .expect("run inbox stream before reply");
    assert!(
        stream_before_out.status.success(),
        "inbox stream failed: {}",
        String::from_utf8_lossy(&stream_before_out.stderr)
    );
    let stream_before: Value =
        serde_json::from_slice(&stream_before_out.stdout).expect("parse stream json");
    assert!(
        stream_before.get("messages").is_none(),
        "unified board.read must return a single entries array without duplicated messages"
    );
    let entry1 = &stream_before["entries"][0];
    assert_eq!(entry1["seq"], 1);
    assert_eq!(entry1["from"], "swarm:quality/coordinator");
    assert_eq!(entry1["mentions"], json!(["coordinator"]));
    let op_id = entry1["op_id"].as_str().expect("entry 1 op_id").to_owned();

    // 2. Local `build` coordinator replies via `--reply-to <op_id>`.
    let reply_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .env("EPSILON_SWARM", "build")
        .env("EPSILON_AGENT", "coordinator")
        .args(["board", "post", "--reply-to", &op_id, "ack"])
        .output()
        .await
        .expect("run build coordinator reply");
    assert!(
        reply_out.status.success(),
        "reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&reply_out.stdout),
        String::from_utf8_lossy(&reply_out.stderr)
    );

    // Verify `inbox stream --json` records the causal `reply_to` from `coordinator`.
    let stream_after_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .args(["inbox", "stream", "--swarm", "build", "--json"])
        .output()
        .await
        .expect("run inbox stream after reply");
    assert!(stream_after_out.status.success());
    let stream_after: Value =
        serde_json::from_slice(&stream_after_out.stdout).expect("parse stream json");
    let entry2 = &stream_after["entries"][1];
    assert_eq!(entry2["seq"], 2);
    assert_eq!(entry2["from"], "coordinator");
    assert_eq!(entry2["reply_to"], json!(op_id));

    // 3. Same-swarm self-echo:
    //    EPSILON_SWARM=build EPSILON_AGENT=coordinator
    //    epsilon board post --swarm build --to @coordinator self-note
    let self_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .env("EPSILON_SWARM", "build")
        .env("EPSILON_AGENT", "coordinator")
        .args([
            "board",
            "post",
            "--swarm",
            "build",
            "--to",
            "@coordinator",
            "self-note",
        ])
        .output()
        .await
        .expect("run same-swarm self post");
    let self_stdout = String::from_utf8_lossy(&self_out.stdout);
    assert!(
        self_out.status.success(),
        "same-swarm self post failed: stderr={}",
        String::from_utf8_lossy(&self_out.stderr)
    );
    assert!(
        self_stdout.contains("from @coordinator posted"),
        "expected plain local sender, got: {self_stdout}"
    );
    assert!(
        self_stdout.contains("woke=[none]"),
        "expected woke=[none] for self-echo, got: {self_stdout}"
    );
    // [D88] Human-mode `epsilon board` emits bounded 1-line deprecation notice to stderr.
    let self_stderr = String::from_utf8_lossy(&self_out.stderr);
    assert!(
        self_stderr.contains("`epsilon board` is deprecated; prefer `epsilon inbox`"),
        "expected [D88] deprecation notice on human-mode stderr, got: {self_stderr}"
    );

    // [D88] `--json` strictly suppresses deprecation notice on stderr!
    let board_json_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .args(["board", "list", "--swarm", "build", "--json"])
        .output()
        .await
        .expect("run board list --json");
    assert!(board_json_out.status.success());
    let board_json_stderr = String::from_utf8_lossy(&board_json_out.stderr);
    assert!(
        !board_json_stderr.contains("deprecated"),
        "deprecation notice MUST be suppressed under --json, got stderr: {board_json_stderr}"
    );

    // Unified `epsilon inbox stream` emits ZERO deprecation notice on stderr.
    let inbox_stream_stderr = String::from_utf8_lossy(&stream_before_out.stderr);
    assert!(
        !inbox_stream_stderr.contains("deprecated"),
        "epsilon inbox must not emit deprecation notice, got stderr: {inbox_stream_stderr}"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn solo_session_fails_closed_without_impersonation_and_operator_control_succeeds_e2e() {
    let daemon = IsolatedDaemon::start().await;

    // 1. Exact EPS-TRIAGE-003 repro:
    //    EPSILON_AGENT=solo (no EPSILON_SWARM)
    //    epsilon board post --swarm build --to @coordinator solo-probe
    let solo_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .env("EPSILON_AGENT", "solo")
        .args([
            "board",
            "post",
            "--swarm",
            "build",
            "--to",
            "@coordinator",
            "solo-probe",
        ])
        .output()
        .await
        .expect("run solo board post");
    let solo_stderr = String::from_utf8_lossy(&solo_out.stderr);
    assert!(
        !solo_out.status.success(),
        "solo post must fail closed, got stdout={}",
        String::from_utf8_lossy(&solo_out.stdout)
    );
    assert!(
        solo_stderr.contains("solo")
            && solo_stderr.contains("build")
            && solo_stderr.contains("impersonate"),
        "expected clear solo anti-impersonation diagnostic in stderr, got: {solo_stderr}"
    );

    // Confirm `board tail --swarm build --json` has ZERO entries added!
    let tail_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .args(["board", "tail", "--swarm", "build", "--json"])
        .output()
        .await
        .expect("run board tail");
    assert!(tail_out.status.success());
    let tail_json: Value = serde_json::from_slice(&tail_out.stdout).expect("parse tail json");
    assert_eq!(tail_json["last_seq"], 0);
    assert_eq!(tail_json["messages"], json!([]));

    // 2. Operator control (`EPSILON_SWARM` unset, `EPSILON_AGENT` unset) -> posts as `@user` and wakes `@coordinator`.
    let op_out = epsilon_cmd(&daemon.socket_path, &daemon.home_dir)
        .args([
            "board",
            "post",
            "--swarm",
            "build",
            "--to",
            "@coordinator",
            "operator-control-probe",
        ])
        .output()
        .await
        .expect("run operator board post");
    let op_stdout = String::from_utf8_lossy(&op_out.stdout);
    assert!(
        op_out.status.success(),
        "operator post failed: stderr={}",
        String::from_utf8_lossy(&op_out.stderr)
    );
    assert!(
        op_stdout.contains("from @user posted"),
        "expected @user sender, got: {op_stdout}"
    );
    assert!(
        op_stdout.contains("woke=[@coordinator]"),
        "expected woke=[@coordinator], got: {op_stdout}"
    );

    daemon.shutdown().await;
}
