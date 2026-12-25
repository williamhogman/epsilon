//! End-to-end tests for `epsilon swarm wait`, `--ephemeral` auto-retire, and `epsilon swarm spawn`
//! alias against a live `DaemonServer` with a deterministic gated `ModelClient` (zero live API
//! calls `[D8]`, zero busy-polling, zero sleeps).

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_cli::commands::{await_swarm_members, format_swarm_wait_result};
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelPart, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{MemberState, SwarmId, TokenUsage};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::watch;

fn init_git_repo(dir: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@epsilon.local"][..],
        &["config", "user.name", "Epsilon Test"][..],
        &["commit", "--allow-empty", "-q", "-m", "init"][..],
    ] {
        let out = StdCommand::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {args:?} failed");
    }
}

fn ok_text_events(text: &str) -> Vec<CoreResult<ModelStreamEvent>> {
    vec![
        Ok(ModelStreamEvent::TextDelta {
            text: text.to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 8,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 4,
                total_tokens: 12,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]
}

type ScriptedEvents = Vec<CoreResult<ModelStreamEvent>>;

struct TurnGate {
    entered_tx: watch::Sender<bool>,
    release_rx: watch::Receiver<bool>,
    triggered: bool,
}

struct GateHandle {
    entered_rx: watch::Receiver<bool>,
    release_tx: watch::Sender<bool>,
}

impl GateHandle {
    async fn wait_entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(30), self.entered_rx.wait_for(|&v| v))
            .await
            .expect("timed out waiting for gated turn to enter")
            .expect("entered watch closed");
    }

    fn release(&self) {
        self.release_tx.send_replace(true);
    }
}

struct ScriptedGateModelClient {
    gates: Mutex<BTreeMap<String, TurnGate>>,
    scripts: Mutex<Vec<(String, VecDeque<CoreResult<ScriptedEvents>>)>>,
}

impl ScriptedGateModelClient {
    fn new() -> Self {
        Self {
            gates: Mutex::new(BTreeMap::new()),
            scripts: Mutex::new(Vec::new()),
        }
    }

    fn add_gate(&self, needle: &str) -> GateHandle {
        let (entered_tx, entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = watch::channel(false);
        self.gates.lock().unwrap_or_else(|p| p.into_inner()).insert(
            needle.to_owned(),
            TurnGate {
                entered_tx,
                release_rx,
                triggered: false,
            },
        );
        GateHandle {
            entered_rx,
            release_tx,
        }
    }

    fn push_script(&self, needle: &str, response: CoreResult<ScriptedEvents>) {
        let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, q)) = guard.iter_mut().find(|(k, _)| k == needle) {
            q.push_back(response);
        } else {
            let mut q = VecDeque::new();
            q.push_back(response);
            guard.push((needle.to_owned(), q));
        }
    }

    fn request_text(req: &ModelRequest) -> String {
        let mut out = String::new();
        if let Some(sys) = &req.system_instruction {
            out.push_str(sys);
            out.push('\n');
        }
        for msg in &req.contents {
            for part in &msg.parts {
                if let ModelPart::Text { text, .. } = part {
                    out.push_str(text);
                    out.push('\n');
                }
            }
        }
        out
    }
}

#[async_trait]
impl ModelClient for ScriptedGateModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let full_text = Self::request_text(&req);
        let gate_rx = {
            let mut gates = self.gates.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, gate) in gates.iter_mut() {
                if !gate.triggered && full_text.contains(needle.as_str()) {
                    gate.triggered = true;
                    gate.entered_tx.send_replace(true);
                    found = Some(gate.release_rx.clone());
                    break;
                }
            }
            found
        };
        if let Some(mut release_rx) = gate_rx {
            let _ = release_rx.wait_for(|&v| v).await;
        }
        let scripted = {
            let mut guard = self.scripts.lock().unwrap_or_else(|p| p.into_inner());
            let mut found = None;
            for (needle, q) in guard.iter_mut() {
                if full_text.contains(needle.as_str())
                    && let Some(item) = q.pop_front()
                {
                    found = Some(item);
                    break;
                }
            }
            found
        };
        match scripted {
            Some(Ok(events)) => Ok(Box::pin(stream::iter(events))),
            Some(Err(err)) => Err(err),
            None => Ok(Box::pin(stream::iter(ok_text_events("ok")))),
        }
    }
}

async fn start_test_daemon(
    model: Arc<ScriptedGateModelClient>,
) -> (
    TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    epsilon_daemon::RunningDaemon,
    RpcClient,
) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_git_repo(&repo_dir);

    let config = DaemonConfig::for_home_dir(&home_dir)
        .with_model(model)
        .with_enable_iroh_inbound_supervisor(false);
    let socket_path = config.socket_path.clone();
    let server = DaemonServer::bind(config).await.expect("bind daemon");
    let running = server.spawn();
    let client = RpcClient::connect_unix(&socket_path)
        .await
        .expect("connect rpc client");
    (tmp, socket_path, repo_dir, running, client)
}

// The swarm subscription precedes the initial roster read. Only a session
// subscription proves that await_swarm_members has selected its watched members.
async fn wait_client_with_roster_barrier(
    socket_path: &Path,
) -> (RpcClient, tokio::sync::oneshot::Receiver<()>) {
    use epsilon_proto::RpcRequest;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .expect("connect wait client");
    let (responses, mut daemon) = stream.into_split();
    let (requests, writer) = tokio::io::duplex(64 * 1024);
    let (captured, ready) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut requests = BufReader::new(requests);
        let mut line = String::new();
        while requests.read_line(&mut line).await.expect("read request") > 0 {
            daemon
                .write_all(line.as_bytes())
                .await
                .expect("forward request");
            let req: RpcRequest = serde_json::from_str(&line).expect("parse request");
            if req.method == "events.subscribe" && req.params["scope"]["kind"] == "session" {
                captured.send(()).expect("signal roster captured");
                tokio::io::copy(&mut requests, &mut daemon)
                    .await
                    .expect("forward remaining requests");
                return;
            }
            line.clear();
        }
    });
    (RpcClient::connect_io(responses, writer), ready)
}

#[tokio::test]
async fn swarm_wait_settles_reactively_handles_ephemeral_fault_any_timeout_and_unknown() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut w1_gate = model.add_gate("BRIEF_W1");
    let mut w_eph_gate = model.add_gate("BRIEF_WEPH");
    let mut w_fault_gate = model.add_gate("BRIEF_WFAULT");
    let mut w_slow_gate = model.add_gate("BRIEF_WSLOW");
    let mut w_fast_gate = model.add_gate("BRIEF_WFAST");

    model.push_script("BRIEF_W1", Ok(ok_text_events("w1 done")));
    model.push_script("BRIEF_WEPH", Ok(ok_text_events("eph done")));
    model.push_script(
        "BRIEF_WFAULT",
        Err(CoreError::Model("simulated turn crash".to_owned())),
    );
    model.push_script("BRIEF_WFAST", Ok(ok_text_events("fast done")));
    model.push_script("BRIEF_WSLOW", Ok(ok_text_events("slow done")));

    let (_tmp, socket_path, repo_dir, running, client) =
        start_test_daemon(Arc::clone(&model)).await;

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-wait",
                "title": "Swarm Wait E2E",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");
    let swarm_id = SwarmId::from("sw-wait");

    // 1. Empty live non-coordinator roster settles immediately with empty members list.
    let empty_res = await_swarm_members(&client, &swarm_id, &[], Duration::from_secs(5), false)
        .await
        .expect("empty swarm wait settles");
    assert!(empty_res.settled);
    assert!(!empty_res.timed_out);
    assert!(!empty_res.any_faulted);
    assert!(empty_res.members.is_empty());

    // 2. Unknown requested member fails closed immediately.
    let err = await_swarm_members(
        &client,
        &swarm_id,
        &["does-not-exist".to_owned()],
        Duration::from_secs(5),
        false,
    )
    .await
    .expect_err("unknown member must fail closed");
    assert!(
        err.to_string()
            .contains("unknown swarm member 'does-not-exist'"),
        "unexpected error: {err}"
    );

    // 3. Reactive wait settles when normal worker transitions Working -> Waiting
    //    AND when `--ephemeral` worker auto-retires Working -> Killed!
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-wait",
                "name": "w1",
                "brief": "BRIEF_W1",
            }),
        )
        .await
        .expect("add w1");
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-wait",
                "name": "w-eph",
                "ephemeral": true,
                "brief": "BRIEF_WEPH",
            }),
        )
        .await
        .expect("add w-eph");

    w1_gate.wait_entered().await;
    w_eph_gate.wait_entered().await;

    let (wait_client, roster_ready) = wait_client_with_roster_barrier(&socket_path).await;
    let wait_swarm = swarm_id.clone();
    let wait_task = tokio::spawn(async move {
        await_swarm_members(
            &wait_client,
            &wait_swarm,
            &[],
            Duration::from_secs(30),
            false,
        )
        .await
    });

    roster_ready
        .await
        .expect("capture roster before auto-retirement");
    w1_gate.release();
    w_eph_gate.release();

    let res = wait_task
        .await
        .expect("join wait_task")
        .expect("swarm wait succeeds");
    assert!(res.settled, "expected reactive wait to settle, got {res:?}");
    assert!(!res.timed_out);
    assert!(!res.any_faulted);
    assert_eq!(res.members.len(), 2);
    let m_eph = res
        .members
        .iter()
        .find(|m| m.name == "w-eph")
        .expect("w-eph");
    let m_w1 = res.members.iter().find(|m| m.name == "w1").expect("w1");
    assert_eq!(m_w1.state, MemberState::Waiting);
    assert!(!m_w1.ephemeral);
    assert_eq!(m_eph.state, MemberState::Killed);
    assert!(m_eph.ephemeral);

    let formatted = format_swarm_wait_result(&res);
    assert!(formatted.contains("swarm sw-wait settled (2/2 settled, faulted=0)"));
    assert!(formatted.contains("w-eph  killed"));
    assert!(formatted.contains("[ephemeral]"));

    // 4. `TurnError` fault is recorded cleanly on the watched member.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-wait",
                "name": "w-fault",
                "brief": "BRIEF_WFAULT",
            }),
        )
        .await
        .expect("add w-fault");
    w_fault_gate.wait_entered().await;

    let (fault_client, roster_ready) = wait_client_with_roster_barrier(&socket_path).await;
    let fault_swarm = swarm_id.clone();
    let fault_task = tokio::spawn(async move {
        await_swarm_members(
            &fault_client,
            &fault_swarm,
            &["w-fault".to_owned()],
            Duration::from_secs(30),
            false,
        )
        .await
    });
    roster_ready.await.expect("capture roster before fault");
    w_fault_gate.release();

    let fault_res = fault_task
        .await
        .expect("join fault_task")
        .expect("fault wait succeeds");
    assert!(
        fault_res.settled,
        "expected fault wait to settle, got {fault_res:?}"
    );
    assert!(!fault_res.timed_out);
    assert!(fault_res.any_faulted);
    assert_eq!(fault_res.members.len(), 1);
    assert_eq!(fault_res.members[0].state, MemberState::Waiting);
    assert!(fault_res.members[0].faulted);
    assert!(
        fault_res.members[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("simulated turn crash"),
        "expected fault error message, got {:?}",
        fault_res.members[0].error
    );
    let fault_text = format_swarm_wait_result(&fault_res);
    assert!(fault_text.contains("[fault:"));

    // 5. `--any` returns as soon as ANY watched member settles while another is still Working,
    //    and bounded timeout returns `timed_out: true` cleanly on the remaining Working member.
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-wait",
                "name": "w-slow",
                "brief": "BRIEF_WSLOW",
            }),
        )
        .await
        .expect("add w-slow");
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-wait",
                "name": "w-fast",
                "brief": "BRIEF_WFAST",
            }),
        )
        .await
        .expect("add w-fast");

    w_slow_gate.wait_entered().await;
    w_fast_gate.wait_entered().await;

    let (any_client, roster_ready) = wait_client_with_roster_barrier(&socket_path).await;
    let any_swarm = swarm_id.clone();
    let any_task = tokio::spawn(async move {
        await_swarm_members(
            &any_client,
            &any_swarm,
            &["w-slow".to_owned(), "w-fast".to_owned()],
            Duration::from_secs(30),
            true,
        )
        .await
    });
    roster_ready
        .await
        .expect("capture roster before fast worker settles");
    w_fast_gate.release();

    let any_res = any_task
        .await
        .expect("join any_task")
        .expect("--any wait succeeds");
    assert!(
        any_res.settled,
        "expected --any wait to settle, got {any_res:?}"
    );
    assert!(!any_res.timed_out);
    let fast_m = any_res
        .members
        .iter()
        .find(|m| m.name == "w-fast")
        .expect("w-fast");
    let slow_m = any_res
        .members
        .iter()
        .find(|m| m.name == "w-slow")
        .expect("w-slow");
    assert_eq!(fast_m.state, MemberState::Waiting);
    assert_eq!(slow_m.state, MemberState::Working);

    // Bounded timeout on still-gated `w-slow` returns `timed_out: true`, `settled: false`.
    let timeout_res = await_swarm_members(
        &client,
        &swarm_id,
        &["w-slow".to_owned()],
        Duration::from_millis(60),
        false,
    )
    .await
    .expect("timeout wait returns structured outcome");
    assert!(!timeout_res.settled);
    assert!(timeout_res.timed_out);
    assert_eq!(timeout_res.members[0].state, MemberState::Working);

    // Release w-slow before daemon shutdown.
    w_slow_gate.release();
    let final_res = await_swarm_members(
        &client,
        &swarm_id,
        &["w-slow".to_owned()],
        Duration::from_secs(30),
        false,
    )
    .await
    .expect("w-slow settles after release");
    assert!(
        final_res.settled,
        "expected w-slow wait to settle, got {final_res:?}"
    );
    assert!(!final_res.timed_out);
    assert_eq!(final_res.members[0].state, MemberState::Waiting);

    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cli_binary_swarm_spawn_ephemeral_and_swarm_wait_json_and_timeout_exit_code() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut eph_gate = model.add_gate("CLI_SPAWN_EPH");
    let mut timeout_gate = model.add_gate("CLI_WAIT_TIMEOUT");
    model.push_script("CLI_SPAWN_EPH", Ok(ok_text_events("cli eph done")));
    model.push_script("CLI_WAIT_TIMEOUT", Ok(ok_text_events("later")));

    let (_tmp, socket_path, repo_dir, running, client) =
        start_test_daemon(Arc::clone(&model)).await;

    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-cli",
                "title": "CLI E2E",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await
        .expect("swarm.create");

    let bin = env!("CARGO_BIN_EXE_epsilon");
    let run_cli = |sock: std::path::PathBuf, args: Vec<String>| async move {
        tokio::task::spawn_blocking(move || {
            StdCommand::new(bin)
                .env_remove("EPSILON_AGENT")
                .env_remove("EPSILON_SWARM")
                .env_remove("EPSILON_SOCK")
                .env_remove("EPSILON_SESSION")
                .env_remove("EPSILON_CALLER_TOKEN")
                .env_remove("EPSILON_NODE")
                .arg("--sock")
                .arg(&sock)
                .args(&args)
                .output()
                .expect("run epsilon cli")
        })
        .await
        .expect("join blocking cli")
    };

    // 1. `epsilon swarm spawn` alias with `--ephemeral --json`
    let spawn_out = run_cli(
        socket_path.clone(),
        vec![
            "swarm".to_owned(),
            "spawn".to_owned(),
            "eph-cli".to_owned(),
            "--swarm".to_owned(),
            "sw-cli".to_owned(),
            "--ephemeral".to_owned(),
            "--brief".to_owned(),
            "CLI_SPAWN_EPH".to_owned(),
            "--json".to_owned(),
        ],
    )
    .await;
    assert!(
        spawn_out.status.success(),
        "swarm spawn failed: {}",
        String::from_utf8_lossy(&spawn_out.stderr)
    );
    let spawn_json: Value =
        serde_json::from_slice(&spawn_out.stdout).expect("parse swarm spawn json");
    assert_eq!(spawn_json["members"][0]["name"], json!("eph-cli"));
    assert_eq!(spawn_json["members"][0]["ephemeral"], json!(true));

    eph_gate.wait_entered().await;
    eph_gate.release();

    // 2. `epsilon swarm wait --members eph-cli --json` settles cleanly with state == killed
    let wait_out = run_cli(
        socket_path.clone(),
        vec![
            "swarm".to_owned(),
            "wait".to_owned(),
            "--swarm".to_owned(),
            "sw-cli".to_owned(),
            "--members".to_owned(),
            "eph-cli".to_owned(),
            "--timeout-ms".to_owned(),
            "10000".to_owned(),
            "--json".to_owned(),
        ],
    )
    .await;
    assert!(
        wait_out.status.success(),
        "swarm wait failed: {}",
        String::from_utf8_lossy(&wait_out.stderr)
    );
    let wait_json: Value = serde_json::from_slice(&wait_out.stdout).expect("parse swarm wait json");
    assert_eq!(wait_json["swarm_id"], json!("sw-cli"));
    assert_eq!(wait_json["settled"], json!(true));
    assert_eq!(wait_json["timed_out"], json!(false));
    assert_eq!(wait_json["any_faulted"], json!(false));
    assert_eq!(wait_json["members"][0]["name"], json!("eph-cli"));
    assert_eq!(wait_json["members"][0]["state"], json!("killed"));
    assert_eq!(wait_json["members"][0]["ephemeral"], json!(true));

    // 3. `epsilon swarm wait --timeout-ms 50 --json` exits non-zero AND emits timed_out JSON
    client
        .call(
            "swarm.add",
            json!({
                "swarm_id": "sw-cli",
                "name": "slow-cli",
                "brief": "CLI_WAIT_TIMEOUT",
            }),
        )
        .await
        .expect("add slow-cli");
    timeout_gate.wait_entered().await;

    let timeout_out = run_cli(
        socket_path.clone(),
        vec![
            "swarm".to_owned(),
            "wait".to_owned(),
            "--swarm".to_owned(),
            "sw-cli".to_owned(),
            "--members".to_owned(),
            "slow-cli".to_owned(),
            "--timeout-ms".to_owned(),
            "50".to_owned(),
            "--json".to_owned(),
        ],
    )
    .await;
    assert!(
        !timeout_out.status.success(),
        "swarm wait must exit non-zero on timeout"
    );
    let timeout_json: Value =
        serde_json::from_slice(&timeout_out.stdout).expect("parse timeout json");
    assert_eq!(timeout_json["settled"], json!(false));
    assert_eq!(timeout_json["timed_out"], json!(true));
    assert_eq!(timeout_json["members"][0]["state"], json!("working"));

    // 4. `epsilon swarm wait --members nonexistent` exits non-zero fail-closed
    let unknown_out = run_cli(
        socket_path.clone(),
        vec![
            "swarm".to_owned(),
            "wait".to_owned(),
            "--swarm".to_owned(),
            "sw-cli".to_owned(),
            "--members".to_owned(),
            "nonexistent".to_owned(),
        ],
    )
    .await;
    assert!(
        !unknown_out.status.success(),
        "swarm wait must fail closed on unknown member"
    );
    assert!(
        String::from_utf8_lossy(&unknown_out.stderr).contains("unknown swarm member"),
        "stderr: {}",
        String::from_utf8_lossy(&unknown_out.stderr)
    );

    timeout_gate.release();
    running.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn swarm_wait_timeout_keeps_combined_json_parseable_and_human_errors_visible() {
    let model = Arc::new(ScriptedGateModelClient::new());
    let mut gate = model.add_gate("WAIT_OUTPUT_GATE");
    let (temp, socket, repo, running, client) = start_test_daemon(model).await;
    client
        .call(
            "swarm.create",
            json!({"swarm_id": "output", "title": "Wait output", "base_repo_path": repo}),
        )
        .await
        .unwrap();
    client
        .call(
            "swarm.add",
            json!({"swarm_id": "output", "name": "slow", "brief": "WAIT_OUTPUT_GATE"}),
        )
        .await
        .unwrap();
    gate.wait_entered().await;

    let wait = async |member: &str, json: bool| {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_epsilon"));
        cmd.env_clear()
            .args(["--local", "--no-autostart", "--home"])
            .arg(temp.path().join("home"))
            .arg("--sock")
            .arg(&socket)
            .args(["swarm", "wait", "--swarm", "output", "--members", member])
            .args(["--timeout-ms", "50"]);
        if json {
            cmd.arg("--json");
        }
        cmd.output().await.unwrap()
    };
    let machine = wait("slow", true).await;
    let human = wait("slow", false).await;
    let invalid = wait("unknown", true).await;
    gate.release();
    running.shutdown().await.unwrap();

    assert_eq!(machine.status.code(), Some(1));
    assert!(machine.stderr.is_empty(), "{machine:?}");
    let result: Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(result["timed_out"], true);
    assert_eq!(result["settled"], false);
    assert_eq!(result["members"][0]["state"], "working");
    assert_eq!(human.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&human.stderr).contains("timed out waiting for swarm"));
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown swarm member"));
}

fn make_mock_roster(swarm_id: &str, worker_state: MemberState) -> Value {
    json!({
        "swarm_id": swarm_id,
        "title": "Mock Swarm",
        "base_repo_path": "/repo",
        "created_at_ms": 1,
        "members": {
            "coordinator": {
                "name": "coordinator",
                "session_id": "sess-coord",
                "state": "waiting",
                "model": { "model": "gemini-4-neon" },
                "workspace_mode": "inherit",
                "workspace_path": "/repo"
            },
            "w1": {
                "name": "w1",
                "session_id": "sess-w1",
                "state": worker_state,
                "model": { "model": "gemini-4-neon" },
                "workspace_mode": "inherit",
                "workspace_path": "/repo"
            }
        }
    })
}

async fn write_server_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &epsilon_proto::ServerFrame,
) {
    use tokio::io::AsyncWriteExt;
    let mut line = serde_json::to_string(frame).expect("serialize ServerFrame");
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .expect("write frame");
    writer.flush().await.expect("flush frame");
}

#[tokio::test]
async fn await_swarm_members_does_not_settle_on_stale_waiting_when_fresh_roster_is_working() {
    use epsilon_proto::{
        DaemonEvent, EventEnvelope, EventScope, RpcRequest, RpcResponse, ServerFrame,
    };
    use tokio::io::{AsyncBufReadExt, BufReader};

    // Case A: stale Waiting event -> fresh roster shows re-woken Working -> keeps waiting ->
    // real second Waiting event + fresh roster Waiting settles cleanly.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client_r, client_w) = tokio::io::split(client_io);
    let (server_r, mut server_w) = tokio::io::split(server_io);

    let status_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let status_calls_srv = Arc::clone(&status_calls);

    let server_task = tokio::spawn(async move {
        let mut reader = BufReader::new(server_r);
        let mut line = String::new();
        while reader.read_line(&mut line).await.expect("read line") > 0 {
            let req: RpcRequest = serde_json::from_str(line.trim()).expect("parse RpcRequest");
            line.clear();
            match req.method.as_str() {
                "events.subscribe" => {
                    let scope: EventScope = serde_json::from_value(req.params["scope"].clone())
                        .expect("parse EventScope");
                    let is_session = matches!(scope, EventScope::Session(_));
                    write_server_frame(
                        &mut server_w,
                        &ServerFrame::Response(RpcResponse::ok(
                            req.id,
                            json!({
                                "subscribed": true,
                                "scope": req.params["scope"],
                                "latest_seq": 10,
                                "replayed": 0,
                                "snapshot_required": false,
                            }),
                        )),
                    )
                    .await;
                    if is_session {
                        // Immediately emit a stale Waiting event right as worker gets re-woken.
                        write_server_frame(
                            &mut server_w,
                            &ServerFrame::event(EventEnvelope {
                                seq: 11,
                                scope: EventScope::Swarm(SwarmId::from("sw-rewake")),
                                event: DaemonEvent::MemberStateChanged {
                                    swarm_id: SwarmId::from("sw-rewake"),
                                    member: "w1".to_owned(),
                                    state: MemberState::Waiting,
                                },
                            }),
                        )
                        .await;
                    }
                }
                "swarm.status" => {
                    let call_idx =
                        status_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let state = match call_idx {
                        // #1 initial status: Working
                        // #2 re-check after stale Waiting: re-woken Working!
                        1 | 2 => MemberState::Working,
                        // #3 re-check after real final Waiting: settled!
                        _ => MemberState::Waiting,
                    };
                    write_server_frame(
                        &mut server_w,
                        &ServerFrame::Response(RpcResponse::ok(
                            req.id,
                            json!({ "roster": make_mock_roster("sw-rewake", state) }),
                        )),
                    )
                    .await;
                    if call_idx == 2 {
                        // After returning re-woken Working on call #2, emit the real final Waiting.
                        write_server_frame(
                            &mut server_w,
                            &ServerFrame::event(EventEnvelope {
                                seq: 12,
                                scope: EventScope::Swarm(SwarmId::from("sw-rewake")),
                                event: DaemonEvent::MemberStateChanged {
                                    swarm_id: SwarmId::from("sw-rewake"),
                                    member: "w1".to_owned(),
                                    state: MemberState::Waiting,
                                },
                            }),
                        )
                        .await;
                    }
                }
                other => panic!("unexpected RPC method: {other}"),
            }
        }
    });

    let client = RpcClient::connect_io(client_r, client_w);
    let res = await_swarm_members(
        &client,
        &SwarmId::from("sw-rewake"),
        &["w1".to_owned()],
        Duration::from_secs(5),
        false,
    )
    .await
    .expect("await_swarm_members succeeds after real settlement");
    assert_eq!(
        status_calls.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "must not falsely settle on call #2 when fresh roster reported Working"
    );
    assert!(res.settled);
    assert!(!res.timed_out);
    assert_eq!(res.members[0].state, MemberState::Waiting);
    drop(client);
    let _ = server_task.await;

    // Case B: stale Waiting event -> fresh roster shows re-woken Working -> no further event ->
    // MUST time out (`settled: false, timed_out: true, state: Working`) instead of lying!
    let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
    let (client_r2, client_w2) = tokio::io::split(client_io2);
    let (server_r2, mut server_w2) = tokio::io::split(server_io2);

    let server_task2 = tokio::spawn(async move {
        let mut reader = BufReader::new(server_r2);
        let mut line = String::new();
        while reader.read_line(&mut line).await.expect("read line") > 0 {
            let req: RpcRequest = serde_json::from_str(line.trim()).expect("parse RpcRequest");
            line.clear();
            match req.method.as_str() {
                "events.subscribe" => {
                    let scope: EventScope = serde_json::from_value(req.params["scope"].clone())
                        .expect("parse EventScope");
                    let is_session = matches!(scope, EventScope::Session(_));
                    write_server_frame(
                        &mut server_w2,
                        &ServerFrame::Response(RpcResponse::ok(
                            req.id,
                            json!({
                                "subscribed": true,
                                "scope": req.params["scope"],
                                "latest_seq": 10,
                                "replayed": 0,
                                "snapshot_required": false,
                            }),
                        )),
                    )
                    .await;
                    if is_session {
                        write_server_frame(
                            &mut server_w2,
                            &ServerFrame::event(EventEnvelope {
                                seq: 11,
                                scope: EventScope::Swarm(SwarmId::from("sw-rewake-to")),
                                event: DaemonEvent::MemberStateChanged {
                                    swarm_id: SwarmId::from("sw-rewake-to"),
                                    member: "w1".to_owned(),
                                    state: MemberState::Waiting,
                                },
                            }),
                        )
                        .await;
                    }
                }
                "swarm.status" => {
                    write_server_frame(
                        &mut server_w2,
                        &ServerFrame::Response(RpcResponse::ok(
                            req.id,
                            json!({ "roster": make_mock_roster("sw-rewake-to", MemberState::Working) }),
                        )),
                    )
                    .await;
                }
                other => panic!("unexpected RPC method: {other}"),
            }
        }
    });

    let client2 = RpcClient::connect_io(client_r2, client_w2);
    let res2 = await_swarm_members(
        &client2,
        &SwarmId::from("sw-rewake-to"),
        &["w1".to_owned()],
        Duration::from_millis(80),
        false,
    )
    .await
    .expect("timeout outcome returned cleanly");
    assert!(!res2.settled, "must NOT report settled: true while Working");
    assert!(res2.timed_out);
    assert_eq!(res2.members[0].state, MemberState::Working);
    drop(client2);
    let _ = server_task2.await;
}

#[tokio::test]
async fn await_swarm_members_fast_path_captures_fault_in_subscribe_to_status_window() {
    use epsilon_proto::{
        DaemonEvent, EventEnvelope, EventScope, RpcRequest, RpcResponse, ServerFrame, SessionId,
    };
    use tokio::io::{AsyncBufReadExt, BufReader};

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client_r, client_w) = tokio::io::split(client_io);
    let (server_r, mut server_w) = tokio::io::split(server_io);

    let server_task = tokio::spawn(async move {
        let mut reader = BufReader::new(server_r);
        let mut line = String::new();
        while reader.read_line(&mut line).await.expect("read line") > 0 {
            let req: RpcRequest = serde_json::from_str(line.trim()).expect("parse RpcRequest");
            line.clear();
            match req.method.as_str() {
                "events.subscribe" => {
                    let scope: EventScope = serde_json::from_value(req.params["scope"].clone())
                        .expect("parse EventScope");
                    let is_session = matches!(scope, EventScope::Session(_));
                    if is_session {
                        assert_eq!(
                            req.params["after_seq"],
                            json!(20),
                            "session subscribe must anchor replay at initial_seq from swarm subscribe"
                        );
                        // Send subscribe ack followed synchronously by replayed TurnError from the
                        // Step 1 -> Step 2 window (exact same FIFO order as `server.rs`).
                        write_server_frame(
                            &mut server_w,
                            &ServerFrame::Response(RpcResponse::ok(
                                req.id,
                                json!({
                                    "subscribed": true,
                                    "scope": req.params["scope"],
                                    "latest_seq": 22,
                                    "replayed": 1,
                                    "snapshot_required": false,
                                }),
                            )),
                        )
                        .await;
                        write_server_frame(
                            &mut server_w,
                            &ServerFrame::event(EventEnvelope {
                                seq: 21,
                                scope: EventScope::Session(SessionId::from("sess-w1")),
                                event: DaemonEvent::TurnError {
                                    session_id: SessionId::from("sess-w1"),
                                    message: "step1-to-step2 provider failure".to_owned(),
                                },
                            }),
                        )
                        .await;
                    } else {
                        write_server_frame(
                            &mut server_w,
                            &ServerFrame::Response(RpcResponse::ok(
                                req.id,
                                json!({
                                    "subscribed": true,
                                    "scope": req.params["scope"],
                                    "latest_seq": 20,
                                    "replayed": 0,
                                    "snapshot_required": false,
                                }),
                            )),
                        )
                        .await;
                    }
                }
                "swarm.status" => {
                    // Initial status ALREADY shows `w1` in `Waiting` (faulted between Step 1 & 2).
                    write_server_frame(
                        &mut server_w,
                        &ServerFrame::Response(RpcResponse::ok(
                            req.id,
                            json!({ "roster": make_mock_roster("sw-race", MemberState::Waiting) }),
                        )),
                    )
                    .await;
                }
                other => panic!("unexpected RPC method: {other}"),
            }
        }
    });

    let client = RpcClient::connect_io(client_r, client_w);
    let res = await_swarm_members(
        &client,
        &SwarmId::from("sw-race"),
        &["w1".to_owned()],
        Duration::from_secs(5),
        false,
    )
    .await
    .expect("fast-path wait succeeds");

    assert!(res.settled);
    assert!(!res.timed_out);
    assert!(
        res.any_faulted,
        "fast-path MUST report TurnError emitted between Step 1 subscribe and Step 2 status"
    );
    assert_eq!(res.members.len(), 1);
    assert!(res.members[0].faulted);
    assert_eq!(
        res.members[0].error.as_deref(),
        Some("step1-to-step2 provider failure")
    );
    drop(client);
    let _ = server_task.await;
}
