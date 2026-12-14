//! Hermetic end-to-end CLI tests for Wave 2a (`epsilon project`, `epsilon swarm tree`,
//! `epsilon swarm create/list --project`, `epsilon swarm kill --recursive`, and
//! `epsilon user-agent`, ADR 0014, `[D45]`, `[D56]`..`[D58]`, `[D62]`).
//!
//! Zero live API calls (`[D8]`): all model calls hit a local 127.0.0.1 loopback SSE mock.

use std::path::Path;
use std::process::{Command as StdCommand, Output, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::oneshot;

const DAEMON_READINESS_TIMEOUT: Duration = Duration::from_secs(20);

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
    "GEMINI_API_BASE_URL",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
];

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

async fn start_loopback_gemini_sse_mock(reply_text: &'static str) -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock");
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let mut raw = Vec::new();
                        let header_end = loop {
                            let Ok(n) = socket.read(&mut buf).await else { return };
                            if n == 0 { return; }
                            raw.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let header_str = String::from_utf8_lossy(&raw[..header_end - 4]);
                        let mut content_length = 0usize;
                        for line in header_str.split("\r\n").skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body_len = raw.len().saturating_sub(header_end);
                        while body_len < content_length {
                            let Ok(n) = socket.read(&mut buf).await else { return };
                            if n == 0 { break; }
                            body_len += n;
                        }

                        let chunk = json!({
                            "candidates": [{
                                "content": {
                                    "role": "model",
                                    "parts": [{ "text": reply_text }]
                                },
                                "finishReason": "STOP"
                            }],
                            "usageMetadata": {
                                "promptTokenCount": 12,
                                "candidatesTokenCount": 8,
                                "totalTokenCount": 20
                            }
                        });
                        let sse_body = format!("data: {}\r\n\r\n", serde_json::to_string(&chunk).unwrap());
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            sse_body.len(),
                            sse_body
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    });
                }
            }
        }
    });

    (format!("http://{addr}"), stop_tx)
}

async fn run_epsilon(home: &Path, sock: &Path, args: &[&str]) -> Output {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd.arg("--home")
        .arg(home)
        .arg("--sock")
        .arg(sock)
        .arg("--no-autostart")
        .args(args);
    tokio::time::timeout(Duration::from_secs(20), cmd.output())
        .await
        .expect("CLI command timed out")
        .expect("failed to execute epsilon binary")
}

#[tokio::test]
async fn wave2_cli_project_swarm_tree_recursive_kill_and_user_agent_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@epsilon.local"][..],
        &["config", "user.name", "Epsilon Test"][..],
        &["commit", "--allow-empty", "-q", "-m", "init"][..],
    ] {
        let st = StdCommand::new("git")
            .current_dir(&repo)
            .args(args)
            .status()
            .expect("git init");
        assert!(st.success(), "git {:?} failed", args);
    }
    let sock = home.join("daemon.sock");

    let (mock_url, stop_mock) =
        start_loopback_gemini_sse_mock("All projects green across mesh.").await;

    let mut daemon_cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        daemon_cmd.env_remove(var);
    }
    daemon_cmd.env("EPSILON_IROH_RELAY", "local");
    daemon_cmd
        .env("GEMINI_API_KEY", "test-fake-key-no-live-calls")
        .env("GEMINI_API_BASE_URL", &mock_url)
        .arg("--home")
        .arg(&home)
        .arg("--sock")
        .arg(&sock)
        .arg("daemon")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut daemon_child = daemon_cmd.spawn().expect("spawn daemon");
    let stdout = daemon_child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    tokio::time::timeout(DAEMON_READINESS_TIMEOUT, reader.read_line(&mut ready_line))
        .await
        .expect("daemon readiness timeout")
        .expect("read readiness line");
    assert!(
        ready_line.contains("listening"),
        "unexpected readiness line: {ready_line}"
    );

    // 1. Project CRUD via CLI.
    let out = run_epsilon(
        &home,
        &sock,
        &[
            "project",
            "create",
            "mesh-core",
            "--repo",
            repo.to_str().unwrap(),
            "--title",
            "Mesh Core",
            "--model",
            "gemini-4-neon",
            "--max-tokens",
            "1000",
            "--json",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "project create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proj_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(proj_json["project"]["slug"], "mesh-core");
    assert_eq!(
        proj_json["project"]["token_budget"]["max_total_tokens"],
        1000
    );

    let list_out = run_epsilon(&home, &sock, &["project", "list", "--json"]).await;
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["projects"].as_array().unwrap().len(), 1);

    let show_out = run_epsilon(&home, &sock, &["project", "show", "mesh-core"]).await;
    assert!(show_out.status.success());
    let show_text = String::from_utf8_lossy(&show_out.stdout);
    assert!(show_text.contains("project mesh-core (Mesh Core)"));
    assert!(show_text.contains("token_budget:"));

    // 2. Swarm create/list with --project + hierarchical tree + recursive kill.
    let sw_out = run_epsilon(
        &home,
        &sock,
        &[
            "swarm",
            "create",
            "Wave 2 Swarm",
            "--repo",
            repo.to_str().unwrap(),
            "--project",
            "mesh-core",
            "--id",
            "sw-w2",
            "--json",
        ],
    )
    .await;
    assert!(
        sw_out.status.success(),
        "swarm create failed: {}",
        String::from_utf8_lossy(&sw_out.stderr)
    );
    let sw_json: Value = serde_json::from_slice(&sw_out.stdout).unwrap();
    assert_eq!(sw_json["roster"]["project"], "mesh-core");

    let sw_list = run_epsilon(
        &home,
        &sock,
        &["swarm", "list", "--project", "mesh-core", "--json"],
    )
    .await;
    assert!(sw_list.status.success());
    let sw_list_json: Value = serde_json::from_slice(&sw_list.stdout).unwrap();
    assert_eq!(sw_list_json["swarms"].as_array().unwrap().len(), 1);

    let add_a = run_epsilon(
        &home,
        &sock,
        &["swarm", "add", "worker-a", "--swarm", "sw-w2", "--no-start"],
    )
    .await;
    assert!(
        add_a.status.success(),
        "add_a failed: {}",
        String::from_utf8_lossy(&add_a.stderr)
    );

    let add_h = run_epsilon(
        &home,
        &sock,
        &[
            "swarm",
            "add",
            "helper-1",
            "--swarm",
            "sw-w2",
            "--requester",
            "worker-a",
            "--no-start",
        ],
    )
    .await;
    assert!(
        add_h.status.success(),
        "add_h failed: {}",
        String::from_utf8_lossy(&add_h.stderr)
    );

    let tree_out = run_epsilon(&home, &sock, &["swarm", "tree", "--swarm", "sw-w2"]).await;
    assert!(
        tree_out.status.success(),
        "swarm tree failed: {}",
        String::from_utf8_lossy(&tree_out.stderr)
    );
    let tree_text = String::from_utf8_lossy(&tree_out.stdout);
    assert!(tree_text.contains("coordinator"));
    assert!(tree_text.contains("worker-a"));
    assert!(tree_text.contains("helper-1"));
    assert!(tree_text.contains("depth=2"));

    let kill_out = run_epsilon(
        &home,
        &sock,
        &[
            "swarm",
            "kill",
            "worker-a",
            "--swarm",
            "sw-w2",
            "--recursive",
            "--json",
        ],
    )
    .await;
    assert!(
        kill_out.status.success(),
        "swarm kill --recursive failed: {}",
        String::from_utf8_lossy(&kill_out.stderr)
    );
    let kill_json: Value = serde_json::from_slice(&kill_out.stdout).unwrap();
    let killed_members = kill_json["killed_members"].as_array().unwrap();
    assert_eq!(killed_members.len(), 2);
    assert_eq!(killed_members[0]["name"], "helper-1");
    assert_eq!(killed_members[1]["name"], "worker-a");

    // 3. User Agent CLI workflow: init -> status -> migrate -> ask (with epoch fence).
    let ua_init = run_epsilon(
        &home,
        &sock,
        &["user-agent", "init", "--server", "home-1", "--json"],
    )
    .await;
    assert!(
        ua_init.status.success(),
        "user-agent init failed: {}",
        String::from_utf8_lossy(&ua_init.stderr)
    );
    let ua_init_json: Value = serde_json::from_slice(&ua_init.stdout).unwrap();
    assert_eq!(ua_init_json["user_agent"]["epoch"], 1);

    let ua_status = run_epsilon(&home, &sock, &["user-agent", "status", "--json"]).await;
    assert!(ua_status.status.success());
    let ua_status_json: Value = serde_json::from_slice(&ua_status.stdout).unwrap();
    assert_eq!(ua_status_json["initialized"], true);

    let ua_mig = run_epsilon(
        &home,
        &sock,
        &[
            "user-agent",
            "migrate",
            "--server",
            "home-2",
            "--expected-epoch",
            "1",
            "--json",
        ],
    )
    .await;
    assert!(
        ua_mig.status.success(),
        "user-agent migrate failed: {}",
        String::from_utf8_lossy(&ua_mig.stderr)
    );
    let ua_mig_json: Value = serde_json::from_slice(&ua_mig.stdout).unwrap();
    assert_eq!(ua_mig_json["user_agent"]["epoch"], 2);

    // Stale epoch ask MUST fail closed with non-zero exit!
    let stale_ask = run_epsilon(
        &home,
        &sock,
        &[
            "user-agent",
            "ask",
            "--expected-epoch",
            "1",
            "Stale",
            "question",
        ],
    )
    .await;
    assert!(
        !stale_ask.status.success(),
        "stale epoch ask must fail closed"
    );

    // Current epoch ask succeeds and prints the assistant reply.
    let ok_ask = run_epsilon(
        &home,
        &sock,
        &[
            "user-agent",
            "ask",
            "--expected-epoch",
            "2",
            "What",
            "is",
            "the",
            "status?",
        ],
    )
    .await;
    assert!(
        ok_ask.status.success(),
        "user-agent ask failed: {}",
        String::from_utf8_lossy(&ok_ask.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ok_ask.stdout).contains("All projects green across mesh."),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&ok_ask.stdout)
    );

    // 4. Delete project.
    let del_out = run_epsilon(&home, &sock, &["project", "delete", "mesh-core"]).await;
    assert!(del_out.status.success());
    assert!(String::from_utf8_lossy(&del_out.stdout).contains("deleted project mesh-core"));

    let _ = daemon_child.kill().await;
    let _ = daemon_child.wait().await;
    let _ = stop_mock.send(());
}
