//! Hermetic end-to-end CLI tests for `#192` P0 #2, P0 #3 (`--help`), and P2 #8 (`--workspace-dir`):
//! - Clean top-level `epsilon --help` description (zero `RawCli` leak)
//! - `epsilon session compact` CLI (idle + real self-call from inside agent's own `bash` tool)
//! - `epsilon swarm add --workspace inherit --workspace-dir <DIR>` (and fail-closed validation)
//!
//! Zero live API calls (`[D8]`): all model calls hit a local 127.0.0.1 loopback SSE mock.

use std::collections::VecDeque;
use std::path::Path;
use std::process::{Command as StdCommand, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use epsilon_core::SessionTree;
use epsilon_proto::EntryKind;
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
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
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

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).expect("mkdir repo");
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.email", "test@epsilon.local"],
        vec!["config", "user.name", "Epsilon Test"],
    ] {
        let out = StdCommand::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git init/config");
        assert!(out.status.success(), "git failed: {out:?}");
    }
    std::fs::write(dir.join("README.md"), "# test\n").expect("write README");
    for args in [vec!["add", "."], vec!["commit", "-m", "init"]] {
        let out = StdCommand::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git commit");
        assert!(out.status.success(), "git commit failed: {out:?}");
    }
}

fn make_text_sse(text: &str) -> String {
    let payload = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{ "text": text }]
            },
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 120,
            "candidatesTokenCount": 20,
            "totalTokenCount": 140
        }
    });
    format!("data: {payload}\n\n")
}

fn make_bash_tool_sse(call_id: &str, command: &str) -> String {
    let payload = json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {
                        "id": call_id,
                        "name": "bash",
                        "args": { "command": command }
                    }
                }]
            },
            "finishReason": "STOP"
        }],
        "usageMetadata": {
            "promptTokenCount": 150,
            "candidatesTokenCount": 25,
            "totalTokenCount": 175
        }
    });
    format!("data: {payload}\n\n")
}

async fn start_scripted_gemini_sse_mock(responses: Vec<String>) -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock");
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let queue = Arc::new(Mutex::new(VecDeque::from(responses)));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { break };
                    let queue = Arc::clone(&queue);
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

                        let body = queue
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .pop_front()
                            .unwrap_or_else(|| make_text_sse("fallback-ok"));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(resp.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    });
                }
            }
        }
    });

    (format!("http://{addr}"), stop_tx)
}

async fn spawn_daemon(home: &Path, sock: &Path, mock_base_url: &str) -> tokio::process::Child {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local")
        .env("GEMINI_API_KEY", "test-hermetic-key")
        .env("GEMINI_API_BASE_URL", mock_base_url)
        .args([
            "--home",
            home.to_str().unwrap(),
            "--sock",
            sock.to_str().unwrap(),
            "daemon",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn().expect("spawn daemon");
    let stdout = child.stdout.take().expect("daemon stdout");
    let mut lines = BufReader::new(stdout).lines();
    let ready = tokio::time::timeout(DAEMON_READINESS_TIMEOUT, lines.next_line())
        .await
        .expect("daemon readiness timeout")
        .expect("read readiness line")
        .expect("daemon exited before ready");
    assert!(
        ready.contains("listening"),
        "expected listening line from daemon, got: {ready:?}"
    );
    child
}

fn run_cli(home: &Path, sock: &Path, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = StdCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args([
        "--home",
        home.to_str().unwrap(),
        "--sock",
        sock.to_str().unwrap(),
        "--no-autostart",
    ])
    .args(args)
    .output()
    .expect("run epsilon cli")
}

#[test]
fn epsilon_help_is_clean_and_has_no_raw_cli_leak() {
    for flag in ["--help", "-h"] {
        let out = StdCommand::new(epsilon_bin())
            .arg(flag)
            .output()
            .expect("run epsilon --help");
        assert!(
            out.status.success(),
            "epsilon {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("epsilon: deterministic coding-agent harness"),
            "expected clean description in epsilon {flag}, got:\n{stdout}"
        );
        assert!(
            !stdout.contains("RawCli") && !stdout.contains("Raw derived Clap parser"),
            "epsilon {flag} leaked internal RawCli doc:\n{stdout}"
        );
    }
}

#[tokio::test]
async fn epsilon_session_compact_cli_idle_and_self_call_from_bash_tool() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let sock = home.join("daemon.sock");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let self_call_cmd = format!(
        "\"{}\" --sock \"$EPSILON_SOCK\" --no-autostart agent compact --keep-recent 2 --focus \"bash-self-call\" --json",
        epsilon_bin()
    );

    let (mock_url, _stop_mock) = start_scripted_gemini_sse_mock(vec![
        make_text_sse("turn-one-reply"),
        make_text_sse("turn-two-reply"),
        make_bash_tool_sse("call-self-compact", &self_call_cmd),
        make_text_sse("turn-three-after-self-compact"),
    ])
    .await;

    let mut daemon = spawn_daemon(&home, &sock, &mock_url).await;

    // Seed a session with 2 prompts via RPC so we know exact session_id and session_path.
    let client = epsilon_daemon::RpcClient::connect_unix(&sock)
        .await
        .expect("connect rpc");
    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": repo.to_string_lossy(),
                "title": "cli-compact-e2e",
            }),
        )
        .await
        .expect("session.create");
    let sid = created["session_id"].as_str().unwrap().to_owned();
    let session_path = created["session_path"].as_str().unwrap().to_owned();

    for p in ["cli-seed-1", "cli-seed-2"] {
        client
            .call(
                "session.prompt",
                json!({ "session_id": sid, "text": p, "wait": true }),
            )
            .await
            .expect("seed prompt");
    }

    // Part A: Idle `epsilon session compact` defaulting `--session` to `$EPSILON_SESSION`.
    let idle_out = run_cli(
        &home,
        &sock,
        &[("EPSILON_SESSION", &sid)],
        &[
            "agent",
            "compact",
            "--keep-recent",
            "2",
            "--focus",
            "cli-idle-focus",
            "--json",
        ],
    );
    assert!(
        idle_out.status.success(),
        "epsilon session compact failed: {}",
        String::from_utf8_lossy(&idle_out.stderr)
    );
    let idle_json: Value =
        serde_json::from_slice(&idle_out.stdout).expect("parse idle compact json");
    assert_eq!(idle_json["session_id"], json!(sid));
    assert_eq!(idle_json["deferred"], json!(false));
    assert_eq!(idle_json["compaction"]["kind"]["type"], json!("compaction"));
    assert!(
        idle_json["compaction"]["kind"]["summary"]
            .as_str()
            .unwrap()
            .contains("cli-idle-focus")
    );

    // Part B: Real self-call from inside agent's own `bash` tool while turn is active!
    client
        .call(
            "session.prompt",
            json!({ "session_id": sid, "text": "run self compact in bash", "wait": true }),
        )
        .await
        .expect("self-call prompt completed without deadlock");

    // Wait briefly until the deferred compaction entry lands in session.jsonl right after yield.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let tree = loop {
        let raw = std::fs::read_to_string(&session_path).expect("read session.jsonl");
        let parsed = SessionTree::from_jsonl(&raw).expect("parse jsonl");
        let has_deferred_compact = parsed.entry_ids().iter().any(|id| {
            matches!(
                parsed.get(id).map(|e| &e.kind),
                Some(EntryKind::Compaction { summary, .. }) if summary.contains("bash-self-call")
            )
        });
        if has_deferred_compact {
            break parsed;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for deferred self-call compaction entry in session.jsonl"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // Verify the bash tool result captured `"deferred": true`!
    let tool_output = tree
        .entry_ids()
        .iter()
        .filter_map(|id| match tree.get(id).map(|e| &e.kind) {
            Some(EntryKind::ToolResult(res)) => Some(res.output.as_str()),
            _ => None,
        })
        .find(|out| out.contains("\"deferred\""))
        .expect("expected bash ToolResult containing deferred JSON");
    let tool_json: Value =
        serde_json::from_str(tool_output.trim()).expect("parse bash tool json output");
    assert_eq!(tool_json["deferred"], json!(true));
    assert_eq!(tool_json["session_id"], json!(sid));

    drop(client);
    let _ = daemon.kill().await;
    let _ = daemon.wait().await;
}

#[tokio::test]
async fn epsilon_swarm_add_workspace_dir_cli_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let sock = home.join("daemon.sock");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    let existing_worktree = tmp.path().join("existing-worker-dir");
    std::fs::create_dir_all(&existing_worktree).expect("mkdir target");
    let canonical_target = std::fs::canonicalize(&existing_worktree).expect("canonicalize target");

    let (mock_url, _stop_mock) = start_scripted_gemini_sse_mock(vec![]).await;
    let mut daemon = spawn_daemon(&home, &sock, &mock_url).await;

    let create_out = run_cli(
        &home,
        &sock,
        &[],
        &[
            "agent",
            "create",
            "CLI Workspace Dir Swarm",
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(
        create_out.status.success(),
        "swarm create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json: Value = serde_json::from_slice(&create_out.stdout).expect("parse create");
    let swarm_id = create_json["roster"]["swarm_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Valid: `--workspace inherit --workspace-dir <DIR>`
    let add_out = run_cli(
        &home,
        &sock,
        &[],
        &[
            "spawn",
            "--name",
            "fixer",
            "--swarm",
            &swarm_id,
            "--workspace",
            "inherit",
            "--workspace-dir",
            existing_worktree.to_str().unwrap(),
            "--no-start",
            "--json",
        ],
    );
    assert!(
        add_out.status.success(),
        "swarm add --workspace-dir failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_json: Value = serde_json::from_slice(&add_out.stdout).expect("parse add json");
    assert_eq!(
        add_json["members"][0]["workspace_path"].as_str().unwrap(),
        canonical_target.to_string_lossy()
    );

    // Invalid: `--workspace worktree --workspace-dir <DIR>` MUST fail cleanly!
    let bad_out = run_cli(
        &home,
        &sock,
        &[],
        &[
            "spawn",
            "--name",
            "bad-fixer",
            "--swarm",
            &swarm_id,
            "--workspace",
            "worktree",
            "--workspace-dir",
            existing_worktree.to_str().unwrap(),
            "--no-start",
        ],
    );
    assert!(!bad_out.status.success());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        stderr.contains("--workspace-dir") && stderr.contains("inherit"),
        "expected clear usage error, got: {stderr}"
    );

    let _ = daemon.kill().await;
    let _ = daemon.wait().await;
}
