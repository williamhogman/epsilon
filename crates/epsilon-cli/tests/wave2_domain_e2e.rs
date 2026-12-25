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

#[tokio::test]
async fn onboarding_init_doctor_non_tty_cos_and_project_add_update_e2e() {
    let dir = TempDir::new().expect("tempdir");
    let home = dir.path().join("home-fresh");
    let sock = home.join("daemon.sock");
    let repo = dir.path().join("my-service");
    std::fs::create_dir_all(&repo).expect("mkdir repo");

    // Initialize a local git repo with an origin remote.
    assert!(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["init", "-q"])
            .status()
            .expect("git init")
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "remote",
                "add",
                "origin",
                "git@example.com:acme/my-service.git"
            ])
            .status()
            .expect("git remote add")
            .success()
    );

    // 1. Bare `epsilon` in a non-TTY subprocess MUST fail fast without auto-starting daemon!
    let bare = TokioCommand::new(epsilon_bin())
        .arg("--home")
        .arg(&home)
        .arg("--sock")
        .arg(&sock)
        .env_remove("EPSILON_SOCK")
        .env_remove("EPSILON_HOME")
        .env_remove("EPSILON_NODE")
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run bare epsilon");
    assert!(!bare.status.success(), "bare epsilon in non-TTY must fail");
    assert!(
        !sock.exists(),
        "non-TTY bare epsilon must NOT auto-start daemon"
    );
    let bare_err = String::from_utf8_lossy(&bare.stderr);
    assert!(
        bare_err.contains("epsilon doctor") && bare_err.contains("epsilon cos"),
        "expected actionable non-TTY hint, got: {bare_err}"
    );

    // 2. `epsilon doctor --json` when daemon is stopped MUST remain strictly read-only!
    let mut doc_cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        doc_cmd.env_remove(var);
    }
    let doc = doc_cmd
        .arg("--home")
        .arg(&home)
        .arg("--sock")
        .arg(&sock)
        .args(["doctor", "--json"])
        .output()
        .await
        .expect("run doctor");
    assert!(
        !sock.exists(),
        "epsilon doctor must NEVER auto-start daemon"
    );
    assert!(
        !home.exists(),
        "epsilon doctor must NEVER create home directory"
    );
    let doc_json: Value =
        serde_json::from_slice(&doc.stdout).expect("doctor --json must emit valid JSON");
    assert!(doc_json["checks"].as_array().unwrap().len() >= 6);

    // 3. `epsilon init` scaffolds valid `epsilon.toml` with NO starter budget.
    let init_out = TokioCommand::new(epsilon_bin())
        .env_remove("EPSILON_NODE")
        .args(["init", repo.to_str().unwrap(), "--json"])
        .output()
        .await
        .expect("run init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let toml_path = repo.join("epsilon.toml");
    let raw_toml = std::fs::read_to_string(&toml_path).expect("read epsilon.toml");
    assert!(raw_toml.contains("schema_version = 1"));
    assert!(raw_toml.contains("default_mode = \"worktree\""));
    assert!(!raw_toml.contains("[budget]"));

    // Add explicit [mcp] and [skills] sections to verify `project add` auto-wires them.
    std::fs::write(
        &toml_path,
        format!(
            "{raw_toml}\n[mcp]\nconfig_path = \".epsilon/mcp.json\"\n\n[skills]\npaths = [\"skills\"]\n"
        )
        .replace(
            "[mcp]\n# config_path = \".epsilon/mcp.json\"\n\n[skills]\n# paths = [\"skills\"]\n",
            "",
        ),
    )
    .expect("update epsilon.toml");

    // Start a real daemon to test `project add`, `project update`, `cos`, and `daemon status`.
    let (mock_url, stop_mock) = start_loopback_gemini_sse_mock("ok").await;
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

    // 4. `epsilon daemon status` must print the real default_model (never `-`).
    let dstatus = run_epsilon(&home, &sock, &["daemon", "status"]).await;
    assert!(dstatus.status.success());
    let dstatus_txt = String::from_utf8_lossy(&dstatus.stdout);
    assert!(
        !dstatus_txt.contains("default_model:   -"),
        "daemon status printed placeholder '-':\n{dstatus_txt}"
    );
    assert!(
        dstatus_txt.contains("model_configured:"),
        "expected model_configured line:\n{dstatus_txt}"
    );

    // 4b. `epsilon setup --non-interactive --model gpt-5` without credentials MUST fail closed!
    let mut setup_no_auth_cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        setup_no_auth_cmd.env_remove(var);
    }
    let setup_no_auth = setup_no_auth_cmd
        .env("HOME", dir.path())
        .arg("--home")
        .arg(dir.path().join("home-no-auth"))
        .arg("--sock")
        .arg(dir.path().join("home-no-auth/daemon.sock"))
        .args(["setup", "--non-interactive", "--model", "gpt-5"])
        .output()
        .await
        .expect("run setup without auth");
    assert!(
        !setup_no_auth.status.success(),
        "setup --non-interactive --model without credentials must fail closed"
    );

    // 5. `epsilon project add <repo>` MUST fail closed on untrusted `[skills]` until `--trust-repo-config`!
    let padd_untrusted = run_epsilon(
        &home,
        &sock,
        &["project", "add", repo.to_str().unwrap(), "--json"],
    )
    .await;
    assert!(
        !padd_untrusted.status.success(),
        "untrusted epsilon.toml with skills.paths must fail closed"
    );
    let padd = run_epsilon(
        &home,
        &sock,
        &[
            "project",
            "add",
            repo.to_str().unwrap(),
            "--trust-repo-config",
            "--json",
        ],
    )
    .await;
    assert!(
        padd.status.success(),
        "project add --trust-repo-config failed: {}",
        String::from_utf8_lossy(&padd.stderr)
    );
    let padd_json: Value = serde_json::from_slice(&padd.stdout).expect("project add json");
    assert_eq!(padd_json["project"]["slug"], "my-service");
    assert_eq!(
        padd_json["project"]["canonical_git_remote"],
        "example.com/acme/my-service"
    );
    assert_eq!(padd_json["project"]["mcp_config_path"], ".epsilon/mcp.json");
    assert_eq!(padd_json["project"]["skills_paths"], json!(["skills"]));
    assert!(
        padd_json["project"]["token_budget"].is_null(),
        "project add must NOT set a default starter budget"
    );

    // 6. `epsilon project update` wires `--max-tokens`, `--mcp-config`, and `--skills-path`!
    let pupd = run_epsilon(
        &home,
        &sock,
        &[
            "project",
            "update",
            "my-service",
            "--max-tokens",
            "123456",
            "--mcp-config",
            ".epsilon/custom-mcp.json",
            "--skills-path",
            "skills",
            "--skills-path",
            "ops/skills",
            "--json",
        ],
    )
    .await;
    assert!(
        pupd.status.success(),
        "project update failed: {}",
        String::from_utf8_lossy(&pupd.stderr)
    );
    let pupd_json: Value = serde_json::from_slice(&pupd.stdout).expect("project update json");
    assert_eq!(
        pupd_json["project"]["token_budget"]["max_total_tokens"],
        123_456
    );
    assert_eq!(
        pupd_json["project"]["mcp_config_path"],
        ".epsilon/custom-mcp.json"
    );
    assert_eq!(
        pupd_json["project"]["skills_paths"],
        json!(["skills", "ops/skills"])
    );

    // 7. `epsilon cos` primary command and `epsilon user-agent` alias both work identically!
    let cos_status = run_epsilon(&home, &sock, &["cos", "status", "--json"]).await;
    let ua_status = run_epsilon(&home, &sock, &["user-agent", "status", "--json"]).await;
    assert!(cos_status.status.success());
    assert!(ua_status.status.success());
    assert_eq!(cos_status.stdout, ua_status.stdout);

    let _ = daemon_child.kill().await;
    let _ = daemon_child.wait().await;
    let _ = stop_mock.send(());
}
