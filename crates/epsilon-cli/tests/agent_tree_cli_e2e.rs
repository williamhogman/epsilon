//! Hermetic CLI -> in-process stub-`ModelClient` daemon E2E tests for PR 3 of ADR 0028:
//! - Flagship `epsilon send <TARGET> [MESSAGE...]` (sync reply, `--` hyphenated prose, `--no-wait`)
//! - Top-level `epsilon spawn --parent`, `epsilon tree`, `epsilon digest`
//! - Complete `epsilon agent` subcommands (`branches`, `model`, `archive`, `kill`, `get`)
//! - `epsilon status` counting all live AgentTree nodes
//! - Bounded deprecation notices on compatibility aliases (`session`, `cos`, `swarm`)

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent};
use epsilon_daemon::{DaemonConfig, DaemonServer};
use epsilon_proto::TokenUsage;
use futures::stream;
use serde_json::Value;
use tempfile::TempDir;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

struct StubModel(String);

#[async_trait]
impl ModelClient for StubModel {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.0.clone(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage::default()),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

async fn run_cli(
    home: &Path,
    sock: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Output {
    let mut cmd = tokio::process::Command::new(epsilon_bin());
    for var in [
        "EPSILON_SOCK",
        "EPSILON_HOME",
        "EPSILON_SWARM",
        "EPSILON_AGENT",
        "EPSILON_SESSION",
        "EPSILON_SCOPE",
        "EPSILON_CALLER_TOKEN",
        "EPSILON_NODE",
        "EPSILON_MODEL",
        "EPSILON_SSH_BIN",
        "EPSILON_SUPPRESS_DEPRECATION",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_HOME", home);
    cmd.env("EPSILON_SOCK", sock);
    cmd.env("EPSILON_IROH_RELAY", "local");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.kill_on_drop(true).args(args);
    tokio::time::timeout(std::time::Duration::from_secs(30), cmd.output())
        .await
        .unwrap_or_else(|_| panic!("cli {:?} timed out after 30s", args))
        .expect("spawn epsilon cli")
}

async fn run_cli_ok(
    home: &Path,
    sock: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (String, String) {
    let out = run_cli(home, sock, args, extra_env).await;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "cli {:?} failed (status={}):\nstdout={}\nstderr={}",
        args,
        out.status,
        stdout,
        stderr,
    );
    (stdout, stderr)
}

async fn run_cli_json(
    home: &Path,
    sock: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Value {
    let (stdout, _stderr) = run_cli_ok(home, sock, args, extra_env).await;
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("cli {:?} did not emit valid JSON ({e}):\n{stdout}", args))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flagship_send_tree_spawn_digest_agent_lifecycle_and_deprecation_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModel("Hello from stub agent.".to_owned())));
    let daemon = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = daemon.socket_path().to_path_buf();

    // 1. Flagship `epsilon send / hello` cold-starts Root CoS and prints ONLY clean reply text.
    let (stdout, stderr) = run_cli_ok(&home, &sock, &["send", "/", "hello"], &[]).await;
    assert_eq!(stdout.trim(), "Hello from stub agent.");
    assert!(stderr.is_empty(), "unexpected stderr on send: {stderr}");

    // 2. Hyphenated prose after `--` works cleanly with `epsilon send / -- check --all`.
    let send_json = run_cli_json(
        &home,
        &sock,
        &["send", "/", "--json", "--", "check", "--all"],
        &[],
    )
    .await;
    assert_eq!(send_json["path"], "/");
    assert_eq!(send_json["status"], "completed");
    assert_eq!(send_json["reply"], "Hello from stub agent.");

    // 3. `epsilon spawn --parent / --name worker-1 --memory --new-board` spawns a child node.
    let spawned = run_cli_json(
        &home,
        &sock,
        &[
            "spawn",
            "--parent",
            "/",
            "--name",
            "worker-1",
            "--memory",
            "--new-board",
            "--json",
        ],
        &[],
    )
    .await;
    assert_eq!(spawned["path"], "/worker-1");
    assert_eq!(
        spawned["node"]["workspace_mode"], "isolated",
        "omitting --workspace under isolated Root `/` must default to isolated: {spawned}"
    );
    let worker_ws = spawned["node"]["workspace_path"]
        .as_str()
        .expect("worker workspace_path");
    assert!(
        worker_ws.contains("/scopes/")
            && worker_ws.ends_with("/workspace")
            && !worker_ws.contains("/scopes/user-agent/"),
        "expected isolated child scope workspace outside Root CoS home, got: {worker_ws}"
    );
    assert!(
        spawned["board_scope_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected lazy board attachment on spawn: {spawned}"
    );

    // Seed MEMORY.md for /worker-1 so we can verify `epsilon digest` renders `memory_summary`
    // and `--no-memory` omits it.
    let worker_id = spawned["node"]["id"].as_str().expect("worker agent id");
    let worker_mem_path = home
        .join("scopes")
        .join(worker_id)
        .join("memory")
        .join("MEMORY.md");
    std::fs::create_dir_all(worker_mem_path.parent().expect("mem parent")).expect("mkdir memory");
    std::fs::write(&worker_mem_path, "Worker-1 remembers PR 3 invariants.\n")
        .expect("write memory");

    // 4. `epsilon tree` renders Root + child with canonical paths, disposition, mode, and board handle.
    let (tree_out, _) = run_cli_ok(&home, &sock, &["tree"], &[]).await;
    assert!(
        tree_out.contains("/ ["),
        "expected root in tree:\n{tree_out}"
    );
    assert!(
        tree_out.contains("/worker-1 ["),
        "expected /worker-1 in tree:\n{tree_out}"
    );
    assert!(
        tree_out.contains("board=@worker-1"),
        "expected board handle in tree:\n{tree_out}"
    );

    // Subtree filter `epsilon tree /worker-1` returns just the subtree.
    let subtree_json = run_cli_json(&home, &sock, &["tree", "/worker-1", "--json"], &[]).await;
    assert_eq!(subtree_json["total"], 1);
    assert_eq!(subtree_json["nodes"][0]["path"], "/worker-1");

    // 5. `epsilon send /worker-1 --no-wait check repo` queues asynchronously.
    let (queued_out, _) = run_cli_ok(
        &home,
        &sock,
        &["send", "/worker-1", "--no-wait", "check", "repo"],
        &[],
    )
    .await;
    assert!(
        queued_out.starts_with("queued /worker-1 (session="),
        "unexpected --no-wait output: {queued_out}"
    );

    // 6. `epsilon digest` renders `memory_summary` (without bogus `model=-`) and `--no-memory` omits it.
    let (digest_out, _) = run_cli_ok(&home, &sock, &["digest"], &[]).await;
    assert!(
        digest_out.contains("digest /") && digest_out.contains("nodes:"),
        "unexpected digest output:\n{digest_out}"
    );
    assert!(
        !digest_out.contains("model=-"),
        "digest output must not print bogus `model=-`:\n{digest_out}"
    );
    assert!(
        digest_out.contains("memory: Worker-1 remembers PR 3 invariants."),
        "expected MEMORY.md excerpt in `epsilon digest` output:\n{digest_out}"
    );
    let (digest_no_mem_out, _) =
        run_cli_ok(&home, &sock, &["digest", "/worker-1", "--no-memory"], &[]).await;
    assert!(
        !digest_no_mem_out.contains("Worker-1 remembers PR 3 invariants."),
        "expected `--no-memory` to omit MEMORY.md excerpt:\n{digest_no_mem_out}"
    );
    let digest_child = run_cli_json(
        &home,
        &sock,
        &["digest", "/worker-1", "--no-memory", "--json"],
        &[],
    )
    .await;
    assert_eq!(digest_child["target"], "/worker-1");
    assert_eq!(digest_child["total_nodes"], 1);

    // 7. `epsilon status --json` counts live nodes from AgentTree (Root + worker-1, not just swarms).
    let status_json = run_cli_json(&home, &sock, &["status", "--json"], &[]).await;
    assert!(
        status_json["active_agents_total"].as_u64().unwrap_or(0) >= 2,
        "expected status to count Root + /worker-1 live agents: {status_json}"
    );

    // 8. `epsilon agent branches`, `model`, `archive`/`--unarchive`, and `kill` all work end-to-end.
    let branches = run_cli_json(&home, &sock, &["agent", "branches", "/", "--json"], &[]).await;
    assert_eq!(branches["path"], "/");
    assert!(
        branches["entries"]
            .as_array()
            .is_some_and(|e| !e.is_empty()),
        "expected non-empty branch entries after sending prompts: {branches}"
    );

    let model_out = run_cli_json(
        &home,
        &sock,
        &["agent", "model", "/worker-1", "gemini-4-pro", "--json"],
        &[],
    )
    .await;
    assert_eq!(model_out["path"], "/worker-1");
    assert_eq!(model_out["model"]["model"], "gemini-4-pro");

    let arch_out = run_cli_json(
        &home,
        &sock,
        &["agent", "archive", "/worker-1", "--json"],
        &[],
    )
    .await;
    assert_eq!(arch_out["archived"], true);
    let unarch_out = run_cli_json(
        &home,
        &sock,
        &["agent", "archive", "/worker-1", "--unarchive", "--json"],
        &[],
    )
    .await;
    assert_eq!(unarch_out["archived"], false);

    let kill_out = run_cli_json(&home, &sock, &["agent", "kill", "/worker-1", "--json"], &[]).await;
    assert_eq!(kill_out["path"], "/worker-1");

    // 9. Bounded deprecation notices on compatibility aliases (`session`):
    let (_sess_human, sess_stderr) = run_cli_ok(&home, &sock, &["session", "list"], &[]).await;
    assert!(
        sess_stderr.contains("compatibility alias"),
        "expected deprecation note on stderr in human mode, got: {sess_stderr}"
    );
    let (_sess_suppressed, suppressed_stderr) = run_cli_ok(
        &home,
        &sock,
        &["session", "list"],
        &[("EPSILON_SUPPRESS_DEPRECATION", "1")],
    )
    .await;
    assert!(
        suppressed_stderr.is_empty(),
        "expected EPSILON_SUPPRESS_DEPRECATION=1 to silence stderr, got: {suppressed_stderr}"
    );
    let (_sess_json, json_stderr) =
        run_cli_ok(&home, &sock, &["session", "list", "--json"], &[]).await;
    assert!(
        json_stderr.is_empty(),
        "expected --json to suppress deprecation stderr, got: {json_stderr}"
    );

    daemon.shutdown().await.expect("shutdown daemon");
}
