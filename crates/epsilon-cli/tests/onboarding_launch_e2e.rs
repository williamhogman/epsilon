//! Hermetic disposable `$EPSILON_HOME` E2E tests for Slice 5 launch ergonomics:
//! 1. One-command swarm launch (`epsilon swarm create --prompt` / `--prompt-file`) + fail-closed
//!    pre-creation validation (zero orphan swarms).
//! 2. Local-only `epsilon compute init` scaffolding, mode-0600 verification, `--force`, symlink
//!    refusal, and daemon `compute.providers` empty-state hint.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use epsilon_compute::{COMPUTE_CONFIG_SCHEMA_VERSION, ComputeConfig};
use epsilon_core::{
    Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use epsilon_daemon::{DaemonConfig, DaemonServer};
use epsilon_proto::TokenUsage;
use futures::stream;
use serde_json::Value;
use tempfile::TempDir;
use tokio::process::Command as TokioCommand;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

fn strip_hermetic_env(cmd: &mut TokioCommand) {
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if k.starts_with("EPSILON_")
            || k.starts_with("GEMINI_")
            || k.starts_with("GOOGLE_")
            || k.starts_with("OPENAI_")
            || k == "CLOUDSDK_CONFIG"
        {
            cmd.env_remove(&key);
        }
    }
    cmd.env("EPSILON_IROH_RELAY", "local");
}

fn epsilon_cmd(home: &Path, sock: &Path) -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut cmd);
    cmd.env("EPSILON_HOME", home);
    cmd.env("EPSILON_SOCK", sock);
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
                text: "acknowledged".to_owned(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 4,
                    total_tokens: 14,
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
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(100_000));
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient);
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(model)
            .with_enable_iroh_inbound_supervisor(false);
        let server = DaemonServer::bind(cfg).await.expect("bind daemon");
        let running = server.spawn();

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
            let _ = running.shutdown().await;
        }
    }
}

#[tokio::test]
async fn swarm_create_one_command_launch_posts_seq1_and_fails_closed_before_creating_orphan() {
    let daemon = IsolatedDaemon::start().await;

    // 1. Missing `--prompt-file` must fail closed BEFORE creating a swarm.
    let missing_file = daemon.home_dir.join("nonexistent-prompt.md");
    let out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "create",
            "Orphan Missing",
            "--repo",
            daemon.repo_dir.to_str().unwrap(),
            "--prompt-file",
            missing_file.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("run swarm create missing prompt-file");
    assert!(
        !out.status.success(),
        "missing --prompt-file must fail closed"
    );

    // 2. Empty `--prompt-file` must fail closed BEFORE creating a swarm.
    let empty_file = daemon.home_dir.join("empty-prompt.md");
    std::fs::write(&empty_file, "   \n\t\n").expect("write empty prompt file");
    let out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "create",
            "Orphan Empty File",
            "--repo",
            daemon.repo_dir.to_str().unwrap(),
            "--prompt-file",
            empty_file.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("run swarm create empty prompt-file");
    assert!(
        !out.status.success(),
        "empty --prompt-file must fail closed"
    );

    // 3. Whitespace-only `--prompt` must fail closed BEFORE creating a swarm.
    let out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "create",
            "Orphan Blank Inline",
            "--repo",
            daemon.repo_dir.to_str().unwrap(),
            "--prompt",
            "   ",
        ])
        .output()
        .await
        .expect("run swarm create blank prompt");
    assert!(!out.status.success(), "blank --prompt must fail closed");

    // Verify zero orphan swarms were created.
    let list_out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "list",
            "--include-archived",
            "--json",
        ])
        .output()
        .await
        .expect("agent list");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("parse agent list JSON");
    assert_eq!(
        list_json["swarms"].as_array().map(Vec::len),
        Some(0),
        "failed prompt validation must never create an orphan swarm: {list_json}"
    );

    // 4. `epsilon agent create "demo" --prompt "say hello" --json` creates swarm AND posts seq 1
    //    routed to `coordinator`, returning `initial_post` alongside `roster`.
    let inline_out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "create",
            "demo",
            "--id",
            "sw-inline",
            "--repo",
            daemon.repo_dir.to_str().unwrap(),
            "--prompt",
            "say hello",
            "--json",
        ])
        .output()
        .await
        .expect("swarm create --prompt --json");
    assert!(
        inline_out.status.success(),
        "swarm create --prompt failed: stderr={}",
        String::from_utf8_lossy(&inline_out.stderr)
    );
    let inline_json: Value =
        serde_json::from_slice(&inline_out.stdout).expect("parse swarm create JSON");
    assert_eq!(inline_json["roster"]["swarm_id"], "sw-inline");
    assert!(
        inline_json.get("initial_post").is_some(),
        "JSON output must include initial_post: {inline_json}"
    );
    assert_eq!(inline_json["initial_post"]["message"]["seq"], 1);
    assert_eq!(inline_json["initial_post"]["message"]["from"], "user");
    assert_eq!(inline_json["initial_post"]["message"]["body"], "say hello");
    let mentions = inline_json["initial_post"]["message"]["mentions"]
        .as_array()
        .expect("mentions array");
    assert!(
        mentions.iter().any(|m| m.as_str() == Some("coordinator")),
        "initial post must route to coordinator even without @coordinator in body: {inline_json}"
    );

    // Verify board tail shows seq 1 on the durable board.
    let tail_out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "board",
            "tail",
            "--swarm",
            "sw-inline",
            "--json",
        ])
        .output()
        .await
        .expect("board tail");
    assert!(tail_out.status.success());
    let tail_json: Value = serde_json::from_slice(&tail_out.stdout).expect("parse board tail JSON");
    let messages = tail_json["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["seq"], 1);
    assert_eq!(messages[0]["body"], "say hello");

    // 5. `--prompt-file` in human mode posts seq 1 and prints crisp actionable next steps.
    let prompt_file = daemon.home_dir.join("initial-task.md");
    std::fs::write(&prompt_file, "Investigate flaky test in crate foo\n")
        .expect("write prompt file");
    let file_out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "create",
            "file-demo",
            "--id",
            "sw-file",
            "--repo",
            daemon.repo_dir.to_str().unwrap(),
            "--prompt-file",
            prompt_file.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("agent create --prompt-file");
    assert!(
        file_out.status.success(),
        "agent create --prompt-file failed: stderr={}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let file_stdout = String::from_utf8_lossy(&file_out.stdout);
    for needle in [
        "created sw-file",
        "dispatched initial prompt to @coordinator (board #1)",
        "epsilon agent status --swarm sw-file",
        "epsilon board tail --swarm sw-file",
        "epsilon --swarm sw-file",
    ] {
        assert!(
            file_stdout.contains(needle),
            "expected '{needle}' in human output, got:\n{file_stdout}"
        );
    }

    // 6. Plain `agent create` without `--prompt` still prints helpful next steps and no dispatch line.
    let plain_out = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args([
            "--no-autostart",
            "agent",
            "create",
            "plain-demo",
            "--id",
            "sw-plain",
            "--repo",
            daemon.repo_dir.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("agent create plain");
    assert!(plain_out.status.success());
    let plain_stdout = String::from_utf8_lossy(&plain_out.stdout);
    assert!(!plain_stdout.contains("dispatched initial prompt"));
    for needle in [
        "epsilon agent status --swarm sw-plain",
        "epsilon board tail --swarm sw-plain",
        "epsilon --swarm sw-plain",
    ] {
        assert!(
            plain_stdout.contains(needle),
            "expected '{needle}' in plain output, got:\n{plain_stdout}"
        );
    }

    // 7. Top-level `--swarm` paired with a subcommand fails closed cleanly.
    let bad_root_swarm = epsilon_cmd(&daemon.home_dir, &daemon.socket_path)
        .args(["--no-autostart", "--swarm", "sw-inline", "agent", "list"])
        .output()
        .await
        .expect("root --swarm with subcommand");
    assert!(!bad_root_swarm.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_root_swarm.stderr);
    assert!(
        bad_stderr.contains("--swarm"),
        "expected --swarm guidance, got: {bad_stderr}"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn compute_init_e2e_scaffolds_isolated_config_without_daemon_and_enforces_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let sock = home.join("daemon.sock");
    let expected_path = home.join("config").join("compute.json");

    // 1. Run `epsilon compute init --json` with NO daemon running and `--no-autostart`.
    let out = epsilon_cmd(&home, &sock)
        .args(["--no-autostart", "compute", "init", "--json"])
        .output()
        .await
        .expect("run compute init");
    assert!(
        out.status.success(),
        "compute init must succeed without a daemon: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&out.stdout).expect("parse compute init JSON");
    assert_eq!(init_json["path"], expected_path.to_string_lossy().as_ref());
    assert_eq!(init_json["schema_version"], COMPUTE_CONFIG_SCHEMA_VERSION);
    assert_eq!(init_json["mode"], "0600");
    assert_eq!(init_json["overwritten"], false);

    // Verify mode 0600 and strict parsing with real `epsilon-compute` loader.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&expected_path)
            .expect("stat compute.json")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "compute.json must be mode 0600");
    }
    let parsed = ComputeConfig::load_from_path(&expected_path)
        .expect("scaffolded compute.json must load cleanly");
    assert_eq!(parsed.default_provider, None);
    assert!(!parsed.budget.owner_approved);
    assert!(parsed.providers.is_empty());

    // 2. Refuse overwrite without `--force`.
    let refuse_out = epsilon_cmd(&home, &sock)
        .args(["--no-autostart", "compute", "init"])
        .output()
        .await
        .expect("run second compute init");
    assert!(
        !refuse_out.status.success(),
        "compute init without --force must refuse overwrite"
    );
    let refuse_stderr = String::from_utf8_lossy(&refuse_out.stderr);
    assert!(
        refuse_stderr.contains("--force"),
        "expected --force hint, got: {refuse_stderr}"
    );

    // 3. Overwrite cleanly with `--force`.
    let force_out = epsilon_cmd(&home, &sock)
        .args(["--no-autostart", "compute", "init", "--force", "--json"])
        .output()
        .await
        .expect("run compute init --force");
    assert!(force_out.status.success());
    let force_json: Value =
        serde_json::from_slice(&force_out.stdout).expect("parse compute init --force JSON");
    assert_eq!(force_json["overwritten"], true);

    // 4. Custom `--path` writes valid mode-0600 config.
    let custom_path = tmp.path().join("custom-dir").join("my-compute.json");
    let custom_out = epsilon_cmd(&home, &sock)
        .args([
            "--no-autostart",
            "compute",
            "init",
            "--path",
            custom_path.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("run compute init --path");
    assert!(
        custom_out.status.success(),
        "compute init --path failed: stderr={}",
        String::from_utf8_lossy(&custom_out.stderr)
    );
    ComputeConfig::load_from_path(&custom_path).expect("custom compute.json must parse cleanly");

    // 5. Symlink target must fail closed even with `--force`.
    #[cfg(unix)]
    {
        let real_file = tmp.path().join("do-not-clobber.json");
        std::fs::write(&real_file, "{\"sentinel\":true}").expect("write sentinel");
        let link_path = tmp.path().join("symlink-compute.json");
        std::os::unix::fs::symlink(&real_file, &link_path).expect("create symlink");
        let sym_out = epsilon_cmd(&home, &sock)
            .args([
                "--no-autostart",
                "compute",
                "init",
                "--path",
                link_path.to_str().unwrap(),
                "--force",
            ])
            .output()
            .await
            .expect("run compute init symlink");
        assert!(
            !sym_out.status.success(),
            "compute init must refuse symlink target even with --force"
        );
        assert_eq!(
            std::fs::read_to_string(&real_file).expect("read sentinel"),
            "{\"sentinel\":true}",
            "symlink target must remain untouched"
        );
    }

    // 6. Start a daemon against `<home>` (which now contains `<home>/config/compute.json`) and
    //    verify `epsilon compute providers` loads cleanly and hints `epsilon compute init`.
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(200_000));
    let model: Arc<dyn ModelClient> = Arc::new(StubModelClient);
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_clock(clock)
        .with_model(model)
        .with_enable_iroh_inbound_supervisor(false);
    let server = DaemonServer::bind(cfg).await.expect("bind daemon");
    let running = server.spawn();

    let prov_out = epsilon_cmd(&home, &sock)
        .args(["--no-autostart", "compute", "providers"])
        .output()
        .await
        .expect("run compute providers");
    assert!(
        prov_out.status.success(),
        "compute providers failed: stderr={}",
        String::from_utf8_lossy(&prov_out.stderr)
    );
    let prov_stdout = String::from_utf8_lossy(&prov_out.stdout);
    assert!(
        prov_stdout.contains("epsilon compute init"),
        "expected empty-state hint pointing to `epsilon compute init`, got:\n{prov_stdout}"
    );

    let _ = running.shutdown().await;
}
