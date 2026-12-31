//! Isolated end-to-end CLI/daemon regression tests for standalone Solo `epsilon agent spawn`
//! skill-boot behavior vs. Swarm control (ADR 0020, ADR 0021, PR-02, PR-08).

use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use epsilon_daemon::{DaemonConfig, DaemonServer, SessionSummary};
use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, BootSkillSnapshot, SessionState, SwarmId,
    SwarmMember, WorkspaceMode,
};
use serde_json::Value;
use tokio::process::Command as TokioCommand;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

/// Inherited `EPSILON_*` environment variables stripped from every `epsilon` CLI subprocess so
/// running inside a live `epsilon` swarm session never talks to the host daemon or inherits host
/// swarm/agent/session/caller defaults.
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
    "EPSILON_PROJECT",
];

fn epsilon_tokio_cmd(home: &Path, sock: &Path) -> TokioCommand {
    let mut cmd = TokioCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local")
        .arg("--home")
        .arg(home)
        .arg("--sock")
        .arg(sock);
    cmd
}

/// Initialize a real local git repository so `swarm create` and `inherit` workspace tests execute
/// against a genuine repository.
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

/// Fail-closed counting model client verifying that ZERO provider requests occur during spawn
/// regressions.
#[derive(Default)]
struct ZeroCallModel {
    calls: AtomicUsize,
}

impl epsilon_core::ModelClient for ZeroCallModel {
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
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(epsilon_core::CoreError::Model(
                "provider calls are forbidden in agent_spawn_solo_skill_e2e".to_owned(),
            ))
        })
    }
}

async fn run_cli_json(home: &Path, sock: &Path, cwd: Option<&Path>, args: &[&str]) -> Value {
    let mut cmd = epsilon_tokio_cmd(home, sock);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd.args(args).output().await.expect("run epsilon cli");
    assert!(
        out.status.success(),
        "epsilon {:?} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "epsilon {:?} returned invalid JSON ({err}): {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

async fn run_cli_expect_err(home: &Path, sock: &Path, cwd: Option<&Path>, args: &[&str]) -> String {
    let mut cmd = epsilon_tokio_cmd(home, sock);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd.args(args).output().await.expect("run epsilon cli");
    assert!(
        !out.status.success(),
        "epsilon {:?} unexpectedly succeeded:\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_has_self_reflect_boot_skill(val: &Value) {
    let boot_skills: Vec<BootSkillSnapshot> = serde_json::from_value(
        val.get("boot_skills")
            .cloned()
            .expect("response must include boot_skills"),
    )
    .expect("valid BootSkillSnapshot list");
    assert_eq!(boot_skills.len(), 1, "expected exactly 1 boot skill");
    assert_eq!(boot_skills[0].skill_ref.to_string(), "builtin:self-reflect");
    boot_skills[0]
        .validate()
        .expect("BootSkillSnapshot must validate");
    assert!(!boot_skills[0].prompt_text.trim().is_empty());
}

#[tokio::test]
async fn solo_agent_spawn_skill_boot_isolated_inherit_none_fail_closed_and_swarm_control() {
    let home = tempfile::tempdir().expect("tempdir home");
    let global_cfg = tempfile::tempdir().expect("tempdir global config");
    let repo = tempfile::tempdir().expect("tempdir git repo");
    init_git_repo(repo.path());

    let model = Arc::new(ZeroCallModel::default());
    let cfg = DaemonConfig::for_home_dir(home.path())
        .with_global_config_dir(global_cfg.path())
        .with_model(Arc::clone(&model) as Arc<dyn epsilon_core::ModelClient>);
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    // 1a. Solo `--workspace isolated --skill builtin:self-reflect` WITHOUT `--no-start`.
    let iso_default = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--name",
            "solo-iso",
            "--workspace",
            "isolated",
            "--skill",
            "builtin:self-reflect",
            "--json",
        ],
    )
    .await;
    let iso_agent: AgentRecord =
        serde_json::from_value(iso_default["agent"].clone()).expect("iso agent");
    let iso_session: SessionSummary =
        serde_json::from_value(iso_default["session"].clone()).expect("iso session");
    assert_eq!(iso_agent.kind, AgentKind::Solo);
    assert_eq!(iso_agent.state, AgentLifecycleState::Idle);
    assert_eq!(iso_agent.workspace_mode, Some(WorkspaceMode::Isolated));
    assert_eq!(iso_session.state, SessionState::Idle);
    assert_eq!(iso_session.entries_count, 1); // Root SessionMeta entry only (zero turns).
    assert_has_self_reflect_boot_skill(&iso_default);
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);

    // 1b. Solo `--workspace isolated --skill builtin:self-reflect` WITH `--no-start`.
    let iso_no_start = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--name",
            "solo-iso-nostart",
            "--workspace",
            "isolated",
            "--skill",
            "builtin:self-reflect",
            "--no-start",
            "--json",
        ],
    )
    .await;
    let iso_ns_agent: AgentRecord =
        serde_json::from_value(iso_no_start["agent"].clone()).expect("iso nostart agent");
    let iso_ns_session: SessionSummary =
        serde_json::from_value(iso_no_start["session"].clone()).expect("iso nostart session");
    assert_eq!(iso_ns_agent.kind, AgentKind::Solo);
    assert_eq!(iso_ns_agent.state, AgentLifecycleState::Idle);
    assert_eq!(iso_ns_agent.workspace_mode, Some(WorkspaceMode::Isolated));
    assert_eq!(iso_ns_session.state, SessionState::Idle);
    assert_eq!(iso_ns_session.entries_count, 1); // Root SessionMeta entry only (zero turns).
    assert_has_self_reflect_boot_skill(&iso_no_start);
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);

    // 2a. Solo `--workspace inherit` resolves `workspace_path` from local cwd.
    let inherit_val = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--name",
            "solo-inherit",
            "--workspace",
            "inherit",
            "--skill",
            "builtin:self-reflect",
            "--json",
        ],
    )
    .await;
    let inherit_agent: AgentRecord =
        serde_json::from_value(inherit_val["agent"].clone()).expect("inherit agent");
    let inherit_session: SessionSummary =
        serde_json::from_value(inherit_val["session"].clone()).expect("inherit session");
    assert_eq!(inherit_agent.kind, AgentKind::Solo);
    assert_eq!(inherit_agent.state, AgentLifecycleState::Idle);
    assert_eq!(inherit_agent.workspace_mode, Some(WorkspaceMode::Inherit));
    assert_eq!(inherit_session.state, SessionState::Idle);
    assert_eq!(
        fs::canonicalize(&inherit_agent.workspace_path).expect("canonical inherit workspace"),
        fs::canonicalize(repo.path()).expect("canonical repo path"),
    );
    assert_has_self_reflect_boot_skill(&inherit_val);
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);

    // 2b. Solo `--workspace none` provisions a clean scratch workspace.
    let none_val = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--name",
            "solo-none",
            "--workspace",
            "none",
            "--skill",
            "builtin:self-reflect",
            "--json",
        ],
    )
    .await;
    let none_agent: AgentRecord =
        serde_json::from_value(none_val["agent"].clone()).expect("none agent");
    let none_session: SessionSummary =
        serde_json::from_value(none_val["session"].clone()).expect("none session");
    assert_eq!(none_agent.kind, AgentKind::Solo);
    assert_eq!(none_agent.state, AgentLifecycleState::Idle);
    assert_eq!(none_agent.workspace_mode, Some(WorkspaceMode::None));
    assert_eq!(none_session.state, SessionState::Idle);
    assert!(Path::new(&none_agent.workspace_path).is_dir());
    assert_has_self_reflect_boot_skill(&none_val);
    let _ = fs::remove_dir_all(&none_agent.workspace_path);
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);

    // 4a. Create a real local swarm for both cross-kind rejection and Swarm control checks.
    let repo_str = repo.path().to_string_lossy().into_owned();
    let swarm_created = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "create",
            "Control Swarm",
            "--id",
            "sw-ctrl",
            "--repo",
            &repo_str,
            "--json",
        ],
    )
    .await;
    assert_eq!(swarm_created["roster"]["swarm_id"], "sw-ctrl");

    // Record agent count before incompatible invocations so we verify zero side effects.
    let before_list = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &["agent", "list", "--json"],
    )
    .await;
    let before_count = before_list["agents"]
        .as_array()
        .expect("agents array")
        .len();

    // 3. Incompatible combinations MUST fail closed at the CLI boundary with non-zero exit code.
    let err_solo_swarm = run_cli_expect_err(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--kind",
            "solo",
            "--swarm",
            "sw-ctrl",
            "--name",
            "bad-cross",
            "--workspace",
            "isolated",
            "--json",
        ],
    )
    .await;
    assert!(
        err_solo_swarm.contains("--swarm"),
        "expected cross-kind --swarm error, got: {err_solo_swarm}"
    );

    let err_solo_brief = run_cli_expect_err(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--name",
            "bad-brief",
            "--workspace",
            "isolated",
            "--skill",
            "builtin:self-reflect",
            "--brief",
            "do work",
            "--json",
        ],
    )
    .await;
    assert!(
        err_solo_brief.contains("--brief"),
        "expected unsupported --brief error, got: {err_solo_brief}"
    );

    let err_solo_parent = run_cli_expect_err(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--name",
            "bad-parent",
            "--workspace",
            "isolated",
            "--skill",
            "builtin:self-reflect",
            "--parent",
            "mesh",
            "--json",
        ],
    )
    .await;
    assert!(
        err_solo_parent.contains("not found") && err_solo_parent.contains("mesh"),
        "expected fail-closed unknown --parent error, got: {err_solo_parent}"
    );

    let err_ua_swarm = run_cli_expect_err(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--kind",
            "user_agent",
            "--swarm",
            "sw-ctrl",
            "--json",
        ],
    )
    .await;
    assert!(
        err_ua_swarm.contains("--swarm"),
        "expected cross-kind user_agent --swarm error, got: {err_ua_swarm}"
    );

    let after_err_list = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &["agent", "list", "--json"],
    )
    .await;
    assert_eq!(
        after_err_list["agents"]
            .as_array()
            .expect("agents array")
            .len(),
        before_count,
        "fail-closed CLI rejections must not spawn any agents"
    );
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);

    // 4b. Swarm control: `epsilon agent spawn --swarm sw-ctrl --name sw-ctrl --workspace inherit
    //     --skill builtin:self-reflect --no-start --json` succeeds with SwarmMember + boot_skills.
    let swarm_spawn = run_cli_json(
        home.path(),
        &sock,
        Some(repo.path()),
        &[
            "agent",
            "spawn",
            "--swarm",
            "sw-ctrl",
            "--name",
            "sw-ctrl",
            "--workspace",
            "inherit",
            "--skill",
            "builtin:self-reflect",
            "--no-start",
            "--json",
        ],
    )
    .await;
    let sw_agent: AgentRecord =
        serde_json::from_value(swarm_spawn["agent"].clone()).expect("swarm agent");
    let sw_member: SwarmMember =
        serde_json::from_value(swarm_spawn["member"].clone()).expect("swarm member");
    assert_eq!(sw_agent.kind, AgentKind::SwarmMember);
    assert_eq!(sw_agent.swarm_id, Some(SwarmId::from("sw-ctrl")));
    assert_eq!(sw_member.name, "sw-ctrl");
    assert_has_self_reflect_boot_skill(&swarm_spawn);
    assert_eq!(
        model.calls.load(Ordering::SeqCst),
        0,
        "zero provider calls must occur across all solo and --no-start swarm spawns"
    );

    running.shutdown().await.expect("shutdown daemon");
}
