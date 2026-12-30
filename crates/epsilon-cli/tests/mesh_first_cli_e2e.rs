//! Real multi-node offline loopback `iroh` QUIC end-to-end CLI tests for Wave 3B
//! Mesh-First `DaemonTransport` (ADR 0024):
//! 1. Full mutating CLI workflow (`project create` -> `swarm create` -> `swarm add` ->
//!    `board post` -> `board tail` -> `swarm kill`) over native `/epsilon/rpc/1` QUIC.
//! 2. `$EPSILON_NODE` routing + `--local` escape hatch + target banner (and clean `--json`).
//! 3. Mesh-immutable `policy set` fail-closed guard (`[D68]`).
//! 4. Revoked peer surfaces `peer_revoked` (`-32043`), never `peer_unknown`.
//! 5. `status --all-nodes` and `mesh status` render `direct QUIC <N>ms` telemetry + revoked peer.
//! 6. TUI `DaemonTransportConnector` and WebUI `CliStreamConnector` over live `/epsilon/rpc/1`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use epsilon_cli::connect::DaemonEndpoints;
use epsilon_cli::ssh::{ReconnectPolicy, ReconnectingTransport};
use epsilon_cli::transport::{
    CliStreamConnector, DaemonTransport, DaemonTransportConnector, TargetSource,
};
use epsilon_daemon::RpcClient;
use epsilon_proto::TransportPath;
use epsilon_tui::{ConnectionTarget, TuiTransport};
use epsilon_web::DaemonStreamConnector;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command as TokioCommand};

const READINESS_TIMEOUT: Duration = Duration::from_secs(20);
const CMD_TIMEOUT: Duration = Duration::from_secs(25);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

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

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    #[cfg(unix)]
    async fn stop_with_sigterm(mut self) {
        if let Some(mut child) = self.child.take() {
            if let Some(pid) = child.id() {
                // SAFETY: `pid` is our own live child process spawned in this test.
                let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            }
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, child.wait()).await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

struct IsolatedNode {
    home: PathBuf,
    sock: PathBuf,
    guard: ChildGuard,
}

impl IsolatedNode {
    async fn spawn(root: &Path, name: &str) -> Self {
        let home = root.join(name);
        fs::create_dir_all(&home).expect("create node home");
        let env_path = home.join("daemon.env");
        fs::write(&env_path, "GEMINI_API_KEY=test-key\n").expect("write test daemon.env");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 test daemon.env");
        }
        let sock = home.join("daemon.sock");

        let mut cmd = TokioCommand::new(epsilon_bin());
        strip_hermetic_env(&mut cmd);
        cmd.arg("--home")
            .arg(&home)
            .arg("--sock")
            .arg(&sock)
            .arg("daemon")
            .arg("--iroh-relay")
            .arg("local")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn isolated daemon");
        let stdout = child.stdout.take().expect("daemon stdout");
        let mut reader = BufReader::new(stdout);
        let mut ready = String::new();
        tokio::time::timeout(READINESS_TIMEOUT, reader.read_line(&mut ready))
            .await
            .expect("daemon readiness timeout")
            .expect("read daemon readiness");
        assert!(
            ready.contains("listening"),
            "unexpected daemon readiness line: {ready}"
        );

        Self {
            home,
            sock,
            guard: ChildGuard::new(child),
        }
    }

    fn endpoints(&self) -> DaemonEndpoints {
        DaemonEndpoints::resolve_from(Some(&self.home), None, Some(&self.sock), None)
    }

    async fn run(&self, args: &[&str]) -> std::process::Output {
        self.run_with_env(&[], args).await
    }

    async fn run_with_env(
        &self,
        extra_env: &[(&str, &str)],
        args: &[&str],
    ) -> std::process::Output {
        let mut cmd = TokioCommand::new(epsilon_bin());
        strip_hermetic_env(&mut cmd);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.arg("--home")
            .arg(&self.home)
            .arg("--sock")
            .arg(&self.sock)
            .arg("--no-autostart")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        tokio::time::timeout(CMD_TIMEOUT, cmd.output())
            .await
            .expect("CLI command timeout")
            .expect("run CLI command")
    }

    async fn run_json(&self, args: &[&str]) -> Value {
        self.run_json_with_env(&[], args).await
    }

    async fn run_json_with_env(&self, extra_env: &[(&str, &str)], args: &[&str]) -> Value {
        let out = self.run_with_env(extra_env, args).await;
        assert!(
            out.status.success(),
            "CLI {:?} failed (status {:?})\nstdout: {}\nstderr: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
            panic!(
                "CLI {:?} returned non-JSON stdout ({err}): {}",
                args,
                String::from_utf8_lossy(&out.stdout)
            )
        })
    }

    async fn stop(self) {
        #[cfg(unix)]
        self.guard.stop_with_sigterm().await;
    }
}

fn first_bound_addr(status: &Value) -> String {
    status["bound_addrs"]
        .as_array()
        .and_then(|arr| arr.iter().find_map(Value::as_str))
        .expect("daemon mesh status must report at least one bound loopback UDP addr")
        .to_owned()
}

/// Mutually enroll and pair `joiner` with Root CA `root` over offline loopback UDP using the
/// real `epsilon mesh` CLI commands.
async fn enroll_and_pair_loopback(
    tmp: &Path,
    root: &IsolatedNode,
    root_cert_path: &Path,
    root_addr: &str,
    joiner: &IsolatedNode,
    joiner_label: &str,
) -> String {
    let joiner_status = joiner.run_json(&["mesh", "status", "--json"]).await;
    let joiner_peer = joiner_status["peer_id"]
        .as_str()
        .expect("joiner peer_id")
        .to_owned();

    let token_path = tmp.join(format!("{joiner_label}-invite.json"));
    let invite = root
        .run_json(&[
            "mesh",
            "invite",
            "--peer",
            &joiner_peer,
            "--label",
            joiner_label,
            "--tier",
            "dev-server",
            "--out",
            token_path.to_str().unwrap(),
            "--json",
        ])
        .await;
    let joiner_cert_path = tmp.join(format!("{joiner_label}-cert.json"));
    fs::write(
        &joiner_cert_path,
        serde_json::to_string_pretty(&invite["cert"]).expect("serialize joiner cert"),
    )
    .expect("write joiner cert");

    let joined = joiner
        .run_json(&[
            "mesh",
            "join",
            "--token-file",
            token_path.to_str().unwrap(),
            "--json",
        ])
        .await;
    assert_eq!(joined["peer_id"].as_str(), Some(joiner_peer.as_str()));
    let joiner_addr = first_bound_addr(&joined);

    // Pair joiner -> root and root -> joiner with their live loopback UDP addresses.
    let pair_root_on_joiner = joiner
        .run(&[
            "mesh",
            "pair",
            "--cert-file",
            root_cert_path.to_str().unwrap(),
            "--direct-addr",
            root_addr,
        ])
        .await;
    assert!(
        pair_root_on_joiner.status.success(),
        "joiner mesh pair failed: {}",
        String::from_utf8_lossy(&pair_root_on_joiner.stderr)
    );
    let pair_joiner_on_root = root
        .run(&[
            "mesh",
            "pair",
            "--cert-file",
            joiner_cert_path.to_str().unwrap(),
            "--direct-addr",
            &joiner_addr,
        ])
        .await;
    assert!(
        pair_joiner_on_root.status.success(),
        "root mesh pair failed: {}",
        String::from_utf8_lossy(&pair_joiner_on_root.stderr)
    );
    let pair_stdout = String::from_utf8_lossy(&pair_joiner_on_root.stdout);
    assert!(
        pair_stdout.contains(&format!("epsilon --node {joiner_label} status"))
            && pair_stdout.contains(&format!("export EPSILON_NODE={joiner_label}")),
        "mesh pair success output should highlight --node and EPSILON_NODE: {pair_stdout}"
    );

    joiner_peer
}

#[tokio::test]
async fn mesh_first_cli_mutating_env_policy_revoked_telemetry_and_connectors_e2e() {
    // Strip any host-swarm caller token before constructing in-process `DaemonTransport::IrohMesh`
    // connectors so tests run hermetically inside live Epsilon agent shells.
    // SAFETY: This integration test binary contains a single `#[tokio::test]` and no child
    // processes or concurrent env-reading tasks have been spawned yet.
    unsafe {
        std::env::remove_var("EPSILON_CALLER_TOKEN");
    }
    let tmp = TempDir::new().expect("tempdir");

    // Spin up 3 isolated loopback daemons: peer-a (OwnerDevice Root CA), peer-b (DevServer),
    // and revoked-box (to be revoked for PeerRevoked + status --all-nodes coverage).
    let peer_a = IsolatedNode::spawn(tmp.path(), "peer-a").await;
    let peer_b = IsolatedNode::spawn(tmp.path(), "peer-b").await;
    let peer_c = IsolatedNode::spawn(tmp.path(), "revoked-box").await;

    let init_a = peer_a
        .run_json(&["mesh", "init", "--label", "peer-a", "--json"])
        .await;
    let root_addr = first_bound_addr(&init_a);
    let root_cert_path = tmp.path().join("peer-a-cert.json");
    let status_a = peer_a.run_json(&["mesh", "status", "--json"]).await;
    fs::write(
        &root_cert_path,
        serde_json::to_string_pretty(&status_a["node_cert"]).expect("serialize root cert"),
    )
    .expect("write root cert");

    let _peer_b_id = enroll_and_pair_loopback(
        tmp.path(),
        &peer_a,
        &root_cert_path,
        &root_addr,
        &peer_b,
        "peer-b",
    )
    .await;
    let peer_c_id = enroll_and_pair_loopback(
        tmp.path(),
        &peer_a,
        &root_cert_path,
        &root_addr,
        &peer_c,
        "revoked-box",
    )
    .await;

    // Create a real git repository workspace on peer-b for swarm creation and worker spawning.
    let remote_repo = tmp.path().join("peer-b-repo");
    fs::create_dir_all(&remote_repo).expect("create peer-b repo dir");
    fs::write(remote_repo.join("README.md"), "# peer-b demo\n").expect("write readme");
    for git_args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Epsilon Test"][..],
        &["add", "README.md"][..],
        &["commit", "-m", "init"][..],
    ] {
        let status = std::process::Command::new("git")
            .current_dir(&remote_repo)
            .args(git_args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run git");
        assert!(status.success(), "git {git_args:?} failed");
    }
    let remote_repo_str = remote_repo.to_str().unwrap();

    // -------------------------------------------------------------------------
    // 1. Full mutating CLI workflow over native iroh `/epsilon/rpc/1`:
    //    project create -> swarm create -> swarm add -> board post -> board tail -> swarm kill
    // -------------------------------------------------------------------------
    let proj = peer_a
        .run_json(&[
            "--node",
            "peer-b",
            "project",
            "create",
            "demo",
            "--title",
            "Demo Project",
            "--repo",
            remote_repo_str,
            "--json",
        ])
        .await;
    assert_eq!(proj["project"]["slug"].as_str(), Some("demo"));

    let sw = peer_a
        .run_json(&[
            "--node",
            "peer-b",
            "agent",
            "create",
            "Remote Swarm",
            "--id",
            "sw-remote",
            "--project",
            "demo",
            "--json",
        ])
        .await;
    assert_eq!(sw["roster"]["swarm_id"].as_str(), Some("sw-remote"));

    let added = peer_a
        .run_json(&[
            "--node",
            "peer-b",
            "spawn",
            "--name",
            "worker-1",
            "--swarm",
            "sw-remote",
            "--workspace",
            "inherit",
            "--no-start",
            "--json",
        ])
        .await;
    assert!(
        added["member"]["name"].as_str() == Some("worker-1")
            || added["members"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|m| m["name"].as_str() == Some("worker-1"))),
        "expected worker-1 in swarm add response: {added}"
    );

    let posted = peer_a
        .run_json(&[
            "--node",
            "peer-b",
            "board",
            "post",
            "--swarm",
            "sw-remote",
            "--from",
            "coordinator",
            "Hello over native iroh QUIC",
            "--json",
        ])
        .await;
    assert!(
        posted["message"]["seq"].as_u64().is_some() || posted["entry"]["seq"].as_u64().is_some(),
        "expected seq in board post response: {posted}"
    );

    let tailed = peer_a
        .run_json(&[
            "--node",
            "peer-b",
            "board",
            "tail",
            "--swarm",
            "sw-remote",
            "--json",
        ])
        .await;
    let tailed_str = serde_json::to_string(&tailed).unwrap();
    assert!(
        tailed_str.contains("Hello over native iroh QUIC"),
        "remote board tail missing posted message: {tailed_str}"
    );

    // Also verify `policy show` succeeds over `--node`.
    let pol_show = peer_a
        .run_json(&["--node", "peer-b", "policy", "show", "--json"])
        .await;
    assert!(
        pol_show.get("policy").is_some(),
        "expected policy object from remote policy show: {pol_show}"
    );

    // -------------------------------------------------------------------------
    // 2. `$EPSILON_NODE` routing + `--local` escape hatch + target banner UX
    // -------------------------------------------------------------------------
    let env_agents = peer_a
        .run_json_with_env(&[("EPSILON_NODE", "peer-b")], &["agent", "list", "--json"])
        .await;
    assert!(
        env_agents["agents"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|a| a["swarm_id"].as_str() == Some("sw-remote"))),
        "EPSILON_NODE=peer-b agent list must route to peer-b: {env_agents}"
    );

    let local_agents = peer_a
        .run_json_with_env(
            &[("EPSILON_NODE", "peer-b")],
            &["--local", "agent", "list", "--json"],
        )
        .await;
    assert_eq!(
        local_agents["agents"].as_array().map(|arr| arr
            .iter()
            .filter(|a| a["swarm_id"].as_str() == Some("sw-remote"))
            .count()),
        Some(0),
        "EPSILON_NODE=peer-b --local agent list must route back to peer-a (0 sw-remote agents): {local_agents}"
    );

    // Human status via EPSILON_NODE prints target banner + escape hint; `--json` stays pure JSON.
    let env_status_human = peer_a
        .run_with_env(&[("EPSILON_NODE", "peer-b")], &["status"])
        .await;
    assert!(
        env_status_human.status.success(),
        "EPSILON_NODE=peer-b status failed: {}",
        String::from_utf8_lossy(&env_status_human.stderr)
    );
    let env_status_stdout = String::from_utf8_lossy(&env_status_human.stdout);
    assert!(
        env_status_stdout.contains("Target: mesh:peer-b")
            && env_status_stdout.contains("direct QUIC")
            && env_status_stdout.contains("from EPSILON_NODE; pass --local for this machine"),
        "expected mesh target banner + env escape hint:\n{env_status_stdout}"
    );
    let env_status_json = peer_a
        .run_json_with_env(&[("EPSILON_NODE", "peer-b")], &["status", "--json"])
        .await;
    assert_eq!(env_status_json["local_label"].as_str(), Some("peer-b"));

    // Finish mutating lifecycle: `agent kill` over `--node`.
    let killed = peer_a
        .run_json(&[
            "--node",
            "peer-b",
            "agent",
            "kill",
            "worker-1",
            "--swarm",
            "sw-remote",
            "--json",
        ])
        .await;
    assert!(
        killed.get("member").is_some() || killed.get("killed").is_some() || killed.is_object(),
        "expected kill response object: {killed}"
    );
    let peer_b_status = peer_b
        .run_json(&["agent", "status", "--swarm", "sw-remote", "--json"])
        .await;
    assert_eq!(
        peer_b_status["roster"]["members"]["worker-1"]["state"].as_str(),
        Some("killed"),
        "worker-1 must be killed directly on peer-b: {peer_b_status}"
    );

    // -------------------------------------------------------------------------
    // 3. `policy set` fails closed over `--node` and `$EPSILON_NODE` (`[D68]`)
    // -------------------------------------------------------------------------
    let pol_flag = peer_a
        .run(&["--node", "peer-b", "policy", "set", "--dev-server", "auto"])
        .await;
    assert!(
        !pol_flag.status.success(),
        "--node policy set must fail closed"
    );
    let pol_flag_err = String::from_utf8_lossy(&pol_flag.stderr);
    assert!(
        pol_flag_err.contains("[D68]") && pol_flag_err.contains("epsilon --ssh <host> policy set"),
        "expected actionable [D68] message: {pol_flag_err}"
    );

    let pol_env = peer_a
        .run_with_env(
            &[("EPSILON_NODE", "peer-b")],
            &["policy", "set", "--dev-server", "auto"],
        )
        .await;
    assert!(
        !pol_env.status.success(),
        "EPSILON_NODE policy set must fail closed"
    );
    let pol_env_err = String::from_utf8_lossy(&pol_env.stderr);
    assert!(
        pol_env_err.contains("[D68]") && pol_env_err.contains("--local"),
        "expected actionable [D68] + --local hint: {pol_env_err}"
    );

    // -------------------------------------------------------------------------
    // 4. Revoke `revoked-box` -> `--node revoked-box status` surfaces `PeerRevoked`
    // -------------------------------------------------------------------------
    let revoke_out = peer_a.run(&["mesh", "revoke", "--peer", &peer_c_id]).await;
    assert!(
        revoke_out.status.success(),
        "mesh revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    let revoked_status = peer_a.run(&["--node", "revoked-box", "status"]).await;
    assert!(
        !revoked_status.status.success(),
        "targeting revoked peer must fail closed"
    );
    let revoked_err = String::from_utf8_lossy(&revoked_status.stderr);
    assert!(
        revoked_err.contains("peer_revoked")
            && revoked_err.contains("-32043")
            && !revoked_err.contains("peer_unknown"),
        "revoked peer MUST surface PeerRevoked (-32043), never PeerUnknown: {revoked_err}"
    );

    // -------------------------------------------------------------------------
    // 5. `status --all-nodes` and `mesh status` render direct QUIC + RTT + revoked peer
    // -------------------------------------------------------------------------
    let all_nodes_out = peer_a.run(&["status", "--all-nodes"]).await;
    assert!(
        all_nodes_out.status.success(),
        "status --all-nodes failed: {}",
        String::from_utf8_lossy(&all_nodes_out.stderr)
    );
    let all_nodes_stdout = String::from_utf8_lossy(&all_nodes_out.stdout);
    assert!(
        all_nodes_stdout.contains("NODE")
            && all_nodes_stdout.contains("TIER")
            && all_nodes_stdout.contains("STATUS")
            && all_nodes_stdout.contains("TRANSPORT")
            && all_nodes_stdout.contains("VERSION")
            && all_nodes_stdout.contains("WORKLOAD"),
        "status --all-nodes missing telemetry columns:\n{all_nodes_stdout}"
    );
    assert!(
        all_nodes_stdout.contains("peer-b")
            && all_nodes_stdout.contains("direct QUIC")
            && all_nodes_stdout.contains("ms"),
        "status --all-nodes missing peer-b direct QUIC + RTT:\n{all_nodes_stdout}"
    );
    assert!(
        all_nodes_stdout.contains("revoked-box")
            && all_nodes_stdout.contains("revoked")
            && all_nodes_stdout.contains("unreachable"),
        "status --all-nodes missing revoked peer row:\n{all_nodes_stdout}"
    );

    let mesh_status_out = peer_a.run(&["mesh", "status"]).await;
    assert!(mesh_status_out.status.success());
    let mesh_status_stdout = String::from_utf8_lossy(&mesh_status_out.stdout);
    assert!(
        mesh_status_stdout.contains("WARNING: local relay mode")
            && mesh_status_stdout.contains("peer_health:")
            && mesh_status_stdout.contains("peer-b")
            && mesh_status_stdout.contains("direct QUIC")
            && mesh_status_stdout.contains("revoked-box")
            && mesh_status_stdout.contains("revoked"),
        "mesh status missing local-relay warning or per-peer health table:\n{mesh_status_stdout}"
    );

    // -------------------------------------------------------------------------
    // 6. TUI `DaemonTransportConnector` + WebUI `CliStreamConnector` live over `/epsilon/rpc/1`
    // -------------------------------------------------------------------------
    let mesh_transport = DaemonTransport::IrohMesh {
        endpoints: peer_a.endpoints(),
        autostart: false,
        node_selector: "peer-b".to_owned(),
        source: TargetSource::CliFlag,
    };

    let (tui_tx, tui_bridge) = ReconnectingTransport::connect(
        DaemonTransportConnector::new(mesh_transport.clone()),
        ReconnectPolicy::default(),
    )
    .await
    .expect("TUI DaemonTransportConnector must connect over iroh /epsilon/rpc/1");
    match tui_tx.status().target() {
        ConnectionTarget::Mesh {
            label,
            transport_path,
            rtt_ms,
            ..
        } => {
            assert_eq!(label, "peer-b");
            assert_eq!(*transport_path, TransportPath::DirectQuic);
            assert!(
                rtt_ms.is_some(),
                "expected live RTT telemetry in TUI target"
            );
        }
        other => panic!("expected ConnectionTarget::Mesh, got {other:?}"),
    }
    let tui_info = tui_tx
        .call("daemon.info", json!({}))
        .await
        .expect("TUI call daemon.info over iroh");
    assert_eq!(
        tui_info["home_dir"].as_str(),
        Some(peer_b.home.to_str().unwrap())
    );
    tui_bridge.shutdown();

    let web_connector = CliStreamConnector::new(mesh_transport);
    let web_stream = web_connector
        .open_stream()
        .await
        .expect("WebUI CliStreamConnector must open spliced /epsilon/rpc/1 stream");
    let web_rpc = RpcClient::connect_io(web_stream.reader, web_stream.writer);
    let web_info = web_rpc
        .call("daemon.info", json!({}))
        .await
        .expect("WebUI spliced stream daemon.info over iroh");
    assert_eq!(
        web_info["home_dir"].as_str(),
        Some(peer_b.home.to_str().unwrap())
    );
    drop(web_rpc);

    peer_c.stop().await;
    peer_b.stop().await;
    peer_a.stop().await;
}
