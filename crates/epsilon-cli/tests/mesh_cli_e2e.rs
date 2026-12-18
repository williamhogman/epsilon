//! Hermetic offline loopback end-to-end CLI tests for `epsilon mesh`
//! (`[D8]`, `[D59]`, `[D66]`, `[D67]`, `PR-08`, ADR 0019):
//! - Full 3-node (`laptop` OwnerDevice -> `dev-server` DevServer with `--can-enroll-ephemeral`
//!   -> `ephemeral-vm` EphemeralVm enrolled offline) CLI onboarding, pairing, listing, and
//!   cascading `epsilon mesh revoke`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command as TokioCommand};

const READINESS_TIMEOUT: Duration = Duration::from_secs(20);
const CMD_TIMEOUT: Duration = Duration::from_secs(20);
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
        let out = self.run(args).await;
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

#[tokio::test]
async fn three_node_mesh_cli_init_delegated_invite_pair_and_cascading_revoke_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let laptop = IsolatedNode::spawn(tmp.path(), "laptop").await;
    let dev = IsolatedNode::spawn(tmp.path(), "dev-server").await;
    let vm = IsolatedNode::spawn(tmp.path(), "ephemeral-vm").await;

    // 1. Initialize Root CA on laptop.
    let init = laptop
        .run_json(&[
            "mesh", "init", "--label", "laptop", "--ttl", "30d", "--json",
        ])
        .await;
    assert_eq!(init["iroh_listening"], true);
    let laptop_ca = init["mesh_ca_public_key_hex"].as_str().unwrap().to_owned();

    // Verify 0600 on mesh key/state files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["ca.key", "node.cert.json", "peers.json"] {
            let p = laptop.home.join("mesh").join(name);
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
        }
    }

    // 2. Discover PeerIds on dev-server and ephemeral-vm via `epsilon mesh status --json`.
    let dev_status = dev.run_json(&["mesh", "status", "--json"]).await;
    let dev_peer = dev_status["peer_id"].as_str().unwrap().to_owned();
    assert_eq!(dev_status["initialized"], false);

    let vm_status = vm.run_json(&["mesh", "status", "--json"]).await;
    let vm_peer = vm_status["peer_id"].as_str().unwrap().to_owned();
    assert_eq!(vm_status["initialized"], false);

    // 3. Laptop invites dev-server with `--can-enroll-ephemeral` writing token to a 0600 file.
    let dev_token_path = tmp.path().join("dev-invite.json");
    let dev_token_str = dev_token_path.to_str().unwrap();
    let invite_dev = laptop
        .run_json(&[
            "mesh",
            "invite",
            "--peer",
            &dev_peer,
            "--label",
            "dev-server",
            "--tier",
            "dev-server",
            "--can-enroll-ephemeral",
            "--project",
            "epsilon",
            "--ttl",
            "7d",
            "--out",
            dev_token_str,
            "--json",
        ])
        .await;
    assert_eq!(invite_dev["cert"]["claims"]["can_enroll_ephemeral"], true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dev_token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 4. dev-server joins using `--token-file`.
    let dev_join = dev
        .run_json(&["mesh", "join", "--token-file", dev_token_str, "--json"])
        .await;
    assert_eq!(dev_join["mesh_ca_public_key_hex"], laptop_ca);
    assert_eq!(dev_join["iroh_listening"], true);

    // 5. dev-server enrolls ephemeral-vm offline (laptop untouched!).
    let vm_token_path = tmp.path().join("vm-invite.json");
    let vm_token_str = vm_token_path.to_str().unwrap();
    let invite_vm = dev
        .run_json(&[
            "mesh",
            "invite",
            "--peer",
            &vm_peer,
            "--label",
            "ephemeral-vm",
            "--tier",
            "ephemeral-vm",
            "--project",
            "epsilon",
            "--ttl",
            "1h",
            "--out",
            vm_token_str,
            "--json",
        ])
        .await;
    assert_eq!(invite_vm["cert"]["claims"]["delegation_depth"], 1);
    assert_eq!(invite_vm["cert"]["claims"]["trust_tier"], "ephemeral_vm");

    // 6. ephemeral-vm joins using dev-server's delegated invite token.
    let vm_join = vm
        .run_json(&["mesh", "join", "--token-file", vm_token_str, "--json"])
        .await;
    assert_eq!(vm_join["mesh_ca_public_key_hex"], laptop_ca);
    assert_eq!(vm_join["iroh_listening"], true);
    let vm_addr = vm_join["bound_addrs"][0].as_str().unwrap().to_owned();

    // 7. Laptop pairs ephemeral-vm directly via `epsilon mesh pair --cert <JSON> --direct-addr <ADDR>`.
    let vm_cert_json = serde_json::to_string(&invite_vm["cert"]).unwrap();
    let pair_res = laptop
        .run_json(&[
            "mesh",
            "pair",
            "--cert",
            &vm_cert_json,
            "--direct-addr",
            &vm_addr,
            "--json",
        ])
        .await;
    assert_eq!(pair_res["peer"]["peer_id"], vm_peer);
    assert_eq!(pair_res["peer"]["revoked"], false);

    // 8. Laptop lists peers -> both dev-server and ephemeral-vm are active.
    let list_before = laptop.run_json(&["mesh", "list", "--json"]).await;
    assert_eq!(list_before["peer_count"], 2);
    assert_eq!(list_before["revoked_count"], 0);

    // 9. Laptop runs cascading `epsilon mesh revoke --peer <dev_peer>`!
    let revoke_res = laptop
        .run_json(&["mesh", "revoke", "--peer", &dev_peer, "--json"])
        .await;
    let affected: Vec<String> =
        serde_json::from_value(revoke_res["affected_peers"].clone()).unwrap();
    assert!(affected.contains(&dev_peer));
    assert!(affected.contains(&vm_peer));

    let list_after = laptop.run_json(&["mesh", "list", "--json"]).await;
    assert_eq!(list_after["revoked_count"], 2);
    for peer in list_after["peers"].as_array().unwrap() {
        assert_eq!(peer["revoked"], true);
    }

    // 10. Attempting to re-pair the cascaded ephemeral-vm fails closed with non-zero exit!
    let re_pair = laptop
        .run(&[
            "mesh",
            "pair",
            "--cert",
            &vm_cert_json,
            "--direct-addr",
            &vm_addr,
            "--json",
        ])
        .await;
    assert!(
        !re_pair.status.success(),
        "re-pairing cascaded revoked ephemeral-vm must fail closed"
    );

    vm.stop().await;
    dev.stop().await;
    laptop.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn one_command_mesh_pair_ssh_mutual_mtls_and_self_pair_rejection_e2e() {
    use epsilon_daemon::RpcClient;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let laptop = IsolatedNode::spawn(tmp.path(), "laptop").await;
    let dev = IsolatedNode::spawn(tmp.path(), "dev-server").await;

    // 1. Verify `daemon.info` reports `iroh_relay_mode == "local"` and `mesh status` displays it.
    let laptop_rpc = RpcClient::connect_unix(&laptop.sock)
        .await
        .expect("connect laptop rpc");
    let dev_rpc = RpcClient::connect_unix(&dev.sock)
        .await
        .expect("connect dev rpc");
    let laptop_info = laptop_rpc
        .call("daemon.info", json!({}))
        .await
        .expect("laptop daemon.info");
    assert_eq!(laptop_info["iroh_relay_mode"], json!("local"));

    let status_human = laptop.run(&["mesh", "status"]).await;
    assert!(status_human.status.success());
    let status_stdout = String::from_utf8_lossy(&status_human.stdout);
    assert!(
        status_stdout.contains("iroh_relay_mode: local")
            && status_stdout.contains("relay_url: none"),
        "expected relay info in mesh status output:
{status_stdout}"
    );

    // 2. Initialize Personal Mesh Root CA strictly on `laptop`.
    let init = laptop
        .run_json(&[
            "mesh", "init", "--label", "laptop", "--ttl", "30d", "--json",
        ])
        .await;
    let laptop_peer = init["peer_id"].as_str().unwrap().to_owned();
    assert_eq!(init["iroh_relay_mode"], json!("local"));

    // 3. Create mock `EPSILON_SSH_BIN` script verifying `-p 2222 -l ops -- mock-dev-server` placement
    //    strictly before `--` and bridging stdio to `dev-server`'s local Unix socket!
    let mock_ssh_dev = tmp.path().join("mock-ssh-dev.sh");
    let dev_script = format!(
        r#"#!/bin/sh
set -eu
if [ "$1" != "-T" ] || [ "$2" != "-p" ] || [ "$3" != "2222" ] || [ "$4" != "-l" ] || [ "$5" != "ops" ] || [ "$6" != "--" ] || [ "$7" != "mock-dev-server" ]; then
  echo "unexpected ssh args: $*" >&2
  exit 99
fi
shift 7
if [ "$1" != "epsilon" ] || [ "$2" != "attach" ] || [ "$3" != "--stdio" ]; then
  echo "unexpected remote cmd: $*" >&2
  exit 98
fi
exec '{}' --home '{}' --sock '{}' attach --stdio
"#,
        epsilon_bin(),
        dev.home.display(),
        dev.sock.display(),
    );
    fs::write(&mock_ssh_dev, dev_script).expect("write mock-ssh-dev");
    fs::set_permissions(&mock_ssh_dev, fs::Permissions::from_mode(0o755))
        .expect("chmod mock-ssh-dev");

    // 4. Run 1-command `epsilon mesh pair --ssh mock-dev-server ...`!
    let pair_out = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", mock_ssh_dev.to_str().unwrap())],
            &[
                "mesh",
                "pair",
                "--ssh",
                "mock-dev-server",
                "--label",
                "dev-server",
                "--can-enroll-ephemeral",
                "--ssh-port",
                "2222",
                "--ssh-user",
                "ops",
                "--json",
            ],
        )
        .await;
    assert!(
        pair_out.status.success(),
        "1-command mesh pair --ssh failed (status {:?})
stdout: {}
stderr: {}",
        pair_out.status,
        String::from_utf8_lossy(&pair_out.stdout),
        String::from_utf8_lossy(&pair_out.stderr),
    );
    let pair_json: Value = serde_json::from_slice(&pair_out.stdout).expect("parse pair JSON");
    assert_eq!(pair_json["local_peer_id"], json!(laptop_peer));
    let dev_peer = pair_json["remote_peer_id"].as_str().unwrap().to_owned();
    assert_ne!(dev_peer, laptop_peer);
    assert_eq!(pair_json["remote_label"], json!("dev-server"));
    assert_eq!(pair_json["trust_tier"], json!("dev_server"));
    assert_eq!(pair_json["can_enroll_ephemeral"], json!(true));
    assert_eq!(
        pair_json["verified"],
        json!(true),
        "live mutual mTLS QUIC verification must succeed: {pair_json}"
    );
    assert!(
        !pair_json["local_direct_addrs"]
            .as_array()
            .unwrap()
            .is_empty(),
        "local_direct_addrs must be non-empty"
    );
    assert!(
        !pair_json["remote_direct_addrs"]
            .as_array()
            .unwrap()
            .is_empty(),
        "remote_direct_addrs must be non-empty"
    );

    // 5. Verify BOTH daemons list each other with concrete `direct_addrs` AND `ca.key` stayed local!
    let laptop_list = laptop.run_json(&["mesh", "list", "--json"]).await;
    assert_eq!(laptop_list["peer_count"], json!(1));
    let laptop_peer_rec = &laptop_list["peers"][0];
    assert_eq!(laptop_peer_rec["peer_id"], json!(dev_peer));
    assert_eq!(laptop_peer_rec["label"], json!("dev-server"));
    assert_eq!(laptop_peer_rec["trust_tier"], json!("dev_server"));
    assert_eq!(laptop_peer_rec["can_enroll_ephemeral"], json!(true));
    assert!(
        !laptop_peer_rec["direct_addrs"]
            .as_array()
            .unwrap()
            .is_empty(),
        "laptop must have dev-server's concrete direct_addrs"
    );

    let dev_list = dev.run_json(&["mesh", "list", "--json"]).await;
    assert_eq!(dev_list["peer_count"], json!(1));
    let dev_peer_rec = &dev_list["peers"][0];
    assert_eq!(dev_peer_rec["peer_id"], json!(laptop_peer));
    assert_eq!(dev_peer_rec["label"], json!("laptop"));
    assert_eq!(dev_peer_rec["trust_tier"], json!("owner_device"));
    assert!(
        !dev_peer_rec["direct_addrs"].as_array().unwrap().is_empty(),
        "dev-server must have laptop's concrete direct_addrs"
    );

    let dev_status = dev.run_json(&["mesh", "status", "--json"]).await;
    assert_eq!(dev_status["initialized"], json!(true));
    assert_eq!(
        dev_status["has_root_ca"],
        json!(false),
        "ca.key must NEVER leave the local OwnerDevice!"
    );
    assert!(
        !dev.home.join("mesh").join("ca.key").exists(),
        "dev-server must NOT have mesh/ca.key on disk"
    );

    // 6. Confirm live mutual mTLS QUIC `mesh.gateway.proxy` (`daemon.info`) succeeds end-to-end
    //    with ZERO manual `mesh.gateway.poll` calls (served automatically by the background
    //    `iroh` inbound supervisor)!
    let proxy_res = laptop_rpc
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": dev_peer,
                "method": "daemon.info",
                "params": {},
                "timeout_ms": 5000,
            }),
        )
        .await
        .expect("live mesh.gateway.proxy daemon.info must succeed over mutual mTLS QUIC");
    assert_eq!(proxy_res["peer_id"], json!(dev_peer));
    assert_eq!(proxy_res["method"], json!("daemon.info"));
    assert_eq!(
        proxy_res["result"]["iroh_relay_mode"],
        json!("local"),
        "proxied daemon.info must reflect remote dev-server"
    );

    // 7. Self-pairing (mock SSH pointing back to `laptop`'s own socket) MUST fail closed!
    let mock_ssh_self = tmp.path().join("mock-ssh-self.sh");
    let self_script = format!(
        "#!/bin/sh\nexec '{}' --home '{}' --sock '{}' attach --stdio\n",
        epsilon_bin(),
        laptop.home.display(),
        laptop.sock.display(),
    );
    fs::write(&mock_ssh_self, self_script).expect("write mock-ssh-self");
    fs::set_permissions(&mock_ssh_self, fs::Permissions::from_mode(0o755))
        .expect("chmod mock-ssh-self");

    let self_pair = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", mock_ssh_self.to_str().unwrap())],
            &["mesh", "pair", "--ssh", "self-loop", "--json"],
        )
        .await;
    assert!(!self_pair.status.success(), "self-pairing MUST fail closed");
    let self_stderr = String::from_utf8_lossy(&self_pair.stderr);
    assert!(
        self_stderr.contains("refusing to pair node with itself"),
        "expected self-pair rejection message, got: {self_stderr}"
    );

    // 8. Missing both `--ssh` and `--cert/--cert-file`, or mixing `--cert` with SSH-only flags, fails closed!
    let missing_mode = laptop.run(&["mesh", "pair"]).await;
    assert!(!missing_mode.status.success());

    let mixed_flags = laptop
        .run(&["mesh", "pair", "--cert", "{}", "--can-enroll-ephemeral"])
        .await;
    assert!(!mixed_flags.status.success());
    assert!(
        String::from_utf8_lossy(&mixed_flags.stderr)
            .contains("can only be used with 1-command `--ssh <host>` mutual pairing")
    );

    // 9. Pairing against a remote node that already owns its own Root CA MUST fail closed BEFORE
    //    calling local `mesh.invite` (leaving laptop's peer_count unchanged at 1)!
    let rogue_ca_node = IsolatedNode::spawn(tmp.path(), "other-root-ca").await;
    let _ = rogue_ca_node
        .run_json(&["mesh", "init", "--label", "other-root-ca", "--json"])
        .await;
    let mock_ssh_rogue = tmp.path().join("mock-ssh-rogue.sh");
    let rogue_script = format!(
        "#!/bin/sh\nexec '{}' --home '{}' --sock '{}' attach --stdio\n",
        epsilon_bin(),
        rogue_ca_node.home.display(),
        rogue_ca_node.sock.display(),
    );
    fs::write(&mock_ssh_rogue, rogue_script).expect("write mock-ssh-rogue");
    fs::set_permissions(&mock_ssh_rogue, fs::Permissions::from_mode(0o755))
        .expect("chmod mock-ssh-rogue");

    let rogue_pair = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", mock_ssh_rogue.to_str().unwrap())],
            &["mesh", "pair", "--ssh", "other-ca-host", "--json"],
        )
        .await;
    assert!(
        !rogue_pair.status.success(),
        "pairing against remote Root CA must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&rogue_pair.stderr)
            .contains("remote node already owns a Personal Mesh Root CA"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&rogue_pair.stderr)
    );
    let laptop_list_after_rogue = laptop.run_json(&["mesh", "list", "--json"]).await;
    assert_eq!(
        laptop_list_after_rogue["peer_count"],
        json!(1),
        "failed pre-check must not leave an orphan peer entry on local daemon"
    );

    rogue_ca_node.stop().await;
    drop(laptop_rpc);
    drop(dev_rpc);
    dev.stop().await;
    laptop.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_upgrade_preserves_iroh_relay_mode_and_rejects_invalid_flag() {
    use epsilon_daemon::RpcClient;
    use serde_json::json;

    let tmp = TempDir::new().expect("tempdir");
    let node = IsolatedNode::spawn(tmp.path(), "upgrade-relay").await;

    // 1. Invalid `--iroh-relay` fails closed at preflight without touching the running daemon!
    let bad_upgrade = node
        .run(&[
            "daemon",
            "upgrade",
            "--binary",
            epsilon_bin(),
            "--iroh-relay",
            "ftp://invalid.example",
        ])
        .await;
    assert!(!bad_upgrade.status.success());

    // 2. Run `epsilon daemon upgrade` with NO `EPSILON_IROH_RELAY` env var and NO `--iroh-relay` flag:
    //    must preserve the running daemon's `iroh_relay_mode == "local"` (`[D8]`)!
    let mut upgrade_cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut upgrade_cmd);
    upgrade_cmd.env_remove("EPSILON_IROH_RELAY");
    upgrade_cmd
        .arg("--home")
        .arg(&node.home)
        .arg("--sock")
        .arg(&node.sock)
        .args([
            "daemon",
            "upgrade",
            "--binary",
            epsilon_bin(),
            "--drain-timeout",
            "5s",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let upgrade_out = tokio::time::timeout(CMD_TIMEOUT, upgrade_cmd.output())
        .await
        .expect("upgrade timeout")
        .expect("run upgrade");
    assert!(
        upgrade_out.status.success(),
        "upgrade failed: stdout={} stderr={}",
        String::from_utf8_lossy(&upgrade_out.stdout),
        String::from_utf8_lossy(&upgrade_out.stderr),
    );
    let summary: Value = serde_json::from_slice(&upgrade_out.stdout).expect("upgrade json");
    assert_eq!(
        summary["iroh_relay_mode"],
        json!("local"),
        "upgrade must preserve running daemon's iroh_relay_mode when neither CLI nor env overrides it"
    );

    let rpc = RpcClient::connect_unix(&node.sock)
        .await
        .expect("connect upgraded daemon");
    let info = rpc
        .call("daemon.info", json!({}))
        .await
        .expect("daemon.info");
    assert_eq!(info["iroh_relay_mode"], json!("local"));
    drop(rpc);

    // Stop upgraded replacement daemon cleanly.
    let stop_out = node.run(&["daemon", "stop"]).await;
    assert!(stop_out.status.success());
    node.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mesh_bootstrap_ssh_pipes_0600_env_on_stdin_and_pairs_with_live_mtls_e2e() {
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let laptop = IsolatedNode::spawn(tmp.path(), "laptop-bootstrap").await;
    let remote = IsolatedNode::spawn(tmp.path(), "remote-vm").await;

    // 1. Initialize Root CA strictly on laptop and query remote VM's real PeerId.
    let init = laptop
        .run_json(&[
            "mesh", "init", "--label", "laptop", "--ttl", "30d", "--json",
        ])
        .await;
    let laptop_peer = init["peer_id"].as_str().unwrap().to_owned();
    let remote_status = remote.run_json(&["mesh", "status", "--json"]).await;
    let remote_peer = remote_status["peer_id"].as_str().unwrap().to_owned();

    // 2. Prepare a local mode-0600 env file containing a unique test sentinel.
    let secret_sentinel = "TEST_SECRET_VALUE_NEVER_IN_ARGV_9f8e7d";
    let env_file = tmp.path().join("vm-secrets.env");
    fs::write(
        &env_file,
        format!("GEMINI_API_KEY={secret_sentinel}\nEPSILON_IROH_RELAY=local\n"),
    )
    .expect("write env file");
    fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    // 3. Create fake EPSILON_SSH_BIN recording argv and stdin for Steps 1..3.
    let log_dir = tmp.path().join("ssh-logs");
    fs::create_dir_all(&log_dir).expect("create log dir");
    let mock_ssh = tmp.path().join("mock-ssh-bootstrap.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG_DIR='{log_dir}'
printf '%s\n' "$*" >> "$LOG_DIR/all_argv.log"

# Verify fail-closed SSH prefix up to `-- fakehost`.
if [ "$1" = "-T" ] && [ "$2" = "-o" ] && [ "$3" = "BatchMode=yes" ] && [ "$4" = "--" ] && [ "$5" = "fakehost" ]; then
  shift 5
elif [ "$1" = "-T" ] && [ "$2" = "--" ] && [ "$3" = "fakehost" ]; then
  shift 3
else
  echo "unexpected ssh prefix: $*" >&2
  exit 99
fi

case "$1" in
  "sh -s -- '"*"'")
    printf '%s' "$1" > "$LOG_DIR/step1_cmd.txt"
    cat > "$LOG_DIR/step1_stdin.sh"
    exit 0
    ;;
  *"exec epsilon daemon install"*)
    printf '%s' "$1" > "$LOG_DIR/step2_cmd.txt"
    cat > "$LOG_DIR/step2_stdin.env"
    printf '{{"service_active":true,"iroh_listening":true,"service_scope":"user","linger_enabled":true,"peer_id":"{remote_peer}"}}\n'
    exit 0
    ;;
esac

if [ "$1" = "epsilon" ] && [ "${{2:-}}" = "attach" ] && [ "${{3:-}}" = "--stdio" ]; then
  exec '{epsilon_bin}' --home '{remote_home}' --sock '{remote_sock}' attach --stdio
fi

echo "unexpected remote command: $*" >&2
exit 97
"#,
        log_dir = log_dir.display(),
        epsilon_bin = epsilon_bin(),
        remote_home = remote.home.display(),
        remote_sock = remote.sock.display(),
        remote_peer = remote_peer,
    );
    fs::write(&mock_ssh, script).expect("write mock ssh");
    fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755)).expect("chmod mock ssh");

    // 4. Execute 1-command `epsilon --ssh fakehost mesh bootstrap ...` with `?ref=main` to verify
    //    POSIX single-quoting protects `?` from remote login shell globbing.
    let out = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", mock_ssh.to_str().unwrap())],
            &[
                "--ssh",
                "fakehost",
                "mesh",
                "bootstrap",
                "--flake",
                "github:example/epsilon?ref=main",
                "--label",
                "vm-bootstrapped",
                "--tier",
                "dev-server",
                "--can-enroll-ephemeral",
                "--env-file",
                env_file.to_str().unwrap(),
                "--force-env",
                "--json",
            ],
        )
        .await;
    assert!(
        out.status.success(),
        "mesh bootstrap failed (status {:?})\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let summary: Value = serde_json::from_slice(&out.stdout).expect("parse bootstrap JSON");
    assert_eq!(summary["mode"], json!("remote"));
    assert_eq!(summary["flake"], json!("github:example/epsilon?ref=main"));
    assert_eq!(summary["env_streamed"], json!(true));
    assert_eq!(summary["verified"], json!(true));
    assert_eq!(summary["pair"]["local_peer_id"], json!(laptop_peer));
    assert_eq!(summary["pair"]["remote_peer_id"], json!(remote_peer));
    assert_eq!(summary["pair"]["remote_label"], json!("vm-bootstrapped"));
    assert_eq!(summary["pair"]["trust_tier"], json!("dev_server"));
    assert_eq!(summary["pair"]["can_enroll_ephemeral"], json!(true));
    assert!(
        summary["inbound_policy_hint"]
            .as_str()
            .unwrap_or("")
            .contains("policy set")
    );

    // 5. Verify Step 1 single-quoted the flake ref cleanly, and Step 2 streamed secrets
    //    strictly on stdin with ZERO secret leakage into ANY argv!
    let all_argv = fs::read_to_string(log_dir.join("all_argv.log")).expect("read all_argv");
    assert!(
        !all_argv.contains(secret_sentinel),
        "secret must NEVER appear in SSH argv: {all_argv}"
    );
    assert_eq!(
        fs::read_to_string(log_dir.join("step1_cmd.txt")).expect("step1 cmd"),
        "sh -s -- 'github:example/epsilon?ref=main'"
    );
    let step1_stdin = fs::read_to_string(log_dir.join("step1_stdin.sh")).expect("step1 stdin");
    assert!(step1_stdin.contains("FLAKE_REF=\"$1\""));
    assert!(step1_stdin.contains("profile remove --regex"));
    assert!(step1_stdin.contains("profile add"));

    let step2_cmd = fs::read_to_string(log_dir.join("step2_cmd.txt")).expect("step2 cmd");
    assert!(step2_cmd.contains("--env-stdin"));
    assert!(step2_cmd.contains("--force-env"));
    assert!(step2_cmd.contains("--json"));
    assert!(!step2_cmd.contains(secret_sentinel));

    let step2_stdin = fs::read_to_string(log_dir.join("step2_stdin.env")).expect("step2 stdin");
    assert!(
        step2_stdin.contains(secret_sentinel),
        "0600 env file bytes must be piped verbatim over SSH stdin"
    );

    // 6. Verify receiver inbound-policy.json was NOT silently changed to auto.
    assert!(
        !remote.home.join("inbound-policy.json").exists(),
        "bootstrap must never silently modify receiver inbound-policy.json"
    );

    remote.stop().await;
    laptop.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mesh_bootstrap_ssh_rejects_0644_env_file_and_metachar_flake_before_spawning_ssh() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let laptop = IsolatedNode::spawn(tmp.path(), "laptop-preflight").await;
    let _ = laptop
        .run_json(&[
            "mesh", "init", "--label", "laptop", "--ttl", "30d", "--json",
        ])
        .await;

    let marker = tmp.path().join("ssh_was_spawned");
    let sentinel_ssh = tmp.path().join("sentinel-ssh.sh");
    fs::write(
        &sentinel_ssh,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
    )
    .expect("write sentinel ssh");
    fs::set_permissions(&sentinel_ssh, fs::Permissions::from_mode(0o755))
        .expect("chmod sentinel ssh");

    // 1. 0644 `--env-file` fails closed before SSH is ever spawned.
    let bad_env = tmp.path().join("open.env");
    fs::write(&bad_env, "GEMINI_API_KEY=dummy\n").expect("write bad env");
    fs::set_permissions(&bad_env, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let out_env = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", sentinel_ssh.to_str().unwrap())],
            &[
                "--ssh",
                "fakehost",
                "mesh",
                "bootstrap",
                "--flake",
                "github:example/epsilon",
                "--env-file",
                bad_env.to_str().unwrap(),
            ],
        )
        .await;
    assert!(!out_env.status.success(), "0644 env file must fail closed");
    assert!(
        String::from_utf8_lossy(&out_env.stderr).contains("0644"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out_env.stderr)
    );
    assert!(
        !marker.exists(),
        "SSH must NOT be spawned when 0644 --env-file preflight fails"
    );

    // 2. Shell metacharacter in `--flake` fails closed before SSH is ever spawned.
    let out_flake = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", sentinel_ssh.to_str().unwrap())],
            &[
                "--ssh",
                "fakehost",
                "mesh",
                "bootstrap",
                "--flake",
                "github:example/epsilon;id",
            ],
        )
        .await;
    assert!(
        !out_flake.status.success(),
        "shell metacharacter --flake must fail closed"
    );
    assert!(
        !marker.exists(),
        "SSH must NOT be spawned when --flake preflight fails"
    );

    // 3. `--service system` over `--ssh` fails closed before SSH is spawned (prevents pairing wrong daemon).
    let out_system = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", sentinel_ssh.to_str().unwrap())],
            &[
                "--ssh",
                "fakehost",
                "mesh",
                "bootstrap",
                "--flake",
                "github:example/epsilon",
                "--service",
                "system",
            ],
        )
        .await;
    assert!(
        !out_system.status.success(),
        "--ssh + --service system must fail closed"
    );
    assert!(
        !marker.exists(),
        "SSH must NOT be spawned when --service system over --ssh fails preflight"
    );

    // 4. Conflicting stdin consumers on `--local` fail closed immediately.
    let out_stdin_conflict = laptop
        .run(&[
            "mesh",
            "bootstrap",
            "--local",
            "--env-stdin",
            "--token-file",
            "-",
            "--dry-run",
        ])
        .await;
    assert!(
        !out_stdin_conflict.status.success(),
        "conflicting stdin consumers must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&out_stdin_conflict.stderr).contains("conflicting stdin inputs"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out_stdin_conflict.stderr)
    );

    laptop.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mesh_bootstrap_ssh_rejects_mismatched_remote_peer_id_before_enrolling_e2e() {
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let laptop = IsolatedNode::spawn(tmp.path(), "laptop-mismatch").await;
    let remote = IsolatedNode::spawn(tmp.path(), "remote-actual").await;
    let other = IsolatedNode::spawn(tmp.path(), "remote-other").await;

    let _ = laptop
        .run_json(&[
            "mesh", "init", "--label", "laptop", "--ttl", "30d", "--json",
        ])
        .await;
    let other_status = other.run_json(&["mesh", "status", "--json"]).await;
    let wrong_peer_id = other_status["peer_id"].as_str().unwrap().to_owned();

    // Fake SSH where Step 2 reports `other`'s peer_id, while Step 3 attaches to `remote`.
    let mock_ssh = tmp.path().join("mock-ssh-mismatch.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "$1" = "-T" ] && [ "$2" = "-o" ] && [ "$3" = "BatchMode=yes" ] && [ "$4" = "--" ] && [ "$5" = "fakehost" ]; then
  shift 5
elif [ "$1" = "-T" ] && [ "$2" = "--" ] && [ "$3" = "fakehost" ]; then
  shift 3
else
  exit 99
fi
case "$1" in
  "sh -s -- '"*"'")
    cat >/dev/null
    exit 0
    ;;
  *"exec epsilon daemon install"*)
    printf '{{"service_active":true,"iroh_listening":true,"service_scope":"user","linger_enabled":true,"peer_id":"{wrong_peer_id}"}}\n'
    exit 0
    ;;
esac
if [ "$1" = "epsilon" ] && [ "${{2:-}}" = "attach" ] && [ "${{3:-}}" = "--stdio" ]; then
  exec '{epsilon_bin}' --home '{remote_home}' --sock '{remote_sock}' attach --stdio
fi
exit 97
"#,
        wrong_peer_id = wrong_peer_id,
        epsilon_bin = epsilon_bin(),
        remote_home = remote.home.display(),
        remote_sock = remote.sock.display(),
    );
    fs::write(&mock_ssh, script).expect("write mock ssh mismatch");
    fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755))
        .expect("chmod mock ssh mismatch");

    let out = laptop
        .run_with_env(
            &[("EPSILON_SSH_BIN", mock_ssh.to_str().unwrap())],
            &[
                "--ssh",
                "fakehost",
                "mesh",
                "bootstrap",
                "--flake",
                "github:example/epsilon",
                "--json",
            ],
        )
        .await;
    assert!(
        !out.status.success(),
        "mismatched remote peer_id must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("refusing to pair wrong daemon"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Must not have enrolled any peer on laptop.
    let peers = laptop.run_json(&["mesh", "list", "--json"]).await;
    assert_eq!(peers["peer_count"], json!(0));

    other.stop().await;
    remote.stop().await;
    laptop.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn ssh_attach_exit_127_retries_once_with_nix_path_fallback_e2e() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let remote = IsolatedNode::spawn(tmp.path(), "remote-nix-path").await;
    let attempts_file = tmp.path().join("attempts.log");
    let mock_ssh = tmp.path().join("mock-ssh-127.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> '{attempts}'
if [ "$1" = "-T" ] && [ "$2" = "--" ] && [ "$3" = "fakehost" ]; then
  shift 3
else
  exit 99
fi
if [ "$1" = "epsilon" ] && [ "${{2:-}}" = "attach" ]; then
  echo "sh: epsilon: command not found" >&2
  exit 127
fi
case "$1" in
  'PATH="$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/run/current-system/sw/bin:$HOME/.local/bin:$PATH" exec epsilon attach --stdio --autostart')
    exec '{epsilon_bin}' --home '{remote_home}' --sock '{remote_sock}' attach --stdio
    ;;
esac
exit 98
"#,
        attempts = attempts_file.display(),
        epsilon_bin = epsilon_bin(),
        remote_home = remote.home.display(),
        remote_sock = remote.sock.display(),
    );
    fs::write(&mock_ssh, script).expect("write mock ssh 127");
    fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755)).expect("chmod mock ssh 127");

    let mut cmd = TokioCommand::new(epsilon_bin());
    strip_hermetic_env(&mut cmd);
    cmd.env("EPSILON_SSH_BIN", &mock_ssh)
        .args(["--ssh", "fakehost", "mesh", "status", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = tokio::time::timeout(CMD_TIMEOUT, cmd.output())
        .await
        .expect("timeout")
        .expect("run ssh mesh status");
    assert!(
        out.status.success(),
        "exit-127 fallback failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse mesh status json");
    assert!(parsed["peer_id"].as_str().is_some_and(|s| !s.is_empty()));

    let attempts = fs::read_to_string(&attempts_file).expect("read attempts");
    assert_eq!(
        attempts.lines().count(),
        2,
        "expected exactly 1 shell-free attempt + 1 Nix-PATH fallback retry:\n{attempts}"
    );

    remote.stop().await;
}
