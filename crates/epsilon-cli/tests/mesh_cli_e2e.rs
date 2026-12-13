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
        let mut cmd = TokioCommand::new(epsilon_bin());
        strip_hermetic_env(&mut cmd);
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
