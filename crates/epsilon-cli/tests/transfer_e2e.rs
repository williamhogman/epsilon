//! Hermetic end-to-end tests for transport-layered chunked file transfer (`epsilon cp`),
//! peer git-bundle sync (`epsilon git-sync`), daemon `transfer.*`/`git.bundle_*` RPCs, and
//! fail-closed SSH driver hygiene (`[D8]`, `[D59]`, `[D61]`, `PR-08`, ADR 0016, ADR 0018).

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{Clock, chunk_file_for_transfer, encode_base64, sha256_hex};
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{FileTransferChunk, FileTransferHeader, RpcRequest, RpcResponse, ServerFrame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

/// Strip every inherited `EPSILON_*`, `GEMINI_*`, `GOOGLE_*`, `OPENAI_*`, and `CLOUDSDK_CONFIG`
/// environment variable so tests never leak ambient credentials or talk to a host daemon (`[D8]`).
fn strip_hermetic_env(cmd: &mut StdCommand) {
    let to_remove: Vec<OsString> = std::env::vars_os()
        .filter_map(|(key, _)| {
            let k = key.to_string_lossy();
            if k.starts_with("EPSILON_")
                || k.starts_with("GEMINI_")
                || k.starts_with("GOOGLE_")
                || k.starts_with("OPENAI_")
                || k == "CLOUDSDK_CONFIG"
            {
                Some(key)
            } else {
                None
            }
        })
        .collect();
    for key in to_remove {
        cmd.env_remove(key);
    }
}

fn epsilon_std_cmd() -> StdCommand {
    let mut cmd = StdCommand::new(epsilon_bin());
    strip_hermetic_env(&mut cmd);
    cmd.env("EPSILON_IROH_RELAY", "local");
    cmd
}

/// Deterministic unconfigured model client preventing host credential discovery (`[D8]`).
struct UnconfiguredTestModel;

impl epsilon_core::ModelClient for UnconfiguredTestModel {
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
        Box::pin(async {
            Err(epsilon_core::CoreError::Model(
                "unconfigured test model".to_owned(),
            ))
        })
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git -C {} {:?} failed: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_git_repo(dir: &Path, initial_file: &str, content: &str) {
    run_git(dir, &["init", "-q", "-b", "main"]);
    run_git(dir, &["config", "user.email", "test@epsilon.local"]);
    run_git(dir, &["config", "user.name", "Epsilon Test"]);
    fs::write(dir.join(initial_file), content).expect("write initial file");
    run_git(dir, &["add", initial_file]);
    run_git(dir, &["commit", "-q", "-m", "initial commit"]);
}

#[cfg(unix)]
fn create_fifo(path: &Path) {
    let c_path = std::ffi::CString::new(path.to_str().expect("utf8 fifo path")).expect("cstr");
    // SAFETY: valid NUL-terminated path passed to POSIX mkfifo(3).
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo({}) failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

#[tokio::test]
async fn cp_local_unix_multi_chunk_binary_utf8_and_empty_files() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let workspace = tempfile::tempdir().expect("workspace");
    let local_dir = tempfile::tempdir().expect("local dir");

    let cfg =
        DaemonConfig::for_home_dir(daemon_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = running.socket_path().to_path_buf();

    // 1. Multi-chunk binary file (150 KiB across 10 chunks of 16 KiB) with all byte values 0..=255.
    let binary_payload: Vec<u8> = (0..(150 * 1024usize))
        .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
        .collect();
    let expected_bin_sha = sha256_hex(&binary_payload);
    let local_bin = local_dir.path().join("source.bin");
    fs::write(&local_bin, &binary_payload).expect("write local binary");

    let sock_upload = sock.clone();
    let ws_str = workspace.path().to_string_lossy().into_owned();
    let local_bin_str = local_bin.to_string_lossy().into_owned();
    let up_out = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .args([
                "--sock",
                sock_upload.to_str().unwrap(),
                "--no-autostart",
                "cp",
                &local_bin_str,
                "remote:artifacts/bin/blob.bin",
                "--workspace",
                &ws_str,
                "--chunk-size",
                "16384",
                "--json",
            ])
            .output()
            .expect("run epsilon cp upload")
    })
    .await
    .expect("join upload");
    assert!(
        up_out.status.success(),
        "cp upload failed: {}",
        String::from_utf8_lossy(&up_out.stderr)
    );
    let up_json: Value = serde_json::from_slice(&up_out.stdout).expect("parse upload json");
    assert_eq!(up_json["direction"], "upload");
    assert_eq!(up_json["total_bytes"], binary_payload.len() as u64);
    assert_eq!(up_json["sha256_hex"], expected_bin_sha);
    assert_eq!(up_json["chunks"], 10);

    let remote_blob = workspace.path().join("artifacts/bin/blob.bin");
    assert_eq!(
        fs::read(&remote_blob).expect("read remote blob"),
        binary_payload
    );

    // Ensure zero stray `.epsilon-xfer-*` staging files remain in the workspace.
    let parent_entries: Vec<String> = fs::read_dir(remote_blob.parent().unwrap())
        .expect("read dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(parent_entries, vec!["blob.bin".to_owned()]);

    // Download multi-chunk binary back to a new local path.
    let dl_bin = local_dir.path().join("nested/downloaded.bin");
    let sock_dl = sock.clone();
    let ws_str = workspace.path().to_string_lossy().into_owned();
    let dl_bin_str = dl_bin.to_string_lossy().into_owned();
    let dl_out = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .args([
                "--sock",
                sock_dl.to_str().unwrap(),
                "--no-autostart",
                "cp",
                "remote:artifacts/bin/blob.bin",
                &dl_bin_str,
                "--workspace",
                &ws_str,
                "--chunk-size",
                "16384",
                "--json",
            ])
            .output()
            .expect("run epsilon cp download")
    })
    .await
    .expect("join download");
    assert!(
        dl_out.status.success(),
        "cp download failed: {}",
        String::from_utf8_lossy(&dl_out.stderr)
    );
    let dl_json: Value = serde_json::from_slice(&dl_out.stdout).expect("parse download json");
    assert_eq!(dl_json["direction"], "download");
    assert_eq!(dl_json["sha256_hex"], expected_bin_sha);
    assert_eq!(dl_json["chunks"], 10);
    assert_eq!(fs::read(&dl_bin).expect("read dl bin"), binary_payload);

    // 2. UTF-8 text + 0-byte empty file round-trip.
    let utf8_text = "epsilon peer transfer\nUTF-8 check: αβγδ 日本語 ✓\nline 3\n";
    let local_txt = local_dir.path().join("notes.txt");
    let local_txt_dl = local_dir.path().join("notes_back.txt");
    fs::write(&local_txt, utf8_text).expect("write txt");

    let local_empty = local_dir.path().join("empty.dat");
    let local_empty_dl = local_dir.path().join("empty_back.dat");
    fs::write(&local_empty, b"").expect("write empty");

    let sock_misc = sock.clone();
    let ws_str = workspace.path().to_string_lossy().into_owned();
    let txt_s = local_txt.to_string_lossy().into_owned();
    let txt_dl_s = local_txt_dl.to_string_lossy().into_owned();
    let empty_s = local_empty.to_string_lossy().into_owned();
    let empty_dl_s = local_empty_dl.to_string_lossy().into_owned();
    tokio::task::spawn_blocking(move || {
        for args in [
            vec![
                "--sock",
                sock_misc.to_str().unwrap(),
                "--no-autostart",
                "cp",
                &txt_s,
                "remote:docs/notes.txt",
                "--workspace",
                &ws_str,
                "--chunk-size",
                "16",
            ],
            vec![
                "--sock",
                sock_misc.to_str().unwrap(),
                "--no-autostart",
                "cp",
                "remote:docs/notes.txt",
                &txt_dl_s,
                "--workspace",
                &ws_str,
                "--chunk-size",
                "16",
            ],
            vec![
                "--sock",
                sock_misc.to_str().unwrap(),
                "--no-autostart",
                "cp",
                &empty_s,
                "remote:empty.dat",
                "--workspace",
                &ws_str,
            ],
            vec![
                "--sock",
                sock_misc.to_str().unwrap(),
                "--no-autostart",
                "cp",
                "remote:empty.dat",
                &empty_dl_s,
                "--workspace",
                &ws_str,
            ],
        ] {
            let out = epsilon_std_cmd().args(&args).output().expect("run cp");
            assert!(
                out.status.success(),
                "cp {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    })
    .await
    .expect("join misc cp");

    assert_eq!(fs::read_to_string(&local_txt_dl).unwrap(), utf8_text);
    assert_eq!(fs::read(&local_empty_dl).unwrap(), b"");

    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn cp_mock_ssh_upload_download_and_ssh_key_hygiene() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let workspace = tempfile::tempdir().expect("workspace");
    let local_dir = tempfile::tempdir().expect("local dir");
    let mock_dir = tempfile::tempdir().expect("mock dir");

    let cfg =
        DaemonConfig::for_home_dir(daemon_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let key_path = mock_dir.path().join("id_ed25519");
    fs::write(&key_path, "dummy-test-ssh-key").expect("write dummy key");

    let marker_file = mock_dir.path().join("keyed_ssh.marker");
    let mock_ssh_keyed = mock_dir.path().join("mock-ssh-keyed");
    let keyed_script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         touch '{}'\n\
         if [ \"$1\" != \"-T\" ] || [ \"$2\" != \"-o\" ] || [ \"$3\" != \"BatchMode=yes\" ] || [ \"$4\" != \"-o\" ] || [ \"$5\" != \"IdentitiesOnly=yes\" ] || [ \"$6\" != \"-i\" ] || [ \"$7\" != '{}' ] || [ \"$8\" != \"--\" ]; then\n\
           echo \"bad keyed ssh flags: $*\" >&2\n\
           exit 99\n\
         fi\n\
         shift 9\n\
         if [ \"$1\" != \"epsilon\" ] || [ \"$2\" != \"attach\" ] || [ \"$3\" != \"--stdio\" ]; then\n\
           echo \"bad remote command: $*\" >&2\n\
           exit 98\n\
         fi\n\
         exec '{}' --home '{}' attach --stdio\n",
        marker_file.display(),
        key_path.display(),
        epsilon_bin(),
        daemon_home.path().display(),
    );
    fs::write(&mock_ssh_keyed, keyed_script).expect("write keyed mock ssh");
    fs::set_permissions(&mock_ssh_keyed, fs::Permissions::from_mode(0o755))
        .expect("chmod keyed mock ssh");

    // Also create a mock binary named `ssh` (no explicit key) to verify `BatchMode=yes` is
    // automatically enforced whenever the real `ssh` executable is invoked.
    let mock_real_ssh = mock_dir.path().join("ssh");
    let real_ssh_script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         if [ \"$1\" != \"-T\" ] || [ \"$2\" != \"-o\" ] || [ \"$3\" != \"BatchMode=yes\" ] || [ \"$4\" != \"--\" ]; then\n\
           echo \"bad default ssh flags: $*\" >&2\n\
           exit 97\n\
         fi\n\
         shift 5\n\
         exec '{}' --home '{}' attach --stdio\n",
        epsilon_bin(),
        daemon_home.path().display(),
    );
    fs::write(&mock_real_ssh, real_ssh_script).expect("write real ssh mock");
    fs::set_permissions(&mock_real_ssh, fs::Permissions::from_mode(0o755))
        .expect("chmod real ssh mock");

    let payload: Vec<u8> = (0..(40 * 1024usize))
        .map(|i| ((i.wrapping_mul(13).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    let local_src = local_dir.path().join("ssh_upload.bin");
    let local_dst = local_dir.path().join("ssh_download.bin");
    let local_dst_batch = local_dir.path().join("ssh_download_batch.bin");
    fs::write(&local_src, &payload).expect("write src");

    let key_clone = key_path.clone();
    let marker_clone = marker_file.clone();
    let mock_keyed_clone = mock_ssh_keyed.clone();
    let mock_real_clone = mock_real_ssh.clone();
    let ws_str = workspace.path().to_string_lossy().into_owned();
    let src_str = local_src.to_string_lossy().into_owned();
    let dst_str = local_dst.to_string_lossy().into_owned();
    let dst_batch_str = local_dst_batch.to_string_lossy().into_owned();

    tokio::task::spawn_blocking(move || {
        // 1. Overly permissive key permissions MUST fail closed BEFORE invoking SSH.
        for bad_mode in [0o644, 0o640, 0o604] {
            fs::set_permissions(&key_clone, fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad key");
            let out_flag = epsilon_std_cmd()
                .env("EPSILON_SSH_BIN", &mock_keyed_clone)
                .args([
                    "--ssh",
                    "peer-vm",
                    "--ssh-key",
                    key_clone.to_str().unwrap(),
                    "cp",
                    &src_str,
                    "remote:ssh/file.bin",
                    "--workspace",
                    &ws_str,
                ])
                .output()
                .expect("run bad key flag");
            assert!(
                !out_flag.status.success(),
                "mode {bad_mode:04o} via --ssh-key must fail closed"
            );
            assert!(
                !marker_clone.exists(),
                "mock ssh must NEVER be invoked for bad key mode {bad_mode:04o}"
            );

            let out_env = epsilon_std_cmd()
                .env("EPSILON_SSH_BIN", &mock_keyed_clone)
                .env("EPSILON_SSH_KEY", &key_clone)
                .args([
                    "--ssh",
                    "peer-vm",
                    "cp",
                    &src_str,
                    "remote:ssh/file.bin",
                    "--workspace",
                    &ws_str,
                ])
                .output()
                .expect("run bad key env");
            assert!(
                !out_env.status.success(),
                "mode {bad_mode:04o} via EPSILON_SSH_KEY must fail closed"
            );
            assert!(!marker_clone.exists());
        }

        // 2. Strict 0600 key via `--ssh-key` succeeds on multi-chunk upload over mock-SSH.
        fs::set_permissions(&key_clone, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let up_out = epsilon_std_cmd()
            .env("EPSILON_SSH_BIN", &mock_keyed_clone)
            .args([
                "--ssh",
                "peer-vm",
                "--ssh-key",
                key_clone.to_str().unwrap(),
                "cp",
                &src_str,
                "remote:ssh/payload.bin",
                "--workspace",
                &ws_str,
                "--chunk-size",
                "8192",
                "--json",
            ])
            .output()
            .expect("run ssh upload");
        assert!(
            up_out.status.success(),
            "ssh cp upload failed: {}",
            String::from_utf8_lossy(&up_out.stderr)
        );
        assert!(marker_clone.exists(), "mock ssh must have been invoked");
        let up_json: Value = serde_json::from_slice(&up_out.stdout).expect("parse ssh up json");
        assert_eq!(up_json["chunks"], 5);
        assert_eq!(up_json["sha256_hex"], expected_sha);

        // 3. Download via `EPSILON_SSH_KEY` env var over mock-SSH.
        let dl_out = epsilon_std_cmd()
            .env("EPSILON_SSH_BIN", &mock_keyed_clone)
            .env("EPSILON_SSH_KEY", &key_clone)
            .args([
                "--ssh",
                "peer-vm",
                "cp",
                "remote:ssh/payload.bin",
                &dst_str,
                "--workspace",
                &ws_str,
                "--chunk-size",
                "8192",
                "--json",
            ])
            .output()
            .expect("run ssh download");
        assert!(
            dl_out.status.success(),
            "ssh cp download failed: {}",
            String::from_utf8_lossy(&dl_out.stderr)
        );
        let dl_json: Value = serde_json::from_slice(&dl_out.stdout).expect("parse ssh dl json");
        assert_eq!(dl_json["sha256_hex"], expected_sha);

        // 4. Default real `ssh` binary name enforces `-o BatchMode=yes` even without explicit key.
        let batch_out = epsilon_std_cmd()
            .env("EPSILON_SSH_BIN", &mock_real_clone)
            .args([
                "--ssh",
                "peer-vm",
                "cp",
                "remote:ssh/payload.bin",
                &dst_batch_str,
                "--workspace",
                &ws_str,
                "--chunk-size",
                "16384",
            ])
            .output()
            .expect("run batch ssh download");
        assert!(
            batch_out.status.success(),
            "default ssh BatchMode=yes download failed: {}",
            String::from_utf8_lossy(&batch_out.stderr)
        );
    })
    .await
    .expect("join ssh cp test");

    assert_eq!(fs::read(&local_dst).unwrap(), payload);
    assert_eq!(fs::read(&local_dst_batch).unwrap(), payload);

    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn cp_and_transfer_rpcs_fail_closed_on_traversal_symlink_fifo_corrupt_sha_and_cap() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let workspace = tempfile::tempdir().expect("workspace");
    let outside = tempfile::tempdir().expect("outside");
    let local_dir = tempfile::tempdir().expect("local dir");

    let cfg = DaemonConfig::for_home_dir(daemon_home.path())
        .with_model(Arc::new(UnconfiguredTestModel))
        .with_max_transfer_bytes(64 * 1024)
        .with_max_concurrent_transfers(2);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = running.socket_path().to_path_buf();

    // Prepare outside secret, symlink escapes, and FIFOs.
    let outside_secret = outside.path().join("secret.txt");
    fs::write(&outside_secret, "do-not-leak-or-overwrite").expect("write outside secret");
    symlink(outside.path(), workspace.path().join("escape_dir")).expect("symlink escape_dir");
    symlink(&outside_secret, workspace.path().join("escape_file.txt"))
        .expect("symlink escape_file");

    let local_valid = local_dir.path().join("valid.txt");
    fs::write(&local_valid, "hello safe payload").expect("write local valid");

    let local_fifo = local_dir.path().join("input.fifo");
    create_fifo(&local_fifo);

    let remote_fifo = workspace.path().join("remote.fifo");
    create_fifo(&remote_fifo);

    // 1. CLI fail-closed checks: bad remote: syntax, traversal, symlink escape, FIFO input/output.
    let sock_cli = sock.clone();
    let ws_str = workspace.path().to_string_lossy().into_owned();
    let valid_str = local_valid.to_string_lossy().into_owned();
    let local_fifo_str = local_fifo.to_string_lossy().into_owned();
    let dl_tmp_str = local_dir
        .path()
        .join("never.txt")
        .to_string_lossy()
        .into_owned();

    tokio::task::spawn_blocking(move || {
        let bad_cases: Vec<Vec<&str>> = vec![
            // Neither remote
            vec!["cp", &valid_str, &dl_tmp_str, "--workspace", &ws_str],
            // Both remote
            vec!["cp", "remote:a.txt", "remote:b.txt", "--workspace", &ws_str],
            // Path traversal on upload & download
            vec![
                "cp",
                &valid_str,
                "remote:../escape.txt",
                "--workspace",
                &ws_str,
            ],
            vec![
                "cp",
                "remote:../escape.txt",
                &dl_tmp_str,
                "--workspace",
                &ws_str,
            ],
            vec![
                "cp",
                &valid_str,
                "remote:/etc/passwd",
                "--workspace",
                &ws_str,
            ],
            vec!["cp", &valid_str, "remote:-flag.txt", "--workspace", &ws_str],
            // Symlink directory escape on upload (must NOT create subdir outside workspace!)
            vec![
                "cp",
                &valid_str,
                "remote:escape_dir/newsub/pwn.txt",
                "--workspace",
                &ws_str,
            ],
            // Symlink file overwrite on upload
            vec![
                "cp",
                &valid_str,
                "remote:escape_file.txt",
                "--workspace",
                &ws_str,
            ],
            // Symlink file escape on download
            vec![
                "cp",
                "remote:escape_file.txt",
                &dl_tmp_str,
                "--workspace",
                &ws_str,
            ],
            // FIFO local source (must fail closed without blocking!)
            vec![
                "cp",
                &local_fifo_str,
                "remote:from_fifo.txt",
                "--workspace",
                &ws_str,
            ],
            // FIFO remote source (must fail closed without blocking!)
            vec![
                "cp",
                "remote:remote.fifo",
                &dl_tmp_str,
                "--workspace",
                &ws_str,
            ],
        ];

        for case in bad_cases {
            let out = epsilon_std_cmd()
                .args(["--sock", sock_cli.to_str().unwrap(), "--no-autostart"])
                .args(&case)
                .output()
                .expect("run fail-closed cp case");
            assert!(
                !out.status.success(),
                "expected cp case {case:?} to fail closed, stdout={}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    })
    .await
    .expect("join fail-closed cli cases");

    // Verify outside directory and secret file are completely untouched.
    assert!(!outside.path().join("newsub").exists());
    assert_eq!(
        fs::read_to_string(&outside_secret).unwrap(),
        "do-not-leak-or-overwrite"
    );

    // 2. Direct daemon RPC checks: corrupt SHA-256, max_transfer_bytes, concurrency cap + abort.
    let rpc = RpcClient::connect_unix(&sock).await.expect("connect rpc");
    let ws_str = workspace.path().to_string_lossy().into_owned();

    // 2a. Corrupt SHA-256 MUST fail closed on EOF, NOT write file, and free the transfer slot.
    let payload = b"authentic bytes";
    let (mut bad_header, chunks) =
        chunk_file_for_transfer("xfer-bad-sha", "corrupt.txt", payload, 8).unwrap();
    bad_header.sha256_hex = "0".repeat(64);
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": bad_header }),
    )
    .await
    .expect("begin bad sha");
    rpc.call(
        "transfer.chunk",
        json!({ "transfer_id": "xfer-bad-sha", "chunk": chunks[0] }),
    )
    .await
    .expect("first non-eof chunk");
    let err = rpc
        .call(
            "transfer.chunk",
            json!({ "transfer_id": "xfer-bad-sha", "chunk": chunks[1] }),
        )
        .await
        .expect_err("corrupt SHA-256 on EOF must fail closed");
    assert!(
        err.to_string().contains("SHA-256"),
        "expected SHA-256 mismatch error, got: {err}"
    );
    assert!(!workspace.path().join("corrupt.txt").exists());

    // 2b. Oversized header exceeding daemon max_transfer_bytes (64 KiB) fails closed.
    let oversized_err = rpc
        .call(
            "transfer.begin",
            json!({
                "workspace": ws_str,
                "header": {
                    "transfer_id": "xfer-too-big",
                    "rel_path": "big.bin",
                    "total_bytes": 65537,
                    "sha256_hex": "a".repeat(64),
                }
            }),
        )
        .await
        .expect_err("oversized transfer must fail closed");
    assert!(oversized_err.to_string().contains("exceeds max_bytes"));

    // 2c. Bounded active concurrent transfers (configured to 2): 3rd fails closed until abort!
    let (h1, _) = chunk_file_for_transfer("slot-1", "s1.txt", b"one", 1024).unwrap();
    let (h2, _) = chunk_file_for_transfer("slot-2", "s2.txt", b"two", 1024).unwrap();
    let (h3, _) = chunk_file_for_transfer("slot-3", "s3.txt", b"three", 1024).unwrap();
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h1 }),
    )
    .await
    .expect("slot 1");
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h2 }),
    )
    .await
    .expect("slot 2");
    let cap_err = rpc
        .call(
            "transfer.begin",
            json!({ "workspace": ws_str, "header": h3 }),
        )
        .await
        .expect_err("3rd concurrent transfer must fail closed at limit 2");
    assert!(
        cap_err
            .to_string()
            .contains("concurrent file transfer limit")
    );

    let aborted = rpc
        .call("transfer.abort", json!({ "transfer_id": "slot-1" }))
        .await
        .expect("abort slot 1");
    assert_eq!(aborted["aborted"], true);

    // Slot freed -> slot-3 now succeeds, then clean up both slots.
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h3 }),
    )
    .await
    .expect("slot 3 after abort");
    rpc.call("transfer.abort", json!({ "transfer_id": "slot-2" }))
        .await
        .expect("abort slot 2");
    rpc.call("transfer.abort", json!({ "transfer_id": "slot-3" }))
        .await
        .expect("abort slot 3");

    drop(rpc);
    running.shutdown().await.expect("shutdown daemon");
}

#[tokio::test]
async fn git_sync_push_and_pull_between_isolated_repos_and_flag_injection_rejected() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let repo_a = tempfile::tempdir().expect("repo a");
    let repo_b = tempfile::tempdir().expect("repo b");
    let mock_dir = tempfile::tempdir().expect("mock dir");

    init_git_repo(repo_a.path(), "a.txt", "repo-a-base\n");
    init_git_repo(repo_b.path(), "b.txt", "repo-b-base\n");

    // Create a feature branch with two commits in repo_a.
    run_git(repo_a.path(), &["checkout", "-q", "-b", "feat/alpha"]);
    fs::write(repo_a.path().join("feature.txt"), "alpha-v1\n").expect("write alpha 1");
    run_git(repo_a.path(), &["add", "feature.txt"]);
    run_git(repo_a.path(), &["commit", "-q", "-m", "add alpha feature"]);
    fs::write(repo_a.path().join("feature.txt"), "alpha-v2\n").expect("write alpha 2");
    run_git(repo_a.path(), &["add", "feature.txt"]);
    run_git(
        repo_a.path(),
        &["commit", "-q", "-m", "update alpha feature"],
    );
    let expected_alpha_oid = run_git(repo_a.path(), &["rev-parse", "HEAD"]);

    let cfg =
        DaemonConfig::for_home_dir(daemon_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let sock = running.socket_path().to_path_buf();

    // 1. `epsilon git-sync push` from repo_a -> repo_b over local Unix socket.
    let sock_push = sock.clone();
    let repo_a_str = repo_a.path().to_string_lossy().into_owned();
    let repo_b_str = repo_b.path().to_string_lossy().into_owned();
    let push_out = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .current_dir(&repo_a_str)
            .args([
                "--sock",
                sock_push.to_str().unwrap(),
                "--no-autostart",
                "git-sync",
                "push",
                "feat/alpha",
                "--workspace",
                &repo_b_str,
                "--branch",
                "synced-alpha",
                "--chunk-size",
                "1024",
                "--json",
            ])
            .output()
            .expect("run git-sync push")
    })
    .await
    .expect("join git-sync push");
    assert!(
        push_out.status.success(),
        "git-sync push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let push_json: Value = serde_json::from_slice(&push_out.stdout).expect("parse push json");
    assert_eq!(push_json["direction"], "push");
    assert_eq!(push_json["target_branch"], "synced-alpha");
    assert_eq!(push_json["commit"], expected_alpha_oid);
    assert_eq!(push_json["cleaned_up"], true);

    // Verify commit & file contents arrived intact in repo_b, and staging dir is completely gone.
    assert_eq!(
        run_git(repo_b.path(), &["rev-parse", "refs/heads/synced-alpha"]),
        expected_alpha_oid
    );
    assert_eq!(
        run_git(repo_b.path(), &["show", "synced-alpha:feature.txt"]),
        "alpha-v2"
    );
    assert!(!repo_b.path().join(".epsilon-git-sync").exists());
    assert_eq!(run_git(repo_b.path(), &["status", "--porcelain"]), "");

    // 2. Create a new commit on branch `feat/beta` in repo_b and pull it into repo_a over mock-SSH!
    run_git(repo_b.path(), &["checkout", "-q", "-b", "feat/beta"]);
    fs::write(repo_b.path().join("beta.txt"), "beta-from-remote\n").expect("write beta");
    run_git(repo_b.path(), &["add", "beta.txt"]);
    run_git(repo_b.path(), &["commit", "-q", "-m", "add beta on remote"]);
    let expected_beta_oid = run_git(repo_b.path(), &["rev-parse", "HEAD"]);

    let key_path = mock_dir.path().join("sync_id_ed25519");
    fs::write(&key_path, "dummy-sync-key").expect("write sync key");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    let mock_ssh = mock_dir.path().join("mock-ssh-sync");
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         if [ \"$1\" != \"-T\" ] || [ \"$2\" != \"-o\" ] || [ \"$3\" != \"BatchMode=yes\" ] || [ \"$4\" != \"-o\" ] || [ \"$5\" != \"IdentitiesOnly=yes\" ] || [ \"$6\" != \"-i\" ] || [ \"$8\" != \"--\" ]; then\n\
           echo \"bad ssh flags: $*\" >&2\n\
           exit 99\n\
         fi\n\
         shift 9\n\
         exec '{}' --home '{}' attach --stdio\n",
        epsilon_bin(),
        daemon_home.path().display(),
    );
    fs::write(&mock_ssh, script).expect("write mock ssh");
    fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755)).expect("chmod mock ssh");

    let repo_a_str = repo_a.path().to_string_lossy().into_owned();
    let repo_b_str = repo_b.path().to_string_lossy().into_owned();
    let mock_ssh_clone = mock_ssh.clone();
    let key_clone = key_path.clone();
    let pull_out = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .current_dir(&repo_a_str)
            .env("EPSILON_SSH_BIN", &mock_ssh_clone)
            .args([
                "--ssh",
                "remote-peer",
                "--ssh-key",
                key_clone.to_str().unwrap(),
                "git-sync",
                "pull",
                "feat/beta",
                "--workspace",
                &repo_b_str,
                "--branch",
                "pulled-beta",
                "--chunk-size",
                "1024",
                "--json",
            ])
            .output()
            .expect("run git-sync pull")
    })
    .await
    .expect("join git-sync pull");
    assert!(
        pull_out.status.success(),
        "git-sync pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_json: Value = serde_json::from_slice(&pull_out.stdout).expect("parse pull json");
    assert_eq!(pull_json["direction"], "pull");
    assert_eq!(pull_json["target_ref"], "refs/heads/pulled-beta");
    assert_eq!(pull_json["commit"], expected_beta_oid);
    assert_eq!(pull_json["cleaned_up"], true);

    assert_eq!(
        run_git(repo_a.path(), &["rev-parse", "refs/heads/pulled-beta"]),
        expected_beta_oid
    );
    assert_eq!(
        run_git(repo_a.path(), &["show", "pulled-beta:beta.txt"]),
        "beta-from-remote"
    );
    // Remote workspace staging directory must be cleanly removed after pull too.
    assert!(!repo_b.path().join(".epsilon-git-sync").exists());
    assert_eq!(run_git(repo_b.path(), &["status", "--porcelain"]), "");

    // 3. Flag injection and refspec smuggling MUST fail closed at both daemon RPC and CLI layers.
    let rpc = RpcClient::connect_unix(&sock).await.expect("connect rpc");
    let repo_b_str = repo_b.path().to_string_lossy().into_owned();
    for bad_ref in [
        "--all",
        "--upload-pack=id",
        "-f",
        "HEAD:refs/heads/pwn",
        "a..b",
    ] {
        let err = rpc
            .call(
                "git.bundle_create",
                json!({ "workspace": repo_b_str, "git_ref": bad_ref }),
            )
            .await
            .expect_err("flag-injected git_ref must fail closed");
        assert!(
            err.to_string().contains("invalid git ref"),
            "unexpected error for '{bad_ref}': {err}"
        );
    }

    // Attempting to overwrite the currently checked-out branch `feat/beta` MUST fail closed and
    // still clean up the staging bundle!
    let sock_fail = sock.clone();
    let repo_a_str = repo_a.path().to_string_lossy().into_owned();
    let repo_b_str = repo_b.path().to_string_lossy().into_owned();
    let checked_out_fail = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .current_dir(&repo_a_str)
            .args([
                "--sock",
                sock_fail.to_str().unwrap(),
                "--no-autostart",
                "git-sync",
                "push",
                "feat/alpha",
                "--workspace",
                &repo_b_str,
                "--branch",
                "feat/beta",
            ])
            .output()
            .expect("run push onto checked-out branch")
    })
    .await
    .expect("join checked-out push");
    assert!(
        !checked_out_fail.status.success(),
        "pushing over a currently checked-out branch must fail closed"
    );
    assert!(
        !repo_b.path().join(".epsilon-git-sync").exists(),
        "staging bundle must be cleaned up even when git.bundle_apply fails"
    );

    drop(rpc);
    running.shutdown().await.expect("shutdown daemon");
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Rewrite a real git bundle's single ref header line (`<oid> <old_ref>`) to `<oid> <crafted_ref>`
/// while preserving the valid `# v2 git bundle` preamble and packfile bytes intact.
fn craft_bundle_with_head(
    valid_bundle: &[u8],
    oid: &str,
    old_ref: &str,
    crafted_ref: &str,
) -> Vec<u8> {
    let needle = format!("{oid} {old_ref}\n");
    let replacement = format!("{oid} {crafted_ref}\n");
    let pos = valid_bundle
        .windows(needle.len())
        .position(|w| w == needle.as_bytes())
        .expect("bundle header line not found");
    let mut out = Vec::with_capacity(valid_bundle.len() + replacement.len());
    out.extend_from_slice(&valid_bundle[..pos]);
    out.extend_from_slice(replacement.as_bytes());
    out.extend_from_slice(&valid_bundle[pos + needle.len()..]);
    out
}

#[tokio::test]
async fn git_sync_crafted_plus_oid_bundle_rejected_on_daemon_apply_and_cli_pull() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let repo_attack = tempfile::tempdir().expect("repo attack");
    let repo_target = tempfile::tempdir().expect("repo target");
    let bundle_dir = tempfile::tempdir().expect("bundle dir");

    // 1. Create two repos with unrelated diverged history on `target-branch` vs `feat/attack`.
    init_git_repo(repo_target.path(), "base.txt", "target-base\n");
    run_git(
        repo_target.path(),
        &["checkout", "-q", "-b", "target-branch"],
    );
    fs::write(repo_target.path().join("target.txt"), "precious-diverged\n")
        .expect("write target branch file");
    run_git(repo_target.path(), &["add", "target.txt"]);
    run_git(
        repo_target.path(),
        &["commit", "-q", "-m", "diverged target commit"],
    );
    let orig_target_oid = run_git(
        repo_target.path(),
        &["rev-parse", "refs/heads/target-branch"],
    );
    // Switch away from `target-branch` so a force-fetch would overwrite it if not blocked!
    run_git(repo_target.path(), &["checkout", "-q", "main"]);

    init_git_repo(repo_attack.path(), "attack.txt", "attacker-root\n");
    run_git(repo_attack.path(), &["checkout", "-q", "-b", "feat/attack"]);
    fs::write(
        repo_attack.path().join("attack.txt"),
        "attacker-overwrite\n",
    )
    .expect("write attack file");
    run_git(repo_attack.path(), &["add", "attack.txt"]);
    run_git(
        repo_attack.path(),
        &["commit", "-q", "-m", "attacker commit"],
    );
    let attack_oid = run_git(repo_attack.path(), &["rev-parse", "refs/heads/feat/attack"]);

    // 2. Build a real valid bundle and craft its head line to `<oid> +<oid>`.
    let valid_bundle_path = bundle_dir.path().join("valid.bundle");
    run_git(
        repo_attack.path(),
        &[
            "bundle",
            "create",
            valid_bundle_path.to_str().unwrap(),
            "feat/attack",
        ],
    );
    let valid_bundle_bytes = fs::read(&valid_bundle_path).expect("read valid bundle");
    let crafted_bundle_bytes = craft_bundle_with_head(
        &valid_bundle_bytes,
        &attack_oid,
        "refs/heads/feat/attack",
        &format!("+{attack_oid}"),
    );
    let crafted_path = bundle_dir.path().join("crafted-plus.bundle");
    fs::write(&crafted_path, &crafted_bundle_bytes).expect("write crafted bundle");

    // Sanity check: `git bundle verify` accepts the crafted bundle, proving refname validation is
    // what blocks the force-fetch bypass!
    let verify_status = StdCommand::new("git")
        .arg("-C")
        .arg(repo_target.path())
        .args(["bundle", "verify", crafted_path.to_str().unwrap()])
        .output()
        .expect("run git bundle verify");
    assert!(
        verify_status.status.success(),
        "crafted bundle must pass git bundle verify so we test our head parser: {}",
        String::from_utf8_lossy(&verify_status.stderr)
    );

    // 3. Part A: Daemon `git.bundle_apply` MUST reject the crafted `+<oid>` bundle fail-closed
    //    without overwriting the diverged `target-branch`, and MUST clean up staging!
    let cfg =
        DaemonConfig::for_home_dir(daemon_home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let rpc = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect rpc");
    let target_ws_str = repo_target.path().to_string_lossy().into_owned();
    let staging_rel = ".epsilon-git-sync/crafted-force.bundle";

    let (header, chunks) = chunk_file_for_transfer(
        "xfer-crafted-bundle",
        staging_rel,
        &crafted_bundle_bytes,
        4096,
    )
    .expect("chunk crafted bundle");
    rpc.call(
        "transfer.begin",
        json!({ "workspace": target_ws_str, "header": header }),
    )
    .await
    .expect("begin crafted bundle upload");
    for chunk in chunks {
        rpc.call(
            "transfer.chunk",
            json!({ "transfer_id": "xfer-crafted-bundle", "chunk": chunk }),
        )
        .await
        .expect("upload crafted bundle chunk");
    }

    let apply_err = rpc
        .call(
            "git.bundle_apply",
            json!({
                "workspace": target_ws_str,
                "bundle_rel_path": staging_rel,
                "target_branch": "target-branch",
            }),
        )
        .await
        .expect_err("git.bundle_apply must reject crafted +<oid> bundle head fail-closed");
    assert!(
        apply_err.to_string().contains("invalid git ref")
            || apply_err.to_string().contains("invalid git bundle head"),
        "unexpected daemon apply error: {apply_err}"
    );
    assert_eq!(
        run_git(
            repo_target.path(),
            &["rev-parse", "refs/heads/target-branch"]
        ),
        orig_target_oid,
        "diverged target-branch must NOT be overwritten by crafted bundle"
    );
    assert!(
        !repo_target.path().join(".epsilon-git-sync").exists(),
        "staging bundle must be cleaned up after rejected apply"
    );

    drop(rpc);
    running.shutdown().await.expect("shutdown daemon");

    // 4. Part B: CLI `epsilon git-sync pull` against a malicious remote peer returning the crafted
    //    `+<oid>` bundle MUST also fail closed without overwriting `target-branch`!
    let mock_sock = bundle_dir.path().join("malicious-daemon.sock");
    let listener = UnixListener::bind(&mock_sock).expect("bind mock rpc socket");
    let crafted_for_server = crafted_bundle_bytes.clone();
    let crafted_sha = sha256_hex(&crafted_bundle_bytes);
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept mock rpc client");
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            let req: RpcRequest = serde_json::from_str(&line).expect("parse mock rpc req");
            let result = match req.method.as_str() {
                "daemon.ping" => json!({
                    "ok": true,
                    "ts_ms": 1,
                    "latest_seq": 0,
                }),
                "git.bundle_create" => json!({
                    "workspace": "/remote/mock",
                    "bundle_rel_path": ".epsilon-git-sync/malicious-pull.bundle",
                    "total_bytes": crafted_for_server.len() as u64,
                    "sha256_hex": crafted_sha,
                    "git_ref": "feat/attack",
                    "bundled_ref": "refs/heads/feat/attack",
                    "commit": "0123456789abcdef0123456789abcdef01234567",
                }),
                "transfer.get" => {
                    let header = FileTransferHeader {
                        transfer_id: "malicious-get-1".to_owned(),
                        rel_path: ".epsilon-git-sync/malicious-pull.bundle".to_owned(),
                        total_bytes: crafted_for_server.len() as u64,
                        sha256_hex: crafted_sha.clone(),
                    };
                    let chunk = FileTransferChunk {
                        transfer_id: "malicious-get-1".to_owned(),
                        offset: 0,
                        data_b64: encode_base64(&crafted_for_server),
                        eof: true,
                    };
                    json!({ "header": header, "chunk": chunk })
                }
                "git.bundle_cleanup" => json!({
                    "bundle_rel_path": ".epsilon-git-sync/malicious-pull.bundle",
                    "cleaned_up": true,
                }),
                other => panic!("unexpected mock RPC method: {other}"),
            };
            let frame = ServerFrame::Response(RpcResponse::ok(req.id, result));
            let mut encoded = serde_json::to_string(&frame).expect("encode frame");
            encoded.push('\n');
            writer
                .write_all(encoded.as_bytes())
                .await
                .expect("write frame");
            writer.flush().await.expect("flush frame");
        }
    });

    let repo_target_str = repo_target.path().to_string_lossy().into_owned();
    let mock_sock_clone = mock_sock.clone();
    let pull_out = tokio::task::spawn_blocking(move || {
        epsilon_std_cmd()
            .current_dir(&repo_target_str)
            .args([
                "--sock",
                mock_sock_clone.to_str().unwrap(),
                "--no-autostart",
                "git-sync",
                "pull",
                "feat/attack",
                "--workspace",
                "/remote/mock",
                "--branch",
                "target-branch",
            ])
            .output()
            .expect("run git-sync pull against crafted bundle")
    })
    .await
    .expect("join git-sync pull");
    server_task.await.expect("join mock rpc server");

    assert!(
        !pull_out.status.success(),
        "epsilon git-sync pull must fail closed on crafted +<oid> bundle"
    );
    let stderr = String::from_utf8_lossy(&pull_out.stderr);
    assert!(
        stderr.contains("invalid git ref") || stderr.contains("invalid git bundle head"),
        "expected fail-closed ref/head error from git-sync pull, got: {stderr}"
    );
    assert_eq!(
        run_git(
            repo_target.path(),
            &["rev-parse", "refs/heads/target-branch"]
        ),
        orig_target_oid,
        "diverged target-branch must NOT be overwritten by epsilon git-sync pull"
    );
}

#[tokio::test]
async fn transfer_idle_ttl_prunes_abandoned_slot_and_fatal_chunk_error_frees_slot() {
    let daemon_home = tempfile::tempdir().expect("daemon home");
    let workspace = tempfile::tempdir().expect("workspace");
    let clock = Arc::new(ManualClock::new(10_000));

    let cfg = DaemonConfig::for_home_dir(daemon_home.path())
        .with_model(Arc::new(UnconfiguredTestModel))
        .with_clock(clock.clone())
        .with_max_concurrent_transfers(2)
        .with_transfer_idle_timeout_ms(1_000);
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();
    let rpc = RpcClient::connect_unix(running.socket_path())
        .await
        .expect("connect rpc");
    let ws_str = workspace.path().to_string_lossy().into_owned();

    // 1. Occupy both slots at t = 10_000: `slot-abandoned` and `slot-active`.
    let (h_abandoned, _) = chunk_file_for_transfer("slot-abandoned", "a.bin", b"abandoned", 16)
        .expect("chunk abandoned");
    let (h_active, active_chunks) =
        chunk_file_for_transfer("slot-active", "active.txt", b"hello-active-payload", 6)
            .expect("chunk active");
    assert!(
        active_chunks.len() >= 2,
        "need multi-chunk transfer for activity refresh"
    );
    let (h3, _) =
        chunk_file_for_transfer("slot-3", "s3.bin", b"third-payload", 6).expect("chunk slot-3");
    let (h4, _) =
        chunk_file_for_transfer("slot-4", "s4.bin", b"fourth-payload", 64).expect("chunk slot-4");

    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h_abandoned }),
    )
    .await
    .expect("begin slot-abandoned");
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h_active }),
    )
    .await
    .expect("begin slot-active");

    let cap_err = rpc
        .call(
            "transfer.begin",
            json!({ "workspace": ws_str, "header": h3 }),
        )
        .await
        .expect_err("slot-3 must fail while both slots are fresh");
    assert!(
        cap_err
            .to_string()
            .contains("concurrent file transfer limit"),
        "unexpected cap error: {cap_err}"
    );

    // 2. Advance clock by 600ms (< 1000ms TTL) and push chunk 0 on `slot-active`, refreshing its
    //    `last_activity_ms` to 10_600 while `slot-abandoned` remains at 10_000.
    clock.advance(600);
    let chunk0_res = rpc
        .call(
            "transfer.chunk",
            json!({ "transfer_id": "slot-active", "chunk": active_chunks[0] }),
        )
        .await
        .expect("push active chunk 0");
    assert_eq!(chunk0_res["complete"], false);

    // 3. Advance clock by 400ms to t = 11_000: `slot-abandoned` elapsed = 1000ms (>= TTL -> pruned),
    //    `slot-active` elapsed = 400ms (< TTL -> retained). `slot-3` MUST succeed without abort!
    clock.advance(400);
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h3 }),
    )
    .await
    .expect("slot-3 must succeed after abandoned slot is pruned by idle TTL");

    // Both slots are now occupied again (`slot-active` + `slot-3`), so `slot-4` fails closed.
    let cap_err_2 = rpc
        .call(
            "transfer.begin",
            json!({ "workspace": ws_str, "header": h4 }),
        )
        .await
        .expect_err("slot-4 must fail while slot-active and slot-3 occupy both slots");
    assert!(
        cap_err_2
            .to_string()
            .contains("concurrent file transfer limit"),
        "unexpected cap error 2: {cap_err_2}"
    );

    // 4. Send a fatal non-EOF chunk error (offset mismatch) on `slot-3`: MUST immediately remove
    //    `slot-3` from `active_transfers`, freeing the slot for `slot-4` without advancing clock
    //    or calling `transfer.abort`!
    let bad_chunk = FileTransferChunk {
        transfer_id: "slot-3".to_owned(),
        offset: 999,
        data_b64: encode_base64(b"bad"),
        eof: false,
    };
    let chunk_err = rpc
        .call(
            "transfer.chunk",
            json!({ "transfer_id": "slot-3", "chunk": bad_chunk }),
        )
        .await
        .expect_err("offset mismatch chunk must fail closed");
    assert!(
        chunk_err.to_string().contains("offset mismatch"),
        "expected offset mismatch error, got: {chunk_err}"
    );

    // Slot freed immediately on fatal push_chunk error -> `slot-4` succeeds right away!
    rpc.call(
        "transfer.begin",
        json!({ "workspace": ws_str, "header": h4 }),
    )
    .await
    .expect("slot-4 must succeed immediately after fatal chunk error freed slot-3");

    // 5. Finish `slot-active` cleanly to prove it was never erroneously pruned.
    for chunk in &active_chunks[1..] {
        rpc.call(
            "transfer.chunk",
            json!({ "transfer_id": "slot-active", "chunk": chunk }),
        )
        .await
        .expect("finish active transfer chunk");
    }
    assert_eq!(
        fs::read(workspace.path().join("active.txt")).expect("read active.txt"),
        b"hello-active-payload"
    );

    rpc.call("transfer.abort", json!({ "transfer_id": "slot-4" }))
        .await
        .expect("abort slot-4");
    drop(rpc);
    running.shutdown().await.expect("shutdown daemon");
}
