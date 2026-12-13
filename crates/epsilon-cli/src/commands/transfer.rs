//! Transport-layered file transfer (`epsilon cp`) and peer git synchronization
//! (`epsilon git-sync`, `[D61]`, `PR-08`, ADR 0016).

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{
    FileTransferReceiver, chunk_file_for_transfer, constant_time_eq, validate_transfer_rel_path,
};
use epsilon_daemon::{
    DEFAULT_MAX_TRANSFER_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, GIT_SYNC_STAGING_DIR,
    MAX_TRANSFER_CHUNK_BYTES, RpcClient, normalize_and_validate_git_branch, validate_git_ref,
};
use epsilon_proto::{FileTransferChunk, FileTransferHeader};
use serde_json::{Value, json};

use super::{CliError, CliResult, CpArgs, GitSyncArgs, GitSyncCommands, connect_rpc, print_json};
use crate::connect::DaemonEndpoints;

static CLI_TRANSFER_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_cli_transfer_seq() -> u64 {
    CLI_TRANSFER_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn resolve_chunk_size(explicit: Option<usize>) -> CliResult<usize> {
    let size = explicit.unwrap_or(DEFAULT_TRANSFER_CHUNK_BYTES);
    if size == 0 || size > MAX_TRANSFER_CHUNK_BYTES {
        return Err(CliError::Usage(format!(
            "`--chunk-size` must be between 1 and {MAX_TRANSFER_CHUNK_BYTES} bytes, got {size}"
        )));
    }
    Ok(size)
}

/// FIFO-safe, bounded regular-file reader for `epsilon cp` uploads and git bundles (`PR-08`).
fn read_bounded_regular_bytes(path: &Path, max_bytes: u64, label: &str) -> CliResult<Vec<u8>> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage(format!("{label} path must not be empty")));
    }

    // 1. Pre-stat before open(2) so FIFOs, directories, sockets, devices, and oversized files fail
    //    closed without blocking on open(2).
    let pre_meta = fs::metadata(path)?;
    if !pre_meta.is_file() {
        return Err(CliError::Usage(format!(
            "{label} '{}' must be a regular file (directories, FIFOs, sockets, and devices are rejected)",
            path.display()
        )));
    }
    if pre_meta.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} '{}' ({} bytes) exceeds maximum transfer size ({max_bytes} bytes)",
            path.display(),
            pre_meta.len()
        )));
    }

    // 2. Open with O_NONBLOCK on Unix so a TOCTOU swap to a FIFO/device never blocks open(2).
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;

    // 3. Re-verify via fstat on the open descriptor.
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(CliError::Usage(format!(
            "{label} '{}' must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} '{}' ({} bytes) exceeds maximum transfer size ({max_bytes} bytes)",
            path.display(),
            fmeta.len()
        )));
    }

    // 4. Read strictly bounded bytes so a concurrently growing file cannot exceed `max_bytes`.
    let cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap.min(1024 * 1024));
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} '{}' exceeded maximum transfer size ({max_bytes} bytes) while reading",
            path.display()
        )));
    }
    Ok(buf)
}

/// Atomically write verified download bytes to a local destination path via temp file + rename.
fn write_local_file_atomic(dst: &Path, payload: &[u8]) -> CliResult<()> {
    if dst.as_os_str().is_empty() || dst.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CliError::Usage(
            "local destination path must not be empty".to_owned(),
        ));
    }
    if dst.to_str().is_some_and(|s| s.ends_with('/')) {
        return Err(CliError::Usage(format!(
            "local destination '{}' must be a file path, not a directory",
            dst.display()
        )));
    }

    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite symlink destination '{}'",
                    dst.display()
                )));
            }
            if !meta.is_file() {
                return Err(CliError::Usage(format!(
                    "local destination '{}' exists and is not a regular file",
                    dst.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    } else if !parent.is_dir() {
        return Err(CliError::Usage(format!(
            "local destination parent '{}' is not a directory",
            parent.display()
        )));
    }

    let tmp_path = parent.join(format!(
        ".epsilon-cp-{}-{}.tmp",
        std::process::id(),
        next_cli_transfer_seq()
    ));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open_opts.open(&tmp_path)?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(payload)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    Ok(())
}

async fn resolve_transfer_workspace(
    client: &RpcClient,
    is_remote: bool,
    explicit: Option<&str>,
) -> CliResult<String> {
    if let Some(ws) = explicit {
        if ws.trim().is_empty() || ws.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CliError::Usage(
                "`--workspace` must be non-empty and contain no control characters".to_owned(),
            ));
        }
        if is_remote {
            return Ok(ws.to_owned());
        }
        let path = Path::new(ws);
        if path.is_relative() {
            return Ok(std::env::current_dir()?
                .join(path)
                .to_string_lossy()
                .into_owned());
        }
        return Ok(ws.to_owned());
    }

    if is_remote {
        let info = client.call("daemon.info", json!({})).await?;
        let home_dir = info
            .get("home_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CliError::Usage(
                    "remote daemon.info did not provide home_dir; pass explicit `--workspace <REMOTE_WS>`"
                        .to_owned(),
                )
            })?;
        Ok(home_dir.to_owned())
    } else {
        Ok(std::env::current_dir()?.to_string_lossy().into_owned())
    }
}

struct TransferUploadSummary {
    transfer_id: String,
    total_bytes: u64,
    sha256_hex: String,
    chunks: usize,
}

async fn upload_bytes_chunked(
    client: &RpcClient,
    workspace: &str,
    rel_path: &str,
    bytes: &[u8],
    chunk_size: usize,
) -> CliResult<TransferUploadSummary> {
    let transfer_id = format!(
        "xfer-put-{}-{}",
        std::process::id(),
        next_cli_transfer_seq()
    );
    let (header, chunks) =
        chunk_file_for_transfer(transfer_id.clone(), rel_path, bytes, chunk_size)
            .map_err(|err| CliError::Usage(err.to_string()))?;

    client
        .call(
            "transfer.begin",
            json!({
                "workspace": workspace,
                "header": header,
            }),
        )
        .await?;

    let total_chunks = chunks.len();
    let mut final_resp = Value::Null;
    for chunk in chunks {
        match client
            .call(
                "transfer.chunk",
                json!({
                    "transfer_id": transfer_id,
                    "chunk": chunk,
                }),
            )
            .await
        {
            Ok(resp) => final_resp = resp,
            Err(err) => {
                let _ = client
                    .call("transfer.abort", json!({ "transfer_id": transfer_id }))
                    .await;
                return Err(CliError::Rpc(err));
            }
        }
    }

    let complete = final_resp
        .get("complete")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let remote_sha = final_resp
        .get("sha256_hex")
        .and_then(Value::as_str)
        .unwrap_or("");
    let remote_total = final_resp
        .get("total_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    if !complete
        || remote_total != header.total_bytes
        || !constant_time_eq(remote_sha.as_bytes(), header.sha256_hex.as_bytes())
    {
        return Err(CliError::Usage(format!(
            "daemon transfer '{transfer_id}' completion verification failed"
        )));
    }

    Ok(TransferUploadSummary {
        transfer_id,
        total_bytes: header.total_bytes,
        sha256_hex: header.sha256_hex,
        chunks: total_chunks,
    })
}

struct TransferDownloadSummary {
    payload: Vec<u8>,
    total_bytes: u64,
    sha256_hex: String,
    chunks: usize,
}

async fn download_bytes_chunked(
    client: &RpcClient,
    workspace: &str,
    rel_path: &str,
    chunk_size: usize,
) -> CliResult<TransferDownloadSummary> {
    let transfer_id = format!(
        "xfer-get-{}-{}",
        std::process::id(),
        next_cli_transfer_seq()
    );
    let mut offset: u64 = 0;
    let mut receiver: Option<FileTransferReceiver> = None;
    let mut chunks_received: usize = 0;

    loop {
        let resp = client
            .call(
                "transfer.get",
                json!({
                    "workspace": workspace,
                    "rel_path": rel_path,
                    "offset": offset,
                    "chunk_size": chunk_size,
                    "transfer_id": transfer_id,
                }),
            )
            .await?;

        let header: FileTransferHeader =
            serde_json::from_value(resp.get("header").cloned().ok_or_else(|| {
                CliError::Usage("transfer.get response missing 'header'".to_owned())
            })?)?;
        let chunk: FileTransferChunk =
            serde_json::from_value(resp.get("chunk").cloned().ok_or_else(|| {
                CliError::Usage("transfer.get response missing 'chunk'".to_owned())
            })?)?;

        if header.rel_path != rel_path {
            return Err(CliError::Usage(format!(
                "transfer.get header rel_path '{}' does not match requested '{rel_path}'",
                header.rel_path
            )));
        }

        let rx = match receiver.as_mut() {
            Some(existing) => {
                if existing.header().total_bytes != header.total_bytes
                    || !constant_time_eq(
                        existing.header().sha256_hex.as_bytes(),
                        header.sha256_hex.as_bytes(),
                    )
                {
                    return Err(CliError::Usage(format!(
                        "remote file '{rel_path}' changed during chunked download (header digest/size mismatch)"
                    )));
                }
                existing
            }
            None => {
                let initialized = FileTransferReceiver::new(header, DEFAULT_MAX_TRANSFER_BYTES)
                    .map_err(|err| CliError::Usage(err.to_string()))?;
                receiver.insert(initialized)
            }
        };

        let done = rx
            .push_chunk(&chunk)
            .map_err(|err| CliError::Usage(err.to_string()))?;
        chunks_received += 1;
        if done {
            break;
        }
        offset = rx.received_bytes();
    }

    let rx =
        receiver.ok_or_else(|| CliError::Usage("transfer.get produced no chunks".to_owned()))?;
    let total_bytes = rx.header().total_bytes;
    let sha256_hex = rx.header().sha256_hex.clone();
    let payload = rx
        .finish()
        .map_err(|err| CliError::Usage(err.to_string()))?;

    Ok(TransferDownloadSummary {
        payload,
        total_bytes,
        sha256_hex,
        chunks: chunks_received,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CpDirection<'a> {
    Upload {
        local_src: &'a Path,
        remote_rel: &'a str,
    },
    Download {
        remote_rel: &'a str,
        local_dst: &'a Path,
    },
}

pub(super) fn parse_cp_endpoints<'a>(src: &'a str, dst: &'a str) -> CliResult<CpDirection<'a>> {
    match (src.strip_prefix("remote:"), dst.strip_prefix("remote:")) {
        (Some(_), Some(_)) => Err(CliError::Usage(
            "`epsilon cp` requires exactly one `remote:<rel_path>` endpoint (both SRC and DST are remote:)"
                .to_owned(),
        )),
        (None, None) => Err(CliError::Usage(
            "`epsilon cp` requires exactly one `remote:<rel_path>` endpoint (use `remote:<rel_path>` on SRC or DST)"
                .to_owned(),
        )),
        (None, Some(remote_rel)) => {
            validate_transfer_rel_path(remote_rel)
                .map_err(|err| CliError::Usage(err.to_string()))?;
            Ok(CpDirection::Upload {
                local_src: Path::new(src),
                remote_rel,
            })
        }
        (Some(remote_rel), None) => {
            validate_transfer_rel_path(remote_rel)
                .map_err(|err| CliError::Usage(err.to_string()))?;
            Ok(CpDirection::Download {
                remote_rel,
                local_dst: Path::new(dst),
            })
        }
    }
}

pub(super) async fn run_cp_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: CpArgs,
) -> CliResult<()> {
    let chunk_size = resolve_chunk_size(args.chunk_size)?;
    let direction = parse_cp_endpoints(&args.src, &args.dst)?;

    // Fail closed on invalid local input BEFORE connecting to the daemon or spawning SSH.
    let upload_bytes = match direction {
        CpDirection::Upload { local_src, .. } => Some(read_bounded_regular_bytes(
            local_src,
            DEFAULT_MAX_TRANSFER_BYTES,
            "source file",
        )?),
        CpDirection::Download { local_dst, .. } => {
            if local_dst.as_os_str().is_empty()
                || local_dst
                    .to_str()
                    .is_some_and(|s| s.trim().is_empty() || s.ends_with('/'))
            {
                return Err(CliError::Usage(format!(
                    "local destination '{}' must be a regular file path",
                    local_dst.display()
                )));
            }
            if let Ok(meta) = fs::symlink_metadata(local_dst)
                && (meta.file_type().is_symlink() || !meta.is_file())
            {
                return Err(CliError::Usage(format!(
                    "local destination '{}' must not be a symlink, directory, or special file",
                    local_dst.display()
                )));
            }
            None
        }
    };

    let is_remote = ssh_host.is_some();
    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let workspace =
        resolve_transfer_workspace(conn.client(), is_remote, args.workspace.as_deref()).await?;

    match direction {
        CpDirection::Upload {
            local_src,
            remote_rel,
        } => {
            let bytes = upload_bytes.expect("upload bytes pre-validated");
            let summary =
                upload_bytes_chunked(conn.client(), &workspace, remote_rel, &bytes, chunk_size)
                    .await?;
            if args.json {
                print_json(&json!({
                    "direction": "upload",
                    "transfer_id": summary.transfer_id,
                    "workspace": workspace,
                    "local_path": local_src.to_string_lossy(),
                    "rel_path": remote_rel,
                    "total_bytes": summary.total_bytes,
                    "sha256_hex": summary.sha256_hex,
                    "chunks": summary.chunks,
                }))?;
            } else {
                println!(
                    "Uploaded {} -> remote:{remote_rel} ({} bytes, {} chunk(s), sha256={})",
                    local_src.display(),
                    summary.total_bytes,
                    summary.chunks,
                    summary.sha256_hex
                );
            }
        }
        CpDirection::Download {
            remote_rel,
            local_dst,
        } => {
            let summary =
                download_bytes_chunked(conn.client(), &workspace, remote_rel, chunk_size).await?;
            write_local_file_atomic(local_dst, &summary.payload)?;
            if args.json {
                print_json(&json!({
                    "direction": "download",
                    "workspace": workspace,
                    "rel_path": remote_rel,
                    "local_path": local_dst.to_string_lossy(),
                    "total_bytes": summary.total_bytes,
                    "sha256_hex": summary.sha256_hex,
                    "chunks": summary.chunks,
                }))?;
            } else {
                println!(
                    "Downloaded remote:{remote_rel} -> {} ({} bytes, {} chunk(s), sha256={})",
                    local_dst.display(),
                    summary.total_bytes,
                    summary.chunks,
                    summary.sha256_hex
                );
            }
        }
    }

    Ok(())
}

async fn run_local_git(repo_dir: &Path, args: &[&str]) -> CliResult<std::process::Output> {
    tokio::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(CliError::Io)
}

pub(super) fn parse_single_local_bundle_head(stdout: &[u8]) -> CliResult<(String, String)> {
    let text = std::str::from_utf8(stdout)
        .map_err(|err| CliError::Usage(format!("git bundle list-heads non-UTF-8 output: {err}")))?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(CliError::Usage(format!(
            "git bundle must contain exactly 1 ref head, found {}",
            lines.len()
        )));
    }
    let mut parts = lines[0].split_whitespace();
    let oid = parts
        .next()
        .ok_or_else(|| CliError::Usage("malformed git bundle head (missing OID)".to_owned()))?;
    let refname = parts
        .next()
        .ok_or_else(|| CliError::Usage("malformed git bundle head (missing refname)".to_owned()))?;
    if parts.next().is_some() {
        return Err(CliError::Usage(
            "malformed git bundle head (unexpected extra columns)".to_owned(),
        ));
    }
    if !(oid.len() == 40 || oid.len() == 64)
        || !oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CliError::Usage(format!(
            "invalid commit OID '{oid}' in git bundle"
        )));
    }
    validate_git_ref(refname).map_err(|err| CliError::Usage(err.message))?;
    if refname != "HEAD" && !refname.starts_with("refs/") {
        return Err(CliError::Usage(format!(
            "invalid git bundle head refname '{refname}': must be 'HEAD' or start with 'refs/'"
        )));
    }
    Ok((oid.to_owned(), refname.to_owned()))
}

async fn ensure_local_git_repo(repo_dir: &Path) -> CliResult<()> {
    if !repo_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "local repository '{}' is not an existing directory",
            repo_dir.display()
        )));
    }
    let out = run_local_git(repo_dir, &["rev-parse", "--git-dir"]).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CliError::Usage(format!(
            "local path '{}' is not a git repository: {stderr}",
            repo_dir.display()
        )));
    }
    Ok(())
}

pub(super) async fn run_git_sync_command(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: GitSyncArgs,
) -> CliResult<()> {
    let is_remote = ssh_host.is_some();

    match args.command {
        GitSyncCommands::Push {
            git_ref,
            workspace,
            branch,
            repo,
            chunk_size,
            json,
        } => {
            validate_git_ref(&git_ref).map_err(|err| CliError::Usage(err.message))?;
            let chunk_size = resolve_chunk_size(chunk_size)?;
            let local_repo = match repo {
                Some(dir) => dir,
                None => std::env::current_dir()?,
            };
            ensure_local_git_repo(&local_repo).await?;

            let target_branch = match branch {
                Some(explicit) => normalize_and_validate_git_branch(&explicit)
                    .map_err(|err| CliError::Usage(err.message))?,
                None if git_ref == "HEAD" => {
                    let sym = run_local_git(&local_repo, &["symbolic-ref", "--short", "HEAD"]).await?;
                    if !sym.status.success() {
                        return Err(CliError::Usage(
                            "detached HEAD requires explicit `--branch <TARGET_BRANCH>` for `epsilon git-sync push HEAD`"
                                .to_owned(),
                        ));
                    }
                    let branch_str = String::from_utf8_lossy(&sym.stdout).trim().to_owned();
                    normalize_and_validate_git_branch(&branch_str)
                        .map_err(|err| CliError::Usage(err.message))?
                }
                None => normalize_and_validate_git_branch(&git_ref).map_err(|_| {
                    CliError::Usage(format!(
                        "ref '{git_ref}' cannot be mapped to a branch automatically; pass `--branch <TARGET_BRANCH>`"
                    ))
                })?,
            };

            // 1. Create temp git bundle locally.
            let tmp_dir = tempfile::tempdir()?;
            let local_bundle = tmp_dir.path().join("push.bundle");
            let bundle_str = local_bundle
                .to_str()
                .ok_or_else(|| CliError::Usage("temp bundle path is not valid UTF-8".to_owned()))?;
            let create_out =
                run_local_git(&local_repo, &["bundle", "create", bundle_str, &git_ref]).await?;
            if !create_out.status.success() {
                let stderr = String::from_utf8_lossy(&create_out.stderr)
                    .trim()
                    .to_owned();
                return Err(CliError::Usage(format!(
                    "git bundle create failed for '{git_ref}': {stderr}"
                )));
            }
            let bundle_bytes = read_bounded_regular_bytes(
                &local_bundle,
                DEFAULT_MAX_TRANSFER_BYTES,
                "git bundle",
            )?;

            // 2. Connect & upload staging bundle via verified chunked transfer layer.
            let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
            let remote_ws =
                resolve_transfer_workspace(conn.client(), is_remote, workspace.as_deref()).await?;
            let staging_rel = format!(
                "{GIT_SYNC_STAGING_DIR}/push-{}-{}.bundle",
                std::process::id(),
                next_cli_transfer_seq()
            );
            let upload = upload_bytes_chunked(
                conn.client(),
                &remote_ws,
                &staging_rel,
                &bundle_bytes,
                chunk_size,
            )
            .await?;

            // 3. Verify, fetch into target branch, and remove staging bundle on the daemon.
            let apply_resp = conn
                .client()
                .call(
                    "git.bundle_apply",
                    json!({
                        "workspace": remote_ws,
                        "bundle_rel_path": staging_rel,
                        "target_branch": target_branch,
                    }),
                )
                .await?;

            if json {
                print_json(&json!({
                    "direction": "push",
                    "workspace": remote_ws,
                    "git_ref": git_ref,
                    "target_branch": target_branch,
                    "commit": apply_resp.get("commit").cloned().unwrap_or(Value::Null),
                    "bundle_bytes": upload.total_bytes,
                    "sha256_hex": upload.sha256_hex,
                    "chunks": upload.chunks,
                    "cleaned_up": apply_resp.get("cleaned_up").and_then(Value::as_bool).unwrap_or(true),
                }))?;
            } else {
                let commit = apply_resp
                    .get("commit")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                println!(
                    "Synced {git_ref} ({commit}) -> {remote_ws} branch '{target_branch}' ({} bytes, {} chunk(s))",
                    upload.total_bytes, upload.chunks
                );
            }
        }
        GitSyncCommands::Pull {
            git_ref,
            workspace,
            branch,
            repo,
            chunk_size,
            json,
        } => {
            validate_git_ref(&git_ref).map_err(|err| CliError::Usage(err.message))?;
            let explicit_branch = match branch {
                Some(b) => Some(
                    normalize_and_validate_git_branch(&b)
                        .map_err(|err| CliError::Usage(err.message))?,
                ),
                None => None,
            };
            let chunk_size = resolve_chunk_size(chunk_size)?;
            let local_repo = match repo {
                Some(dir) => dir,
                None => std::env::current_dir()?,
            };
            ensure_local_git_repo(&local_repo).await?;

            let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
            let remote_ws =
                resolve_transfer_workspace(conn.client(), is_remote, workspace.as_deref()).await?;

            // 1. Create staging bundle on target daemon workspace.
            let created = conn
                .client()
                .call(
                    "git.bundle_create",
                    json!({
                        "workspace": remote_ws,
                        "git_ref": git_ref,
                    }),
                )
                .await?;
            let bundle_rel_path = created
                .get("bundle_rel_path")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CliError::Usage(
                        "git.bundle_create response missing 'bundle_rel_path'".to_owned(),
                    )
                })?
                .to_owned();
            let expected_sha = created
                .get("sha256_hex")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            // 2. Download via verified chunked transfer, ALWAYS cleaning up the remote staging
            //    bundle afterwards (even if download fails partway).
            let download_res =
                download_bytes_chunked(conn.client(), &remote_ws, &bundle_rel_path, chunk_size)
                    .await;
            let _ = conn
                .client()
                .call(
                    "git.bundle_cleanup",
                    json!({
                        "workspace": remote_ws,
                        "bundle_rel_path": bundle_rel_path,
                    }),
                )
                .await;
            let download = download_res?;

            if !expected_sha.is_empty()
                && !constant_time_eq(download.sha256_hex.as_bytes(), expected_sha.as_bytes())
            {
                return Err(CliError::Usage(
                    "downloaded git bundle SHA-256 does not match daemon git.bundle_create digest"
                        .to_owned(),
                ));
            }

            // 3. Write to local temp file, verify with `git bundle verify`, and fetch locally.
            let tmp_dir = tempfile::tempdir()?;
            let local_bundle = tmp_dir.path().join("pull.bundle");
            write_local_file_atomic(&local_bundle, &download.payload)?;
            let bundle_str = local_bundle
                .to_str()
                .ok_or_else(|| CliError::Usage("temp bundle path is not valid UTF-8".to_owned()))?;

            let verify_out = run_local_git(&local_repo, &["bundle", "verify", bundle_str]).await?;
            if !verify_out.status.success() {
                let stderr = String::from_utf8_lossy(&verify_out.stderr)
                    .trim()
                    .to_owned();
                return Err(CliError::Usage(format!(
                    "local git bundle verify failed: {stderr}"
                )));
            }

            let heads_out =
                run_local_git(&local_repo, &["bundle", "list-heads", bundle_str]).await?;
            if !heads_out.status.success() {
                let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
                return Err(CliError::Usage(format!(
                    "local git bundle list-heads failed: {stderr}"
                )));
            }
            let (commit_oid, source_ref) = parse_single_local_bundle_head(&heads_out.stdout)?;

            let (refspec, target_label) = if let Some(local_branch) = explicit_branch {
                (
                    format!("{source_ref}:refs/heads/{local_branch}"),
                    format!("refs/heads/{local_branch}"),
                )
            } else if let Some(branch_name) = source_ref.strip_prefix("refs/heads/") {
                let validated = normalize_and_validate_git_branch(branch_name)
                    .map_err(|err| CliError::Usage(err.message))?;
                (
                    format!("{source_ref}:refs/heads/{validated}"),
                    format!("refs/heads/{validated}"),
                )
            } else {
                (source_ref.clone(), "FETCH_HEAD".to_owned())
            };

            let fetch_out = run_local_git(
                &local_repo,
                &["fetch", "--no-tags", "--", bundle_str, &refspec],
            )
            .await?;
            if !fetch_out.status.success() {
                let stderr = String::from_utf8_lossy(&fetch_out.stderr).trim().to_owned();
                return Err(CliError::Usage(format!(
                    "local git fetch from bundle failed: {stderr}"
                )));
            }

            if json {
                print_json(&json!({
                    "direction": "pull",
                    "workspace": remote_ws,
                    "git_ref": git_ref,
                    "source_ref": source_ref,
                    "target_ref": target_label,
                    "commit": commit_oid,
                    "bundle_bytes": download.total_bytes,
                    "sha256_hex": download.sha256_hex,
                    "chunks": download.chunks,
                    "cleaned_up": true,
                }))?;
            } else {
                println!(
                    "Pulled {git_ref} ({commit_oid}) from {remote_ws} -> {target_label} ({} bytes, {} chunk(s))",
                    download.total_bytes, download.chunks
                );
            }
        }
    }

    Ok(())
}
