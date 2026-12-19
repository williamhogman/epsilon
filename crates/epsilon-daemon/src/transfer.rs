//! Chunked peer file transfer and git-bundle sync helpers for `epsilon-daemon`
//! (`[D61]`, `PR-08`, ADR 0016).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{
    FileTransferReceiver, check_tier0_root_path, normalize_segment_for_denylist,
    validate_transfer_rel_path,
};
use epsilon_proto::{PeerId, ProjectSlug, RpcError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::state::{error_codes, map_core_err};
use crate::workspace_file::{active_outer_session_tmpdir, normalize_path_for_tier0_check};

/// Default maximum single file transfer size (64 MiB, configurable via `DaemonConfig`, `PR-08`).
pub const DEFAULT_MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum raw bytes per `transfer.get` / `transfer.chunk` frame (1 MiB raw -> ~1.33 MiB base64,
/// safely below the 16 MiB `MAX_FRAME_BYTES` daemon limit).
pub const MAX_TRANSFER_CHUNK_BYTES: usize = 1024 * 1024;

/// Default raw chunk size for `transfer.get` when the caller omits `chunk_size` (512 KiB).
pub const DEFAULT_TRANSFER_CHUNK_BYTES: usize = 512 * 1024;

/// Maximum active concurrent in-flight chunked uploads per daemon (`PR-08` memory DoS bound).
pub const MAX_CONCURRENT_TRANSFERS: usize = 32;

/// Default idle timeout before an abandoned in-flight chunked upload is pruned (5 minutes, `PR-08`).
pub const DEFAULT_TRANSFER_IDLE_TIMEOUT_MS: u64 = 300_000;

/// Workspace-relative staging directory used strictly by `epsilon git-sync` bundle transfers.
pub const GIT_SYNC_STAGING_DIR: &str = ".epsilon-git-sync";

const MAX_TRANSFER_ID_LEN: usize = 128;
const MAX_GIT_REF_LEN: usize = 256;

/// Active in-flight chunked file upload tracked in `DaemonState` (`SEC-11` peer/project bound).
pub(crate) struct ActiveTransfer {
    pub(crate) canon_workspace: PathBuf,
    pub(crate) receiver: FileTransferReceiver,
    pub(crate) last_activity_ms: u64,
    pub(crate) owner_peer: Option<PeerId>,
    pub(crate) owner_project: Option<ProjectSlug>,
}

/// Validate an opaque transfer identifier fail-closed (`PR-08`).
pub(crate) fn validate_transfer_id(id: &str) -> Result<(), RpcError> {
    if id.is_empty() || id.len() > MAX_TRANSFER_ID_LEN {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid transfer_id: must be 1..={MAX_TRANSFER_ID_LEN} bytes"),
        ));
    }
    if id.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "invalid transfer_id: contains NUL or control characters",
        ));
    }
    Ok(())
}

fn detected_epsilon_home_candidates() -> Vec<String> {
    let mut homes = Vec::new();
    if let Ok(raw) = std::env::var("EPSILON_HOME")
        && !raw.trim().is_empty()
    {
        if let Ok(canon) = std::fs::canonicalize(&raw) {
            homes.push(canon.to_string_lossy().into_owned());
        }
        homes.push(raw);
    }
    if let Some(home) = dirs::home_dir() {
        let dot_eps = home.join(".epsilon");
        if let Ok(canon) = std::fs::canonicalize(&dot_eps) {
            homes.push(canon.to_string_lossy().into_owned());
        }
        homes.push(dot_eps.to_string_lossy().into_owned());
    }
    homes
}

/// Enforce Tier 0 daemon-state and credential root exclusion (`GAP-1`).
fn check_transfer_tier0_root(path_str: &str) -> Result<(), RpcError> {
    let outer_tmpdir = active_outer_session_tmpdir();
    let norm_path = normalize_path_for_tier0_check(path_str, outer_tmpdir.as_deref());
    let homes = detected_epsilon_home_candidates();
    if homes.is_empty() {
        check_tier0_root_path(&norm_path, None)
            .map_err(|_| RpcError::new(RpcError::INVALID_PARAMS, "SECRET_PATH_DENIED"))?;
        return Ok(());
    }
    for home in &homes {
        let norm_home = normalize_path_for_tier0_check(home, outer_tmpdir.as_deref());
        check_tier0_root_path(&norm_path, Some(norm_home.as_str()))
            .map_err(|_| RpcError::new(RpcError::INVALID_PARAMS, "SECRET_PATH_DENIED"))?;
    }
    Ok(())
}

/// Enforce Tier 0 daemon-state, credential, and VCS exclusion on `transfer.get` relative paths
/// (`GAP-1`), permitting strictly validated `.epsilon-git-sync/<name>.bundle` git-sync staging
/// files so `git-sync` bundle transfers remain functional.
fn check_transfer_tier0_rel_path(rel_path: &str) -> Result<(), RpcError> {
    let is_valid_git_sync_bundle = validate_git_sync_staging_rel_path(rel_path).is_ok();
    let mut norm_segs = Vec::new();
    for raw_seg in rel_path.split('/') {
        let norm = normalize_segment_for_denylist(raw_seg);
        for sub in norm.split(['/', '\\']) {
            if !sub.is_empty() {
                norm_segs.push(sub.to_owned());
            }
        }
    }
    for seg in &norm_segs {
        if matches!(
            seg.as_str(),
            ".epsilon"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".git"
                | "ca.key"
                | "bus.key"
                | "node.cert.json"
                | "inbound-policy.json"
        ) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "SECRET_PATH_DENIED",
            ));
        }
        if seg == ".epsilon-git-sync" && !is_valid_git_sync_bundle {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "SECRET_PATH_DENIED",
            ));
        }
    }
    for pair in norm_segs.windows(2) {
        if matches!(
            (pair[0].as_str(), pair[1].as_str()),
            (".config", "epsilon" | "gh" | "gcloud") | (".docker", "config.json")
        ) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "SECRET_PATH_DENIED",
            ));
        }
    }
    Ok(())
}

/// Validate that `workspace` exists, is a directory, passes Tier 0 daemon-state exclusion (`GAP-1`),
/// and return its canonicalized path.
pub(crate) async fn canonicalize_existing_workspace(workspace: &str) -> Result<PathBuf, RpcError> {
    if workspace.trim().is_empty() || workspace.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "workspace path must be non-empty and must not contain NUL or control characters",
        ));
    }
    check_transfer_tier0_root(workspace)?;
    let path = PathBuf::from(workspace);
    let meta = tokio::fs::metadata(&path).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("workspace '{}' not found", path.display()),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to stat workspace '{}': {err}", path.display()),
            )
        }
    })?;
    if !meta.is_dir() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "workspace '{}' must be an existing directory",
                path.display()
            ),
        ));
    }
    let canon = tokio::fs::canonicalize(&path).await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!(
                "failed to canonicalize workspace '{}': {err}",
                path.display()
            ),
        )
    })?;
    check_transfer_tier0_root(&canon.to_string_lossy())?;
    let canon_meta = tokio::fs::metadata(&canon).await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!(
                "failed to stat canonical workspace '{}': {err}",
                canon.display()
            ),
        )
    })?;
    if !canon_meta.is_dir() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("workspace '{}' must be a directory", canon.display()),
        ));
    }
    Ok(canon)
}

/// Early fail-closed check during `transfer.begin` ensuring no existing path component escapes
/// `canon_workspace` via symlink and the destination is not already a symlink or directory.
pub(crate) async fn precheck_transfer_upload_path(
    canon_workspace: &Path,
    rel_path: &str,
) -> Result<(), RpcError> {
    validate_transfer_rel_path(rel_path).map_err(map_core_err)?;
    let segments: Vec<&str> = rel_path.split('/').collect();
    let (parent_segments, file_name) = (
        &segments[..segments.len() - 1],
        segments[segments.len() - 1],
    );

    let mut cur = canon_workspace.to_path_buf();
    for seg in parent_segments {
        cur.push(seg);
        match tokio::fs::symlink_metadata(&cur).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canon_seg =
                        resolve_contained_dir_symlink(canon_workspace, &cur, rel_path).await?;
                    cur = canon_seg;
                } else if !meta.is_dir() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "transfer path '{rel_path}' parent '{}' is not a directory",
                            cur.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Remaining parent components do not exist yet; commit-time creation will build
                // them strictly inside `canon_workspace`.
                return Ok(());
            }
            Err(err) => {
                return Err(RpcError::new(
                    error_codes::IO_ERROR,
                    format!(
                        "failed to inspect parent component '{}' for '{rel_path}': {err}",
                        cur.display()
                    ),
                ));
            }
        }
    }

    let target = cur.join(file_name);
    check_upload_target_leaf(&target, rel_path).await
}

async fn resolve_contained_dir_symlink(
    canon_workspace: &Path,
    candidate: &Path,
    rel_path: &str,
) -> Result<PathBuf, RpcError> {
    let canon_seg = tokio::fs::canonicalize(candidate).await.map_err(|_| {
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "transfer path '{rel_path}' traverses dangling or unresolvable symlink '{}'",
                candidate.display()
            ),
        )
    })?;
    if !canon_seg.starts_with(canon_workspace) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("transfer path '{rel_path}' escapes workspace via symlink"),
        ));
    }
    let target_meta = tokio::fs::metadata(&canon_seg).await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!("failed to stat symlink target for '{rel_path}': {err}"),
        )
    })?;
    if !target_meta.is_dir() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("transfer path '{rel_path}' parent symlink does not point to a directory"),
        ));
    }
    Ok(canon_seg)
}

async fn check_upload_target_leaf(target: &Path, rel_path: &str) -> Result<(), RpcError> {
    match tokio::fs::symlink_metadata(target).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("refusing to write transfer '{rel_path}' through or over a symlink"),
                ));
            }
            if meta.is_dir() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("transfer destination '{rel_path}' is an existing directory"),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(RpcError::new(
            error_codes::IO_ERROR,
            format!(
                "failed to stat transfer destination '{}': {err}",
                target.display()
            ),
        )),
    }
}

/// Safely walk/create parent directories inside `canon_workspace` (rejecting any symlink escaping
/// `canon_workspace`), verify the canonical parent stays inside `canon_workspace`, and atomically
/// write `payload` via temp file + `sync_all` + `rename` (`PR-08`).
pub(crate) async fn write_transfer_file_atomic(
    canon_workspace: &Path,
    rel_path: &str,
    payload: &[u8],
    temp_seq: &AtomicU64,
) -> Result<PathBuf, RpcError> {
    validate_transfer_rel_path(rel_path).map_err(map_core_err)?;
    let segments: Vec<&str> = rel_path.split('/').collect();
    let (parent_segments, file_name) = (
        &segments[..segments.len() - 1],
        segments[segments.len() - 1],
    );

    // Walk and create parent directories strictly one component at a time so we never follow an
    // escaping symlink with `create_dir_all`.
    let mut cur = canon_workspace.to_path_buf();
    for seg in parent_segments {
        cur.push(seg);
        match tokio::fs::symlink_metadata(&cur).await {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    cur = resolve_contained_dir_symlink(canon_workspace, &cur, rel_path).await?;
                } else if !meta.is_dir() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "transfer path '{rel_path}' parent '{}' is not a directory",
                            cur.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match tokio::fs::create_dir(&cur).await {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = tokio::fs::symlink_metadata(&cur).await.map_err(|e| {
                            RpcError::new(
                                error_codes::IO_ERROR,
                                format!("failed to re-stat '{}': {e}", cur.display()),
                            )
                        })?;
                        if meta.file_type().is_symlink() {
                            cur = resolve_contained_dir_symlink(canon_workspace, &cur, rel_path)
                                .await?;
                        } else if !meta.is_dir() {
                            return Err(RpcError::new(
                                RpcError::INVALID_PARAMS,
                                format!(
                                    "transfer path '{rel_path}' parent '{}' is not a directory",
                                    cur.display()
                                ),
                            ));
                        }
                    }
                    Err(create_err) => {
                        return Err(RpcError::new(
                            error_codes::IO_ERROR,
                            format!(
                                "failed to create parent directory '{}' for '{rel_path}': {create_err}",
                                cur.display()
                            ),
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(RpcError::new(
                    error_codes::IO_ERROR,
                    format!(
                        "failed to inspect parent component '{}' for '{rel_path}': {err}",
                        cur.display()
                    ),
                ));
            }
        }
    }

    // Re-canonicalize final parent directory and enforce strict workspace containment.
    let canon_parent = tokio::fs::canonicalize(&cur).await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!("failed to canonicalize parent directory for '{rel_path}': {err}"),
        )
    })?;
    if !canon_parent.starts_with(canon_workspace) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("transfer path '{rel_path}' parent escapes workspace"),
        ));
    }

    let target = canon_parent.join(file_name);
    check_upload_target_leaf(&target, rel_path).await?;

    let seq = temp_seq.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(".epsilon-xfer-{}-{seq}.tmp", std::process::id()));

    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = open_opts.open(&tmp_path).await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!(
                "failed to create staging temp file '{}': {err}",
                tmp_path.display()
            ),
        )
    })?;

    let write_res: Result<(), std::io::Error> = async {
        file.write_all(payload).await?;
        file.flush().await?;
        file.sync_all().await?;
        Ok(())
    }
    .await;
    drop(file);

    if let Err(err) = write_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(RpcError::new(
            error_codes::IO_ERROR,
            format!(
                "failed to write staging temp file '{}': {err}",
                tmp_path.display()
            ),
        ));
    }

    // Re-check leaf right before atomic rename so a concurrent symlink swap fails closed.
    if let Err(err) = check_upload_target_leaf(&target, rel_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err);
    }

    if let Err(err) = tokio::fs::rename(&tmp_path, &target).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(RpcError::new(
            error_codes::IO_ERROR,
            format!(
                "failed to commit transfer '{}' to '{}': {err}",
                rel_path,
                target.display()
            ),
        ));
    }

    Ok(target)
}

/// Validate symlink containment, pre-stat, open with `O_NONBLOCK | O_NOFOLLOW`, `fstat`
/// `is_file()`, and perform a bounded read of `rel_path` inside `canon_workspace` (`PR-08`).
pub(crate) async fn read_workspace_transfer_file(
    canon_workspace: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, RpcError> {
    validate_transfer_rel_path(rel_path).map_err(map_core_err)?;
    check_transfer_tier0_root(&canon_workspace.to_string_lossy())?;
    check_transfer_tier0_rel_path(rel_path)?;
    let candidate = canon_workspace.join(rel_path);

    // 1. Confirm entry exists (without opening it) so missing files report NOT_FOUND cleanly.
    tokio::fs::symlink_metadata(&candidate)
        .await
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("transfer file '{rel_path}' not found in workspace"),
                )
            } else {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to stat transfer file '{rel_path}': {err}"),
                )
            }
        })?;

    // 2. Canonicalize (uses lstat/readlink only, FIFO-safe) and reject symlink escapes.
    let canon_target = tokio::fs::canonicalize(&candidate).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("transfer file '{rel_path}' target not found (dangling symlink)"),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to resolve transfer file '{rel_path}': {err}"),
            )
        }
    })?;
    if !canon_target.starts_with(canon_workspace) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("transfer file '{rel_path}' escapes workspace via symlink"),
        ));
    }
    if let Ok(tail) = canon_target.strip_prefix(canon_workspace) {
        let tail_rel: Vec<&str> = tail
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        check_transfer_tier0_rel_path(&tail_rel.join("/"))?;
    }
    if validate_git_sync_staging_rel_path(rel_path).is_err() {
        check_transfer_tier0_root(&canon_target.to_string_lossy())?;
    }

    // 3. Pre-stat resolved path before open(2) so FIFOs, directories, sockets, devices, and
    //    oversized files fail closed without ever invoking open(2).
    let pre_meta = tokio::fs::metadata(&canon_target).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("transfer file '{rel_path}' not found"),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to stat transfer file '{rel_path}': {err}"),
            )
        }
    })?;
    if !pre_meta.is_file() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("transfer path '{rel_path}' must be a regular file"),
        ));
    }
    if pre_meta.len() > max_bytes {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "transfer file '{rel_path}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                pre_meta.len()
            ),
        ));
    }

    // 4. Open with O_NONBLOCK | O_NOFOLLOW on Unix so a TOCTOU swap to a FIFO or symlink fails
    //    closed immediately without blocking.
    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let file = opts.open(&canon_target).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("transfer file '{rel_path}' not found"),
            )
        } else {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to open transfer file '{rel_path}': {err}"),
            )
        }
    })?;

    // 5. Re-verify via fstat on the open descriptor before reading.
    let fmeta = file.metadata().await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!("failed to fstat transfer file '{rel_path}': {err}"),
        )
    })?;
    if !fmeta.is_file() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("transfer path '{rel_path}' must be a regular file"),
        ));
    }
    if fmeta.len() > max_bytes {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "transfer file '{rel_path}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                fmeta.len()
            ),
        ));
    }

    // 6. Read strictly bounded bytes so a concurrently growing file cannot exceed `max_bytes`.
    let cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap.min(1024 * 1024));
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .await
        .map_err(|err| {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to read transfer file '{rel_path}': {err}"),
            )
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "transfer file '{rel_path}' exceeded maximum allowed size ({max_bytes} bytes) while reading"
            ),
        ));
    }
    Ok(buf)
}

/// Strictly validate a git ref argument against option/flag injection and refspec smuggling (`PR-08`).
pub fn validate_git_ref(raw: &str) -> Result<(), RpcError> {
    if raw.is_empty() || raw.len() > MAX_GIT_REF_LEN {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git ref '{raw}': must be 1..={MAX_GIT_REF_LEN} bytes"),
        ));
    }
    if raw.starts_with('-') {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git ref '{raw}': must not start with '-' (option injection rejected)"),
        ));
    }
    if raw.starts_with('+') {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid git ref '{raw}': must not start with '+' (force-refspec injection rejected)"
            ),
        ));
    }
    if raw == "@" {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git ref '{raw}': bare '@' is disallowed"),
        ));
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git ref '{raw}': must not contain whitespace or control characters"),
        ));
    }
    if raw.contains(':')
        || raw.contains('\\')
        || raw.contains("..")
        || raw.contains("@{")
        || raw.contains('?')
        || raw.contains('*')
        || raw.contains('[')
        || raw.contains('^')
        || raw.contains('~')
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git ref '{raw}': contains disallowed git ref characters"),
        ));
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") || raw.ends_with(".lock") {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git ref '{raw}': malformed ref path"),
        ));
    }
    for segment in raw.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.starts_with('.')
            || segment.ends_with('.')
            || segment.starts_with('-')
            || segment.ends_with(".lock")
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid git ref '{raw}': malformed segment '{segment}'"),
            ));
        }
    }
    Ok(())
}

/// Normalize (strip optional `refs/heads/`) and strictly validate a target git branch name (`PR-08`).
pub fn normalize_and_validate_git_branch(raw: &str) -> Result<String, RpcError> {
    let stripped = raw.strip_prefix("refs/heads/").unwrap_or(raw);
    validate_git_ref(stripped)?;
    if stripped == "HEAD" || stripped.contains('~') || stripped.contains('^') {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid git branch name '{raw}'"),
        ));
    }
    Ok(stripped.to_owned())
}

/// Enforce that a git-sync bundle path is strictly `.epsilon-git-sync/<name>.bundle`.
pub(crate) fn validate_git_sync_staging_rel_path(rel_path: &str) -> Result<(), RpcError> {
    validate_transfer_rel_path(rel_path).map_err(map_core_err)?;
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments.len() != 2
        || segments[0] != GIT_SYNC_STAGING_DIR
        || !segments[1].ends_with(".bundle")
        || segments[1].len() <= ".bundle".len()
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid git bundle staging path '{rel_path}': expected '{GIT_SYNC_STAGING_DIR}/<name>.bundle'"
            ),
        ));
    }
    Ok(())
}

/// Execute `git -C <repo_dir> <args...>` asynchronously with interactive prompts disabled.
pub(crate) async fn run_git(
    repo_dir: &Path,
    args: &[&str],
) -> Result<std::process::Output, RpcError> {
    Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|err| {
            RpcError::new(
                error_codes::PROCESS_ERROR,
                format!("failed to spawn git in '{}': {err}", repo_dir.display()),
            )
        })
}

/// Verify that `canon_workspace` is a git repository.
pub(crate) async fn ensure_git_repo(canon_workspace: &Path) -> Result<(), RpcError> {
    let out = run_git(canon_workspace, &["rev-parse", "--git-dir"]).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "workspace '{}' is not a git repository: {stderr}",
                canon_workspace.display()
            ),
        ));
    }
    Ok(())
}

/// Parse strictly one `<oid> <refname>` entry from `git bundle list-heads` output and validate
/// both the commit OID and refname fail-closed (`PR-08`).
pub(crate) fn parse_single_bundle_head(stdout: &[u8]) -> Result<(String, String), RpcError> {
    let text = std::str::from_utf8(stdout).map_err(|err| {
        RpcError::new(
            error_codes::PROCESS_ERROR,
            format!("git bundle list-heads produced non-UTF-8 output: {err}"),
        )
    })?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "git bundle must contain exactly 1 ref head, found {}",
                lines.len()
            ),
        ));
    }
    let mut parts = lines[0].split_whitespace();
    let Some(oid) = parts.next() else {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "malformed git bundle list-heads entry (missing OID)",
        ));
    };
    let Some(refname) = parts.next() else {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "malformed git bundle list-heads entry (missing refname)",
        ));
    };
    if parts.next().is_some() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "malformed git bundle list-heads entry (unexpected extra fields)",
        ));
    }
    if !(oid.len() == 40 || oid.len() == 64)
        || !oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid commit OID '{oid}' in git bundle"),
        ));
    }
    validate_git_ref(refname)?;
    if refname != "HEAD" && !refname.starts_with("refs/") {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid git bundle head refname '{refname}': must be 'HEAD' or start with 'refs/'"
            ),
        ));
    }
    Ok((oid.to_owned(), refname.to_owned()))
}

/// Best-effort safe removal of a staging bundle inside `.epsilon-git-sync/` and its parent
/// staging directory if empty. Never follows symlinks.
pub(crate) async fn cleanup_staging_bundle(canon_workspace: &Path, bundle_rel_path: &str) {
    if validate_git_sync_staging_rel_path(bundle_rel_path).is_err() {
        return;
    }
    let staging_dir = canon_workspace.join(GIT_SYNC_STAGING_DIR);
    let Ok(dir_meta) = tokio::fs::symlink_metadata(&staging_dir).await else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let bundle_abs = canon_workspace.join(bundle_rel_path);
    if let Ok(file_meta) = tokio::fs::symlink_metadata(&bundle_abs).await
        && !file_meta.file_type().is_symlink()
        && file_meta.is_file()
    {
        let _ = tokio::fs::remove_file(&bundle_abs).await;
    }
    let _ = tokio::fs::remove_dir(&staging_dir).await;
}

/// Ensure `.epsilon-git-sync` exists as a real (non-symlink) directory inside `canon_workspace`.
pub(crate) async fn ensure_staging_dir(canon_workspace: &Path) -> Result<PathBuf, RpcError> {
    let staging_dir = canon_workspace.join(GIT_SYNC_STAGING_DIR);
    match tokio::fs::symlink_metadata(&staging_dir).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "git-sync staging path '{GIT_SYNC_STAGING_DIR}' must be a regular directory, not a symlink or file"
                    ),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match tokio::fs::create_dir(&staging_dir).await {
                Ok(()) => {}
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = tokio::fs::symlink_metadata(&staging_dir)
                        .await
                        .map_err(|e| {
                            RpcError::new(
                                error_codes::IO_ERROR,
                                format!("failed to inspect staging dir: {e}"),
                            )
                        })?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "git-sync staging path '{GIT_SYNC_STAGING_DIR}' must be a regular directory"
                            ),
                        ));
                    }
                }
                Err(ce) => {
                    return Err(RpcError::new(
                        error_codes::IO_ERROR,
                        format!("failed to create staging dir '{GIT_SYNC_STAGING_DIR}': {ce}"),
                    ));
                }
            }
        }
        Err(err) => {
            return Err(RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to stat staging dir '{GIT_SYNC_STAGING_DIR}': {err}"),
            ));
        }
    }
    let canon_staging = tokio::fs::canonicalize(&staging_dir).await.map_err(|err| {
        RpcError::new(
            error_codes::IO_ERROR,
            format!("failed to canonicalize staging dir: {err}"),
        )
    })?;
    if !canon_staging.starts_with(canon_workspace) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "git-sync staging directory escapes workspace",
        ));
    }
    Ok(canon_staging)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_git_ref_and_branch_reject_option_and_refspec_injection() {
        for valid in [
            "HEAD",
            "main",
            "feature/foo-1_2",
            "refs/heads/main",
            "v1.2.3",
        ] {
            assert!(
                validate_git_ref(valid).is_ok(),
                "expected ref '{valid}' to be accepted"
            );
        }
        for bad in [
            "",
            "-f",
            "--upload-pack=id",
            "HEAD:refs/heads/main",
            "a..b",
            "a@{0}",
            "bad ref",
            "bad\nref",
            "bad\0ref",
            "/leading",
            "trailing/",
            "a//b",
            "a/.hidden",
            "a/-dash",
            "branch.lock",
            "a\\b",
            "a*b",
            "a?b",
            "a[0]",
            "+main",
            "+refs/heads/main",
            "^HEAD",
            "HEAD~1",
            "@",
            "foo.lock/bar",
        ] {
            assert!(
                validate_git_ref(bad).is_err(),
                "expected ref '{bad}' to be rejected"
            );
        }

        assert_eq!(
            normalize_and_validate_git_branch("refs/heads/feat/x").unwrap(),
            "feat/x"
        );
        assert_eq!(normalize_and_validate_git_branch("main").unwrap(), "main");
        assert!(normalize_and_validate_git_branch("HEAD").is_err());
        assert!(normalize_and_validate_git_branch("main~1").is_err());
        assert!(normalize_and_validate_git_branch("main^1").is_err());
        assert!(normalize_and_validate_git_branch("-flag").is_err());
    }

    #[test]
    fn validate_git_sync_staging_rel_path_enforces_strict_staging_prefix() {
        assert!(validate_git_sync_staging_rel_path(".epsilon-git-sync/push-1.bundle").is_ok());
        for bad in [
            "push-1.bundle",
            ".epsilon-git-sync/.bundle",
            ".epsilon-git-sync/not-a-bundle.txt",
            ".epsilon-git-sync/sub/push-1.bundle",
            "../.epsilon-git-sync/push-1.bundle",
            ".epsilon-git-sync/-flag.bundle",
        ] {
            assert!(
                validate_git_sync_staging_rel_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_single_bundle_head_enforces_head_or_refs_prefix_and_rejects_crafted_plus_oid() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_single_bundle_head(format!("{oid} HEAD\n").as_bytes()).unwrap(),
            (oid.to_owned(), "HEAD".to_owned())
        );
        assert_eq!(
            parse_single_bundle_head(format!("{oid} refs/heads/main\n").as_bytes()).unwrap(),
            (oid.to_owned(), "refs/heads/main".to_owned())
        );
        for crafted_ref in [
            format!("+{oid}"),
            "+refs/heads/main".to_owned(),
            oid.to_owned(),
            "main".to_owned(),
            "HEAD~1".to_owned(),
            "refs/heads/foo.lock/bar".to_owned(),
        ] {
            let line = format!("{oid} {crafted_ref}\n");
            assert!(
                parse_single_bundle_head(line.as_bytes()).is_err(),
                "expected crafted bundle head '{crafted_ref}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn gap1_transfer_denies_tier0_daemon_state_credentials_and_git_internals() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();

        // Create realistic Tier 0 directories and files inside temp root.
        let dot_eps = root.join(".epsilon");
        let mesh_dir = dot_eps.join("mesh");
        let agent_ws = dot_eps.join("agents/worker-1/workspace");
        let ssh_dir = root.join(".ssh");
        let aws_dir = root.join(".aws");
        let gnupg_dir = root.join(".gnupg");
        let cfg_eps = root.join(".config/epsilon");
        let repo_dir = root.join("repo");
        let git_dir = repo_dir.join(".git");
        let staging_dir = repo_dir.join(".epsilon-git-sync");

        for d in [
            &mesh_dir,
            &agent_ws,
            &ssh_dir,
            &aws_dir,
            &gnupg_dir,
            &cfg_eps,
            &git_dir,
            &staging_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(mesh_dir.join("ca.key"), "private-ca-key").unwrap();
        std::fs::write(mesh_dir.join("bus.key"), "private-bus-key").unwrap();
        std::fs::write(mesh_dir.join("node.cert.json"), "{}").unwrap();
        std::fs::write(mesh_dir.join("inbound-policy.json"), "{}").unwrap();
        std::fs::write(ssh_dir.join("id_ed25519"), "ssh-key").unwrap();
        std::fs::write(aws_dir.join("credentials"), "aws-cred").unwrap();
        std::fs::write(gnupg_dir.join("secring.gpg"), "gpg").unwrap();
        std::fs::write(cfg_eps.join("config.toml"), "cfg").unwrap();
        std::fs::write(git_dir.join("config"), "[core]").unwrap();
        std::fs::write(repo_dir.join("ca.key"), "leaked-ca-key").unwrap();
        std::fs::write(repo_dir.join("node.cert.json"), "{}").unwrap();
        std::fs::write(repo_dir.join("hello.txt"), "hello").unwrap();
        std::fs::write(agent_ws.join("notes.txt"), "isolated-ok").unwrap();
        std::fs::write(staging_dir.join("pull-1.bundle"), "bundle-bytes").unwrap();

        // 1. Forbidden Tier 0 roots MUST be denied by `canonicalize_existing_workspace`.
        for denied_root in [
            &dot_eps, &mesh_dir, &ssh_dir, &aws_dir, &gnupg_dir, &cfg_eps, &git_dir,
        ] {
            let err = canonicalize_existing_workspace(denied_root.to_str().unwrap())
                .await
                .expect_err(&format!(
                    "expected Tier 0 root '{}' to be denied",
                    denied_root.display()
                ));
            assert_eq!(err.message, "SECRET_PATH_DENIED");
        }

        // 2. Scoped isolated agent workspace under `.epsilon/agents/<id>/workspace` MUST succeed.
        let canon_agent_ws = canonicalize_existing_workspace(agent_ws.to_str().unwrap())
            .await
            .expect("isolated agent workspace allowed");
        let agent_bytes = read_workspace_transfer_file(&canon_agent_ws, "notes.txt", 1024)
            .await
            .expect("read inside isolated agent workspace");
        assert_eq!(agent_bytes, b"isolated-ok");

        // 3. Inside a normal workspace, Tier 0 relative paths MUST be denied fail-closed.
        let canon_root = canonicalize_existing_workspace(root.to_str().unwrap())
            .await
            .expect("temp root allowed");
        for denied_rel in [
            ".epsilon/mesh/ca.key",
            ".epsilon/mesh/bus.key",
            ".epsilon/mesh/node.cert.json",
            ".epsilon/mesh/inbound-policy.json",
            ".config/epsilon/config.toml",
            ".ssh/id_ed25519",
            ".aws/credentials",
            ".gnupg/secring.gpg",
            "repo/.git/config",
            "repo/ca.key",
            "repo/node.cert.json",
        ] {
            let err = read_workspace_transfer_file(&canon_root, denied_rel, 1024)
                .await
                .expect_err(&format!(
                    "expected Tier 0 rel_path '{denied_rel}' to be denied"
                ));
            assert_eq!(err.message, "SECRET_PATH_DENIED");
        }

        // 4. Normal file and valid git-sync staging bundle inside repo MUST still work!
        let canon_repo = canonicalize_existing_workspace(repo_dir.to_str().unwrap())
            .await
            .expect("repo allowed");
        assert_eq!(
            read_workspace_transfer_file(&canon_repo, "hello.txt", 1024)
                .await
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            read_workspace_transfer_file(&canon_repo, ".epsilon-git-sync/pull-1.bundle", 1024)
                .await
                .unwrap(),
            b"bundle-bytes"
        );
    }
}
