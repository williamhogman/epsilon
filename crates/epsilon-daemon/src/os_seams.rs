//! Real OS implementations of `epsilon_core` I/O seams (`Clock`, `RngSource`, `WorkspaceFs`,
//! `ProcessRunner`, ADR 0003, PR-03).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BashRunResult, Clock, CoreError, CoreResult,
    DEFAULT_BASH_TAIL_MAX_BYTES, ProcessRunner, RngSource, WorkspaceFs, truncate_tail_utf8,
};
use epsilon_proto::{DirenvMode, EntryId, SessionId, StreamChannel, TaskId, TaskInfo, TaskState};

use crate::direnv::{DirenvConfig, DirenvDelta, DirenvResolution, OsDirenvResolver};
use futures::channel::mpsc::UnboundedSender;
use serde::{Deserialize, Serialize};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, watch};

/// Proposed default foreground wait threshold before auto-backgrounding a `bash` command
/// (north-star default is `"TBD, measure first"`).
pub const DEFAULT_BASH_WAIT_MS: u64 = 120_000;

/// Proposed default grace window between `SIGTERM` and `SIGKILL` when cancelling a process group
/// (north-star default is `"TBD, measure first"`).
pub const DEFAULT_KILL_GRACE_MS: u64 = 500;

/// Wall-clock `Clock` implementation backed by `SystemTime::now()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
}

/// OS entropy `RngSource` implementation backed by `rand::random`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRng;

impl RngSource for SystemRng {
    fn next_u64(&self) -> u64 {
        rand::random::<u64>()
    }
}

/// Real filesystem `WorkspaceFs` implementation using `tokio::fs`.
///
/// Used strictly for epsilon private state files (sessions, boards, rosters, schedules, logs,
/// sync/user-agent state). Ensures parent directories exist before writes, writes whole files
/// atomically with `0600` mode, `O_NOFOLLOW`, `sync_all`, rename, and parent-directory fsync,
/// and appends lines with `0600` mode, `O_NOFOLLOW`, flush, `sync_data`, and parent-directory
/// fsync on new file creation while failing closed on symlinks.
#[derive(Debug, Default)]
pub struct OsWorkspaceFs {
    tmp_counter: AtomicU64,
    append_locks: StdMutex<BTreeMap<String, Arc<AsyncMutex<()>>>>,
}

impl OsWorkspaceFs {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_for_path(&self, path: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self
            .append_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            map.entry(path.to_owned())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    /// Atomically persist a [`DurableManifest`] under this `OsWorkspaceFs`'s per-path lock
    /// using private `0600` + `O_NOFOLLOW` + `sync_data()` + parent-dir `fsync` (`ADR 0021`).
    pub async fn write_durable_manifest(
        &self,
        path: &str,
        manifest: &DurableManifest,
    ) -> CoreResult<()> {
        let lock = self.lock_for_path(path);
        let _guard = lock.lock().await;
        write_durable_manifest(Path::new(path), manifest).await
    }

    /// Read and validate a [`DurableManifest`] under this `OsWorkspaceFs`'s per-path lock
    /// using `O_NOFOLLOW` (`ADR 0021`, `PR-08`).
    pub async fn read_durable_manifest(&self, path: &str) -> CoreResult<DurableManifest> {
        let lock = self.lock_for_path(path);
        let _guard = lock.lock().await;
        read_durable_manifest(Path::new(path)).await
    }
}

/// Maximum serialized byte size accepted when reading a [`DurableManifest`] (`PR-08`).
const MAX_DURABLE_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Atomic durable manifest binding `(session_head, memory_blob_sha256, lease_epoch)` together
/// so power loss or process crashes can never tear session tip, durable memory hash, and
/// active-writer lease epoch (`ADR 0021`, `OPP-11`, `PR-02`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_head: Option<EntryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_blob_sha256: Option<String>,
    pub lease_epoch: u64,
}

impl DurableManifest {
    /// Fail-closed structural validation (`PR-08`).
    pub fn validate(&self) -> CoreResult<()> {
        if let Some(ref head) = self.session_head {
            let s = head.as_str();
            if s.trim().is_empty() || s.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(CoreError::InvalidEntry(
                    "durable manifest session_head must be non-empty without control characters"
                        .to_owned(),
                ));
            }
        }
        if let Some(ref sha) = self.memory_blob_sha256
            && (sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        {
            return Err(CoreError::InvalidEntry(
                "durable manifest memory_blob_sha256 must be exactly 64 lowercase hex characters"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Atomically persist a [`DurableManifest`] using private `0600` mode, `O_NOFOLLOW`,
/// `sync_data()`, atomic rename, and parent-directory `fsync` (`ADR 0021`, `PR-08`).
pub async fn write_durable_manifest(path: &Path, manifest: &DurableManifest) -> CoreResult<()> {
    manifest.validate()?;
    let path_str = path.to_string_lossy();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .ok_or_else(|| CoreError::Io(format!("{path_str}: invalid manifest file name")))?;
    ensure_parent_dir(path).await?;

    let mut payload = serde_json::to_vec(manifest)
        .map_err(|err| CoreError::InvalidEntry(format!("serialize durable manifest: {err}")))?;
    payload.push(b'\n');

    let parent = non_empty_parent(path);
    let nonce = rand::random::<u64>();
    let tmp_path = parent.join(format!(
        ".{file_name}.manifest-tmp-{}-{nonce:016x}",
        std::process::id()
    ));

    write_bytes_via_tmp(path, &tmp_path, &payload).await
}

/// Read and validate a [`DurableManifest`] fail-closed using `O_NOFOLLOW` so symlinks are
/// rejected without traversal (`ADR 0021`, `PR-08`).
pub async fn read_durable_manifest(path: &Path) -> CoreResult<DurableManifest> {
    let path_str = path.to_string_lossy();
    let exists = reject_symlink_or_non_regular(path).await?;
    if !exists {
        return Err(CoreError::NotFound(path_str.into_owned()));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .await
        .map_err(|err| map_fs_err(&path_str, err))?;

    let meta = file
        .metadata()
        .await
        .map_err(|err| map_fs_err(&path_str, err))?;
    if !meta.is_file() {
        return Err(CoreError::Io(format!(
            "{path_str}: manifest target is not a regular file"
        )));
    }
    if meta.len() > MAX_DURABLE_MANIFEST_BYTES {
        return Err(CoreError::InvalidEntry(format!(
            "{path_str}: durable manifest size ({} bytes) exceeds max {MAX_DURABLE_MANIFEST_BYTES}",
            meta.len()
        )));
    }

    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut buf)
        .await
        .map_err(|err| map_fs_err(&path_str, err))?;

    let manifest: DurableManifest = serde_json::from_slice(&buf).map_err(|err| {
        CoreError::InvalidEntry(format!("{path_str}: corrupt durable manifest JSON: {err}"))
    })?;
    manifest.validate()?;
    Ok(manifest)
}

fn map_fs_err(path: &str, err: std::io::Error) -> CoreError {
    if err.kind() == ErrorKind::NotFound {
        CoreError::NotFound(path.to_owned())
    } else {
        CoreError::Io(format!("{path}: {err}"))
    }
}

fn non_empty_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

async fn ensure_parent_dir(path: &Path) -> CoreResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).await.map_err(|err| {
            CoreError::Io(format!("create_dir_all '{}': {err}", parent.display()))
        })?;
    }
    Ok(())
}

/// Reject any symlink (live or dangling) or non-regular file at `path`.
/// Returns `Ok(true)` if an existing regular file is present, `Ok(false)` if missing.
async fn reject_symlink_or_non_regular(path: &Path) -> CoreResult<bool> {
    match fs::symlink_metadata(path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Io(format!(
                    "{}: refusing to follow symlink",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CoreError::Io(format!(
                    "{}: target is not a regular file",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CoreError::Io(format!(
            "symlink_metadata '{}': {err}",
            path.display()
        ))),
    }
}

async fn sync_parent_dir(target: &Path) -> CoreResult<()> {
    let parent = non_empty_parent(target);
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_DIRECTORY);
        let dir = opts.open(parent).await.map_err(|err| {
            CoreError::Io(format!(
                "open parent dir '{}' for fsync: {err}",
                parent.display()
            ))
        })?;
        dir.sync_all().await.map_err(|err| {
            CoreError::Io(format!("fsync parent dir '{}': {err}", parent.display()))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

async fn write_bytes_via_tmp(target: &Path, tmp_path: &Path, data: &[u8]) -> CoreResult<()> {
    reject_symlink_or_non_regular(target).await?;

    // Fail closed if `tmp_path` already exists (including a pre-planted symlink).
    // Because `create_new(true)` + `O_NOFOLLOW` fails atomically without opening an existing
    // entry, we return immediately without unlinking a path we did not create.
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(tmp_path)
        .await
        .map_err(|err| CoreError::Io(format!("open temp file '{}': {err}", tmp_path.display())))?;

    let write_and_rename = async {
        let meta = file.metadata().await.map_err(|err| {
            CoreError::Io(format!("stat temp file '{}': {err}", tmp_path.display()))
        })?;
        if !meta.is_file() {
            return Err(CoreError::Io(format!(
                "temp file '{}' is not a regular file",
                tmp_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .await
                    .map_err(|err| {
                        CoreError::Io(format!(
                            "chmod 0600 temp file '{}': {err}",
                            tmp_path.display()
                        ))
                    })?;
            }
        }
        file.write_all(data).await.map_err(|err| {
            CoreError::Io(format!("write temp file '{}': {err}", tmp_path.display()))
        })?;
        file.flush().await.map_err(|err| {
            CoreError::Io(format!("flush temp file '{}': {err}", tmp_path.display()))
        })?;
        file.sync_all().await.map_err(|err| {
            CoreError::Io(format!(
                "sync_all temp file '{}': {err}",
                tmp_path.display()
            ))
        })?;
        drop(file);

        // Re-verify target is not a symlink immediately prior to rename.
        reject_symlink_or_non_regular(target).await?;

        fs::rename(tmp_path, target).await.map_err(|err| {
            CoreError::Io(format!(
                "rename '{}' -> '{}': {err}",
                tmp_path.display(),
                target.display()
            ))
        })?;
        Ok(())
    }
    .await;

    if let Err(err) = write_and_rename {
        let _ = fs::remove_file(tmp_path).await;
        return Err(err);
    }

    sync_parent_dir(target).await
}

/// Open `target` for private `0600` append without following symlinks, returning `(file, created_new)`.
async fn open_append_no_follow(target: &Path, path: &str) -> CoreResult<(File, bool)> {
    let mut existing_opts = OpenOptions::new();
    existing_opts.write(true).append(true);
    #[cfg(unix)]
    {
        existing_opts.custom_flags(libc::O_NOFOLLOW);
    }

    match existing_opts.open(target).await {
        Ok(file) => Ok((file, false)),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut create_opts = OpenOptions::new();
            create_opts.write(true).append(true).create_new(true);
            #[cfg(unix)]
            {
                create_opts.mode(0o600);
                create_opts.custom_flags(libc::O_NOFOLLOW);
            }
            match create_opts.open(target).await {
                Ok(file) => Ok((file, true)),
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                    let file = existing_opts
                        .open(target)
                        .await
                        .map_err(|e| map_fs_err(path, e))?;
                    Ok((file, false))
                }
                Err(create_err) => Err(map_fs_err(path, create_err)),
            }
        }
        Err(err) => Err(map_fs_err(path, err)),
    }
}

#[async_trait]
impl WorkspaceFs for OsWorkspaceFs {
    async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        fs::read(path).await.map_err(|err| map_fs_err(path, err))
    }

    async fn read_to_string(&self, path: &str) -> CoreResult<String> {
        fs::read_to_string(path)
            .await
            .map_err(|err| map_fs_err(path, err))
    }

    async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
        let target = Path::new(path);
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
            .ok_or_else(|| CoreError::Io(format!("{path}: invalid target file name")))?;
        ensure_parent_dir(target).await?;

        let path_lock = self.lock_for_path(path);
        let _guard = path_lock.lock().await;

        let parent = non_empty_parent(target);
        let seq = self.tmp_counter.fetch_add(1, Ordering::Relaxed);
        let nonce = rand::random::<u64>();
        let tmp_path = parent.join(format!(
            ".{file_name}.tmp-{}-{seq}-{nonce:016x}",
            std::process::id()
        ));

        write_bytes_via_tmp(target, &tmp_path, data).await
    }

    async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
        if line.contains('\n') || line.contains('\r') {
            return Err(CoreError::InvalidEntry(
                "append_line payload must not contain embedded newline characters".to_owned(),
            ));
        }

        let target = Path::new(path);
        ensure_parent_dir(target).await?;

        let path_lock = self.lock_for_path(path);
        let _guard = path_lock.lock().await;

        reject_symlink_or_non_regular(target).await?;
        let (mut file, created_new) = open_append_no_follow(target, path).await?;

        let meta = file.metadata().await.map_err(|err| map_fs_err(path, err))?;
        if !meta.is_file() {
            return Err(CoreError::Io(format!(
                "{path}: target is not a regular file"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .await
                    .map_err(|err| map_fs_err(path, err))?;
            }
        }

        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');

        file.write_all(&buf)
            .await
            .map_err(|err| map_fs_err(path, err))?;
        file.flush().await.map_err(|err| map_fs_err(path, err))?;
        file.sync_data()
            .await
            .map_err(|err| map_fs_err(path, err))?;
        drop(file);

        if created_new {
            sync_parent_dir(target).await?;
        }
        Ok(())
    }

    async fn exists(&self, path: &str) -> CoreResult<bool> {
        fs::try_exists(path)
            .await
            .map_err(|err| CoreError::Io(format!("{path}: {err}")))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
        let mut entries = fs::read_dir(path)
            .await
            .map_err(|err| map_fs_err(path, err))?;
        let mut names = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|err| CoreError::Io(format!("{path}: {err}")))?
        {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    async fn create_dir_all(&self, path: &str) -> CoreResult<()> {
        fs::create_dir_all(path)
            .await
            .map_err(|err| CoreError::Io(format!("create_dir_all '{path}': {err}")))
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let lock = self.lock_for_path(path);
        let _guard = lock.lock().await;
        let target = Path::new(path);
        fs::remove_file(target)
            .await
            .map_err(|err| map_fs_err(path, err))?;
        sync_parent_dir(target).await?;
        Ok(())
    }
}

/// Extract `(exit_code, signal)` from a process [`ExitStatus`].
///
/// Normal exits yield `(Some(code), None)`. On Unix, signal terminations yield
/// `(Some(128 + sig), Some(sig))` per POSIX convention so callers never confuse signal death
/// with exit code `0`.
pub(crate) fn exit_status_code_and_signal(status: &ExitStatus) -> (Option<i32>, Option<i32>) {
    if let Some(code) = status.code() {
        return (Some(code), None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return (Some(128 + sig), Some(sig));
        }
    }
    (None, None)
}

/// Map common POSIX signal numbers to canonical symbolic names for diagnostic footers.
pub(crate) fn signal_name(sig: i32) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        6 => "SIGABRT",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => "SIG?",
    }
}

/// Shared bounded head+tail output capture buffer + optional spilled log file for a running
/// `bash` child. Keeps RAM strictly `O(tail_max_bytes)` even on multi-gigabyte stdout streams.
struct OutputCapture {
    head_buf: String,
    head_max_bytes: usize,
    head_full: bool,
    tail_buf: String,
    total_bytes: usize,
    log_path: Option<String>,
    log_file: Option<File>,
    spilled: bool,
    spill_failed: bool,
    truncated: bool,
    tail_max_bytes: usize,
}

impl OutputCapture {
    fn new(tail_max_bytes: usize, log_path: Option<String>, log_file: Option<File>) -> Self {
        let spilled = log_file.is_some();
        let head_max_bytes = tail_max_bytes / 4;
        Self {
            head_buf: String::new(),
            head_max_bytes,
            head_full: head_max_bytes == 0,
            tail_buf: String::new(),
            total_bytes: 0,
            log_path,
            log_file,
            spilled,
            spill_failed: false,
            truncated: false,
            tail_max_bytes,
        }
    }

    async fn append_chunk(&mut self, chunk: &str) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());

        if !self.head_full && !chunk.is_empty() {
            let remaining = self.head_max_bytes.saturating_sub(self.head_buf.len());
            if chunk.len() <= remaining {
                self.head_buf.push_str(chunk);
                if self.head_buf.len() >= self.head_max_bytes {
                    self.head_full = true;
                }
            } else {
                let mut take = remaining;
                while take > 0 && !chunk.is_char_boundary(take) {
                    take -= 1;
                }
                self.head_buf.push_str(&chunk[..take]);
                self.head_full = true;
            }
        }

        if let Some(file) = self.log_file.as_mut() {
            let write_ok =
                file.write_all(chunk.as_bytes()).await.is_ok() && file.flush().await.is_ok();
            if !write_ok {
                self.log_file = None;
                self.spilled = false;
                self.spill_failed = true;
                self.truncated = true;
            }
            if chunk.len() >= self.tail_max_bytes {
                let (tail, _) = truncate_tail_utf8(chunk, self.tail_max_bytes);
                self.tail_buf = tail.to_owned();
                self.truncated = true;
            } else {
                self.tail_buf.push_str(chunk);
                self.keep_bounded_tail();
            }
            return;
        }

        self.tail_buf.push_str(chunk);
        if self.tail_buf.len() > self.tail_max_bytes {
            if !self.spill_failed
                && let Some(path) = self.log_path.clone()
                && !self.activate_log_file(&path).await
            {
                self.spill_failed = true;
                self.truncated = true;
            }
            self.keep_bounded_tail();
        }
    }

    async fn activate_log_file(&mut self, path: &str) -> bool {
        if self.log_file.is_some() {
            return true;
        }
        if ensure_parent_dir(Path::new(path)).await.is_err() {
            return false;
        }
        let Ok(mut file) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .await
        else {
            return false;
        };
        if !self.tail_buf.is_empty()
            && (file.write_all(self.tail_buf.as_bytes()).await.is_err()
                || file.flush().await.is_err())
        {
            return false;
        }
        self.log_file = Some(file);
        self.spilled = true;
        true
    }

    fn keep_bounded_tail(&mut self) {
        let retain = self.tail_max_bytes.saturating_mul(2).max(4096);
        if self.tail_buf.len() > retain {
            let (tail, _) = truncate_tail_utf8(&self.tail_buf, self.tail_max_bytes);
            self.tail_buf = tail.to_owned();
            self.truncated = true;
        }
    }

    fn tail_and_spill(&self) -> (String, bool, Option<String>) {
        self.tail_and_spill_with_suffix(None)
    }

    /// Return the bounded output strictly within `self.tail_max_bytes`, reserving space up front
    /// for an optional diagnostic `suffix` (e.g. POSIX signal footer) so appending the footer
    /// NEVER exceeds `tail_max_bytes` or triggers double-truncation in `AgentLoop::execute_bash`.
    fn tail_and_spill_with_suffix(&self, suffix: Option<&str>) -> (String, bool, Option<String>) {
        let log_path = if self.spilled {
            self.log_path.clone()
        } else {
            None
        };
        let suffix_str = suffix.unwrap_or("");
        let append_suffix = |buf: &mut String| {
            if !suffix_str.is_empty() {
                if !buf.is_empty() && !buf.ends_with('\n') {
                    buf.push('\n');
                }
                buf.push_str(suffix_str);
            }
        };

        let sep_len = usize::from(
            !suffix_str.is_empty() && !self.tail_buf.is_empty() && !self.tail_buf.ends_with('\n'),
        );
        let untruncated_len = self
            .tail_buf
            .len()
            .saturating_add(sep_len)
            .saturating_add(suffix_str.len());

        if self.total_bytes <= self.tail_max_bytes
            && !self.truncated
            && untruncated_len <= self.tail_max_bytes
        {
            let mut out = self.tail_buf.clone();
            append_suffix(&mut out);
            debug_assert!(out.len() <= self.tail_max_bytes);
            return (out, false, log_path);
        }

        if suffix_str.len() >= self.tail_max_bytes {
            let (bounded_suffix, _) = truncate_tail_utf8(suffix_str, self.tail_max_bytes);
            return (bounded_suffix.to_owned(), true, log_path);
        }

        // Reserve suffix + worst-case 1-byte newline separator inside `self.tail_max_bytes`.
        let reserved_suffix = if suffix_str.is_empty() {
            0
        } else {
            suffix_str.len().saturating_add(1)
        };
        let body_max_bytes = self.tail_max_bytes.saturating_sub(reserved_suffix);

        let format_marker = |omitted: usize| -> String {
            match log_path.as_deref() {
                Some(path) => format!("\n... [{omitted} bytes omitted; full log: {path}] ...\n"),
                None => format!("\n... [{omitted} bytes omitted] ...\n"),
            }
        };

        let max_marker_len = format_marker(self.total_bytes).len();
        if body_max_bytes <= max_marker_len {
            let (tail, _) = truncate_tail_utf8(&self.tail_buf, body_max_bytes);
            let mut out = tail.to_owned();
            append_suffix(&mut out);
            debug_assert!(out.len() <= self.tail_max_bytes);
            return (out, true, log_path);
        }

        let content_budget = body_max_bytes - max_marker_len;
        let head_budget = (content_budget / 4).min(self.head_buf.len());
        let tail_budget = content_budget - head_budget;

        let mut head_end = head_budget;
        while head_end > 0 && !self.head_buf.is_char_boundary(head_end) {
            head_end -= 1;
        }
        let head_floor = head_end.saturating_sub(head_budget / 4);
        if let Some(rel) = self.head_buf.as_bytes()[head_floor..head_end]
            .iter()
            .rposition(|&b| b == b'\n')
        {
            let snapped = head_floor + rel;
            if snapped > 0 {
                head_end = snapped;
            }
        }

        let mut tail_start = self.tail_buf.len().saturating_sub(tail_budget);
        while tail_start < self.tail_buf.len() && !self.tail_buf.is_char_boundary(tail_start) {
            tail_start += 1;
        }
        let at_line_start = tail_start > 0 && self.tail_buf.as_bytes()[tail_start - 1] == b'\n';
        if !at_line_start {
            let tail_snap_limit = tail_start
                .saturating_add(tail_budget / 4)
                .min(self.tail_buf.len());
            if let Some(rel) = self.tail_buf.as_bytes()[tail_start..tail_snap_limit]
                .iter()
                .position(|&b| b == b'\n')
            {
                let snapped = tail_start + rel + 1;
                if snapped < self.tail_buf.len() {
                    tail_start = snapped;
                }
            }
        }

        let kept_tail_len = self.tail_buf.len().saturating_sub(tail_start);
        if head_end == 0
            || kept_tail_len == 0
            || head_end.saturating_add(kept_tail_len) >= self.total_bytes
        {
            let (tail, _) = truncate_tail_utf8(&self.tail_buf, body_max_bytes);
            let mut out = tail.to_owned();
            append_suffix(&mut out);
            debug_assert!(out.len() <= self.tail_max_bytes);
            return (out, true, log_path);
        }

        let omitted = self.total_bytes - head_end - kept_tail_len;
        let marker = format_marker(omitted);
        let mut out =
            String::with_capacity(head_end + marker.len() + kept_tail_len + reserved_suffix);
        out.push_str(&self.head_buf[..head_end]);
        out.push_str(&marker);
        out.push_str(&self.tail_buf[tail_start..]);
        append_suffix(&mut out);
        debug_assert!(out.len() <= self.tail_max_bytes);
        (out, true, log_path)
    }
}

struct ForegroundHandle {
    pgid: Option<i32>,
    cancel_notify: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
    exited_rx: watch::Receiver<bool>,
}

struct BackgroundTaskHandle {
    info: Arc<StdMutex<TaskInfo>>,
    pgid: i32,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    killed: Arc<AtomicBool>,
    exited_rx: watch::Receiver<bool>,
}

/// Real OS `ProcessRunner` executing fresh `bash -c <command>` in yolo mode with Unix process
/// group isolation, live stdout/stderr streaming, auto-backgrounding, stdin piping, and reactive
/// completion notifications (ADR 0003, PR-03).
pub struct OsProcessRunner {
    log_dir: PathBuf,
    tmp_root: Option<PathBuf>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    default_wait_ms: u64,
    tail_max_bytes: usize,
    kill_grace_ms: u64,
    exe_dir: Option<PathBuf>,
    default_direnv_mode: DirenvMode,
    direnv_resolver: Arc<OsDirenvResolver>,
    foreground: Arc<StdMutex<BTreeMap<SessionId, ForegroundHandle>>>,
    tasks: Arc<StdMutex<BTreeMap<TaskId, BackgroundTaskHandle>>>,
    exit_subscribers: Arc<StdMutex<Vec<mpsc::UnboundedSender<TaskInfo>>>>,
    pending_exit_deliveries: Arc<AtomicUsize>,
}

impl OsProcessRunner {
    pub fn new(
        log_dir: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        let direnv_resolver = Arc::new(OsDirenvResolver::new(
            DirenvConfig::default(),
            Arc::clone(&clock),
        ));
        Self {
            log_dir: log_dir.into(),
            tmp_root: None,
            clock,
            rng,
            default_wait_ms: DEFAULT_BASH_WAIT_MS,
            tail_max_bytes: DEFAULT_BASH_TAIL_MAX_BYTES,
            kill_grace_ms: DEFAULT_KILL_GRACE_MS,
            exe_dir: default_exe_dir(),
            default_direnv_mode: DirenvMode::Auto,
            direnv_resolver,
            foreground: Arc::new(StdMutex::new(BTreeMap::new())),
            tasks: Arc::new(StdMutex::new(BTreeMap::new())),
            exit_subscribers: Arc::new(StdMutex::new(Vec::new())),
            pending_exit_deliveries: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Configure a root directory for per-session private `TMPDIR` provisioning (`0700`,
    /// symlink-rejecting).
    pub fn with_tmp_root(mut self, tmp_root: impl Into<PathBuf>) -> Self {
        let path = tmp_root.into();
        self.tmp_root = if path.as_os_str().is_empty() {
            None
        } else {
            Some(path)
        };
        self
    }

    /// Provision (or verify) the private `0700` per-session temporary directory
    /// `<tmp_root>/<safe_session_id>`, failing closed if any component is a symlink or non-dir.
    pub fn ensure_session_tmp_dir(&self, session_id: &SessionId) -> CoreResult<Option<PathBuf>> {
        let Some(root) = &self.tmp_root else {
            return Ok(None);
        };
        if let Some(parent) = root.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                CoreError::Io(format!(
                    "create parent for tmp_root '{}': {err}",
                    root.display()
                ))
            })?;
        }
        ensure_private_dir_0700_no_follow(root)?;

        let safe = sanitize_session_tmp_component(session_id);
        let target = root.join(&safe);
        if target.parent() != Some(root.as_path()) || target.file_name() != Some(OsStr::new(&safe))
        {
            return Err(CoreError::Io(format!(
                "invalid per-session TMPDIR path '{}'",
                target.display()
            )));
        }
        ensure_private_dir_0700_no_follow(&target)?;
        Ok(Some(target))
    }

    /// Best-effort cleanup of `<tmp_root>/<safe_session_id>` after a worker session is killed.
    ///
    /// Verifies that both `tmp_root` and the target directory are non-symlink directories and
    /// that the target is strictly a direct child of `tmp_root`. Ignores `NotFound`.
    pub fn cleanup_session_tmp(&self, session_id: &SessionId) {
        let Some(root) = &self.tmp_root else {
            return;
        };
        let Ok(root_meta) = std::fs::symlink_metadata(root) else {
            return;
        };
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return;
        }
        let safe = sanitize_session_tmp_component(session_id);
        let target = root.join(&safe);
        if target.parent() != Some(root.as_path()) || target.file_name() != Some(OsStr::new(&safe))
        {
            return;
        }
        let target_meta = match std::fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return,
            Err(_) => return,
        };
        if target_meta.file_type().is_symlink() || !target_meta.file_type().is_dir() {
            return;
        }
        let _ = std::fs::remove_dir_all(&target);
    }

    pub fn with_default_wait_ms(mut self, wait_ms: u64) -> Self {
        self.default_wait_ms = wait_ms.max(1);
        self
    }

    pub fn with_tail_max_bytes(mut self, max_bytes: usize) -> Self {
        self.tail_max_bytes = max_bytes.max(1);
        self
    }

    pub fn with_kill_grace_ms(mut self, grace_ms: u64) -> Self {
        self.kill_grace_ms = grace_ms.max(1);
        self
    }

    /// Override the executable directory prepended to `PATH` for spawned `bash` children.
    ///
    /// Defaults to `std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf))`.
    /// Passing `None` (or an empty path) disables `PATH` prepending.
    pub fn with_exe_dir(mut self, exe_dir: Option<PathBuf>) -> Self {
        self.exe_dir = exe_dir.filter(|p| !p.as_os_str().is_empty());
        self
    }

    /// Configure the default `direnv` integration mode used when `BashRunRequest.direnv_mode` is `None`.
    pub fn with_direnv_mode(mut self, mode: DirenvMode) -> Self {
        self.default_direnv_mode = mode;
        self
    }

    /// Inject a custom [`OsDirenvResolver`] (primarily for isolated deterministic tests).
    pub fn with_direnv_resolver(mut self, resolver: Arc<OsDirenvResolver>) -> Self {
        self.direnv_resolver = resolver;
        self
    }

    /// Return `true` iff the configured `direnv` binary is currently available.
    pub fn direnv_available(&self) -> bool {
        self.direnv_resolver.is_available()
    }

    /// Access the underlying [`OsDirenvResolver`].
    pub fn direnv_resolver(&self) -> &Arc<OsDirenvResolver> {
        &self.direnv_resolver
    }

    /// Subscribe to lossless reactive notifications emitted whenever a background `bash` task
    /// exits naturally or fails (explicitly killed tasks suppress wake-up notifications)
    /// (`PR-03`, ADR 0007).
    pub fn on_task_exit(&self) -> mpsc::UnboundedReceiver<TaskInfo> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut subs = self
            .exit_subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        subs.push(tx);
        rx
    }

    /// Acknowledge that one natural background task exit notification has been routed by the
    /// daemon (called after `enqueue_session_work` finishes in `DaemonState`).
    pub fn ack_task_exit_handled(&self) {
        decrement_pending_exit_deliveries(&self.pending_exit_deliveries);
    }

    /// Number of finalized natural background task exits still awaiting daemon routing.
    pub fn pending_exit_deliveries(&self) -> usize {
        self.pending_exit_deliveries.load(Ordering::SeqCst)
    }

    /// Count of background tasks currently `Running` PLUS finalized natural exits still in
    /// flight to the daemon's task-exit router.
    ///
    /// Counts `Running` tasks strictly BEFORE loading `pending_exit_deliveries` (which is
    /// incremented inside `finalize_reaped_task_state` while holding `shared_info`) so a
    /// concurrent reaper transition can never produce a false-zero gap.
    pub fn running_or_pending_tasks_count(&self) -> usize {
        let running = self
            .list_tasks(None)
            .into_iter()
            .filter(|t| t.state == TaskState::Running)
            .count();
        running.saturating_add(self.pending_exit_deliveries.load(Ordering::SeqCst))
    }

    /// List all tracked background tasks (optionally filtered to a single session) in deterministic
    /// `TaskId` order.
    pub fn list_tasks(&self, session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        let guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .filter_map(|handle| {
                let info = handle
                    .info
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                if session_id.is_none_or(|sid| &info.session_id == sid) {
                    Some(info)
                } else {
                    None
                }
            })
            .collect()
    }

    fn log_path_for(&self, id: &str) -> String {
        let safe = sanitize_filename(id);
        self.log_dir
            .join(format!("{safe}.log"))
            .to_string_lossy()
            .into_owned()
    }

    fn spawn_bash_child(
        &self,
        req: &BashRunRequest,
        effective_mode: DirenvMode,
        direnv_delta: Option<&DirenvDelta>,
    ) -> CoreResult<(Child, i32)> {
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg(&req.command)
            .current_dir(&req.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        // Exact env merge order:
        // 1. Base daemon env (strip inherited `DIRENV_*` when mode != `Off`).
        if effective_mode != DirenvMode::Off {
            for (k, _) in std::env::vars_os() {
                if k.to_str().is_some_and(|s| s.starts_with("DIRENV_")) {
                    cmd.env_remove(&k);
                }
            }
        }

        // 2. Apply `DirenvDelta` (`Some(v)` -> `env`, `None` -> `env_remove`).
        if let Some(delta) = direnv_delta {
            for (k, v) in &delta.vars {
                match v {
                    Some(val) => {
                        cmd.env(k, val);
                    }
                    None => {
                        cmd.env_remove(k);
                    }
                }
            }
        }

        // 2b. Private per-session TMPDIR/TEMP/TMP (before `req.env` so explicit overrides win).
        if self.tmp_root.is_some()
            && !req.env.contains_key("TMPDIR")
            && let Some(tmp_dir) = self.ensure_session_tmp_dir(&req.session_id)?
        {
            cmd.env("TMPDIR", &tmp_dir);
            cmd.env("TEMP", &tmp_dir);
            cmd.env("TMP", &tmp_dir);
        }

        // 3. Apply `req.env` LAST so `.envrc` can NEVER clobber `EPSILON_SOCK`, `EPSILON_AGENT`,
        //    `EPSILON_SESSION`, `EPSILON_SWARM`.
        cmd.envs(&req.env);

        // 4. `PATH`: `exe_dir` ALWAYS first ahead of `req_env_path.or(direnv_path)`.
        let req_path = req.env.get("PATH").map(String::as_str);
        let direnv_path_entry = direnv_delta.and_then(|d| d.vars.get("PATH"));
        let direnv_path = direnv_path_entry.and_then(|opt| opt.as_deref());
        let direnv_unset_path = matches!(direnv_path_entry, Some(None));
        let explicit_path = req_path.or(direnv_path);
        let inherited_path = if explicit_path.is_none() && !direnv_unset_path {
            std::env::var_os("PATH")
        } else {
            None
        };
        let default_path = if explicit_path.is_none() && inherited_path.is_none() {
            default_system_path()
        } else {
            None
        };
        if let Some(effective_path) = compute_effective_path(
            self.exe_dir.as_deref(),
            explicit_path,
            inherited_path.as_deref(),
            default_path.as_deref(),
        ) {
            cmd.env("PATH", effective_path);
        }

        #[cfg(unix)]
        cmd.process_group(0);

        let child = cmd.spawn().map_err(|err| {
            CoreError::Process(format!("failed to spawn bash in '{}': {err}", req.cwd))
        })?;
        let pid = child.id().ok_or_else(|| {
            CoreError::Process("spawned bash child exited before PID could be read".to_owned())
        })?;
        let pgid = i32::try_from(pid).map_err(|_| {
            CoreError::Process(format!("spawned child pid {pid} does not fit into i32"))
        })?;
        Ok((child, pgid))
    }

    async fn spawn_background_with_direnv(
        &self,
        req: BashRunRequest,
    ) -> CoreResult<(TaskInfo, Option<String>)> {
        let effective_mode = req.direnv_mode.unwrap_or(self.default_direnv_mode);
        let resolution = self
            .direnv_resolver
            .resolve(Path::new(&req.cwd), effective_mode)
            .await?;
        let (direnv_delta, direnv_notice) = match resolution {
            DirenvResolution::Applied { delta } => (Some(delta), None),
            DirenvResolution::Skipped { notice } => (None, notice),
        };

        let started_at_ms = self.clock.now_ms();
        let task_id = TaskId::from(self.rng.next_id("task"));
        let log_path = self.log_path_for(task_id.as_str());
        ensure_parent_dir(Path::new(&log_path)).await?;

        let log_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .await
            .map_err(|err| CoreError::Io(format!("open task log '{log_path}': {err}")))?;

        let (mut child, pgid) =
            self.spawn_bash_child(&req, effective_mode, direnv_delta.as_ref())?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let capture = Arc::new(AsyncMutex::new(OutputCapture::new(
            self.tail_max_bytes,
            Some(log_path.clone()),
            Some(log_file),
        )));
        let live_tx = Arc::new(StdMutex::new(None));

        let stdout_task = match stdout {
            Some(out) => spawn_stream_reader(
                out,
                StreamChannel::Stdout,
                Arc::clone(&capture),
                Arc::clone(&live_tx),
            ),
            None => tokio::spawn(async {}),
        };
        let stderr_task = match stderr {
            Some(err) => spawn_stream_reader(
                err,
                StreamChannel::Stderr,
                Arc::clone(&capture),
                Arc::clone(&live_tx),
            ),
            None => tokio::spawn(async {}),
        };

        let (exited_tx, exited_rx) = watch::channel(false);
        let task_info = self.promote_to_background(
            task_id,
            &req,
            started_at_ms,
            Some(log_path),
            pgid,
            child,
            stdin,
            stdout_task,
            stderr_task,
            exited_tx,
            exited_rx,
        );

        Ok((task_info, direnv_notice))
    }

    #[allow(clippy::too_many_arguments)]
    fn promote_to_background(
        &self,
        task_id: TaskId,
        req: &BashRunRequest,
        started_at_ms: u64,
        log_path: Option<String>,
        pgid: i32,
        mut child: Child,
        stdin: Option<ChildStdin>,
        stdout_task: tokio::task::JoinHandle<()>,
        stderr_task: tokio::task::JoinHandle<()>,
        exited_tx: watch::Sender<bool>,
        exited_rx: watch::Receiver<bool>,
    ) -> TaskInfo {
        let info = TaskInfo {
            id: task_id.clone(),
            session_id: req.session_id.clone(),
            command: req.command.clone(),
            cwd: req.cwd.clone(),
            state: TaskState::Running,
            started_at_ms,
            finished_at_ms: None,
            log_path,
        };

        let shared_info = Arc::new(StdMutex::new(info.clone()));
        let killed = Arc::new(AtomicBool::new(false));
        let stdin_slot = Arc::new(AsyncMutex::new(stdin));

        {
            let mut tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks.insert(
                task_id.clone(),
                BackgroundTaskHandle {
                    info: Arc::clone(&shared_info),
                    pgid,
                    stdin: Arc::clone(&stdin_slot),
                    killed: Arc::clone(&killed),
                    exited_rx,
                },
            );
        }

        let clock = Arc::clone(&self.clock);
        let subscribers = Arc::clone(&self.exit_subscribers);
        let pending_exit_deliveries = Arc::clone(&self.pending_exit_deliveries);
        let kill_grace_ms = self.kill_grace_ms;

        tokio::spawn(async move {
            let status = child.wait().await;
            let _ = exited_tx.send(true);
            // Close stdin handle once process exits.
            let _ = stdin_slot.lock().await.take();
            // Drain output readers briefly so final chunks hit the log file before notifying.
            let _ = tokio::time::timeout(Duration::from_millis(2_000), async {
                let _ = stdout_task.await;
                let _ = stderr_task.await;
            })
            .await;

            // Mop up any lingering background grandchildren in this process group if killed.
            if killed.load(Ordering::SeqCst) {
                terminate_process_group(pgid, kill_grace_ms).await;
            }

            let finished_at = clock.now_ms();
            if let Some(completed_info) = finalize_reaped_task_state(
                &shared_info,
                &killed,
                &status,
                finished_at,
                &pending_exit_deliveries,
            ) {
                // Explicitly killed tasks suppress reactive exit wake-up notifications so
                // intentional `task.kill` calls do not fire zombie post-turn wake-ups.
                if !notify_exit_subscribers(&subscribers, completed_info) {
                    // No live exit subscriber exists to acknowledge this exit; release
                    // the pending delivery count immediately so it can never leak.
                    decrement_pending_exit_deliveries(&pending_exit_deliveries);
                }
            }
        });

        info
    }
}

/// Atomically transitions a reaped background task out of `TaskState::Running`.
///
/// Locks `shared_info` first and checks both `guard.state == TaskState::Running` and
/// `killed.load(Ordering::SeqCst)` inside the mutex guard so a concurrent `kill_task`
/// cannot race to produce an overwritten terminal state or a spurious exit notification.
///
/// Returns `Some(TaskInfo)` only when this call transitioned `Running` to a natural
/// terminal state (`Exited` or `Failed`) and exit subscribers should be notified.
fn finalize_reaped_task_state(
    shared_info: &StdMutex<TaskInfo>,
    killed: &AtomicBool,
    status: &std::io::Result<ExitStatus>,
    finished_at: u64,
    pending_exit_deliveries: &AtomicUsize,
) -> Option<TaskInfo> {
    let mut guard = shared_info
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.state != TaskState::Running {
        return None;
    }

    let was_killed = killed.load(Ordering::SeqCst);
    guard.state = if was_killed {
        TaskState::Killed
    } else {
        match status {
            Ok(exit_status) => {
                let (code, _sig) = exit_status_code_and_signal(exit_status);
                TaskState::Exited {
                    exit_code: code.unwrap_or(-1),
                }
            }
            Err(err) => TaskState::Failed {
                message: err.to_string(),
            },
        }
    };
    guard.finished_at_ms.get_or_insert(finished_at);

    if was_killed {
        None
    } else {
        // Increment BEFORE releasing `shared_info` lock so `running_or_pending_tasks_count`
        // can never observe `Running == 0` AND `pending_exit_deliveries == 0` in the gap.
        pending_exit_deliveries.fetch_add(1, Ordering::SeqCst);
        Some(guard.clone())
    }
}

fn decrement_pending_exit_deliveries(counter: &AtomicUsize) {
    let _ = counter.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
        Some(v.saturating_sub(1))
    });
}

/// Atomically transitions a background task from `TaskState::Running` to
/// `TaskState::Killed`, strictly preserving any already-finalized terminal state
/// (`Exited`, `Failed`, or `Killed`).
fn finalize_killed_task_state(shared_info: &StdMutex<TaskInfo>, finished_at: u64) {
    let mut guard = shared_info
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.state == TaskState::Running {
        guard.state = TaskState::Killed;
        guard.finished_at_ms.get_or_insert(finished_at);
    }
}

fn notify_exit_subscribers(
    subscribers: &Arc<StdMutex<Vec<mpsc::UnboundedSender<TaskInfo>>>>,
    info: TaskInfo,
) -> bool {
    let mut subs = subscribers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut delivered = false;
    subs.retain(|tx| {
        if tx.send(info.clone()).is_ok() {
            delivered = true;
            true
        } else {
            false
        }
    });
    delivered
}

fn spawn_stream_reader<R>(
    mut reader: R,
    channel: StreamChannel,
    capture: Arc<AsyncMutex<OutputCapture>>,
    live_tx: Arc<StdMutex<Option<UnboundedSender<BashOutputEvent>>>>,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buf[..n]).into_owned();
                    {
                        let mut cap = capture.lock().await;
                        cap.append_chunk(&chunk).await;
                    }
                    let tx_opt = {
                        let guard = live_tx
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.clone()
                    };
                    if let Some(tx) = tx_opt {
                        let _ = tx.unbounded_send(BashOutputEvent { channel, chunk });
                    }
                }
            }
        }
    })
}

fn sanitize_filename(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "task".to_owned()
    } else {
        out
    }
}

fn sanitize_session_tmp_component(session_id: &SessionId) -> String {
    let raw = session_id.as_str();
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out == "." || out == ".." {
        "session".to_owned()
    } else {
        out
    }
}

fn ensure_private_dir_0700_no_follow(path: &Path) -> CoreResult<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Io(format!(
                    "refusing to follow symlink for private directory '{}'",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(CoreError::Io(format!(
                    "expected directory at '{}', found non-directory",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(path) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {}
                Err(create_err) => {
                    return Err(CoreError::Io(format!(
                        "create private directory '{}': {create_err}",
                        path.display()
                    )));
                }
            }
        }
        Err(err) => {
            return Err(CoreError::Io(format!(
                "symlink_metadata '{}': {err}",
                path.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            CoreError::Io(format!(
                "directory path '{}' contains interior NUL byte",
                path.display()
            ))
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated path; `O_NOFOLLOW | O_DIRECTORY` fails closed
        // with `ELOOP` / `ENOTDIR` if a symlink or non-directory was swapped in concurrently.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(CoreError::Io(format!(
                "open private directory '{}' without following symlinks: {err}",
                path.display()
            )));
        }
        // SAFETY: `fd` is a live open directory descriptor owned by this scope.
        let chmod_rc = unsafe { libc::fchmod(fd, 0o700) };
        let chmod_err = if chmod_rc != 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: closing owned `fd` exactly once.
        unsafe {
            libc::close(fd);
        }
        if let Some(err) = chmod_err {
            return Err(CoreError::Io(format!(
                "chmod 0700 private directory '{}': {err}",
                path.display()
            )));
        }
    }

    Ok(())
}

/// Send `SIGTERM` to the entire Unix process group `-pgid`, wait up to `grace_ms` for every
/// process in the group to exit, then escalate to `SIGKILL` to guarantee zero leaked grandchildren.
#[cfg(unix)]
pub(crate) async fn terminate_process_group(pgid: i32, grace_ms: u64) {
    if pgid <= 0 {
        return;
    }
    let target = -pgid;
    // SAFETY: `target` is strictly negative (`-pgid` where `pgid > 0`), signaling only the
    // dedicated process group created via `Command::process_group(0)`.
    let _ = unsafe { libc::kill(target, libc::SIGTERM) };

    let deadline = tokio::time::Instant::now() + Duration::from_millis(grace_ms);
    loop {
        // SAFETY: signal 0 probes whether any process remains in process group `pgid`.
        let alive = unsafe { libc::kill(target, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !alive {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // SAFETY: escalate to SIGKILL on the dedicated process group `-pgid` to reap grandchildren.
    let _ = unsafe { libc::kill(target, libc::SIGKILL) };
}

#[cfg(not(unix))]
pub(crate) async fn terminate_process_group(_pgid: i32, _grace_ms: u64) {}

#[async_trait]
impl ProcessRunner for OsProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        if req.background {
            drop(output_tx);
            let (task, direnv_notice) = self.spawn_background_with_direnv(req).await?;
            return Ok(BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: task.log_path.clone(),
                backgrounded_task: Some(task),
                cancelled: false,
                direnv_notice,
            });
        }

        let effective_mode = req.direnv_mode.unwrap_or(self.default_direnv_mode);
        let cancel_notify = Arc::new(Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let (exited_tx, exited_rx) = watch::channel(false);

        {
            let mut fg = self
                .foreground
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            fg.insert(
                req.session_id.clone(),
                ForegroundHandle {
                    pgid: None,
                    cancel_notify: Arc::clone(&cancel_notify),
                    cancelled: Arc::clone(&cancelled),
                    exited_rx: exited_rx.clone(),
                },
            );
        }

        // Register cancellation waiter BEFORE checking `cancelled` (lost-wakeup-free pattern).
        let resolve_cancel = cancel_notify.notified();
        tokio::pin!(resolve_cancel);
        resolve_cancel.as_mut().enable();
        if cancelled.load(Ordering::SeqCst) {
            {
                let mut fg = self
                    .foreground
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                fg.remove(&req.session_id);
            }
            let _ = exited_tx.send(true);
            drop(output_tx);
            return Ok(BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: true,
                direnv_notice: None,
            });
        }

        // Resolve `direnv` in a detached spawned task so `tokio::select!` cancellation returns
        // promptly for this session without aborting shared single-flight work for other workers.
        let (direnv_delta, direnv_notice) = if effective_mode == DirenvMode::Off {
            (None, None)
        } else {
            let resolver = Arc::clone(&self.direnv_resolver);
            let cwd_path = PathBuf::from(&req.cwd);
            let resolve_handle =
                tokio::spawn(async move { resolver.resolve(&cwd_path, effective_mode).await });
            let resolved = tokio::select! {
                biased;
                () = &mut resolve_cancel => None,
                join_res = resolve_handle => Some(join_res),
            };
            match resolved {
                None => {
                    {
                        let mut fg = self
                            .foreground
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        fg.remove(&req.session_id);
                    }
                    let _ = exited_tx.send(true);
                    drop(output_tx);
                    return Ok(BashRunResult {
                        exit_code: None,
                        tail_output: String::new(),
                        truncated: false,
                        spilled_log_path: None,
                        backgrounded_task: None,
                        cancelled: true,
                        direnv_notice: None,
                    });
                }
                Some(Ok(Ok(DirenvResolution::Applied { delta }))) => (Some(delta), None),
                Some(Ok(Ok(DirenvResolution::Skipped { notice }))) => (None, notice),
                Some(Ok(Err(err))) => {
                    {
                        let mut fg = self
                            .foreground
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        fg.remove(&req.session_id);
                    }
                    let _ = exited_tx.send(true);
                    drop(output_tx);
                    return Err(err);
                }
                Some(Err(join_err)) => {
                    {
                        let mut fg = self
                            .foreground
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        fg.remove(&req.session_id);
                    }
                    let _ = exited_tx.send(true);
                    drop(output_tx);
                    return Err(CoreError::Process(format!(
                        "direnv resolver task failed: {join_err}"
                    )));
                }
            }
        };

        // Re-check cancellation before spawning `bash` so a concurrent cancel never launches a child.
        if cancelled.load(Ordering::SeqCst) {
            {
                let mut fg = self
                    .foreground
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                fg.remove(&req.session_id);
            }
            let _ = exited_tx.send(true);
            drop(output_tx);
            return Ok(BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: true,
                direnv_notice,
            });
        }

        let started_at_ms = self.clock.now_ms();
        let spill_id = format!("{}-{}", req.session_id.as_str(), req.call_id);
        let spill_log_path = self.log_path_for(&spill_id);

        let (mut child, pgid) =
            match self.spawn_bash_child(&req, effective_mode, direnv_delta.as_ref()) {
                Ok(pair) => pair,
                Err(err) => {
                    {
                        let mut fg = self
                            .foreground
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        fg.remove(&req.session_id);
                    }
                    let _ = exited_tx.send(true);
                    drop(output_tx);
                    return Err(err);
                }
            };

        // Atomically record `pgid` and check `cancelled` under the same `self.foreground` lock.
        // Because `cancel_foreground` also sets `cancelled` under this lock before reading `pgid`,
        // either we observe `cancelled == true` here and terminate `pgid` immediately, or
        // `cancel_foreground` is guaranteed to observe `Some(pgid)`.
        let cancelled_during_spawn = {
            let mut fg = self
                .foreground
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let already_cancelled = fg
                .get(&req.session_id)
                .is_none_or(|h| h.cancelled.load(Ordering::SeqCst))
                || cancelled.load(Ordering::SeqCst);
            if already_cancelled {
                fg.remove(&req.session_id);
                true
            } else {
                if let Some(handle) = fg.get_mut(&req.session_id) {
                    handle.pgid = Some(pgid);
                }
                false
            }
        };

        if cancelled_during_spawn {
            drop(child.stdin.take());
            drop(child.stdout.take());
            drop(child.stderr.take());
            terminate_process_group(pgid, self.kill_grace_ms).await;
            let _ = tokio::time::timeout(Duration::from_millis(1_000), child.wait()).await;
            let _ = exited_tx.send(true);
            drop(output_tx);
            return Ok(BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: true,
                direnv_notice,
            });
        }

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let capture = Arc::new(AsyncMutex::new(OutputCapture::new(
            self.tail_max_bytes,
            Some(spill_log_path),
            None,
        )));
        let live_tx = Arc::new(StdMutex::new(output_tx));

        let stdout_task = match stdout {
            Some(out) => spawn_stream_reader(
                out,
                StreamChannel::Stdout,
                Arc::clone(&capture),
                Arc::clone(&live_tx),
            ),
            None => tokio::spawn(async {}),
        };
        let stderr_task = match stderr {
            Some(err) => spawn_stream_reader(
                err,
                StreamChannel::Stderr,
                Arc::clone(&capture),
                Arc::clone(&live_tx),
            ),
            None => tokio::spawn(async {}),
        };

        let wait_ms = req.wait_ms.unwrap_or(self.default_wait_ms);
        let sleep_fut = tokio::time::sleep(Duration::from_millis(wait_ms));
        tokio::pin!(sleep_fut);

        // Pin and enable a fresh cancellation waiter BEFORE re-checking `cancelled` so no wakeup
        // from `cancel_foreground` can ever be lost before `tokio::select!`.
        let wait_cancel = cancel_notify.notified();
        tokio::pin!(wait_cancel);
        wait_cancel.as_mut().enable();

        enum Outcome {
            Exited(std::io::Result<std::process::ExitStatus>),
            Cancelled,
            Backgrounded,
        }

        let outcome = if cancelled.load(Ordering::SeqCst) {
            Outcome::Cancelled
        } else {
            tokio::select! {
                biased;
                () = &mut wait_cancel => Outcome::Cancelled,
                status = child.wait() => Outcome::Exited(status),
                () = &mut sleep_fut => Outcome::Backgrounded,
            }
        };

        // Remove foreground registration immediately before handling the outcome.
        {
            let mut fg = self
                .foreground
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            fg.remove(&req.session_id);
        }

        match outcome {
            Outcome::Exited(status_res) => {
                let _ = exited_tx.send(true);
                drop(stdin);
                let _ = tokio::time::timeout(Duration::from_millis(2_000), async {
                    let _ = stdout_task.await;
                    let _ = stderr_task.await;
                })
                .await;
                // Drop live_tx so AgentLoop's drain_fut finishes cleanly.
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();

                let was_cancelled = cancelled.load(Ordering::SeqCst);
                let exit_status = status_res
                    .map_err(|err| CoreError::Process(format!("wait bash child: {err}")))?;
                let (code, sig_opt) = exit_status_code_and_signal(&exit_status);
                let footer = if !was_cancelled && let Some(sig) = sig_opt {
                    let exit_code_val = code.unwrap_or(128 + sig);
                    let name = signal_name(sig);
                    Some(format!(
                        "[process terminated by signal {sig} ({name}); exit_code={exit_code_val}]"
                    ))
                } else {
                    None
                };
                let (tail_output, truncated, spilled_log_path) = {
                    let cap = capture.lock().await;
                    cap.tail_and_spill_with_suffix(footer.as_deref())
                };

                Ok(BashRunResult {
                    exit_code: if was_cancelled { None } else { code },
                    tail_output,
                    truncated,
                    spilled_log_path,
                    backgrounded_task: None,
                    cancelled: was_cancelled,
                    direnv_notice,
                })
            }
            Outcome::Cancelled => {
                drop(stdin);
                terminate_process_group(pgid, self.kill_grace_ms).await;
                let _ = tokio::time::timeout(Duration::from_millis(1_000), child.wait()).await;
                let _ = exited_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_millis(1_000), async {
                    let _ = stdout_task.await;
                    let _ = stderr_task.await;
                })
                .await;
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();

                let (tail_output, truncated, spilled_log_path) = {
                    let cap = capture.lock().await;
                    cap.tail_and_spill()
                };

                Ok(BashRunResult {
                    exit_code: None,
                    tail_output,
                    truncated,
                    spilled_log_path,
                    backgrounded_task: None,
                    cancelled: true,
                    direnv_notice,
                })
            }
            Outcome::Backgrounded => {
                // CRITICAL: Drop `live_tx` immediately so `AgentLoop::execute_bash`'s
                // `join(run_fut, drain_fut)` returns without waiting for the background process!
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();

                let task_id = TaskId::from(self.rng.next_id("task"));
                let bg_log_path = self.log_path_for(task_id.as_str());
                let (active_log_path, tail_output, truncated) = {
                    let mut cap = capture.lock().await;
                    let active_path = if cap.log_file.is_some() {
                        // Reuse the existing foreground spill file on disk rather than
                        // overwriting `cap.log_path` with an uncreated file path.
                        cap.log_path.clone()
                    } else {
                        cap.log_path = Some(bg_log_path.clone());
                        cap.spill_failed = false;
                        if cap.activate_log_file(&bg_log_path).await {
                            Some(bg_log_path.clone())
                        } else {
                            cap.spill_failed = true;
                            cap.truncated = true;
                            None
                        }
                    };
                    let (tail, trunc, _) = cap.tail_and_spill();
                    (active_path, tail, trunc)
                };

                let task_info = self.promote_to_background(
                    task_id,
                    &req,
                    started_at_ms,
                    active_log_path.clone(),
                    pgid,
                    child,
                    stdin,
                    stdout_task,
                    stderr_task,
                    exited_tx,
                    exited_rx,
                );

                Ok(BashRunResult {
                    exit_code: None,
                    tail_output,
                    truncated,
                    spilled_log_path: active_log_path,
                    backgrounded_task: Some(task_info),
                    cancelled: false,
                    direnv_notice,
                })
            }
        }
    }

    async fn spawn_background(&self, req: BashRunRequest) -> CoreResult<TaskInfo> {
        let (task, _) = self.spawn_background_with_direnv(req).await?;
        Ok(task)
    }

    async fn task_status(&self, task_id: &TaskId) -> CoreResult<TaskInfo> {
        let info_arc = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks
                .get(task_id)
                .map(|handle| Arc::clone(&handle.info))
                .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?
        };
        let info = info_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        Ok(info)
    }

    async fn send_input(&self, task_id: &TaskId, input: &str) -> CoreResult<()> {
        let stdin_arc = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let handle = tasks
                .get(task_id)
                .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
            let state = handle
                .info
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .state
                .clone();
            if state != TaskState::Running {
                return Err(CoreError::InvalidState(format!(
                    "cannot send input to non-running task '{task_id}' (state: {state:?})"
                )));
            }
            Arc::clone(&handle.stdin)
        };

        let mut guard = stdin_arc.lock().await;
        let stdin = guard.as_mut().ok_or_else(|| {
            CoreError::InvalidState(format!("stdin for task '{task_id}' is closed"))
        })?;
        stdin.write_all(input.as_bytes()).await.map_err(|err| {
            CoreError::Process(format!("write stdin for task '{task_id}': {err}"))
        })?;
        stdin.flush().await.map_err(|err| {
            CoreError::Process(format!("flush stdin for task '{task_id}': {err}"))
        })?;
        Ok(())
    }

    async fn kill_task(&self, task_id: &TaskId) -> CoreResult<()> {
        let (pgid, killed, mut exited_rx, info_arc) = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let handle = tasks
                .get(task_id)
                .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
            (
                handle.pgid,
                Arc::clone(&handle.killed),
                handle.exited_rx.clone(),
                Arc::clone(&handle.info),
            )
        };

        let already_done = *exited_rx.borrow();
        if already_done {
            return Ok(());
        }

        killed.store(true, Ordering::SeqCst);
        terminate_process_group(pgid, self.kill_grace_ms).await;
        let _ = tokio::time::timeout(
            Duration::from_millis(self.kill_grace_ms.saturating_add(1_000)),
            exited_rx.wait_for(|done| *done),
        )
        .await;

        finalize_killed_task_state(&info_arc, self.clock.now_ms());
        Ok(())
    }

    async fn cancel_foreground(&self, session_id: &SessionId) -> CoreResult<bool> {
        let active = {
            let fg = self
                .foreground
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            fg.get(session_id).map(|h| {
                // Set `cancelled` while holding `self.foreground` so `run_bash` cannot race
                // between spawning a child and storing `handle.pgid = Some(pgid)`.
                h.cancelled.store(true, Ordering::SeqCst);
                (h.pgid, Arc::clone(&h.cancel_notify), h.exited_rx.clone())
            })
        };

        let Some((pgid, notify, mut exited_rx)) = active else {
            return Ok(false);
        };

        notify.notify_waiters();
        if let Some(pgid) = pgid {
            terminate_process_group(pgid, self.kill_grace_ms).await;
        }
        let _ = tokio::time::timeout(
            Duration::from_millis(self.kill_grace_ms.saturating_add(1_000)),
            exited_rx.wait_for(|done| *done),
        )
        .await;
        Ok(true)
    }
}

fn default_exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .filter(|p| !p.as_os_str().is_empty())
}

/// Return the POSIX default system search path (`_CS_PATH`, falling back to `"/usr/bin:/bin"`)
/// so prepending `exe_dir` when both `req.env["PATH"]` and daemon `PATH` are unset preserves
/// standard system directories and keeps `Command::new("bash")` resolvable.
#[cfg(unix)]
fn default_system_path() -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;

    const FALLBACK_SYSTEM_PATH: &str = "/usr/bin:/bin";

    // SAFETY: passing a null pointer with length 0 queries the required buffer size for `_CS_PATH`.
    let needed = unsafe { libc::confstr(libc::_CS_PATH, std::ptr::null_mut(), 0) };
    if needed <= 1 {
        return Some(OsString::from(FALLBACK_SYSTEM_PATH));
    }

    let mut buf = vec![0u8; needed];
    // SAFETY: `buf` is valid for `needed` writable bytes as returned by `confstr`.
    let written = unsafe {
        libc::confstr(
            libc::_CS_PATH,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if written <= 1 || written > buf.len() {
        return Some(OsString::from(FALLBACK_SYSTEM_PATH));
    }

    let nul_pos = buf[..written]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(written);
    buf.truncate(nul_pos);

    if buf.is_empty() {
        Some(OsString::from(FALLBACK_SYSTEM_PATH))
    } else {
        Some(OsString::from_vec(buf))
    }
}

#[cfg(not(unix))]
fn default_system_path() -> Option<OsString> {
    None
}

/// Compute the effective `PATH` for a spawned `bash` child so the `epsilon` binary's own directory
/// is prepended ahead of explicit `req.env["PATH"]`, inherited daemon `PATH`, or (when both are
/// unset) `default_path` (ADR 0003).
///
/// Explicitly empty `req_path = Some("")` or `inherited_path = Some("")` is preserved as empty
/// (yielding only `exe_dir`) rather than falling back to lower-precedence paths.
///
/// Returns `None` when `exe_dir` is absent/empty or cannot be encoded by `std::env::join_paths`,
/// allowing the caller to fall back cleanly without panicking.
fn compute_effective_path(
    exe_dir: Option<&Path>,
    req_path: Option<&str>,
    inherited_path: Option<&OsStr>,
    default_path: Option<&OsStr>,
) -> Option<OsString> {
    let exe_dir = exe_dir.filter(|p| !p.as_os_str().is_empty())?;
    let base_path = req_path.map(OsStr::new).or(inherited_path).or(default_path);

    let Some(base) = base_path.filter(|p| !p.is_empty()) else {
        return std::env::join_paths(std::iter::once(exe_dir)).ok();
    };

    let existing: Vec<PathBuf> = std::env::split_paths(base).collect();
    if existing.first().is_some_and(|first| first == exe_dir) {
        return Some(base.to_os_string());
    }

    std::env::join_paths(std::iter::once(exe_dir.to_path_buf()).chain(existing)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(paths: &[&str]) -> OsString {
        std::env::join_paths(paths.iter().map(Path::new)).expect("join test paths")
    }

    #[test]
    fn compute_effective_path_prepends_to_inherited_path() {
        let exe = Path::new("/opt/epsilon/bin");
        let inherited = joined(&["/usr/bin", "/bin"]);

        let effective = compute_effective_path(Some(exe), None, Some(inherited.as_os_str()), None)
            .expect("effective path");
        assert_eq!(effective, joined(&["/opt/epsilon/bin", "/usr/bin", "/bin"]));
    }

    #[test]
    fn compute_effective_path_prepends_to_explicit_req_path_over_inherited() {
        let exe = Path::new("/opt/epsilon/bin");
        let req_path = joined(&["/custom/bin", "/usr/local/bin"])
            .into_string()
            .expect("utf-8 req path");
        let inherited = joined(&["/ignored/bin"]);
        let default = joined(&["/usr/bin", "/bin"]);

        let effective = compute_effective_path(
            Some(exe),
            Some(req_path.as_str()),
            Some(inherited.as_os_str()),
            Some(default.as_os_str()),
        )
        .expect("effective path");
        assert_eq!(
            effective,
            joined(&["/opt/epsilon/bin", "/custom/bin", "/usr/local/bin"])
        );
    }

    #[test]
    fn compute_effective_path_deduplicates_only_when_already_first() {
        let exe = Path::new("/opt/epsilon/bin");

        let inherited_first = joined(&["/opt/epsilon/bin", "/usr/bin"]);
        assert_eq!(
            compute_effective_path(Some(exe), None, Some(inherited_first.as_os_str()), None),
            Some(inherited_first)
        );

        let req_first = joined(&["/opt/epsilon/bin", "/custom/bin"])
            .into_string()
            .expect("utf-8");
        assert_eq!(
            compute_effective_path(Some(exe), Some(req_first.as_str()), None, None),
            Some(OsString::from(&req_first))
        );

        let req_only = "/opt/epsilon/bin";
        assert_eq!(
            compute_effective_path(Some(exe), Some(req_only), None, None),
            Some(OsString::from(req_only))
        );

        // When `exe_dir` appears later (not first), prepend it so it takes precedence.
        let req_later = joined(&["/custom/bin", "/opt/epsilon/bin"])
            .into_string()
            .expect("utf-8");
        assert_eq!(
            compute_effective_path(Some(exe), Some(req_later.as_str()), None, None),
            Some(joined(&[
                "/opt/epsilon/bin",
                "/custom/bin",
                "/opt/epsilon/bin"
            ]))
        );
    }

    #[test]
    fn compute_effective_path_handles_unset_and_empty_path() {
        let exe = Path::new("/opt/epsilon/bin");
        let default = joined(&["/usr/bin", "/bin"]);

        // When both req and inherited PATH are unset (`None`), prepend `exe_dir` ahead of
        // the default system search path so `bash` and standard utilities remain resolvable.
        assert_eq!(
            compute_effective_path(Some(exe), None, None, Some(default.as_os_str())),
            Some(joined(&["/opt/epsilon/bin", "/usr/bin", "/bin"]))
        );
        // Deduplicate if `exe_dir` is already the leading entry of the default system path.
        assert_eq!(
            compute_effective_path(
                Some(Path::new("/usr/bin")),
                None,
                None,
                Some(default.as_os_str()),
            ),
            Some(default.clone())
        );
        // Without any default path, fall back to `exe_dir` alone.
        assert_eq!(
            compute_effective_path(Some(exe), None, None, None),
            Some(joined(&["/opt/epsilon/bin"]))
        );
        // Explicitly empty inherited PATH must not fall back to default system PATH.
        assert_eq!(
            compute_effective_path(
                Some(exe),
                None,
                Some(OsStr::new("")),
                Some(default.as_os_str()),
            ),
            Some(joined(&["/opt/epsilon/bin"]))
        );
        // Explicitly empty req PATH must not fall back to inherited or default PATH.
        assert_eq!(
            compute_effective_path(
                Some(exe),
                Some(""),
                Some(OsStr::new("/usr/bin")),
                Some(default.as_os_str()),
            ),
            Some(joined(&["/opt/epsilon/bin"]))
        );
    }

    #[cfg(unix)]
    #[test]
    fn default_system_path_is_non_empty_and_prepends_exe_dir() {
        let default = default_system_path().expect("unix default system path");
        assert!(!default.is_empty(), "default system path must not be empty");
        assert!(
            !default.as_encoded_bytes().contains(&0),
            "default system path must not contain NUL bytes"
        );

        let default_entries: Vec<PathBuf> = std::env::split_paths(&default).collect();
        assert!(
            default_entries
                .iter()
                .any(|p| p == Path::new("/usr/bin") || p == Path::new("/bin")),
            "expected standard POSIX system directories in default_system_path; got: {default_entries:?}"
        );

        let exe = Path::new("/opt/epsilon/bin");
        let effective = compute_effective_path(Some(exe), None, None, Some(default.as_os_str()))
            .expect("effective path with default_system_path");
        let effective_entries: Vec<PathBuf> = std::env::split_paths(&effective).collect();
        assert_eq!(effective_entries.first().map(PathBuf::as_path), Some(exe));
        assert_eq!(&effective_entries[1..], default_entries.as_slice());
    }

    #[test]
    fn compute_effective_path_handles_none_and_empty_exe_dir() {
        let inherited = joined(&["/usr/bin", "/bin"]);

        assert_eq!(
            compute_effective_path(None, Some("/custom/bin"), Some(inherited.as_os_str()), None),
            None
        );
        assert_eq!(
            compute_effective_path(Some(Path::new("")), None, Some(inherited.as_os_str()), None),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn compute_effective_path_falls_back_cleanly_on_unjoinable_exe_dir() {
        let bad_exe = Path::new("/bad:path/bin");
        let default = joined(&["/usr/bin", "/bin"]);
        assert_eq!(
            compute_effective_path(Some(bad_exe), None, Some(OsStr::new("/usr/bin")), None),
            None
        );
        assert_eq!(
            compute_effective_path(Some(bad_exe), None, None, Some(default.as_os_str())),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn task_finalization_transitions_are_atomic_and_strictly_monotonic() {
        use std::os::unix::process::ExitStatusExt;

        let make_running_info = || {
            StdMutex::new(TaskInfo {
                id: TaskId::from("task-race"),
                session_id: SessionId::from("sess-race"),
                command: "sleep 1".to_string(),
                cwd: "/tmp".to_string(),
                state: TaskState::Running,
                started_at_ms: 10,
                finished_at_ms: None,
                log_path: None,
            })
        };

        // 1. `kill_task` transitions Running -> Killed first; reaper arrives later with Ok(0)
        //    and must NOT overwrite Killed or emit an exit notification.
        let info = make_running_info();
        let killed = AtomicBool::new(false);
        let pending = AtomicUsize::new(0);
        finalize_killed_task_state(&info, 100);
        let notify =
            finalize_reaped_task_state(&info, &killed, &Ok(ExitStatus::from_raw(0)), 200, &pending);
        assert!(notify.is_none(), "reaper must not notify after kill_task");
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        let guard = info.lock().unwrap();
        assert_eq!(guard.state, TaskState::Killed);
        assert_eq!(guard.finished_at_ms, Some(100));
        drop(guard);

        // 2. `killed` atomic flag is set before reaper acquires the lock; reaper transitions
        //    Running -> Killed without notifying, and subsequent `kill_task` preserves it.
        let info = make_running_info();
        let killed = AtomicBool::new(true);
        let pending = AtomicUsize::new(0);
        let notify =
            finalize_reaped_task_state(&info, &killed, &Ok(ExitStatus::from_raw(0)), 150, &pending);
        assert!(
            notify.is_none(),
            "killed task must suppress exit notification"
        );
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        finalize_killed_task_state(&info, 250);
        let guard = info.lock().unwrap();
        assert_eq!(guard.state, TaskState::Killed);
        assert_eq!(guard.finished_at_ms, Some(150));
        drop(guard);

        // 3. Reaper finalizes natural Exited state first; subsequent `kill_task` must NOT
        //    overwrite Exited with Killed or alter finished_at_ms.
        let info = make_running_info();
        let killed = AtomicBool::new(false);
        let pending = AtomicUsize::new(0);
        let notify = finalize_reaped_task_state(
            &info,
            &killed,
            &Ok(ExitStatus::from_raw(7 << 8)),
            120,
            &pending,
        );
        let notified = notify.expect("natural exit must notify subscribers");
        assert_eq!(notified.state, TaskState::Exited { exit_code: 7 });
        assert_eq!(notified.finished_at_ms, Some(120));
        assert_eq!(pending.load(Ordering::SeqCst), 1);
        finalize_killed_task_state(&info, 300);
        let guard = info.lock().unwrap();
        assert_eq!(guard.state, TaskState::Exited { exit_code: 7 });
        assert_eq!(guard.finished_at_ms, Some(120));
        drop(guard);

        // 4. Reaper finalizes Failed state first; subsequent `kill_task` must NOT overwrite Failed.
        let info = make_running_info();
        let killed = AtomicBool::new(false);
        let pending = AtomicUsize::new(0);
        let wait_err = Err(std::io::Error::other("wait failed"));
        let notify = finalize_reaped_task_state(&info, &killed, &wait_err, 130, &pending);
        let notified = notify.expect("failed wait must notify subscribers");
        assert!(matches!(notified.state, TaskState::Failed { .. }));
        assert_eq!(pending.load(Ordering::SeqCst), 1);
        finalize_killed_task_state(&info, 400);
        let guard = info.lock().unwrap();
        assert!(matches!(guard.state, TaskState::Failed { .. }));
        assert_eq!(guard.finished_at_ms, Some(130));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_bytes_enforces_0600_mode_and_atomic_persistence() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let fs_seam = OsWorkspaceFs::new();
        let target = dir.path().join("nested/state.json");
        let target_str = target.to_str().expect("utf8 path");

        fs_seam
            .write_bytes(target_str, br#"{"v":1}"#)
            .await
            .expect("initial write_bytes");
        let meta = std::fs::symlink_metadata(&target).expect("stat target");
        assert!(meta.is_file());
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "write_bytes must create files with mode 0600"
        );
        assert_eq!(std::fs::read(&target).expect("read"), br#"{"v":1}"#);

        // Overwriting an existing looser-mode file atomically replaces it with 0600.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
            .expect("loosen perms");
        fs_seam
            .write_bytes(target_str, br#"{"v":2}"#)
            .await
            .expect("overwrite write_bytes");
        let meta2 = std::fs::symlink_metadata(&target).expect("stat target 2");
        assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&target).expect("read 2"), br#"{"v":2}"#);

        // No stray temp files remain in the parent directory.
        let entries: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .expect("read_dir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.json".to_owned()]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_bytes_fails_closed_on_target_and_temp_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let fs_seam = OsWorkspaceFs::new();

        // 1. Live target symlink: must fail closed and leave both symlink and real target untouched.
        let real_file = dir.path().join("real.txt");
        std::fs::write(&real_file, b"original").expect("write real");
        let live_link = dir.path().join("live-link.txt");
        symlink(&real_file, &live_link).expect("create live symlink");
        let err = fs_seam
            .write_bytes(live_link.to_str().unwrap(), b"hijacked")
            .await
            .expect_err("live target symlink must fail closed");
        assert!(err.to_string().contains("symlink"), "unexpected err: {err}");
        assert!(
            std::fs::symlink_metadata(&live_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&real_file).unwrap(), b"original");

        // 2. Dangling target symlink: must fail closed and must NOT create target.
        let missing_target = dir.path().join("missing.txt");
        let dangling_link = dir.path().join("dangling-link.txt");
        symlink(&missing_target, &dangling_link).expect("create dangling symlink");
        let err = fs_seam
            .write_bytes(dangling_link.to_str().unwrap(), b"hijacked")
            .await
            .expect_err("dangling target symlink must fail closed");
        assert!(err.to_string().contains("symlink"), "unexpected err: {err}");
        assert!(!missing_target.exists());
        assert!(
            std::fs::symlink_metadata(&dangling_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 3. Symlinked temp path (both live and dangling): must fail closed via O_CREAT|O_EXCL|O_NOFOLLOW
        //    without writing through or deleting the pre-existing symlink.
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"untouched").expect("write victim");
        let good_target = dir.path().join("good.txt");
        let tmp_link = dir.path().join(".good.txt.tmp-planted");
        symlink(&victim, &tmp_link).expect("plant tmp symlink");
        write_bytes_via_tmp(&good_target, &tmp_link, b"payload")
            .await
            .expect_err("symlinked temp path must fail closed");
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(!good_target.exists());
        assert!(
            std::fs::symlink_metadata(&tmp_link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "pre-existing temp symlink must not be unlinked on create_new failure"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn append_line_enforces_0600_mode_durability_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let fs_seam = OsWorkspaceFs::new();

        // New file creation -> 0600 mode + durable append + parent dir fsync.
        let log_path = dir.path().join("sessions/s1.jsonl");
        let log_str = log_path.to_str().unwrap();
        fs_seam
            .append_line(log_str, r#"{"seq":1}"#)
            .await
            .expect("append first line");
        let meta = std::fs::symlink_metadata(&log_path).expect("stat log");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "append_line must create files with mode 0600"
        );

        // Existing looser-mode file is tightened to 0600 via fchmod on append.
        std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen log perms");
        fs_seam
            .append_line(log_str, r#"{"seq":2}"#)
            .await
            .expect("append second line");
        let meta2 = std::fs::symlink_metadata(&log_path).expect("stat log 2");
        assert_eq!(meta2.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::read_to_string(&log_path).unwrap(),
            "{\"seq\":1}\n{\"seq\":2}\n"
        );

        // Live target symlink fails closed without modifying symlink target.
        let real_log = dir.path().join("real.jsonl");
        std::fs::write(&real_log, "existing\n").expect("write real log");
        let live_link = dir.path().join("live-log.jsonl");
        symlink(&real_log, &live_link).expect("create live log symlink");
        fs_seam
            .append_line(live_link.to_str().unwrap(), "injected")
            .await
            .expect_err("append_line must reject live symlink");
        assert_eq!(std::fs::read_to_string(&real_log).unwrap(), "existing\n");

        // Dangling target symlink fails closed without creating target.
        let missing_log = dir.path().join("missing.jsonl");
        let dangling_link = dir.path().join("dangling-log.jsonl");
        symlink(&missing_log, &dangling_link).expect("create dangling log symlink");
        fs_seam
            .append_line(dangling_link.to_str().unwrap(), "injected")
            .await
            .expect_err("append_line must reject dangling symlink");
        assert!(!missing_log.exists());
    }

    #[tokio::test]
    async fn remove_file_durably_unlinks_and_maps_missing_to_not_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fs_seam = OsWorkspaceFs::new();
        let path = dir.path().join("fence-pending.json");
        let path_str = path.to_str().unwrap();

        fs_seam
            .write_bytes(path_str, b"{\"epoch\":2}")
            .await
            .expect("write file");
        assert!(path.exists());

        fs_seam
            .remove_file(path_str)
            .await
            .expect("durable remove_file");
        assert!(!path.exists());

        let err = fs_seam
            .remove_file(path_str)
            .await
            .expect_err("second remove_file must report NotFound");
        assert!(matches!(err, CoreError::NotFound(_)), "err={err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn durable_manifest_atomic_roundtrip_enforces_0600_no_follow_and_validation() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let fs_seam = OsWorkspaceFs::new();
        let manifest_path = dir.path().join("scope-1/manifest.json");
        let manifest_str = manifest_path.to_str().unwrap();

        let m1 = DurableManifest {
            session_head: Some(EntryId::from("ent-001")),
            memory_blob_sha256: Some("a".repeat(64)),
            lease_epoch: 1,
        };
        fs_seam
            .write_durable_manifest(manifest_str, &m1)
            .await
            .expect("write durable manifest");

        let meta = std::fs::symlink_metadata(&manifest_path).expect("stat manifest");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "durable manifest must have mode 0600"
        );

        let loaded = fs_seam
            .read_durable_manifest(manifest_str)
            .await
            .expect("read durable manifest");
        assert_eq!(loaded, m1);

        // Atomic update advances head, memory sha, and lease epoch with zero leftover tmp files.
        let m2 = DurableManifest {
            session_head: Some(EntryId::from("ent-002")),
            memory_blob_sha256: Some("b".repeat(64)),
            lease_epoch: 2,
        };
        fs_seam
            .write_durable_manifest(manifest_str, &m2)
            .await
            .expect("atomic update manifest");
        assert_eq!(
            fs_seam
                .read_durable_manifest(manifest_str)
                .await
                .expect("read updated manifest"),
            m2
        );
        let dir_entries: Vec<String> = std::fs::read_dir(manifest_path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(dir_entries, vec!["manifest.json".to_owned()]);

        // Invalid sha256 fails closed without writing.
        let bad_sha = DurableManifest {
            session_head: Some(EntryId::from("ent-003")),
            memory_blob_sha256: Some("not-a-sha256".to_owned()),
            lease_epoch: 3,
        };
        assert!(
            fs_seam
                .write_durable_manifest(manifest_str, &bad_sha)
                .await
                .is_err()
        );
        assert_eq!(
            fs_seam.read_durable_manifest(manifest_str).await.unwrap(),
            m2
        );

        // Live symlink fails closed on both read and write.
        let link_path = dir.path().join("scope-1/manifest-link.json");
        symlink(&manifest_path, &link_path).expect("create symlink");
        let link_str = link_path.to_str().unwrap();
        assert!(fs_seam.read_durable_manifest(link_str).await.is_err());
        assert!(fs_seam.write_durable_manifest(link_str, &m2).await.is_err());

        // Missing file maps cleanly to CoreError::NotFound.
        let missing = dir.path().join("scope-1/does-not-exist.json");
        let err = fs_seam
            .read_durable_manifest(missing.to_str().unwrap())
            .await
            .expect_err("missing manifest must return NotFound");
        assert!(matches!(err, CoreError::NotFound(_)), "err={err}");
    }

    #[cfg(unix)]
    #[test]
    fn exit_status_code_and_signal_maps_normal_and_posix_signal_exits() {
        use std::os::unix::process::ExitStatusExt;

        let ok = ExitStatus::from_raw(0);
        assert_eq!(exit_status_code_and_signal(&ok), (Some(0), None));

        let code42 = ExitStatus::from_raw(42 << 8);
        assert_eq!(exit_status_code_and_signal(&code42), (Some(42), None));

        let sigkill = ExitStatus::from_raw(9);
        assert_eq!(exit_status_code_and_signal(&sigkill), (Some(137), Some(9)));
        assert_eq!(signal_name(9), "SIGKILL");

        let sigterm = ExitStatus::from_raw(15);
        assert_eq!(exit_status_code_and_signal(&sigterm), (Some(143), Some(15)));
        assert_eq!(signal_name(15), "SIGTERM");
        assert_eq!(signal_name(11), "SIGSEGV");
        assert_eq!(signal_name(999), "SIG?");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn os_process_runner_reports_128_plus_sig_for_foreground_and_background_signal_death() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = OsProcessRunner::new(
            dir.path().join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_default_wait_ms(10_000);

        // Foreground SIGKILL (`kill -9 $$`) -> exit_code = Some(137) + diagnostic footer.
        let fg_kill = runner
            .run_bash(
                BashRunRequest {
                    session_id: SessionId::from("sess-sig-fg-kill"),
                    call_id: "call-kill".to_owned(),
                    command: "echo before_kill; kill -9 $$".to_owned(),
                    cwd: dir.path().to_string_lossy().into_owned(),
                    env: BTreeMap::new(),
                    wait_ms: Some(5_000),
                    background: false,
                    direnv_mode: None,
                },
                None,
            )
            .await
            .expect("foreground sigkill run");
        assert!(!fg_kill.cancelled);
        assert_eq!(fg_kill.exit_code, Some(137));
        assert!(
            fg_kill
                .tail_output
                .contains("[process terminated by signal 9 (SIGKILL); exit_code=137]"),
            "missing SIGKILL diagnostic footer: {:?}",
            fg_kill.tail_output
        );

        // Foreground SIGTERM (`kill -15 $$`) -> exit_code = Some(143) + diagnostic footer.
        let fg_term = runner
            .run_bash(
                BashRunRequest {
                    session_id: SessionId::from("sess-sig-fg-term"),
                    call_id: "call-term".to_owned(),
                    command: "kill -15 $$".to_owned(),
                    cwd: dir.path().to_string_lossy().into_owned(),
                    env: BTreeMap::new(),
                    wait_ms: Some(5_000),
                    background: false,
                    direnv_mode: None,
                },
                None,
            )
            .await
            .expect("foreground sigterm run");
        assert_eq!(fg_term.exit_code, Some(143));
        assert!(
            fg_term
                .tail_output
                .contains("[process terminated by signal 15 (SIGTERM); exit_code=143]"),
            "missing SIGTERM diagnostic footer: {:?}",
            fg_term.tail_output
        );

        // Background SIGKILL -> TaskState::Exited { exit_code: 137 } (NOT -1!).
        let mut exit_rx = runner.on_task_exit();
        let bg_task = runner
            .spawn_background(BashRunRequest {
                session_id: SessionId::from("sess-sig-bg"),
                call_id: "call-bg-kill".to_owned(),
                command: "kill -9 $$".to_owned(),
                cwd: dir.path().to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: true,
                direnv_mode: None,
            })
            .await
            .expect("spawn bg sigkill");

        let exited = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("bg exit recv timeout")
            .expect("bg exit info");
        runner.ack_task_exit_handled();
        assert_eq!(exited.id, bg_task.id);
        assert_eq!(exited.state, TaskState::Exited { exit_code: 137 });
    }

    #[tokio::test]
    async fn output_capture_bounds_head_and_tail_ram_while_spilling_full_log() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("big.log").to_string_lossy().into_owned();
        let tail_max = 512usize;
        let mut cap = OutputCapture::new(tail_max, Some(log_path.clone()), None);

        cap.append_chunk("HEAD_LINE_001_START\nHEAD_LINE_002_INFO\n")
            .await;
        let mid_chunk = "middle_noise_line_0123456789abcdef\n".repeat(100);
        for _ in 0..200 {
            cap.append_chunk(&mid_chunk).await;
        }
        cap.append_chunk("TAIL_LINE_998_NEAR_END\nTAIL_LINE_999_FINAL_RESULT\n")
            .await;

        assert!(cap.total_bytes > 500_000);
        assert!(
            cap.head_buf.len() <= tail_max / 4,
            "head_buf exceeded cap: {}",
            cap.head_buf.len()
        );
        assert!(
            cap.tail_buf.len() <= tail_max.saturating_mul(2).max(4096),
            "tail_buf exceeded rolling cap: {}",
            cap.tail_buf.len()
        );

        let (summary, truncated, spilled_path) = cap.tail_and_spill();
        assert!(truncated);
        assert_eq!(spilled_path.as_deref(), Some(log_path.as_str()));
        assert!(
            summary.len() <= tail_max,
            "summary len {} > tail_max {tail_max}",
            summary.len()
        );
        assert!(
            summary.starts_with("HEAD_LINE_001_START"),
            "missing head: {summary:?}"
        );
        assert!(
            summary.contains(&format!("bytes omitted; full log: {log_path}] ...")),
            "missing omission marker: {summary:?}"
        );
        assert!(
            summary.ends_with("TAIL_LINE_999_FINAL_RESULT\n"),
            "missing tail: {summary:?}"
        );

        let spilled_meta = std::fs::metadata(&log_path).expect("spilled log exists");
        assert_eq!(spilled_meta.len() as usize, cap.total_bytes);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn per_session_tmpdir_provisions_0700_rejects_symlinks_exports_env_and_cleans_up() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let tmp_root = dir.path().join("tmp");
        let runner = OsProcessRunner::new(
            dir.path().join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_tmp_root(&tmp_root);

        let sid = SessionId::from("sess-private-1");
        let provisioned = runner
            .ensure_session_tmp_dir(&sid)
            .expect("provision session tmpdir")
            .expect("tmp_root configured");
        assert_eq!(provisioned, tmp_root.join("sess-private-1"));
        let mode = std::fs::symlink_metadata(&provisioned)
            .expect("stat tmpdir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "session tmpdir must be mode 0700");

        // Spawned bash sees TMPDIR, TEMP, and TMP pointing to the private dir.
        let res = runner
            .run_bash(
                BashRunRequest {
                    session_id: sid.clone(),
                    call_id: "call-env".to_owned(),
                    command: "printf '%s|%s|%s' \"$TMPDIR\" \"$TEMP\" \"$TMP\"".to_owned(),
                    cwd: dir.path().to_string_lossy().into_owned(),
                    env: BTreeMap::new(),
                    wait_ms: Some(5_000),
                    background: false,
                    direnv_mode: None,
                },
                None,
            )
            .await
            .expect("run bash with tmpdir");
        assert_eq!(res.exit_code, Some(0));
        let expected = provisioned.to_string_lossy().into_owned();
        assert_eq!(res.tail_output, format!("{expected}|{expected}|{expected}"));

        // Traversal session ID is sanitized into a single direct child component.
        let hostile_sid = SessionId::from("../escape/../../evil");
        let safe_dir = runner
            .ensure_session_tmp_dir(&hostile_sid)
            .expect("sanitized tmpdir")
            .expect("some");
        assert_eq!(safe_dir.parent(), Some(tmp_root.as_path()));

        // Planted symlink at <tmp_root>/<sid> must fail closed and never be deleted by cleanup.
        let outside = dir.path().join("outside-secret");
        std::fs::create_dir_all(&outside).expect("outside dir");
        std::fs::write(outside.join("keep.txt"), "precious").expect("write keep");
        let link_sid = SessionId::from("sess-symlink-trap");
        symlink(&outside, tmp_root.join("sess-symlink-trap")).expect("plant symlink");
        let err = runner
            .ensure_session_tmp_dir(&link_sid)
            .expect_err("symlink tmpdir must fail closed");
        assert!(err.to_string().contains("symlink"), "err={err}");
        runner.cleanup_session_tmp(&link_sid);
        assert!(
            outside.join("keep.txt").exists(),
            "cleanup must not follow symlink"
        );

        // Normal cleanup removes the private directory cleanly and ignores NotFound on repeat.
        runner.cleanup_session_tmp(&sid);
        assert!(!provisioned.exists());
        runner.cleanup_session_tmp(&sid);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn large_output_plus_sigkill_stays_within_tail_max_bytes_with_single_marker_and_footer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tail_max = DEFAULT_BASH_TAIL_MAX_BYTES; // 16 KiB
        let runner = OsProcessRunner::new(
            dir.path().join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_tail_max_bytes(tail_max)
        .with_default_wait_ms(10_000);

        // Emit >20 KiB of structured lines and then die by SIGKILL.
        let res = runner
            .run_bash(
                BashRunRequest {
                    session_id: SessionId::from("sess-large-sigkill"),
                    call_id: "call-20k-sigkill".to_owned(),
                    command: "printf 'HEAD_BEGIN_MARKER\\n'; i=0; while [ $i -lt 600 ]; do printf 'line_%04d_padding_0123456789abcdef0123456789\\n' \"$i\"; i=$((i + 1)); done; printf 'TAIL_BEFORE_DEATH\\n'; kill -9 $$".to_owned(),
                    cwd: dir.path().to_string_lossy().into_owned(),
                    env: BTreeMap::new(),
                    wait_ms: Some(10_000),
                    background: false,
                    direnv_mode: None,
                },
                None,
            )
            .await
            .expect("run >20KiB + sigkill");

        assert!(!res.cancelled);
        assert_eq!(res.exit_code, Some(137));
        assert!(res.truncated);
        assert!(res.spilled_log_path.is_some());
        assert!(
            res.tail_output.len() <= tail_max,
            "MUST-5: tail_output len {} exceeded tail_max_bytes {tail_max}",
            res.tail_output.len()
        );
        assert_eq!(
            res.tail_output.matches(" bytes omitted").count(),
            1,
            "MUST-5: expected exactly ONE omission marker, got: {:?}",
            res.tail_output
        );
        assert!(
            res.tail_output.starts_with("HEAD_BEGIN_MARKER"),
            "expected head preserved: {:?}",
            &res.tail_output[..res.tail_output.len().min(120)]
        );
        assert!(
            res.tail_output
                .ends_with("[process terminated by signal 9 (SIGKILL); exit_code=137]"),
            "MUST-5: signal footer must remain intact at the end: {:?}",
            &res.tail_output[res.tail_output.len().saturating_sub(140)..]
        );
    }
}
