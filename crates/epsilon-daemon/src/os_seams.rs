//! Real OS implementations of `epsilon_core` I/O seams (`Clock`, `RngSource`, `WorkspaceFs`,
//! `ProcessRunner`, ADR 0003, PR-03).

use std::collections::{BTreeMap, BTreeSet};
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
    DEFAULT_BASH_TAIL_MAX_BYTES, ProcessRunner, RngSource, WorkspaceFs, should_open_bash_stdin,
    truncate_tail_utf8,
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

/// Default bounded drain window for stdout/stderr readers after a `bash` child exits before
/// aborting any reader kept open by a detached pipe-holding grandchild (`S0.2`).
pub const DEFAULT_PIPE_DRAIN_TIMEOUT_MS: u64 = 2_000;

/// Commands larger than 64 KiB are spilled to a private (`0600`) temporary script file and
/// executed via `bash -- <script_path>` instead of `bash -c <argv>` to avoid OS `E2BIG` (`S0.2`).
pub const BASH_SCRIPT_SPILL_THRESHOLD_BYTES: usize = 64 * 1024;

/// Safe non-interactive & shared-build-daemon opt-out environment defaults injected into `bash`
/// children ONLY when not already present in the inherited environment, `direnv` delta, or
/// explicit `req.env` (`S0.2`, `F1-H7`).
const NON_INTERACTIVE_BASH_ENV_DEFAULTS: [(&str, &str); 9] = [
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_PAGER", "cat"),
    ("PAGER", "cat"),
    ("EDITOR", "true"),
    ("VISUAL", "true"),
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("CI", "1"),
    ("SCCACHE_NO_DAEMON", "1"),
    ("GRADLE_OPTS", "-Dorg.gradle.daemon=false"),
];

/// RAII cleanup guard for spilled temporary `bash` scripts (>64 KiB).
///
/// Guarantees the private `0600` script file is removed when the child completes, on spawn error,
/// or if the owning future/task is dropped.
struct SpilledScriptGuard {
    path: PathBuf,
}

impl Drop for SpilledScriptGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn missing_non_interactive_env_defaults<F>(is_set: F) -> Vec<(&'static str, &'static str)>
where
    F: Fn(&str) -> bool,
{
    NON_INTERACTIVE_BASH_ENV_DEFAULTS
        .iter()
        .copied()
        .filter(|(key, _)| !is_set(key))
        .collect()
}

/// Extract a POSIX-compatible exit code and optional Unix terminating signal from [`ExitStatus`].
///
/// When a child terminates by signal `sig` (`ExitStatus::code()` is `None`), returns
/// `(128 + sig, Some(sig))` so callers never mistake signal death (e.g. `SIGKILL`/OOM -> `137`)
/// for a clean exit (`S0.2`).
fn exit_code_and_signal(status: &ExitStatus) -> (i32, Option<i32>) {
    if let Some(code) = status.code() {
        return (code, None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return (128i32.saturating_add(sig), Some(sig));
        }
    }
    (-1, None)
}

#[cfg(unix)]
fn unix_signal_name(sig: i32) -> Option<&'static str> {
    match sig {
        libc::SIGHUP => Some("SIGHUP"),
        libc::SIGINT => Some("SIGINT"),
        libc::SIGQUIT => Some("SIGQUIT"),
        libc::SIGILL => Some("SIGILL"),
        libc::SIGABRT => Some("SIGABRT"),
        libc::SIGFPE => Some("SIGFPE"),
        libc::SIGKILL => Some("SIGKILL"),
        libc::SIGSEGV => Some("SIGSEGV"),
        libc::SIGPIPE => Some("SIGPIPE"),
        libc::SIGALRM => Some("SIGALRM"),
        libc::SIGTERM => Some("SIGTERM"),
        libc::SIGBUS => Some("SIGBUS"),
        _ => None,
    }
}

#[cfg(not(unix))]
fn unix_signal_name(_sig: i32) -> Option<&'static str> {
    None
}

fn format_signal_termination_note(sig: i32, exit_code: i32) -> String {
    match unix_signal_name(sig) {
        Some(name) => {
            format!("[process terminated by signal {sig} ({name}); exit_code={exit_code}]")
        }
        None => format!("[process terminated by signal {sig}; exit_code={exit_code}]"),
    }
}

fn format_pipe_drain_timeout_note(timeout_ms: u64) -> String {
    format!(
        "[warning: stdout/stderr pipe drain timed out after {timeout_ms}ms (a detached child likely inherited open pipe FDs); output readers were aborted]\n"
    )
}

async fn append_diagnostic_note(
    capture: &Arc<AsyncMutex<OutputCapture>>,
    live_tx: Option<&Arc<StdMutex<Option<UnboundedSender<BashOutputEvent>>>>>,
    note: &str,
) {
    {
        let mut cap = capture.lock().await;
        if cap.total_bytes > 0 && !cap.tail_buf.ends_with('\n') {
            cap.append_chunk("\n").await;
        }
        cap.append_chunk(note).await;
    }
    if let Some(live_tx) = live_tx {
        let tx_opt = {
            let guard = live_tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.clone()
        };
        if let Some(tx) = tx_opt {
            let _ = tx.unbounded_send(BashOutputEvent {
                channel: StreamChannel::Stderr,
                chunk: note.to_owned(),
            });
        }
    }
}

/// Drain `stdout_task` and `stderr_task` concurrently up to `drain_timeout`.
///
/// Any reader that has not reached EOF by the deadline is explicitly `.abort()`ed and awaited to
/// completion so Tokio tasks, pipe FDs, and log file handles never leak when a detached
/// grandchild inherits stdout/stderr (`S0.2`).
///
/// Returns `true` if at least one reader timed out and had to be aborted.
async fn drain_stream_readers(
    mut stdout_task: tokio::task::JoinHandle<()>,
    mut stderr_task: tokio::task::JoinHandle<()>,
    drain_timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + drain_timeout;
    let mut stdout_done = false;
    let mut stderr_done = false;

    loop {
        if stdout_done && stderr_done {
            return false;
        }
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);

        tokio::select! {
            _ = &mut stdout_task, if !stdout_done => {
                stdout_done = true;
            }
            _ = &mut stderr_task, if !stderr_done => {
                stderr_done = true;
            }
            () = &mut sleep => {
                if !stdout_done {
                    stdout_task.abort();
                    let _ = stdout_task.await;
                }
                if !stderr_done {
                    stderr_task.abort();
                    let _ = stderr_task.await;
                }
                return true;
            }
        }
    }
}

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
#[cfg(test)]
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
#[cfg(test)]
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
    /// Filtered output activity tracker separating raw bytes from meaningful bytes (`F1-C1`).
    activity_tracker: epsilon_core::OutputActivityTracker,
    /// Optional sync hook forwarding `(raw_bytes_total, meaningful_bytes_total, tail)` to
    /// `DedicatedSamplerThread` without blocking Tokio.
    watchdog_sync: Option<(Arc<crate::liveness::ProcessWatchdogRegistry>, String)>,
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
            activity_tracker: epsilon_core::OutputActivityTracker::new(0, 256),
            watchdog_sync: None,
            log_path,
            log_file,
            spilled,
            spill_failed: false,
            truncated: false,
            tail_max_bytes,
        }
    }

    fn with_watchdog_sync(
        mut self,
        registry: Option<Arc<crate::liveness::ProcessWatchdogRegistry>>,
        task_key: String,
    ) -> Self {
        if let Some(reg) = registry {
            self.watchdog_sync = Some((reg, task_key));
        }
        self
    }

    async fn append_chunk(&mut self, chunk: &str) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        self.activity_tracker.ingest_chunk(chunk, 0);
        if let Some((ref reg, ref task_key)) = self.watchdog_sync {
            let tail = self.activity_tracker.build_deduplicated_tail(2048);
            reg.update_task_output(
                task_key,
                self.activity_tracker.raw_bytes_total,
                self.activity_tracker.meaningful_bytes_total,
                tail,
            );
        }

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
            self.push_bounded_tail(chunk);
            return;
        }

        if self.tail_buf.len().saturating_add(chunk.len()) > self.tail_max_bytes {
            if !self.spill_failed
                && let Some(path) = self.log_path.clone()
                && !self.activate_log_file_with_chunk(&path, chunk).await
            {
                self.spill_failed = true;
                self.truncated = true;
            }
            self.push_bounded_tail(chunk);
            return;
        }

        self.tail_buf.push_str(chunk);
    }

    async fn activate_log_file(&mut self, path: &str) -> bool {
        self.activate_log_file_with_chunk(path, "").await
    }

    async fn activate_log_file_with_chunk(&mut self, path: &str, chunk: &str) -> bool {
        if self.log_file.is_some() {
            return true;
        }
        let Ok((mut file, actual_path)) = create_unique_log_file(path).await else {
            return false;
        };
        let wrote_tail =
            self.tail_buf.is_empty() || file.write_all(self.tail_buf.as_bytes()).await.is_ok();
        let wrote_chunk =
            wrote_tail && (chunk.is_empty() || file.write_all(chunk.as_bytes()).await.is_ok());
        let flushed = wrote_chunk
            && ((self.tail_buf.is_empty() && chunk.is_empty()) || file.flush().await.is_ok());
        if !flushed {
            return false;
        }
        self.log_path = Some(actual_path);
        self.log_file = Some(file);
        self.spilled = true;
        true
    }

    fn push_bounded_tail(&mut self, chunk: &str) {
        if chunk.len() >= self.tail_max_bytes {
            let (tail, _) = truncate_tail_utf8(chunk, self.tail_max_bytes);
            self.tail_buf = tail.to_owned();
            self.truncated = true;
        } else {
            self.tail_buf.push_str(chunk);
            self.keep_bounded_tail();
        }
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
    #[allow(dead_code)]
    pgid: Option<i32>,
    cancel_notify: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
    /// Serializes `GraduatedTeardownEngine` strictly BEFORE `child.wait()` (`INV-PGID-PIN`, `MF-2`).
    teardown_lock: Arc<AsyncMutex<()>>,
    teardown_done: Arc<AtomicBool>,
    exited_rx: watch::Receiver<bool>,
}

struct BackgroundTaskHandle {
    info: Arc<StdMutex<TaskInfo>>,
    #[allow(dead_code)]
    pgid: i32,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
    killed: Arc<AtomicBool>,
    kill_notify: Arc<Notify>,
    /// Serializes `GraduatedTeardownEngine` strictly BEFORE `child.wait()` (`INV-PGID-PIN`, `MF-2`).
    teardown_lock: Arc<AsyncMutex<()>>,
    teardown_done: Arc<AtomicBool>,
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
    pipe_drain_timeout_ms: u64,
    exe_dir: Option<PathBuf>,
    default_direnv_mode: DirenvMode,
    direnv_resolver: Arc<OsDirenvResolver>,
    foreground: Arc<StdMutex<BTreeMap<SessionId, ForegroundHandle>>>,
    tasks: Arc<StdMutex<BTreeMap<TaskId, BackgroundTaskHandle>>>,
    active_pgids: Arc<StdMutex<BTreeSet<i32>>>,
    exit_subscribers: Arc<StdMutex<Vec<mpsc::UnboundedSender<TaskInfo>>>>,
    pending_exit_deliveries: Arc<AtomicUsize>,
    watchdog: Option<Arc<crate::liveness::ProcessWatchdogRegistry>>,
}

/// RAII reservation guard for a single pending task exit delivery (`pending_exit_deliveries`).
///
/// Created synchronously inside [`OsProcessRunner::kill_task_with_outcome`] the instant
/// `pending_exit_deliveries` is incremented, so dropping or aborting the future mid-await can
/// never leak the counter or wedge `daemon.drain`.
#[derive(Debug)]
pub struct PendingTaskExitGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for PendingTaskExitGuard {
    fn drop(&mut self) {
        decrement_pending_exit_deliveries(&self.counter);
    }
}

struct SpawnedBashChild {
    child: Child,
    root: epsilon_core::ProcessIdentity,
    pgid: i32,
    task_key: String,
    proc_tag: String,
    cgroup_path: Option<PathBuf>,
    #[cfg(unix)]
    exit_watch_fd: Option<std::os::fd::OwnedFd>,
    spilled_script: Option<SpilledScriptGuard>,
}

// The caller owns both shutdown phases. Cancellation must drop signalers synchronously
// so no detached task can later target a recycled process group ID.
async fn run_shutdown_batch<F: Future<Output = ()>>(jobs: impl Iterator<Item = F>) {
    let mut pending: Vec<_> = jobs.map(Box::pin).collect();
    std::future::poll_fn(move |cx| {
        pending.retain_mut(|job| job.as_mut().poll(cx).is_pending());
        if pending.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await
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
            pipe_drain_timeout_ms: DEFAULT_PIPE_DRAIN_TIMEOUT_MS,
            exe_dir: default_exe_dir(),
            default_direnv_mode: DirenvMode::Auto,
            direnv_resolver,
            foreground: Arc::new(StdMutex::new(BTreeMap::new())),
            tasks: Arc::new(StdMutex::new(BTreeMap::new())),
            active_pgids: Arc::new(StdMutex::new(BTreeSet::new())),
            exit_subscribers: Arc::new(StdMutex::new(Vec::new())),
            pending_exit_deliveries: Arc::new(AtomicUsize::new(0)),
            watchdog: None,
        }
    }

    /// Initialize real OS containment, `DedicatedSamplerThread`, `active_tasks.json`, and
    /// `ProcessWatchdogRegistry` rooted at `home_dir` (strictly `Observe` mode by default).
    pub fn with_home_dir(mut self, home_dir: impl Into<PathBuf>) -> Self {
        let dir = home_dir.into();
        if !dir.as_os_str().is_empty() {
            self.watchdog = Some(Arc::new(crate::liveness::ProcessWatchdogRegistry::new(dir)));
        }
        self
    }

    /// Initialize real OS containment with an explicit [`epsilon_core::SubprocessWatchdogConfig`]
    /// and sampler tick interval (ms).
    pub fn with_watchdog_config(
        mut self,
        home_dir: impl Into<PathBuf>,
        cfg: epsilon_core::SubprocessWatchdogConfig,
        tick_ms: u64,
    ) -> Self {
        let dir = home_dir.into();
        if !dir.as_os_str().is_empty() {
            self.watchdog = Some(Arc::new(
                crate::liveness::ProcessWatchdogRegistry::new_with_config(dir, cfg, tick_ms),
            ));
        }
        self
    }

    /// Access the live [`crate::liveness::ProcessWatchdogRegistry`] when enabled.
    pub fn watchdog_registry(&self) -> Option<Arc<crate::liveness::ProcessWatchdogRegistry>> {
        self.watchdog.as_ref().map(Arc::clone)
    }

    /// Lock-free live health snapshot for `session_id` (`#6 §6.1`).
    pub fn snapshot_health(
        &self,
        session_id: &SessionId,
    ) -> Option<epsilon_proto::AgentHealthSnapshot> {
        self.watchdog
            .as_ref()
            .and_then(|reg| reg.snapshot_health(session_id))
    }

    /// Arm or clear a Rule-0 [`epsilon_proto::ExplicitWaitHint`] (`#6 §6.1`).
    pub fn set_explicit_wait_hint(
        &self,
        session_id: &SessionId,
        hint: Option<epsilon_proto::ExplicitWaitHint>,
    ) {
        if let Some(reg) = &self.watchdog {
            reg.set_explicit_wait_hint(session_id, hint);
        }
    }

    /// Evict all active/stuck subprocesses for `session_id` during `daemon.drain` or
    /// `agent.unstick` (`#6 §6.1`, `INV-PGID-PIN`, `MF-2`):
    ///
    /// Synchronizes per-task `teardown_lock` + `cancelled`/`killed` flags STRICTLY BEFORE sending
    /// any signal so `run_bash` and `promote_to_background` NEVER call `child.wait()` until
    /// `GraduatedTeardownEngine::terminate_tree_blocking` finishes.
    pub async fn evict_task_for_drain(
        &self,
        session_id: &SessionId,
        grace_ms: u64,
    ) -> CoreResult<epsilon_proto::DrainEvictOutcome> {
        // Step 1: Mark `cancelled`/`killed` on all matching foreground & background handles
        // BEFORE sending any signal so no `child.wait()` can race teardown or report `Exited`.
        let fg_handle = {
            let fg = self
                .foreground
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            fg.get(session_id).map(|h| {
                h.cancelled.store(true, Ordering::SeqCst);
                (
                    Arc::clone(&h.cancel_notify),
                    Arc::clone(&h.teardown_lock),
                    Arc::clone(&h.teardown_done),
                    h.exited_rx.clone(),
                )
            })
        };

        let bg_handles: Vec<_> = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks
                .values()
                .filter(|h| {
                    let info = h
                        .info
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    &info.session_id == session_id && !*h.exited_rx.borrow()
                })
                .map(|h| {
                    h.killed.store(true, Ordering::SeqCst);
                    (
                        Arc::clone(&h.kill_notify),
                        Arc::clone(&h.teardown_lock),
                        Arc::clone(&h.teardown_done),
                        h.exited_rx.clone(),
                        Arc::clone(&h.info),
                    )
                })
                .collect()
        };

        if let Some(reg) = &self.watchdog {
            // Step 2: Acquire per-task `teardown_lock` guards BEFORE sending any signals so every
            // owning task (`run_bash` / `promote_to_background`) blocks before `child.wait()`.
            let mut held_guards = Vec::with_capacity(bg_handles.len() + 1);
            if let Some((ref notify, ref td_lock, _, _)) = fg_handle {
                held_guards.push(Arc::clone(td_lock).lock_owned().await);
                notify.notify_waiters();
            }
            for (notify, td_lock, _, _, _) in &bg_handles {
                held_guards.push(Arc::clone(td_lock).lock_owned().await);
                notify.notify_waiters();
            }

            // Step 3: Run Stage-3 forensics + Stage-5 graduated teardown while root PIDs are pinned.
            let outcome = reg.evict_task_for_drain(session_id, grace_ms).await?;
            if outcome.evicted {
                if let Some((_, _, ref td_done, _)) = fg_handle {
                    td_done.store(true, Ordering::SeqCst);
                }
                for (_, _, td_done, _, _) in &bg_handles {
                    td_done.store(true, Ordering::SeqCst);
                }
            }

            // Step 4: Release teardown locks so owning tasks immediately reap zombies via `child.wait()`.
            drop(held_guards);

            let wait_cap = Duration::from_millis(grace_ms.saturating_add(2_000));
            if let Some((_, _, _, mut exited_rx)) = fg_handle {
                let _ = tokio::time::timeout(wait_cap, exited_rx.wait_for(|done| *done)).await;
            }
            for (_, _, _, mut exited_rx, info_arc) in bg_handles {
                let _ = tokio::time::timeout(wait_cap, exited_rx.wait_for(|done| *done)).await;
                finalize_killed_task_state(&info_arc, self.clock.now_ms());
            }
            return Ok(outcome);
        }

        if let Some((notify, _, _, mut exited_rx)) = fg_handle {
            notify.notify_waiters();
            let _ = tokio::time::timeout(
                Duration::from_millis(grace_ms.saturating_add(2_000)),
                exited_rx.wait_for(|done| *done),
            )
            .await;
        }
        for (notify, _, _, mut exited_rx, info_arc) in bg_handles {
            notify.notify_waiters();
            let _ = tokio::time::timeout(
                Duration::from_millis(grace_ms.saturating_add(2_000)),
                exited_rx.wait_for(|done| *done),
            )
            .await;
            finalize_killed_task_state(&info_arc, self.clock.now_ms());
        }
        Ok(epsilon_proto::DrainEvictOutcome {
            session_id: session_id.clone(),
            task_id: None,
            evicted: false,
            teardown_outcome: "watchdog_not_configured".to_owned(),
            forensic: None,
            d_state_survivor_pids: Vec::new(),
        })
    }

    /// Cold-boot orphan reaper for `<home>/active_tasks.json` (`F1-H7`).
    pub async fn reap_orphaned_tasks_on_boot(&self) -> Option<crate::liveness::BootReapReport> {
        let reg = self.watchdog.as_ref().map(Arc::clone)?;
        tokio::task::spawn_blocking(move || reg.reap_active_tasks_on_boot())
            .await
            .ok()
    }

    /// Shutdown sweep terminating all daemon-owned active tasks and process groups (`#6 §3.4`,
    /// `F1-C3`: strictly guarded by `KillSafetyGuard` so detached upgrade helpers survive!).
    pub async fn terminate_all_active_tasks_on_shutdown(&self) {
        let grace = self.kill_grace_ms;
        if let Some(reg) = &self.watchdog {
            reg.terminate_all_active_tasks_on_shutdown(grace).await;
        }
        let _ = self.terminate_all_process_groups(grace).await;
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

    /// Override the stdout/stderr pipe drain deadline after child exit before aborting readers.
    pub fn with_pipe_drain_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.pipe_drain_timeout_ms = timeout_ms.max(1);
        self
    }

    /// Return the configured `SIGTERM -> SIGKILL` grace window in milliseconds.
    pub fn kill_grace_ms(&self) -> u64 {
        self.kill_grace_ms
    }

    fn register_active_pgid(&self, pgid: i32) {
        if is_safe_child_pgid(pgid) {
            self.active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(pgid);
        }
    }

    fn unregister_active_pgid(&self, pgid: i32) {
        self.active_pgids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&pgid);
    }

    /// Terminate all active foreground and background `bash` process groups tracked by this
    /// runner in parallel with bounded `grace_ms`, leaving zero PID-1-reparented orphan children
    /// on daemon shutdown (`F1-C3`: strictly refuses to signal `pgid <= 0`, our own PID, or our
    /// own process group ID, and never tracks/kills detached `setsid()` upgrade helpers; `F1-H1`:
    /// wakes `child`-owning foreground/background tasks so `terminate_process_group(pgid)` runs
    /// strictly before `child.wait()`, sweeping only any remaining untracked/orphaned `active_pgids`
    /// afterward).
    ///
    /// Returns the number of distinct child process groups signaled.
    pub async fn terminate_all_process_groups(&self, grace_ms: u64) -> usize {
        let fg_handles: Vec<(Option<i32>, Arc<Notify>, watch::Receiver<bool>)> = {
            let fg = self
                .foreground
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            fg.values()
                .map(|h| {
                    h.cancelled.store(true, Ordering::SeqCst);
                    (h.pgid, Arc::clone(&h.cancel_notify), h.exited_rx.clone())
                })
                .collect()
        };

        struct BgShutdownTarget {
            pgid: i32,
            kill_notify: Arc<Notify>,
            exited_rx: watch::Receiver<bool>,
            info: Arc<StdMutex<TaskInfo>>,
        }

        let bg_handles: Vec<BgShutdownTarget> = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks
                .values()
                .filter_map(|handle| {
                    if *handle.exited_rx.borrow() {
                        return None;
                    }
                    handle.killed.store(true, Ordering::SeqCst);
                    Some(BgShutdownTarget {
                        pgid: handle.pgid,
                        kill_notify: Arc::clone(&handle.kill_notify),
                        exited_rx: handle.exited_rx.clone(),
                        info: Arc::clone(&handle.info),
                    })
                })
                .collect()
        };

        let mut pgids: BTreeSet<i32> = {
            self.active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .copied()
                .filter(|&pgid| is_safe_child_pgid(pgid))
                .collect()
        };
        for (pgid_opt, _, _) in &fg_handles {
            if let Some(pgid) = pgid_opt
                && is_safe_child_pgid(*pgid)
            {
                pgids.insert(*pgid);
            }
        }
        for bg in &bg_handles {
            if is_safe_child_pgid(bg.pgid) {
                pgids.insert(bg.pgid);
            }
        }

        // Wake foreground and background child-owning tasks so each signals `-pgid` strictly
        // BEFORE reaping `child.wait()` (F1-H1 pre-reap PGID safety).
        for (_, notify, _) in &fg_handles {
            notify.notify_waiters();
        }
        for bg in &bg_handles {
            bg.kill_notify.notify_waiters();
        }

        let reap_wait =
            Duration::from_millis(grace_ms.max(self.kill_grace_ms).saturating_add(2_000));
        let mut exit_waiters: Vec<watch::Receiver<bool>> =
            Vec::with_capacity(fg_handles.len().saturating_add(bg_handles.len()));
        for (_, _, rx) in fg_handles {
            exit_waiters.push(rx);
        }
        for bg in &bg_handles {
            exit_waiters.push(bg.exited_rx.clone());
        }
        if !exit_waiters.is_empty() {
            let waiters = exit_waiters.into_iter().map(|mut rx| async move {
                let _ = rx.wait_for(|done| *done).await;
            });
            let _ = tokio::time::timeout(reap_wait, run_shutdown_batch(waiters)).await;
        }

        // Fallback sweep for any `active_pgids` whose owning task was dropped or did not complete
        // within `reap_wait` (skipping PGIDs already cleanly reaped and removed from `active_pgids`).
        let remaining_pgids: BTreeSet<i32> = {
            self.active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .copied()
                .filter(|&pgid| is_safe_child_pgid(pgid))
                .collect()
        };
        if !remaining_pgids.is_empty() {
            let signalers = remaining_pgids
                .iter()
                .copied()
                .map(|pgid| terminate_process_group(pgid, grace_ms));
            run_shutdown_batch(signalers).await;
        }

        let finished_at = self.clock.now_ms();
        for bg in &bg_handles {
            finalize_killed_task_state(&bg.info, finished_at);
        }

        if !pgids.is_empty() || !remaining_pgids.is_empty() {
            let mut active = self
                .active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for pgid in pgids.iter().chain(remaining_pgids.iter()) {
                active.remove(pgid);
            }
        }

        pgids.len()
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

    /// Count of background tasks currently `Running` PLUS finalized natural exits and external
    /// task cancellations still in flight to the daemon's task-exit router.
    ///
    /// Counts `Running` tasks strictly BEFORE loading `pending_exit_deliveries` (which is
    /// incremented while holding `shared_info` before state leaves `Running`) so a concurrent
    /// reaper or external-kill transition can never produce a false-zero gap.
    pub fn running_or_pending_tasks_count(&self) -> usize {
        let running = self
            .list_tasks(None)
            .into_iter()
            .filter(|t| t.state == TaskState::Running)
            .count();
        running.saturating_add(self.pending_exit_deliveries.load(Ordering::SeqCst))
    }

    /// Terminate a background task's process group and report whether THIS call atomically
    /// claimed the unique `Running -> Killed` transition.
    ///
    /// When `reserve_exit_delivery` is `true` and this call claims the transition, increments
    /// `pending_exit_deliveries` while holding `shared_info` (before state leaves `Running`) and
    /// immediately creates a [`PendingTaskExitGuard`] held across all `.await` points and returned
    /// to the caller so dropping or cancelling this future mid-await can never leak
    /// `pending_exit_deliveries` or wedge `daemon.drain`.
    pub async fn kill_task_with_outcome(
        &self,
        task_id: &TaskId,
        reserve_exit_delivery: bool,
    ) -> CoreResult<(TaskInfo, bool, Option<PendingTaskExitGuard>)> {
        let (killed, kill_notify, mut exited_rx, info_arc) = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let handle = tasks
                .get(task_id)
                .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
            (
                Arc::clone(&handle.killed),
                Arc::clone(&handle.kill_notify),
                handle.exited_rx.clone(),
                Arc::clone(&handle.info),
            )
        };

        let already_done = *exited_rx.borrow();
        if already_done {
            let info = info_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            return Ok((info, false, None));
        }

        // Atomically claim the unique `Running -> Killed` transition under `shared_info` so
        // concurrent natural exits, duplicate `task.kill` RPCs, and shutdown sweeps can never
        // double-emit or produce a false-zero `running_or_pending_tasks_count()` gap.
        // Construct `PendingTaskExitGuard` synchronously in the same block so cancellation at any
        // subsequent `.await` releases `pending_exit_deliveries` automatically.
        let (claimed_kill, pending_guard) = {
            let guard = info_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.state != TaskState::Running {
                (false, None)
            } else if !killed.swap(true, Ordering::SeqCst) {
                let pending_guard = if reserve_exit_delivery {
                    self.pending_exit_deliveries.fetch_add(1, Ordering::SeqCst);
                    Some(PendingTaskExitGuard {
                        counter: Arc::clone(&self.pending_exit_deliveries),
                    })
                } else {
                    None
                };
                (true, pending_guard)
            } else {
                (false, None)
            }
        };

        if !claimed_kill {
            // Another caller already claimed the kill or the reaper finalized a natural exit;
            // still wait for process teardown before returning so callers observe a dead child.
            let _ = tokio::time::timeout(
                Duration::from_millis(self.kill_grace_ms.saturating_add(2_000)),
                exited_rx.wait_for(|done| *done),
            )
            .await;
            let info = info_arc
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            return Ok((info, false, None));
        }

        // F1-H1: Delegate process-group termination exclusively to the background reaper task,
        // which pins `root_pid` (unreaped) until `terminate_process_group(pgid)` finishes so a
        // reaped PGID can never be recycled and cross-killed.
        kill_notify.notify_waiters();
        let _ = tokio::time::timeout(
            Duration::from_millis(self.kill_grace_ms.saturating_add(2_000)),
            exited_rx.wait_for(|done| *done),
        )
        .await;

        finalize_killed_task_state(&info_arc, self.clock.now_ms());
        let final_info = info_arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        Ok((final_info, true, pending_guard))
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

    async fn write_spilled_script(&self, command: &str) -> CoreResult<SpilledScriptGuard> {
        fs::create_dir_all(&self.log_dir).await.map_err(|err| {
            CoreError::Io(format!(
                "create bash script spill dir '{}': {err}",
                self.log_dir.display()
            ))
        })?;

        let script_id = sanitize_filename(&self.rng.next_id("script"));
        let path = self.log_dir.join(format!("{script_id}.sh"));

        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let mut file = opts.open(&path).await.map_err(|err| {
            CoreError::Io(format!(
                "create spilled bash script '{}': {err}",
                path.display()
            ))
        })?;

        let guard = SpilledScriptGuard { path };
        file.write_all(command.as_bytes()).await.map_err(|err| {
            CoreError::Io(format!(
                "write spilled bash script '{}': {err}",
                guard.path.display()
            ))
        })?;
        file.flush().await.map_err(|err| {
            CoreError::Io(format!(
                "flush spilled bash script '{}': {err}",
                guard.path.display()
            ))
        })?;
        drop(file);

        Ok(guard)
    }

    async fn spawn_bash_child(
        &self,
        req: &BashRunRequest,
        effective_mode: DirenvMode,
        direnv_delta: Option<&DirenvDelta>,
    ) -> CoreResult<SpawnedBashChild> {
        let spilled_script = if req.command.len() > BASH_SCRIPT_SPILL_THRESHOLD_BYTES {
            Some(self.write_spilled_script(&req.command).await?)
        } else {
            None
        };

        let task_key = self.rng.next_id("proc");
        let proc_tag = format!("epsilon-task-{task_key}");
        let pre_exec_cgroup = self
            .watchdog
            .as_ref()
            .and_then(|reg| reg.cgroup_manager().prepare_task_cgroup(&task_key).ok())
            .flatten();

        let mut cmd = Command::new("bash");
        if let Some(ref script) = spilled_script {
            cmd.arg("--").arg(&script.path);
        } else {
            cmd.arg("-c").arg(&req.command);
        }
        let stdin_stdio = if should_open_bash_stdin(req) {
            Stdio::piped()
        } else {
            Stdio::null()
        };
        cmd.current_dir(&req.cwd)
            .stdin(stdin_stdio)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        // Exact env merge order:
        // 0. Non-interactive env defaults ONLY when unset in the inherited daemon environment
        //    (both `direnv_delta` in step 2 and `req.env` in step 3 override them cleanly).
        for (key, default_val) in
            missing_non_interactive_env_defaults(|k| std::env::var_os(k).is_some())
        {
            cmd.env(key, default_val);
        }

        // 1. Base daemon env (strip inherited `DIRENV_*` when mode != `Off`, and ALWAYS strip
        //    ambient `EPSILON_CALLER_TOKEN` so only the daemon-minted session token in `req.env`
        //    can ever reach a child process).
        cmd.env_remove(crate::state::ENV_EPSILON_CALLER_TOKEN);
        if effective_mode != DirenvMode::Off {
            for (k, _) in std::env::vars_os() {
                if k.to_str().is_some_and(|s| s.starts_with("DIRENV_")) {
                    cmd.env_remove(&k);
                }
            }
        }

        // 2. Apply `DirenvDelta` (`Some(v)` -> `env`, `None` -> `env_remove`), skipping protected
        //    daemon identity env vars so `.envrc` can NEVER inject or clobber
        //    `EPSILON_CALLER_TOKEN` (even when `req.env` omits it).
        if let Some(delta) = direnv_delta {
            for (k, v) in &delta.vars {
                if matches!(
                    k.as_str(),
                    "EPSILON_CALLER_TOKEN"
                        | "EPSILON_AGENT"
                        | "EPSILON_SESSION"
                        | "EPSILON_SCOPE"
                        | "EPSILON_SWARM"
                        | "EPSILON_SOCK"
                ) {
                    continue;
                }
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
        //    `EPSILON_SESSION`, `EPSILON_SWARM` (and explicit overrides always win).
        cmd.envs(&req.env);
        cmd.env("EPSILON_PROC_TAG", &proc_tag);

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
        {
            cmd.process_group(0);
            if let Some(ref cg_target) = pre_exec_cgroup {
                let raw_ptr = cg_target.procs_cstr_ptr() as usize;
                // SAFETY: `pre_exec_cgroup` stays alive in the parent across `cmd.spawn()`,
                // and `place_current_process_ptr` uses ONLY async-signal-safe `open`/`write`/`close`
                // with zero heap allocation or locks (`F1-H2`).
                unsafe {
                    cmd.pre_exec(move || {
                        let ptr = raw_ptr as *const libc::c_char;
                        crate::liveness::PreExecCgroupTarget::place_current_process_ptr(ptr)
                    });
                }
            }
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                if let (Some(reg), Some(cg)) = (&self.watchdog, &pre_exec_cgroup) {
                    let _ = reg
                        .cgroup_manager()
                        .poll_populated_zero_and_rmdir(&cg.cgroup_path, 50);
                }
                return Err(CoreError::Process(format!(
                    "failed to spawn bash in '{}': {err}",
                    req.cwd
                )));
            }
        };
        let cgroup_path = pre_exec_cgroup.map(|t| t.cgroup_path);
        let pid = child.id().ok_or_else(|| {
            CoreError::Process("spawned bash child exited before PID could be read".to_owned())
        })?;
        let pgid = i32::try_from(pid).map_err(|_| {
            CoreError::Process(format!("spawned child pid {pid} does not fit into i32"))
        })?;

        // INV-PGID-PIN (`F1-H1`, live LB-3): Acquire non-reaping exit watcher BEFORE reading
        // `start_token` so we can detect exit while keeping `root_pid` an unreaped zombie!
        #[cfg(target_os = "linux")]
        let exit_watch_fd = crate::liveness::linux_proc::pidfd_open_nonblock(pid).ok();
        #[cfg(target_os = "macos")]
        let exit_watch_fd = crate::liveness::macos_libproc::create_single_pid_exit_kqueue(pid).ok();
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
        let exit_watch_fd: Option<std::os::fd::OwnedFd> = None;

        let start_token = crate::liveness::read_process_start_token(pid).unwrap_or(0);
        let root = epsilon_core::ProcessIdentity { pid, start_token };

        Ok(SpawnedBashChild {
            child,
            root,
            pgid,
            task_key,
            proc_tag,
            cgroup_path,
            #[cfg(unix)]
            exit_watch_fd,
            spilled_script,
        })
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
        let base_log_path = self.log_path_for(task_id.as_str());
        let (log_file, log_path) = create_unique_log_file(&base_log_path).await?;

        let spawned = self
            .spawn_bash_child(&req, effective_mode, direnv_delta.as_ref())
            .await?;
        let SpawnedBashChild {
            mut child,
            root,
            pgid,
            task_key,
            proc_tag,
            cgroup_path,
            #[cfg(unix)]
            exit_watch_fd,
            spilled_script,
        } = spawned;
        let stdin = child.stdin.take();
        #[cfg(unix)]
        let daemon_stdin_pipe = stdin.as_ref().and_then(|s| {
            use std::os::fd::AsRawFd;
            crate::liveness::query_daemon_stdin_pipe_endpoint(s.as_raw_fd())
        });
        #[cfg(not(unix))]
        let daemon_stdin_pipe = None;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        if let Some(ref reg) = self.watchdog {
            reg.register_task(crate::liveness::SupervisedTaskRegistration {
                task_key: task_key.clone(),
                session_id: req.session_id.clone(),
                task_id: Some(task_id.clone()),
                root,
                root_pgid: pgid,
                cwd: req.cwd.clone(),
                proc_tag,
                cgroup_path: cgroup_path.clone(),
                foreground_non_interactive: false,
                foreground_wait_ms: None,
                daemon_stdin_pipe,
                started_at_ms,
                max_wall_ms: None,
            });
        }

        let capture = Arc::new(AsyncMutex::new(
            OutputCapture::new(self.tail_max_bytes, Some(log_path.clone()), Some(log_file))
                .with_watchdog_sync(self.watchdog.clone(), task_key.clone()),
        ));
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
        let teardown_lock = Arc::new(AsyncMutex::new(()));
        let teardown_done = Arc::new(AtomicBool::new(false));
        let task_info = self.promote_to_background(
            task_id,
            &req,
            started_at_ms,
            Some(log_path),
            root,
            pgid,
            task_key,
            cgroup_path,
            #[cfg(unix)]
            exit_watch_fd,
            teardown_lock,
            teardown_done,
            child,
            spilled_script,
            stdin,
            capture,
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
        root: epsilon_core::ProcessIdentity,
        pgid: i32,
        task_key: String,
        cgroup_path: Option<PathBuf>,
        #[cfg(unix)] exit_watch_fd: Option<std::os::fd::OwnedFd>,
        teardown_lock: Arc<AsyncMutex<()>>,
        teardown_done: Arc<AtomicBool>,
        mut child: Child,
        spilled_script: Option<SpilledScriptGuard>,
        stdin: Option<ChildStdin>,
        capture: Arc<AsyncMutex<OutputCapture>>,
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
        let kill_notify = Arc::new(Notify::new());
        let stdin_slot = Arc::new(AsyncMutex::new(stdin));

        self.register_active_pgid(pgid);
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
                    kill_notify: Arc::clone(&kill_notify),
                    teardown_lock: Arc::clone(&teardown_lock),
                    teardown_done: Arc::clone(&teardown_done),
                    exited_rx,
                },
            );
        }

        let clock = Arc::clone(&self.clock);
        let subscribers = Arc::clone(&self.exit_subscribers);
        let pending_exit_deliveries = Arc::clone(&self.pending_exit_deliveries);
        let kill_grace_ms = self.kill_grace_ms;
        let pipe_drain_timeout_ms = self.pipe_drain_timeout_ms;
        let active_pgids = Arc::clone(&self.active_pgids);
        let watchdog = self.watchdog.clone();
        let session_id = req.session_id.clone();

        tokio::spawn(async move {
            // Keep any >64 KiB spilled script alive until the bash child has fully exited.
            let _spilled_script_guard = spilled_script;

            // Register kill waiter BEFORE checking `killed` (lost-wakeup-free pattern).
            let kill_wait = kill_notify.notified();
            tokio::pin!(kill_wait);
            kill_wait.as_mut().enable();

            // INV-PGID-PIN (`F1-H1`, live LB-3, `MF-2`): Detect `root_pid` exit via `pidfd` /
            // single-PID `NOTE_EXIT` WITHOUT reaping `root_pid`, serialize against `teardown_lock`
            // so `evict_task_for_drain` finishes `terminate_tree_blocking` WHILE `root_pid` is
            // still unreaped, and ONLY call `child.wait().await` AFTER teardown completes!
            let status = if killed.load(Ordering::SeqCst) {
                let _td = teardown_lock.lock().await;
                if !teardown_done.swap(true, Ordering::SeqCst) {
                    if let Ok(mut guard) = stdin_slot.try_lock() {
                        let _ = guard.take();
                    }
                    terminate_supervised_tree(
                        watchdog.as_ref(),
                        &task_key,
                        root,
                        pgid,
                        cgroup_path.as_deref(),
                        kill_grace_ms,
                    )
                    .await;
                }
                child.wait().await
            } else {
                #[cfg(unix)]
                let exit_async_fd = exit_watch_fd.and_then(|fd| {
                    // SAFETY: `fd` is a uniquely owned non-blocking `OwnedFd` (Linux `pidfd` or
                    // macOS `kqueue`) that remains open for the entire lifetime of `AsyncFd`.
                    unsafe { tokio::io::unix::AsyncFd::register(fd) }.ok()
                });
                #[cfg(unix)]
                if let Some(async_fd) = exit_async_fd {
                    let need_teardown = tokio::select! {
                        biased;
                        () = &mut kill_wait => true,
                        _ = async_fd.readable() => killed.load(Ordering::SeqCst),
                    };
                    let _td = teardown_lock.lock().await;
                    if (need_teardown || killed.load(Ordering::SeqCst))
                        && !teardown_done.swap(true, Ordering::SeqCst)
                    {
                        if let Ok(mut guard) = stdin_slot.try_lock() {
                            let _ = guard.take();
                        }
                        terminate_supervised_tree(
                            watchdog.as_ref(),
                            &task_key,
                            root,
                            pgid,
                            cgroup_path.as_deref(),
                            kill_grace_ms,
                        )
                        .await;
                    }
                    drop(async_fd);
                    child.wait().await
                } else {
                    tokio::select! {
                        biased;
                        () = &mut kill_wait => {
                            let _td = teardown_lock.lock().await;
                            if !teardown_done.swap(true, Ordering::SeqCst) {
                                if let Ok(mut guard) = stdin_slot.try_lock() {
                                    let _ = guard.take();
                                }
                                terminate_supervised_tree(
                                    watchdog.as_ref(),
                                    &task_key,
                                    root,
                                    pgid,
                                    cgroup_path.as_deref(),
                                    kill_grace_ms,
                                )
                                .await;
                            }
                            child.wait().await
                        }
                        status = child.wait() => status,
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::select! {
                        biased;
                        () = &mut kill_wait => {
                            let _td = teardown_lock.lock().await;
                            if !teardown_done.swap(true, Ordering::SeqCst) {
                                if let Ok(mut guard) = stdin_slot.try_lock() {
                                    let _ = guard.take();
                                }
                                terminate_process_group(pgid, kill_grace_ms).await;
                            }
                            child.wait().await
                        }
                        status = child.wait() => status,
                    }
                }
            };
            active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&pgid);
            if let Some(ref reg) = watchdog {
                reg.unregister_task(&task_key, &session_id, cgroup_path.as_deref());
            }
            let _ = exited_tx.send(true);
            // Close stdin handle once process exits.
            let _ = stdin_slot.lock().await.take();
            // Drain output readers briefly so final chunks hit the log file before notifying;
            // explicitly `.abort()` any reader held open by a detached grandchild (`S0.2`).
            let drain_timed_out = drain_stream_readers(
                stdout_task,
                stderr_task,
                Duration::from_millis(pipe_drain_timeout_ms),
            )
            .await;
            if drain_timed_out {
                let note = format_pipe_drain_timeout_note(pipe_drain_timeout_ms);
                append_diagnostic_note(&capture, None, &note).await;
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
                let (exit_code, _) = exit_code_and_signal(exit_status);
                TaskState::Exited { exit_code }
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

fn disambiguated_log_path(base_path: &str, attempt: u32) -> String {
    if attempt == 0 {
        return base_path.to_owned();
    }
    if let Some(stem) = base_path.strip_suffix(".log") {
        format!("{stem}-{attempt}.log")
    } else {
        format!("{base_path}-{attempt}")
    }
}

/// Create a brand-new spill/task log file using `O_CREAT | O_EXCL` (`create_new(true)`) so an
/// execution can NEVER silently clobber an earlier spill log even if `call_id` or an RNG sequence
/// repeats (`OUT-02`).
async fn create_unique_log_file(base_path: &str) -> CoreResult<(File, String)> {
    ensure_parent_dir(Path::new(base_path)).await?;
    for attempt in 0..=10_000u32 {
        let candidate = disambiguated_log_path(base_path, attempt);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&candidate)
            .await
        {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CoreError::Io(format!("open log file '{candidate}': {err}")));
            }
        }
    }
    Err(CoreError::Io(format!(
        "exhausted unique log file suffixes for '{base_path}'"
    )))
}

/// Incremental streaming UTF-8 decoder that buffers incomplete trailing multi-byte sequences
/// (1..=3 bytes) across arbitrary `AsyncRead::read` chunk boundaries so valid UTF-8 code points
/// are never corrupted into `\u{FFFD}` replacement characters (`OUT-01`).
#[derive(Debug, Default)]
struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn push(&mut self, bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        if self.pending.is_empty()
            && let Ok(valid) = std::str::from_utf8(bytes)
        {
            return valid.to_owned();
        }
        self.pending.extend_from_slice(bytes);
        let mut out = String::with_capacity(self.pending.len());
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&self.pending[..valid_up_to])
                            .expect("valid_up_to slice must be valid UTF-8");
                        out.push_str(valid);
                        self.pending.drain(..valid_up_to);
                    }
                    match err.error_len() {
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..bad_len);
                        }
                        None => {
                            // Incomplete trailing multi-byte UTF-8 sequence (1..=3 bytes); retain
                            // until the next read chunk or EOF `finish()`.
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let remainder = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        remainder
    }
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
        let mut decoder = Utf8StreamDecoder::new();
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let tail = decoder.finish();
                    if !tail.is_empty() {
                        {
                            let mut cap = capture.lock().await;
                            cap.append_chunk(&tail).await;
                        }
                        let tx_opt = {
                            let guard = live_tx
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.clone()
                        };
                        if let Some(tx) = tx_opt {
                            let _ = tx.unbounded_send(BashOutputEvent {
                                channel,
                                chunk: tail,
                            });
                        }
                    }
                    break;
                }
                Ok(n) => {
                    let chunk = decoder.push(&buf[..n]);
                    if chunk.is_empty() {
                        continue;
                    }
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

/// Returns `true` iff `pgid` is a valid dedicated child process group safe to signal (`F1-C3`):
/// strictly positive and never equal to our own PID or our own process group ID.
#[cfg(unix)]
pub(crate) fn is_safe_child_pgid(pgid: i32) -> bool {
    if pgid <= 0 {
        return false;
    }
    let self_pid = i32::try_from(std::process::id()).unwrap_or(0);
    // SAFETY: `getpgrp()` has no preconditions and is always safe to call.
    let self_pgrp = unsafe { libc::getpgrp() };
    pgid != self_pid && pgid != self_pgrp
}

#[cfg(not(unix))]
pub(crate) fn is_safe_child_pgid(pgid: i32) -> bool {
    pgid > 0
}

/// Send `SIGTERM` to the entire Unix process group `-pgid`, wait up to `grace_ms` for every
/// process in the group to exit, then escalate to `SIGKILL` to guarantee zero leaked grandchildren.
///
/// Strictly refuses to signal `pgid <= 0`, our own PID, or our own process group (`F1-C3`).
/// Terminate a supervised process tree via [`crate::liveness::GraduatedTeardownEngine`] when
/// the watchdog registry is active (with `KillSafetyGuard`, `SIGCONT`+`SIGTERM` for `STAT T`,
/// `SIGSTOP`-freeze convergence, and `pidfd_send_signal` for escaped descendants), falling back
/// cleanly to [`terminate_process_group`] when no registry is configured.
async fn terminate_supervised_tree(
    watchdog: Option<&Arc<crate::liveness::ProcessWatchdogRegistry>>,
    task_key: &str,
    root: epsilon_core::ProcessIdentity,
    pgid: i32,
    cgroup_path: Option<&Path>,
    grace_ms: u64,
) {
    if let Some(reg) = watchdog {
        let guard = reg.kill_safety_guard().clone();
        let cg_mgr_opt = cgroup_path.map(Path::to_path_buf);
        let escaped = reg.escaped_descendants_for_task(task_key);
        let reg_clone = Arc::clone(reg);
        let _ = tokio::task::spawn_blocking(move || {
            crate::liveness::GraduatedTeardownEngine::terminate_tree_blocking(
                root,
                pgid,
                cg_mgr_opt.as_deref(),
                &escaped,
                grace_ms,
                &guard,
                reg_clone.cgroup_manager(),
            )
        })
        .await;
    } else {
        terminate_process_group(pgid, grace_ms).await;
    }
}

#[cfg(unix)]
pub(crate) async fn terminate_process_group(pgid: i32, grace_ms: u64) {
    if !is_safe_child_pgid(pgid) {
        return;
    }
    if crate::liveness::KillSafetyGuard::for_current_process(None)
        .verify_pgid_safe(pgid)
        .is_err()
    {
        return;
    }
    let target = -pgid;
    // SAFETY: `target` is strictly negative (`-pgid` where `is_safe_child_pgid(pgid)` holds),
    // signaling only a dedicated child process group created via `Command::process_group(0)`.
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

    // Briefly wait for the kernel to finish tearing down the SIGKILL'd process group so callers
    // (such as `DaemonState::shutdown()`) observe 0 remaining processes in `-pgid`.
    let kill_settle_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    loop {
        let alive = unsafe { libc::kill(target, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !alive || tokio::time::Instant::now() >= kill_settle_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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
        let teardown_lock = Arc::new(AsyncMutex::new(()));
        let teardown_done = Arc::new(AtomicBool::new(false));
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
                    teardown_lock: Arc::clone(&teardown_lock),
                    teardown_done: Arc::clone(&teardown_done),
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
        let spill_nonce = self.rng.next_id("spill");
        let spill_id = format!(
            "{}-{}-{}",
            req.session_id.as_str(),
            req.call_id,
            spill_nonce
        );
        let spill_log_path = self.log_path_for(&spill_id);

        let spawned = match self
            .spawn_bash_child(&req, effective_mode, direnv_delta.as_ref())
            .await
        {
            Ok(s) => s,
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
        let SpawnedBashChild {
            mut child,
            root,
            pgid,
            task_key,
            proc_tag,
            cgroup_path,
            #[cfg(unix)]
            exit_watch_fd,
            spilled_script,
        } = spawned;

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

        self.register_active_pgid(pgid);

        if cancelled_during_spawn {
            drop(child.stdin.take());
            drop(child.stdout.take());
            drop(child.stderr.take());
            let _td = teardown_lock.lock().await;
            if !teardown_done.swap(true, Ordering::SeqCst) {
                terminate_supervised_tree(
                    self.watchdog.as_ref(),
                    &task_key,
                    root,
                    pgid,
                    cgroup_path.as_deref(),
                    self.kill_grace_ms,
                )
                .await;
            }
            let _ = tokio::time::timeout(Duration::from_millis(1_000), child.wait()).await;
            if let Some(ref reg) = self.watchdog {
                reg.unregister_task(&task_key, &req.session_id, cgroup_path.as_deref());
            }
            self.unregister_active_pgid(pgid);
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
        #[cfg(unix)]
        let daemon_stdin_pipe = stdin.as_ref().and_then(|s| {
            use std::os::fd::AsRawFd;
            crate::liveness::query_daemon_stdin_pipe_endpoint(s.as_raw_fd())
        });
        #[cfg(not(unix))]
        let daemon_stdin_pipe = None;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let wait_ms = req.wait_ms.unwrap_or(self.default_wait_ms);
        if let Some(ref reg) = self.watchdog {
            reg.register_task(crate::liveness::SupervisedTaskRegistration {
                task_key: task_key.clone(),
                session_id: req.session_id.clone(),
                task_id: None,
                root,
                root_pgid: pgid,
                cwd: req.cwd.clone(),
                proc_tag,
                cgroup_path: cgroup_path.clone(),
                foreground_non_interactive: true,
                foreground_wait_ms: Some(wait_ms),
                daemon_stdin_pipe,
                started_at_ms,
                max_wall_ms: None,
            });
        }

        let capture = Arc::new(AsyncMutex::new(
            OutputCapture::new(self.tail_max_bytes, Some(spill_log_path), None)
                .with_watchdog_sync(self.watchdog.clone(), task_key.clone()),
        ));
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

        let sleep_fut = tokio::time::sleep(Duration::from_millis(wait_ms));
        tokio::pin!(sleep_fut);

        // Pin and enable a fresh cancellation waiter BEFORE re-checking `cancelled` so no wakeup
        // from `cancel_foreground` can ever be lost before `tokio::select!`.
        let wait_cancel = cancel_notify.notified();
        tokio::pin!(wait_cancel);
        wait_cancel.as_mut().enable();

        enum Outcome {
            Exited(std::io::Result<std::process::ExitStatus>),
            #[cfg(unix)]
            ExitedUnreaped,
            Cancelled,
            Backgrounded,
        }

        #[cfg(unix)]
        let mut exit_async_fd = exit_watch_fd.and_then(|fd| {
            // SAFETY: `fd` is a uniquely owned non-blocking `OwnedFd` (Linux `pidfd` or
            // macOS `kqueue`) that remains open until explicitly dropped or promoted.
            unsafe { tokio::io::unix::AsyncFd::register(fd) }.ok()
        });

        let outcome = if cancelled.load(Ordering::SeqCst) {
            Outcome::Cancelled
        } else {
            #[cfg(unix)]
            if let Some(ref async_fd) = exit_async_fd {
                tokio::select! {
                    biased;
                    () = &mut wait_cancel => Outcome::Cancelled,
                    _ = async_fd.readable() => Outcome::ExitedUnreaped,
                    () = &mut sleep_fut => Outcome::Backgrounded,
                }
            } else {
                tokio::select! {
                    biased;
                    () = &mut wait_cancel => Outcome::Cancelled,
                    status = child.wait() => Outcome::Exited(status),
                    () = &mut sleep_fut => Outcome::Backgrounded,
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    biased;
                    () = &mut wait_cancel => Outcome::Cancelled,
                    status = child.wait() => Outcome::Exited(status),
                    () = &mut sleep_fut => Outcome::Backgrounded,
                }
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

        // Synchronize against `teardown_lock` BEFORE reaping any exited child so an in-flight
        // `evict_task_for_drain` finishes `terminate_tree_blocking` while `root_pid` stays pinned
        // (`INV-PGID-PIN`, `MF-2`).
        let outcome = match outcome {
            Outcome::Backgrounded if cancelled.load(Ordering::SeqCst) => Outcome::Cancelled,
            #[cfg(unix)]
            Outcome::ExitedUnreaped => {
                let _td = teardown_lock.lock().await;
                if cancelled.load(Ordering::SeqCst) {
                    Outcome::Cancelled
                } else {
                    drop(exit_async_fd.take());
                    Outcome::Exited(child.wait().await)
                }
            }
            other => other,
        };

        match outcome {
            #[cfg(unix)]
            Outcome::ExitedUnreaped => unreachable!("ExitedUnreaped resolved before match"),
            Outcome::Exited(status_res) => {
                #[cfg(unix)]
                drop(exit_async_fd.take());
                self.unregister_active_pgid(pgid);
                if let Some(ref reg) = self.watchdog {
                    reg.unregister_task(&task_key, &req.session_id, cgroup_path.as_deref());
                }
                let _ = exited_tx.send(true);
                drop(stdin);
                let drain_timeout_ms = self.pipe_drain_timeout_ms;
                let drain_timed_out = drain_stream_readers(
                    stdout_task,
                    stderr_task,
                    Duration::from_millis(drain_timeout_ms),
                )
                .await;
                if drain_timed_out {
                    let note = format_pipe_drain_timeout_note(drain_timeout_ms);
                    append_diagnostic_note(&capture, Some(&live_tx), &note).await;
                }

                let was_cancelled = cancelled.load(Ordering::SeqCst);
                let status = status_res
                    .map_err(|err| CoreError::Process(format!("wait bash child: {err}")))?;
                let (exit_code, signal) = exit_code_and_signal(&status);
                let footer = if !was_cancelled && let Some(sig) = signal {
                    let note = format_signal_termination_note(sig, exit_code);
                    // Forward to live stream subscribers (e.g. AgentLoop BoundedStreamAccumulator)
                    // without double-appending into `capture`, since `tail_and_spill_with_suffix`
                    // guarantees the footer stays intact at the end even when output was truncated.
                    let tx_opt = {
                        live_tx
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .clone()
                    };
                    if let Some(tx) = tx_opt {
                        let needs_nl = {
                            let cap = capture.lock().await;
                            cap.total_bytes > 0 && !cap.tail_buf.ends_with('\n')
                        };
                        let chunk = if needs_nl {
                            format!("\n{note}")
                        } else {
                            note.clone()
                        };
                        let _ = tx.unbounded_send(BashOutputEvent {
                            channel: StreamChannel::Stderr,
                            chunk,
                        });
                    }
                    Some(note)
                } else {
                    None
                };

                // Drop live_tx AFTER any diagnostic notes so AgentLoop's drain_fut receives them
                // and finishes cleanly.
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();

                let (tail_output, truncated, spilled_log_path) = {
                    let cap = capture.lock().await;
                    cap.tail_and_spill_with_suffix(footer.as_deref())
                };

                drop(spilled_script);

                Ok(BashRunResult {
                    exit_code: if was_cancelled { None } else { Some(exit_code) },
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
                // INV-PGID-PIN (`F1-H1`, `MF-2`): Hold `teardown_lock` so `-pgid` + escaped
                // descendants are signaled strictly BEFORE reaping `child`.
                let _td = teardown_lock.lock().await;
                if !teardown_done.swap(true, Ordering::SeqCst) {
                    terminate_supervised_tree(
                        self.watchdog.as_ref(),
                        &task_key,
                        root,
                        pgid,
                        cgroup_path.as_deref(),
                        self.kill_grace_ms,
                    )
                    .await;
                }
                #[cfg(unix)]
                drop(exit_async_fd.take());
                let _ = tokio::time::timeout(Duration::from_millis(1_000), child.wait()).await;
                if let Some(ref reg) = self.watchdog {
                    reg.unregister_task(&task_key, &req.session_id, cgroup_path.as_deref());
                }
                self.unregister_active_pgid(pgid);
                let _ = exited_tx.send(true);
                let cancel_drain_ms = self.pipe_drain_timeout_ms.min(1_000);
                let drain_timed_out = drain_stream_readers(
                    stdout_task,
                    stderr_task,
                    Duration::from_millis(cancel_drain_ms),
                )
                .await;
                if drain_timed_out {
                    let note = format_pipe_drain_timeout_note(cancel_drain_ms);
                    append_diagnostic_note(&capture, Some(&live_tx), &note).await;
                }
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();

                let (tail_output, truncated, spilled_log_path) = {
                    let cap = capture.lock().await;
                    cap.tail_and_spill()
                };

                drop(spilled_script);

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
                            cap.log_path.clone()
                        } else {
                            cap.spill_failed = true;
                            cap.truncated = true;
                            None
                        }
                    };
                    let (tail, trunc, _) = cap.tail_and_spill();
                    (active_path, tail, trunc)
                };

                if let Some(ref reg) = self.watchdog {
                    reg.promote_task_to_background(&task_key, task_id.clone());
                }
                #[cfg(unix)]
                let promoted_exit_fd = exit_async_fd.map(tokio::io::unix::AsyncFd::into_inner);
                let task_info = self.promote_to_background(
                    task_id,
                    &req,
                    started_at_ms,
                    active_log_path.clone(),
                    root,
                    pgid,
                    task_key,
                    cgroup_path,
                    #[cfg(unix)]
                    promoted_exit_fd,
                    teardown_lock,
                    teardown_done,
                    child,
                    spilled_script,
                    stdin,
                    capture,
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
            CoreError::InvalidState(format!(
                "stdin for task '{task_id}' is closed (pass stdin_open: true when spawning interactive tasks)"
            ))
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
        let _ = self.kill_task_with_outcome(task_id, false).await?;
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
                (Arc::clone(&h.cancel_notify), h.exited_rx.clone())
            })
        };

        let Some((notify, mut exited_rx)) = active else {
            return Ok(false);
        };

        // F1-H1: Delegate process-group termination exclusively to `run_bash`, which owns `child`
        // and runs `terminate_process_group(pgid)` strictly BEFORE reaping `child.wait()`.
        notify.notify_waiters();
        let _ = tokio::time::timeout(
            Duration::from_millis(self.kill_grace_ms.saturating_add(2_000)),
            exited_rx.wait_for(|done| *done),
        )
        .await;
        Ok(true)
    }

    async fn list_tasks(&self, session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        OsProcessRunner::list_tasks(self, session_id)
    }

    fn has_running_tasks_sync(&self, session_id: Option<&SessionId>) -> bool {
        OsProcessRunner::list_tasks(self, session_id)
            .iter()
            .any(|t| t.state == TaskState::Running)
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
                    stdin_open: None,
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
                    stdin_open: None,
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
                stdin_open: None,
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
                    stdin_open: None,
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
                    stdin_open: None,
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

    #[cfg(unix)]
    fn make_test_runner(log_dir: &Path) -> OsProcessRunner {
        OsProcessRunner::new(log_dir, Arc::new(SystemClock), Arc::new(SystemRng))
            .with_direnv_mode(DirenvMode::Off)
            .with_kill_grace_ms(100)
    }

    fn make_test_req(command: impl Into<String>, cwd: &Path) -> BashRunRequest {
        BashRunRequest {
            session_id: SessionId::from("sess-os-seams-test"),
            call_id: "call-1".to_owned(),
            command: command.into(),
            cwd: cwd.to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: Some(10_000),
            background: false,
            direnv_mode: Some(DirenvMode::Off),
            stdin_open: None,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigkill_foreground_and_background_report_exit_137_and_signal_note() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = make_test_runner(&dir.path().join("logs"));

        // 1. Foreground `kill -9 $$` -> exit_code Some(137), cancelled = false, clear signal note.
        let res = runner
            .run_bash(make_test_req("kill -9 $$", dir.path()), None)
            .await
            .expect("run_bash returns result on SIGKILL");
        assert!(!res.cancelled);
        assert_eq!(res.exit_code, Some(137));
        assert!(
            res.tail_output.contains("signal 9 (SIGKILL)") && res.tail_output.contains("137"),
            "expected clear signal diagnostic in output, got: {:?}",
            res.tail_output
        );
        // Verify fail-closed AgentLoop `is_error` invariant: `res.cancelled || res.exit_code != Some(0)`.
        assert!(res.cancelled || res.exit_code != Some(0));

        // 2. Background `kill -9 $$` -> TaskState::Exited { exit_code: 137 }.
        let mut exit_rx = runner.on_task_exit();
        let mut bg_req = make_test_req("kill -9 $$", dir.path());
        bg_req.background = true;
        let task = runner.spawn_background(bg_req).await.expect("spawn bg");
        let completed = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("bg task exit timely")
            .expect("task info");
        runner.ack_task_exit_handled();
        assert_eq!(completed.id, task.id);
        assert_eq!(completed.state, TaskState::Exited { exit_code: 137 });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn oversized_200kib_bash_script_spills_with_0600_executes_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let runner = make_test_runner(&log_dir);

        // Construct a >200 KiB script that records its own script path ($0) and prints sentinel.
        let path_capture = dir.path().join("script_path.txt");
        let mode_capture = dir.path().join("script_mode.txt");
        let mut big_cmd = format!(
            "printf '%s' \"$0\" > '{}'\nls -ld \"$0\" > '{}'\n",
            path_capture.display(),
            mode_capture.display()
        );
        let comment_line = "# ".to_owned() + &"a".repeat(98) + "\n";
        while big_cmd.len() < 205 * 1024 {
            big_cmd.push_str(&comment_line);
        }
        big_cmd.push_str("echo BIG_SCRIPT_OK\n");
        assert!(big_cmd.len() > 200 * 1024);

        let res = runner
            .run_bash(make_test_req(big_cmd.clone(), dir.path()), None)
            .await
            .expect("200 KiB script executes without E2BIG");
        assert_eq!(res.exit_code, Some(0));
        assert!(
            res.tail_output.contains("BIG_SCRIPT_OK"),
            "output={:?}",
            res.tail_output
        );

        let captured_script_path =
            std::fs::read_to_string(&path_capture).expect("read captured script path");
        assert!(
            captured_script_path.ends_with(".sh"),
            "expected spilled .sh script path, got {captured_script_path}"
        );
        let ls_out = std::fs::read_to_string(&mode_capture).expect("read ls output");
        assert!(
            ls_out.starts_with("-rw-------"),
            "expected private 0600 script permissions, got: {ls_out}"
        );

        // Temporary script file must be cleaned up after completion.
        assert!(
            !Path::new(&captured_script_path).exists(),
            "spilled script must be removed after completion: {captured_script_path}"
        );
        let remaining_scripts: Vec<_> = std::fs::read_dir(&log_dir)
            .expect("read log_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sh"))
            .collect();
        assert!(
            remaining_scripts.is_empty(),
            "expected zero leftover .sh scripts, found {remaining_scripts:?}"
        );

        // Also verify `write_spilled_script` directly creates mode 0600 and cleans up on Drop.
        {
            let guard = runner
                .write_spilled_script("echo check")
                .await
                .expect("write spilled script");
            let meta = std::fs::metadata(&guard.path).expect("stat spilled script");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            let p = guard.path.clone();
            drop(guard);
            assert!(!p.exists());
        }

        // Spawn error (nonexistent cwd) must also clean up spilled script immediately.
        let mut bad_cwd_req = make_test_req(big_cmd, &dir.path().join("does-not-exist-cwd"));
        bad_cwd_req.session_id = SessionId::from("sess-bad-cwd");
        let spawn_err = runner.run_bash(bad_cwd_req, None).await;
        assert!(spawn_err.is_err());
        let remaining_after_err: Vec<_> = std::fs::read_dir(&log_dir)
            .expect("read log_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sh"))
            .collect();
        assert!(
            remaining_after_err.is_empty(),
            "spilled script must be removed on spawn error, found {remaining_after_err:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn leaked_pipe_holder_grandchild_does_not_hang_and_aborts_readers() {
        // 1. Direct unit check that `drain_stream_readers` explicitly aborts hung reader tasks
        //    (verifying the Drop guard inside the hung task fires immediately on timeout).
        let dropped = Arc::new(AtomicBool::new(false));
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let flag_clone = Arc::clone(&dropped);
        let hung_reader = tokio::spawn(async move {
            let _guard = DropFlag(flag_clone);
            std::future::pending::<()>().await;
        });
        let fast_reader = tokio::spawn(async {});
        let timed_out =
            drain_stream_readers(hung_reader, fast_reader, Duration::from_millis(50)).await;
        assert!(timed_out, "expected drain_stream_readers to report timeout");
        assert!(
            dropped.load(Ordering::SeqCst),
            "hung reader task must be explicitly aborted and dropped on timeout"
        );

        // 2. End-to-end `OsProcessRunner::run_bash` with detached `(sleep 30 &)` inheriting pipes.
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("sleeper.pid");
        let runner = make_test_runner(&dir.path().join("logs")).with_pipe_drain_timeout_ms(200);

        let cmd = format!(
            "echo PARENT_DONE; sleep 30 & echo $! > '{}'; exit 0",
            pid_file.display()
        );
        let started = tokio::time::Instant::now();
        let res = runner
            .run_bash(make_test_req(cmd, dir.path()), None)
            .await
            .expect("run_bash must not hang on leaked pipe holder");
        let elapsed = started.elapsed();

        // Clean up the detached sleeper immediately so the test leaves zero background processes.
        if let Ok(raw_pid) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw_pid.trim().parse::<i32>()
            && pid > 0
        {
            // SAFETY: killing the child `sleep 30` PID spawned by this test.
            let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
        }

        assert!(
            elapsed < Duration::from_secs(5),
            "run_bash hung for {elapsed:?} despite 200ms pipe drain timeout"
        );
        assert_eq!(res.exit_code, Some(0));
        assert!(res.tail_output.contains("PARENT_DONE"));
        assert!(
            res.tail_output.contains("pipe drain timed out")
                && res.tail_output.contains("readers were aborted"),
            "expected pipe-drain timeout diagnostic, got: {:?}",
            res.tail_output
        );
    }

    #[tokio::test]
    async fn non_interactive_env_defaults_injected_and_explicit_overrides_respected() {
        // 1. Pure precedence check on `missing_non_interactive_env_defaults`.
        let all_missing = missing_non_interactive_env_defaults(|_| false);
        assert_eq!(all_missing, NON_INTERACTIVE_BASH_ENV_DEFAULTS.to_vec());

        let some_set = missing_non_interactive_env_defaults(|k| k == "EDITOR" || k == "CI");
        assert!(!some_set.iter().any(|(k, _)| *k == "EDITOR" || *k == "CI"));
        assert_eq!(some_set.len(), NON_INTERACTIVE_BASH_ENV_DEFAULTS.len() - 2);

        // 2. Real subprocess test: unset defaults are injected, inherited values are preserved.
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = make_test_runner(&dir.path().join("logs"));
        let print_cmd = "for k in GIT_TERMINAL_PROMPT GIT_PAGER PAGER EDITOR VISUAL DEBIAN_FRONTEND CI SCCACHE_NO_DAEMON GRADLE_OPTS; do printf '%s=%s\\n' \"$k\" \"${!k}\"; done";

        let res_default = runner
            .run_bash(make_test_req(print_cmd, dir.path()), None)
            .await
            .expect("default env run");
        assert_eq!(res_default.exit_code, Some(0));
        for (key, default_val) in NON_INTERACTIVE_BASH_ENV_DEFAULTS {
            let expected = std::env::var(key).unwrap_or_else(|_| default_val.to_owned());
            let expected_line = format!("{key}={expected}");
            assert!(
                res_default.tail_output.lines().any(|l| l == expected_line),
                "expected '{expected_line}' in default output:\n{}",
                res_default.tail_output
            );
        }

        // 3. Explicit overrides in `req.env` MUST win over both defaults and inherited env.
        let mut req_override = make_test_req(print_cmd, dir.path());
        let overrides = [
            ("GIT_TERMINAL_PROMPT", "1"),
            ("GIT_PAGER", "less -R"),
            ("PAGER", "more"),
            ("EDITOR", "custom-editor"),
            ("VISUAL", "custom-visual"),
            ("DEBIAN_FRONTEND", "readline"),
            ("CI", "0"),
        ];
        for (k, v) in overrides {
            req_override.env.insert(k.to_owned(), v.to_owned());
        }
        let res_override = runner
            .run_bash(req_override, None)
            .await
            .expect("override env run");
        assert_eq!(res_override.exit_code, Some(0));
        for (key, val) in overrides {
            let expected_line = format!("{key}={val}");
            assert!(
                res_override.tail_output.lines().any(|l| l == expected_line),
                "expected explicit override '{expected_line}' in output:\n{}",
                res_override.tail_output
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn f1_h1_kill_signals_pgid_before_reap_and_natural_exit_never_signals_post_reap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(make_test_runner(&dir.path().join("logs")));

        // 1. Background kill_task: child in process group must be killed while root is pinned
        //    unreaped (zero post-reap PGID recycle hazard), state becomes Killed, no wake-up.
        let child_pid_file = dir.path().join("bg_child.pid");
        let mut bg_req = make_test_req(
            format!("sleep 30 & echo $! > '{}'; wait", child_pid_file.display()),
            dir.path(),
        );
        bg_req.background = true;
        let task = runner.spawn_background(bg_req).await.expect("spawn bg");

        // Wait for grandchild PID to be recorded.
        let mut child_pid = None;
        for _ in 0..100 {
            if let Ok(raw) = std::fs::read_to_string(&child_pid_file)
                && let Ok(pid) = raw.trim().parse::<i32>()
                && pid > 0
            {
                child_pid = Some(pid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let child_pid = child_pid.expect("grandchild pid recorded");

        runner.kill_task(&task.id).await.expect("kill_task");
        let info = runner.task_status(&task.id).await.expect("task_status");
        assert_eq!(info.state, TaskState::Killed);

        // Grandchild in the same PGID must be dead.
        let mut child_dead = false;
        for _ in 0..50 {
            // SAFETY: probe liveness with signal 0.
            let alive = unsafe { libc::kill(child_pid, 0) } == 0;
            if !alive {
                child_dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            child_dead,
            "grandchild pid {child_pid} must be killed before root reap"
        );

        // 2. Natural exit followed by `kill_task`: must preserve Exited(0) and not re-signal PGID.
        let mut exit_rx = runner.on_task_exit();
        let mut fast_req = make_test_req("exit 0", dir.path());
        fast_req.background = true;
        let fast_task = runner.spawn_background(fast_req).await.expect("spawn fast");
        let exited = tokio::time::timeout(Duration::from_secs(5), exit_rx.recv())
            .await
            .expect("fast exit")
            .expect("info");
        runner.ack_task_exit_handled();
        assert_eq!(exited.id, fast_task.id);
        assert_eq!(exited.state, TaskState::Exited { exit_code: 0 });
        runner
            .kill_task(&fast_task.id)
            .await
            .expect("post-exit kill_task is a safe no-op");
        assert_eq!(
            runner.task_status(&fast_task.id).await.unwrap().state,
            TaskState::Exited { exit_code: 0 }
        );

        // 3. Foreground cancel_foreground: signals PGID strictly before reaping child.
        let fg_child_pid_file = dir.path().join("fg_child.pid");
        let fg_req = make_test_req(
            format!(
                "sleep 30 & echo $! > '{}'; wait",
                fg_child_pid_file.display()
            ),
            dir.path(),
        );
        let session_id = fg_req.session_id.clone();
        let runner_clone = Arc::clone(&runner);
        let fg_handle = tokio::spawn(async move { runner_clone.run_bash(fg_req, None).await });

        let mut fg_child_pid = None;
        for _ in 0..100 {
            if let Ok(raw) = std::fs::read_to_string(&fg_child_pid_file)
                && let Ok(pid) = raw.trim().parse::<i32>()
                && pid > 0
            {
                fg_child_pid = Some(pid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let fg_child_pid = fg_child_pid.expect("fg grandchild pid recorded");

        assert!(
            runner
                .cancel_foreground(&session_id)
                .await
                .expect("cancel_foreground")
        );
        let fg_res = fg_handle.await.expect("fg join").expect("fg result");
        assert!(fg_res.cancelled);

        let mut fg_child_dead = false;
        for _ in 0..50 {
            // SAFETY: probe liveness with signal 0.
            let alive = unsafe { libc::kill(fg_child_pid, 0) } == 0;
            if !alive {
                fg_child_dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            fg_child_dead,
            "foreground grandchild pid {fg_child_pid} must be killed before root reap"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_task_does_not_deadlock_with_blocked_send_input() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(make_test_runner(&dir.path().join("logs")));

        // Spawn a background process that never reads stdin so a multi-MiB `send_input`
        // fills the OS pipe buffer and blocks inside `stdin.write_all` while holding `stdin_slot`.
        let pid_file = dir.path().join("unread_stdin.pid");
        let mut bg_req = make_test_req(
            format!("echo $$ > '{}'; exec sleep 30", pid_file.display()),
            dir.path(),
        );
        bg_req.background = true;
        let task = runner.spawn_background(bg_req).await.expect("spawn bg");

        let mut pid = None;
        for _ in 0..100 {
            if let Ok(raw) = std::fs::read_to_string(&pid_file)
                && let Ok(parsed) = raw.trim().parse::<i32>()
                && parsed > 0
            {
                pid = Some(parsed);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let pid = pid.expect("background pid recorded");

        // 4 MiB exceeds OS pipe buffer capacity, guaranteeing `send_input` blocks holding `stdin_slot`.
        let runner_for_input = Arc::clone(&runner);
        let task_id_for_input = task.id.clone();
        let send_handle = tokio::spawn(async move {
            let payload = "x".repeat(4 * 1024 * 1024);
            runner_for_input
                .send_input(&task_id_for_input, &payload)
                .await
        });

        // Give `send_input` time to acquire `stdin_slot`, fill the kernel pipe buffer, and block.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !send_handle.is_finished(),
            "send_input should be blocked on full unread stdin pipe"
        );

        // `kill_task` MUST NOT deadlock waiting for `stdin_slot` before signaling `-pgid`.
        tokio::time::timeout(Duration::from_secs(5), runner.kill_task(&task.id))
            .await
            .expect("kill_task must complete promptly without deadlocking on stdin_slot")
            .expect("kill_task ok");

        // Killing the child closes the read end of stdin, unwinding `send_input` with an error (EPIPE).
        let send_res = tokio::time::timeout(Duration::from_secs(5), send_handle)
            .await
            .expect("send_input must unwind promptly once child is killed")
            .expect("send_input task join");
        assert!(
            send_res.is_err(),
            "blocked send_input must fail with pipe error after kill_task, got {send_res:?}"
        );

        assert_eq!(
            runner.task_status(&task.id).await.unwrap().state,
            TaskState::Killed
        );

        let mut dead = false;
        for _ in 0..50 {
            // SAFETY: probe liveness with signal 0.
            if unsafe { libc::kill(pid, 0) } != 0 {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(dead, "background pid {pid} must be terminated");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_task_with_outcome_drop_mid_await_does_not_leak_pending_exit_deliveries() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Use a 500ms SIGTERM->SIGKILL grace window with a SIGTERM-ignoring child so
        // `kill_task_with_outcome(..., true)` reliably suspends at `exited_rx.wait_for(...).await`.
        let runner = Arc::new(
            OsProcessRunner::new(
                dir.path().join("logs"),
                Arc::new(SystemClock),
                Arc::new(SystemRng),
            )
            .with_direnv_mode(DirenvMode::Off)
            .with_kill_grace_ms(500),
        );

        let ready_file = dir.path().join("term_trap_ready");
        let mut bg_req = make_test_req(
            format!(
                "trap '' TERM; echo ready > '{}'; while :; do sleep 1; done",
                ready_file.display()
            ),
            dir.path(),
        );
        bg_req.background = true;
        let task = runner.spawn_background(bg_req).await.expect("spawn bg");

        for _ in 0..100 {
            if ready_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready_file.exists(), "child must install SIGTERM trap first");
        assert_eq!(runner.pending_exit_deliveries(), 0);

        // Start `kill_task_with_outcome(..., true)` and drop its future mid-await via a short timeout.
        let aborted = tokio::time::timeout(
            Duration::from_millis(50),
            runner.kill_task_with_outcome(&task.id, true),
        )
        .await;
        assert!(
            aborted.is_err(),
            "future should have timed out and been dropped mid-await while SIGTERM grace is active"
        );

        // RAII `PendingTaskExitGuard` MUST have released `pending_exit_deliveries` immediately on drop!
        assert_eq!(
            runner.pending_exit_deliveries(),
            0,
            "dropping kill_task_with_outcome mid-await must not leak pending_exit_deliveries"
        );

        // Wait for the background reaper's SIGKILL escalation to finish tearing down the child.
        let (final_info, second_claimed, second_guard) = runner
            .kill_task_with_outcome(&task.id, true)
            .await
            .expect("wait for teardown");
        assert!(!second_claimed);
        assert!(second_guard.is_none());
        assert_eq!(final_info.state, TaskState::Killed);
        assert_eq!(runner.running_or_pending_tasks_count(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminate_process_group_refuses_self_pid_self_pgrp_and_preserves_detached_setsid_helper()
     {
        let self_pid = i32::try_from(std::process::id()).expect("pid fits i32");
        // SAFETY: `getpgrp()` is always safe to call.
        let self_pgrp = unsafe { libc::getpgrp() };

        assert!(!is_safe_child_pgid(0));
        assert!(!is_safe_child_pgid(-1));
        assert!(!is_safe_child_pgid(-self_pid));
        assert!(!is_safe_child_pgid(self_pid));
        assert!(!is_safe_child_pgid(self_pgrp));

        // Calling terminate_process_group with invalid/self PGIDs MUST be a safe no-op!
        terminate_process_group(0, 10).await;
        terminate_process_group(-1, 10).await;
        terminate_process_group(self_pid, 10).await;
        terminate_process_group(self_pgrp, 10).await;

        let dir = tempfile::tempdir().expect("tempdir");
        let runner = OsProcessRunner::new(
            dir.path().join("logs"),
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        )
        .with_kill_grace_ms(50);

        // Even if someone attempted to register self_pid/self_pgrp, register_active_pgid refuses it.
        runner.register_active_pgid(0);
        runner.register_active_pgid(-1);
        runner.register_active_pgid(self_pid);
        runner.register_active_pgid(self_pgrp);
        assert_eq!(runner.terminate_all_process_groups(50).await, 0);

        // Spawn a detached external helper in its own session (`setsid`) simulating an external
        // upgrade helper (`epsilon daemon upgrade --detached`). It MUST survive
        // `terminate_all_process_groups`, while a tracked background bash task MUST be killed.
        use std::os::unix::process::CommandExt;
        let mut detached_cmd = std::process::Command::new("sleep");
        detached_cmd
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `setsid()` is async-signal-safe and isolates the helper in its own session/PGID.
        unsafe {
            detached_cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut detached_child = detached_cmd.spawn().expect("spawn detached helper");
        let detached_pid = i32::try_from(detached_child.id()).expect("detached pid fits i32");

        let bg_pid_file = dir.path().join("bg.pid");
        let bg_task = runner
            .spawn_background(BashRunRequest {
                session_id: SessionId::from("sess-f1-c3"),
                call_id: "call-bg".to_owned(),
                command: format!("echo $$ > '{}' && exec sleep 60", bg_pid_file.display()),
                cwd: dir.path().to_string_lossy().into_owned(),
                env: BTreeMap::new(),
                wait_ms: None,
                background: true,
                direnv_mode: Some(DirenvMode::Off),
                stdin_open: None,
            })
            .await
            .expect("spawn bg task");

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let bg_pid: i32 = loop {
            if let Ok(raw) = std::fs::read_to_string(&bg_pid_file)
                && let Ok(pid) = raw.trim().parse::<i32>()
            {
                break pid;
            }
            assert!(
                tokio::time::Instant::now() < wait_deadline,
                "bg task did not write pid file"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        let terminated = runner.terminate_all_process_groups(50).await;
        assert_eq!(terminated, 1);
        assert_eq!(
            runner.task_status(&bg_task.id).await.unwrap().state,
            TaskState::Killed
        );

        // Tracked background process group MUST be dead.
        let bg_alive = unsafe { libc::kill(bg_pid, 0) } == 0;
        assert!(
            !bg_alive,
            "tracked background process {bg_pid} must be terminated"
        );

        // Detached external setsid helper MUST still be alive!
        let detached_alive = unsafe { libc::kill(detached_pid, 0) } == 0;
        assert!(
            detached_alive,
            "detached setsid upgrade helper {detached_pid} must NOT be killed by OsProcessRunner"
        );

        // Clean up our test's detached helper cleanly so zero test processes leak.
        let _ = detached_child.kill();
        let _ = detached_child.wait();
    }

    #[test]
    fn out01_utf8_stream_decoder_handles_multibyte_splits_invalid_interior_and_eof_truncation() {
        // 1. 2-byte, 3-byte, and 4-byte UTF-8 sequences split at every possible chunk offset.
        for sample in ["café", "100€!", "hi 😀 bye"] {
            let bytes = sample.as_bytes();
            for split in 1..bytes.len() {
                let mut dec = Utf8StreamDecoder::new();
                let mut out = String::new();
                out.push_str(&dec.push(&bytes[..split]));
                out.push_str(&dec.push(&bytes[split..]));
                out.push_str(&dec.finish());
                assert_eq!(out, sample, "split={split} sample={sample:?}");
            }
            // Byte-by-byte streaming.
            let mut dec = Utf8StreamDecoder::new();
            let mut out = String::new();
            for b in bytes {
                out.push_str(&dec.push(&[*b]));
            }
            out.push_str(&dec.finish());
            assert_eq!(out, sample, "byte-by-byte sample={sample:?}");
        }

        // 2. Truly invalid interior UTF-8 bytes emit U+FFFD without dropping valid neighbors.
        let mut dec = Utf8StreamDecoder::new();
        let mut out = String::new();
        out.push_str(&dec.push(&[b'A', 0xFF, b'B', 0xE2, 0x28, 0xA1, b'C']));
        out.push_str(&dec.finish());
        assert_eq!(out, "A\u{FFFD}B\u{FFFD}(\u{FFFD}C");

        // 3. Truncated multi-byte sequence at EOF is flushed lossily on finish().
        let mut dec = Utf8StreamDecoder::new();
        assert_eq!(dec.push(&[b'x', 0xE2, 0x82]), "x");
        assert_eq!(dec.finish(), "\u{FFFD}");
    }

    #[tokio::test]
    async fn out01_run_bash_preserves_multibyte_utf8_across_4096_byte_read_boundary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let runner = OsProcessRunner::new(&log_dir, Arc::new(SystemClock), Arc::new(SystemRng))
            .with_direnv_mode(DirenvMode::Off)
            .with_tail_max_bytes(128);

        let (live_tx, mut live_rx) = futures::channel::mpsc::unbounded();
        let res = runner
            .run_bash(
                BashRunRequest {
                    session_id: SessionId::from("sess-out01"),
                    call_id: "call-utf8-boundary".to_owned(),
                    command: "printf '%4095s€' ''".to_owned(),
                    cwd: dir.path().to_string_lossy().into_owned(),
                    env: BTreeMap::new(),
                    wait_ms: Some(15_000),
                    background: false,
                    direnv_mode: Some(DirenvMode::Off),
                    stdin_open: None,
                },
                Some(live_tx),
            )
            .await
            .expect("run_bash");

        assert_eq!(res.exit_code, Some(0));
        assert!(res.truncated);
        let spill_path = res
            .spilled_log_path
            .as_deref()
            .expect("output > 128 bytes must spill");

        let mut live_combined = String::new();
        while let Ok(ev) = live_rx.try_recv() {
            live_combined.push_str(&ev.chunk);
        }
        assert!(
            !live_combined.contains('\u{FFFD}'),
            "live output must not corrupt UTF-8 across 4096-byte boundary"
        );
        assert!(live_combined.ends_with('€'));
        assert_eq!(live_combined.len(), 4098);

        let spill_bytes = std::fs::read(spill_path).expect("read spill log");
        assert_eq!(
            spill_bytes.len(),
            4098,
            "spill file must be 4095 spaces + 3-byte euro sign = 4098 bytes"
        );
        let spill_text = String::from_utf8(spill_bytes).expect("spill log must be valid UTF-8");
        assert!(!spill_text.contains('\u{FFFD}'));
        assert!(spill_text.ends_with('€'));
    }

    struct CollidingRng;

    impl RngSource for CollidingRng {
        fn next_u64(&self) -> u64 {
            42
        }

        fn next_id(&self, prefix: &str) -> String {
            format!("{prefix}-fixed")
        }
    }

    #[tokio::test]
    async fn out02_reused_call_id_spill_logs_never_overwrite_earlier_output() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");

        // Part A: Normal SystemRng with identical session_id and call_id = "__epsilon_synth_call_0".
        let runner = OsProcessRunner::new(&log_dir, Arc::new(SystemClock), Arc::new(SystemRng))
            .with_direnv_mode(DirenvMode::Off)
            .with_tail_max_bytes(64);

        let req_for = |marker: &str| BashRunRequest {
            session_id: SessionId::from("sess-out02"),
            call_id: "__epsilon_synth_call_0".to_owned(),
            command: format!("printf '{marker}_%0160d\\n' 1"),
            cwd: dir.path().to_string_lossy().into_owned(),
            env: BTreeMap::new(),
            wait_ms: Some(15_000),
            background: false,
            direnv_mode: Some(DirenvMode::Off),
            stdin_open: None,
        };

        let first = runner
            .run_bash(req_for("FIRST_EXEC"), None)
            .await
            .expect("first run");
        let second = runner
            .run_bash(req_for("SECOND_EXEC"), None)
            .await
            .expect("second run");

        let path1 = first.spilled_log_path.expect("first spill path");
        let path2 = second.spilled_log_path.expect("second spill path");
        assert_ne!(
            path1, path2,
            "reused call_id MUST get distinct spill log paths"
        );

        let content1 = std::fs::read_to_string(&path1).expect("read spill 1");
        let content2 = std::fs::read_to_string(&path2).expect("read spill 2");
        assert!(content1.contains("FIRST_EXEC_") && !content1.contains("SECOND_EXEC_"));
        assert!(content2.contains("SECOND_EXEC_") && !content2.contains("FIRST_EXEC_"));

        // Part B: Even under a colliding RNG that yields identical spill IDs across runs,
        // `create_unique_log_file` (`O_CREAT | O_EXCL`) MUST disambiguate instead of clobbering.
        let colliding_runner =
            OsProcessRunner::new(&log_dir, Arc::new(SystemClock), Arc::new(CollidingRng))
                .with_direnv_mode(DirenvMode::Off)
                .with_tail_max_bytes(64);

        let c1 = colliding_runner
            .run_bash(req_for("COLLIDE_ONE"), None)
            .await
            .expect("colliding run 1");
        let c2 = colliding_runner
            .run_bash(req_for("COLLIDE_TWO"), None)
            .await
            .expect("colliding run 2");

        let cp1 = c1.spilled_log_path.expect("colliding spill 1");
        let cp2 = c2.spilled_log_path.expect("colliding spill 2");
        assert_ne!(
            cp1, cp2,
            "O_EXCL disambiguation must yield unique spill paths"
        );
        assert!(
            std::fs::read_to_string(&cp1)
                .unwrap()
                .contains("COLLIDE_ONE_")
        );
        assert!(
            std::fs::read_to_string(&cp2)
                .unwrap()
                .contains("COLLIDE_TWO_")
        );
    }

    #[tokio::test]
    async fn output_capture_append_chunk_scales_linearly_on_multi_mib_lines() {
        // Case A: multi-MiB single line (no newlines) arriving in 4 KiB pipe-read chunks.
        async fn run_single_line(chunk: &str, total_bytes: usize) -> std::time::Duration {
            let mut cap = OutputCapture::new(32 * 1024, None, None);
            let chunks = total_bytes / chunk.len();
            let start = std::time::Instant::now();
            for _ in 0..chunks {
                cap.append_chunk(chunk).await;
            }
            let elapsed = start.elapsed();
            assert_eq!(cap.total_bytes, total_bytes);
            assert_eq!(cap.activity_tracker.raw_bytes_total, total_bytes as u64);
            assert_eq!(
                cap.activity_tracker.meaningful_bytes_total,
                total_bytes as u64
            );
            elapsed
        }

        let chunk_4k = "x".repeat(4096);
        let t_1m = run_single_line(&chunk_4k, 1024 * 1024).await;
        let t_2m = run_single_line(&chunk_4k, 2 * 1024 * 1024).await;
        eprintln!(
            "single-line 4KiB chunks: 1MiB={:?}, 2MiB={:?}, ratio={:.2}",
            t_1m,
            t_2m,
            t_2m.as_secs_f64() / t_1m.as_secs_f64().max(1e-9)
        );
        assert!(
            t_2m < std::time::Duration::from_secs(1),
            "2MiB single-line chunked ingest stalled (O(N^2)): 1MiB={t_1m:?}, 2MiB={t_2m:?}"
        );

        // Case B: single chunk containing tens of thousands of short newline-delimited lines.
        let many_lines = "012345678\n".repeat(40_000); // 400 KiB, 40,000 lines
        let mut cap_lines = OutputCapture::new(32 * 1024, None, None);
        let start = std::time::Instant::now();
        cap_lines.append_chunk(&many_lines).await;
        let t_lines = start.elapsed();
        eprintln!("40k lines single chunk (400KiB): {t_lines:?}");
        assert!(
            t_lines < std::time::Duration::from_secs(1),
            "40k-line chunk ingest stalled (O(M^2) drain): {t_lines:?}"
        );

        // Case C: multi-MiB single UTF-8 line with spill log preserves exact spill completeness,
        // UTF-8 boundaries, and strictly bounded head/tail buffers.
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir
            .path()
            .join("multi_mib_line.log")
            .to_string_lossy()
            .into_owned();
        let tail_max = 1024usize;
        let mut cap_spill = OutputCapture::new(tail_max, Some(log_path.clone()), None);
        let utf8_chunk = "HEAD_🔥".to_owned() + &"éa".repeat(1360) + "TAIL"; // 4091 bytes
        for _ in 0..512 {
            cap_spill.append_chunk(&utf8_chunk).await;
        }
        let expected_total = utf8_chunk.len() * 512;
        assert_eq!(cap_spill.total_bytes, expected_total);
        assert!(cap_spill.head_buf.len() <= tail_max / 4);
        assert!(cap_spill.tail_buf.len() <= tail_max.saturating_mul(2).max(4096));
        let (summary, truncated, spilled_path) = cap_spill.tail_and_spill();
        assert!(truncated);
        assert_eq!(spilled_path.as_deref(), Some(log_path.as_str()));
        assert!(summary.len() <= tail_max);
        assert!(summary.starts_with("HEAD_🔥"));
        assert!(summary.ends_with("TAIL"));
        let spilled_meta = std::fs::metadata(&log_path).expect("spilled log exists");
        assert_eq!(spilled_meta.len() as usize, expected_total);

        // Case D: single 2 MiB chunk triggering initial spill writes prior + chunk completely
        // without expanding `tail_buf` beyond `tail_max_bytes`.
        let giant_log_path = dir
            .path()
            .join("giant_chunk.log")
            .to_string_lossy()
            .into_owned();
        let mut cap_giant = OutputCapture::new(1024, Some(giant_log_path.clone()), None);
        cap_giant.append_chunk("PREFIX_BEFORE_GIANT\n").await;
        let giant_chunk = "z".repeat(2 * 1024 * 1024) + "END_OF_GIANT";
        cap_giant.append_chunk(&giant_chunk).await;
        assert_eq!(
            cap_giant.total_bytes,
            "PREFIX_BEFORE_GIANT\n".len() + giant_chunk.len()
        );
        assert!(
            cap_giant.tail_buf.len() <= 1024,
            "tail_buf must stay bounded on oversized initial spill chunk: {}",
            cap_giant.tail_buf.len()
        );
        let (giant_summary, giant_truncated, giant_spilled) = cap_giant.tail_and_spill();
        assert!(giant_truncated);
        assert_eq!(giant_spilled.as_deref(), Some(giant_log_path.as_str()));
        assert!(giant_summary.starts_with("PREFIX_BEFORE_GIANT"));
        assert!(giant_summary.ends_with("END_OF_GIANT"));
        let giant_meta = std::fs::metadata(&giant_log_path).expect("giant spilled log exists");
        assert_eq!(giant_meta.len() as usize, cap_giant.total_bytes);
    }
}
