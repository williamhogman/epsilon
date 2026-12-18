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

/// Shared output capture buffer + optional spilled log file for a running `bash` child.
struct OutputCapture {
    combined: String,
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
        Self {
            combined: String::new(),
            log_path,
            log_file,
            spilled,
            spill_failed: false,
            truncated: false,
            tail_max_bytes,
        }
    }

    async fn append_chunk(&mut self, chunk: &str) {
        self.combined.push_str(chunk);

        if let Some(file) = self.log_file.as_mut() {
            let write_ok =
                file.write_all(chunk.as_bytes()).await.is_ok() && file.flush().await.is_ok();
            if !write_ok {
                self.log_file = None;
                self.spilled = false;
                self.spill_failed = true;
                self.truncated = true;
            }
            self.keep_bounded_tail();
            return;
        }

        if self.combined.len() > self.tail_max_bytes {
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
        if !self.combined.is_empty()
            && (file.write_all(self.combined.as_bytes()).await.is_err()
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
        if self.combined.len() > retain {
            let (tail, _) = truncate_tail_utf8(&self.combined, self.tail_max_bytes);
            self.combined = tail.to_owned();
            self.truncated = true;
        }
    }

    fn tail_and_spill(&self) -> (String, bool, Option<String>) {
        let (tail, exceeded) = truncate_tail_utf8(&self.combined, self.tail_max_bytes);
        let truncated = self.truncated || self.spilled || exceeded;
        let log_path = if self.spilled {
            self.log_path.clone()
        } else {
            None
        };
        (tail.to_owned(), truncated, log_path)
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
    active_pgids: Arc<StdMutex<BTreeSet<i32>>>,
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
            active_pgids: Arc::new(StdMutex::new(BTreeSet::new())),
            exit_subscribers: Arc::new(StdMutex::new(Vec::new())),
            pending_exit_deliveries: Arc::new(AtomicUsize::new(0)),
        }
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
    /// own process group ID, and never tracks/kills detached `setsid()` upgrade helpers).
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
        for (_, notify, _) in &fg_handles {
            notify.notify_waiters();
        }

        let bg_handles: Vec<(i32, watch::Receiver<bool>, Arc<StdMutex<TaskInfo>>)> = {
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
                    Some((
                        handle.pgid,
                        handle.exited_rx.clone(),
                        Arc::clone(&handle.info),
                    ))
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
        for (pgid, _, _) in &bg_handles {
            if is_safe_child_pgid(*pgid) {
                pgids.insert(*pgid);
            }
        }

        let terminated_count = pgids.len();
        if !pgids.is_empty() {
            let futs = pgids
                .iter()
                .copied()
                .map(|pgid| terminate_process_group(pgid, grace_ms));
            futures::future::join_all(futs).await;
        }

        let reap_wait = Duration::from_millis(grace_ms.saturating_add(1_000));
        let mut exit_waiters: Vec<watch::Receiver<bool>> =
            Vec::with_capacity(fg_handles.len().saturating_add(bg_handles.len()));
        for (_, _, rx) in fg_handles {
            exit_waiters.push(rx);
        }
        for (_, rx, _) in &bg_handles {
            exit_waiters.push(rx.clone());
        }
        if !exit_waiters.is_empty() {
            let _ = tokio::time::timeout(
                reap_wait,
                futures::future::join_all(exit_waiters.into_iter().map(|mut rx| async move {
                    let _ = rx.wait_for(|done| *done).await;
                })),
            )
            .await;
        }

        let finished_at = self.clock.now_ms();
        for (_, _, info_arc) in &bg_handles {
            finalize_killed_task_state(info_arc, finished_at);
        }

        if !pgids.is_empty() {
            let mut active = self
                .active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for pgid in &pgids {
                active.remove(pgid);
            }
        }

        terminated_count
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
                    exited_rx,
                },
            );
        }

        let clock = Arc::clone(&self.clock);
        let subscribers = Arc::clone(&self.exit_subscribers);
        let pending_exit_deliveries = Arc::clone(&self.pending_exit_deliveries);
        let active_pgids = Arc::clone(&self.active_pgids);
        let kill_grace_ms = self.kill_grace_ms;

        tokio::spawn(async move {
            let status = child.wait().await;
            let _ = exited_tx.send(true);
            active_pgids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&pgid);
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
            Ok(exit_status) => TaskState::Exited {
                exit_code: exit_status.code().unwrap_or(-1),
            },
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
#[cfg(unix)]
pub(crate) async fn terminate_process_group(pgid: i32, grace_ms: u64) {
    if !is_safe_child_pgid(pgid) {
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

        self.register_active_pgid(pgid);

        if cancelled_during_spawn {
            drop(child.stdin.take());
            drop(child.stdout.take());
            drop(child.stderr.take());
            terminate_process_group(pgid, self.kill_grace_ms).await;
            let _ = tokio::time::timeout(Duration::from_millis(1_000), child.wait()).await;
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
                self.unregister_active_pgid(pgid);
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
                let exit_code = status_res
                    .map_err(|err| CoreError::Process(format!("wait bash child: {err}")))?
                    .code();
                let (tail_output, truncated, spilled_log_path) = {
                    let cap = capture.lock().await;
                    cap.tail_and_spill()
                };

                Ok(BashRunResult {
                    exit_code: if was_cancelled { None } else { exit_code },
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
                self.unregister_active_pgid(pgid);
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
}
