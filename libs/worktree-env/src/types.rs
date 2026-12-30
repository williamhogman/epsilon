//! Pure, deterministic types, configuration paths, clock/process traits, and validators for
//! `worktree-env`.

use std::fmt;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::error::{WorktreeEnvError, WorktreeEnvResult};

const MAX_WORKER_NAME_LEN: usize = 64;
const MAX_BASE_REF_LEN: usize = 256;

/// Fail-closed `direnv` integration mode for spawned shell invocations.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DirenvMode {
    #[default]
    Auto,
    On,
    Off,
}

impl DirenvMode {
    /// Parse a `direnv` mode string fail-closed (`"auto"`, `"on"`, or `"off"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            _ => Err(format!(
                "invalid direnv mode '{raw}': expected one of 'auto', 'on', 'off'"
            )),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for DirenvMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Isolation mode for a managed workspace handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeMode {
    Inherit,
    #[default]
    Worktree,
    Fork,
    None,
    Isolated,
}

/// Metadata handle for a created or forked workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceHandle {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub mode: WorktreeMode,
    pub backend: String,
}

/// Dirty-state report returned by [`WorkspaceBackend::is_dirty`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyStatus {
    pub is_dirty: bool,
    #[serde(default)]
    pub uncommitted_files: Vec<String>,
    #[serde(default)]
    pub unmerged_commits: usize,
}

impl DirtyStatus {
    /// Returns true if any dirty indicator, uncommitted file, or unmerged commit is present.
    pub fn has_uncommitted_work(&self) -> bool {
        self.is_dirty || !self.uncommitted_files.is_empty() || self.unmerged_commits > 0
    }
}

/// Salvage summary produced when preserving uncommitted worker state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SalvageReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_path: Option<String>,
    #[serde(default)]
    pub preserved_files: Vec<String>,
    pub notes: String,
}

/// Declarative worktree hydration config parsed from `worktree.toml` or `worktree.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeHydrationConfig {
    #[serde(default)]
    pub copy: Vec<String>,
    #[serde(default)]
    pub symlink: Vec<String>,
    #[serde(default)]
    pub setup: Vec<String>,
}

/// Optional parser hook for a higher-priority repository-level project config file
/// `(raw_file_contents, trusted_repo) -> WorktreeEnvResult<WorktreeHydrationConfig>`.
pub type ProjectConfigParser = fn(&str, bool) -> WorktreeEnvResult<WorktreeHydrationConfig>;

/// Parameterized config file paths, branch/metadata naming, and environment variable prefix
/// for worktree creation and hydration.
///
/// [`Default::default`] preserves Epsilon's exact defaults (`.worktreeinclude`,
/// `.epsilon/worktree.toml`, `.epsilon/worktree.json`, `epsilon-hydrated-symlinks`,
/// `epsilon/`, `epsilon-base-ref`, `.epsilon-worktrees`, `epsilon-salvage`, `EPSILON`).
#[derive(Clone)]
pub struct WorktreeConfigPaths {
    pub include_file: String,
    pub toml_rel_path: String,
    pub json_rel_path: String,
    pub hydrated_symlinks_metadata_file: String,
    pub branch_prefix: String,
    pub base_ref_filename: String,
    pub sibling_root_dirname: String,
    pub salvage_dir_prefix: String,
    pub env_prefix: String,
    /// Optional higher-priority project config relative path checked before `toml_rel_path`.
    pub project_config_rel_path: Option<String>,
    /// Optional parser/validator for `project_config_rel_path`.
    pub project_config_parser: Option<ProjectConfigParser>,
}

impl fmt::Debug for WorktreeConfigPaths {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorktreeConfigPaths")
            .field("include_file", &self.include_file)
            .field("toml_rel_path", &self.toml_rel_path)
            .field("json_rel_path", &self.json_rel_path)
            .field(
                "hydrated_symlinks_metadata_file",
                &self.hydrated_symlinks_metadata_file,
            )
            .field("branch_prefix", &self.branch_prefix)
            .field("base_ref_filename", &self.base_ref_filename)
            .field("sibling_root_dirname", &self.sibling_root_dirname)
            .field("salvage_dir_prefix", &self.salvage_dir_prefix)
            .field("env_prefix", &self.env_prefix)
            .field("project_config_rel_path", &self.project_config_rel_path)
            .field(
                "project_config_parser",
                &self.project_config_parser.map(|_| "<fn>"),
            )
            .finish()
    }
}

impl Default for WorktreeConfigPaths {
    fn default() -> Self {
        Self {
            include_file: ".worktreeinclude".to_owned(),
            toml_rel_path: ".epsilon/worktree.toml".to_owned(),
            json_rel_path: ".epsilon/worktree.json".to_owned(),
            hydrated_symlinks_metadata_file: "epsilon-hydrated-symlinks".to_owned(),
            branch_prefix: "epsilon/".to_owned(),
            base_ref_filename: "epsilon-base-ref".to_owned(),
            sibling_root_dirname: ".epsilon-worktrees".to_owned(),
            salvage_dir_prefix: "epsilon-salvage".to_owned(),
            env_prefix: "EPSILON".to_owned(),
            project_config_rel_path: None,
            project_config_parser: None,
        }
    }
}

/// Deterministic millisecond clock seam used by cache expiration and single-flight logic.
pub trait EnvClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Default wall-clock implementation backed by [`std::time::SystemTime`].
#[cfg(feature = "os")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEnvClock;

#[cfg(feature = "os")]
impl EnvClock for SystemEnvClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// Pluggable process-group termination hook for reaping timed-out or overflowed subprocess trees.
#[cfg(feature = "os")]
#[async_trait::async_trait]
pub trait ProcessGroupTerminator: Send + Sync {
    async fn terminate_process_group(&self, pgid: i32, grace_ms: u64);
}

/// Return `true` iff `pgid` is a dedicated child process group safe to signal with
/// `libc::kill(-pgid, ...)`.
///
/// Refuses:
/// - `pgid <= 1` (prevents `kill(0, ...)` self-group signaling, `kill(-1, ...)` POSIX
///   broadcast kill across all signalable processes, and `i32::MIN` negation overflow),
/// - our own PID (`std::process::id()`), and
/// - our own process group (`libc::getpgrp()`).
#[cfg(all(feature = "os", unix))]
#[allow(unsafe_code)]
pub(crate) fn is_safe_kill_pgid(pgid: i32) -> bool {
    if pgid <= 1 {
        return false;
    }
    if i32::try_from(std::process::id()).ok() == Some(pgid) {
        return false;
    }
    // SAFETY: `getpgrp()` has no preconditions and is always safe to call.
    let self_pgrp = unsafe { libc::getpgrp() };
    pgid != self_pgrp
}

/// Default process-group terminator sending `SIGTERM`, waiting up to `grace_ms`, then escalating
/// to `SIGKILL` on Unix (no-op on non-Unix).
#[cfg(feature = "os")]
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultProcessGroupTerminator;

#[cfg(feature = "os")]
#[async_trait::async_trait]
impl ProcessGroupTerminator for DefaultProcessGroupTerminator {
    #[cfg(unix)]
    #[allow(unsafe_code)]
    async fn terminate_process_group(&self, pgid: i32, grace_ms: u64) {
        if !is_safe_kill_pgid(pgid) {
            return;
        }
        let target = -pgid;
        // SAFETY: `is_safe_kill_pgid(pgid)` guarantees `pgid > 1` (so `target <= -2`, never `0`
        // and never `-1` POSIX broadcast) and never equal to our own PID or process group.
        let _ = unsafe { libc::kill(target, libc::SIGTERM) };

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(grace_ms);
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
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }

        // SAFETY: escalate to SIGKILL on the dedicated process group `-pgid` to reap grandchildren.
        let _ = unsafe { libc::kill(target, libc::SIGKILL) };

        let settle = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        loop {
            let alive = unsafe { libc::kill(target, 0) } == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
            if !alive || tokio::time::Instant::now() >= settle {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    #[cfg(not(unix))]
    async fn terminate_process_group(&self, _pgid: i32, _grace_ms: u64) {}
}

/// Workspace isolation seam implemented by `GitWorktreeBackend` and custom backends.
#[cfg(feature = "os")]
#[async_trait::async_trait]
pub trait WorkspaceBackend: Send + Sync {
    fn name(&self) -> &'static str;
    async fn detect(&self, repo_path: &str) -> WorktreeEnvResult<bool>;
    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorktreeMode,
    ) -> WorktreeEnvResult<WorkspaceHandle>;
    async fn fork(
        &self,
        source: &WorkspaceHandle,
        new_name: &str,
    ) -> WorktreeEnvResult<WorkspaceHandle>;
    async fn is_dirty(&self, handle: &WorkspaceHandle) -> WorktreeEnvResult<DirtyStatus>;
    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        _extra_merged_refs: &[String],
    ) -> WorktreeEnvResult<DirtyStatus> {
        self.is_dirty(handle).await
    }
    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> WorktreeEnvResult<()>;
    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        _extra_merged_refs: &[String],
    ) -> WorktreeEnvResult<()> {
        self.remove(handle, force).await
    }
    async fn salvage(&self, handle: &WorkspaceHandle) -> WorktreeEnvResult<SalvageReport>;
}

/// Return `true` iff `path` is strictly relative with only normal components (no `..`, `.`, root,
/// or prefix).
pub fn is_safe_relative_path(path: &Path) -> bool {
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return false;
            }
        }
    }
    has_normal
}

/// Strictly validate a worker slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub fn validate_worker_name(name: &str) -> WorktreeEnvResult<()> {
    if name.is_empty() || name.len() > MAX_WORKER_NAME_LEN {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid worker name '{name}': length must be between 1 and {MAX_WORKER_NAME_LEN} characters"
        )));
    }

    if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid worker name '{name}': path traversal or separator characters are forbidden"
        )));
    }

    let bytes = name.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid worker name '{name}': must start with a lowercase ASCII letter or digit"
        )));
    }

    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(WorktreeEnvError::Workspace(format!(
                "invalid worker name '{name}': must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
            )));
        }
    }

    Ok(())
}

/// Strictly validate a git ref, branch name, or commit SHA passed to CLI tools.
pub fn validate_base_ref(base_ref: &str) -> WorktreeEnvResult<()> {
    if base_ref.is_empty() || base_ref.len() > MAX_BASE_REF_LEN {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid base ref '{base_ref}': length must be between 1 and {MAX_BASE_REF_LEN} characters"
        )));
    }

    if base_ref.starts_with('-')
        || base_ref.starts_with('/')
        || base_ref.ends_with('/')
        || base_ref.starts_with('.')
        || base_ref.ends_with('.')
        || base_ref.ends_with(".lock")
        || base_ref.contains("..")
        || base_ref.contains("//")
        || base_ref.contains("/.")
        || base_ref.contains(".lock/")
        || base_ref.contains("@{")
    {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid base ref '{base_ref}': forbidden prefix, suffix, or traversal sequence"
        )));
    }

    for ch in base_ref.chars() {
        if ch.is_ascii_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '\0' | '~' | '^' | ':' | '?' | '*' | '[' | '\\' | ';' | '"' | '\'' | '`' | '$'
            )
        {
            return Err(WorktreeEnvError::Workspace(format!(
                "invalid base ref '{base_ref}': forbidden character '{ch}'"
            )));
        }
    }

    Ok(())
}

/// Validate a relative path emitted by `git` before joining it to a worktree or salvage root.
pub fn validate_relative_path(rel: &str) -> WorktreeEnvResult<()> {
    if rel.is_empty() || rel.contains('\0') || !is_safe_relative_path(Path::new(rel)) {
        return Err(WorktreeEnvError::Workspace(format!(
            "unsafe relative path '{rel}' rejected"
        )));
    }
    Ok(())
}

/// Validate that a configured metadata filename or directory name is a single normal path
/// component (no separators, no `.` or `..`, no NUL, non-empty).
#[cfg(feature = "os")]
pub(crate) fn validate_single_path_component(name: &str, label: &str) -> WorktreeEnvResult<()> {
    if name.is_empty() || name.contains('\0') || name.contains('/') || name.contains('\\') {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid {label} '{name}': must be a single non-empty path component"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(WorktreeEnvError::Workspace(format!(
            "invalid {label} '{name}': must be a single normal path component"
        ))),
    }
}

#[cfg(all(test, feature = "os", unix))]
mod unix_signal_safety_tests {
    use super::*;

    #[test]
    fn is_safe_kill_pgid_rejects_unsafe_targets() {
        assert!(!is_safe_kill_pgid(i32::MIN));
        assert!(!is_safe_kill_pgid(-1));
        assert!(!is_safe_kill_pgid(0));
        assert!(!is_safe_kill_pgid(1));

        let self_pid = i32::try_from(std::process::id()).expect("pid fits i32");
        assert!(!is_safe_kill_pgid(self_pid));

        // SAFETY: `getpgrp()` has no preconditions and is always safe to call.
        #[allow(unsafe_code)]
        let self_pgrp = unsafe { libc::getpgrp() };
        assert!(!is_safe_kill_pgid(self_pgrp));

        // A positive pgid > 1 distinct from our own PID and process group is accepted.
        let mut candidate = 2_i32;
        while candidate == self_pid || candidate == self_pgrp {
            candidate += 1;
        }
        assert!(is_safe_kill_pgid(candidate));
    }

    #[tokio::test]
    async fn terminate_process_group_is_safe_noop_for_unsafe_pgids() {
        let terminator = DefaultProcessGroupTerminator;
        let self_pid = i32::try_from(std::process::id()).expect("pid fits i32");
        // SAFETY: `getpgrp()` has no preconditions and is always safe to call.
        #[allow(unsafe_code)]
        let self_pgrp = unsafe { libc::getpgrp() };

        // None of these may broadcast-kill or signal our own process / process group.
        terminator.terminate_process_group(i32::MIN, 25).await;
        terminator.terminate_process_group(-1, 25).await;
        terminator.terminate_process_group(0, 25).await;
        terminator.terminate_process_group(1, 25).await;
        terminator.terminate_process_group(self_pid, 25).await;
        terminator.terminate_process_group(self_pgrp, 25).await;
    }
}
