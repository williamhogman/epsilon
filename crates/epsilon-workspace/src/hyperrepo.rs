//! Open-source `hyperrepo` (`hr` CLI) Layer-2 workspace backend implementation
//! (ADR 0008 `[D33]` `[D35]`, ADR 0020 `[D76]`).
//!
//! Aligns strictly with the open-source `hr-cli` global `--json` contract:
//! `hr [--config <file>] [--json] <command> ...`
//!
//! - `hello` / `doctor` for availability and health probing
//! - `create --base <ref|commit> [--branch <b>] <name>`
//! - `fork [--branch <b>] <source> <new_name>`
//! - `status <worktree>` (exit 0 clean & trusted, exit 1 dirty or untrusted, fail-closed)
//! - `list` (worktree metadata / ULID lookup)
//! - `salvage <worktree_id> <dest>` (offline upper-dir rescue with git/file fallback)
//! - `remove [--force] <worktree>` (guarded by `PR-09` dirty-worktree checks)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::WorkspaceMode;
use tokio::process::Command;
use tracing::{debug, warn};

use crate::git::{
    default_salvage_dir, format_dirty_reason, git_dirty_status, git_dirty_status_with_extra_refs,
    is_inside_work_tree, path_to_string, read_base_ref, record_base_ref, resolve_commit_sha,
    resolve_git_dir, resolve_main_repo_root, run_git_readonly, salvage_worktree_to,
    validate_and_absolutize_dir,
};
use crate::{validate_base_ref, validate_relative_path, validate_worker_name};

/// Supported `hr` control API version (`hr_api::control::CONTROL_API_VERSION`).
const EXPECTED_CONTROL_API_VERSION: u32 = 1;

/// Branch prefix assigned to new hyperrepo worker worktrees (matches `GitWorktreeBackend`).
const BRANCH_PREFIX: &str = "epsilon/";

/// File inside a worktree's linked gitdir storing the 26-char hyperrepo ULID for offline salvage.
const HR_WORKTREE_ID_FILE: &str = "epsilon-hr-worktree-id";

/// Maximum JSON nesting depth accepted by the strict RFC 8259 parser (fail-closed guard).
const MAX_JSON_DEPTH: usize = 64;

/// Crockford Base32 alphabet used by `hr_common::WorktreeId` (26-character ULID).
const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Capability tier reported by `hr --json hello` and `hr --json doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HrTier {
    /// Root node agent using kernel overlayfs with `redirect_dir=on`.
    Privileged,
    /// User + mount namespace overlayfs with `userxattr`.
    Rootless,
}

impl HrTier {
    /// Stable lower-case wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            HrTier::Privileged => "privileged",
            HrTier::Rootless => "rootless",
        }
    }

    fn parse(raw: &str) -> CoreResult<Self> {
        match raw {
            "privileged" => Ok(HrTier::Privileged),
            "rootless" => Ok(HrTier::Rootless),
            other => Err(CoreError::Workspace(format!(
                "unknown hyperrepo tier '{other}'"
            ))),
        }
    }
}

impl fmt::Display for HrTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity of a finding in `hr --json doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HrSeverity {
    Ok,
    Warning,
    Failure,
}

impl HrSeverity {
    fn parse(raw: &str) -> CoreResult<Self> {
        match raw {
            "ok" => Ok(HrSeverity::Ok),
            "warning" => Ok(HrSeverity::Warning),
            "failure" => Ok(HrSeverity::Failure),
            other => Err(CoreError::Workspace(format!(
                "unknown hyperrepo doctor severity '{other}'"
            ))),
        }
    }
}

/// Structured error envelope emitted to stdout by `hr --json` on command failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrErrorEnvelope {
    pub kind: String,
    pub code: String,
    pub message: String,
}

impl fmt::Display for HrErrorEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.kind, self.message)
    }
}

/// Parsed reply from `hr --json hello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrHelloReply {
    pub api_version: u32,
    pub agent_version: String,
    pub tier: Option<HrTier>,
    pub session: Option<u64>,
    pub snapfs_up: bool,
    pub server_up: bool,
}

impl HrHelloReply {
    /// Returns `true` when the node agent speaks a compatible control API, has an active mount
    /// tier (`privileged` or `rootless`), and `snapfs` is answering.
    pub fn is_ready(&self) -> bool {
        self.api_version == EXPECTED_CONTROL_API_VERSION && self.tier.is_some() && self.snapfs_up
    }
}

/// One diagnostic check from `hr --json doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrDoctorFinding {
    pub check: String,
    pub severity: HrSeverity,
    pub message: String,
}

/// Parsed reply from `hr --json doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrDoctorReport {
    pub tier: Option<HrTier>,
    pub kernel: String,
    pub findings: Vec<HrDoctorFinding>,
}

impl HrDoctorReport {
    /// Returns `true` if any diagnostic check reported `HrSeverity::Failure`.
    pub fn has_failures(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == HrSeverity::Failure)
    }

    /// Returns `true` when a usable tier is active and no check failed.
    pub fn is_healthy(&self) -> bool {
        self.tier.is_some() && !self.has_failures()
    }
}

/// Combined health probe result from `hr --json hello` and `hr --json doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperrepoHealth {
    pub hello: HrHelloReply,
    pub doctor: Option<HrDoctorReport>,
}

impl HyperrepoHealth {
    /// Returns `true` iff both `hello` is ready and `doctor` (when present) reports healthy.
    pub fn is_healthy(&self) -> bool {
        self.hello.is_ready() && self.doctor.as_ref().is_none_or(HrDoctorReport::is_healthy)
    }
}

/// Worktree metadata returned inside `hr --json create`, `fork`, `list`, and `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrWorktreeInfo {
    pub id: String,
    pub name: String,
    pub state: String,
    pub slot: Option<String>,
    pub path: Option<String>,
    pub base: String,
    pub view: String,
    pub tier: HrTier,
    pub created_unix_ms: u64,
}

/// Agent session health nested inside `hr --json status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrHealthReply {
    pub worktree: HrWorktreeInfo,
    pub mounted: bool,
    pub session_current: bool,
    pub snapfs_up: bool,
}

/// Parsed reply from `hr --json status [<worktree>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrStatusReport {
    pub clean: bool,
    pub trusted: bool,
    pub doubts: Vec<String>,
    pub dir: Option<String>,
    pub entries: Vec<String>,
    pub stderr: String,
    pub git_code: Option<i64>,
    pub health: Option<HrHealthReply>,
}

/// Parsed reply from `hr --json salvage <worktree_id> <dest>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrSalvageReply {
    pub files: u64,
    pub dest: String,
}

/// Parsed reply from `hr --json remove [--force] <worktree>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HrRemoveReply {
    pub id: String,
    pub condemned: bool,
}

/// Workspace backend delegating to the open-source `hr` (`hyperrepo`) CLI
/// (ADR 0008 `[D33]` `[D35]`, ADR 0020 `[D76]`).
#[derive(Debug, Clone)]
pub struct HyperrepoBackend {
    hr_bin: PathBuf,
    git_bin: PathBuf,
    config_path: Option<PathBuf>,
    salvage_root: Option<PathBuf>,
}

impl Default for HyperrepoBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperrepoBackend {
    /// Create a `HyperrepoBackend` using `"hr"` and `"git"` from `PATH`.
    pub fn new() -> Self {
        Self {
            hr_bin: PathBuf::from("hr"),
            git_bin: PathBuf::from("git"),
            config_path: None,
            salvage_root: None,
        }
    }

    /// Override the `hr` CLI binary path (useful for custom installs and tests).
    pub fn with_hr_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.hr_bin = path.into();
        self
    }

    /// Override the `git` CLI binary path used alongside `hr`.
    pub fn with_git_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.git_bin = path.into();
        self
    }

    /// Configure an explicit `--config <file>` passed to `hr`.
    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Configure an explicit salvage output directory.
    pub fn with_salvage_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.salvage_root = Some(dir.into());
        self
    }

    /// Return the configured `hr` binary path.
    pub fn hr_bin(&self) -> &Path {
        &self.hr_bin
    }

    /// Return the configured explicit `hr` config file path, if any.
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Probe `hr --json hello` in `cwd`.
    pub async fn probe_hello(&self, cwd: &Path) -> CoreResult<HrHelloReply> {
        let cfg = self.effective_config_path(cwd);
        self.probe_hello_with_config(cwd, cfg.as_deref()).await
    }

    /// Probe `hr --json doctor` in `cwd`.
    ///
    /// Note: `hr --json doctor` exits with code `1` (`EXIT_NO`) when any diagnostic check reports
    /// `severity == "failure"`, while still writing a valid JSON report to stdout.
    pub async fn probe_doctor(&self, cwd: &Path) -> CoreResult<HrDoctorReport> {
        let cfg = self.effective_config_path(cwd);
        self.probe_doctor_with_config(cwd, cfg.as_deref()).await
    }

    /// Probe both `hr --json hello` and `hr --json doctor` in `repo_path`.
    pub async fn probe_health(&self, repo_path: &Path) -> CoreResult<HyperrepoHealth> {
        let is_dir = tokio::fs::metadata(repo_path)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false);
        if !is_dir {
            return Err(CoreError::NotFound(format!(
                "repository path '{}' does not exist or is not a directory",
                repo_path.display()
            )));
        }
        if !is_executable_available_async(&self.hr_bin).await {
            return Err(CoreError::NotFound(format!(
                "hyperrepo CLI '{}' is not installed or not executable",
                self.hr_bin.display()
            )));
        }
        let cfg = self.effective_config_path(repo_path);
        let hello = self
            .probe_hello_with_config(repo_path, cfg.as_deref())
            .await?;
        let doctor = self
            .probe_doctor_with_config(repo_path, cfg.as_deref())
            .await?;
        Ok(HyperrepoHealth {
            hello,
            doctor: Some(doctor),
        })
    }

    /// Convenience check returning `true` when `hr` is installed, healthy, and active for `repo_path`.
    pub async fn is_available(&self, repo_path: &Path) -> bool {
        let Some(repo_str) = repo_path.to_str() else {
            return false;
        };
        self.detect(repo_str).await.unwrap_or(false)
    }

    /// Create a worktree via `hr --json create --base <base> [--branch <b>] <name>`.
    pub async fn create_worktree(
        &self,
        repo_path: &str,
        name: &str,
        base_ref: Option<&str>,
        branch: Option<&str>,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        match mode {
            WorkspaceMode::None => {
                return crate::provision_scratch_workspace(None, name, self.name()).await;
            }
            WorkspaceMode::Isolated => {
                return crate::provision_isolated_workspace(
                    Path::new(repo_path),
                    name,
                    self.name(),
                )
                .await;
            }
            WorkspaceMode::Inherit => {
                validate_worker_name(name)?;
                let root = Path::new(repo_path);
                if !root.is_dir() {
                    return Err(CoreError::NotFound(format!(
                        "repository path '{repo_path}' does not exist or is not a directory"
                    )));
                }
                let canonical = tokio::fs::canonicalize(root)
                    .await
                    .unwrap_or_else(|_| root.to_path_buf());
                return Ok(WorkspaceHandle {
                    name: name.to_owned(),
                    path: path_to_string(&canonical)?,
                    branch: None,
                    mode: WorkspaceMode::Inherit,
                    backend: self.name().to_owned(),
                });
            }
            WorkspaceMode::Worktree | WorkspaceMode::Fork => {
                validate_worker_name(name)?;
                if let Some(base) = base_ref {
                    validate_base_ref(base)?;
                }
                if let Some(br) = branch {
                    validate_base_ref(br)?;
                }
            }
        }

        let root = Path::new(repo_path);
        if !root.is_dir() {
            return Err(CoreError::NotFound(format!(
                "repository path '{repo_path}' does not exist or is not a directory"
            )));
        }

        let git_head_sha = if is_inside_work_tree(&self.git_bin, root).await? {
            Some(resolve_commit_sha(&self.git_bin, root, "HEAD").await?)
        } else {
            None
        };

        let resolved_base = match base_ref {
            Some(explicit) => explicit.to_owned(),
            None => git_head_sha.clone().unwrap_or_else(|| "HEAD".to_owned()),
        };
        validate_base_ref(&resolved_base)?;

        let branch_name = match branch {
            Some(explicit) => explicit.to_owned(),
            None => format!("{BRANCH_PREFIX}{name}"),
        };
        validate_base_ref(&branch_name)?;

        let cfg = self.effective_config_path(root);
        let sub_args = [
            "create",
            "--base",
            resolved_base.as_str(),
            "--branch",
            branch_name.as_str(),
            name,
        ];
        debug!(
            worker = name,
            base = %resolved_base,
            branch = %branch_name,
            repo = %root.display(),
            "creating hyperrepo worktree via hr --json create"
        );
        let stdout = run_hr_ok(&self.hr_bin, cfg.as_deref(), root, &sub_args).await?;
        let info = parse_hr_created_reply(&stdout)?;
        let wt_path = resolve_created_worktree_path(&info, root, name).await?;

        if is_inside_work_tree(&self.git_bin, &wt_path).await? {
            let marker_sha = git_head_sha
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&info.base);
            if !marker_sha.is_empty() {
                record_base_ref(&self.git_bin, &wt_path, marker_sha).await?;
            }
            if let Err(err) = record_hr_worktree_id(&self.git_bin, &wt_path, &info.id).await {
                warn!(
                    worker = name,
                    worktree_id = %info.id,
                    error = %err,
                    "failed to cache hyperrepo worktree id in linked gitdir"
                );
            }
            if is_inside_work_tree(&self.git_bin, root).await? {
                crate::hydrate::hydrate_worktree(&self.git_bin, root, &wt_path, name).await?;
            }
        }

        let detected_branch = detect_git_branch(&self.git_bin, &wt_path)
            .await
            .or(Some(branch_name));

        Ok(WorkspaceHandle {
            name: name.to_owned(),
            path: path_to_string(&wt_path)?,
            branch: detected_branch,
            mode,
            backend: self.name().to_owned(),
        })
    }

    /// Fork an existing hyperrepo worktree via `hr --json fork [--branch <b>] <source> <new_name>`.
    pub async fn fork_worktree(
        &self,
        source: &WorkspaceHandle,
        new_name: &str,
        branch: Option<&str>,
    ) -> CoreResult<WorkspaceHandle> {
        if matches!(source.mode, WorkspaceMode::None | WorkspaceMode::Isolated) {
            return Err(CoreError::InvalidState(format!(
                "cannot git-fork non-git workspace '{}' (mode '{:?}')",
                source.name, source.mode
            )));
        }
        validate_worker_name(&source.name)?;
        validate_worker_name(new_name)?;
        if let Some(br) = branch {
            validate_base_ref(br)?;
        }

        let source_path = Path::new(&source.path);
        if !source_path.is_dir() {
            return Err(CoreError::NotFound(format!(
                "source workspace path '{}' does not exist",
                source.path
            )));
        }

        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, source_path).await;
        // Inherit source's recorded base ref when present so unmerged commits stay protected
        // under PR-09; fall back to source's HEAD only if no base ref marker exists.
        let base_sha = if is_inside_work_tree(&self.git_bin, source_path).await? {
            match read_base_ref(&self.git_bin, source_path).await? {
                Some(recorded) => Some(recorded),
                None => Some(resolve_commit_sha(&self.git_bin, source_path, "HEAD").await?),
            }
        } else {
            None
        };

        let branch_name = match branch {
            Some(explicit) => explicit.to_owned(),
            None => format!("{BRANCH_PREFIX}{new_name}"),
        };
        validate_base_ref(&branch_name)?;

        let cfg = self.effective_config_path(&hr_cwd);
        let sub_args = [
            "fork",
            "--branch",
            branch_name.as_str(),
            source.name.as_str(),
            new_name,
        ];
        debug!(
            source = %source.name,
            new_worker = new_name,
            branch = %branch_name,
            cwd = %hr_cwd.display(),
            "forking hyperrepo worktree via hr --json fork"
        );
        let stdout = run_hr_ok(&self.hr_bin, cfg.as_deref(), &hr_cwd, &sub_args).await?;
        let info = parse_hr_created_reply(&stdout)?;
        let wt_path = resolve_created_worktree_path(&info, &hr_cwd, new_name).await?;

        if is_inside_work_tree(&self.git_bin, &wt_path).await? {
            let marker_sha = base_sha
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&info.base);
            if !marker_sha.is_empty() {
                record_base_ref(&self.git_bin, &wt_path, marker_sha).await?;
            }
            if let Err(err) = record_hr_worktree_id(&self.git_bin, &wt_path, &info.id).await {
                warn!(
                    worker = new_name,
                    worktree_id = %info.id,
                    error = %err,
                    "failed to cache hyperrepo worktree id in linked gitdir"
                );
            }
            if is_inside_work_tree(&self.git_bin, &hr_cwd).await? {
                crate::hydrate::hydrate_worktree(&self.git_bin, &hr_cwd, &wt_path, new_name)
                    .await?;
            }
        }

        let detected_branch = detect_git_branch(&self.git_bin, &wt_path)
            .await
            .or(Some(branch_name));

        Ok(WorkspaceHandle {
            name: new_name.to_owned(),
            path: path_to_string(&wt_path)?,
            branch: detected_branch,
            mode: WorkspaceMode::Fork,
            backend: self.name().to_owned(),
        })
    }

    /// Inspect uncommitted work and unmerged commits by combining stock git status with
    /// `hr --json status <worktree>` (`PR-09`, fail-closed on untrusted or errored `hr status`).
    pub async fn dirty_status(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.dirty_status_with_merged_refs(handle, &[]).await
    }

    /// Inspect dirty status while treating commits reachable from `extra_merged_refs` (in
    /// addition to the main repository HEAD) as merged (`PR-09`, Card #166).
    pub async fn dirty_status_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        if matches!(handle.mode, WorkspaceMode::None | WorkspaceMode::Isolated) {
            return crate::non_git_dirty_status(handle).await;
        }
        validate_worker_name(&handle.name)?;
        let wt_path = Path::new(&handle.path);
        if !wt_path.is_dir() {
            return Err(CoreError::NotFound(format!(
                "workspace path '{}' does not exist",
                handle.path
            )));
        }

        let mut status = git_dirty_status_with_extra_refs(
            &self.git_bin,
            wt_path,
            None,
            handle.branch.as_deref(),
            extra_merged_refs,
        )
        .await?;

        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, wt_path).await;
        let cfg = self.effective_config_path(&hr_cwd);
        let raw = run_hr_raw(
            &self.hr_bin,
            cfg.as_deref(),
            &hr_cwd,
            &["status", handle.name.as_str()],
        )
        .await?;

        // Fail closed on structured `hr --json` error envelopes.
        if let Some(err_env) = parse_hr_error_envelope(&raw.stdout) {
            return Err(CoreError::Workspace(format!(
                "hr status for '{}' failed: {err_env}",
                handle.name
            )));
        }

        let report = parse_hr_status_report(&raw.stdout).map_err(|parse_err| {
            CoreError::Workspace(format!(
                "hr status for '{}' produced unreadable output (exit {:?}): {parse_err}",
                handle.name, raw.exit_code
            ))
        })?;

        // INV-FAIL-CLOSED: an untrusted status (dead snapfs session, unmounted worktree, git
        // stderr I/O error, or unreachable agent) MUST NEVER be reported as clean.
        let health_unhealthy = report
            .health
            .as_ref()
            .is_some_and(|h| !h.mounted || !h.session_current);
        if !report.trusted || !report.doubts.is_empty() || health_unhealthy {
            let mut reasons = report.doubts.clone();
            if let Some(h) = &report.health {
                if !h.mounted {
                    reasons.push(format!("worktree {} is not mounted", h.worktree.id));
                }
                if !h.session_current {
                    reasons.push("snapfs session is no longer current".to_owned());
                }
            }
            if !report.stderr.trim().is_empty() {
                reasons.push(format!("git stderr: {}", report.stderr.trim()));
            }
            let detail = if reasons.is_empty() {
                "hr marked status untrusted".to_owned()
            } else {
                reasons.join("; ")
            };
            return Err(CoreError::Workspace(format!(
                "hr status for '{}' cannot be trusted: {detail}",
                handle.name
            )));
        }

        // Unexpected exit code (> 1) without error envelope or doubts: fail closed.
        if !matches!(raw.exit_code, Some(0 | 1)) {
            return Err(CoreError::Workspace(format!(
                "hr status for '{}' exited unexpectedly with {:?}",
                handle.name, raw.exit_code
            )));
        }

        // Merge any porcelain v2 dirty entries reported by `hr status` into `uncommitted_files`,
        // ignoring untracked (`? `) entries that correspond to verified live hydrated symlinks.
        let hydrated_symlinks =
            crate::hydrate::read_hydrated_symlinks(&self.git_bin, wt_path).await;
        let mut merged_files: BTreeSet<String> = status.uncommitted_files.iter().cloned().collect();
        let mut hr_has_dirty_entries = false;
        let mut hr_ignored_hydrated_symlinks = false;
        for entry in &report.entries {
            if let Some(rel) = parse_porcelain_v2_path(entry) {
                if entry.starts_with("? ")
                    && crate::hydrate::is_recorded_live_hydrated_symlink(
                        wt_path,
                        &rel,
                        &hydrated_symlinks,
                    )
                {
                    hr_ignored_hydrated_symlinks = true;
                    continue;
                }
                hr_has_dirty_entries = true;
                if validate_relative_path(&rel).is_ok() {
                    merged_files.insert(rel);
                }
            } else if !entry.trim().is_empty() && !entry.starts_with('#') {
                hr_has_dirty_entries = true;
            }
        }
        status.uncommitted_files = merged_files.into_iter().collect();

        let hr_dirty = if hr_ignored_hydrated_symlinks && !hr_has_dirty_entries {
            false
        } else {
            !report.clean || hr_has_dirty_entries || raw.exit_code == Some(1)
        };
        status.is_dirty = hr_dirty || status.has_uncommitted_work();

        Ok(status)
    }

    /// Teardown a hyperrepo worktree via `hr --json remove [--force] <worktree>`, strictly
    /// enforcing the `PR-09` dirty-worktree guard when `force == false`.
    pub async fn teardown_worktree(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.teardown_worktree_with_merged_refs(handle, force, &[])
            .await
    }

    /// Teardown a hyperrepo worktree while treating commits reachable from `extra_merged_refs`
    /// (in addition to the main repository HEAD) as merged (`PR-09`, Card #166).
    pub async fn teardown_worktree_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        match handle.mode {
            WorkspaceMode::Inherit => return Ok(()),
            WorkspaceMode::None | WorkspaceMode::Isolated => {
                return crate::remove_non_git_workspace(handle, force).await;
            }
            WorkspaceMode::Worktree | WorkspaceMode::Fork => {}
        }

        validate_worker_name(&handle.name)?;

        // PR-09: ALWAYS enforce dirty teardown guard before invoking `hr remove` when `!force`.
        if !force {
            let status = self
                .dirty_status_with_merged_refs(handle, extra_merged_refs)
                .await?;
            if status.has_uncommitted_work() {
                return Err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: format_dirty_reason(&status),
                });
            }
        }

        let wt_path = Path::new(&handle.path);
        if wt_path.is_dir() {
            crate::hydrate::unlink_recorded_hydrated_symlinks(&self.git_bin, wt_path).await?;
        }
        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, wt_path).await;
        let cfg = self.effective_config_path(&hr_cwd);

        let sub_args: Vec<&str> = if force {
            vec!["remove", "--force", handle.name.as_str()]
        } else {
            vec!["remove", handle.name.as_str()]
        };

        debug!(
            worker = %handle.name,
            force = force,
            cwd = %hr_cwd.display(),
            "removing hyperrepo worktree via hr --json remove"
        );
        let raw = run_hr_raw(&self.hr_bin, cfg.as_deref(), &hr_cwd, &sub_args).await?;

        if let Some(err_env) = parse_hr_error_envelope(&raw.stdout) {
            // Map late dirty-worktree refusal from `hr remove` to `CoreError::DirtyWorkspace`.
            if err_env.kind == "refused"
                && (err_env.code == "worktree.work_exists"
                    || err_env.code.contains("dirty")
                    || err_env.code.contains("uncommitted"))
            {
                return Err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: format!("{}: {}", err_env.code, err_env.message),
                });
            }
            return Err(CoreError::Workspace(format!(
                "hr remove '{}' failed: {err_env}",
                handle.name
            )));
        }

        if raw.exit_code != Some(0) {
            return Err(format_hr_failure(&sub_args, &hr_cwd, &raw));
        }

        let reply = parse_hr_remove_reply(&raw.stdout)?;
        if reply.condemned {
            warn!(
                worker = %handle.name,
                worktree_id = %reply.id,
                "hyperrepo worktree was busy and marked condemned; upper dir will be reaped on next boot"
            );
        }
        Ok(())
    }

    /// Salvage uncommitted worker state into an explicit `dest` directory via
    /// `hr --json salvage <worktree_id> <dest>` with a git/file-copy fallback so uncommitted
    /// changes are never lost (`PR-09`).
    pub async fn salvage_to(
        &self,
        handle: &WorkspaceHandle,
        dest: &Path,
    ) -> CoreResult<SalvageReport> {
        validate_worker_name(&handle.name)?;
        let wt_path = Path::new(&handle.path);
        if !wt_path.is_dir() {
            return Err(CoreError::NotFound(format!(
                "workspace path '{}' does not exist",
                handle.path
            )));
        }

        let abs_dest = validate_and_absolutize_dir(dest, "salvage destination")?;
        let dest_str = path_to_string(&abs_dest)?;
        validate_cli_path_arg(&dest_str, "salvage destination")?;

        let hr_cwd = resolve_hr_command_cwd(&self.git_bin, wt_path).await;
        let cfg = self.effective_config_path(&hr_cwd);

        let worktree_id = self
            .resolve_worktree_id(&hr_cwd, cfg.as_deref(), handle)
            .await;

        if let Some(id) = worktree_id {
            match run_hr_ok(
                &self.hr_bin,
                cfg.as_deref(),
                &hr_cwd,
                &["salvage", id.as_str(), dest_str.as_str()],
            )
            .await
            {
                Ok(stdout) => match parse_hr_salvage_reply(&stdout) {
                    Ok(parsed) => {
                        let rescued_dir = PathBuf::from(&parsed.dest);
                        let scan_root = if tokio::fs::metadata(&rescued_dir)
                            .await
                            .map(|m| m.is_dir())
                            .unwrap_or(false)
                        {
                            rescued_dir
                        } else {
                            abs_dest.clone()
                        };
                        let preserved_files = collect_relative_files_async(scan_root).await;
                        if parsed.files > 0 || !preserved_files.is_empty() {
                            return Ok(SalvageReport {
                                patch_path: None,
                                preserved_files,
                                notes: format!(
                                    "salvaged {} file(s) via hr salvage to {}",
                                    parsed.files, parsed.dest
                                ),
                            });
                        }

                        // If `hr salvage` reported 0 files, verify whether dirty git work remains
                        // and run the git/file-copy fallback so nothing is ever lost.
                        if is_inside_work_tree(&self.git_bin, wt_path).await? {
                            let dirty = git_dirty_status(&self.git_bin, wt_path, None).await?;
                            if !dirty.uncommitted_files.is_empty() {
                                return salvage_worktree_to(&self.git_bin, handle, &abs_dest).await;
                            }
                        }

                        return Ok(SalvageReport {
                            patch_path: None,
                            preserved_files: Vec::new(),
                            notes: format!("salvaged 0 files via hr salvage to {}", parsed.dest),
                        });
                    }
                    Err(err) => {
                        warn!(
                            worker = %handle.name,
                            worktree_id = %id,
                            error = %err,
                            "hr salvage returned unexpected JSON; falling back to git/file salvage"
                        );
                    }
                },
                Err(err) => {
                    warn!(
                        worker = %handle.name,
                        worktree_id = %id,
                        error = %err,
                        "hr salvage failed; falling back to git/file salvage"
                    );
                }
            }
        } else {
            warn!(
                worker = %handle.name,
                "could not resolve 26-char hyperrepo worktree id; falling back to git/file salvage"
            );
        }

        tokio::fs::create_dir_all(&abs_dest).await.map_err(|err| {
            CoreError::Io(format!(
                "failed to create salvage directory '{}': {err}",
                abs_dest.display()
            ))
        })?;
        salvage_worktree_to(&self.git_bin, handle, &abs_dest).await
    }

    fn effective_config_path(&self, root: &Path) -> Option<PathBuf> {
        if let Some(explicit) = &self.config_path {
            return Some(explicit.clone());
        }
        let repo_cfg = root.join(".hyperrepo").join("config.toml");
        if repo_cfg.is_file() {
            Some(repo_cfg)
        } else {
            None
        }
    }

    async fn probe_hello_with_config(
        &self,
        cwd: &Path,
        cfg: Option<&Path>,
    ) -> CoreResult<HrHelloReply> {
        let stdout = run_hr_ok(&self.hr_bin, cfg, cwd, &["hello"]).await?;
        parse_hr_hello_reply(&stdout)
    }

    async fn probe_doctor_with_config(
        &self,
        cwd: &Path,
        cfg: Option<&Path>,
    ) -> CoreResult<HrDoctorReport> {
        let raw = run_hr_raw(&self.hr_bin, cfg, cwd, &["doctor"]).await?;
        if let Some(err_env) = parse_hr_error_envelope(&raw.stdout) {
            return Err(CoreError::Workspace(format!("hr doctor failed: {err_env}")));
        }
        // `hr --json doctor` exits 0 when healthy and 1 (`EXIT_NO`) when findings contain a
        // `failure`; both write a complete JSON report to stdout.
        if !matches!(raw.exit_code, Some(0 | 1)) {
            return Err(format_hr_failure(&["doctor"], cwd, &raw));
        }
        parse_hr_doctor_reply(&raw.stdout)
    }

    async fn probe_status_with_config(
        &self,
        cwd: &Path,
        cfg: Option<&Path>,
        target: &str,
    ) -> CoreResult<HrStatusReport> {
        let raw = run_hr_raw(&self.hr_bin, cfg, cwd, &["status", target]).await?;
        if let Some(err_env) = parse_hr_error_envelope(&raw.stdout) {
            return Err(CoreError::Workspace(format!("hr status failed: {err_env}")));
        }
        if !matches!(raw.exit_code, Some(0 | 1)) {
            return Err(format_hr_failure(&["status", target], cwd, &raw));
        }
        parse_hr_status_report(&raw.stdout)
    }

    async fn resolve_worktree_id(
        &self,
        hr_cwd: &Path,
        cfg: Option<&Path>,
        handle: &WorkspaceHandle,
    ) -> Option<String> {
        let wt_path = Path::new(&handle.path);
        if let Ok(Some(cached)) = read_hr_worktree_id(&self.git_bin, wt_path).await {
            return Some(cached);
        }

        // Fall back to querying `hr --json list` when the agent is reachable.
        let stdout = run_hr_ok(&self.hr_bin, cfg, hr_cwd, &["list"]).await.ok()?;
        let worktrees = parse_hr_list_reply(&stdout).ok()?;
        let canonical_handle = tokio::fs::canonicalize(wt_path).await.ok();

        for wt in &worktrees {
            if wt.name == handle.name && is_valid_worktree_id(&wt.id) {
                return Some(wt.id.clone());
            }
        }
        if let Some(ref canon) = canonical_handle {
            for wt in &worktrees {
                if let Some(ref p) = wt.path
                    && tokio::fs::canonicalize(p).await.ok().as_ref() == Some(canon)
                    && is_valid_worktree_id(&wt.id)
                {
                    return Some(wt.id.clone());
                }
            }
        }
        None
    }
}

#[async_trait]
impl WorkspaceBackend for HyperrepoBackend {
    fn name(&self) -> &'static str {
        "hyperrepo"
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        let root = Path::new(repo_path);
        let is_dir = tokio::fs::metadata(root)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false);
        if !is_dir {
            return Ok(false);
        }

        if !is_executable_available_async(&self.hr_bin).await {
            return Ok(false);
        }

        let cfg = self.effective_config_path(root);

        // 1. Probe `hr --json hello`: must speak API v1, have an active tier, and snapfs up.
        let hello = match self.probe_hello_with_config(root, cfg.as_deref()).await {
            Ok(h) if h.is_ready() => h,
            Ok(_) | Err(_) => return Ok(false),
        };
        let _ = hello;

        // 2. Probe `hr --json doctor`: must have an active tier and zero failure findings.
        let doctor = match self.probe_doctor_with_config(root, cfg.as_deref()).await {
            Ok(d) if d.is_healthy() => d,
            Ok(_) | Err(_) => return Ok(false),
        };
        let _ = doctor;

        // 3. Ensure `repo_path` is associated with hyperrepo (explicit config, `.hyperrepo`
        //    volume/repo marker, or active mounted worktree reported by `hr --json status .`).
        if cfg.is_some() || root.join(".hyperrepo").exists() {
            return Ok(true);
        }

        match self
            .probe_status_with_config(root, cfg.as_deref(), ".")
            .await
        {
            Ok(report) => Ok(report
                .health
                .as_ref()
                .is_some_and(|h| h.mounted && h.session_current)),
            Err(_) => Ok(false),
        }
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.create_worktree(repo_path, name, None, None, mode)
            .await
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        self.fork_worktree(source, new_name, None).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.dirty_status(handle).await
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        self.dirty_status_with_merged_refs(handle, extra_merged_refs)
            .await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.teardown_worktree(handle, force).await
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        self.teardown_worktree_with_merged_refs(handle, force, extra_merged_refs)
            .await
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        if matches!(handle.mode, WorkspaceMode::None | WorkspaceMode::Isolated) {
            return crate::salvage_non_git_workspace(handle).await;
        }
        let wt_path = Path::new(&handle.path);
        let dest = default_salvage_dir(
            &self.git_bin,
            wt_path,
            &handle.name,
            self.salvage_root.as_deref(),
        )
        .await?;
        self.salvage_to(handle, &dest).await
    }
}

/// Validate a 26-character Crockford Base32 ULID (`hr_common::WorktreeId`).
pub fn is_valid_worktree_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 26 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        let upper = b.to_ascii_uppercase();
        let Some(digit) = CROCKFORD_BASE32.iter().position(|c| *c == upper) else {
            return false;
        };
        if i == 0 && digit > 7 {
            return false;
        }
    }
    true
}

fn validate_cli_path_arg(arg: &str, label: &str) -> CoreResult<()> {
    if arg.is_empty() || arg.starts_with('-') || arg.contains('\0') {
        return Err(CoreError::Workspace(format!(
            "invalid {label} '{arg}': must be non-empty, contain no NUL bytes, and not start with '-'"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct HrRawOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn build_hr_args(config_path: Option<&Path>, sub_args: &[&str]) -> CoreResult<Vec<String>> {
    let mut args = Vec::with_capacity(sub_args.len() + 3);
    if let Some(cfg) = config_path {
        let cfg_str = path_to_string(cfg)?;
        validate_cli_path_arg(&cfg_str, "hr config path")?;
        args.push("--config".to_owned());
        args.push(cfg_str);
    }
    args.push("--json".to_owned());
    for &arg in sub_args {
        args.push(arg.to_owned());
    }
    Ok(args)
}

async fn run_hr_raw(
    hr_bin: &Path,
    config_path: Option<&Path>,
    cwd: &Path,
    sub_args: &[&str],
) -> CoreResult<HrRawOutput> {
    let args = build_hr_args(config_path, sub_args)?;
    let output = Command::new(hr_bin)
        .args(&args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| {
            CoreError::Workspace(format!(
                "failed to spawn '{}' {} in '{}': {err}",
                hr_bin.display(),
                args.join(" "),
                cwd.display()
            ))
        })?;

    Ok(HrRawOutput {
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn format_hr_failure(sub_args: &[&str], cwd: &Path, raw: &HrRawOutput) -> CoreError {
    if let Some(err_env) = parse_hr_error_envelope(&raw.stdout) {
        return CoreError::Workspace(format!(
            "hr {} failed in '{}': {err_env}",
            sub_args.join(" "),
            cwd.display()
        ));
    }
    let stderr = raw.stderr.trim();
    let stdout = raw.stdout.trim();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    CoreError::Workspace(format!(
        "hr {} failed in '{}' (exit {:?}): {}",
        sub_args.join(" "),
        cwd.display(),
        raw.exit_code,
        detail
    ))
}

async fn run_hr_ok(
    hr_bin: &Path,
    config_path: Option<&Path>,
    cwd: &Path,
    sub_args: &[&str],
) -> CoreResult<String> {
    let raw = run_hr_raw(hr_bin, config_path, cwd, sub_args).await?;
    if parse_hr_error_envelope(&raw.stdout).is_some() || raw.exit_code != Some(0) {
        return Err(format_hr_failure(sub_args, cwd, &raw));
    }
    Ok(raw.stdout)
}

async fn resolve_created_worktree_path(
    info: &HrWorktreeInfo,
    base_dir: &Path,
    worker_name: &str,
) -> CoreResult<PathBuf> {
    let raw_path = info.path.as_deref().ok_or_else(|| {
        CoreError::Workspace(format!(
            "hr reported worktree '{}' ({}) without a mounted path",
            worker_name, info.id
        ))
    })?;
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(CoreError::Workspace(format!(
            "hr reported invalid empty/NUL workspace path for worker '{worker_name}'"
        )));
    }
    let candidate = PathBuf::from(raw_path);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        base_dir.join(candidate)
    };
    let is_dir = tokio::fs::metadata(&resolved)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if !is_dir {
        return Err(CoreError::Workspace(format!(
            "hr reported workspace path '{}' for worker '{worker_name}', which does not exist",
            resolved.display()
        )));
    }
    Ok(tokio::fs::canonicalize(&resolved).await.unwrap_or(resolved))
}

async fn record_hr_worktree_id(git_bin: &Path, wt_path: &Path, id: &str) -> CoreResult<()> {
    if !is_valid_worktree_id(id) {
        return Err(CoreError::Workspace(format!(
            "refusing to record invalid hyperrepo worktree id '{id}'"
        )));
    }
    let git_dir = resolve_git_dir(git_bin, wt_path).await?;
    let marker = git_dir.join(HR_WORKTREE_ID_FILE);
    tokio::fs::write(&marker, format!("{id}\n"))
        .await
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to write hyperrepo worktree id marker '{}': {err}",
                marker.display()
            ))
        })
}

async fn read_hr_worktree_id(git_bin: &Path, wt_path: &Path) -> CoreResult<Option<String>> {
    if !is_inside_work_tree(git_bin, wt_path).await? {
        return Ok(None);
    }
    let git_dir = resolve_git_dir(git_bin, wt_path).await?;
    let marker = git_dir.join(HR_WORKTREE_ID_FILE);
    match tokio::fs::read_to_string(&marker).await {
        Ok(contents) => {
            let trimmed = contents.trim();
            if is_valid_worktree_id(trimmed) {
                Ok(Some(trimmed.to_owned()))
            } else {
                Ok(None)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CoreError::Io(format!(
            "failed to read hyperrepo worktree id marker '{}': {err}",
            marker.display()
        ))),
    }
}

async fn resolve_hr_command_cwd(git_bin: &Path, wt_path: &Path) -> PathBuf {
    if let Ok(main_root) = resolve_main_repo_root(git_bin, wt_path).await {
        return main_root;
    }
    wt_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| wt_path.to_path_buf())
}

async fn detect_git_branch(git_bin: &Path, wt_path: &Path) -> Option<String> {
    if !wt_path.is_dir() {
        return None;
    }
    let out = run_git_readonly(git_bin, wt_path, &["rev-parse", "--abbrev-ref", "HEAD"])
        .await
        .ok()?;
    let branch = String::from_utf8_lossy(&out).trim().to_owned();
    if branch.is_empty() || branch == "HEAD" {
        None
    } else {
        Some(branch)
    }
}

async fn collect_relative_files_async(root: PathBuf) -> Vec<String> {
    tokio::task::spawn_blocking(move || collect_relative_files(&root))
        .await
        .unwrap_or_default()
}

fn collect_relative_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    collect_relative_files_inner(root, Path::new(""), &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect_relative_files_inner(root: &Path, rel: &Path, out: &mut Vec<String>) {
    let current = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let Ok(entries) = std::fs::read_dir(&current) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name() else {
            continue;
        };
        let next_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            rel.join(name)
        };
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_relative_files_inner(root, &next_rel, out);
        } else if let Some(rel_str) = next_rel.to_str() {
            out.push(rel_str.to_owned());
        }
    }
}

/// Extract a relative path from a `git status --porcelain=v2` entry line emitted by `hr status`.
fn parse_porcelain_v2_path(line: &str) -> Option<String> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("? ") {
        return (!rest.is_empty()).then(|| rest.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("! ") {
        return (!rest.is_empty()).then(|| rest.to_owned());
    }
    if trimmed.starts_with("1 ") {
        // 1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>
        let path = trimmed.splitn(9, ' ').nth(8)?;
        return (!path.is_empty()).then(|| path.to_owned());
    }
    if trimmed.starts_with("2 ") {
        // 2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <Xscore> <path>\t<origPath>
        let paths = trimmed.splitn(10, ' ').nth(9)?;
        let path = paths.split('\t').next()?;
        return (!path.is_empty()).then(|| path.to_owned());
    }
    if trimmed.starts_with("u ") {
        // u <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path>
        let path = trimmed.splitn(11, ' ').nth(10)?;
        return (!path.is_empty()).then(|| path.to_owned());
    }
    None
}

// ---------------------------------------------------------------------------
// Public `hr --json` response parsers (strictly matching `hr-cli` & `hr-api`)
// ---------------------------------------------------------------------------

/// Parse an `hr --json` error envelope (`{"error":{"kind":...,"code":...,"message":...}}`).
pub fn parse_hr_error_envelope(stdout: &str) -> Option<HrErrorEnvelope> {
    let root = parse_json(stdout).ok()?;
    let obj = root.as_object()?;
    let err_obj = obj.get("error")?.as_object()?;
    let kind = err_obj.get("kind")?.as_str()?.to_owned();
    let code = err_obj.get("code")?.as_str()?.to_owned();
    let message = err_obj.get("message")?.as_str()?.to_owned();
    Some(HrErrorEnvelope {
        kind,
        code,
        message,
    })
}

/// Parse `hr --json hello` (`Reply::Hello`).
pub fn parse_hr_hello_reply(stdout: &str) -> CoreResult<HrHelloReply> {
    let root = parse_json(stdout)?;
    let obj = expect_reply_variant(&root, "hello")?;
    let api_version_u64 = req_u64(obj, "api_version")?;
    let api_version = u32::try_from(api_version_u64).map_err(|_| {
        CoreError::Workspace(format!(
            "hr hello api_version {api_version_u64} exceeds u32 range"
        ))
    })?;
    let agent_version = req_str(obj, "agent_version")?.to_owned();
    let tier = match opt_str(obj, "tier")? {
        Some(raw) => Some(HrTier::parse(raw)?),
        None => None,
    };
    let session = opt_u64(obj, "session")?;
    let snapfs_up = req_bool(obj, "snapfs_up")?;
    let server_up = req_bool(obj, "server_up")?;
    Ok(HrHelloReply {
        api_version,
        agent_version,
        tier,
        session,
        snapfs_up,
        server_up,
    })
}

/// Parse `hr --json doctor` (`Reply::Doctor`).
pub fn parse_hr_doctor_reply(stdout: &str) -> CoreResult<HrDoctorReport> {
    let root = parse_json(stdout)?;
    let obj = expect_reply_variant(&root, "doctor")?;
    let tier = match opt_str(obj, "tier")? {
        Some(raw) => Some(HrTier::parse(raw)?),
        None => None,
    };
    let kernel = req_str(obj, "kernel")?.to_owned();
    let findings_arr = req_array(obj, "findings")?;
    let mut findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let f_obj = item.as_object().ok_or_else(|| {
            CoreError::Workspace("hr doctor finding entry must be a JSON object".to_owned())
        })?;
        findings.push(HrDoctorFinding {
            check: req_str(f_obj, "check")?.to_owned(),
            severity: HrSeverity::parse(req_str(f_obj, "severity")?)?,
            message: req_str(f_obj, "message")?.to_owned(),
        });
    }
    Ok(HrDoctorReport {
        tier,
        kernel,
        findings,
    })
}

/// Parse `hr --json create` or `hr --json fork` (`Reply::Created`).
pub fn parse_hr_created_reply(stdout: &str) -> CoreResult<HrWorktreeInfo> {
    let root = parse_json(stdout)?;
    let obj = expect_reply_variant(&root, "created")?;
    let wt_obj = req_object(obj, "worktree")?;
    parse_worktree_info(wt_obj)
}

/// Parse `hr --json list` (`Reply::List`).
pub fn parse_hr_list_reply(stdout: &str) -> CoreResult<Vec<HrWorktreeInfo>> {
    let root = parse_json(stdout)?;
    let obj = expect_reply_variant(&root, "list")?;
    let items = req_array(obj, "worktrees")?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let wt_obj = item.as_object().ok_or_else(|| {
            CoreError::Workspace("hr list worktree entry must be a JSON object".to_owned())
        })?;
        out.push(parse_worktree_info(wt_obj)?);
    }
    Ok(out)
}

/// Parse `hr --json status` (`{"status": {...}}`).
pub fn parse_hr_status_report(stdout: &str) -> CoreResult<HrStatusReport> {
    let root = parse_json(stdout)?;
    let obj = root
        .as_object()
        .ok_or_else(|| CoreError::Workspace("hr status JSON must be an object".to_owned()))?;
    let status_obj = req_object(obj, "status")?;

    let clean = req_bool(status_obj, "clean")?;
    let trusted = req_bool(status_obj, "trusted")?;
    let doubts = req_string_array(status_obj, "doubts")?;
    let dir = opt_str(status_obj, "dir")?.map(ToOwned::to_owned);
    let entries = req_string_array(status_obj, "entries")?;
    let stderr = req_str(status_obj, "stderr")?.to_owned();
    let git_code = opt_i64(status_obj, "git_code")?;
    let health = match status_obj.get("health") {
        None | Some(JsonValue::Null) => None,
        Some(val) => {
            let h_obj = val.as_object().ok_or_else(|| {
                CoreError::Workspace("hr status 'health' must be an object or null".to_owned())
            })?;
            let wt_obj = req_object(h_obj, "worktree")?;
            Some(HrHealthReply {
                worktree: parse_worktree_info(wt_obj)?,
                mounted: req_bool(h_obj, "mounted")?,
                session_current: req_bool(h_obj, "session_current")?,
                snapfs_up: req_bool(h_obj, "snapfs_up")?,
            })
        }
    };

    Ok(HrStatusReport {
        clean,
        trusted,
        doubts,
        dir,
        entries,
        stderr,
        git_code,
        health,
    })
}

/// Parse `hr --json salvage <id> <dest>` (`{"salvaged":{"files":N,"dest":"..."}}`).
pub fn parse_hr_salvage_reply(stdout: &str) -> CoreResult<HrSalvageReply> {
    let root = parse_json(stdout)?;
    let obj = root
        .as_object()
        .ok_or_else(|| CoreError::Workspace("hr salvage JSON must be an object".to_owned()))?;
    let salvaged = req_object(obj, "salvaged")?;
    let files = req_u64(salvaged, "files")?;
    let dest = req_str(salvaged, "dest")?.to_owned();
    Ok(HrSalvageReply { files, dest })
}

/// Parse `hr --json remove [--force] <worktree>` (`Reply::Removed`).
pub fn parse_hr_remove_reply(stdout: &str) -> CoreResult<HrRemoveReply> {
    let root = parse_json(stdout)?;
    let obj = expect_reply_variant(&root, "removed")?;
    let id = req_str(obj, "id")?.to_owned();
    if !is_valid_worktree_id(&id) {
        return Err(CoreError::Workspace(format!(
            "hr remove returned invalid worktree id '{id}'"
        )));
    }
    let condemned = req_bool(obj, "condemned")?;
    Ok(HrRemoveReply { id, condemned })
}

fn parse_worktree_info(obj: &BTreeMap<String, JsonValue>) -> CoreResult<HrWorktreeInfo> {
    let id = req_str(obj, "id")?.to_owned();
    if !is_valid_worktree_id(&id) {
        return Err(CoreError::Workspace(format!(
            "hr worktree info contains invalid worktree id '{id}'"
        )));
    }
    let name = req_str(obj, "name")?.to_owned();
    let state = req_str(obj, "state")?.to_owned();
    if !matches!(
        state.as_str(),
        "creating" | "live" | "parked" | "condemned" | "removing"
    ) {
        return Err(CoreError::Workspace(format!(
            "hr worktree info contains unknown state '{state}'"
        )));
    }
    let slot = opt_str(obj, "slot")?.map(ToOwned::to_owned);
    let path = opt_str(obj, "path")?.map(ToOwned::to_owned);
    let base = req_str(obj, "base")?.to_owned();
    let view = req_str(obj, "view")?.to_owned();
    let tier = HrTier::parse(req_str(obj, "tier")?)?;
    let created_unix_ms = req_u64(obj, "created_unix_ms")?;

    Ok(HrWorktreeInfo {
        id,
        name,
        state,
        slot,
        path,
        base,
        view,
        tier,
        created_unix_ms,
    })
}

fn expect_reply_variant<'a>(
    root: &'a JsonValue,
    expected: &str,
) -> CoreResult<&'a BTreeMap<String, JsonValue>> {
    let obj = root.as_object().ok_or_else(|| {
        CoreError::Workspace(format!("hr {expected} reply must be a JSON object"))
    })?;
    let actual = req_str(obj, "reply")?;
    if actual != expected {
        return Err(CoreError::Workspace(format!(
            "expected hr reply variant '{expected}', got '{actual}'"
        )));
    }
    Ok(obj)
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> CoreResult<&'a str> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CoreError::Workspace(format!("missing or non-string JSON field '{key}'")))
}

fn opt_str<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> CoreResult<Option<&'a str>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(CoreError::Workspace(format!(
            "expected string or null for JSON field '{key}'"
        ))),
    }
}

fn req_bool(obj: &BTreeMap<String, JsonValue>, key: &str) -> CoreResult<bool> {
    obj.get(key)
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| CoreError::Workspace(format!("missing or non-boolean JSON field '{key}'")))
}

fn req_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> CoreResult<u64> {
    obj.get(key).and_then(JsonValue::as_u64).ok_or_else(|| {
        CoreError::Workspace(format!("missing or non-u64 integer JSON field '{key}'"))
    })
}

fn opt_u64(obj: &BTreeMap<String, JsonValue>, key: &str) -> CoreResult<Option<u64>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            CoreError::Workspace(format!(
                "expected non-negative integer or null for JSON field '{key}'"
            ))
        }),
    }
}

fn opt_i64(obj: &BTreeMap<String, JsonValue>, key: &str) -> CoreResult<Option<i64>> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| {
            CoreError::Workspace(format!(
                "expected signed integer or null for JSON field '{key}'"
            ))
        }),
    }
}

fn req_object<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> CoreResult<&'a BTreeMap<String, JsonValue>> {
    obj.get(key)
        .and_then(JsonValue::as_object)
        .ok_or_else(|| CoreError::Workspace(format!("missing or non-object JSON field '{key}'")))
}

fn req_array<'a>(obj: &'a BTreeMap<String, JsonValue>, key: &str) -> CoreResult<&'a [JsonValue]> {
    obj.get(key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| CoreError::Workspace(format!("missing or non-array JSON field '{key}'")))
}

fn req_string_array(obj: &BTreeMap<String, JsonValue>, key: &str) -> CoreResult<Vec<String>> {
    let arr = req_array(obj, key)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CoreError::Workspace(format!("JSON array '{key}' must contain only strings"))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Strict, zero-dependency, deterministic RFC 8259 JSON parser (`BTreeMap`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonNumber {
    U64(u64),
    I64(i64),
    F64(f64),
}

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(JsonNumber::U64(v)) => Some(*v),
            JsonValue::Number(JsonNumber::I64(v)) if *v >= 0 => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(JsonNumber::I64(v)) => Some(*v),
            JsonValue::Number(JsonNumber::U64(v)) => i64::try_from(*v).ok(),
            _ => None,
        }
    }
}

fn parse_json(input: &str) -> CoreResult<JsonValue> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CoreError::Workspace(format!(
            "unexpected trailing characters in JSON at byte {}",
            parser.pos
        )));
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> CoreResult<JsonValue> {
        if depth > MAX_JSON_DEPTH {
            return Err(CoreError::Workspace(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| CoreError::Workspace("unexpected end of JSON input".to_owned()))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(CoreError::Workspace(format!(
                "unexpected byte 0x{other:02x} in JSON at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> CoreResult<JsonValue> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(CoreError::Workspace(format!(
                "invalid JSON literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self, depth: usize) -> CoreResult<JsonValue> {
        self.bump(); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CoreError::Workspace(format!(
                    "expected JSON object key string at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(CoreError::Workspace(format!(
                    "expected ':' after JSON object key at offset {}",
                    self.pos
                )));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => {
                    return Err(CoreError::Workspace(format!(
                        "expected ',' or '}}' in JSON object at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> CoreResult<JsonValue> {
        self.bump(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => {
                    return Err(CoreError::Workspace(format!(
                        "expected ',' or ']' in JSON array at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_string(&mut self) -> CoreResult<String> {
        if self.bump() != Some(b'"') {
            return Err(CoreError::Workspace(format!(
                "expected '\"' at offset {}",
                self.pos
            )));
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.bump().ok_or_else(|| {
                    CoreError::Workspace("unterminated escape sequence in JSON string".to_owned())
                })?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed by `\u` + low surrogate.
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(CoreError::Workspace(
                                    "unpaired high surrogate in JSON string".to_owned(),
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(CoreError::Workspace(
                                    "invalid low surrogate in JSON string".to_owned(),
                                ));
                            }
                            let combined = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                CoreError::Workspace(
                                    "invalid Unicode scalar in JSON surrogate pair".to_owned(),
                                )
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(CoreError::Workspace(
                                "unpaired low surrogate in JSON string".to_owned(),
                            ));
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                CoreError::Workspace(
                                    "invalid Unicode scalar in JSON \\u escape".to_owned(),
                                )
                            })?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(CoreError::Workspace(format!(
                            "invalid JSON escape '\\{}'",
                            other as char
                        )));
                    }
                }
            } else if b < 0x20 {
                return Err(CoreError::Workspace(format!(
                    "unescaped control character 0x{b:02x} in JSON string"
                )));
            } else {
                // Copy maximal UTF-8 run until `"` / `\` / control byte.
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let cur = self.bytes[self.pos];
                    if cur == b'"' || cur == b'\\' || cur < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
                    CoreError::Workspace(format!("invalid UTF-8 in JSON string: {err}"))
                })?;
                out.push_str(slice);
            }
        }
        Err(CoreError::Workspace("unterminated JSON string".to_owned()))
    }

    fn parse_hex4(&mut self) -> CoreResult<u16> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(CoreError::Workspace(
                "truncated \\uXXXX escape in JSON string".to_owned(),
            ));
        };
        let hex = std::str::from_utf8(slice)
            .map_err(|_| CoreError::Workspace("invalid UTF-8 in \\uXXXX escape".to_owned()))?;
        let value = u16::from_str_radix(hex, 16).map_err(|_| {
            CoreError::Workspace(format!("invalid hex digits '{hex}' in \\uXXXX escape"))
        })?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_number(&mut self) -> CoreResult<JsonNumber> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CoreError::Workspace(format!(
                    "invalid JSON number at offset {start}"
                )));
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::Workspace(format!(
                    "expected fractional digit in JSON number at offset {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::Workspace(format!(
                    "expected exponent digit in JSON number at offset {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| CoreError::Workspace(format!("invalid JSON number UTF-8: {err}")))?;

        if !is_float {
            if negative {
                if let Ok(v) = text.parse::<i64>() {
                    return Ok(JsonNumber::I64(v));
                }
            } else if let Ok(v) = text.parse::<u64>() {
                return Ok(JsonNumber::U64(v));
            }
        }

        let f = text
            .parse::<f64>()
            .map_err(|err| CoreError::Workspace(format!("invalid JSON number '{text}': {err}")))?;
        if !f.is_finite() {
            return Err(CoreError::Workspace(format!(
                "non-finite JSON number '{text}'"
            )));
        }
        Ok(JsonNumber::F64(f))
    }
}

async fn is_executable_available_async(bin: &Path) -> bool {
    let bin = bin.to_path_buf();
    tokio::task::spawn_blocking(move || is_executable_available(&bin))
        .await
        .unwrap_or(false)
}

fn is_executable_available(bin: &Path) -> bool {
    if bin.as_os_str().is_empty() {
        return false;
    }

    if bin.components().count() > 1 || bin.is_absolute() {
        return is_executable_file(bin);
    }

    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if is_executable_file(&dir.join(bin)) {
            return true;
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Verbatim JSON fixture shapes derived from open-source `hr-api::control` and `hr-cli`.
    const FIXTURE_WORKTREE_INFO: &str = r#"{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","name":"fix-login","state":"live","slot":"s007","path":"/hr/wt/s007","base":"deadbeef00000000000000000000000000000000","view":"v1-1000-1000","tier":"privileged","created_unix_ms":1}"#;

    #[test]
    fn parse_real_hr_hello_fixture_ready_and_not_ready() {
        let ready = r#"{"reply":"hello","api_version":1,"agent_version":"0.0.0","tier":"rootless","session":3,"snapfs_up":true,"server_up":false}"#;
        let parsed = parse_hr_hello_reply(ready).expect("parse ready hello");
        assert_eq!(parsed.api_version, 1);
        assert_eq!(parsed.agent_version, "0.0.0");
        assert_eq!(parsed.tier, Some(HrTier::Rootless));
        assert_eq!(parsed.session, Some(3));
        assert!(parsed.snapfs_up);
        assert!(!parsed.server_up);
        assert!(parsed.is_ready());

        // Forward-compatible extra fields are ignored.
        let with_extra = r#"{"reply":"hello","api_version":1,"agent_version":"0.2.0","tier":"privileged","session":9,"snapfs_up":true,"server_up":true,"future_flag":true}"#;
        assert!(parse_hr_hello_reply(with_extra).unwrap().is_ready());

        // No usable tier => NOT ready (creates will fail with agent.no_tier).
        let no_tier = r#"{"reply":"hello","api_version":1,"agent_version":"0.0.0","tier":null,"session":null,"snapfs_up":true,"server_up":true}"#;
        assert!(!parse_hr_hello_reply(no_tier).unwrap().is_ready());

        // snapfs down => NOT ready.
        let snapfs_down = r#"{"reply":"hello","api_version":1,"agent_version":"0.0.0","tier":"privileged","session":null,"snapfs_up":false,"server_up":true}"#;
        assert!(!parse_hr_hello_reply(snapfs_down).unwrap().is_ready());

        // Wrong reply variant => rejected fail-closed.
        assert!(parse_hr_hello_reply(r#"{"reply":"done"}"#).is_err());
    }

    #[test]
    fn parse_real_hr_doctor_fixture_healthy_and_failing() {
        let failing = r#"{"reply":"doctor","tier":null,"kernel":"6.12.0","findings":[{"check":"doctor.store.version","severity":"ok","message":"as designed"},{"check":"doctor.fuse.passthrough","severity":"warning","message":"a fallback is in use"},{"check":"doctor.snapfs.up","severity":"failure","message":"snapfs does not answer"}]}"#;
        let report = parse_hr_doctor_reply(failing).expect("parse failing doctor");
        assert_eq!(report.tier, None);
        assert_eq!(report.kernel, "6.12.0");
        assert_eq!(report.findings.len(), 3);
        assert_eq!(report.findings[0].severity, HrSeverity::Ok);
        assert_eq!(report.findings[1].severity, HrSeverity::Warning);
        assert_eq!(report.findings[2].severity, HrSeverity::Failure);
        assert!(report.has_failures());
        assert!(!report.is_healthy());

        let healthy = r#"{"reply":"doctor","tier":"privileged","kernel":"6.12.0","findings":[{"check":"doctor.store.version","severity":"ok","message":"as designed"},{"check":"doctor.fuse.passthrough","severity":"warning","message":"a fallback is in use"}]}"#;
        let ok_report = parse_hr_doctor_reply(healthy).expect("parse healthy doctor");
        assert_eq!(ok_report.tier, Some(HrTier::Privileged));
        assert!(!ok_report.has_failures());
        assert!(ok_report.is_healthy());
    }

    #[test]
    fn parse_real_hr_created_and_list_fixtures() {
        let created = format!(
            r#"{{"reply":"created","worktree":{FIXTURE_WORKTREE_INFO},"template_hit":true,"net_requests":0,"steps":[{{"name":"mount","dur_ns":280000}}]}}"#
        );
        let wt = parse_hr_created_reply(&created).expect("parse created reply");
        assert_eq!(wt.id, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(wt.name, "fix-login");
        assert_eq!(wt.state, "live");
        assert_eq!(wt.slot.as_deref(), Some("s007"));
        assert_eq!(wt.path.as_deref(), Some("/hr/wt/s007"));
        assert_eq!(wt.tier, HrTier::Privileged);
        assert_eq!(wt.created_unix_ms, 1);

        let list = format!(r#"{{"reply":"list","worktrees":[{FIXTURE_WORKTREE_INFO}]}}"#);
        let wts = parse_hr_list_reply(&list).expect("parse list reply");
        assert_eq!(wts, vec![wt]);
    }

    #[test]
    fn parse_real_hr_status_fixtures_clean_dirty_and_untrusted() {
        let dirty_json = format!(
            r#"{{"status":{{"clean":false,"trusted":true,"doubts":[],"dir":"/hr/wt/s007","entries":["1 .M N... 100644 100644 100644 abc abc src/x.txt","? new.txt"],"stderr":"","git_code":0,"health":{{"worktree":{FIXTURE_WORKTREE_INFO},"mounted":true,"session_current":true,"snapfs_up":true}}}}}}"#
        );
        let dirty = parse_hr_status_report(&dirty_json).expect("parse dirty status");
        assert!(!dirty.clean);
        assert!(dirty.trusted);
        assert!(dirty.doubts.is_empty());
        assert_eq!(dirty.dir.as_deref(), Some("/hr/wt/s007"));
        assert_eq!(dirty.entries.len(), 2);
        assert_eq!(dirty.git_code, Some(0));
        assert!(dirty.health.as_ref().unwrap().mounted);
        assert!(dirty.health.as_ref().unwrap().session_current);

        let untrusted_json = r#"{"status":{"clean":false,"trusted":false,"doubts":["the agent did not vouch for the session: control.io (unavailable): connection refused"],"dir":"/hr/wt/s007","entries":["? new.txt"],"stderr":"","git_code":0,"health":null}}"#;
        let untrusted = parse_hr_status_report(untrusted_json).expect("parse untrusted status");
        assert!(!untrusted.clean);
        assert!(!untrusted.trusted);
        assert_eq!(untrusted.doubts.len(), 1);
        assert!(untrusted.health.is_none());
    }

    #[test]
    fn parse_real_hr_salvage_remove_and_error_envelope_fixtures() {
        let salvage = r#"{"salvaged":{"files":3,"dest":"/tmp/salvage-out"}}"#;
        let parsed_salvage = parse_hr_salvage_reply(salvage).expect("parse salvage");
        assert_eq!(parsed_salvage.files, 3);
        assert_eq!(parsed_salvage.dest, "/tmp/salvage-out");

        let removed =
            r#"{"reply":"removed","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","condemned":true,"steps":[]}"#;
        let parsed_removed = parse_hr_remove_reply(removed).expect("parse removed");
        assert_eq!(parsed_removed.id, "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert!(parsed_removed.condemned);

        let error_env = r#"{"error":{"kind":"refused","code":"worktree.work_exists","message":"worktree holds work"}}"#;
        let parsed_err = parse_hr_error_envelope(error_env).expect("parse error envelope");
        assert_eq!(parsed_err.kind, "refused");
        assert_eq!(parsed_err.code, "worktree.work_exists");
        assert_eq!(parsed_err.message, "worktree holds work");
    }

    #[test]
    fn worktree_id_validation_matches_crockford_ulid_spec() {
        assert!(is_valid_worktree_id("01ARZ3NDEKTSV4RRFFQ69G5FAV"));
        assert!(is_valid_worktree_id("01arz3ndektsv4rrffq69g5fav"));
        assert!(is_valid_worktree_id("00000000000000000000000000"));
        assert!(!is_valid_worktree_id(""));
        assert!(!is_valid_worktree_id("--force"));
        assert!(!is_valid_worktree_id("01ARZ3NDEKTSV4RRFFQ69G5FA")); // 25 chars
        assert!(!is_valid_worktree_id("81ARZ3NDEKTSV4RRFFQ69G5FAV")); // first char > 7
        assert!(!is_valid_worktree_id("01ARZ3NDEKTSV4RRFFQ69G5FAU")); // 'U' excluded in Crockford
    }

    #[test]
    fn porcelain_v2_path_extraction_handles_all_entry_types() {
        assert_eq!(
            parse_porcelain_v2_path("1 .M N... 100644 100644 100644 abc def src/lib.rs").as_deref(),
            Some("src/lib.rs")
        );
        assert_eq!(
            parse_porcelain_v2_path("1 .M N... 100644 100644 100644 abc def dir/with spaces.txt")
                .as_deref(),
            Some("dir/with spaces.txt")
        );
        assert_eq!(
            parse_porcelain_v2_path(
                "2 R. N... 100644 100644 100644 abc def R100 new/name.rs\told/name.rs"
            )
            .as_deref(),
            Some("new/name.rs")
        );
        assert_eq!(
            parse_porcelain_v2_path("u UU N... 100644 100644 100644 100644 a b c conflict.rs")
                .as_deref(),
            Some("conflict.rs")
        );
        assert_eq!(
            parse_porcelain_v2_path("? untracked.txt").as_deref(),
            Some("untracked.txt")
        );
        assert_eq!(parse_porcelain_v2_path("# branch.oid abc"), None);
    }

    #[test]
    fn strict_json_parser_handles_escapes_surrogates_numbers_and_rejects_malformed() {
        let v = parse_json(
            r#"{"s":"hello\n\"world\"\/\u0041\uD83D\uDE00","neg":-42,"big":18446744073709551615,"nil":null,"arr":[true,false,1.5e2]}"#,
        )
        .expect("parse complex JSON");
        let obj = v.as_object().unwrap();
        assert_eq!(obj["s"].as_str(), Some("hello\n\"world\"/A😀"));
        assert_eq!(obj["neg"].as_i64(), Some(-42));
        assert_eq!(obj["big"].as_u64(), Some(u64::MAX));
        assert_eq!(obj["nil"], JsonValue::Null);

        for bad in [
            "",
            "{",
            r#"{"a":1,}"#,
            r#"{"a":1} trailing"#,
            r#"{"a":"\uD800"}"#,
            r#"{"a":"\uDC00"}"#,
            "{\"a\":\"raw\nnewline\"}",
            &("[".repeat(MAX_JSON_DEPTH + 2) + &"]".repeat(MAX_JSON_DEPTH + 2)),
        ] {
            assert!(
                parse_json(bad).is_err(),
                "expected malformed JSON '{bad}' to fail"
            );
        }
    }

    #[tokio::test]
    async fn hyperrepo_backend_fails_closed_on_none_and_isolated_without_mutating_repo() {
        let dir = std::env::temp_dir().join(format!(
            "epsilon-hr-mode-fail-closed-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let marker = dir.join("keep.txt");
        std::fs::write(&marker, b"untouched").expect("write marker");

        // Non-existent hr/git binaries prove None/Isolated never spawn subprocesses.
        let backend = HyperrepoBackend::new()
            .with_hr_bin(dir.join("nonexistent-hr-bin"))
            .with_git_bin(dir.join("nonexistent-git-bin"));
        let home_dir = dir.join("home");
        let home_str = home_dir.to_str().expect("utf8 home path");
        let repo_str = dir.to_str().expect("utf8 temp path");

        let scratch = backend
            .create(repo_str, "worker-a", WorkspaceMode::None)
            .await
            .expect("provision None workspace");
        assert!(Path::new(&scratch.path).is_dir());
        assert!(
            !backend
                .is_dirty(&scratch)
                .await
                .unwrap()
                .has_uncommitted_work()
        );
        backend.remove(&scratch, false).await.expect("remove None");
        assert!(!Path::new(&scratch.path).exists());

        let iso = backend
            .create(home_str, "scope-hr", WorkspaceMode::Isolated)
            .await
            .expect("provision Isolated workspace");
        assert!(iso.path.ends_with("/scopes/scope-hr/workspace"));
        std::fs::write(
            Path::new(&iso.path).join("memory/MEMORY.md"),
            "durable note\n",
        )
        .expect("write MEMORY.md");
        assert!(backend.is_dirty(&iso).await.unwrap().has_uncommitted_work());
        assert!(matches!(
            backend.remove(&iso, false).await,
            Err(CoreError::DirtyWorkspace { .. })
        ));
        backend
            .remove(&iso, true)
            .await
            .expect("force remove Isolated");
        assert!(!Path::new(&iso.path).exists());

        // Forged handle pointing to arbitrary directory fails closed without touching marker.
        let forged = WorkspaceHandle {
            name: "worker-a".to_owned(),
            path: repo_str.to_owned(),
            branch: None,
            mode: WorkspaceMode::Isolated,
            backend: backend.name().to_owned(),
        };
        assert!(backend.remove(&forged, true).await.is_err());
        assert_eq!(std::fs::read(&marker).expect("marker intact"), b"untouched");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
