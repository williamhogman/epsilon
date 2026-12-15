//! Workspace backend implementations (`HyperrepoBackend`, `GitWorktreeBackend`, and
//! `CompositeWorkspaceBackend`, ADR 0008, ADR 0020 `[D76]`).

pub mod git;
pub mod hyperrepo;

use std::path::Path;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::WorkspaceMode;

pub use git::{GitWorktreeBackend, WorktreeRoot};
pub use hyperrepo::{
    HrDoctorFinding, HrDoctorReport, HrErrorEnvelope, HrHealthReply, HrHelloReply, HrRemoveReply,
    HrSalvageReply, HrSeverity, HrStatusReport, HrTier, HrWorktreeInfo, HyperrepoBackend,
    HyperrepoHealth,
};

const MAX_WORKER_NAME_LEN: usize = 64;
const MAX_BASE_REF_LEN: usize = 256;

/// Strictly validate a swarm worker slug (`^[a-z0-9][a-z0-9_-]{0,63}$`, `PR-08`).
///
/// Rejects empty strings, uppercase letters, whitespace, leading `-` or `_`, path separators
/// (`/` or `\`), `..` traversal sequences, and names longer than 64 bytes.
pub fn validate_worker_name(name: &str) -> CoreResult<()> {
    if name.is_empty() || name.len() > MAX_WORKER_NAME_LEN {
        return Err(CoreError::Workspace(format!(
            "invalid worker name '{name}': length must be between 1 and {MAX_WORKER_NAME_LEN} characters"
        )));
    }

    if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(CoreError::Workspace(format!(
            "invalid worker name '{name}': path traversal or separator characters are forbidden"
        )));
    }

    let bytes = name.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(CoreError::Workspace(format!(
            "invalid worker name '{name}': must start with a lowercase ASCII letter or digit"
        )));
    }

    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
            return Err(CoreError::Workspace(format!(
                "invalid worker name '{name}': must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
            )));
        }
    }

    Ok(())
}

/// Strictly validate a git ref, branch name, or commit SHA passed to CLI tools (`PR-08`).
///
/// Rejects empty or oversized refs, leading `-` (flag injection), leading/trailing `/` or `.`,
/// `..` ranges, `@{` reflog syntax, `.lock` suffixes, whitespace, ASCII control bytes, and
/// shell/git metacharacters.
pub fn validate_base_ref(base_ref: &str) -> CoreResult<()> {
    if base_ref.is_empty() || base_ref.len() > MAX_BASE_REF_LEN {
        return Err(CoreError::Workspace(format!(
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
        return Err(CoreError::Workspace(format!(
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
            return Err(CoreError::Workspace(format!(
                "invalid base ref '{base_ref}': forbidden character '{ch}'"
            )));
        }
    }

    Ok(())
}

/// Validate a relative path emitted by `git` before joining it to a worktree or salvage root (`PR-08`).
pub(crate) fn validate_relative_path(rel: &str) -> CoreResult<()> {
    if rel.is_empty() || rel.contains('\0') || !git::is_safe_relative_path(Path::new(rel)) {
        return Err(CoreError::Workspace(format!(
            "unsafe relative path '{rel}' rejected"
        )));
    }
    Ok(())
}

/// Create the default auto-selecting workspace backend (`HyperrepoBackend` with
/// `GitWorktreeBackend` fallback, ADR 0008, ADR 0020 `[D76]`).
pub fn create_workspace_backend() -> CompositeWorkspaceBackend {
    CompositeWorkspaceBackend::new()
}

/// Detect which concrete workspace backend (`"hyperrepo"` or `"git-worktree"`) is available
/// and healthy for `repo_path` (ADR 0008, ADR 0020 `[D76]`).
pub async fn detect_workspace_backend(repo_path: &str) -> CoreResult<&'static str> {
    CompositeWorkspaceBackend::new()
        .select_backend_name(repo_path)
        .await
}

/// Alias for [`detect_workspace_backend`] returning the selected backend name for `repo_path`.
pub async fn detect_available_backend(repo_path: &str) -> CoreResult<&'static str> {
    detect_workspace_backend(repo_path).await
}

/// Auto-selecting workspace backend that prefers `HyperrepoBackend` when available and falls back
/// to `GitWorktreeBackend` (ADR 0008).
#[derive(Debug, Clone, Default)]
pub struct CompositeWorkspaceBackend {
    hyperrepo: HyperrepoBackend,
    git: GitWorktreeBackend,
}

impl CompositeWorkspaceBackend {
    /// Create a `CompositeWorkspaceBackend` with default `HyperrepoBackend` and `GitWorktreeBackend`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `CompositeWorkspaceBackend` with explicitly configured backends.
    pub fn with_backends(hyperrepo: HyperrepoBackend, git: GitWorktreeBackend) -> Self {
        Self { hyperrepo, git }
    }

    /// Inspect the underlying `HyperrepoBackend`.
    pub fn hyperrepo(&self) -> &HyperrepoBackend {
        &self.hyperrepo
    }

    /// Inspect the underlying `GitWorktreeBackend`.
    pub fn git(&self) -> &GitWorktreeBackend {
        &self.git
    }

    /// Return the backend name that will be selected for `repo_path`.
    pub async fn select_backend_name(&self, repo_path: &str) -> CoreResult<&'static str> {
        if self.hyperrepo.detect(repo_path).await? {
            return Ok(self.hyperrepo.name());
        }
        if self.git.detect(repo_path).await? {
            return Ok(self.git.name());
        }
        Err(CoreError::Workspace(format!(
            "no supported workspace backend detected for '{repo_path}'"
        )))
    }
}

#[async_trait]
impl WorkspaceBackend for CompositeWorkspaceBackend {
    fn name(&self) -> &'static str {
        "composite"
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        if self.hyperrepo.detect(repo_path).await? {
            return Ok(true);
        }
        self.git.detect(repo_path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        validate_worker_name(name)?;
        if self.hyperrepo.detect(repo_path).await? {
            self.hyperrepo.create(repo_path, name, mode).await
        } else {
            self.git.create(repo_path, name, mode).await
        }
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        validate_worker_name(new_name)?;
        match source.backend.as_str() {
            "hyperrepo" => self.hyperrepo.fork(source, new_name).await,
            "git-worktree" => self.git.fork(source, new_name).await,
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on source handle '{}'",
                source.name
            ))),
        }
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.is_dirty_with_merged_refs(handle, &[]).await
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        match handle.backend.as_str() {
            "hyperrepo" => {
                self.hyperrepo
                    .is_dirty_with_merged_refs(handle, extra_merged_refs)
                    .await
            }
            "git-worktree" => {
                self.git
                    .is_dirty_with_merged_refs(handle, extra_merged_refs)
                    .await
            }
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.remove_with_merged_refs(handle, force, &[]).await
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        match handle.backend.as_str() {
            "hyperrepo" => {
                self.hyperrepo
                    .remove_with_merged_refs(handle, force, extra_merged_refs)
                    .await
            }
            "git-worktree" => {
                self.git
                    .remove_with_merged_refs(handle, force, extra_merged_refs)
                    .await
            }
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        match handle.backend.as_str() {
            "hyperrepo" => self.hyperrepo.salvage(handle).await,
            "git-worktree" => self.git.salvage(handle).await,
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_name_validation_accepts_valid_slugs() {
        let max_len = "a".repeat(64);
        for valid in ["a", "0", "worker-1", "worker_2", "a0-b_c", max_len.as_str()] {
            validate_worker_name(valid)
                .unwrap_or_else(|err| panic!("expected '{valid}' to be valid, got {err}"));
        }
    }

    #[test]
    fn worker_name_validation_rejects_traversal_and_invalid_slugs() {
        let too_long = "a".repeat(65);
        for invalid in [
            "",
            "../escape",
            "foo/bar",
            "foo\\bar",
            ".",
            "..",
            "-flag",
            "--force",
            "_leading",
            "UpperCase",
            "has space",
            "worker.dot",
            "worker\0null",
            too_long.as_str(),
        ] {
            assert!(
                validate_worker_name(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn base_ref_validation_accepts_valid_refs_and_commits() {
        for valid in [
            "HEAD",
            "main",
            "refs/heads/main",
            "refs/heads/epsilon/worker-1",
            "refs/tags/v0.1.0",
            "deadbeef00000000000000000000000000000001",
            "feature/fix_login-2",
        ] {
            validate_base_ref(valid)
                .unwrap_or_else(|err| panic!("expected '{valid}' to be valid, got {err}"));
        }
    }

    #[test]
    fn base_ref_validation_rejects_flag_injection_and_unsafe_refs() {
        let too_long = "a".repeat(257);
        for invalid in [
            "",
            "-b",
            "--force",
            "--base=main",
            "/leading",
            "trailing/",
            ".hidden",
            "trailing.",
            "branch.lock",
            "a..b",
            "a//b",
            "a/.hidden",
            "HEAD@{0}",
            "HEAD~1",
            "HEAD^",
            "a:b",
            "has space",
            "has\nnewline",
            "has\0null",
            "a\\b",
            "a*b",
            "a?b",
            "a[0]",
            "$(whoami)",
            "`id`",
            too_long.as_str(),
        ] {
            assert!(
                validate_base_ref(invalid).is_err(),
                "expected base ref '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn relative_path_validation_rejects_traversal_and_absolute_paths() {
        assert!(validate_relative_path("src/lib.rs").is_ok());
        assert!(validate_relative_path("nested/dir/file.txt").is_ok());
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path("../escape.txt").is_err());
        assert!(validate_relative_path("a/../b.txt").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("./dot.txt").is_err());
    }
}
