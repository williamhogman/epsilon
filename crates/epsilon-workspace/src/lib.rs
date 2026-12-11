//! Workspace backend implementations (`HyperrepoBackend`, `GitWorktreeBackend`, and
//! `CompositeWorkspaceBackend`, ADR 0008).

pub mod git;
pub mod hyperrepo;

use std::path::Path;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_proto::WorkspaceMode;

pub use git::{GitWorktreeBackend, WorktreeRoot};
pub use hyperrepo::HyperrepoBackend;

const MAX_WORKER_NAME_LEN: usize = 64;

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

/// Validate a relative path emitted by `git` before joining it to a worktree or salvage root (`PR-08`).
pub(crate) fn validate_relative_path(rel: &str) -> CoreResult<()> {
    if rel.is_empty() || rel.contains('\0') || !git::is_safe_relative_path(Path::new(rel)) {
        return Err(CoreError::Workspace(format!(
            "unsafe relative path '{rel}' rejected"
        )));
    }
    Ok(())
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
        match handle.backend.as_str() {
            "hyperrepo" => self.hyperrepo.is_dirty(handle).await,
            "git-worktree" => self.git.is_dirty(handle).await,
            other => Err(CoreError::Workspace(format!(
                "unknown workspace backend '{other}' on handle '{}'",
                handle.name
            ))),
        }
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        match handle.backend.as_str() {
            "hyperrepo" => self.hyperrepo.remove(handle, force).await,
            "git-worktree" => self.git.remove(handle, force).await,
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
