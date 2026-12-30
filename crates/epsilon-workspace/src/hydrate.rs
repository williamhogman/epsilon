//! Worktree environment hydration (`.worktreeinclude` + `.epsilon/worktree.toml` /
//! `.epsilon/worktree.json`).
//!
//! Thin backwards-compatible adapter over [`worktree_env::hydrate`] that wires in Epsilon's
//! `epsilon.toml` untrusted-hook/skill validation.

use std::path::{Path, PathBuf};

use epsilon_core::{CoreError, CoreResult};
use worktree_env::{WorktreeConfigPaths, WorktreeEnvError, WorktreeEnvResult};

pub use worktree_env::hydrate::{
    HYDRATED_SYMLINKS_METADATA_FILE, HydrationReport, NON_COW_DIR_COPY_CAP_BYTES,
    SETUP_COMMAND_TIMEOUT_SECS, WORKTREE_INCLUDE_FILE, WORKTREE_JSON_REL_PATH,
    WORKTREE_TOML_REL_PATH, WorktreeHydrationConfig, is_recorded_live_hydrated_symlink,
    read_hydrated_symlinks,
};

pub(crate) fn map_err(err: WorktreeEnvError) -> CoreError {
    match err {
        WorktreeEnvError::InvalidState(msg) => CoreError::InvalidState(msg),
        WorktreeEnvError::Workspace(msg) => CoreError::Workspace(msg),
        WorktreeEnvError::DirtyWorkspace { path, reason } => {
            CoreError::DirtyWorkspace { path, reason }
        }
        WorktreeEnvError::NotFound(msg) => CoreError::NotFound(msg),
        WorktreeEnvError::Io(msg) => CoreError::Io(msg),
        WorktreeEnvError::Process(msg) => CoreError::Process(msg),
    }
}

fn parse_epsilon_project_hydration_config(
    raw: &str,
    trusted_repo: bool,
) -> WorktreeEnvResult<WorktreeHydrationConfig> {
    let cfg = epsilon_core::parse_project_config(raw)
        .map_err(|err| WorktreeEnvError::Workspace(err.to_string()))?;
    cfg.validate_untrusted_hooks_and_skills(trusted_repo)
        .map_err(|err| WorktreeEnvError::Workspace(err.to_string()))?;
    Ok(WorktreeHydrationConfig {
        copy: cfg.workspace.copy,
        symlink: cfg.workspace.symlink,
        setup: cfg.workspace.setup,
    })
}

pub(crate) fn epsilon_worktree_config_paths() -> WorktreeConfigPaths {
    WorktreeConfigPaths {
        project_config_rel_path: Some(epsilon_core::PROJECT_CONFIG_FILENAME.to_owned()),
        project_config_parser: Some(parse_epsilon_project_hydration_config),
        ..WorktreeConfigPaths::default()
    }
}

/// Hydrate `worktree_path` from `main_repo_root` using `.worktreeinclude`, `epsilon.toml`,
/// and `.epsilon/worktree.toml` (or `.epsilon/worktree.json` fallback).
pub async fn hydrate_worktree(
    git_bin: &Path,
    main_repo_root: &Path,
    worktree_path: &Path,
    worker_name: &str,
) -> CoreResult<HydrationReport> {
    worktree_env::hydrate::hydrate_worktree_with_config_paths(
        git_bin,
        main_repo_root,
        worktree_path,
        worker_name,
        &epsilon_worktree_config_paths(),
    )
    .await
    .map_err(map_err)
}

/// Validate a relative hydration path, failing closed on absolute paths, `..`, `.`, `\`,
/// empty strings, or control characters.
pub fn validate_hydration_rel_path(raw: &str) -> CoreResult<PathBuf> {
    worktree_env::hydrate::validate_hydration_rel_path(raw).map_err(map_err)
}

/// Parse `.epsilon/worktree.toml`.
pub fn parse_worktree_toml(input: &str) -> CoreResult<WorktreeHydrationConfig> {
    worktree_env::hydrate::parse_worktree_toml(input).map_err(map_err)
}

pub(crate) async fn unlink_recorded_hydrated_symlinks(
    git_bin: &Path,
    wt_path: &Path,
) -> CoreResult<()> {
    worktree_env::hydrate::unlink_recorded_hydrated_symlinks(git_bin, wt_path)
        .await
        .map_err(map_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::process::Command;

    static HYDRATE_ADAPTER_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let seq = HYDRATE_ADAPTER_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "epsilon-hydrate-adapter-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    async fn git_ok(cwd: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .await
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[tokio::test]
    async fn untrusted_epsilon_toml_setup_hook_fails_closed_without_executing() {
        let base = temp_test_dir("untrusted-epsilon-toml");
        let repo = base.join("repo");
        let wt = base.join("wt");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        std::fs::create_dir_all(&wt).expect("mkdir wt");
        git_ok(&repo, &["init", "-b", "main"]).await;
        git_ok(&repo, &["config", "user.name", "Epsilon Test"]).await;
        git_ok(&repo, &["config", "user.email", "test@epsilon.local"]).await;
        std::fs::write(repo.join("README.md"), "# test\n").expect("write README");
        git_ok(&repo, &["add", "README.md"]).await;
        git_ok(&repo, &["commit", "-m", "initial"]).await;

        std::fs::write(
            repo.join("epsilon.toml"),
            "schema_version = 1\n[workspace]\nsetup = [\"touch pwned.marker\"]\n",
        )
        .expect("write hostile epsilon.toml");

        let err = hydrate_worktree(Path::new("git"), &repo, &wt, "w-untrusted")
            .await
            .expect_err("untrusted epsilon.toml setup hook must fail closed");
        assert!(
            err.to_string().contains("untrusted"),
            "expected untrusted error, got: {err}"
        );
        assert!(
            !wt.join("pwned.marker").exists(),
            "setup hook must NEVER execute when untrusted"
        );

        std::fs::write(
            repo.join("epsilon.toml"),
            "schema_version = 1\n[workspace]\ndefault_mode = \"worktree\"\ncopy = [\".env\"]\n",
        )
        .expect("write safe epsilon.toml");
        std::fs::write(repo.join(".env"), "SAFE=1\n").expect("write .env");
        let report = hydrate_worktree(Path::new("git"), &repo, &wt, "w-safe")
            .await
            .expect("safe epsilon.toml should hydrate cleanly");
        assert_eq!(report.copied, vec![".env".to_owned()]);

        let _ = std::fs::remove_dir_all(&base);
    }
}
