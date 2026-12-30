//! Dirty-checked `git worktree` manager, `.worktreeinclude` + declarative worktree hydration,
//! and fail-closed `direnv` evaluator with linked-worktree trust inheritance.
//!
//! With `--no-default-features`, this crate exposes only pure, deterministic, `wasm32`-clean
//! types (`DirenvMode`, `WorktreeMode`, `DirtyStatus`, `SalvageReport`, `WorkspaceHandle`,
//! `WorktreeConfigPaths`, `WorktreeEnvError`, validators). Enable default feature `os` for the
//! native `git worktree`, hydration, and `direnv` engines.

#![cfg_attr(not(feature = "os"), forbid(unsafe_code))]
#![cfg_attr(feature = "os", deny(unsafe_code))]

#[cfg(feature = "os")]
pub mod direnv;
pub mod error;
#[cfg(feature = "os")]
pub mod git;
#[cfg(feature = "os")]
pub mod hydrate;
#[cfg(feature = "os")]
pub mod non_git;
pub mod types;

#[cfg(feature = "os")]
pub use direnv::{
    DEFAULT_DIRENV_EXPORT_TIMEOUT, DEFAULT_DIRENV_KILL_GRACE_MS, DEFAULT_DIRENV_MAX_ENTRIES,
    DEFAULT_DIRENV_MISSING_BINARY_TTL_MS, DEFAULT_DIRENV_SOFT_TTL_MS,
    DEFAULT_DIRENV_STATUS_TIMEOUT, DirenvConfig, DirenvDelta, DirenvResolution, OsDirenvResolver,
    VerifiedWorktree, detect_verified_linked_worktree, find_direnv_in_path, is_direnv_on_path,
    strip_ansi_escapes,
};
pub use error::{WorktreeEnvError, WorktreeEnvResult};
#[cfg(feature = "os")]
pub use git::{GitWorktreeBackend, WorktreeRoot};
#[cfg(feature = "os")]
pub use hydrate::{
    HYDRATED_SYMLINKS_METADATA_FILE, HydrationReport, NON_COW_DIR_COPY_CAP_BYTES,
    SETUP_COMMAND_TIMEOUT_SECS, WORKTREE_INCLUDE_FILE, WORKTREE_JSON_REL_PATH,
    WORKTREE_TOML_REL_PATH, WorktreeHydrationConfig, hydrate_worktree,
    hydrate_worktree_with_config_paths, parse_worktree_toml, validate_hydration_rel_path,
};
#[cfg(feature = "os")]
pub use non_git::{
    ISOLATED_WORKSPACE_DIR_NAME, MEMORY_DIR_NAME, NON_GIT_BACKEND_NAME, SCOPES_DIR_NAME,
    SCRATCH_ROOT_DIR_NAME, non_git_dirty_status, provision_isolated_workspace,
    provision_scratch_workspace, remove_non_git_workspace, salvage_non_git_workspace,
};
#[cfg(feature = "os")]
pub use types::{
    DefaultProcessGroupTerminator, ProcessGroupTerminator, SystemEnvClock, WorkspaceBackend,
};
pub use types::{
    DirenvMode, DirtyStatus, EnvClock, SalvageReport, WorkspaceHandle, WorktreeConfigPaths,
    WorktreeMode, is_safe_relative_path, validate_base_ref, validate_relative_path,
    validate_worker_name,
};
