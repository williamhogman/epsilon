//! First-class, fail-closed `direnv` environment resolution with pure-FS verified linked git
//! worktree trust inheritance, subprocess isolation, and two-tier bounded in-memory caching with
//! per-key single-flight deduplication (`PR-08`).
//!
//! Security invariants:
//! - NEVER invokes `direnv allow` and NEVER writes to `$XDG_DATA_HOME/direnv/` or `direnv.toml`.
//! - Rejects unallowed (`1`), blocked (`2`), diverged worktree, and symlink-spoofed `.envrc` files
//!   without ever executing `direnv export json`.
//! - Evaluates identical linked-worktree `.envrc` files strictly inside the verified `main_root`
//!   so untrusted worktree `flake.nix` / sibling files cannot smuggle code execution.
//! - Applies ZERO partial environment variables on evaluation error, timeout, or malformed JSON.
//! - Never persists cached environment deltas to disk and never logs environment variable values.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;

use crate::error::{WorktreeEnvError, WorktreeEnvResult};
use crate::types::{DefaultProcessGroupTerminator, DirenvMode, EnvClock, ProcessGroupTerminator};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Default grace window between `SIGTERM` and `SIGKILL` when reaping timed-out `direnv` subprocesses.
pub const DEFAULT_DIRENV_KILL_GRACE_MS: u64 = 500;

/// Default timeout for `direnv status [--json]` probes (5s).
pub const DEFAULT_DIRENV_STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for `direnv export json` evaluations (120s).
pub const DEFAULT_DIRENV_EXPORT_TIMEOUT: Duration = Duration::from_secs(120);

/// Default soft TTL for warm in-memory cache hot hits (30s).
pub const DEFAULT_DIRENV_SOFT_TTL_MS: u64 = 30_000;

/// Short negative-cache TTL when `direnv` is absent from `PATH` (5s).
pub const DEFAULT_DIRENV_MISSING_BINARY_TTL_MS: u64 = 5_000;

/// Default maximum bounded cache entries (LRU-evicted by `last_used_ms`).
pub const DEFAULT_DIRENV_MAX_ENTRIES: usize = 256;

/// Maximum byte size accepted when reading `.git`, `commondir`, or `gitdir` pointer files.
const MAX_GIT_POINTER_BYTES: usize = 4 * 1024;

/// Maximum byte size accepted when reading `.envrc` files for worktree SHA-256 comparison.
const MAX_ENVRC_COMPARE_BYTES: usize = 1024 * 1024;

/// Maximum stdout bytes accepted from `direnv` subprocesses (2 MiB).
const MAX_DIRENV_STDOUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum stderr bytes retained from `direnv` subprocesses (64 KiB).
const MAX_DIRENV_STDERR_BYTES: usize = 64 * 1024;

/// Maximum character length of ANSI-stripped stderr snippets surfaced in errors/notices.
const MAX_NOTICE_STDERR_CHARS: usize = 512;

/// Maximum entries hashed individually inside `direnv/{allow,deny}` before falling back to
/// directory metadata + entry count.
const MAX_DIR_ENTRIES_DIGEST: usize = 256;

/// Common sibling environment definition files included in the cache invalidation fingerprint.
const SIBLING_WATCH_FILES: &[&str] = &[
    "flake.nix",
    "flake.lock",
    "shell.nix",
    "default.nix",
    "devenv.nix",
    "devenv.lock",
    "pyproject.toml",
    "uv.lock",
    ".env",
    ".envrc.local",
    "rust-toolchain",
    "rust-toolchain.toml",
];

/// Configuration for [`OsDirenvResolver`].
#[derive(Debug, Clone)]
pub struct DirenvConfig {
    pub status_timeout: Duration,
    pub export_timeout: Duration,
    pub soft_ttl_ms: u64,
    pub missing_binary_ttl_ms: u64,
    pub max_entries: usize,
    pub kill_grace_ms: u64,
    /// Optional explicit path to the `direnv` executable (primarily for deterministic tests).
    pub direnv_bin: Option<PathBuf>,
    /// Optional override for `XDG_DATA_HOME` (primarily for isolated deterministic tests).
    pub xdg_data_home: Option<PathBuf>,
    /// Optional override for `DIRENV_CONFIG` (primarily for isolated deterministic tests).
    pub direnv_config_dir: Option<PathBuf>,
}

impl Default for DirenvConfig {
    fn default() -> Self {
        Self {
            status_timeout: DEFAULT_DIRENV_STATUS_TIMEOUT,
            export_timeout: DEFAULT_DIRENV_EXPORT_TIMEOUT,
            soft_ttl_ms: DEFAULT_DIRENV_SOFT_TTL_MS,
            missing_binary_ttl_ms: DEFAULT_DIRENV_MISSING_BINARY_TTL_MS,
            max_entries: DEFAULT_DIRENV_MAX_ENTRIES,
            kill_grace_ms: DEFAULT_DIRENV_KILL_GRACE_MS,
            direnv_bin: None,
            xdg_data_home: None,
            direnv_config_dir: None,
        }
    }
}

impl DirenvConfig {
    pub fn with_status_timeout(mut self, timeout: Duration) -> Self {
        self.status_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_export_timeout(mut self, timeout: Duration) -> Self {
        self.export_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_soft_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.soft_ttl_ms = ttl_ms;
        self
    }

    pub fn with_missing_binary_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.missing_binary_ttl_ms = ttl_ms;
        self
    }

    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    pub fn with_kill_grace_ms(mut self, grace_ms: u64) -> Self {
        self.kill_grace_ms = grace_ms.max(1);
        self
    }

    pub fn with_direnv_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.direnv_bin = Some(bin.into());
        self
    }

    pub fn with_xdg_data_home(mut self, dir: impl Into<PathBuf>) -> Self {
        self.xdg_data_home = Some(dir.into());
        self
    }

    pub fn with_direnv_config_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.direnv_config_dir = Some(dir.into());
        self
    }
}

/// Sanitized environment variable delta produced by an allowed `direnv export json` run.
///
/// `Some(value)` sets the variable; `None` unsets it (`env_remove`). All `DIRENV_*` internal
/// variables are stripped from `vars`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirenvDelta {
    pub vars: BTreeMap<String, Option<String>>,
}

/// Outcome of resolving `direnv` for a single `bash` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirenvResolution {
    /// No environment delta applied (mode `Off`, missing binary in `Auto`, no `.envrc`,
    /// or non-fatal `Auto` fallback with an actionable notice).
    Skipped { notice: Option<String> },
    /// Allowed `.envrc` resolved cleanly; apply `delta` before `req.env`.
    Applied { delta: DirenvDelta },
}

/// Pure-FS verified linked git worktree metadata (`O_NOFOLLOW`, zero `git` subprocesses).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWorktree {
    pub worktree_root: PathBuf,
    pub main_root: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowedState {
    Allowed,
    Unallowed,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DirenvStatus {
    NotFound,
    Found {
        rc_path: PathBuf,
        allowed: AllowedState,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SavedDirenvEnv {
    dir: Option<String>,
    file: Option<String>,
    diff: Option<String>,
    watches: Option<String>,
}

impl SavedDirenvEnv {
    fn is_present(&self) -> bool {
        self.dir.is_some() && self.file.is_some() && self.diff.is_some() && self.watches.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    eval_dir: PathBuf,
    rc_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStatFp {
    exists: bool,
    is_symlink: bool,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    ctime_sec: i64,
    ctime_nsec: u32,
    ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirTrustFp {
    stat: FileStatFp,
    entry_count: usize,
    entries_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustConfigFp {
    allow_dir: DirTrustFp,
    deny_dir: DirTrustFp,
    direnv_toml: FileStatFp,
    config_toml: FileStatFp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheFingerprint {
    rc_stat: FileStatFp,
    sibling_stats: Vec<FileStatFp>,
    trust_config: TrustConfigFp,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    delta: DirenvDelta,
    saved_env: SavedDirenvEnv,
    fingerprint: CacheFingerprint,
    verified_at_ms: u64,
    last_used_ms: u64,
}

#[derive(Debug, Clone)]
enum CwdBinding {
    Positive {
        key: CacheKey,
        /// Present when `canon_cwd` is in a linked worktree that had its own `.envrc` matching
        /// `main_root`'s `.envrc`. If this file's stat changes, hot hit must miss immediately.
        worktree_rc: Option<(PathBuf, FileStatFp)>,
        /// Optional `.git` pointer file stat so modifying/removing `<wt>/.git` invalidates immediately.
        dot_git_stat: Option<(PathBuf, FileStatFp)>,
        /// Intermediate ancestor directories from `canon_cwd` up to (excluding) the matched rc's
        /// parent dir in `canon_cwd`'s tree (inclusive of `worktree_root` for the gitignored-main
        /// `NotFound` case). If `.envrc` or `.env` appears in any of these dirs, hot hit misses.
        absent_closer_ancestors: Vec<PathBuf>,
        /// Per-binding trust/config fingerprint verified independently of `CacheEntry.fingerprint`
        /// so a cache refresh from `main_root` can NEVER silently revalidate an explicitly
        /// `direnv block`ed linked worktree.
        trust_config_fp: Box<TrustConfigFp>,
        /// Per-binding verification timestamp checked independently against `soft_ttl_ms`.
        verified_at_ms: u64,
        last_used_ms: u64,
    },
    NoEnvrc {
        /// Ancestor directories (both cwd ancestors and, for verified worktrees, main_root
        /// ancestors) verified to have no `.envrc` / `.env`.
        checked_dirs: Vec<PathBuf>,
        /// Optional `.git` pointer file stat so adding/changing a worktree invalidates.
        dot_git_stat: Option<(PathBuf, FileStatFp)>,
        verified_at_ms: u64,
        last_used_ms: u64,
    },
}

#[derive(Debug, Default)]
struct ResolverCache {
    entries: BTreeMap<CacheKey, CacheEntry>,
    cwd_index: BTreeMap<PathBuf, CwdBinding>,
    /// Cached `direnv` binary lookup: `(resolved_bin, checked_at_ms)`.
    binary_cache: Option<(Option<PathBuf>, u64)>,
}

enum TrustPlan {
    NoEnvrc {
        checked_dirs: Vec<PathBuf>,
        dot_git_stat: Option<(PathBuf, FileStatFp)>,
    },
    Unallowed {
        rc_path: PathBuf,
    },
    Blocked {
        rc_path: PathBuf,
    },
    WorktreeDiverged {
        worktree_rc: PathBuf,
        main_rc: PathBuf,
    },
    Evaluate {
        eval_dir: PathBuf,
        rc_path: PathBuf,
        worktree_rc: Option<(PathBuf, FileStatFp)>,
        dot_git_stat: Option<(PathBuf, FileStatFp)>,
        absent_closer_ancestors: Vec<PathBuf>,
    },
}

enum SubprocessFailure {
    Spawn(String),
    Timeout {
        timeout: Duration,
        stderr_snippet: String,
    },
    StdoutOverflow,
    StreamError(String),
}

struct SubprocessOutput {
    exit_code: Option<i32>,
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Fail-closed, caching, single-flight `direnv` resolver.
pub struct OsDirenvResolver {
    config: DirenvConfig,
    clock: Arc<dyn EnvClock>,
    terminator: Arc<dyn ProcessGroupTerminator>,
    cache: StdMutex<ResolverCache>,
    single_flight: StdMutex<BTreeMap<CacheKey, Weak<AsyncMutex<()>>>>,
}

impl std::fmt::Debug for OsDirenvResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsDirenvResolver")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OsDirenvResolver {
    pub fn new(config: DirenvConfig, clock: Arc<dyn EnvClock>) -> Self {
        Self {
            config,
            clock,
            terminator: Arc::new(DefaultProcessGroupTerminator),
            cache: StdMutex::new(ResolverCache::default()),
            single_flight: StdMutex::new(BTreeMap::new()),
        }
    }

    /// Override the process-group termination hook used on timeout or stdout overflow.
    pub fn with_process_group_terminator(
        mut self,
        terminator: Arc<dyn ProcessGroupTerminator>,
    ) -> Self {
        self.terminator = terminator;
        self
    }

    pub fn config(&self) -> &DirenvConfig {
        &self.config
    }

    /// Return `true` iff a usable `direnv` executable is currently available.
    pub fn is_available(&self) -> bool {
        self.resolve_direnv_binary().is_some()
    }

    /// Resolve `direnv` environment delta for a `bash` invocation in `cwd` under `mode`.
    pub async fn resolve(
        &self,
        cwd: &Path,
        mode: DirenvMode,
    ) -> WorktreeEnvResult<DirenvResolution> {
        if mode == DirenvMode::Off {
            return Ok(DirenvResolution::Skipped { notice: None });
        }

        let Some(bin) = self.resolve_direnv_binary() else {
            return match mode {
                DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
                DirenvMode::Auto => Ok(DirenvResolution::Skipped { notice: None }),
                DirenvMode::On => Err(WorktreeEnvError::Process(
                    "direnv mode is 'on', but 'direnv' executable was not found on PATH".to_owned(),
                )),
            };
        };

        let canon_cwd = match std::fs::canonicalize(cwd) {
            Ok(p) => p,
            Err(err) => {
                return match mode {
                    DirenvMode::Off | DirenvMode::Auto => {
                        Ok(DirenvResolution::Skipped { notice: None })
                    }
                    DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                        "direnv failed to resolve working directory '{}': {err}",
                        cwd.display()
                    ))),
                };
            }
        };

        let now_ms = self.clock.now_ms();

        // 1. Hot-hit fast path: zero subprocesses (<0.1 ms) when within soft TTL and fingerprint matches.
        if let Some(hit) = self.try_hot_hit(&canon_cwd, now_ms) {
            return Ok(hit);
        }

        // 2. Slow path: verify trust plan (direnv status + pure-FS verified linked worktree check).
        let plan = match self.compute_trust_plan(&bin, &canon_cwd).await {
            Ok(plan) => plan,
            Err(reason) => return self.handle_eval_failure(mode, &canon_cwd, &reason),
        };

        match plan {
            TrustPlan::NoEnvrc {
                checked_dirs,
                dot_git_stat,
            } => {
                self.record_no_envrc(&canon_cwd, checked_dirs, dot_git_stat, self.clock.now_ms());
                Ok(DirenvResolution::Skipped { notice: None })
            }
            TrustPlan::Unallowed { rc_path } => {
                self.evict_rc_path(&canon_cwd, &rc_path);
                let rc_dir = rc_path
                    .parent()
                    .unwrap_or(Path::new("."))
                    .display()
                    .to_string();
                let rc_disp = rc_path.display();
                match mode {
                    DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
                    DirenvMode::Auto => Ok(DirenvResolution::Skipped {
                        notice: Some(format!(
                            "[epsilon direnv] skipped unallowed {rc_disp} (run `direnv allow {rc_dir}` to trust it)"
                        )),
                    }),
                    DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                        "direnv refused unallowed {rc_disp} (run `direnv allow {rc_dir}` to trust it)"
                    ))),
                }
            }
            TrustPlan::Blocked { rc_path } => {
                self.evict_rc_path(&canon_cwd, &rc_path);
                let rc_dir = rc_path
                    .parent()
                    .unwrap_or(Path::new("."))
                    .display()
                    .to_string();
                let rc_disp = rc_path.display();
                match mode {
                    DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
                    DirenvMode::Auto => Ok(DirenvResolution::Skipped {
                        notice: Some(format!(
                            "[epsilon direnv] skipped blocked {rc_disp} (run `direnv allow {rc_dir}` to unblock it)"
                        )),
                    }),
                    DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                        "direnv refused blocked {rc_disp} (run `direnv allow {rc_dir}` to unblock it)"
                    ))),
                }
            }
            TrustPlan::WorktreeDiverged {
                worktree_rc,
                main_rc,
            } => {
                self.evict_rc_path(&canon_cwd, &worktree_rc);
                let wt_dir = worktree_rc
                    .parent()
                    .unwrap_or(Path::new("."))
                    .display()
                    .to_string();
                let wt_disp = worktree_rc.display();
                let main_disp = main_rc.display();
                match mode {
                    DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
                    DirenvMode::Auto => Ok(DirenvResolution::Skipped {
                        notice: Some(format!(
                            "[epsilon direnv] skipped diverged worktree {wt_disp} (differs from main repo {main_disp}; run `direnv allow {wt_dir}` after reviewing)"
                        )),
                    }),
                    DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                        "direnv refused diverged worktree {wt_disp} (differs from main repo {main_disp}; run `direnv allow {wt_dir}` after reviewing)"
                    ))),
                }
            }
            TrustPlan::Evaluate {
                eval_dir,
                rc_path,
                worktree_rc,
                dot_git_stat,
                absent_closer_ancestors,
            } => {
                let key = CacheKey {
                    eval_dir: eval_dir.clone(),
                    rc_path: rc_path.clone(),
                };
                // Acquire per-key single-flight lock so N parallel workers on a cold cache or
                // expired TTL invoke `direnv export json` strictly once.
                let sf_lock = self.single_flight_lock(&key);
                let _sf_guard = sf_lock.lock().await;

                let current_now = self.clock.now_ms();
                let current_fp = self.compute_cache_fingerprint(&rc_path);

                // Re-check cache under single-flight lock: another caller may have just populated it!
                let existing_saved = {
                    let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(entry) = guard.entries.get_mut(&key) {
                        let within_ttl = current_now.saturating_sub(entry.verified_at_ms)
                            < self.config.soft_ttl_ms;
                        if within_ttl && entry.fingerprint == current_fp {
                            entry.last_used_ms = current_now;
                            let delta = entry.delta.clone();
                            insert_cwd_binding_locked(
                                &mut guard.cwd_index,
                                canon_cwd.clone(),
                                CwdBinding::Positive {
                                    key: key.clone(),
                                    worktree_rc,
                                    dot_git_stat,
                                    absent_closer_ancestors,
                                    trust_config_fp: Box::new(current_fp.trust_config.clone()),
                                    verified_at_ms: current_now,
                                    last_used_ms: current_now,
                                },
                                self.config.max_entries,
                            );
                            return Ok(DirenvResolution::Applied { delta });
                        }
                        if entry.saved_env.is_present() {
                            Some((entry.delta.clone(), entry.saved_env.clone()))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                // Re-verify status under single-flight lock before revalidating/exporting so a
                // concurrent `direnv block`/`direnv deny` immediately evicts and never serves stale env.
                match self.probe_status(&bin, &eval_dir).await {
                    Ok(DirenvStatus::Found {
                        rc_path: fresh_rc,
                        allowed: AllowedState::Allowed,
                    }) if canonicalize_or_keep(&fresh_rc) == rc_path => {}
                    Ok(DirenvStatus::Found {
                        rc_path: fresh_rc,
                        allowed: AllowedState::Blocked,
                    }) => {
                        self.evict_rc_path(&canon_cwd, &rc_path);
                        let rc_dir = fresh_rc
                            .parent()
                            .unwrap_or(Path::new("."))
                            .display()
                            .to_string();
                        return match mode {
                            DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
                            DirenvMode::Auto => Ok(DirenvResolution::Skipped {
                                notice: Some(format!(
                                    "[epsilon direnv] skipped blocked {} (run `direnv allow {rc_dir}` to unblock it)",
                                    fresh_rc.display()
                                )),
                            }),
                            DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                                "direnv refused blocked {} (run `direnv allow {rc_dir}` to unblock it)",
                                fresh_rc.display()
                            ))),
                        };
                    }
                    Ok(DirenvStatus::Found {
                        rc_path: fresh_rc,
                        allowed: AllowedState::Unallowed,
                    }) => {
                        self.evict_rc_path(&canon_cwd, &rc_path);
                        let rc_dir = fresh_rc
                            .parent()
                            .unwrap_or(Path::new("."))
                            .display()
                            .to_string();
                        return match mode {
                            DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
                            DirenvMode::Auto => Ok(DirenvResolution::Skipped {
                                notice: Some(format!(
                                    "[epsilon direnv] skipped unallowed {} (run `direnv allow {rc_dir}` to trust it)",
                                    fresh_rc.display()
                                )),
                            }),
                            DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                                "direnv refused unallowed {} (run `direnv allow {rc_dir}` to trust it)",
                                fresh_rc.display()
                            ))),
                        };
                    }
                    Ok(DirenvStatus::NotFound) | Ok(DirenvStatus::Found { .. }) => {
                        self.evict_rc_path(&canon_cwd, &rc_path);
                        return Ok(DirenvResolution::Skipped { notice: None });
                    }
                    Err(reason) => {
                        self.evict_rc_path(&canon_cwd, &rc_path);
                        return self.handle_eval_failure(mode, &rc_path, &reason);
                    }
                }

                // If we have saved `DIRENV_*` state from an expired/changed entry, attempt fast
                // revalidation first: empty stdout means nothing changed -> bump `verified_at_ms`.
                if let Some((cached_delta, saved_env)) = existing_saved {
                    match self
                        .run_export_json(&bin, &eval_dir, Some(&saved_env))
                        .await
                    {
                        Ok(ExportOutcome::Unchanged) => {
                            let verified_at = self.clock.now_ms();
                            let refreshed_fp = self.compute_cache_fingerprint(&rc_path);
                            let binding_trust_fp = refreshed_fp.trust_config.clone();
                            let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                            if let Some(entry) = guard.entries.get_mut(&key) {
                                entry.fingerprint = refreshed_fp;
                                entry.verified_at_ms = verified_at;
                                entry.last_used_ms = verified_at;
                            }
                            insert_cwd_binding_locked(
                                &mut guard.cwd_index,
                                canon_cwd,
                                CwdBinding::Positive {
                                    key,
                                    worktree_rc,
                                    dot_git_stat,
                                    absent_closer_ancestors,
                                    trust_config_fp: Box::new(binding_trust_fp),
                                    verified_at_ms: verified_at,
                                    last_used_ms: verified_at,
                                },
                                self.config.max_entries,
                            );
                            return Ok(DirenvResolution::Applied {
                                delta: cached_delta,
                            });
                        }
                        Ok(ExportOutcome::Changed(_)) => {
                            // Fall through to a clean full `direnv export json` below.
                        }
                        Err(reason) => {
                            self.evict_rc_path(&canon_cwd, &rc_path);
                            return self.handle_eval_failure(mode, &rc_path, &reason);
                        }
                    }
                }

                // Clean full evaluation (`DIRENV_*` stripped).
                match self.run_export_json(&bin, &eval_dir, None).await {
                    Ok(ExportOutcome::Changed((delta, saved_env))) => {
                        let verified_at = self.clock.now_ms();
                        let fresh_fp = self.compute_cache_fingerprint(&rc_path);
                        let binding_trust_fp = fresh_fp.trust_config.clone();
                        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                        insert_cache_entry_locked(
                            &mut guard.entries,
                            key.clone(),
                            CacheEntry {
                                delta: delta.clone(),
                                saved_env,
                                fingerprint: fresh_fp,
                                verified_at_ms: verified_at,
                                last_used_ms: verified_at,
                            },
                            self.config.max_entries,
                        );
                        insert_cwd_binding_locked(
                            &mut guard.cwd_index,
                            canon_cwd,
                            CwdBinding::Positive {
                                key,
                                worktree_rc,
                                dot_git_stat,
                                absent_closer_ancestors,
                                trust_config_fp: Box::new(binding_trust_fp),
                                verified_at_ms: verified_at,
                                last_used_ms: verified_at,
                            },
                            self.config.max_entries,
                        );
                        Ok(DirenvResolution::Applied { delta })
                    }
                    Ok(ExportOutcome::Unchanged) => {
                        // Clean full export with no `DIRENV_*` producing empty stdout means an
                        // empty delta (valid for an allowed `.envrc` that exports no changes).
                        let delta = DirenvDelta::default();
                        let verified_at = self.clock.now_ms();
                        let fresh_fp = self.compute_cache_fingerprint(&rc_path);
                        let binding_trust_fp = fresh_fp.trust_config.clone();
                        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                        insert_cache_entry_locked(
                            &mut guard.entries,
                            key.clone(),
                            CacheEntry {
                                delta: delta.clone(),
                                saved_env: SavedDirenvEnv::default(),
                                fingerprint: fresh_fp,
                                verified_at_ms: verified_at,
                                last_used_ms: verified_at,
                            },
                            self.config.max_entries,
                        );
                        insert_cwd_binding_locked(
                            &mut guard.cwd_index,
                            canon_cwd,
                            CwdBinding::Positive {
                                key,
                                worktree_rc,
                                dot_git_stat,
                                absent_closer_ancestors,
                                trust_config_fp: Box::new(binding_trust_fp),
                                verified_at_ms: verified_at,
                                last_used_ms: verified_at,
                            },
                            self.config.max_entries,
                        );
                        Ok(DirenvResolution::Applied { delta })
                    }
                    Err(reason) => {
                        self.evict_rc_path(&canon_cwd, &rc_path);
                        self.handle_eval_failure(mode, &rc_path, &reason)
                    }
                }
            }
        }
    }

    fn handle_eval_failure(
        &self,
        mode: DirenvMode,
        target: &Path,
        reason: &str,
    ) -> WorktreeEnvResult<DirenvResolution> {
        match mode {
            DirenvMode::Off => Ok(DirenvResolution::Skipped { notice: None }),
            DirenvMode::Auto => Ok(DirenvResolution::Skipped {
                notice: Some(format!(
                    "[epsilon direnv] failed to evaluate {}: {reason} (running with clean base environment)",
                    target.display()
                )),
            }),
            DirenvMode::On => Err(WorktreeEnvError::Process(format!(
                "direnv evaluation failed for {}: {reason}",
                target.display()
            ))),
        }
    }

    fn resolve_direnv_binary(&self) -> Option<PathBuf> {
        let now_ms = self.clock.now_ms();
        {
            let guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((ref cached_bin, checked_at)) = guard.binary_cache {
                match cached_bin {
                    Some(path) if is_executable_file(path) => return Some(path.clone()),
                    None if now_ms.saturating_sub(checked_at)
                        < self.config.missing_binary_ttl_ms =>
                    {
                        return None;
                    }
                    _ => {}
                }
            }
        }

        let found = match &self.config.direnv_bin {
            Some(explicit) => is_executable_file(explicit).then(|| explicit.clone()),
            None => find_direnv_in_path(std::env::var_os("PATH").as_deref()),
        };

        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.binary_cache = Some((found.clone(), now_ms));
        found
    }

    fn try_hot_hit(&self, canon_cwd: &Path, now_ms: u64) -> Option<DirenvResolution> {
        let binding = {
            let guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            guard.cwd_index.get(canon_cwd).cloned()?
        };

        match binding {
            CwdBinding::NoEnvrc {
                checked_dirs,
                dot_git_stat,
                verified_at_ms,
                ..
            } => {
                if now_ms.saturating_sub(verified_at_ms) >= self.config.soft_ttl_ms {
                    return None;
                }
                if let Some((ref dot_git_path, ref prev_fp)) = dot_git_stat
                    && stat_file_fp(dot_git_path) != *prev_fp
                {
                    return None;
                }
                for dir in &checked_dirs {
                    if std::fs::symlink_metadata(dir.join(".envrc")).is_ok()
                        || std::fs::symlink_metadata(dir.join(".env")).is_ok()
                    {
                        return None;
                    }
                }
                let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(CwdBinding::NoEnvrc { last_used_ms, .. }) =
                    guard.cwd_index.get_mut(canon_cwd)
                {
                    *last_used_ms = now_ms;
                }
                Some(DirenvResolution::Skipped { notice: None })
            }
            CwdBinding::Positive {
                key,
                worktree_rc,
                dot_git_stat,
                absent_closer_ancestors,
                trust_config_fp,
                verified_at_ms,
                ..
            } => {
                if now_ms.saturating_sub(verified_at_ms) >= self.config.soft_ttl_ms {
                    return None;
                }
                if let Some((ref dot_git_path, ref prev_git_fp)) = dot_git_stat
                    && stat_file_fp(dot_git_path) != *prev_git_fp
                {
                    return None;
                }
                if let Some((ref wt_rc_path, ref prev_wt_fp)) = worktree_rc
                    && stat_file_fp(wt_rc_path) != *prev_wt_fp
                {
                    return None;
                }
                for dir in &absent_closer_ancestors {
                    if std::fs::symlink_metadata(dir.join(".envrc")).is_ok()
                        || std::fs::symlink_metadata(dir.join(".env")).is_ok()
                    {
                        return None;
                    }
                }

                let current_fp = self.compute_cache_fingerprint(&key.rc_path);
                // Verify per-binding trust/config fingerprint independently of `CacheEntry` so a
                // refresh from `main_root` can NEVER silently revalidate an explicitly blocked worktree.
                if current_fp.trust_config != *trust_config_fp {
                    return None;
                }

                let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                let delta = {
                    let entry = guard.entries.get_mut(&key)?;
                    if now_ms.saturating_sub(entry.verified_at_ms) >= self.config.soft_ttl_ms {
                        return None;
                    }
                    if entry.fingerprint != current_fp {
                        return None;
                    }
                    entry.last_used_ms = now_ms;
                    entry.delta.clone()
                };
                if let Some(CwdBinding::Positive { last_used_ms, .. }) =
                    guard.cwd_index.get_mut(canon_cwd)
                {
                    *last_used_ms = now_ms;
                }
                Some(DirenvResolution::Applied { delta })
            }
        }
    }

    fn record_no_envrc(
        &self,
        canon_cwd: &Path,
        checked_dirs: Vec<PathBuf>,
        dot_git_stat: Option<(PathBuf, FileStatFp)>,
        now_ms: u64,
    ) {
        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        insert_cwd_binding_locked(
            &mut guard.cwd_index,
            canon_cwd.to_path_buf(),
            CwdBinding::NoEnvrc {
                checked_dirs,
                dot_git_stat,
                verified_at_ms: now_ms,
                last_used_ms: now_ms,
            },
            self.config.max_entries,
        );
    }

    fn evict_rc_path(&self, canon_cwd: &Path, rc_path: &Path) {
        let canon_rc = canonicalize_or_keep(rc_path);
        let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.cwd_index.remove(canon_cwd);
        guard.entries.retain(|k, _| k.rc_path != canon_rc);
        guard.cwd_index.retain(|_, binding| match binding {
            CwdBinding::Positive {
                key, worktree_rc, ..
            } => {
                key.rc_path != canon_rc
                    && worktree_rc
                        .as_ref()
                        .is_none_or(|(wt_p, _)| canonicalize_or_keep(wt_p) != canon_rc)
            }
            CwdBinding::NoEnvrc { .. } => true,
        });
    }

    fn single_flight_lock(&self, key: &CacheKey) -> Arc<AsyncMutex<()>> {
        let mut map = self.single_flight.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(weak) = map.get(key)
            && let Some(existing) = weak.upgrade()
        {
            return existing;
        }
        map.retain(|_, w| w.strong_count() > 0);
        let lock = Arc::new(AsyncMutex::new(()));
        map.insert(key.clone(), Arc::downgrade(&lock));
        lock
    }

    async fn compute_trust_plan(&self, bin: &Path, canon_cwd: &Path) -> Result<TrustPlan, String> {
        let worktree = detect_verified_linked_worktree(canon_cwd);
        let status = self.probe_status(bin, canon_cwd).await?;

        match status {
            DirenvStatus::Found {
                rc_path,
                allowed: AllowedState::Blocked,
            } => Ok(TrustPlan::Blocked { rc_path }),
            DirenvStatus::Found {
                rc_path,
                allowed: AllowedState::Allowed,
            } => {
                let canon_rc = canonicalize_or_keep(&rc_path);
                let absent_closer_ancestors = rc_path
                    .parent()
                    .map(canonicalize_or_keep)
                    .map(|rc_parent| collect_ancestors_before(canon_cwd, &rc_parent))
                    .unwrap_or_default();
                let dot_git_stat = worktree.as_ref().map(|wt| {
                    let p = wt.worktree_root.join(".git");
                    let fp = stat_file_fp(&p);
                    (p, fp)
                });
                Ok(TrustPlan::Evaluate {
                    eval_dir: canon_cwd.to_path_buf(),
                    rc_path: canon_rc,
                    worktree_rc: None,
                    dot_git_stat,
                    absent_closer_ancestors,
                })
            }
            DirenvStatus::Found {
                rc_path,
                allowed: AllowedState::Unallowed,
            } => {
                let Some(ref wt) = worktree else {
                    return Ok(TrustPlan::Unallowed { rc_path });
                };

                // Check whether `rc_path` lives inside `worktree_root` (without following symlinks
                // on the `.envrc` file itself).
                let Ok(rel_rc) = relative_path_inside_root(&rc_path, &wt.worktree_root) else {
                    return Ok(TrustPlan::Unallowed { rc_path });
                };
                let rel_rc_dir = rel_rc.parent().unwrap_or(Path::new(""));
                let rel_cwd = canon_cwd
                    .strip_prefix(&wt.worktree_root)
                    .unwrap_or(Path::new(""));
                let main_eval_dir = resolve_main_eval_dir(&wt.main_root, rel_cwd, rel_rc_dir);

                let main_status = self.probe_status(bin, &main_eval_dir).await?;
                match main_status {
                    DirenvStatus::Found {
                        rc_path: main_rc_path,
                        allowed: AllowedState::Allowed,
                    } => {
                        let Ok(main_rel_rc) =
                            relative_path_inside_root(&main_rc_path, &wt.main_root)
                        else {
                            return Ok(TrustPlan::Unallowed { rc_path });
                        };
                        if main_rel_rc != rel_rc {
                            return Ok(TrustPlan::Unallowed { rc_path });
                        }

                        // Read BOTH `.envrc` files with `O_NOFOLLOW` (reject symlinks, <= 1 MiB)
                        // and compare SHA-256 digests before inheriting trust.
                        let wt_bytes = match read_regular_file_nofollow_bounded(
                            &rc_path,
                            MAX_ENVRC_COMPARE_BYTES,
                        ) {
                            Ok(b) => b,
                            Err(_) => return Ok(TrustPlan::Unallowed { rc_path }),
                        };
                        let main_bytes = match read_regular_file_nofollow_bounded(
                            &main_rc_path,
                            MAX_ENVRC_COMPARE_BYTES,
                        ) {
                            Ok(b) => b,
                            Err(_) => return Ok(TrustPlan::Unallowed { rc_path }),
                        };

                        if sha256(&wt_bytes) == sha256(&main_bytes) {
                            let wt_fp = stat_file_fp(&rc_path);
                            let canon_main_rc = canonicalize_or_keep(&main_rc_path);
                            let absent_closer_ancestors = rc_path
                                .parent()
                                .map(canonicalize_or_keep)
                                .map(|rc_parent| collect_ancestors_before(canon_cwd, &rc_parent))
                                .unwrap_or_default();
                            let dot_git_path = wt.worktree_root.join(".git");
                            let dot_git_fp = stat_file_fp(&dot_git_path);
                            Ok(TrustPlan::Evaluate {
                                eval_dir: main_eval_dir,
                                rc_path: canon_main_rc,
                                worktree_rc: Some((rc_path, wt_fp)),
                                dot_git_stat: Some((dot_git_path, dot_git_fp)),
                                absent_closer_ancestors,
                            })
                        } else {
                            Ok(TrustPlan::WorktreeDiverged {
                                worktree_rc: rc_path,
                                main_rc: main_rc_path,
                            })
                        }
                    }
                    _ => Ok(TrustPlan::Unallowed { rc_path }),
                }
            }
            DirenvStatus::NotFound => {
                if let Some(ref wt) = worktree {
                    let rel_cwd = canon_cwd
                        .strip_prefix(&wt.worktree_root)
                        .unwrap_or(Path::new(""));
                    let main_eval_dir =
                        resolve_main_eval_dir(&wt.main_root, rel_cwd, Path::new(""));
                    let main_status = self.probe_status(bin, &main_eval_dir).await?;
                    if let DirenvStatus::Found {
                        rc_path: main_rc_path,
                        allowed: AllowedState::Allowed,
                    } = main_status
                        && relative_path_inside_root(&main_rc_path, &wt.main_root).is_ok()
                    {
                        let mut absent_closer_ancestors =
                            collect_ancestors_within(canon_cwd, &wt.worktree_root);
                        if let Some(main_rc_parent) =
                            main_rc_path.parent().map(canonicalize_or_keep)
                        {
                            for anc in collect_ancestors_before(&main_eval_dir, &main_rc_parent) {
                                if !absent_closer_ancestors.iter().any(|p| p == &anc) {
                                    absent_closer_ancestors.push(anc);
                                }
                            }
                        }
                        let dot_git_path = wt.worktree_root.join(".git");
                        let dot_git_fp = stat_file_fp(&dot_git_path);
                        let canon_main_rc = canonicalize_or_keep(&main_rc_path);
                        return Ok(TrustPlan::Evaluate {
                            eval_dir: main_eval_dir,
                            rc_path: canon_main_rc,
                            worktree_rc: None,
                            dot_git_stat: Some((dot_git_path, dot_git_fp)),
                            absent_closer_ancestors,
                        });
                    }
                    let mut checked_dirs: Vec<PathBuf> =
                        canon_cwd.ancestors().map(Path::to_path_buf).collect();
                    for anc in main_eval_dir.ancestors() {
                        if !checked_dirs.iter().any(|p| p == anc) {
                            checked_dirs.push(anc.to_path_buf());
                        }
                    }
                    let dot_git_path = wt.worktree_root.join(".git");
                    let dot_git_fp = stat_file_fp(&dot_git_path);
                    return Ok(TrustPlan::NoEnvrc {
                        checked_dirs,
                        dot_git_stat: Some((dot_git_path, dot_git_fp)),
                    });
                }

                let checked_dirs: Vec<PathBuf> =
                    canon_cwd.ancestors().map(Path::to_path_buf).collect();
                let dot_git_stat = find_nearest_dot_git(canon_cwd).map(|p| {
                    let fp = stat_file_fp(&p);
                    (p, fp)
                });
                Ok(TrustPlan::NoEnvrc {
                    checked_dirs,
                    dot_git_stat,
                })
            }
        }
    }

    async fn probe_status(&self, bin: &Path, dir: &Path) -> Result<DirenvStatus, String> {
        let json_out = match self
            .run_direnv_subprocess(
                bin,
                &["status", "--json"],
                dir,
                self.config.status_timeout,
                None,
            )
            .await
        {
            Ok(out) => out,
            Err(SubprocessFailure::Timeout {
                timeout,
                stderr_snippet,
            }) => {
                return Err(format_timeout_error(
                    "direnv status",
                    timeout,
                    &stderr_snippet,
                ));
            }
            Err(SubprocessFailure::Spawn(msg) | SubprocessFailure::StreamError(msg)) => {
                return Err(msg);
            }
            Err(SubprocessFailure::StdoutOverflow) => {
                return Err("direnv status output exceeded 2 MiB limit".to_owned());
            }
        };

        if json_out.success {
            return parse_status_json(&json_out.stdout);
        }

        // Fallback for older `direnv < 2.33` that did not support `status --json`.
        let text_out = match self
            .run_direnv_subprocess(bin, &["status"], dir, self.config.status_timeout, None)
            .await
        {
            Ok(out) => out,
            Err(SubprocessFailure::Timeout {
                timeout,
                stderr_snippet,
            }) => {
                return Err(format_timeout_error(
                    "direnv status",
                    timeout,
                    &stderr_snippet,
                ));
            }
            Err(SubprocessFailure::Spawn(msg) | SubprocessFailure::StreamError(msg)) => {
                return Err(msg);
            }
            Err(SubprocessFailure::StdoutOverflow) => {
                return Err("direnv status output exceeded 2 MiB limit".to_owned());
            }
        };

        if !text_out.success {
            let stderr_clean = format_stderr_snippet(&text_out.stderr);
            let code_desc = text_out
                .exit_code
                .map_or_else(|| "signal".to_owned(), |c| c.to_string());
            return if stderr_clean.is_empty() {
                Err(format!("direnv status exited with code {code_desc}"))
            } else {
                Err(format!(
                    "direnv status exited with code {code_desc}: {stderr_clean}"
                ))
            };
        }

        parse_status_legacy_text(&text_out.stdout)
    }

    async fn run_export_json(
        &self,
        bin: &Path,
        dir: &Path,
        reval_env: Option<&SavedDirenvEnv>,
    ) -> Result<ExportOutcome, String> {
        let out = match self
            .run_direnv_subprocess(
                bin,
                &["export", "json"],
                dir,
                self.config.export_timeout,
                reval_env,
            )
            .await
        {
            Ok(out) => out,
            Err(SubprocessFailure::Timeout {
                timeout,
                stderr_snippet,
            }) => {
                return Err(format_timeout_error(
                    "direnv export json",
                    timeout,
                    &stderr_snippet,
                ));
            }
            Err(SubprocessFailure::Spawn(msg) | SubprocessFailure::StreamError(msg)) => {
                return Err(msg);
            }
            Err(SubprocessFailure::StdoutOverflow) => {
                return Err("direnv export json output exceeded 2 MiB limit".to_owned());
            }
        };

        if !out.success {
            let stderr_clean = format_stderr_snippet(&out.stderr);
            let code_desc = out
                .exit_code
                .map_or_else(|| "signal".to_owned(), |c| c.to_string());
            return if stderr_clean.is_empty() {
                Err(format!("direnv export json exited with code {code_desc}"))
            } else {
                Err(format!(
                    "direnv export json exited with code {code_desc}: {stderr_clean}"
                ))
            };
        }

        if out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(ExportOutcome::Unchanged);
        }

        let parsed = parse_direnv_export_json(&out.stdout)?;
        Ok(ExportOutcome::Changed(parsed))
    }

    async fn run_direnv_subprocess(
        &self,
        bin: &Path,
        args: &[&str],
        cwd: &Path,
        timeout: Duration,
        extra_direnv_env: Option<&SavedDirenvEnv>,
    ) -> Result<SubprocessOutput, SubprocessFailure> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        for (k, _) in std::env::vars_os() {
            if let Some(s) = k.to_str()
                && (s.starts_with("EPSILON_")
                    || matches!(
                        s,
                        "DIRENV_DIR"
                            | "DIRENV_FILE"
                            | "DIRENV_DIFF"
                            | "DIRENV_WATCHES"
                            | "DIRENV_ACTIVE"
                    ))
            {
                cmd.env_remove(&k);
            }
        }

        cmd.env("DIRENV_LOG_FORMAT", "");
        if let Some(ref xdg) = self.config.xdg_data_home {
            cmd.env("XDG_DATA_HOME", xdg);
        }
        if let Some(ref cfg_dir) = self.config.direnv_config_dir {
            cmd.env("DIRENV_CONFIG", cfg_dir);
        }
        if let Some(saved) = extra_direnv_env {
            if let Some(ref v) = saved.dir {
                cmd.env("DIRENV_DIR", v);
            }
            if let Some(ref v) = saved.file {
                cmd.env("DIRENV_FILE", v);
            }
            if let Some(ref v) = saved.diff {
                cmd.env("DIRENV_DIFF", v);
            }
            if let Some(ref v) = saved.watches {
                cmd.env("DIRENV_WATCHES", v);
            }
        }

        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd
            .spawn()
            .map_err(|err| SubprocessFailure::Spawn(format!("failed to spawn direnv: {err}")))?;
        let pgid = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .unwrap_or(0);

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let mut stdout_task = tokio::spawn(async move {
            match stdout_pipe {
                Some(pipe) => read_bounded_stream(pipe, MAX_DIRENV_STDOUT_BYTES, false).await,
                None => (Vec::new(), false),
            }
        });
        let mut stderr_task = tokio::spawn(async move {
            match stderr_pipe {
                Some(pipe) => read_bounded_stream(pipe, MAX_DIRENV_STDERR_BYTES, true).await,
                None => (Vec::new(), false),
            }
        });

        match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => {
                let (stdout, stdout_overflow) =
                    match tokio::time::timeout(Duration::from_secs(1), &mut stdout_task).await {
                        Ok(Ok(res)) => res,
                        Ok(Err(join_err)) => {
                            if pgid > 0 {
                                self.terminator
                                    .terminate_process_group(pgid, self.config.kill_grace_ms)
                                    .await;
                            }
                            stdout_task.abort();
                            stderr_task.abort();
                            return Err(SubprocessFailure::StreamError(format!(
                                "direnv stdout reader task failed: {join_err}"
                            )));
                        }
                        Err(_elapsed) => {
                            if pgid > 0 {
                                self.terminator
                                    .terminate_process_group(pgid, self.config.kill_grace_ms)
                                    .await;
                            }
                            stdout_task.abort();
                            stderr_task.abort();
                            return Err(SubprocessFailure::StreamError(
                                "timed out draining direnv stdout after process exit".to_owned(),
                            ));
                        }
                    };

                let (stderr, _) =
                    match tokio::time::timeout(Duration::from_secs(1), &mut stderr_task).await {
                        Ok(Ok(res)) => res,
                        Ok(Err(join_err)) => {
                            if pgid > 0 {
                                self.terminator
                                    .terminate_process_group(pgid, self.config.kill_grace_ms)
                                    .await;
                            }
                            stderr_task.abort();
                            return Err(SubprocessFailure::StreamError(format!(
                                "direnv stderr reader task failed: {join_err}"
                            )));
                        }
                        Err(_elapsed) => {
                            if pgid > 0 {
                                self.terminator
                                    .terminate_process_group(pgid, self.config.kill_grace_ms)
                                    .await;
                            }
                            stderr_task.abort();
                            return Err(SubprocessFailure::StreamError(
                                "timed out draining direnv stderr after process exit".to_owned(),
                            ));
                        }
                    };

                if stdout_overflow {
                    if pgid > 0 {
                        self.terminator
                            .terminate_process_group(pgid, self.config.kill_grace_ms)
                            .await;
                    }
                    return Err(SubprocessFailure::StdoutOverflow);
                }
                Ok(SubprocessOutput {
                    exit_code: status.code(),
                    success: status.success(),
                    stdout,
                    stderr,
                })
            }
            Ok(Err(err)) => {
                if pgid > 0 {
                    self.terminator
                        .terminate_process_group(pgid, self.config.kill_grace_ms)
                        .await;
                }
                stdout_task.abort();
                stderr_task.abort();
                Err(SubprocessFailure::Spawn(format!(
                    "failed waiting for direnv: {err}"
                )))
            }
            Err(_elapsed) => {
                if pgid > 0 {
                    self.terminator
                        .terminate_process_group(pgid, self.config.kill_grace_ms)
                        .await;
                }
                let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                stdout_task.abort();
                let stderr = match tokio::time::timeout(
                    Duration::from_millis(250),
                    &mut stderr_task,
                )
                .await
                {
                    Ok(Ok((bytes, _))) => bytes,
                    _ => {
                        stderr_task.abort();
                        Vec::new()
                    }
                };
                Err(SubprocessFailure::Timeout {
                    timeout,
                    stderr_snippet: format_stderr_snippet(&stderr),
                })
            }
        }
    }

    fn compute_cache_fingerprint(&self, rc_path: &Path) -> CacheFingerprint {
        let rc_stat = stat_file_fp(rc_path);
        let rc_dir = rc_path.parent().unwrap_or(Path::new("."));
        let sibling_stats = SIBLING_WATCH_FILES
            .iter()
            .map(|name| stat_file_fp(&rc_dir.join(name)))
            .collect();

        let (allow_dir, deny_dir) = self.trust_dirs();
        let cfg_dir = self.config_dir();

        CacheFingerprint {
            rc_stat,
            sibling_stats,
            trust_config: TrustConfigFp {
                allow_dir: stat_dir_trust_fp(&allow_dir),
                deny_dir: stat_dir_trust_fp(&deny_dir),
                direnv_toml: stat_file_fp(&cfg_dir.join("direnv.toml")),
                config_toml: stat_file_fp(&cfg_dir.join("config.toml")),
            },
        }
    }

    fn trust_dirs(&self) -> (PathBuf, PathBuf) {
        let xdg_data = self
            .config
            .xdg_data_home
            .clone()
            .or_else(|| {
                std::env::var_os("XDG_DATA_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| dirs::home_dir().map(|h| h.join(".local").join("share")))
            .unwrap_or_else(|| PathBuf::from("."));
        let direnv_data = xdg_data.join("direnv");
        (direnv_data.join("allow"), direnv_data.join("deny"))
    }

    fn config_dir(&self) -> PathBuf {
        self.config
            .direnv_config_dir
            .clone()
            .or_else(|| {
                std::env::var_os("DIRENV_CONFIG")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                std::env::var_os("XDG_CONFIG_HOME")
                    .filter(|v| !v.is_empty())
                    .map(|p| PathBuf::from(p).join("direnv"))
            })
            .or_else(|| dirs::home_dir().map(|h| h.join(".config").join("direnv")))
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

enum ExportOutcome {
    Unchanged,
    Changed((DirenvDelta, SavedDirenvEnv)),
}

/// Fast (`<0.05 ms`) check for whether an executable `direnv` binary exists on ambient `PATH`.
pub fn is_direnv_on_path() -> bool {
    find_direnv_in_path(std::env::var_os("PATH").as_deref()).is_some()
}

/// Search `path_var` for an executable regular file named `direnv`.
pub fn find_direnv_in_path(path_var: Option<&OsStr>) -> Option<PathBuf> {
    let path_var = path_var.filter(|p| !p.is_empty())?;
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join("direnv");
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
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

/// Pure-FS verified linked git worktree detection with bidirectional anti-spoofing (zero `git`
/// subprocesses, `O_NOFOLLOW`, bounded `<= 4 KiB` pointer reads).
pub fn detect_verified_linked_worktree(canon_cwd: &Path) -> Option<VerifiedWorktree> {
    for ancestor in canon_cwd.ancestors() {
        let dot_git = ancestor.join(".git");
        let meta = match std::fs::symlink_metadata(&dot_git) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if meta.file_type().is_symlink() || meta.is_dir() || !meta.is_file() {
            // Normal git repo root (`.git` dir) or symlinked `.git` -> stop and never inherit.
            return None;
        }

        let dot_git_line = read_single_line_pointer(&dot_git)?;
        let raw_gitdir = dot_git_line.strip_prefix("gitdir: ")?.trim();
        if raw_gitdir.is_empty() {
            return None;
        }
        let git_dir_candidate = resolve_relative(ancestor, raw_gitdir);
        let canon_git_dir = std::fs::canonicalize(&git_dir_candidate).ok()?;
        if !canon_git_dir.is_dir() {
            return None;
        }

        let commondir_raw = read_single_line_pointer(&canon_git_dir.join("commondir"))?;
        let common_dir_candidate = resolve_relative(&canon_git_dir, &commondir_raw);
        let canon_common_dir = std::fs::canonicalize(&common_dir_candidate).ok()?;
        if !canon_common_dir.is_dir() || canon_common_dir.file_name() != Some(OsStr::new(".git")) {
            return None;
        }

        // Anti-spoofing ownership check: `canon_git_dir` MUST live inside `<common_dir>/worktrees/`
        // so an unprivileged attacker cannot fabricate both `commondir` and `gitdir` in a directory
        // they control pointing at an allowed main repo.
        let worktrees_parent = canon_common_dir.join("worktrees");
        if !canon_git_dir.starts_with(&worktrees_parent) || canon_git_dir == worktrees_parent {
            return None;
        }

        let main_root = std::fs::canonicalize(canon_common_dir.parent()?).ok()?;
        if main_root == ancestor {
            return None;
        }

        // Bidirectional anti-spoofing check: `<git_dir>/gitdir` must point back to `<worktree_root>/.git`.
        let back_gitdir_raw = read_single_line_pointer(&canon_git_dir.join("gitdir"))?;
        let back_gitdir_path = resolve_relative(&canon_git_dir, &back_gitdir_raw);
        if back_gitdir_path.file_name() != Some(OsStr::new(".git")) {
            return None;
        }
        let canon_back_parent = std::fs::canonicalize(back_gitdir_path.parent()?).ok()?;
        if canon_back_parent != ancestor {
            return None;
        }

        return Some(VerifiedWorktree {
            worktree_root: ancestor.to_path_buf(),
            main_root,
            git_dir: canon_git_dir,
            common_dir: canon_common_dir,
        });
    }
    None
}

fn find_nearest_dot_git(canon_cwd: &Path) -> Option<PathBuf> {
    for ancestor in canon_cwd.ancestors() {
        let dot_git = ancestor.join(".git");
        if std::fs::symlink_metadata(&dot_git).is_ok() {
            return Some(dot_git);
        }
    }
    None
}

fn resolve_relative(base: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

fn read_single_line_pointer(path: &Path) -> Option<String> {
    let bytes = read_regular_file_nofollow_bounded(path, MAX_GIT_POINTER_BYTES).ok()?;
    let raw = std::str::from_utf8(&bytes).ok()?;
    if raw.contains('\0') {
        return None;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    Some(trimmed.to_owned())
}

fn read_regular_file_nofollow_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|err| {
                format!(
                    "open '{}' without following symlinks: {err}",
                    path.display()
                )
            })?
    };
    #[cfg(not(unix))]
    let file = {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| format!("stat '{}': {err}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refused symlink '{}'", path.display()));
        }
        std::fs::File::open(path).map_err(|err| format!("open '{}': {err}", path.display()))?
    };

    let meta = file
        .metadata()
        .map_err(|err| format!("fstat '{}': {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }

    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("read '{}': {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

/// Compute `path`'s relative path strictly inside `canon_root`, canonicalizing the parent dir
/// while keeping the leaf file name verbatim so symlinked `.envrc` leaves are never silently
/// resolved outside `canon_root`.
fn relative_path_inside_root(path: &Path, canon_root: &Path) -> Result<PathBuf, ()> {
    let parent = path.parent().ok_or(())?;
    let file_name = path.file_name().ok_or(())?;
    let canon_parent = std::fs::canonicalize(parent).map_err(|_| ())?;
    let rel_parent = canon_parent.strip_prefix(canon_root).map_err(|_| ())?;
    Ok(rel_parent.join(file_name))
}

fn resolve_main_eval_dir(main_root: &Path, rel_cwd: &Path, fallback_rel_dir: &Path) -> PathBuf {
    let direct = main_root.join(rel_cwd);
    if direct.is_dir() {
        return canonicalize_or_keep(&direct);
    }
    let fallback = main_root.join(fallback_rel_dir);
    if fallback.is_dir() {
        return canonicalize_or_keep(&fallback);
    }
    main_root.to_path_buf()
}

fn collect_ancestors_within(start: &Path, root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for anc in start.ancestors() {
        out.push(anc.to_path_buf());
        if anc == root {
            break;
        }
    }
    out
}

/// Collect every ancestor directory from `start` up to (excluding) `stop_exclusive`.
fn collect_ancestors_before(start: &Path, stop_exclusive: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for anc in start.ancestors() {
        if anc == stop_exclusive {
            break;
        }
        out.push(anc.to_path_buf());
    }
    out
}

fn canonicalize_or_keep(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn parse_status_json(raw: &[u8]) -> Result<DirenvStatus, String> {
    let val: Value = serde_json::from_slice(raw)
        .map_err(|err| format!("invalid JSON from `direnv status --json`: {err}"))?;
    let state = val
        .get("state")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing 'state' object in `direnv status --json` output".to_owned())?;
    let found = state
        .get("foundRC")
        .ok_or_else(|| "missing 'state.foundRC' in `direnv status --json` output".to_owned())?;
    if found.is_null() {
        return Ok(DirenvStatus::NotFound);
    }
    let obj = found
        .as_object()
        .ok_or_else(|| "'state.foundRC' must be null or object".to_owned())?;
    let path_str = obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| "invalid or missing 'state.foundRC.path'".to_owned())?;
    let allowed_num = obj
        .get("allowed")
        .and_then(Value::as_i64)
        .ok_or_else(|| "invalid or missing 'state.foundRC.allowed'".to_owned())?;
    let allowed = match allowed_num {
        0 => AllowedState::Allowed,
        1 => AllowedState::Unallowed,
        2 => AllowedState::Blocked,
        other => {
            return Err(format!(
                "unsupported 'state.foundRC.allowed' value {other} in `direnv status --json`"
            ));
        }
    };
    Ok(DirenvStatus::Found {
        rc_path: PathBuf::from(path_str),
        allowed,
    })
}

fn parse_status_legacy_text(raw: &[u8]) -> Result<DirenvStatus, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|err| format!("non-UTF-8 output from `direnv status`: {err}"))?;
    let mut found_path: Option<PathBuf> = None;
    let mut found_allowed: Option<AllowedState> = None;
    let mut saw_header = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("direnv exec path ")
            || trimmed.starts_with("No .envrc")
            || trimmed.starts_with("DIRENV_CONFIG ")
        {
            saw_header = true;
        }
        if let Some(path_str) = trimmed.strip_prefix("Found RC path ") {
            let p = path_str.trim();
            if p.is_empty() || p.contains('\0') {
                return Err("empty or invalid 'Found RC path' in `direnv status`".to_owned());
            }
            found_path = Some(PathBuf::from(p));
        } else if let Some(allowed_str) = trimmed.strip_prefix("Found RC allowed ") {
            found_allowed = Some(match allowed_str.trim() {
                "0" | "true" => AllowedState::Allowed,
                "1" | "false" => AllowedState::Unallowed,
                "2" => AllowedState::Blocked,
                other => {
                    return Err(format!(
                        "unsupported 'Found RC allowed {other}' in `direnv status`"
                    ));
                }
            });
        }
    }

    match (found_path, found_allowed) {
        (Some(rc_path), Some(allowed)) => Ok(DirenvStatus::Found { rc_path, allowed }),
        (Some(_), None) => Err("missing 'Found RC allowed' in `direnv status` output".to_owned()),
        (None, Some(_)) => Err("missing 'Found RC path' in `direnv status` output".to_owned()),
        (None, None) if saw_header => Ok(DirenvStatus::NotFound),
        (None, None) => Err("unparseable output from `direnv status`".to_owned()),
    }
}

fn parse_direnv_export_json(raw: &[u8]) -> Result<(DirenvDelta, SavedDirenvEnv), String> {
    let val: Value = serde_json::from_slice(raw)
        .map_err(|err| format!("corrupt JSON from `direnv export json`: {err}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "`direnv export json` must return a JSON object".to_owned())?;

    let mut vars = BTreeMap::new();
    let mut saved = SavedDirenvEnv::default();

    for (key, value) in obj {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(
                "`direnv export json` returned invalid environment variable name".to_owned(),
            );
        }
        let parsed_val = match value {
            Value::String(s) => {
                if s.contains('\0') {
                    return Err(format!(
                        "`direnv export json` returned NUL byte in value for '{key}'"
                    ));
                }
                Some(s.clone())
            }
            Value::Null => None,
            _ => {
                return Err(format!(
                    "`direnv export json` returned non-string/null value for '{key}'"
                ));
            }
        };

        match key.as_str() {
            "DIRENV_DIR" => saved.dir = parsed_val,
            "DIRENV_FILE" => saved.file = parsed_val,
            "DIRENV_DIFF" => saved.diff = parsed_val,
            "DIRENV_WATCHES" => saved.watches = parsed_val,
            _ if key.starts_with("DIRENV_") => {}
            _ => {
                vars.insert(key.clone(), parsed_val);
            }
        }
    }

    Ok((DirenvDelta { vars }, saved))
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    drain_after_cap: bool,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut overflow = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let remaining = max_bytes - out.len();
                    let take = n.min(remaining);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        overflow = true;
                        if !drain_after_cap {
                            break;
                        }
                    }
                } else {
                    overflow = true;
                    if !drain_after_cap {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    (out, overflow)
}

/// Strip ANSI CSI / OSC escape sequences and unsafe control characters from stderr output.
pub fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                // CSI: ESC [ <params> <intermediates> <final byte 0x40..=0x7E>
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                // OSC: ESC ] ... (BEL or ESC \)
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            } else {
                // Single-byte ESC sequence
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn format_stderr_snippet(raw: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(raw);
    let stripped = strip_ansi_escapes(&lossy);
    let collapsed: String = stripped
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if collapsed.chars().count() <= MAX_NOTICE_STDERR_CHARS {
        collapsed
    } else {
        let truncated: String = collapsed.chars().take(MAX_NOTICE_STDERR_CHARS).collect();
        format!("{truncated}...")
    }
}

fn format_timeout_error(op: &str, timeout: Duration, stderr_snippet: &str) -> String {
    if stderr_snippet.is_empty() {
        format!("{op} timed out after {}ms", timeout.as_millis())
    } else {
        format!(
            "{op} timed out after {}ms: {stderr_snippet}",
            timeout.as_millis()
        )
    }
}

fn stat_file_fp(path: &Path) -> FileStatFp {
    let Ok(sym) = std::fs::symlink_metadata(path) else {
        return FileStatFp {
            exists: false,
            is_symlink: false,
            len: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            ino: 0,
        };
    };
    let is_symlink = sym.file_type().is_symlink();
    let meta = if is_symlink {
        std::fs::metadata(path).unwrap_or(sym)
    } else {
        sym
    };
    let (mtime_sec, mtime_nsec) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_nanos()));

    #[cfg(unix)]
    let (ctime_sec, ctime_nsec, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ctime(), meta.ctime_nsec() as u32, meta.ino())
    };
    #[cfg(not(unix))]
    let (ctime_sec, ctime_nsec, ino) = (0, 0, 0);

    FileStatFp {
        exists: true,
        is_symlink,
        len: meta.len(),
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        ino,
    }
}

fn stat_dir_trust_fp(dir: &Path) -> DirTrustFp {
    let stat = stat_file_fp(dir);
    if !stat.exists {
        return DirTrustFp {
            stat,
            entry_count: 0,
            entries_digest: [0u8; 32],
        };
    }

    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return DirTrustFp {
            stat,
            entry_count: 0,
            entries_digest: [0u8; 32],
        };
    };

    let mut names = Vec::new();
    let mut entry_count = 0usize;
    for entry in read_dir.flatten() {
        entry_count += 1;
        if names.len() < MAX_DIR_ENTRIES_DIGEST {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();

    let mut buf = Vec::new();
    for name in &names {
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        let fp = stat_file_fp(&dir.join(name));
        buf.extend_from_slice(&fp.len.to_le_bytes());
        buf.extend_from_slice(&fp.mtime_sec.to_le_bytes());
        buf.extend_from_slice(&fp.mtime_nsec.to_le_bytes());
        buf.extend_from_slice(&fp.ino.to_le_bytes());
    }

    DirTrustFp {
        stat,
        entry_count,
        entries_digest: sha256(&buf),
    }
}

fn insert_cache_entry_locked(
    entries: &mut BTreeMap<CacheKey, CacheEntry>,
    key: CacheKey,
    entry: CacheEntry,
    max_entries: usize,
) {
    if !entries.contains_key(&key)
        && entries.len() >= max_entries
        && let Some(oldest_key) = entries
            .iter()
            .min_by_key(|(_, e)| e.last_used_ms)
            .map(|(k, _)| k.clone())
    {
        entries.remove(&oldest_key);
    }
    entries.insert(key, entry);
}

fn insert_cwd_binding_locked(
    index: &mut BTreeMap<PathBuf, CwdBinding>,
    cwd: PathBuf,
    binding: CwdBinding,
    max_entries: usize,
) {
    if !index.contains_key(&cwd)
        && index.len() >= max_entries
        && let Some(oldest_cwd) = index
            .iter()
            .min_by_key(|(_, b)| match b {
                CwdBinding::Positive { last_used_ms, .. }
                | CwdBinding::NoEnvrc { last_used_ms, .. } => *last_used_ms,
            })
            .map(|(k, _)| k.clone())
    {
        index.remove(&oldest_cwd);
    }
    index.insert(cwd, binding);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_escapes_removes_csi_osc_and_control_bytes() {
        let raw = "\x1b[31merror:\x1b[0m bad \x1b]0;title\x07line\r\nok\t1\x01";
        let clean = strip_ansi_escapes(raw);
        assert_eq!(clean, "error: bad line\nok\t1");
    }

    #[test]
    fn parse_status_json_handles_all_states_and_fails_closed() {
        let none = br#"{"state":{"foundRC":null,"loadedRC":null}}"#;
        assert_eq!(parse_status_json(none), Ok(DirenvStatus::NotFound));

        let allowed = br#"{"state":{"foundRC":{"path":"/repo/.envrc","allowed":0}}}"#;
        assert_eq!(
            parse_status_json(allowed),
            Ok(DirenvStatus::Found {
                rc_path: PathBuf::from("/repo/.envrc"),
                allowed: AllowedState::Allowed,
            })
        );

        let unallowed = br#"{"state":{"foundRC":{"path":"/repo/.envrc","allowed":1}}}"#;
        assert_eq!(
            parse_status_json(unallowed),
            Ok(DirenvStatus::Found {
                rc_path: PathBuf::from("/repo/.envrc"),
                allowed: AllowedState::Unallowed,
            })
        );

        let blocked = br#"{"state":{"foundRC":{"path":"/repo/.envrc","allowed":2}}}"#;
        assert_eq!(
            parse_status_json(blocked),
            Ok(DirenvStatus::Found {
                rc_path: PathBuf::from("/repo/.envrc"),
                allowed: AllowedState::Blocked,
            })
        );

        for bad in [
            b"{}".as_slice(),
            b"not json",
            br#"{"state":{"foundRC":{"path":"/repo/.envrc","allowed":9}}}"#,
            br#"{"state":{"foundRC":{"path":"","allowed":0}}}"#,
            br#"{"state":{"foundRC":42}}"#,
        ] {
            assert!(
                parse_status_json(bad).is_err(),
                "expected failure for {bad:?}"
            );
        }
    }

    #[test]
    fn parse_status_legacy_text_handles_numeric_boolean_and_invalid() {
        let no_rc = b"direnv exec path /usr/bin/direnv\nNo .envrc or .env loaded\n";
        assert_eq!(parse_status_legacy_text(no_rc), Ok(DirenvStatus::NotFound));

        let allowed = b"Found RC path /repo/.envrc\nFound RC allowed 0\n";
        assert_eq!(
            parse_status_legacy_text(allowed),
            Ok(DirenvStatus::Found {
                rc_path: PathBuf::from("/repo/.envrc"),
                allowed: AllowedState::Allowed,
            })
        );

        let allowed_bool = b"Found RC path /repo/.envrc\nFound RC allowed true\n";
        assert_eq!(
            parse_status_legacy_text(allowed_bool),
            Ok(DirenvStatus::Found {
                rc_path: PathBuf::from("/repo/.envrc"),
                allowed: AllowedState::Allowed,
            })
        );

        let blocked = b"Found RC path /repo/.envrc\nFound RC allowed 2\n";
        assert_eq!(
            parse_status_legacy_text(blocked),
            Ok(DirenvStatus::Found {
                rc_path: PathBuf::from("/repo/.envrc"),
                allowed: AllowedState::Blocked,
            })
        );

        assert!(parse_status_legacy_text(b"garbage output").is_err());
        assert!(parse_status_legacy_text(b"Found RC path /repo/.envrc\n").is_err());
        assert!(
            parse_status_legacy_text(b"Found RC path /repo/.envrc\nFound RC allowed 7\n").is_err()
        );
    }

    #[test]
    fn parse_direnv_export_json_strips_direnv_keys_and_rejects_malformed() {
        let ok_json = br#"{
            "FOO": "bar",
            "UNSET_ME": null,
            "DIRENV_DIR": "-/repo",
            "DIRENV_FILE": "/repo/.envrc",
            "DIRENV_DIFF": "abc",
            "DIRENV_WATCHES": "def",
            "DIRENV_ACTIVE": "1"
        }"#;
        let (delta, saved) = parse_direnv_export_json(ok_json).expect("valid export json");
        assert_eq!(delta.vars.get("FOO"), Some(&Some("bar".to_owned())));
        assert_eq!(delta.vars.get("UNSET_ME"), Some(&None));
        assert!(!delta.vars.keys().any(|k| k.starts_with("DIRENV_")));
        assert!(saved.is_present());
        assert_eq!(saved.dir.as_deref(), Some("-/repo"));

        for bad in [
            b"[]".as_slice(),
            b"null",
            br#"{"": "v"}"#,
            br#"{"BAD=KEY": "v"}"#,
            br#"{"BAD\u0000KEY": "v"}"#,
            br#"{"KEY": "bad\u0000val"}"#,
            br#"{"KEY": 123}"#,
            br#"{"KEY": true}"#,
            br#"{"KEY": ["a"]}"#,
        ] {
            assert!(
                parse_direnv_export_json(bad).is_err(),
                "expected strict parse failure for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
