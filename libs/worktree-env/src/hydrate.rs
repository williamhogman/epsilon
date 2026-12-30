//! Worktree environment hydration (`.worktreeinclude` + `.epsilon/worktree.toml` /
//! `.epsilon/worktree.json`).
//!
//! Hydrates newly created or forked worktrees with opt-in gitignored local environment files
//! (`.env`, `.venv`, `node_modules`, build caches) while strictly preserving:
//! - Git-tracked file immutability (tracked files are NEVER overwritten).
//! - Path-traversal & symlink-escape fail-closed safety.
//! - Idempotent skip-if-exists behavior (for `HyperrepoBackend` overlayfs and `fork`).
//! - `PR-09` cleanliness (gitignored symlinks never dirty `git status`, and `git worktree remove`
//!   unlinks only the symlink without touching the main repo target).

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tracing::{debug, warn};

use crate::error::{WorktreeEnvError, WorktreeEnvResult};
use crate::types::WorktreeConfigPaths;
pub use crate::types::WorktreeHydrationConfig;

/// Repo-root file declaring `.gitignore`-style patterns of gitignored files/dirs to copy into
/// newly created worktrees.
pub const WORKTREE_INCLUDE_FILE: &str = ".worktreeinclude";

/// Repo-root declarative TOML worktree hydration config (`copy`, `symlink`, `setup`).
pub const WORKTREE_TOML_REL_PATH: &str = ".epsilon/worktree.toml";

/// JSON fallback for `.epsilon/worktree.toml`.
pub const WORKTREE_JSON_REL_PATH: &str = ".epsilon/worktree.json";

/// Maximum non-CoW bytes copied for a single directory before logging a warning and stopping
/// so worktree creation never stalls on giant un-reflinkable directories.
pub const NON_COW_DIR_COPY_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// Bounded per-command timeout for optional `setup` hooks in `.epsilon/worktree.{toml,json}`.
pub const SETUP_COMMAND_TIMEOUT_SECS: u64 = 60;

/// Per-stream RAM cap (64 KiB) when draining stdout/stderr of `setup` hooks so a chatty hook
/// cannot OOM the daemon.
const SETUP_OUTPUT_CAP_BYTES: usize = 64 * 1024;

/// Grace window between `SIGTERM` and `SIGKILL` when reaping a timed-out `setup` process group.
#[cfg(unix)]
const SETUP_KILL_GRACE_MS: u64 = 200;

/// Per-worktree metadata file stored inside `<worktree-gitdir>/epsilon-hydrated-symlinks`
/// recording gitignored symlinks created by hydration so `PR-09` stays clean without ever
/// mutating `<git-common-dir>/info/exclude`.
pub const HYDRATED_SYMLINKS_METADATA_FILE: &str = "epsilon-hydrated-symlinks";

static HYDRATED_META_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Summary of hydration actions and non-fatal warnings for a created or forked worktree.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HydrationReport {
    pub copied: Vec<String>,
    pub symlinked: Vec<String>,
    pub skipped_existing: Vec<String>,
    pub setup_ran: usize,
    pub warnings: Vec<String>,
}

/// Hydrate `worktree_path` from `main_repo_root` using `.worktreeinclude` and
/// `.epsilon/worktree.toml` (or `.epsilon/worktree.json` fallback).
///
/// Fails closed on path traversal (`..`, absolute paths, symlink escape outside root) or
/// malformed `.epsilon/worktree.{toml,json}`. Missing optional source files, git-tracked targets,
/// non-CoW size caps, and setup hook failures are logged cleanly and recorded in
/// [`HydrationReport::warnings`].
pub async fn hydrate_worktree(
    git_bin: &Path,
    main_repo_root: &Path,
    worktree_path: &Path,
    worker_name: &str,
) -> WorktreeEnvResult<HydrationReport> {
    hydrate_worktree_with_config_paths(
        git_bin,
        main_repo_root,
        worktree_path,
        worker_name,
        &WorktreeConfigPaths::default(),
    )
    .await
}

/// Hydrate `worktree_path` from `main_repo_root` using parameterized [`WorktreeConfigPaths`].
pub async fn hydrate_worktree_with_config_paths(
    git_bin: &Path,
    main_repo_root: &Path,
    worktree_path: &Path,
    worker_name: &str,
    config_paths: &WorktreeConfigPaths,
) -> WorktreeEnvResult<HydrationReport> {
    let canonical_main = tokio::fs::canonicalize(main_repo_root)
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "canonicalize main repo root '{}': {err}",
                main_repo_root.display()
            ))
        })?;
    let canonical_wt = tokio::fs::canonicalize(worktree_path)
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "canonicalize worktree path '{}': {err}",
                worktree_path.display()
            ))
        })?;

    if canonical_main == canonical_wt {
        return Ok(HydrationReport::default());
    }

    let mut report = HydrationReport::default();

    // 1. `.worktreeinclude` (gitignored-only candidates).
    let include_path = canonical_main.join(&config_paths.include_file);
    if let Some(include_raw) = read_repo_config_file(&canonical_main, &include_path).await? {
        let rules = parse_worktree_include(&include_raw);
        if !rules.is_empty() {
            let candidates =
                enumerate_worktreeinclude_candidates(git_bin, &canonical_main, &rules).await?;
            for rel_str in candidates {
                let rel_path = validate_hydration_rel_path(&rel_str)?;
                apply_copy(
                    &canonical_main,
                    &canonical_wt,
                    &rel_str,
                    &rel_path,
                    NON_COW_DIR_COPY_CAP_BYTES,
                    &mut report,
                )
                .await?;
            }
        }
    }

    // 2. Optional project config (if configured), falling back to `worktree.toml` / `worktree.json`.
    let config = load_worktree_config(&canonical_main, false, config_paths).await?;
    if let Some(cfg) = config {
        for raw_rel in &cfg.copy {
            let rel_path = validate_hydration_rel_path(raw_rel)?;
            let rel_str = path_to_posix_str(&rel_path)?;
            if !source_exists_inside_root(&canonical_main, &rel_path)? {
                let msg =
                    format!("hydration copy source '{rel_str}' not found in main repo; skipping");
                warn!(worker = worker_name, path = %rel_str, "{msg}");
                report.warnings.push(msg);
                continue;
            }
            if is_git_tracked(git_bin, &canonical_main, &rel_str).await? {
                let msg =
                    format!("refusing to hydrate git-tracked path '{rel_str}' via copy; skipping");
                warn!(worker = worker_name, path = %rel_str, "{msg}");
                report.warnings.push(msg);
                continue;
            }
            apply_copy(
                &canonical_main,
                &canonical_wt,
                &rel_str,
                &rel_path,
                NON_COW_DIR_COPY_CAP_BYTES,
                &mut report,
            )
            .await?;
        }

        let mut newly_recorded_symlinks = Vec::new();
        for raw_rel in &cfg.symlink {
            let rel_path = validate_hydration_rel_path(raw_rel)?;
            let rel_str = path_to_posix_str(&rel_path)?;
            if !source_exists_inside_root(&canonical_main, &rel_path)? {
                let msg = format!(
                    "hydration symlink source '{rel_str}' not found in main repo; skipping"
                );
                warn!(worker = worker_name, path = %rel_str, "{msg}");
                report.warnings.push(msg);
                continue;
            }
            if is_git_tracked(git_bin, &canonical_main, &rel_str).await? {
                let msg = format!(
                    "refusing to hydrate git-tracked path '{rel_str}' via symlink; skipping"
                );
                warn!(worker = worker_name, path = %rel_str, "{msg}");
                report.warnings.push(msg);
                continue;
            }
            let symlinked_now = apply_symlink(
                &canonical_main,
                &canonical_wt,
                &rel_str,
                &rel_path,
                &mut report,
            )
            .await?;
            if symlinked_now && is_git_ignored(git_bin, &canonical_main, &rel_str).await? {
                newly_recorded_symlinks.push(rel_str);
            }
        }
        if !newly_recorded_symlinks.is_empty() {
            record_hydrated_symlinks_with_file(
                git_bin,
                &canonical_wt,
                &newly_recorded_symlinks,
                &config_paths.hydrated_symlinks_metadata_file,
            )
            .await?;
        }

        for setup_cmd in &cfg.setup {
            let trimmed = setup_cmd.trim();
            if trimmed.is_empty() {
                continue;
            }
            run_setup_command(
                trimmed,
                &canonical_main,
                &canonical_wt,
                worker_name,
                &config_paths.env_prefix,
                Duration::from_secs(SETUP_COMMAND_TIMEOUT_SECS),
                &mut report,
            )
            .await;
        }
    }

    debug!(
        worker = worker_name,
        copied = report.copied.len(),
        symlinked = report.symlinked.len(),
        skipped = report.skipped_existing.len(),
        setup_ran = report.setup_ran,
        warnings = report.warnings.len(),
        "worktree hydration finished"
    );
    Ok(report)
}

/// Validate a relative hydration path, failing closed on absolute paths, `..`, `.`, `\`,
/// empty segments, or interior NUL bytes.
pub fn validate_hydration_rel_path(raw: &str) -> WorktreeEnvResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid hydration path '{raw}': empty, NUL, or backslash forbidden"
        )));
    }
    if raw.starts_with('/') {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid hydration path '{raw}': must be relative to repository root"
        )));
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.contains("//") {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid hydration path '{raw}': empty path segment"
        )));
    }

    let path = Path::new(trimmed);
    let mut normalized = PathBuf::new();
    let mut count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                if part.is_empty() {
                    return Err(WorktreeEnvError::Workspace(format!(
                        "invalid hydration path '{raw}': empty component"
                    )));
                }
                normalized.push(part);
                count += 1;
            }
            Component::ParentDir
            | Component::CurDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(WorktreeEnvError::Workspace(format!(
                    "invalid hydration path '{raw}': traversal or absolute component forbidden"
                )));
            }
        }
    }
    if count == 0 {
        return Err(WorktreeEnvError::Workspace(format!(
            "invalid hydration path '{raw}': no path components"
        )));
    }
    Ok(normalized)
}

fn path_to_posix_str(path: &Path) -> WorktreeEnvResult<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| {
                    WorktreeEnvError::Workspace(format!(
                        "non-UTF-8 hydration path '{}'",
                        path.display()
                    ))
                })?;
                parts.push(s);
            }
            _ => {
                return Err(WorktreeEnvError::Workspace(format!(
                    "invalid normalized hydration path '{}'",
                    path.display()
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

async fn read_repo_config_file(
    canonical_main: &Path,
    file_path: &Path,
) -> WorktreeEnvResult<Option<String>> {
    match tokio::fs::symlink_metadata(file_path).await {
        Ok(_) => {
            // Unconditionally canonicalize even when the leaf is a regular file so an escaping
            // parent-directory symlink (e.g. `<repo>/.epsilon -> /tmp/outside`) fails closed.
            let resolved = tokio::fs::canonicalize(file_path).await.map_err(|err| {
                WorktreeEnvError::Workspace(format!(
                    "resolve hydration config '{}': {err}",
                    file_path.display()
                ))
            })?;
            if !resolved.starts_with(canonical_main) {
                return Err(WorktreeEnvError::Workspace(format!(
                    "refusing to read hydration config '{}': resolved path escapes repository root",
                    file_path.display()
                )));
            }
            let content = tokio::fs::read_to_string(&resolved).await.map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "read hydration config '{}': {err}",
                    file_path.display()
                ))
            })?;
            Ok(Some(content))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorktreeEnvError::Io(format!(
            "stat hydration config '{}': {err}",
            file_path.display()
        ))),
    }
}

async fn load_worktree_config(
    canonical_main: &Path,
    trusted_repo: bool,
    config_paths: &WorktreeConfigPaths,
) -> WorktreeEnvResult<Option<WorktreeHydrationConfig>> {
    if let (Some(rel_path), Some(parser)) = (
        config_paths.project_config_rel_path.as_deref(),
        config_paths.project_config_parser,
    ) {
        let project_cfg_path = canonical_main.join(rel_path);
        if let Some(raw) = read_repo_config_file(canonical_main, &project_cfg_path).await? {
            return parser(&raw, trusted_repo).map(Some);
        }
    }
    let toml_path = canonical_main.join(&config_paths.toml_rel_path);
    if let Some(raw) = read_repo_config_file(canonical_main, &toml_path).await? {
        return parse_worktree_toml(&raw).map(Some);
    }
    let json_path = canonical_main.join(&config_paths.json_rel_path);
    if let Some(raw) = read_repo_config_file(canonical_main, &json_path).await? {
        let cfg: WorktreeHydrationConfig = serde_json::from_str(&raw).map_err(|err| {
            WorktreeEnvError::Workspace(format!(
                "invalid JSON in '{}': {err}",
                config_paths.json_rel_path
            ))
        })?;
        return Ok(Some(cfg));
    }
    Ok(None)
}

/// Parse `.epsilon/worktree.toml` supporting `copy = [...]`, `symlink = [...]`, `setup = [...]`,
/// optional `[worktree]` header, `#` comments, single/double-quoted strings, and multi-line arrays.
pub fn parse_worktree_toml(input: &str) -> WorktreeEnvResult<WorktreeHydrationConfig> {
    let mut cfg = WorktreeHydrationConfig::default();
    let mut cursor = TomlCursor::new(input);

    loop {
        cursor.skip_ws_and_comments();
        if cursor.is_eof() {
            break;
        }
        if cursor.peek() == Some('[') {
            cursor.bump();
            cursor.skip_inline_ws();
            let section = cursor.read_ident()?;
            cursor.skip_inline_ws();
            if cursor.bump() != Some(']') {
                return Err(WorktreeEnvError::Workspace(format!(
                    "malformed TOML section header '[{section}' in '{WORKTREE_TOML_REL_PATH}'"
                )));
            }
            if section != "worktree" {
                return Err(WorktreeEnvError::Workspace(format!(
                    "unsupported TOML section '[{section}]' in '{WORKTREE_TOML_REL_PATH}'"
                )));
            }
            cursor.skip_to_eol_or_comment()?;
            continue;
        }

        let key = cursor.read_ident()?;
        cursor.skip_inline_ws();
        if cursor.bump() != Some('=') {
            return Err(WorktreeEnvError::Workspace(format!(
                "expected '=' after key '{key}' in '{WORKTREE_TOML_REL_PATH}'"
            )));
        }
        cursor.skip_ws_and_comments();
        let values = cursor.read_string_array()?;
        match key.as_str() {
            "copy" => cfg.copy = values,
            "symlink" => cfg.symlink = values,
            "setup" => cfg.setup = values,
            other => {
                return Err(WorktreeEnvError::Workspace(format!(
                    "unknown key '{other}' in '{WORKTREE_TOML_REL_PATH}' (allowed: copy, symlink, setup)"
                )));
            }
        }
        cursor.skip_to_eol_or_comment()?;
    }

    Ok(cfg)
}

struct TomlCursor<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
}

impl<'a> TomlCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            src,
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_inline_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == ' ' || ch == '\t' {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') {
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn skip_to_eol_or_comment(&mut self) -> WorktreeEnvResult<()> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.bump();
                Ok(())
            }
            Some('\r') => {
                self.bump();
                if self.peek() == Some('\n') {
                    self.bump();
                }
                Ok(())
            }
            Some('#') => {
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
                Ok(())
            }
            Some(unexpected) => Err(WorktreeEnvError::Workspace(format!(
                "unexpected trailing character '{unexpected}' in '{WORKTREE_TOML_REL_PATH}'"
            ))),
        }
    }

    fn read_ident(&mut self) -> WorktreeEnvResult<String> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(WorktreeEnvError::Workspace(format!(
                "expected identifier at byte {} in '{WORKTREE_TOML_REL_PATH}'",
                self.pos
            )));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn read_string(&mut self) -> WorktreeEnvResult<String> {
        match self.bump() {
            Some('"') => {
                let mut out = String::new();
                while let Some(ch) = self.bump() {
                    match ch {
                        '"' => return Ok(out),
                        '\\' => match self.bump() {
                            Some('"') => out.push('"'),
                            Some('\\') => out.push('\\'),
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some(other) => {
                                return Err(WorktreeEnvError::Workspace(format!(
                                    "unsupported escape '\\{other}' in '{WORKTREE_TOML_REL_PATH}'"
                                )));
                            }
                            None => {
                                return Err(WorktreeEnvError::Workspace(format!(
                                    "unterminated escape in '{WORKTREE_TOML_REL_PATH}'"
                                )));
                            }
                        },
                        '\n' | '\r' => {
                            return Err(WorktreeEnvError::Workspace(format!(
                                "unterminated double-quoted string in '{WORKTREE_TOML_REL_PATH}'"
                            )));
                        }
                        other => out.push(other),
                    }
                }
                Err(WorktreeEnvError::Workspace(format!(
                    "unterminated double-quoted string in '{WORKTREE_TOML_REL_PATH}'"
                )))
            }
            Some('\'') => {
                let start = self.pos;
                while let Some(ch) = self.bump() {
                    if ch == '\'' {
                        return Ok(self.src[start..self.pos - 1].to_owned());
                    }
                    if ch == '\n' || ch == '\r' {
                        return Err(WorktreeEnvError::Workspace(format!(
                            "unterminated literal string in '{WORKTREE_TOML_REL_PATH}'"
                        )));
                    }
                }
                Err(WorktreeEnvError::Workspace(format!(
                    "unterminated literal string in '{WORKTREE_TOML_REL_PATH}'"
                )))
            }
            other => Err(WorktreeEnvError::Workspace(format!(
                "expected string literal, found {other:?} in '{WORKTREE_TOML_REL_PATH}'"
            ))),
        }
    }

    fn read_string_array(&mut self) -> WorktreeEnvResult<Vec<String>> {
        if self.bump() != Some('[') {
            return Err(WorktreeEnvError::Workspace(format!(
                "expected '[' to start array in '{WORKTREE_TOML_REL_PATH}'"
            )));
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(']') {
                self.bump();
                return Ok(items);
            }
            let item = self.read_string()?;
            items.push(item);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    return Ok(items);
                }
                other => {
                    return Err(WorktreeEnvError::Workspace(format!(
                        "expected ',' or ']' in array, found {other:?} in '{WORKTREE_TOML_REL_PATH}'"
                    )));
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct IncludeRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
}

fn parse_worktree_include(raw: &str) -> Vec<IncludeRule> {
    let mut rules = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (negated, rest) = match trimmed.strip_prefix('!') {
            Some(r) => (true, r),
            None => (false, trimmed),
        };
        let (dir_only, rest) = match rest.strip_suffix('/') {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let (leading_slash, rest) = match rest.strip_prefix('/') {
            Some(r) => (true, r),
            None => (false, rest),
        };
        if rest.is_empty() {
            continue;
        }
        let anchored = leading_slash || rest.contains('/');
        rules.push(IncludeRule {
            negated,
            dir_only,
            anchored,
            pattern: rest.to_owned(),
        });
    }
    rules
}

fn matches_include_rules(rules: &[IncludeRule], rel_path: &str, is_dir: bool) -> bool {
    let mut matched = false;
    for rule in rules {
        let hit = if rule.dir_only {
            (is_dir && rule_path_matches(rule, rel_path)) || ancestor_dir_matches(rule, rel_path)
        } else {
            rule_path_matches(rule, rel_path) || ancestor_dir_matches(rule, rel_path)
        };
        if hit {
            matched = !rule.negated;
        }
    }
    matched
}

fn has_negated_rule_affecting_dir(rules: &[IncludeRule], dir_rel: &str) -> bool {
    let dir_prefix = format!("{dir_rel}/");
    for rule in rules {
        if !rule.negated {
            continue;
        }
        if !rule.anchored {
            return true;
        }
        if rule.pattern.starts_with("**/")
            || rule.pattern == "**"
            || rule.pattern.starts_with(&dir_prefix)
            || rule.pattern.contains('*')
        {
            if let Some(first_seg) = rule.pattern.split('/').next()
                && first_seg != "**"
                && !glob_match_segment(first_seg, dir_rel.split('/').next().unwrap_or(dir_rel))
            {
                continue;
            }
            return true;
        }
    }
    false
}

fn ancestor_dir_matches(rule: &IncludeRule, rel_path: &str) -> bool {
    let mut idx = 0usize;
    while let Some(pos) = rel_path[idx..].find('/') {
        let ancestor = &rel_path[..idx + pos];
        if rule_path_matches(rule, ancestor) {
            return true;
        }
        idx += pos + 1;
    }
    false
}

fn rule_path_matches(rule: &IncludeRule, rel_path: &str) -> bool {
    if rule.anchored {
        glob_match_path(&rule.pattern, rel_path)
    } else {
        let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
        glob_match_segment(&rule.pattern, basename) || glob_match_path(&rule.pattern, rel_path)
    }
}

fn could_match_nested_inside_dir(rules: &[IncludeRule], dir_rel: &str) -> bool {
    let dir_prefix = format!("{dir_rel}/");
    for rule in rules {
        if rule.negated {
            continue;
        }
        if !rule.anchored {
            return true;
        }
        if rule.pattern.starts_with("**/")
            || rule.pattern == "**"
            || rule.pattern.starts_with(&dir_prefix)
            || rule.pattern.contains('*')
        {
            // Check if the first literal prefix segment (if any) cannot match `dir_rel`.
            if let Some(first_seg) = rule.pattern.split('/').next()
                && first_seg != "**"
                && !glob_match_segment(first_seg, dir_rel.split('/').next().unwrap_or(dir_rel))
            {
                continue;
            }
            return true;
        }
    }
    false
}

/// Segment-aware `.gitignore` glob matching supporting `**`, `*`, and `?`.
fn glob_match_path(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();

    let m = pat_segs.len();
    let n = path_segs.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    for i in 1..=m {
        if pat_segs[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
            for j in 1..=n {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            }
        } else {
            for j in 1..=n {
                if dp[i - 1][j - 1] && glob_match_segment(pat_segs[i - 1], path_segs[j - 1]) {
                    dp[i][j] = true;
                }
            }
        }
    }

    dp[m][n]
}

fn glob_match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let m = p.len();
    let n = t.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    for i in 1..=m {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
            for j in 1..=n {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            }
        } else {
            for j in 1..=n {
                if dp[i - 1][j - 1] && (p[i - 1] == '?' || p[i - 1] == t[j - 1]) {
                    dp[i][j] = true;
                }
            }
        }
    }

    dp[m][n]
}

async fn enumerate_worktreeinclude_candidates(
    git_bin: &Path,
    canonical_main: &Path,
    rules: &[IncludeRule],
) -> WorktreeEnvResult<Vec<String>> {
    let top_entries = run_git_ls_files_z(
        git_bin,
        canonical_main,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "-z",
        ],
    )
    .await?;

    let mut matched = BTreeSet::new();
    let mut dirs_to_descend = Vec::new();

    for entry in top_entries {
        if entry.is_empty() {
            continue;
        }
        let is_dir = entry.ends_with('/');
        let rel = entry.strip_suffix('/').unwrap_or(&entry);
        if rel.is_empty() {
            continue;
        }
        if matches_include_rules(rules, rel, is_dir) {
            // When a negated (`!`) rule could exclude files inside a matched directory, descend
            // into per-file candidates instead of bulk-copying the entire directory.
            if is_dir && has_negated_rule_affecting_dir(rules, rel) {
                dirs_to_descend.push(rel.to_owned());
            } else {
                matched.insert(rel.to_owned());
            }
        } else if is_dir && could_match_nested_inside_dir(rules, rel) {
            dirs_to_descend.push(rel.to_owned());
        }
    }

    for dir_rel in dirs_to_descend {
        let nested_entries = run_git_ls_files_z(
            git_bin,
            canonical_main,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
                "--",
                &dir_rel,
            ],
        )
        .await?;
        for nested in nested_entries {
            if nested.is_empty() {
                continue;
            }
            let rel = nested.strip_suffix('/').unwrap_or(&nested);
            if matches_include_rules(rules, rel, false) {
                matched.insert(rel.to_owned());
            }
        }
    }

    Ok(matched.into_iter().collect())
}

async fn run_git_ls_files_z(
    git_bin: &Path,
    repo_root: &Path,
    args: &[&str],
) -> WorktreeEnvResult<Vec<String>> {
    let output = Command::new(git_bin)
        .current_dir(repo_root)
        .args(args)
        .output()
        .await
        .map_err(|err| WorktreeEnvError::Workspace(format!("spawn git ls-files: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(WorktreeEnvError::Workspace(format!(
            "git {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    let mut results = Vec::new();
    for raw in output.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw).map_err(|_| {
            WorktreeEnvError::Workspace("non-UTF-8 path returned by git ls-files".to_owned())
        })?;
        results.push(s.to_owned());
    }
    Ok(results)
}

async fn is_git_tracked(
    git_bin: &Path,
    canonical_main: &Path,
    rel_str: &str,
) -> WorktreeEnvResult<bool> {
    let status = Command::new(git_bin)
        .current_dir(canonical_main)
        .args(["ls-files", "--error-unmatch", "--", rel_str])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map_err(|err| {
            WorktreeEnvError::Workspace(format!("spawn git ls-files --error-unmatch: {err}"))
        })?;
    Ok(status.success())
}

async fn is_git_ignored(git_bin: &Path, repo_dir: &Path, rel_str: &str) -> WorktreeEnvResult<bool> {
    let status = Command::new(git_bin)
        .current_dir(repo_dir)
        .args(["check-ignore", "-q", "--", rel_str])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map_err(|err| WorktreeEnvError::Workspace(format!("spawn git check-ignore: {err}")))?;
    Ok(status.success())
}

async fn resolve_worktree_git_dir(git_bin: &Path, wt_path: &Path) -> Option<PathBuf> {
    let out = Command::new(git_bin)
        .current_dir(wt_path)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(["rev-parse", "--git-dir"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(&raw);
    Some(if p.is_absolute() { p } else { wt_path.join(p) })
}

/// Atomically record hydrated gitignored symlink paths inside this worktree's private
/// `<worktree-gitdir>/epsilon-hydrated-symlinks` metadata file (temp+rename, zero shared
/// `<git-common-dir>/info/exclude` mutation).
async fn record_hydrated_symlinks_with_file(
    git_bin: &Path,
    canonical_wt: &Path,
    new_paths: &[String],
    metadata_filename: &str,
) -> WorktreeEnvResult<()> {
    crate::types::validate_single_path_component(
        metadata_filename,
        "hydrated_symlinks_metadata_file",
    )?;
    let Some(git_dir) = resolve_worktree_git_dir(git_bin, canonical_wt).await else {
        return Ok(());
    };
    let meta_filename = metadata_filename.to_owned();
    let meta_path = git_dir.join(&meta_filename);
    let added: Vec<String> = new_paths.to_vec();

    tokio::task::spawn_blocking(move || -> WorktreeEnvResult<()> {
        let mut entries = BTreeSet::new();
        match std::fs::read_to_string(&meta_path) {
            Ok(existing) => {
                for line in existing.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && validate_hydration_rel_path(trimmed).is_ok() {
                        entries.insert(trimmed.to_owned());
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(WorktreeEnvError::Io(format!(
                    "read hydrated symlinks metadata '{}': {err}",
                    meta_path.display()
                )));
            }
        }
        for path in added {
            entries.insert(path);
        }

        let mut payload = String::new();
        for entry in &entries {
            payload.push_str(entry);
            payload.push('\n');
        }

        let seq = HYDRATED_META_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = git_dir.join(format!(".{meta_filename}.tmp.{}.{seq}", std::process::id()));
        std::fs::write(&tmp_path, payload.as_bytes()).map_err(|err| {
            WorktreeEnvError::Io(format!(
                "write temp hydrated symlinks metadata '{}': {err}",
                tmp_path.display()
            ))
        })?;
        if let Err(err) = std::fs::rename(&tmp_path, &meta_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(WorktreeEnvError::Io(format!(
                "atomically rename hydrated symlinks metadata '{}' -> '{}': {err}",
                tmp_path.display(),
                meta_path.display()
            )));
        }
        Ok(())
    })
    .await
    .map_err(|err| WorktreeEnvError::Io(format!("join hydrated symlinks metadata task: {err}")))?
}

/// Read the per-worktree recorded hydrated gitignored symlink paths from
/// `<worktree-gitdir>/epsilon-hydrated-symlinks`. Returns an empty set if absent.
pub async fn read_hydrated_symlinks(git_bin: &Path, wt_path: &Path) -> BTreeSet<String> {
    read_hydrated_symlinks_with_file(git_bin, wt_path, HYDRATED_SYMLINKS_METADATA_FILE).await
}

/// Read recorded hydrated gitignored symlink paths using a custom metadata filename.
pub async fn read_hydrated_symlinks_with_file(
    git_bin: &Path,
    wt_path: &Path,
    metadata_filename: &str,
) -> BTreeSet<String> {
    if crate::types::validate_single_path_component(
        metadata_filename,
        "hydrated_symlinks_metadata_file",
    )
    .is_err()
    {
        return BTreeSet::new();
    }
    let Some(git_dir) = resolve_worktree_git_dir(git_bin, wt_path).await else {
        return BTreeSet::new();
    };
    let meta_path = git_dir.join(metadata_filename);
    let Ok(raw) = tokio::fs::read_to_string(&meta_path).await else {
        return BTreeSet::new();
    };
    let mut set = BTreeSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && validate_hydration_rel_path(trimmed).is_ok() {
            set.insert(trimmed.to_owned());
        }
    }
    set
}

/// Return `true` ONLY when `rel` is recorded in this worktree's hydrated-symlinks metadata AND
/// `<wt_path>/<rel>` is STILL a symlink (`S_IFLNK`). If an agent replaced the symlink with a
/// regular file or directory, returns `false` so `PR-09` fails closed as dirty.
pub fn is_recorded_live_hydrated_symlink(
    wt_path: &Path,
    rel: &str,
    recorded: &BTreeSet<String>,
) -> bool {
    if !recorded.contains(rel) {
        return false;
    }
    let Ok(rel_path) = validate_hydration_rel_path(rel) else {
        return false;
    };
    let candidate = wt_path.join(rel_path);
    std::fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Unlink verified live hydrated symlinks recorded in `<worktree-gitdir>/epsilon-hydrated-symlinks`
/// right before `git worktree remove` (strictly AFTER `PR-09` dirty verification has passed) so
/// git removes the clean worktree without `--force` and without ever touching main repo targets.
pub async fn unlink_recorded_hydrated_symlinks(
    git_bin: &Path,
    wt_path: &Path,
) -> WorktreeEnvResult<()> {
    unlink_recorded_hydrated_symlinks_with_file(git_bin, wt_path, HYDRATED_SYMLINKS_METADATA_FILE)
        .await
}

/// Unlink verified live hydrated symlinks using a custom metadata filename.
pub async fn unlink_recorded_hydrated_symlinks_with_file(
    git_bin: &Path,
    wt_path: &Path,
    metadata_filename: &str,
) -> WorktreeEnvResult<()> {
    let recorded = read_hydrated_symlinks_with_file(git_bin, wt_path, metadata_filename).await;
    if recorded.is_empty() {
        return Ok(());
    }
    let wt_owned = wt_path.to_path_buf();
    tokio::task::spawn_blocking(move || -> WorktreeEnvResult<()> {
        for rel in recorded {
            let Ok(rel_path) = validate_hydration_rel_path(&rel) else {
                continue;
            };
            let target = wt_owned.join(rel_path);
            if let Ok(meta) = std::fs::symlink_metadata(&target)
                && meta.file_type().is_symlink()
            {
                std::fs::remove_file(&target).map_err(|err| {
                    WorktreeEnvError::Io(format!(
                        "unlink hydrated symlink '{}': {err}",
                        target.display()
                    ))
                })?;
            }
        }
        Ok(())
    })
    .await
    .map_err(|err| WorktreeEnvError::Io(format!("join unlink hydrated symlinks task: {err}")))?
}

fn source_exists_inside_root(canonical_main: &Path, rel: &Path) -> WorktreeEnvResult<bool> {
    let mut cur = canonical_main.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let resolved = std::fs::canonicalize(&cur).map_err(|err| {
                        WorktreeEnvError::Workspace(format!(
                            "resolve source symlink '{}': {err}",
                            cur.display()
                        ))
                    })?;
                    if !resolved.starts_with(canonical_main) {
                        return Err(WorktreeEnvError::Workspace(format!(
                            "refusing to hydrate source '{}': symlink escapes main repository root",
                            rel.display()
                        )));
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(WorktreeEnvError::Io(format!(
                    "stat source '{}': {err}",
                    cur.display()
                )));
            }
        }
    }

    let resolved = std::fs::canonicalize(&cur).map_err(|err| {
        WorktreeEnvError::Workspace(format!("canonicalize source '{}': {err}", cur.display()))
    })?;
    if !resolved.starts_with(canonical_main) {
        return Err(WorktreeEnvError::Workspace(format!(
            "refusing to hydrate source '{}': resolved path escapes main repository root",
            rel.display()
        )));
    }
    Ok(true)
}

fn ensure_safe_dst_parents(canonical_wt: &Path, rel: &Path) -> WorktreeEnvResult<()> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    let mut cur = canonical_wt.to_path_buf();
    for comp in parent.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WorktreeEnvError::Workspace(format!(
                        "refusing to traverse symlink parent '{}' inside worktree",
                        cur.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(WorktreeEnvError::Workspace(format!(
                        "expected directory parent '{}' inside worktree",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(|create_err| {
                    WorktreeEnvError::Io(format!(
                        "create parent directory '{}' inside worktree: {create_err}",
                        cur.display()
                    ))
                })?;
            }
            Err(err) => {
                return Err(WorktreeEnvError::Io(format!(
                    "stat worktree parent '{}': {err}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

async fn apply_copy(
    canonical_main: &Path,
    canonical_wt: &Path,
    rel_str: &str,
    rel_path: &Path,
    non_cow_dir_cap: u64,
    report: &mut HydrationReport,
) -> WorktreeEnvResult<()> {
    let main_owned = canonical_main.to_path_buf();
    let wt_owned = canonical_wt.to_path_buf();
    let rel_owned = rel_path.to_path_buf();
    let rel_label = rel_str.to_owned();

    enum Outcome {
        Copied,
        SkippedExisting,
        CappedWarning(String),
    }

    let outcome = tokio::task::spawn_blocking(move || -> WorktreeEnvResult<Outcome> {
        if !source_exists_inside_root(&main_owned, &rel_owned)? {
            return Ok(Outcome::SkippedExisting);
        }
        let dst = wt_owned.join(&rel_owned);
        match std::fs::symlink_metadata(&dst) {
            Ok(_) => return Ok(Outcome::SkippedExisting),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(WorktreeEnvError::Io(format!(
                    "stat worktree target '{}': {err}",
                    dst.display()
                )));
            }
        }

        ensure_safe_dst_parents(&wt_owned, &rel_owned)?;
        let src = main_owned.join(&rel_owned);
        let src_meta = std::fs::metadata(&src).map_err(|err| {
            WorktreeEnvError::Io(format!("stat hydration source '{}': {err}", src.display()))
        })?;

        if src_meta.is_file() {
            copy_file_reflink_or_regular(&src, &dst).map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "copy hydration file '{}' -> '{}': {err}",
                    src.display(),
                    dst.display()
                ))
            })?;
            return Ok(Outcome::Copied);
        }

        if src_meta.is_dir() {
            let mut non_cow_bytes = 0u64;
            let warning = copy_dir_bounded(
                &main_owned,
                &src,
                &dst,
                &rel_label,
                non_cow_dir_cap,
                &mut non_cow_bytes,
            )?;
            return match warning {
                Some(msg) => Ok(Outcome::CappedWarning(msg)),
                None => Ok(Outcome::Copied),
            };
        }

        Ok(Outcome::SkippedExisting)
    })
    .await
    .map_err(|err| WorktreeEnvError::Io(format!("join hydration copy task: {err}")))??;

    match outcome {
        Outcome::Copied => report.copied.push(rel_str.to_owned()),
        Outcome::SkippedExisting => report.skipped_existing.push(rel_str.to_owned()),
        Outcome::CappedWarning(msg) => {
            warn!(path = %rel_str, "{msg}");
            report.warnings.push(msg);
            report.copied.push(rel_str.to_owned());
        }
    }
    Ok(())
}

fn copy_dir_bounded(
    canonical_main: &Path,
    src_root: &Path,
    dst_root: &Path,
    rel_label: &str,
    non_cow_cap: u64,
    non_cow_bytes: &mut u64,
) -> WorktreeEnvResult<Option<String>> {
    std::fs::create_dir(dst_root).map_err(|err| {
        WorktreeEnvError::Io(format!(
            "create worktree directory '{}': {err}",
            dst_root.display()
        ))
    })?;

    let mut stack = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];
    while let Some((cur_src, cur_dst)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&cur_src)
            .map_err(|err| {
                WorktreeEnvError::Io(format!("read directory '{}': {err}", cur_src.display()))
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                WorktreeEnvError::Io(format!("read entry in '{}': {err}", cur_src.display()))
            })?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let entry_src = entry.path();
            let entry_dst = cur_dst.join(entry.file_name());
            let meta = std::fs::symlink_metadata(&entry_src).map_err(|err| {
                WorktreeEnvError::Io(format!("stat '{}': {err}", entry_src.display()))
            })?;

            if meta.file_type().is_symlink() {
                let resolved = match std::fs::canonicalize(&entry_src) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !resolved.starts_with(canonical_main) {
                    return Err(WorktreeEnvError::Workspace(format!(
                        "refusing to copy symlink '{}' escaping main repository root",
                        entry_src.display()
                    )));
                }
                #[cfg(unix)]
                {
                    let link_target = std::fs::read_link(&entry_src).map_err(|err| {
                        WorktreeEnvError::Io(format!("read_link '{}': {err}", entry_src.display()))
                    })?;
                    std::os::unix::fs::symlink(&link_target, &entry_dst).map_err(|err| {
                        WorktreeEnvError::Io(format!(
                            "recreate in-repo symlink '{}': {err}",
                            entry_dst.display()
                        ))
                    })?;
                }
            } else if meta.file_type().is_dir() {
                std::fs::create_dir(&entry_dst).map_err(|err| {
                    WorktreeEnvError::Io(format!(
                        "create worktree subdir '{}': {err}",
                        entry_dst.display()
                    ))
                })?;
                stack.push((entry_src, entry_dst));
            } else if meta.file_type().is_file() {
                let (_used_cow, copied_non_cow) =
                    copy_file_reflink_or_regular(&entry_src, &entry_dst).map_err(|err| {
                        WorktreeEnvError::Io(format!(
                            "copy '{}' -> '{}': {err}",
                            entry_src.display(),
                            entry_dst.display()
                        ))
                    })?;
                *non_cow_bytes = non_cow_bytes.saturating_add(copied_non_cow);
                if *non_cow_bytes > non_cow_cap {
                    return Ok(Some(format!(
                        "stopped non-CoW copy of '{rel_label}' after exceeding {} MiB cap (consider `symlink = [\"{rel_label}\"]` in {WORKTREE_TOML_REL_PATH})",
                        non_cow_cap / (1024 * 1024)
                    )));
                }
            }
        }
    }

    Ok(None)
}

/// Copy a single regular file using Linux `FICLONE` CoW reflink when supported, falling back to
/// regular streaming copy. Returns `(used_reflink, non_cow_bytes_copied)`.
#[cfg_attr(target_os = "linux", allow(unsafe_code))]
fn copy_file_reflink_or_regular(src: &Path, dst: &Path) -> std::io::Result<(bool, u64)> {
    let mut src_file = std::fs::File::open(src)?;
    let src_perms = src_file.metadata()?.permissions();
    let mut dst_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)?;

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // Linux `FICLONE` = `_IOW(0x94, 9, int)` = `0x40049409`.
        const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;
        // SAFETY: `dst_file` and `src_file` are valid open file descriptors; `FICLONE` takes the
        // source fd by value and leaves both fds open.
        let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
        if rc == 0 {
            let _ = dst_file.set_permissions(src_perms);
            return Ok((true, 0));
        }
    }

    let copied = std::io::copy(&mut src_file, &mut dst_file)?;
    let _ = dst_file.set_permissions(src_perms);
    Ok((false, copied))
}

async fn apply_symlink(
    canonical_main: &Path,
    canonical_wt: &Path,
    rel_str: &str,
    rel_path: &Path,
    report: &mut HydrationReport,
) -> WorktreeEnvResult<bool> {
    let main_owned = canonical_main.to_path_buf();
    let wt_owned = canonical_wt.to_path_buf();
    let rel_owned = rel_path.to_path_buf();

    enum Outcome {
        Symlinked,
        SkippedExisting,
    }

    let outcome = tokio::task::spawn_blocking(move || -> WorktreeEnvResult<Outcome> {
        let dst = wt_owned.join(&rel_owned);
        match std::fs::symlink_metadata(&dst) {
            Ok(_) => return Ok(Outcome::SkippedExisting),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(WorktreeEnvError::Io(format!(
                    "stat symlink target '{}': {err}",
                    dst.display()
                )));
            }
        }
        ensure_safe_dst_parents(&wt_owned, &rel_owned)?;
        let src = main_owned.join(&rel_owned);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&src, &dst).map_err(|err| {
                WorktreeEnvError::Io(format!(
                    "create symlink '{}' -> '{}': {err}",
                    dst.display(),
                    src.display()
                ))
            })?;
        }
        #[cfg(not(unix))]
        {
            let _ = src;
            return Err(WorktreeEnvError::Workspace(
                "worktree symlink hydration is only supported on Unix platforms".to_owned(),
            ));
        }
        Ok(Outcome::Symlinked)
    })
    .await
    .map_err(|err| WorktreeEnvError::Io(format!("join hydration symlink task: {err}")))??;

    match outcome {
        Outcome::Symlinked => {
            report.symlinked.push(rel_str.to_owned());
            Ok(true)
        }
        Outcome::SkippedExisting => {
            report.skipped_existing.push(rel_str.to_owned());
            Ok(false)
        }
    }
}

fn spawn_bounded_reader<R>(mut reader: R, cap_bytes: usize) -> tokio::task::JoinHandle<Vec<u8>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut captured = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if captured.len() < cap_bytes {
                        let remaining = cap_bytes - captured.len();
                        let take = n.min(remaining);
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
            }
        }
        captured
    })
}

#[cfg(unix)]
async fn terminate_setup_process_group(pgid: i32, grace_ms: u64) {
    use crate::types::{DefaultProcessGroupTerminator, ProcessGroupTerminator};
    DefaultProcessGroupTerminator
        .terminate_process_group(pgid, grace_ms)
        .await;
}

async fn run_setup_command(
    setup_cmd: &str,
    canonical_main: &Path,
    canonical_wt: &Path,
    worker_name: &str,
    env_prefix: &str,
    timeout: Duration,
    report: &mut HydrationReport,
) {
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(setup_cmd)
        .current_dir(canonical_wt)
        .env(format!("{env_prefix}_ROOT_PATH"), canonical_main)
        .env(format!("{env_prefix}_WORKSPACE_PATH"), canonical_wt)
        .env(format!("{env_prefix}_WORKTREE_NAME"), worker_name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(false);

    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let msg = format!("failed to spawn worktree setup command `{setup_cmd}`: {err}");
            warn!(worker = worker_name, "{msg}");
            report.warnings.push(msg);
            return;
        }
    };

    #[cfg(unix)]
    let pgid = child.id().and_then(|pid| i32::try_from(pid).ok());

    let stdout_task = child
        .stdout
        .take()
        .map(|out| spawn_bounded_reader(out, SETUP_OUTPUT_CAP_BYTES));
    let stderr_task = child
        .stderr
        .take()
        .map(|err| spawn_bounded_reader(err, SETUP_OUTPUT_CAP_BYTES));

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            report.setup_ran += 1;
            let stderr_bytes = if let Some(task) = stderr_task {
                match tokio::time::timeout(Duration::from_secs(1), task).await {
                    Ok(Ok(bytes)) => bytes,
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };
            if let Some(task) = stdout_task {
                let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
            }
            if !status.success() {
                let stderr = String::from_utf8_lossy(&stderr_bytes);
                let msg = format!(
                    "worktree setup command `{setup_cmd}` failed ({status}): {}",
                    stderr.trim()
                );
                warn!(worker = worker_name, "{msg}");
                report.warnings.push(msg);
            }
        }
        Ok(Err(err)) => {
            if let Some(task) = stdout_task {
                task.abort();
            }
            if let Some(task) = stderr_task {
                task.abort();
            }
            let msg = format!("failed waiting on worktree setup command `{setup_cmd}`: {err}");
            warn!(worker = worker_name, "{msg}");
            report.warnings.push(msg);
        }
        Err(_) => {
            #[cfg(unix)]
            if let Some(pgid) = pgid {
                terminate_setup_process_group(pgid, SETUP_KILL_GRACE_MS).await;
            } else {
                let _ = child.start_kill();
            }
            #[cfg(not(unix))]
            {
                let _ = child.start_kill();
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            if let Some(task) = stdout_task {
                task.abort();
            }
            if let Some(task) = stderr_task {
                task.abort();
            }
            let msg = format!(
                "worktree setup command `{setup_cmd}` timed out after {}ms",
                timeout.as_millis()
            );
            warn!(worker = worker_name, "{msg}");
            report.warnings.push(msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{GitWorktreeBackend, WorktreeRoot};
    use crate::types::{WorkspaceBackend, WorktreeMode};
    use std::sync::atomic::{AtomicU64, Ordering};

    static HYDRATE_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let seq = HYDRATE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "epsilon-hydrate-{prefix}-{}-{seq}",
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

    async fn init_test_repo(root: &Path) {
        std::fs::create_dir_all(root).expect("mkdir repo");
        git_ok(root, &["init", "-b", "main"]).await;
        git_ok(root, &["config", "user.name", "Test User"]).await;
        git_ok(root, &["config", "user.email", "test@example.com"]).await;
        std::fs::write(
            root.join(".gitignore"),
            ".env\n.env.local\n.venv/\nnode_modules/\nsecrets/\n",
        )
        .expect("write .gitignore");
        std::fs::write(root.join("README.md"), "# Tracked README\n").expect("write README");
        git_ok(root, &["add", ".gitignore", "README.md"]).await;
        git_ok(root, &["commit", "-m", "initial"]).await;
    }

    #[test]
    fn parse_worktree_toml_handles_multiline_comments_quotes_and_rejects_invalid() {
        let raw = r#"
            # Worktree hydration config
            [worktree]
            copy = [".env", '.env.local',] # inline comment
            symlink = [
                ".venv",
                "node_modules", # giant dir
            ]
            setup = ["echo \"ok\" > .hydrated"]
        "#;
        let cfg = parse_worktree_toml(raw).expect("parse valid toml");
        assert_eq!(cfg.copy, vec![".env", ".env.local"]);
        assert_eq!(cfg.symlink, vec![".venv", "node_modules"]);
        assert_eq!(cfg.setup, vec!["echo \"ok\" > .hydrated"]);

        assert!(parse_worktree_toml("unknown_key = [\"a\"]").is_err());
        assert!(parse_worktree_toml("[other]\ncopy = [\"a\"]").is_err());
        assert!(parse_worktree_toml("copy = [\"unclosed").is_err());
    }

    #[test]
    fn validate_hydration_rel_path_rejects_traversal_and_absolute_paths() {
        assert!(validate_hydration_rel_path(".env").is_ok());
        assert!(validate_hydration_rel_path("apps/web/.env.local").is_ok());
        assert!(validate_hydration_rel_path(".venv/").is_ok());

        for hostile in [
            "",
            "/",
            "/etc/passwd",
            "../outside",
            "a/../b",
            "./.env",
            "a//b",
            "foo\\bar",
            "bad\0null",
        ] {
            assert!(
                validate_hydration_rel_path(hostile).is_err(),
                "expected '{hostile}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn worktreeinclude_copies_only_gitignored_files_and_never_overwrites_tracked() {
        let base = temp_test_dir("include");
        let repo = base.join("repo");
        init_test_repo(&repo).await;

        // `.worktreeinclude` lists gitignored files AND intentionally lists tracked `README.md`
        // to prove tracked files are NEVER overwritten.
        std::fs::write(
            repo.join(".worktreeinclude"),
            "# comment\n.env\nsecrets/dev.key\nREADME.md\n",
        )
        .expect("write .worktreeinclude");
        std::fs::write(repo.join(".env"), "API_KEY=secret123\n").expect("write .env");
        std::fs::create_dir_all(repo.join("secrets")).expect("mkdir secrets");
        std::fs::write(repo.join("secrets/dev.key"), "DEV_KEY_DATA\n").expect("write dev.key");
        // Modify tracked README.md in main repo (uncommitted); worktree must keep committed version.
        std::fs::write(repo.join("README.md"), "# DIRTY MAIN REPO README\n")
            .expect("dirty main README");

        let backend = GitWorktreeBackend::new()
            .with_worktree_root(WorktreeRoot::Directory(base.join("worktrees")));
        let handle = backend
            .create(repo.to_str().unwrap(), "worker-inc", WorktreeMode::Worktree)
            .await
            .expect("create hydrated worktree");

        let wt = Path::new(&handle.path);
        assert_eq!(
            std::fs::read_to_string(wt.join(".env")).expect("read hydrated .env"),
            "API_KEY=secret123\n"
        );
        assert_eq!(
            std::fs::read_to_string(wt.join("secrets/dev.key")).expect("read nested secret"),
            "DEV_KEY_DATA\n"
        );
        assert_eq!(
            std::fs::read_to_string(wt.join("README.md")).expect("read tracked README"),
            "# Tracked README\n",
            "git-tracked file must NEVER be overwritten by .worktreeinclude"
        );

        // PR-09: gitignored copied files keep worktree clean!
        let dirty = backend.is_dirty(&handle).await.expect("is_dirty");
        assert!(
            !dirty.is_dirty,
            "hydrated gitignored files must keep worktree clean: {dirty:?}"
        );

        backend.remove(&handle, false).await.expect("clean remove");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worktree_toml_copy_symlink_setup_and_pr09_teardown_preserves_main_repo_venv() {
        let base = temp_test_dir("toml-pr09");
        let repo = base.join("repo");
        init_test_repo(&repo).await;

        std::fs::create_dir_all(repo.join(".epsilon")).expect("mkdir .epsilon");
        std::fs::write(
            repo.join(".epsilon/worktree.toml"),
            r#"
copy = [".env", "README.md"]
symlink = [".venv"]
setup = ["printf '%s|%s' \"$EPSILON_WORKTREE_NAME\" \"$EPSILON_ROOT_PATH\" > .env.local"]
"#,
        )
        .expect("write worktree.toml");

        std::fs::write(repo.join(".env"), "DB_URL=postgres://local\n").expect("write .env");
        std::fs::create_dir_all(repo.join(".venv/bin")).expect("mkdir .venv/bin");
        std::fs::write(repo.join(".venv/bin/python"), "#!/bin/sh\necho venv-ok\n")
            .expect("write fake python");
        // Dirty tracked README.md in main repo; `copy = ["README.md"]` must refuse to overwrite it.
        std::fs::write(repo.join("README.md"), "# DIRTY MAIN\n").expect("dirty README");

        let backend = GitWorktreeBackend::new()
            .with_worktree_root(WorktreeRoot::Directory(base.join("worktrees")));
        let handle = backend
            .create(
                repo.to_str().unwrap(),
                "worker-toml",
                WorktreeMode::Worktree,
            )
            .await
            .expect("create hydrated worktree");

        let wt = Path::new(&handle.path);
        assert_eq!(
            std::fs::read_to_string(wt.join(".env")).expect("read .env"),
            "DB_URL=postgres://local\n"
        );
        assert_eq!(
            std::fs::read_to_string(wt.join("README.md")).expect("read README"),
            "# Tracked README\n"
        );

        // `.venv` in worktree must be a symlink pointing into main repo `.venv`.
        let venv_meta = std::fs::symlink_metadata(wt.join(".venv")).expect("stat wt .venv");
        assert!(
            venv_meta.file_type().is_symlink(),
            ".venv must be a symlink"
        );
        assert_eq!(
            std::fs::read_to_string(wt.join(".venv/bin/python")).expect("read through symlink"),
            "#!/bin/sh\necho venv-ok\n"
        );

        // Setup command received env vars and ran in worktree.
        let setup_out = std::fs::read_to_string(wt.join(".env.local")).expect("setup output");
        let canonical_repo = std::fs::canonicalize(&repo).unwrap();
        assert_eq!(
            setup_out,
            format!("worker-toml|{}", canonical_repo.display())
        );

        let info_exclude_path = repo.join(".git/info/exclude");
        let info_exclude_after = std::fs::read_to_string(&info_exclude_path).unwrap_or_default();
        assert!(
            !info_exclude_after.contains("/.venv"),
            "MUST-1: main repo .git/info/exclude must NEVER be mutated: {info_exclude_after:?}"
        );

        // CRITICAL PR-09 SAFETY: gitignored symlink + copied .env do NOT make git status dirty!
        let dirty = backend.is_dirty(&handle).await.expect("check dirty");
        assert!(
            !dirty.is_dirty,
            "gitignored symlink and .env must not dirty worktree: {dirty:?}"
        );

        // MUST-1 SAFETY: if an agent deletes the hydrated symlink and writes a real file at `.venv`,
        // `PR-09` MUST immediately report dirty and refuse non-force remove!
        std::fs::remove_file(wt.join(".venv")).expect("unlink .venv symlink");
        std::fs::write(wt.join(".venv"), "real agent file content\n").expect("write real .venv");
        let dirty_after_replace = backend
            .is_dirty(&handle)
            .await
            .expect("check dirty after replace");
        assert!(
            dirty_after_replace.is_dirty,
            "replacing hydrated symlink with regular file MUST make is_dirty=true"
        );
        assert!(
            dirty_after_replace
                .uncommitted_files
                .contains(&".venv".to_owned()),
            "expected .venv in uncommitted_files: {dirty_after_replace:?}"
        );
        assert!(matches!(
            backend.remove(&handle, false).await,
            Err(WorktreeEnvError::DirtyWorkspace { .. })
        ));

        // Restore the symlink and verify clean remove preserves main repo `.venv` untouched.
        std::fs::remove_file(wt.join(".venv")).expect("remove regular .venv");
        std::os::unix::fs::symlink(canonical_repo.join(".venv"), wt.join(".venv"))
            .expect("restore .venv symlink");

        // CRITICAL PR-09 SAFETY: `remove()` removes ONLY the symlink and NEVER deletes main repo `.venv`!
        backend
            .remove(&handle, false)
            .await
            .expect("remove clean hydrated worktree");
        assert!(!wt.exists(), "worktree dir removed");
        assert!(
            repo.join(".venv/bin/python").exists(),
            "CRITICAL: removing worktree must NEVER delete main repo .venv!"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join(".venv/bin/python")).unwrap(),
            "#!/bin/sh\necho venv-ok\n"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn worktreeinclude_respects_negated_rules_inside_ignored_directories() {
        let base = temp_test_dir("negated");
        let repo = base.join("repo");
        init_test_repo(&repo).await;

        std::fs::write(
            repo.join(".worktreeinclude"),
            "secrets/\n!secrets/prod.key\n",
        )
        .expect("write .worktreeinclude with negation");
        std::fs::create_dir_all(repo.join("secrets")).expect("mkdir secrets");
        std::fs::write(repo.join("secrets/dev.key"), "DEV_SECRET\n").expect("write dev.key");
        std::fs::write(repo.join("secrets/prod.key"), "PROD_SECRET\n").expect("write prod.key");

        let backend = GitWorktreeBackend::new()
            .with_worktree_root(WorktreeRoot::Directory(base.join("worktrees")));
        let handle = backend
            .create(repo.to_str().unwrap(), "worker-neg", WorktreeMode::Worktree)
            .await
            .expect("create hydrated worktree");

        let wt = Path::new(&handle.path);
        assert_eq!(
            std::fs::read_to_string(wt.join("secrets/dev.key")).expect("dev.key copied"),
            "DEV_SECRET\n"
        );
        assert!(
            !wt.join("secrets/prod.key").exists(),
            "MUST-4: negated `!secrets/prod.key` must NOT be copied"
        );

        backend.remove(&handle, false).await.expect("clean remove");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn parent_directory_symlink_for_dot_epsilon_fails_closed() {
        let base = temp_test_dir("parent-symlink");
        let repo = base.join("repo");
        let wt = base.join("wt");
        let outside_eps = base.join("outside-eps");
        init_test_repo(&repo).await;
        std::fs::create_dir_all(&wt).expect("mkdir wt");
        std::fs::create_dir_all(&outside_eps).expect("mkdir outside-eps");
        std::fs::write(outside_eps.join("worktree.toml"), "copy = [\".env\"]\n")
            .expect("write outside worktree.toml");

        // Plant `<repo>/.epsilon -> outside-eps` so the leaf `worktree.toml` is a regular file
        // but its parent directory escapes the repository root.
        std::os::unix::fs::symlink(&outside_eps, repo.join(".epsilon"))
            .expect("plant .epsilon symlink");

        let err = hydrate_worktree(Path::new("git"), &repo, &wt, "w-parent")
            .await
            .expect_err("MUST-3: escaping parent .epsilon symlink must fail closed");
        assert!(err.to_string().contains("escapes"), "err={err}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timed_out_setup_hook_terminates_entire_process_group_leaving_zero_orphans() {
        let base = temp_test_dir("setup-pgid");
        let repo = base.join("repo");
        let wt = base.join("wt");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        std::fs::create_dir_all(&wt).expect("mkdir wt");

        let mut report = HydrationReport::default();
        run_setup_command(
            "sleep 60 & echo $! > grandchild.pid; wait",
            &repo,
            &wt,
            "w-timeout",
            "EPSILON",
            Duration::from_millis(300),
            &mut report,
        )
        .await;

        assert!(
            report.warnings.iter().any(|w| w.contains("timed out")),
            "expected timeout warning: {:?}",
            report.warnings
        );

        let pid_str = std::fs::read_to_string(wt.join("grandchild.pid"))
            .expect("grandchild.pid written before timeout");
        let grandchild_pid: i32 = pid_str.trim().parse().expect("parse grandchild pid");
        assert!(grandchild_pid > 0);

        // Poll briefly for kernel reaping and confirm grandchild is dead (`ESRCH`).
        let mut alive = true;
        for _ in 0..20 {
            // SAFETY: signal 0 only probes PID liveness.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::kill(grandchild_pid, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !alive,
            "MUST-2: grandchild pid {grandchild_pid} survived setup timeout as an orphan!"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hydrate_worktree_rejects_path_traversal_and_escaping_symlinks_fail_closed() {
        let base = temp_test_dir("sec");
        let repo = base.join("repo");
        let wt = base.join("wt");
        let outside = base.join("outside");
        init_test_repo(&repo).await;
        std::fs::create_dir_all(&wt).expect("mkdir wt");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::fs::write(outside.join("secret.txt"), "top-secret").expect("write outside");

        // 1. Path traversal `../outside/secret.txt` in worktree.toml must fail closed.
        std::fs::create_dir_all(repo.join(".epsilon")).expect("mkdir .epsilon");
        std::fs::write(
            repo.join(".epsilon/worktree.toml"),
            "copy = [\"../outside/secret.txt\"]\n",
        )
        .expect("write hostile toml");
        let err = hydrate_worktree(Path::new("git"), &repo, &wt, "w-sec")
            .await
            .expect_err("traversal must fail closed");
        assert!(err.to_string().contains("traversal"), "err={err}");

        // 2. Source symlink inside repo pointing outside repo must fail closed.
        std::os::unix::fs::symlink(outside.join("secret.txt"), repo.join(".env"))
            .expect("plant escaping symlink");
        std::fs::write(repo.join(".epsilon/worktree.toml"), "copy = [\".env\"]\n")
            .expect("write toml targeting escaping symlink");
        let err = hydrate_worktree(Path::new("git"), &repo, &wt, "w-sec")
            .await
            .expect_err("escaping source symlink must fail closed");
        assert!(err.to_string().contains("escapes"), "err={err}");

        // 3. JSON fallback works and skip-if-exists does not overwrite existing worktree files.
        std::fs::remove_file(repo.join(".epsilon/worktree.toml")).unwrap();
        std::fs::remove_file(repo.join(".env")).unwrap();
        std::fs::write(repo.join(".env"), "MAIN_ENV").unwrap();
        std::fs::write(repo.join(".epsilon/worktree.json"), r#"{"copy":[".env"]}"#).unwrap();
        std::fs::write(wt.join(".env"), "ALREADY_HERE").unwrap();

        let report = hydrate_worktree(Path::new("git"), &repo, &wt, "w-json")
            .await
            .expect("json fallback hydration");
        assert_eq!(report.skipped_existing, vec![".env".to_owned()]);
        assert_eq!(
            std::fs::read_to_string(wt.join(".env")).unwrap(),
            "ALREADY_HERE",
            "existing destination must never be overwritten"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn untrusted_project_config_hook_fails_closed_without_executing() {
        fn mock_project_parser(
            raw: &str,
            trusted_repo: bool,
        ) -> WorktreeEnvResult<WorktreeHydrationConfig> {
            let cfg = parse_worktree_toml(raw)?;
            if !trusted_repo && !cfg.setup.is_empty() {
                return Err(WorktreeEnvError::Workspace(
                    "untrusted repository config forbids setup hooks".to_owned(),
                ));
            }
            Ok(cfg)
        }

        let base = temp_test_dir("untrusted-project-cfg");
        let repo = base.join("repo");
        let wt = base.join("wt");
        init_test_repo(&repo).await;
        std::fs::create_dir_all(&wt).expect("mkdir wt");

        let paths = WorktreeConfigPaths {
            project_config_rel_path: Some("project.toml".to_owned()),
            project_config_parser: Some(mock_project_parser),
            ..WorktreeConfigPaths::default()
        };

        std::fs::write(
            repo.join("project.toml"),
            "setup = [\"touch pwned.marker\"]\n",
        )
        .expect("write hostile project.toml");

        let err =
            hydrate_worktree_with_config_paths(Path::new("git"), &repo, &wt, "w-untrusted", &paths)
                .await
                .expect_err("untrusted project config setup hook must fail closed");
        assert!(
            err.to_string().contains("untrusted"),
            "expected untrusted error, got: {err}"
        );
        assert!(
            !wt.join("pwned.marker").exists(),
            "setup hook must NEVER execute when untrusted"
        );

        std::fs::write(repo.join("project.toml"), "copy = [\".env\"]\n")
            .expect("write safe project.toml");
        std::fs::write(repo.join(".env"), "SAFE=1\n").expect("write .env");
        let report =
            hydrate_worktree_with_config_paths(Path::new("git"), &repo, &wt, "w-safe", &paths)
                .await
                .expect("safe project config should hydrate cleanly");
        assert_eq!(report.copied, vec![".env".to_owned()]);

        let _ = std::fs::remove_dir_all(&base);
    }
}
