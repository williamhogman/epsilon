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
use std::time::Duration;

use epsilon_core::{CoreError, CoreResult};
use serde::Deserialize;
use tokio::process::Command;
use tracing::{debug, warn};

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

/// Declarative worktree hydration config parsed from `.epsilon/worktree.toml` or
/// `.epsilon/worktree.json`.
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
) -> CoreResult<HydrationReport> {
    let canonical_main = tokio::fs::canonicalize(main_repo_root)
        .await
        .map_err(|err| {
            CoreError::Workspace(format!(
                "canonicalize main repo root '{}': {err}",
                main_repo_root.display()
            ))
        })?;
    let canonical_wt = tokio::fs::canonicalize(worktree_path)
        .await
        .map_err(|err| {
            CoreError::Workspace(format!(
                "canonicalize worktree path '{}': {err}",
                worktree_path.display()
            ))
        })?;

    if canonical_main == canonical_wt {
        return Ok(HydrationReport::default());
    }

    let mut report = HydrationReport::default();

    // 1. `.worktreeinclude` (gitignored-only candidates).
    let include_path = canonical_main.join(WORKTREE_INCLUDE_FILE);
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

    // 2. `.epsilon/worktree.toml` (with `.epsilon/worktree.json` fallback).
    let config = load_worktree_config(&canonical_main).await?;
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
            if symlinked_now {
                ensure_gitignored_symlink_excluded(
                    git_bin,
                    &canonical_main,
                    &canonical_wt,
                    &rel_str,
                )
                .await?;
            }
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
pub fn validate_hydration_rel_path(raw: &str) -> CoreResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err(CoreError::Workspace(format!(
            "invalid hydration path '{raw}': empty, NUL, or backslash forbidden"
        )));
    }
    if raw.starts_with('/') {
        return Err(CoreError::Workspace(format!(
            "invalid hydration path '{raw}': must be relative to repository root"
        )));
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.contains("//") {
        return Err(CoreError::Workspace(format!(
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
                    return Err(CoreError::Workspace(format!(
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
                return Err(CoreError::Workspace(format!(
                    "invalid hydration path '{raw}': traversal or absolute component forbidden"
                )));
            }
        }
    }
    if count == 0 {
        return Err(CoreError::Workspace(format!(
            "invalid hydration path '{raw}': no path components"
        )));
    }
    Ok(normalized)
}

fn path_to_posix_str(path: &Path) -> CoreResult<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| {
                    CoreError::Workspace(format!("non-UTF-8 hydration path '{}'", path.display()))
                })?;
                parts.push(s);
            }
            _ => {
                return Err(CoreError::Workspace(format!(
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
) -> CoreResult<Option<String>> {
    match tokio::fs::symlink_metadata(file_path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let resolved = tokio::fs::canonicalize(file_path).await.map_err(|err| {
                    CoreError::Workspace(format!(
                        "resolve config symlink '{}': {err}",
                        file_path.display()
                    ))
                })?;
                if !resolved.starts_with(canonical_main) {
                    return Err(CoreError::Workspace(format!(
                        "refusing to read config symlink '{}' escaping repository root",
                        file_path.display()
                    )));
                }
            }
            let content = tokio::fs::read_to_string(file_path).await.map_err(|err| {
                CoreError::Io(format!(
                    "read hydration config '{}': {err}",
                    file_path.display()
                ))
            })?;
            Ok(Some(content))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CoreError::Io(format!(
            "stat hydration config '{}': {err}",
            file_path.display()
        ))),
    }
}

async fn load_worktree_config(
    canonical_main: &Path,
) -> CoreResult<Option<WorktreeHydrationConfig>> {
    let toml_path = canonical_main.join(WORKTREE_TOML_REL_PATH);
    if let Some(raw) = read_repo_config_file(canonical_main, &toml_path).await? {
        return parse_worktree_toml(&raw).map(Some);
    }
    let json_path = canonical_main.join(WORKTREE_JSON_REL_PATH);
    if let Some(raw) = read_repo_config_file(canonical_main, &json_path).await? {
        let cfg: WorktreeHydrationConfig = serde_json::from_str(&raw).map_err(|err| {
            CoreError::Workspace(format!("invalid JSON in '{WORKTREE_JSON_REL_PATH}': {err}"))
        })?;
        return Ok(Some(cfg));
    }
    Ok(None)
}

/// Parse `.epsilon/worktree.toml` supporting `copy = [...]`, `symlink = [...]`, `setup = [...]`,
/// optional `[worktree]` header, `#` comments, single/double-quoted strings, and multi-line arrays.
pub fn parse_worktree_toml(input: &str) -> CoreResult<WorktreeHydrationConfig> {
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
                return Err(CoreError::Workspace(format!(
                    "malformed TOML section header '[{section}' in '{WORKTREE_TOML_REL_PATH}'"
                )));
            }
            if section != "worktree" {
                return Err(CoreError::Workspace(format!(
                    "unsupported TOML section '[{section}]' in '{WORKTREE_TOML_REL_PATH}'"
                )));
            }
            cursor.skip_to_eol_or_comment()?;
            continue;
        }

        let key = cursor.read_ident()?;
        cursor.skip_inline_ws();
        if cursor.bump() != Some('=') {
            return Err(CoreError::Workspace(format!(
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
                return Err(CoreError::Workspace(format!(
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

    fn skip_to_eol_or_comment(&mut self) -> CoreResult<()> {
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
            Some(unexpected) => Err(CoreError::Workspace(format!(
                "unexpected trailing character '{unexpected}' in '{WORKTREE_TOML_REL_PATH}'"
            ))),
        }
    }

    fn read_ident(&mut self) -> CoreResult<String> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(CoreError::Workspace(format!(
                "expected identifier at byte {} in '{WORKTREE_TOML_REL_PATH}'",
                self.pos
            )));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn read_string(&mut self) -> CoreResult<String> {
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
                                return Err(CoreError::Workspace(format!(
                                    "unsupported escape '\\{other}' in '{WORKTREE_TOML_REL_PATH}'"
                                )));
                            }
                            None => {
                                return Err(CoreError::Workspace(format!(
                                    "unterminated escape in '{WORKTREE_TOML_REL_PATH}'"
                                )));
                            }
                        },
                        '\n' | '\r' => {
                            return Err(CoreError::Workspace(format!(
                                "unterminated double-quoted string in '{WORKTREE_TOML_REL_PATH}'"
                            )));
                        }
                        other => out.push(other),
                    }
                }
                Err(CoreError::Workspace(format!(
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
                        return Err(CoreError::Workspace(format!(
                            "unterminated literal string in '{WORKTREE_TOML_REL_PATH}'"
                        )));
                    }
                }
                Err(CoreError::Workspace(format!(
                    "unterminated literal string in '{WORKTREE_TOML_REL_PATH}'"
                )))
            }
            other => Err(CoreError::Workspace(format!(
                "expected string literal, found {other:?} in '{WORKTREE_TOML_REL_PATH}'"
            ))),
        }
    }

    fn read_string_array(&mut self) -> CoreResult<Vec<String>> {
        if self.bump() != Some('[') {
            return Err(CoreError::Workspace(format!(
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
                    return Err(CoreError::Workspace(format!(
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
            if is_dir && rule_path_matches(rule, rel_path) {
                true
            } else {
                // Also match files inside a matched directory pattern.
                ancestor_dir_matches(rule, rel_path)
            }
        } else {
            rule_path_matches(rule, rel_path)
        };
        if hit {
            matched = !rule.negated;
        }
    }
    matched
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
) -> CoreResult<Vec<String>> {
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
            matched.insert(rel.to_owned());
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
) -> CoreResult<Vec<String>> {
    let output = Command::new(git_bin)
        .current_dir(repo_root)
        .args(args)
        .output()
        .await
        .map_err(|err| CoreError::Workspace(format!("spawn git ls-files: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CoreError::Workspace(format!(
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
            CoreError::Workspace("non-UTF-8 path returned by git ls-files".to_owned())
        })?;
        results.push(s.to_owned());
    }
    Ok(results)
}

async fn is_git_tracked(git_bin: &Path, canonical_main: &Path, rel_str: &str) -> CoreResult<bool> {
    let status = Command::new(git_bin)
        .current_dir(canonical_main)
        .args(["ls-files", "--error-unmatch", "--", rel_str])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map_err(|err| {
            CoreError::Workspace(format!("spawn git ls-files --error-unmatch: {err}"))
        })?;
    Ok(status.success())
}

async fn is_git_ignored(git_bin: &Path, repo_dir: &Path, rel_str: &str) -> CoreResult<bool> {
    let status = Command::new(git_bin)
        .current_dir(repo_dir)
        .args(["check-ignore", "-q", "--", rel_str])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map_err(|err| CoreError::Workspace(format!("spawn git check-ignore: {err}")))?;
    Ok(status.success())
}

/// When `.gitignore` uses a trailing-slash directory rule (e.g. `.venv/`, `node_modules/`), git
/// ignores the real directory in `main_repo_root` (`S_IFDIR`) but NOT a symlink (`S_IFLNK`) of the
/// same name in a linked worktree, which would falsely dirty `git status` under `PR-09`.
///
/// Whenever `rel_str` is already gitignored in `main_repo_root` but NOT yet ignored as a symlink
/// in `worktree_path`, idempotently add `/<rel_str>` to `<git-common-dir>/info/exclude` without
/// touching tracked `.gitignore`.
async fn ensure_gitignored_symlink_excluded(
    git_bin: &Path,
    canonical_main: &Path,
    canonical_wt: &Path,
    rel_str: &str,
) -> CoreResult<()> {
    if !is_git_ignored(git_bin, canonical_main, rel_str).await? {
        return Ok(());
    }
    if is_git_ignored(git_bin, canonical_wt, rel_str).await? {
        return Ok(());
    }

    let out = Command::new(git_bin)
        .current_dir(canonical_wt)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .await
        .map_err(|err| {
            CoreError::Workspace(format!("spawn git rev-parse --git-common-dir: {err}"))
        })?;
    if !out.status.success() {
        return Ok(());
    }
    let common_raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if common_raw.is_empty() {
        return Ok(());
    }
    let common_dir = {
        let p = PathBuf::from(&common_raw);
        if p.is_absolute() {
            p
        } else {
            canonical_wt.join(p)
        }
    };
    let info_dir = common_dir.join("info");
    let exclude_path = info_dir.join("exclude");
    let rule = format!("/{rel_str}");

    tokio::task::spawn_blocking(move || -> CoreResult<()> {
        std::fs::create_dir_all(&info_dir).map_err(|err| {
            CoreError::Io(format!(
                "create git info dir '{}': {err}",
                info_dir.display()
            ))
        })?;
        let existing = match std::fs::read_to_string(&exclude_path) {
            Ok(s) => s,
            Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "read git info/exclude '{}': {err}",
                    exclude_path.display()
                )));
            }
        };
        if existing.lines().any(|line| line.trim() == rule) {
            return Ok(());
        }
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&rule);
        updated.push('\n');
        std::fs::write(&exclude_path, updated).map_err(|err| {
            CoreError::Io(format!(
                "write git info/exclude '{}': {err}",
                exclude_path.display()
            ))
        })?;
        Ok(())
    })
    .await
    .map_err(|err| CoreError::Io(format!("join git info/exclude task: {err}")))?
}

fn source_exists_inside_root(canonical_main: &Path, rel: &Path) -> CoreResult<bool> {
    let mut cur = canonical_main.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let resolved = std::fs::canonicalize(&cur).map_err(|err| {
                        CoreError::Workspace(format!(
                            "resolve source symlink '{}': {err}",
                            cur.display()
                        ))
                    })?;
                    if !resolved.starts_with(canonical_main) {
                        return Err(CoreError::Workspace(format!(
                            "refusing to hydrate source '{}': symlink escapes main repository root",
                            rel.display()
                        )));
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "stat source '{}': {err}",
                    cur.display()
                )));
            }
        }
    }

    let resolved = std::fs::canonicalize(&cur).map_err(|err| {
        CoreError::Workspace(format!("canonicalize source '{}': {err}", cur.display()))
    })?;
    if !resolved.starts_with(canonical_main) {
        return Err(CoreError::Workspace(format!(
            "refusing to hydrate source '{}': resolved path escapes main repository root",
            rel.display()
        )));
    }
    Ok(true)
}

fn ensure_safe_dst_parents(canonical_wt: &Path, rel: &Path) -> CoreResult<()> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    let mut cur = canonical_wt.to_path_buf();
    for comp in parent.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::Workspace(format!(
                        "refusing to traverse symlink parent '{}' inside worktree",
                        cur.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(CoreError::Workspace(format!(
                        "expected directory parent '{}' inside worktree",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(|create_err| {
                    CoreError::Io(format!(
                        "create parent directory '{}' inside worktree: {create_err}",
                        cur.display()
                    ))
                })?;
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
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
) -> CoreResult<()> {
    let main_owned = canonical_main.to_path_buf();
    let wt_owned = canonical_wt.to_path_buf();
    let rel_owned = rel_path.to_path_buf();
    let rel_label = rel_str.to_owned();

    enum Outcome {
        Copied,
        SkippedExisting,
        CappedWarning(String),
    }

    let outcome = tokio::task::spawn_blocking(move || -> CoreResult<Outcome> {
        if !source_exists_inside_root(&main_owned, &rel_owned)? {
            return Ok(Outcome::SkippedExisting);
        }
        let dst = wt_owned.join(&rel_owned);
        match std::fs::symlink_metadata(&dst) {
            Ok(_) => return Ok(Outcome::SkippedExisting),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "stat worktree target '{}': {err}",
                    dst.display()
                )));
            }
        }

        ensure_safe_dst_parents(&wt_owned, &rel_owned)?;
        let src = main_owned.join(&rel_owned);
        let src_meta = std::fs::metadata(&src).map_err(|err| {
            CoreError::Io(format!("stat hydration source '{}': {err}", src.display()))
        })?;

        if src_meta.is_file() {
            copy_file_reflink_or_regular(&src, &dst).map_err(|err| {
                CoreError::Io(format!(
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
    .map_err(|err| CoreError::Io(format!("join hydration copy task: {err}")))??;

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
) -> CoreResult<Option<String>> {
    std::fs::create_dir(dst_root).map_err(|err| {
        CoreError::Io(format!(
            "create worktree directory '{}': {err}",
            dst_root.display()
        ))
    })?;

    let mut stack = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];
    while let Some((cur_src, cur_dst)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&cur_src)
            .map_err(|err| CoreError::Io(format!("read directory '{}': {err}", cur_src.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                CoreError::Io(format!("read entry in '{}': {err}", cur_src.display()))
            })?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let entry_src = entry.path();
            let entry_dst = cur_dst.join(entry.file_name());
            let meta = std::fs::symlink_metadata(&entry_src)
                .map_err(|err| CoreError::Io(format!("stat '{}': {err}", entry_src.display())))?;

            if meta.file_type().is_symlink() {
                let resolved = match std::fs::canonicalize(&entry_src) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if !resolved.starts_with(canonical_main) {
                    return Err(CoreError::Workspace(format!(
                        "refusing to copy symlink '{}' escaping main repository root",
                        entry_src.display()
                    )));
                }
                #[cfg(unix)]
                {
                    let link_target = std::fs::read_link(&entry_src).map_err(|err| {
                        CoreError::Io(format!("read_link '{}': {err}", entry_src.display()))
                    })?;
                    std::os::unix::fs::symlink(&link_target, &entry_dst).map_err(|err| {
                        CoreError::Io(format!(
                            "recreate in-repo symlink '{}': {err}",
                            entry_dst.display()
                        ))
                    })?;
                }
            } else if meta.file_type().is_dir() {
                std::fs::create_dir(&entry_dst).map_err(|err| {
                    CoreError::Io(format!(
                        "create worktree subdir '{}': {err}",
                        entry_dst.display()
                    ))
                })?;
                stack.push((entry_src, entry_dst));
            } else if meta.file_type().is_file() {
                let (_used_cow, copied_non_cow) =
                    copy_file_reflink_or_regular(&entry_src, &entry_dst).map_err(|err| {
                        CoreError::Io(format!(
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
) -> CoreResult<bool> {
    let main_owned = canonical_main.to_path_buf();
    let wt_owned = canonical_wt.to_path_buf();
    let rel_owned = rel_path.to_path_buf();

    enum Outcome {
        Symlinked,
        SkippedExisting,
    }

    let outcome = tokio::task::spawn_blocking(move || -> CoreResult<Outcome> {
        let dst = wt_owned.join(&rel_owned);
        match std::fs::symlink_metadata(&dst) {
            Ok(_) => return Ok(Outcome::SkippedExisting),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::Io(format!(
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
                CoreError::Io(format!(
                    "create symlink '{}' -> '{}': {err}",
                    dst.display(),
                    src.display()
                ))
            })?;
        }
        #[cfg(not(unix))]
        {
            let _ = src;
            return Err(CoreError::Workspace(
                "worktree symlink hydration is only supported on Unix platforms".to_owned(),
            ));
        }
        Ok(Outcome::Symlinked)
    })
    .await
    .map_err(|err| CoreError::Io(format!("join hydration symlink task: {err}")))??;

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

async fn run_setup_command(
    setup_cmd: &str,
    canonical_main: &Path,
    canonical_wt: &Path,
    worker_name: &str,
    timeout: Duration,
    report: &mut HydrationReport,
) {
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(setup_cmd)
        .current_dir(canonical_wt)
        .env("EPSILON_ROOT_PATH", canonical_main)
        .env("EPSILON_WORKSPACE_PATH", canonical_wt)
        .env("EPSILON_WORKTREE_NAME", worker_name)
        .kill_on_drop(true);

    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => {
            report.setup_ran += 1;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let msg = format!(
                    "worktree setup command `{setup_cmd}` failed ({}): {}",
                    out.status,
                    stderr.trim()
                );
                warn!(worker = worker_name, "{msg}");
                report.warnings.push(msg);
            }
        }
        Ok(Err(err)) => {
            let msg = format!("failed to spawn worktree setup command `{setup_cmd}`: {err}");
            warn!(worker = worker_name, "{msg}");
            report.warnings.push(msg);
        }
        Err(_) => {
            let msg = format!(
                "worktree setup command `{setup_cmd}` timed out after {}s",
                timeout.as_secs()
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
    use epsilon_core::WorkspaceBackend;
    use epsilon_proto::WorkspaceMode;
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
            .create(
                repo.to_str().unwrap(),
                "worker-inc",
                WorkspaceMode::Worktree,
            )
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
                WorkspaceMode::Worktree,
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

        // CRITICAL PR-09 SAFETY: gitignored symlink + copied .env do NOT make git status dirty!
        let dirty = backend.is_dirty(&handle).await.expect("check dirty");
        assert!(
            !dirty.is_dirty,
            "gitignored symlink and .env must not dirty worktree: {dirty:?}"
        );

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
}
