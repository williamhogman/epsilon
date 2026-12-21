//! Canonical checked-in repository configuration (`epsilon.toml`) with strict schema validation,
//! zero-secret security enforcement (`[D59]`), fail-closed path-traversal checks, untrusted
//! hook/skill trust gating, and backwards compatibility with `.epsilon/worktree.toml` and
//! `.epsilon/mcp.json`.
//!
//! Pure zero-dependency implementation (no external TOML crate, zero ambient OS I/O, no `HashMap`).

use std::collections::BTreeSet;

use epsilon_proto::{AttachmentMode, WorkspaceMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::discovery::normalize_posix_path;
use crate::error::{CoreError, CoreResult};
use crate::project::validate_project_slug;
use crate::seams::WorkspaceFs;

/// Canonical checked-in project configuration filename at the repository root.
pub const PROJECT_CONFIG_FILENAME: &str = "epsilon.toml";

/// Currently supported `epsilon.toml` schema version.
pub const PROJECT_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Legacy declarative worktree hydration config path relative to repository root.
pub const LEGACY_WORKTREE_TOML_REL_PATH: &str = ".epsilon/worktree.toml";

/// Legacy project-scoped MCP JSON config path relative to repository root.
pub const LEGACY_MCP_JSON_REL_PATH: &str = ".epsilon/mcp.json";

/// Maximum accepted size (256 KiB) of `epsilon.toml` or legacy `.epsilon/worktree.toml`.
pub const MAX_PROJECT_CONFIG_BYTES: usize = 256 * 1024;

/// Strict maximum array nesting depth in `parse_strict_toml` to prevent stack-overflow DoS.
pub const MAX_TOML_ARRAY_DEPTH: usize = 16;

/// Allowed `[workspace].default_mode` values in `epsilon.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectWorkspaceMode {
    Worktree,
    Inherit,
    Fork,
}

impl ProjectWorkspaceMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Worktree => "worktree",
            Self::Inherit => "inherit",
            Self::Fork => "fork",
        }
    }
}

impl From<ProjectWorkspaceMode> for WorkspaceMode {
    fn from(mode: ProjectWorkspaceMode) -> Self {
        match mode {
            ProjectWorkspaceMode::Worktree => Self::Worktree,
            ProjectWorkspaceMode::Inherit => Self::Inherit,
            ProjectWorkspaceMode::Fork => Self::Fork,
        }
    }
}

/// Canonical root document parsed from checked-in `epsilon.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Required schema version (currently `1`).
    pub schema_version: u32,
    #[serde(default)]
    pub project: ProjectSection,
    #[serde(default)]
    pub workspace: WorkspaceSection,
    #[serde(default)]
    pub mcp: McpSection,
    #[serde(default)]
    pub skills: SkillsSection,
    #[serde(default)]
    pub budget: BudgetSection,
    #[serde(default)]
    pub swarms: SwarmsSection,
    #[serde(default)]
    pub compute: ComputeSection,
}

/// Optional non-secret `[compute]` advisory defaults in checked-in `epsilon.toml` (`[D59]`).
///
/// Provider binary paths, hostnames, cloud project IDs, and credentials are strictly forbidden
/// here and live solely in user-local `~/.config/epsilon/compute.json` (mode `0600`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeSection {
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub preferred_attachment: Option<AttachmentMode>,
    #[serde(default)]
    pub workdir: Option<String>,
}

/// Optional `[project]` metadata section in `epsilon.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectSection {
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub default_model: Option<String>,
}

/// Optional `[workspace]` hydration and default mode section in `epsilon.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSection {
    #[serde(default)]
    pub default_mode: Option<ProjectWorkspaceMode>,
    #[serde(default)]
    pub copy: Vec<String>,
    #[serde(default)]
    pub symlink: Vec<String>,
    #[serde(default)]
    pub setup: Vec<String>,
}

/// Optional `[mcp]` configuration section in `epsilon.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSection {
    #[serde(default)]
    pub config_path: Option<String>,
}

/// Optional `[skills]` configuration section in `epsilon.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillsSection {
    #[serde(default)]
    pub paths: Vec<String>,
}

/// Optional `[budget]` configuration section in `epsilon.toml`.
///
/// Unset by default (unlimited) unless explicitly configured by the user.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetSection {
    #[serde(default)]
    pub max_tokens: Option<u64>,
    #[serde(default)]
    pub max_prompt_tokens: Option<u64>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
}

/// Optional `[swarms]` configuration section in `epsilon.toml`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmsSection {
    #[serde(default)]
    pub default_workspace_mode: Option<ProjectWorkspaceMode>,
    #[serde(default)]
    pub default_model: Option<String>,
}

/// Source from which an [`EffectiveProjectConfig`] was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectConfigSource {
    EpsilonToml,
    LegacyFiles,
    None,
}

/// Resolved effective project configuration combining `epsilon.toml` with backwards-compatible
/// `.epsilon/worktree.toml` and `.epsilon/mcp.json` fallbacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveProjectConfig {
    pub source: ProjectConfigSource,
    pub project: ProjectSection,
    pub workspace: WorkspaceSection,
    /// Relative path within the repository when an MCP config is declared or `.epsilon/mcp.json` exists.
    pub mcp_config_path: Option<String>,
    /// Relative paths within the repository for project-scoped skills.
    pub skills_paths: Vec<String>,
    pub budget: BudgetSection,
    pub swarms: SwarmsSection,
}

impl Default for EffectiveProjectConfig {
    fn default() -> Self {
        Self {
            source: ProjectConfigSource::None,
            project: ProjectSection::default(),
            workspace: WorkspaceSection::default(),
            mcp_config_path: None,
            skills_paths: Vec::new(),
            budget: BudgetSection::default(),
            swarms: SwarmsSection::default(),
        }
    }
}

impl ProjectConfig {
    /// Return `true` if this configuration declares any executable `workspace.setup` hooks or
    /// repository-local `skills.paths` that require explicit repository trust before execution/loading.
    pub fn has_untrusted_hooks_or_skills(&self) -> bool {
        !self.workspace.setup.is_empty() || !self.skills.paths.is_empty()
    }

    /// Fail-closed trust gate preventing untrusted repositories from silently executing
    /// `workspace.setup` commands or loading repository-scoped `skills.paths`.
    pub fn validate_untrusted_hooks_and_skills(&self, trusted: bool) -> CoreResult<()> {
        if trusted {
            return Ok(());
        }
        let mut blocked = Vec::new();
        if !self.workspace.setup.is_empty() {
            blocked.push(format!(
                "{} workspace.setup hook(s)",
                self.workspace.setup.len()
            ));
        }
        if !self.skills.paths.is_empty() {
            blocked.push(format!("{} skills.paths entry(s)", self.skills.paths.len()));
        }
        if !blocked.is_empty() {
            return Err(CoreError::InvalidState(format!(
                "refusing untrusted repository config in '{PROJECT_CONFIG_FILENAME}': {} require explicit repository trust before running hooks or loading project skills",
                blocked.join(" and ")
            )));
        }
        Ok(())
    }
}

impl EffectiveProjectConfig {
    /// Fail-closed trust gate matching [`ProjectConfig::validate_untrusted_hooks_and_skills`].
    pub fn validate_untrusted_hooks_and_skills(&self, trusted: bool) -> CoreResult<()> {
        if trusted {
            return Ok(());
        }
        let mut blocked = Vec::new();
        if !self.workspace.setup.is_empty() {
            blocked.push(format!(
                "{} workspace.setup hook(s)",
                self.workspace.setup.len()
            ));
        }
        if !self.skills_paths.is_empty() {
            blocked.push(format!("{} skills.paths entry(s)", self.skills_paths.len()));
        }
        if !blocked.is_empty() {
            return Err(CoreError::InvalidState(format!(
                "refusing untrusted repository config: {} require explicit repository trust before running hooks or loading project skills",
                blocked.join(" and ")
            )));
        }
        Ok(())
    }
}

/// Parse and strictly validate a canonical checked-in `epsilon.toml` document.
///
/// Enforces:
/// - `schema_version = 1` required (fail closed on missing or unsupported version).
/// - `#[serde(deny_unknown_fields)]` on root and every section.
/// - Zero secrets (`[D59]`): rejects API tokens, private keys, and secret assignments.
/// - Fail-closed relative path validation (rejects `..`, `.`, absolute paths, `~`, backslashes).
pub fn parse_project_config(input: &str) -> CoreResult<ProjectConfig> {
    if input.len() > MAX_PROJECT_CONFIG_BYTES {
        return Err(CoreError::InvalidEntry(format!(
            "'{PROJECT_CONFIG_FILENAME}' exceeds maximum size of {MAX_PROJECT_CONFIG_BYTES} bytes"
        )));
    }
    if input.contains('\0') {
        return Err(CoreError::InvalidEntry(format!(
            "'{PROJECT_CONFIG_FILENAME}' must not contain NUL bytes"
        )));
    }

    scan_raw_for_secret_tokens(input)?;

    let value = parse_strict_toml(input, PROJECT_CONFIG_FILENAME)?;
    let Some(obj) = value.as_object() else {
        return Err(CoreError::InvalidEntry(format!(
            "'{PROJECT_CONFIG_FILENAME}' root must be a TOML table"
        )));
    };
    if !obj.contains_key("schema_version") {
        return Err(CoreError::InvalidEntry(format!(
            "'{PROJECT_CONFIG_FILENAME}' is missing required 'schema_version = {PROJECT_CONFIG_SCHEMA_VERSION}'"
        )));
    }

    let mut cfg: ProjectConfig = serde_json::from_value(value).map_err(|err| {
        CoreError::InvalidEntry(format!("invalid '{PROJECT_CONFIG_FILENAME}': {err}"))
    })?;

    if cfg.schema_version != PROJECT_CONFIG_SCHEMA_VERSION {
        return Err(CoreError::InvalidEntry(format!(
            "unsupported schema_version {} in '{PROJECT_CONFIG_FILENAME}' (expected {PROJECT_CONFIG_SCHEMA_VERSION})",
            cfg.schema_version
        )));
    }

    validate_and_normalize_project_config(&mut cfg)?;
    Ok(cfg)
}

fn validate_and_normalize_project_config(cfg: &mut ProjectConfig) -> CoreResult<()> {
    if let Some(ref slug) = cfg.project.slug {
        validate_project_slug(slug)?;
    }
    if let Some(ref mut name) = cfg.project.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidEntry(
                "'project.name' must not be empty".to_owned(),
            ));
        }
        scan_string_for_secret_assignment(trimmed, "project.name")?;
        *name = trimmed.to_owned();
    }
    if let Some(ref mut model) = cfg.project.default_model {
        validate_config_model_id(model, "project.default_model")?;
    }
    if let Some(ref mut model) = cfg.swarms.default_model {
        validate_config_model_id(model, "swarms.default_model")?;
    }

    for entry in &mut cfg.workspace.copy {
        *entry = validate_repo_rel_path(entry, "workspace.copy")?;
    }
    for entry in &mut cfg.workspace.symlink {
        *entry = validate_repo_rel_path(entry, "workspace.symlink")?;
    }
    for cmd in &cfg.workspace.setup {
        if cmd.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "'workspace.setup' entries must not be empty".to_owned(),
            ));
        }
        scan_string_for_secret_assignment(cmd, "workspace.setup")?;
    }

    if let Some(ref mut mcp_path) = cfg.mcp.config_path {
        *mcp_path = validate_repo_rel_path(mcp_path, "mcp.config_path")?;
    }

    for entry in &mut cfg.skills.paths {
        *entry = validate_repo_rel_path(entry, "skills.paths")?;
    }

    if let Some(ref mut profile) = cfg.compute.default_profile {
        let trimmed = profile.trim();
        crate::compute::validate_sandbox_slug("compute.default_profile", trimmed)?;
        *profile = trimmed.to_owned();
    }
    if let Some(ref mut workdir) = cfg.compute.workdir {
        let trimmed = workdir.trim();
        crate::compute::validate_sandbox_workdir(trimmed)?;
        *workdir = normalize_posix_path(trimmed);
    }

    Ok(())
}

fn validate_config_model_id(model: &mut String, field: &str) -> CoreResult<()> {
    let trimmed = model.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' must be non-empty and at most 256 bytes"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' must not start with '-'"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' must not contain whitespace or control characters"
        )));
    }
    scan_string_for_secret_assignment(trimmed, field)?;
    *model = trimmed.to_owned();
    Ok(())
}

/// Strictly validate a repository-relative path in `epsilon.toml`, rejecting absolute paths,
/// path traversal (`..`, `.`), `~` expansion, backslashes, Windows drive prefixes, and control chars.
pub fn validate_repo_rel_path(raw: &str, field: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path must not be empty"
        )));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path '{trimmed}' contains disallowed control characters"
        )));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.starts_with('~') {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path '{trimmed}' must be relative to the repository root (absolute or home-prefixed paths are rejected)"
        )));
    }
    if trimmed.contains('\\') {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path '{trimmed}' must use '/' separators (backslashes are rejected)"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path '{trimmed}' must not contain a drive prefix"
        )));
    }

    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' path '{trimmed}' must not resolve to empty"
        )));
    }
    let mut normalized_parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CoreError::InvalidEntry(format!(
                "'{field}' path '{trimmed}' contains disallowed segment '{seg}' (path traversal rejected)"
            )));
        }
        normalized_parts.push(seg);
    }
    Ok(normalized_parts.join("/"))
}

/// Reject secret-like tokens and private key headers anywhere in checked-in `epsilon.toml` (`[D59]`).
fn scan_raw_for_secret_tokens(input: &str) -> CoreResult<()> {
    for (line_idx, line) in input.lines().enumerate() {
        let line_no = line_idx + 1;
        if contains_private_key_header(line) {
            return Err(CoreError::InvalidEntry(format!(
                "'{PROJECT_CONFIG_FILENAME}' line {line_no} contains a private key block; checked-in project config must never contain secrets (store credentials in ~/.epsilon/daemon.env)"
            )));
        }
        if let Some(kind) = detect_secret_token_in_text(line) {
            return Err(CoreError::InvalidEntry(format!(
                "'{PROJECT_CONFIG_FILENAME}' line {line_no} appears to contain a hardcoded {kind}; checked-in project config must never contain secrets (store credentials in ~/.epsilon/daemon.env)"
            )));
        }
        // Check non-comment portion for secret KEY=VALUE assignments.
        let code_part = strip_toml_line_comment(line);
        if contains_hardcoded_secret_assignment(code_part) {
            return Err(CoreError::InvalidEntry(format!(
                "'{PROJECT_CONFIG_FILENAME}' line {line_no} appears to contain a secret assignment; checked-in project config must never contain secrets (store credentials in ~/.epsilon/daemon.env)"
            )));
        }
    }
    Ok(())
}

fn scan_string_for_secret_assignment(value: &str, field: &str) -> CoreResult<()> {
    if contains_private_key_header(value) {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' contains a private key block; secrets are forbidden in '{PROJECT_CONFIG_FILENAME}'"
        )));
    }
    if let Some(kind) = detect_secret_token_in_text(value) {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' appears to contain a hardcoded {kind}; secrets are forbidden in '{PROJECT_CONFIG_FILENAME}'"
        )));
    }
    if contains_hardcoded_secret_assignment(value) {
        return Err(CoreError::InvalidEntry(format!(
            "'{field}' appears to contain a hardcoded secret assignment; secrets are forbidden in '{PROJECT_CONFIG_FILENAME}'"
        )));
    }
    Ok(())
}

fn contains_private_key_header(text: &str) -> bool {
    text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----")
}

fn detect_secret_token_in_text(text: &str) -> Option<&'static str> {
    // Split on common delimiters so tokens inside quotes or shell commands are inspected directly.
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | ';' | '[' | ']' | '(' | ')')
    }) {
        if token.is_empty() {
            continue;
        }
        // Google / Gemini API keys: `AIza` + >= 20 URL-safe base64 chars
        if let Some(rest) = token.strip_prefix("AIza")
            && rest.len() >= 20
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Some("Google/Gemini API key");
        }
        // OpenAI / Anthropic style keys: `sk-` + >= 16 key chars
        if let Some(rest) = token.strip_prefix("sk-")
            && rest.len() >= 16
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Some("API secret key (`sk-...`)");
        }
        // GitHub personal access tokens
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"] {
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.len() >= 16
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Some("GitHub access token");
            }
        }
        // Slack tokens
        for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.len() >= 16
            {
                return Some("Slack token");
            }
        }
        // AWS access key IDs (`AKIA` + 16 uppercase alphanumeric chars)
        if let Some(rest) = token.strip_prefix("AKIA")
            && rest.len() == 16
            && rest
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Some("AWS access key");
        }
    }
    None
}

fn contains_hardcoded_secret_assignment(text: &str) -> bool {
    const SECRET_ENV_NAMES: &[&str] = &[
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GOOGLE_API_KEY",
        "API_KEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "SECRET_KEY",
        "CLIENT_SECRET",
        "PRIVATE_KEY",
        "PASSWORD",
    ];

    for token in text.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ',')) {
        let cleaned = token.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
        let Some((lhs, rhs)) = cleaned.split_once('=') else {
            continue;
        };
        let key = lhs.trim().to_ascii_uppercase();
        if !SECRET_ENV_NAMES
            .iter()
            .any(|s| key == *s || key.ends_with(&format!("_{s}")))
        {
            continue;
        }
        let val = rhs.trim().trim_matches(|c| matches!(c, '"' | '\''));
        if val.is_empty() {
            continue;
        }
        // Allow explicit env-var references like `API_KEY=$MY_KEY` or `${MY_KEY}`.
        if val.starts_with('$') {
            continue;
        }
        return true;
    }
    false
}

fn strip_toml_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

/// Resolve effective project configuration from optional `epsilon.toml`, legacy
/// `.epsilon/worktree.toml`, and presence of `.epsilon/mcp.json`.
pub fn resolve_effective_project_config(
    epsilon_toml: Option<&str>,
    legacy_worktree_toml: Option<&str>,
    has_legacy_mcp_json: bool,
) -> CoreResult<EffectiveProjectConfig> {
    if let Some(raw) = epsilon_toml {
        let cfg = parse_project_config(raw)?;
        let mcp_config_path = cfg.mcp.config_path.or_else(|| {
            if has_legacy_mcp_json {
                Some(LEGACY_MCP_JSON_REL_PATH.to_owned())
            } else {
                None
            }
        });
        return Ok(EffectiveProjectConfig {
            source: ProjectConfigSource::EpsilonToml,
            project: cfg.project,
            workspace: cfg.workspace,
            mcp_config_path,
            skills_paths: cfg.skills.paths,
            budget: cfg.budget,
            swarms: cfg.swarms,
        });
    }

    let mut effective = EffectiveProjectConfig::default();
    let mut found_legacy = false;

    if let Some(raw_wt) = legacy_worktree_toml {
        let legacy = parse_legacy_worktree_toml(raw_wt)?;
        effective.workspace.copy = legacy.copy;
        effective.workspace.symlink = legacy.symlink;
        effective.workspace.setup = legacy.setup;
        found_legacy = true;
    }

    if has_legacy_mcp_json {
        effective.mcp_config_path = Some(LEGACY_MCP_JSON_REL_PATH.to_owned());
        found_legacy = true;
    }

    if found_legacy {
        effective.source = ProjectConfigSource::LegacyFiles;
    }
    Ok(effective)
}

/// Load and resolve effective project configuration for `repo_root` through the pure [`WorkspaceFs`] seam.
pub async fn load_effective_project_config(
    fs: &dyn WorkspaceFs,
    repo_root: &str,
) -> CoreResult<EffectiveProjectConfig> {
    let base = normalize_posix_path(repo_root);
    let epsilon_toml_path = format!("{base}/{PROJECT_CONFIG_FILENAME}");
    let legacy_worktree_path = format!("{base}/{LEGACY_WORKTREE_TOML_REL_PATH}");
    let legacy_mcp_path = format!("{base}/{LEGACY_MCP_JSON_REL_PATH}");

    let has_legacy_mcp = fs.exists(&legacy_mcp_path).await.unwrap_or(false);

    if fs.exists(&epsilon_toml_path).await.unwrap_or(false) {
        let bytes = fs.read_bytes(&epsilon_toml_path).await?;
        let raw = std::str::from_utf8(&bytes).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "'{PROJECT_CONFIG_FILENAME}' is not valid UTF-8: {err}"
            ))
        })?;
        return resolve_effective_project_config(Some(raw), None, has_legacy_mcp);
    }

    let legacy_wt = if fs.exists(&legacy_worktree_path).await.unwrap_or(false) {
        let bytes = fs.read_bytes(&legacy_worktree_path).await?;
        let raw = std::str::from_utf8(&bytes).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "'{LEGACY_WORKTREE_TOML_REL_PATH}' is not valid UTF-8: {err}"
            ))
        })?;
        Some(raw.to_owned())
    } else {
        None
    };

    resolve_effective_project_config(None, legacy_wt.as_deref(), has_legacy_mcp)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyWorktreeRoot {
    #[serde(default)]
    copy: Vec<String>,
    #[serde(default)]
    symlink: Vec<String>,
    #[serde(default)]
    setup: Vec<String>,
    #[serde(default)]
    worktree: Option<LegacyWorktreeTable>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyWorktreeTable {
    #[serde(default)]
    copy: Vec<String>,
    #[serde(default)]
    symlink: Vec<String>,
    #[serde(default)]
    setup: Vec<String>,
}

fn parse_legacy_worktree_toml(input: &str) -> CoreResult<WorkspaceSection> {
    if input.len() > MAX_PROJECT_CONFIG_BYTES {
        return Err(CoreError::InvalidEntry(format!(
            "'{LEGACY_WORKTREE_TOML_REL_PATH}' exceeds maximum size of {MAX_PROJECT_CONFIG_BYTES} bytes"
        )));
    }
    let val = parse_strict_toml(input, LEGACY_WORKTREE_TOML_REL_PATH)?;
    let parsed: LegacyWorktreeRoot = serde_json::from_value(val).map_err(|err| {
        CoreError::InvalidEntry(format!("invalid '{LEGACY_WORKTREE_TOML_REL_PATH}': {err}"))
    })?;
    let mut copy = parsed.copy;
    let mut symlink = parsed.symlink;
    let mut setup = parsed.setup;
    if let Some(wt) = parsed.worktree {
        copy.extend(wt.copy);
        symlink.extend(wt.symlink);
        setup.extend(wt.setup);
    }
    for entry in &mut copy {
        *entry = validate_repo_rel_path(entry, "worktree.copy")?;
    }
    for entry in &mut symlink {
        *entry = validate_repo_rel_path(entry, "worktree.symlink")?;
    }
    Ok(WorkspaceSection {
        default_mode: None,
        copy,
        symlink,
        setup,
    })
}

/// Render a clean default `epsilon.toml` scaffold for `epsilon init`.
///
/// Intentionally omits `[budget]` so projects start without a default starter token cap.
pub fn render_default_epsilon_toml(slug: Option<&str>, name: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str("# epsilon project configuration\n");
    out.push_str(
        "# Never store API keys or secrets here; keep credentials in ~/.epsilon/daemon.env.\n",
    );
    out.push_str(&format!(
        "schema_version = {PROJECT_CONFIG_SCHEMA_VERSION}\n\n"
    ));

    out.push_str("[project]\n");
    if let Some(s) = slug.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("slug = \"{}\"\n", escape_toml_basic_str(s)));
    } else {
        out.push_str("# slug = \"my-project\"\n");
    }
    if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) {
        out.push_str(&format!("name = \"{}\"\n", escape_toml_basic_str(n)));
    } else {
        out.push_str("# name = \"My Project\"\n");
    }
    out.push_str("# default_model = \"gemini-2.5-pro\"\n\n");

    out.push_str("[workspace]\n");
    out.push_str("default_mode = \"worktree\"\n");
    out.push_str("# copy = [\".env.example\"]\n");
    out.push_str("# symlink = [\".venv\"]\n");
    out.push_str("# setup = []\n\n");

    out.push_str("[mcp]\n");
    out.push_str("# config_path = \".epsilon/mcp.json\"\n\n");

    out.push_str("[skills]\n");
    out.push_str("# paths = [\"skills\"]\n");
    out
}

fn escape_toml_basic_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

// -----------------------------------------------------------------------------
// Zero-Dependency Strict TOML Subset Parser -> serde_json::Value
// -----------------------------------------------------------------------------

fn parse_strict_toml(input: &str, filename: &str) -> CoreResult<JsonValue> {
    let mut root = JsonMap::new();
    let mut seen_tables: BTreeSet<String> = BTreeSet::new();
    let mut current_table: Option<String> = None;
    let mut cursor = TomlCursor::new(input, filename);

    loop {
        cursor.skip_ws_and_comments();
        if cursor.is_eof() {
            break;
        }
        if cursor.peek() == Some('[') {
            let header = cursor.parse_table_header()?;
            if !seen_tables.insert(header.clone()) {
                return Err(cursor.err(&format!("duplicate table header '[{header}]'")));
            }
            if root.contains_key(&header) {
                return Err(cursor.err(&format!(
                    "table '[{header}]' conflicts with existing key '{header}'"
                )));
            }
            root.insert(header.clone(), JsonValue::Object(JsonMap::new()));
            current_table = Some(header);
            cursor.expect_line_end()?;
            continue;
        }

        let key = cursor.parse_bare_key()?;
        cursor.skip_inline_ws();
        cursor.expect_char('=')?;
        cursor.skip_inline_ws();
        let val = cursor.parse_value()?;
        cursor.expect_line_end()?;

        let target = match current_table.as_deref() {
            None => &mut root,
            Some(section) => root
                .get_mut(section)
                .and_then(JsonValue::as_object_mut)
                .ok_or_else(|| cursor.err("internal table lookup error"))?,
        };
        if target.contains_key(&key) {
            return Err(cursor.err(&format!("duplicate key '{key}'")));
        }
        target.insert(key, val);
    }

    Ok(JsonValue::Object(root))
}

struct TomlCursor<'a> {
    src: &'a str,
    pos: usize,
    filename: &'a str,
    array_depth: usize,
}

impl<'a> TomlCursor<'a> {
    fn new(src: &'a str, filename: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            filename,
            array_depth: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn line_number(&self) -> usize {
        self.src[..self.pos].bytes().filter(|&b| b == b'\n').count() + 1
    }

    fn err(&self, msg: &str) -> CoreError {
        CoreError::InvalidEntry(format!(
            "invalid TOML in '{}' at line {}: {msg}",
            self.filename,
            self.line_number()
        ))
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.bump();
            }
            if self.peek() == Some('#') {
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn expect_char(&mut self, expected: char) -> CoreResult<()> {
        match self.bump() {
            Some(ch) if ch == expected => Ok(()),
            Some(other) => Err(self.err(&format!("expected '{expected}', found '{other}'"))),
            None => Err(self.err(&format!("expected '{expected}', reached EOF"))),
        }
    }

    fn expect_line_end(&mut self) -> CoreResult<()> {
        self.skip_inline_ws();
        if self.peek() == Some('#') {
            while let Some(ch) = self.bump() {
                if ch == '\n' {
                    return Ok(());
                }
            }
            return Ok(());
        }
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
            Some(other) => Err(self.err(&format!(
                "unexpected trailing character '{other}' at end of line"
            ))),
        }
    }

    fn parse_table_header(&mut self) -> CoreResult<String> {
        self.expect_char('[')?;
        self.skip_inline_ws();
        let name = self.parse_bare_key()?;
        self.skip_inline_ws();
        self.expect_char(']')?;
        Ok(name)
    }

    fn parse_bare_key(&mut self) -> CoreResult<String> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected key identifier"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_value(&mut self) -> CoreResult<JsonValue> {
        match self.peek() {
            Some('"') => Ok(JsonValue::String(self.parse_basic_string()?)),
            Some('\'') => Ok(JsonValue::String(self.parse_literal_string()?)),
            Some('[') => self.parse_array(),
            Some('t') if self.rest().starts_with("true") && is_token_boundary(self.rest(), 4) => {
                self.pos += 4;
                Ok(JsonValue::Bool(true))
            }
            Some('f') if self.rest().starts_with("false") && is_token_boundary(self.rest(), 5) => {
                self.pos += 5;
                Ok(JsonValue::Bool(false))
            }
            Some(ch) if ch.is_ascii_digit() || ch == '+' || ch == '-' => self.parse_integer(),
            Some(other) => Err(self.err(&format!("unexpected value starting with '{other}'"))),
            None => Err(self.err("expected value, reached EOF")),
        }
    }

    fn parse_basic_string(&mut self) -> CoreResult<String> {
        self.expect_char('"')?;
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(out),
                '\n' | '\r' => return Err(self.err("unterminated double-quoted string")),
                '\\' => match self.bump() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('b') => out.push('\u{0008}'),
                    Some('f') => out.push('\u{000C}'),
                    Some(other) => {
                        return Err(self.err(&format!("unsupported escape sequence '\\{other}'")));
                    }
                    None => return Err(self.err("unterminated escape sequence")),
                },
                other => out.push(other),
            }
        }
        Err(self.err("unterminated double-quoted string"))
    }

    fn parse_literal_string(&mut self) -> CoreResult<String> {
        self.expect_char('\'')?;
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => return Err(self.err("unterminated single-quoted string")),
                other => out.push(other),
            }
        }
        Err(self.err("unterminated single-quoted string"))
    }

    fn parse_integer(&mut self) -> CoreResult<JsonValue> {
        let start = self.pos;
        if matches!(self.peek(), Some('+' | '-')) {
            self.bump();
        }
        let digits_start = self.pos;
        let mut prev_underscore = false;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                prev_underscore = false;
                self.bump();
            } else if ch == '_' {
                if self.pos == digits_start || prev_underscore {
                    return Err(self.err("invalid underscore placement in integer"));
                }
                prev_underscore = true;
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == digits_start || prev_underscore {
            return Err(self.err("invalid integer literal"));
        }
        let raw = &self.src[start..self.pos];
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        if cleaned.starts_with('-') {
            let v: i64 = cleaned
                .parse()
                .map_err(|_| self.err(&format!("invalid signed integer '{raw}'")))?;
            Ok(JsonValue::Number(JsonNumber::from(v)))
        } else {
            let unsigned = cleaned.strip_prefix('+').unwrap_or(&cleaned);
            let v: u64 = unsigned
                .parse()
                .map_err(|_| self.err(&format!("invalid integer '{raw}'")))?;
            Ok(JsonValue::Number(JsonNumber::from(v)))
        }
    }

    fn parse_array(&mut self) -> CoreResult<JsonValue> {
        if self.array_depth >= MAX_TOML_ARRAY_DEPTH {
            return Err(self.err(&format!(
                "array nesting depth exceeds maximum of {MAX_TOML_ARRAY_DEPTH}"
            )));
        }
        self.expect_char('[')?;
        self.array_depth += 1;
        let res = (|| {
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments();
                if self.peek() == Some(']') {
                    self.bump();
                    return Ok(JsonValue::Array(items));
                }
                let item = self.parse_value()?;
                items.push(item);
                self.skip_ws_and_comments();
                match self.peek() {
                    Some(',') => {
                        self.bump();
                    }
                    Some(']') => {
                        self.bump();
                        return Ok(JsonValue::Array(items));
                    }
                    Some(other) => {
                        return Err(
                            self.err(&format!("expected ',' or ']' in array, found '{other}'"))
                        );
                    }
                    None => return Err(self.err("unterminated array")),
                }
            }
        })();
        self.array_depth -= 1;
        res
    }
}

fn is_token_boundary(rest: &str, len: usize) -> bool {
    match rest[len..].chars().next() {
        None => true,
        Some(ch) => !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_canonical_epsilon_toml_and_normalizes_paths() {
        let raw = r#"
            # Checked-in repo config
            schema_version = 1

            [project]
            slug = "my-app"
            name = "My App"
            default_model = "gemini-2.5-pro"

            [workspace]
            default_mode = "worktree"
            copy = [".env.example", "config/local.toml",] # trailing comma + comment
            symlink = [
                ".venv",
                'node_modules',
            ]
            setup = ["echo \"hydrated\" > .ready"]

            [mcp]
            config_path = ".epsilon/mcp.json"

            [skills]
            paths = ["skills", ".epsilon/skills"]

            [budget]
            max_tokens = 250_000

            [swarms]
            default_workspace_mode = "worktree"
            default_model = "gemini-2.5-pro"
        "#;

        let cfg = parse_project_config(raw).expect("valid epsilon.toml");
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.project.slug.as_deref(), Some("my-app"));
        assert_eq!(cfg.project.name.as_deref(), Some("My App"));
        assert_eq!(cfg.project.default_model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(
            cfg.workspace.default_mode,
            Some(ProjectWorkspaceMode::Worktree)
        );
        assert_eq!(
            cfg.workspace.copy,
            vec![".env.example", "config/local.toml"]
        );
        assert_eq!(cfg.workspace.symlink, vec![".venv", "node_modules"]);
        assert_eq!(cfg.workspace.setup, vec!["echo \"hydrated\" > .ready"]);
        assert_eq!(cfg.mcp.config_path.as_deref(), Some(".epsilon/mcp.json"));
        assert_eq!(cfg.skills.paths, vec!["skills", ".epsilon/skills"]);
        assert_eq!(cfg.budget.max_tokens, Some(250_000));
        assert_eq!(
            cfg.swarms.default_workspace_mode,
            Some(ProjectWorkspaceMode::Worktree)
        );
    }

    #[test]
    fn fails_closed_on_missing_or_wrong_schema_version_and_unknown_fields() {
        // Missing schema_version
        let err = parse_project_config("[project]\nslug = \"app\"\n")
            .expect_err("missing schema_version must fail");
        assert!(err.to_string().contains("schema_version"), "err={err}");

        // Wrong schema_version
        let err = parse_project_config("schema_version = 2\n")
            .expect_err("unsupported schema_version must fail");
        assert!(
            err.to_string().contains("unsupported schema_version"),
            "err={err}"
        );

        // Unknown root field
        let err = parse_project_config("schema_version = 1\nextra = true\n")
            .expect_err("unknown root field must fail");
        assert!(err.to_string().contains("unknown field"), "err={err}");

        // Unknown section
        let err = parse_project_config("schema_version = 1\n[mystery]\nfoo = \"bar\"\n")
            .expect_err("unknown section must fail");
        assert!(err.to_string().contains("unknown field"), "err={err}");

        // Unknown field inside known section
        let err = parse_project_config("schema_version = 1\n[mcp]\nunknown = \"x\"\n")
            .expect_err("unknown section field must fail");
        assert!(err.to_string().contains("unknown field"), "err={err}");

        // Duplicate keys fail closed
        let err = parse_project_config("schema_version = 1\nschema_version = 1\n")
            .expect_err("duplicate key must fail");
        assert!(err.to_string().contains("duplicate key"), "err={err}");
    }

    #[test]
    fn d59_rejects_secrets_and_path_traversal_fail_closed() {
        for secret_toml in [
            "schema_version = 1\n[workspace]\nsetup = [\"export GEMINI_API_KEY=AIzaSyDummySecretValue1234567890\"]\n",
            "schema_version = 1\n# sk-1234567890abcdef1234567890\n",
            "schema_version = 1\n[workspace]\nsetup = [\"ghp_1234567890abcdef1234567890\"]\n",
            "schema_version = 1\n[workspace]\nsetup = [\"OPENAI_API_KEY=my-raw-secret ./run.sh\"]\n",
            "schema_version = 1\n# -----BEGIN PRIVATE KEY-----\n",
        ] {
            let err = parse_project_config(secret_toml)
                .expect_err(&format!("secret must fail closed: {secret_toml}"));
            assert!(
                err.to_string().contains("secret") || err.to_string().contains("private key"),
                "unexpected err for secret: {err}"
            );
        }

        // Safe env-var reference in setup command is allowed (when trusted).
        let safe_ref = parse_project_config(
            "schema_version = 1\n[workspace]\nsetup = [\"API_KEY=$MY_ENV_KEY ./bootstrap.sh\"]\n",
        )
        .expect("env var reference allowed");
        assert_eq!(safe_ref.workspace.setup.len(), 1);

        // Path traversal rejected across all path fields.
        for bad_path_toml in [
            "schema_version = 1\n[workspace]\ncopy = [\"../outside\"]\n",
            "schema_version = 1\n[workspace]\nsymlink = [\"/etc/passwd\"]\n",
            "schema_version = 1\n[mcp]\nconfig_path = \"~/.epsilon/mcp.json\"\n",
            "schema_version = 1\n[mcp]\nconfig_path = \"a/../b.json\"\n",
            "schema_version = 1\n[skills]\npaths = [\"skills\\\\nested\"]\n",
            "schema_version = 1\n[skills]\npaths = [\"C:skills\"]\n",
        ] {
            assert!(
                parse_project_config(bad_path_toml).is_err(),
                "expected path traversal to fail: {bad_path_toml}"
            );
        }
    }

    #[test]
    fn untrusted_hooks_and_skills_fail_closed_until_explicitly_trusted() {
        let with_hooks = parse_project_config(
            "schema_version = 1\n[workspace]\nsetup = [\"npm ci\"]\n[skills]\npaths = [\"skills\"]\n",
        )
        .expect("parse");
        assert!(with_hooks.has_untrusted_hooks_or_skills());
        let err = with_hooks
            .validate_untrusted_hooks_and_skills(false)
            .expect_err("untrusted repo with hooks/skills must fail closed");
        assert!(err.to_string().contains("workspace.setup"), "err={err}");
        assert!(err.to_string().contains("skills.paths"), "err={err}");
        with_hooks
            .validate_untrusted_hooks_and_skills(true)
            .expect("trusted repo passes");

        // Clean repo with no setup hooks or skills passes untrusted check.
        let clean =
            parse_project_config("schema_version = 1\n[workspace]\ndefault_mode = \"worktree\"\n")
                .expect("parse clean");
        assert!(!clean.has_untrusted_hooks_or_skills());
        clean
            .validate_untrusted_hooks_and_skills(false)
            .expect("clean config passes untrusted check");
    }

    #[test]
    fn compute_section_accepts_non_secret_advisory_hints_and_rejects_secrets_or_bad_paths() {
        let parsed = parse_project_config(
            "schema_version = 1\n[compute]\ndefault_profile = \"medium\"\npreferred_attachment = \"remote_exec\"\nworkdir = \"/workspace\"\n",
        )
        .expect("parse [compute] section");
        assert_eq!(parsed.compute.default_profile.as_deref(), Some("medium"));
        assert_eq!(
            parsed.compute.preferred_attachment,
            Some(AttachmentMode::RemoteExec)
        );
        assert_eq!(parsed.compute.workdir.as_deref(), Some("/workspace"));

        // Unknown fields (such as provider binary paths or hostnames) fail closed.
        assert!(
            parse_project_config(
                "schema_version = 1\n[compute]\ncommand = \"/usr/local/bin/provider\"\n"
            )
            .is_err()
        );
        // Traversal or /nix/store workdir fails closed.
        assert!(
            parse_project_config(
                "schema_version = 1\n[compute]\nworkdir = \"/workspace/../etc\"\n"
            )
            .is_err()
        );
        assert!(
            parse_project_config("schema_version = 1\n[compute]\nworkdir = \"/nix/store/abc\"\n")
                .is_err()
        );
    }

    #[test]
    fn resolves_legacy_fallbacks_and_default_scaffold_has_no_starter_budget() {
        // Legacy fallback when epsilon.toml is absent.
        let legacy = resolve_effective_project_config(
            None,
            Some("[worktree]\ncopy = [\".env\"]\nsymlink = [\".venv\"]\n"),
            true,
        )
        .expect("legacy resolution");
        assert_eq!(legacy.source, ProjectConfigSource::LegacyFiles);
        assert_eq!(legacy.workspace.copy, vec![".env"]);
        assert_eq!(legacy.workspace.symlink, vec![".venv"]);
        assert_eq!(legacy.mcp_config_path.as_deref(), Some(".epsilon/mcp.json"));
        assert_eq!(legacy.budget.max_tokens, None);

        // Default scaffold parses cleanly, sets worktree mode, has NO starter budget, and passes untrusted check.
        let scaffold = render_default_epsilon_toml(Some("demo-repo"), Some("Demo Repo"));
        assert!(!scaffold.contains("[budget]"));
        assert!(!scaffold.contains("max_tokens"));
        let parsed = parse_project_config(&scaffold).expect("default scaffold must parse");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.project.slug.as_deref(), Some("demo-repo"));
        assert_eq!(
            parsed.workspace.default_mode,
            Some(ProjectWorkspaceMode::Worktree)
        );
        assert_eq!(parsed.budget, BudgetSection::default());
        parsed
            .validate_untrusted_hooks_and_skills(false)
            .expect("default scaffold must be safe untrusted");
    }

    #[test]
    fn deeply_nested_arrays_fail_closed_without_stack_overflow() {
        let depth = 512;
        let open = "[".repeat(depth);
        let close = "]".repeat(depth);
        let hostile = format!("schema_version = 1\n[workspace]\ncopy = {open}{close}\n");
        let err = parse_project_config(&hostile).expect_err("deep nesting must fail closed");
        assert!(
            err.to_string().contains("nesting depth"),
            "unexpected err: {err}"
        );
    }
}
