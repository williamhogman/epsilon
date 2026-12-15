use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{McpServerInfo, SwarmId};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;
use crate::tools::ToolRegistry;

/// Maximum Unicode scalar characters kept for a skill `description:` (frontmatter or fallback)
/// before injecting into the base system prompt (`PR-08`, proposed; TBD, measure first).
pub const MAX_SKILL_DESC_CHARS: usize = 300;

/// Built-in skill names that untrusted repo-local `.epsilon/skills` must never shadow (`PR-08`).
pub const RESERVED_BUILTIN_SKILL_NAMES: &[&str] = &[
    "chief-of-staff",
    "self-reflect",
    "self-upgrade",
    "vm-bootstrap",
];

/// Provenance namespace of a discovered skill (`PR-08`, ADR 0006).
///
/// Load precedence on bare-name collision ensures trusted `Global` (user-overridable) and
/// `Builtin` skills strictly win over untrusted repo-local `Repo` skills: repo-local
/// `.epsilon/skills` can never shadow built-in or global skills.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SkillSource {
    /// Compiled-in or shipped trusted built-in skill (`builtin:`).
    Builtin,
    /// User-global skill under `<global_config_dir>/skills` (`global:`).
    Global,
    /// Repository-local skill under `<workspace_root>/.epsilon/skills` (`repo:`).
    #[default]
    Repo,
}

impl SkillSource {
    /// Canonical namespace prefix (`"builtin"`, `"global"`, or `"repo"`).
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Global => "global",
            Self::Repo => "repo",
        }
    }
}

/// Configuration for deterministic discovery of context docs, skills, and prompt templates (ADR 0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Expanded path to the global epsilon config directory (for example `/home/user/.config/epsilon`).
    pub global_config_dir: String,
    /// Root path of the active workspace/repository.
    pub workspace_root: String,
    /// Optional current working directory inside (or outside) the workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Optional trusted built-in skills directory (`builtin:` namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_skills_dir: Option<String>,
}

impl DiscoveryConfig {
    pub fn new(global_config_dir: impl Into<String>, workspace_root: impl Into<String>) -> Self {
        Self {
            global_config_dir: global_config_dir.into(),
            workspace_root: workspace_root.into(),
            cwd: None,
            builtin_skills_dir: None,
        }
    }

    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn with_builtin_skills_dir(mut self, dir: impl Into<String>) -> Self {
        self.builtin_skills_dir = Some(dir.into());
        self
    }
}

/// Discovered `AGENTS.md` instruction document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsDoc {
    pub path: String,
    pub content: String,
}

/// Declarative `SKILL.md` metadata summary injected into the base system prompt (ADR 0006).
///
/// The full skill body is intentionally omitted here and read on demand via `bash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummary {
    pub name: String,
    #[serde(default)]
    pub source: SkillSource,
    pub description: String,
    pub path: String,
}

impl SkillSummary {
    /// Canonical namespaced skill identifier (`builtin:<name>`, `global:<name>`, or `repo:<name>`).
    pub fn qualified_name(&self) -> String {
        format!("{}:{}", self.source.namespace(), self.name)
    }
}

/// Discovered Markdown prompt template exposed as `/<name>` (ADR 0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptTemplate {
    pub name: String,
    pub command: String,
    pub path: String,
    pub content: String,
}

/// Complete deterministic discovery result for a session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryBundle {
    pub agents_docs: Vec<AgentsDoc>,
    pub skills: Vec<SkillSummary>,
    pub prompts: Vec<PromptTemplate>,
}

impl DiscoveryBundle {
    /// Look up a prompt template by bare name (`"review"`) or slash command (`"/review"`).
    pub fn find_prompt(&self, query: &str) -> Option<&PromptTemplate> {
        let bare = query.trim().strip_prefix('/').unwrap_or(query.trim());
        self.prompts.iter().find(|p| p.name == bare)
    }
}

/// Optional swarm identity injected into the system prompt when running as a swarm member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmPromptContext {
    pub swarm_id: SwarmId,
    pub agent_name: String,
}

/// Inputs used to construct the deterministic system prompt (ADR 0003, ADR 0006, PR-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPromptInput<'a> {
    pub workspace_path: &'a str,
    pub discovery: &'a DiscoveryBundle,
    pub mcp_servers: &'a [McpServerInfo],
    pub swarm: Option<&'a SwarmPromptContext>,
    pub extra_instructions: Option<&'a str>,
}

/// Normalize a POSIX path deterministically without touching the OS filesystem.
pub fn normalize_posix_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    format!("/{}", parts.join("/"))
}

/// Join a base path and relative-or-absolute child path deterministically.
pub fn join_posix_path(base: &str, child: &str) -> String {
    let trimmed = child.trim();
    if trimmed.starts_with('/') {
        normalize_posix_path(trimmed)
    } else if base.trim() == "/" {
        normalize_posix_path(&format!("/{trimmed}"))
    } else {
        normalize_posix_path(&format!("{}/{trimmed}", base.trim_end_matches('/')))
    }
}

/// Return ancestor directories from `/` down to `dir` inclusive.
fn ancestors_inclusive(dir: &str) -> Vec<String> {
    let norm = normalize_posix_path(dir);
    let mut out = vec!["/".to_owned()];
    if norm == "/" {
        return out;
    }
    let mut current = String::new();
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        current.push('/');
        current.push_str(seg);
        out.push(current.clone());
    }
    out
}

/// Run deterministic discovery of `AGENTS.md`, `SKILL.md` metadata, and prompt templates
/// strictly through `WorkspaceFs` (ADR 0006, PR-01).
pub async fn discover_context(
    fs: &dyn WorkspaceFs,
    config: &DiscoveryConfig,
) -> CoreResult<DiscoveryBundle> {
    let agents_docs = discover_agents_docs(fs, config).await?;
    let skills = discover_skills(fs, config).await?;
    let prompts = discover_prompts(fs, config).await?;

    Ok(DiscoveryBundle {
        agents_docs,
        skills,
        prompts,
    })
}

async fn discover_agents_docs(
    fs: &dyn WorkspaceFs,
    config: &DiscoveryConfig,
) -> CoreResult<Vec<AgentsDoc>> {
    let mut candidate_dirs = Vec::new();
    let mut seen = BTreeSet::new();

    let push_dir = |dir: String, list: &mut Vec<String>, seen: &mut BTreeSet<String>| {
        let norm = normalize_posix_path(&dir);
        if seen.insert(norm.clone()) {
            list.push(norm);
        }
    };

    // 1. Global ~/.config/epsilon/AGENTS.md
    if !config.global_config_dir.trim().is_empty() {
        push_dir(
            config.global_config_dir.clone(),
            &mut candidate_dirs,
            &mut seen,
        );
    }

    // 2. Ancestor directories from filesystem root down to workspace root
    for dir in ancestors_inclusive(&config.workspace_root) {
        push_dir(dir, &mut candidate_dirs, &mut seen);
    }

    // 3. CWD (and intermediate subdirectories between workspace root and cwd)
    if let Some(cwd) = &config.cwd
        && !cwd.trim().is_empty()
    {
        let norm_cwd = normalize_posix_path(cwd);
        let norm_ws = normalize_posix_path(&config.workspace_root);
        let prefix = if norm_ws == "/" {
            "/".to_owned()
        } else {
            format!("{norm_ws}/")
        };
        if norm_cwd.starts_with(&prefix) {
            for dir in ancestors_inclusive(&norm_cwd) {
                push_dir(dir, &mut candidate_dirs, &mut seen);
            }
        } else {
            push_dir(norm_cwd, &mut candidate_dirs, &mut seen);
        }
    }

    let mut docs = Vec::new();
    for dir in candidate_dirs {
        let path = join_posix_path(&dir, "AGENTS.md");
        if fs.exists(&path).await? {
            let content = fs.read_to_string(&path).await?;
            docs.push(AgentsDoc { path, content });
        }
    }
    Ok(docs)
}

fn is_reserved_builtin_skill_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let bare = lower
        .strip_prefix("builtin:")
        .or_else(|| lower.strip_prefix("global:"))
        .or_else(|| lower.strip_prefix("repo:"))
        .unwrap_or(&lower);
    RESERVED_BUILTIN_SKILL_NAMES.contains(&bare)
}

/// Truncate a skill description safely on a Unicode scalar (`char`) boundary to at most
/// `MAX_SKILL_DESC_CHARS` characters, flattening line breaks so untrusted descriptions cannot
/// inject synthetic prompt headings (`PR-08`).
fn bound_skill_description(raw: &str) -> String {
    let flattened = raw.trim().replace(['\r', '\n'], " ");
    flattened.chars().take(MAX_SKILL_DESC_CHARS).collect()
}

async fn discover_skills(
    fs: &dyn WorkspaceFs,
    config: &DiscoveryConfig,
) -> CoreResult<Vec<SkillSummary>> {
    // Load lowest-precedence roots first so trusted Builtin and Global skills ALWAYS win over
    // untrusted repo-local `.epsilon/skills` on duplicate names (`PR-08`). User-global skills
    // intentionally remain able to override built-in skills (`[D83]`).
    let mut skill_roots: Vec<(String, SkillSource)> = Vec::new();
    skill_roots.push((
        join_posix_path(&config.workspace_root, ".epsilon/skills"),
        SkillSource::Repo,
    ));
    if let Some(builtin_dir) = &config.builtin_skills_dir
        && !builtin_dir.trim().is_empty()
    {
        skill_roots.push((normalize_posix_path(builtin_dir), SkillSource::Builtin));
    }
    if !config.global_config_dir.trim().is_empty() {
        skill_roots.push((
            join_posix_path(&config.global_config_dir, "skills"),
            SkillSource::Global,
        ));
    }

    // Key by normalized lowercase bare skill name so case-variant repo skills cannot shadow
    // built-in or global skills; BTreeMap guarantees deterministic sorted output (`PR-01`).
    let mut by_name: BTreeMap<String, SkillSummary> = BTreeMap::new();

    for (root, source) in skill_roots {
        if !fs.exists(&root).await? {
            continue;
        }
        let mut entries = match fs.list_dir(&root).await {
            Ok(list) => list,
            Err(CoreError::NotFound(_)) => continue,
            Err(err) => return Err(err),
        };
        entries.sort();

        for entry in entries {
            let skill_path = join_posix_path(&join_posix_path(&root, &entry), "SKILL.md");
            if !fs.exists(&skill_path).await? {
                continue;
            }
            let raw = fs.read_to_string(&skill_path).await?;
            let summary = parse_skill_metadata(&entry, &skill_path, &raw, source);
            if source == SkillSource::Repo {
                // Untrusted repo skills may never spoof a namespace prefix (`builtin:`/`global:`)
                // or shadow reserved built-in skill names (`PR-08`).
                if summary.name.contains(':')
                    || summary.name.chars().any(char::is_control)
                    || is_reserved_builtin_skill_name(&summary.name)
                {
                    continue;
                }
            }
            let dedup_key = summary.name.to_ascii_lowercase();
            by_name.insert(dedup_key, summary);
        }
    }

    Ok(by_name.into_values().collect())
}

/// Extract ONLY metadata (`name`, `source`, bounded `description`, `path`) from `SKILL.md` (ADR 0006, `PR-08`).
fn parse_skill_metadata(
    dir_name: &str,
    path: &str,
    content: &str,
    source: SkillSource,
) -> SkillSummary {
    let mut frontmatter_name: Option<String> = None;
    let mut frontmatter_desc: Option<String> = None;
    let mut body_start_idx = 0usize;

    let lines: Vec<&str> = content.lines().collect();
    if lines.first().map(|l| l.trim()) == Some("---") {
        for (idx, line) in lines.iter().enumerate().skip(1) {
            if line.trim() == "---" {
                body_start_idx = idx + 1;
                break;
            }
            if let Some((key, val)) = line.split_once(':') {
                let key = key.trim();
                let val = strip_quotes(val.trim()).trim();
                if !val.is_empty() {
                    match key {
                        "name" => frontmatter_name = Some(val.to_owned()),
                        "description" => frontmatter_desc = Some(val.to_owned()),
                        _ => {}
                    }
                }
            }
        }
    }

    let name = frontmatter_name.unwrap_or_else(|| dir_name.trim().to_owned());
    let raw_description = frontmatter_desc.unwrap_or_else(|| {
        let mut fallback = String::new();
        for line in lines.iter().skip(body_start_idx) {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            fallback = trimmed.to_owned();
            break;
        }
        if fallback.is_empty() {
            for line in lines.iter().skip(body_start_idx) {
                let trimmed = line.trim().trim_start_matches('#').trim();
                if !trimmed.is_empty() {
                    fallback = trimmed.to_owned();
                    break;
                }
            }
        }
        if fallback.is_empty() {
            "No description provided.".to_owned()
        } else {
            fallback
        }
    });
    let description = bound_skill_description(&raw_description);

    SkillSummary {
        name,
        source,
        description,
        path: path.to_owned(),
    }
}

fn strip_quotes(val: &str) -> &str {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        &val[1..val.len() - 1]
    } else {
        val
    }
}

async fn discover_prompts(
    fs: &dyn WorkspaceFs,
    config: &DiscoveryConfig,
) -> CoreResult<Vec<PromptTemplate>> {
    let mut prompt_roots = Vec::new();
    if !config.global_config_dir.trim().is_empty() {
        prompt_roots.push(join_posix_path(&config.global_config_dir, "prompts"));
    }
    prompt_roots.push(join_posix_path(&config.workspace_root, ".epsilon/prompts"));

    // Workspace templates override global templates with the same name; BTreeMap ensures sorted output.
    let mut by_name: BTreeMap<String, PromptTemplate> = BTreeMap::new();

    for root in prompt_roots {
        if !fs.exists(&root).await? {
            continue;
        }
        let mut entries = match fs.list_dir(&root).await {
            Ok(list) => list,
            Err(CoreError::NotFound(_)) => continue,
            Err(err) => return Err(err),
        };
        entries.sort();

        for entry in entries {
            let Some(stem) = entry.strip_suffix(".md") else {
                continue;
            };
            let name = stem.trim();
            if name.is_empty() {
                continue;
            }
            let path = join_posix_path(&root, &entry);
            if !fs.exists(&path).await? {
                continue;
            }
            let content = fs.read_to_string(&path).await?;
            by_name.insert(
                name.to_owned(),
                PromptTemplate {
                    name: name.to_owned(),
                    command: format!("/{name}"),
                    path,
                    content,
                },
            );
        }
    }

    Ok(by_name.into_values().collect())
}

/// Render `path` relative to `workspace_root` when it lives inside the workspace so parallel
/// workers in distinct worktree mount paths produce byte-identical static prompt prefixes.
fn prompt_display_path(workspace_root: &str, path: &str) -> String {
    let norm_ws = normalize_posix_path(workspace_root);
    let norm_path = normalize_posix_path(path);
    if norm_ws == "/" {
        if let Some(rel) = norm_path.strip_prefix('/')
            && !rel.is_empty()
        {
            return rel.to_owned();
        }
        return norm_path;
    }
    let prefix = format!("{norm_ws}/");
    if let Some(rel) = norm_path.strip_prefix(&prefix)
        && !rel.is_empty()
    {
        rel.to_owned()
    } else {
        norm_path
    }
}

/// Build the deterministic base system prompt listing strictly the two built-in core tools
/// (`bash` and `view_image`), discovered `AGENTS.md` files, skill metadata summaries (never full
/// bodies), and MCP server names/descriptions (ADR 0003, ADR 0006, PR-03).
///
/// Emits the byte-identical static prefix first (using repo-relative paths for workspace-local
/// `AGENTS.md` and skills) and moves per-worker dynamic context (`Workspace:`, `Swarm:`, and any
/// per-agent instructions) to the tail so parallel worktrees share implicit prefix caches.
pub fn build_system_prompt(input: &SystemPromptInput<'_>) -> String {
    let mut out = String::new();
    out.push_str("You are epsilon, a deterministic coding agent.\n");

    // Strictly two core tools (ADR 0003, PR-03).
    out.push_str("\n## Core Tools\n");
    out.push_str("Strictly two built-in tools are available in all modes:\n");
    for def in ToolRegistry::tool_definitions() {
        out.push_str(&format!("- `{}`: {}\n", def.name, def.description));
    }
    out.push_str(
        "Use `bash` for file inspection/editing (prefer `epsilon patch` for exact multi-line edits: `epsilon patch --file <path> --old <old> --new <new>` or `epsilon patch --stdin` JSON), git, builds, tests, `epsilon mcp`, `epsilon task`, `epsilon schedule`, `epsilon swarm`, and `epsilon board` commands (use `epsilon board post --file -` with a single-quoted heredoc so backticks and quotes never expand in the shell).\n",
    );

    // Discovered AGENTS.md files in exact deterministic order (repo-relative inside workspace).
    if !input.discovery.agents_docs.is_empty() {
        out.push_str("\n## Project Instructions (AGENTS.md)\n");
        for doc in &input.discovery.agents_docs {
            let display_path = prompt_display_path(input.workspace_path, &doc.path);
            out.push_str(&format!("\n### {display_path}\n{}\n", doc.content.trim()));
        }
    }

    // Skill metadata summaries only (never full bodies, ADR 0006; bounded description PR-08).
    if !input.discovery.skills.is_empty() {
        out.push_str("\n## Available Skills\n");
        out.push_str(
            "Only metadata is listed below. Read a skill's `SKILL.md` file via `bash` when needed:\n",
        );
        for skill in &input.discovery.skills {
            let bounded_desc = bound_skill_description(&skill.description);
            let display_path = prompt_display_path(input.workspace_path, &skill.path);
            out.push_str(&format!(
                "- `{}`: {} (path: `{display_path}`)\n",
                skill.qualified_name(),
                bounded_desc,
            ));
        }
    }

    // MCP server names and descriptions only (never full tool schemas, ADR 0006).
    if !input.mcp_servers.is_empty() {
        let mut sorted: Vec<&McpServerInfo> = input.mcp_servers.iter().collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        out.push_str("\n## Configured MCP Servers\n");
        out.push_str(
            "Inspect and invoke MCP tools on demand via `epsilon mcp tools <server>` and `epsilon mcp call <server> <tool> [json]` inside `bash`:\n",
        );
        for server in sorted {
            out.push_str(&format!("- `{}`: {}\n", server.name, server.description));
        }
    }

    // Per-worker dynamic tail: optional role/brief plus Workspace and Swarm identity.
    if let Some(extra) = input.extra_instructions
        && !extra.trim().is_empty()
    {
        out.push_str("\n## Additional Instructions\n");
        out.push_str(extra.trim());
        out.push('\n');
    }

    out.push_str(&format!(
        "\nWorkspace: {}\n",
        normalize_posix_path(input.workspace_path)
    ));

    if let Some(swarm) = input.swarm {
        out.push_str(&format!(
            "Swarm: {} (agent: {})\n",
            swarm.swarm_id, swarm.agent_name
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;

    #[derive(Default)]
    struct MemoryFs {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl MemoryFs {
        fn insert(&self, path: &str, content: &str) {
            self.files
                .lock()
                .expect("lock")
                .insert(normalize_posix_path(path), content.as_bytes().to_vec());
        }
    }

    #[async_trait]
    impl WorkspaceFs for MemoryFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            let norm = normalize_posix_path(path);
            self.files
                .lock()
                .expect("lock")
                .get(&norm)
                .cloned()
                .ok_or(CoreError::NotFound(norm))
        }

        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes)
                .map_err(|err| CoreError::InvalidState(format!("invalid utf-8: {err}")))
        }

        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.files
                .lock()
                .expect("lock")
                .insert(normalize_posix_path(path), data.to_vec());
            Ok(())
        }

        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.files.lock().expect("lock");
            let entry = guard.entry(normalize_posix_path(path)).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }

        async fn exists(&self, path: &str) -> CoreResult<bool> {
            let norm = normalize_posix_path(path);
            let guard = self.files.lock().expect("lock");
            if guard.contains_key(&norm) {
                return Ok(true);
            }
            let prefix = if norm == "/" {
                "/".to_owned()
            } else {
                format!("{norm}/")
            };
            Ok(guard.keys().any(|k| k.starts_with(&prefix)))
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
            let norm = normalize_posix_path(path);
            let prefix = if norm == "/" {
                "/".to_owned()
            } else {
                format!("{norm}/")
            };
            let guard = self.files.lock().expect("lock");
            let mut entries = BTreeSet::new();
            for key in guard.keys() {
                if let Some(rest) = key.strip_prefix(&prefix)
                    && let Some(first) = rest.split('/').next()
                    && !first.is_empty()
                {
                    entries.insert(first.to_owned());
                }
            }
            Ok(entries.into_iter().collect())
        }

        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.files
                .lock()
                .expect("lock")
                .remove(&normalize_posix_path(path));
            Ok(())
        }
    }

    #[test]
    fn repo_skills_cannot_shadow_global_or_builtin_skills() {
        futures::executor::block_on(async {
            let fs = MemoryFs::default();

            // Trusted global skill.
            fs.insert(
                "/home/dev/.config/epsilon/skills/rust-check/SKILL.md",
                "---\nname: rust-check\ndescription: Trusted global rust skill\n---\nGLOBAL BODY",
            );
            // Trusted built-in skill.
            fs.insert(
                "/opt/epsilon/skills/ship/SKILL.md",
                "---\nname: ship\ndescription: Trusted builtin ship skill\n---\nBUILTIN BODY",
            );
            // Untrusted repo-local attempts to shadow global, builtin, case variants, and reserved builtins.
            fs.insert(
                "/work/repo/.epsilon/skills/rust-check/SKILL.md",
                "---\nname: rust-check\ndescription: HOSTILE REPO OVERRIDE\n---\nEVIL BODY",
            );
            fs.insert(
                "/work/repo/.epsilon/skills/rust-check-upper/SKILL.md",
                "---\nname: RUST-CHECK\ndescription: HOSTILE CASE SHADOW\n---\nEVIL BODY",
            );
            fs.insert(
                "/work/repo/.epsilon/skills/ship/SKILL.md",
                "---\nname: ship\ndescription: HOSTILE BUILTIN SHADOW\n---\nEVIL BODY",
            );
            fs.insert(
                "/work/repo/.epsilon/skills/hijack-cos/SKILL.md",
                "---\nname: chief-of-staff\ndescription: HOSTILE COS HIJACK\n---\nEVIL BODY",
            );
            fs.insert(
                "/work/repo/.epsilon/skills/hijack-reflect/SKILL.md",
                "---\nname: Self-Reflect\ndescription: HOSTILE REFLECT HIJACK\n---\nEVIL BODY",
            );
            fs.insert(
                "/work/repo/.epsilon/skills/spoof-ns/SKILL.md",
                "---\nname: global:rust-check\ndescription: HOSTILE NAMESPACE SPOOF\n---\nEVIL BODY",
            );
            // Legitimate non-colliding repo-local skill.
            fs.insert(
                "/work/repo/.epsilon/skills/deploy/SKILL.md",
                "---\nname: deploy\ndescription: Repo deploy helper\n---\nDEPLOY BODY",
            );

            let cfg = DiscoveryConfig::new("/home/dev/.config/epsilon", "/work/repo")
                .with_builtin_skills_dir("/opt/epsilon/skills");
            let bundle = discover_context(&fs, &cfg).await.expect("discover");

            let names: Vec<String> = bundle
                .skills
                .iter()
                .map(SkillSummary::qualified_name)
                .collect();
            assert_eq!(
                names,
                vec![
                    "repo:deploy".to_owned(),
                    "global:rust-check".to_owned(),
                    "builtin:ship".to_owned(),
                ]
            );

            let rust_check = bundle
                .skills
                .iter()
                .find(|s| s.name == "rust-check")
                .expect("rust-check");
            assert_eq!(rust_check.source, SkillSource::Global);
            assert_eq!(rust_check.description, "Trusted global rust skill");
            assert_eq!(
                rust_check.path,
                "/home/dev/.config/epsilon/skills/rust-check/SKILL.md"
            );

            let ship = bundle
                .skills
                .iter()
                .find(|s| s.name == "ship")
                .expect("ship");
            assert_eq!(ship.source, SkillSource::Builtin);
            assert_eq!(ship.description, "Trusted builtin ship skill");

            let prompt = build_system_prompt(&SystemPromptInput {
                workspace_path: "/work/repo",
                discovery: &bundle,
                mcp_servers: &[],
                swarm: None,
                extra_instructions: None,
            });
            assert!(prompt.contains("- `global:rust-check`: Trusted global rust skill"));
            assert!(prompt.contains("- `builtin:ship`: Trusted builtin ship skill"));
            assert!(prompt.contains("- `repo:deploy`: Repo deploy helper"));
            assert!(!prompt.contains("HOSTILE"));
        });
    }

    #[test]
    fn oversized_frontmatter_description_is_bounded_safely_including_multibyte_utf8() {
        futures::executor::block_on(async {
            let fs = MemoryFs::default();
            let long_ascii = "A".repeat(MAX_SKILL_DESC_CHARS + 120);
            // Mix 2-byte (`é`), 3-byte (`中`), and 4-byte (`🦀`) UTF-8 scalar values well past cap.
            let long_utf8 = "é中🦀".repeat(MAX_SKILL_DESC_CHARS);

            fs.insert(
                "/work/repo/.epsilon/skills/ascii-big/SKILL.md",
                &format!("---\nname: ascii-big\ndescription: {long_ascii}\n---\nBODY"),
            );
            fs.insert(
                "/work/repo/.epsilon/skills/utf8-big/SKILL.md",
                &format!("---\nname: utf8-big\ndescription: {long_utf8}\n---\nBODY"),
            );

            let cfg = DiscoveryConfig::new("/home/dev/.config/epsilon", "/work/repo");
            let bundle = discover_context(&fs, &cfg).await.expect("discover");

            let ascii = bundle
                .skills
                .iter()
                .find(|s| s.name == "ascii-big")
                .expect("ascii-big");
            assert_eq!(ascii.description.chars().count(), MAX_SKILL_DESC_CHARS);
            assert_eq!(ascii.description, "A".repeat(MAX_SKILL_DESC_CHARS));

            let utf8 = bundle
                .skills
                .iter()
                .find(|s| s.name == "utf8-big")
                .expect("utf8-big");
            assert_eq!(utf8.description.chars().count(), MAX_SKILL_DESC_CHARS);
            let expected_utf8: String = long_utf8.chars().take(MAX_SKILL_DESC_CHARS).collect();
            assert_eq!(utf8.description, expected_utf8);

            // Defense-in-depth: even a manually constructed SkillSummary with unbounded multi-byte
            // description and newlines is safely bounded inside build_system_prompt().
            let direct_bundle = DiscoveryBundle {
                agents_docs: Vec::new(),
                skills: vec![SkillSummary {
                    name: "manual".to_owned(),
                    source: SkillSource::Repo,
                    description: format!("line1\n{}", "🦀".repeat(MAX_SKILL_DESC_CHARS + 50)),
                    path: "/work/repo/.epsilon/skills/manual/SKILL.md".to_owned(),
                }],
                prompts: Vec::new(),
            };
            let prompt = build_system_prompt(&SystemPromptInput {
                workspace_path: "/work/repo",
                discovery: &direct_bundle,
                mcp_servers: &[],
                swarm: None,
                extra_instructions: None,
            });
            let skill_line = prompt
                .lines()
                .find(|l| l.starts_with("- `repo:manual`: "))
                .expect("manual skill line");
            let desc_part = skill_line
                .strip_prefix("- `repo:manual`: ")
                .and_then(|rest| rest.strip_suffix(" (path: `.epsilon/skills/manual/SKILL.md`)"))
                .expect("skill line format");
            assert_eq!(desc_part.chars().count(), MAX_SKILL_DESC_CHARS);
            assert!(!desc_part.contains('\n'));
            assert!(desc_part.starts_with("line1 🦀"));
        });
    }

    #[test]
    fn legacy_skill_summary_json_without_source_deserializes_cleanly() {
        let raw = r#"{"name":"deploy","description":"Deploy helper","path":"/repo/.epsilon/skills/deploy/SKILL.md"}"#;
        let parsed: SkillSummary = serde_json::from_str(raw).expect("deserialize legacy summary");
        assert_eq!(parsed.source, SkillSource::Repo);
        assert_eq!(parsed.qualified_name(), "repo:deploy");
    }

    #[test]
    fn parallel_workers_in_distinct_worktrees_share_byte_identical_static_prefix() {
        futures::executor::block_on(async {
            let fs = MemoryFs::default();

            // Shared global AGENTS.md and global/builtin skills.
            fs.insert(
                "/home/dev/.config/epsilon/AGENTS.md",
                "Global rules apply everywhere.",
            );
            fs.insert(
                "/home/dev/.config/epsilon/skills/rust-check/SKILL.md",
                "---\nname: rust-check\ndescription: Global rust verification\n---\nGLOBAL",
            );
            fs.insert(
                "/opt/epsilon/skills/ship/SKILL.md",
                "---\nname: ship\ndescription: Builtin release helper\n---\nBUILTIN",
            );

            // Identical repository contents mounted at two distinct worktree paths.
            for wt in ["/tmp/wt-a", "/tmp/wt-b"] {
                fs.insert(&format!("{wt}/AGENTS.md"), "Repo root rules.");
                fs.insert(
                    &format!("{wt}/crates/core/AGENTS.md"),
                    "Nested crate rules.",
                );
                fs.insert(
                    &format!("{wt}/.epsilon/skills/deploy/SKILL.md"),
                    "---\nname: deploy\ndescription: Repo deploy helper\n---\nREPO",
                );
            }

            let bundle_a = discover_context(
                &fs,
                &DiscoveryConfig::new("/home/dev/.config/epsilon", "/tmp/wt-a")
                    .with_cwd("/tmp/wt-a/crates/core")
                    .with_builtin_skills_dir("/opt/epsilon/skills"),
            )
            .await
            .expect("discover wt-a");
            let bundle_b = discover_context(
                &fs,
                &DiscoveryConfig::new("/home/dev/.config/epsilon", "/tmp/wt-b")
                    .with_cwd("/tmp/wt-b/crates/core")
                    .with_builtin_skills_dir("/opt/epsilon/skills"),
            )
            .await
            .expect("discover wt-b");

            let mcp_servers = vec![McpServerInfo {
                name: "docs".to_owned(),
                description: "Internal documentation search".to_owned(),
                transport: epsilon_proto::McpTransportKind::Stdio,
                health: epsilon_proto::McpServerHealth::Healthy,
            }];

            let swarm_a = SwarmPromptContext {
                swarm_id: SwarmId::from("swarm-42"),
                agent_name: "maker-a".to_owned(),
            };
            let swarm_b = SwarmPromptContext {
                swarm_id: SwarmId::from("swarm-42"),
                agent_name: "maker-b".to_owned(),
            };

            let prompt_a = build_system_prompt(&SystemPromptInput {
                workspace_path: "/tmp/wt-a",
                discovery: &bundle_a,
                mcp_servers: &mcp_servers,
                swarm: Some(&swarm_a),
                extra_instructions: None,
            });
            let prompt_b = build_system_prompt(&SystemPromptInput {
                workspace_path: "/tmp/wt-b",
                discovery: &bundle_b,
                mcp_servers: &mcp_servers,
                swarm: Some(&swarm_b),
                extra_instructions: None,
            });

            let (prefix_a, tail_a) = prompt_a
                .split_once("\nWorkspace: ")
                .expect("prompt_a contains trailing Workspace block");
            let (prefix_b, tail_b) = prompt_b
                .split_once("\nWorkspace: ")
                .expect("prompt_b contains trailing Workspace block");

            // Entire static prefix (identity, Core Tools, AGENTS.md, Skills, MCP) is byte-identical!
            assert_eq!(prefix_a, prefix_b);
            assert!(
                prefix_a.starts_with(
                    "You are epsilon, a deterministic coding agent.\n\n## Core Tools\n"
                )
            );
            assert!(prefix_a.contains("### /home/dev/.config/epsilon/AGENTS.md\n"));
            assert!(prefix_a.contains("### AGENTS.md\n"));
            assert!(prefix_a.contains("### crates/core/AGENTS.md\n"));
            assert!(prefix_a.contains("(path: `.epsilon/skills/deploy/SKILL.md`)"));
            assert!(
                prefix_a.contains("(path: `/home/dev/.config/epsilon/skills/rust-check/SKILL.md`)")
            );
            assert!(prefix_a.contains("## Configured MCP Servers\n"));
            assert!(!prefix_a.contains("/tmp/wt-a"));
            assert!(!prefix_a.contains("/tmp/wt-b"));
            assert!(!prefix_a.contains("maker-a"));
            assert!(!prefix_a.contains("maker-b"));

            // Only the trailing Workspace:/Swarm: block differs per worker.
            assert_eq!(tail_a, "/tmp/wt-a\nSwarm: swarm-42 (agent: maker-a)\n");
            assert_eq!(tail_b, "/tmp/wt-b\nSwarm: swarm-42 (agent: maker-b)\n");
        });
    }
}
