use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{McpServerInfo, SwarmId};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;
use crate::tools::ToolRegistry;

/// Maximum characters kept for a fallback skill description when frontmatter is absent (proposed).
const MAX_FALLBACK_SKILL_DESC_CHARS: usize = 200;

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
}

impl DiscoveryConfig {
    pub fn new(global_config_dir: impl Into<String>, workspace_root: impl Into<String>) -> Self {
        Self {
            global_config_dir: global_config_dir.into(),
            workspace_root: workspace_root.into(),
            cwd: None,
        }
    }

    pub fn with_cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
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
    pub description: String,
    pub path: String,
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

async fn discover_skills(
    fs: &dyn WorkspaceFs,
    config: &DiscoveryConfig,
) -> CoreResult<Vec<SkillSummary>> {
    let mut skill_roots = Vec::new();
    if !config.global_config_dir.trim().is_empty() {
        skill_roots.push(join_posix_path(&config.global_config_dir, "skills"));
    }
    skill_roots.push(join_posix_path(&config.workspace_root, ".epsilon/skills"));

    // Workspace skills override global skills with the same name; BTreeMap ensures sorted output.
    let mut by_name: BTreeMap<String, SkillSummary> = BTreeMap::new();

    for root in skill_roots {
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
            let summary = parse_skill_metadata(&entry, &skill_path, &raw);
            by_name.insert(summary.name.clone(), summary);
        }
    }

    Ok(by_name.into_values().collect())
}

/// Extract ONLY metadata (`name`, `description`, `path`) from `SKILL.md` (ADR 0006).
fn parse_skill_metadata(dir_name: &str, path: &str, content: &str) -> SkillSummary {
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
                let val = strip_quotes(val.trim());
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

    let name = frontmatter_name.unwrap_or_else(|| dir_name.to_owned());
    let description = frontmatter_desc.unwrap_or_else(|| {
        let mut fallback = String::new();
        for line in lines.iter().skip(body_start_idx) {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            fallback = trimmed
                .chars()
                .take(MAX_FALLBACK_SKILL_DESC_CHARS)
                .collect();
            break;
        }
        if fallback.is_empty() {
            for line in lines.iter().skip(body_start_idx) {
                let trimmed = line.trim().trim_start_matches('#').trim();
                if !trimmed.is_empty() {
                    fallback = trimmed
                        .chars()
                        .take(MAX_FALLBACK_SKILL_DESC_CHARS)
                        .collect();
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

    SkillSummary {
        name,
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

/// Build the deterministic base system prompt listing strictly the two built-in core tools
/// (`bash` and `view_image`), discovered `AGENTS.md` files, skill metadata summaries (never full
/// bodies), and MCP server names/descriptions (ADR 0003, ADR 0006, PR-03).
pub fn build_system_prompt(input: &SystemPromptInput<'_>) -> String {
    let mut out = String::new();
    out.push_str("You are epsilon, a deterministic coding agent.\n");
    out.push_str(&format!(
        "Workspace: {}\n",
        normalize_posix_path(input.workspace_path)
    ));

    if let Some(swarm) = input.swarm {
        out.push_str(&format!(
            "Swarm: {} (agent: {})\n",
            swarm.swarm_id, swarm.agent_name
        ));
    }

    // Strictly two core tools (ADR 0003, PR-03).
    out.push_str("\n## Core Tools\n");
    out.push_str("Strictly two built-in tools are available in all modes:\n");
    for def in ToolRegistry::tool_definitions() {
        out.push_str(&format!("- `{}`: {}\n", def.name, def.description));
    }
    out.push_str(
        "Use `bash` for file inspection/editing (prefer `epsilon patch` for exact multi-line edits: `epsilon patch --file <path> --old <old> --new <new>` or `epsilon patch --stdin` JSON), git, builds, tests, `epsilon mcp`, `epsilon task`, `epsilon schedule`, `epsilon swarm`, and `epsilon board` commands (use `epsilon board post --file -` with a single-quoted heredoc so backticks and quotes never expand in the shell).\n",
    );

    // Discovered AGENTS.md files in exact deterministic order.
    if !input.discovery.agents_docs.is_empty() {
        out.push_str("\n## Project Instructions (AGENTS.md)\n");
        for doc in &input.discovery.agents_docs {
            out.push_str(&format!("\n### {}\n{}\n", doc.path, doc.content.trim()));
        }
    }

    // Skill metadata summaries only (never full bodies, ADR 0006).
    if !input.discovery.skills.is_empty() {
        out.push_str("\n## Available Skills\n");
        out.push_str(
            "Only metadata is listed below. Read a skill's `SKILL.md` file via `bash` when needed:\n",
        );
        for skill in &input.discovery.skills {
            out.push_str(&format!(
                "- `{}`: {} (path: `{}`)\n",
                skill.name, skill.description, skill.path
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

    if let Some(extra) = input.extra_instructions
        && !extra.trim().is_empty()
    {
        out.push_str("\n## Additional Instructions\n");
        out.push_str(extra.trim());
        out.push('\n');
    }

    out
}
