//! Slash-command autocomplete/execution and `Cmd/Ctrl+K` Command Palette (`[D65]`).

use std::collections::BTreeSet;

use epsilon_proto::{
    MemberState, PrivacyBoundary, ProjectSlug, SessionId, SessionState, ThinkingLevel,
    WorkspaceMode,
};

use crate::state::{SwarmKey, WebSessionSummary, WebUiState};
use crate::transport::{ActiveModal, InspectorTab};

/// Maximum number of rows returned by [`build_palette_items`] (`WUI-P0-08`).
pub const PALETTE_MAX_ITEMS: usize = 50;

/// Descriptor for one `/` composer slash command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlashCommandSpec {
    pub name: &'static str,
    pub usage: &'static str,
    pub description: &'static str,
    pub takes_arg: bool,
}

/// All supported `/` composer slash commands in deterministic order.
pub const SLASH_COMMANDS: &[SlashCommandSpec] = &[
    SlashCommandSpec {
        name: "/model",
        usage: "/model <name>",
        description: "Switch active session model",
        takes_arg: true,
    },
    SlashCommandSpec {
        name: "/thinking",
        usage: "/thinking <off|minimal|low|medium|high|xhigh|max>",
        description: "Set reasoning thinking level",
        takes_arg: true,
    },
    SlashCommandSpec {
        name: "/search",
        usage: "/search [on|off]",
        description: "Toggle Google Search grounding",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/url-context",
        usage: "/url-context [on|off]",
        description: "Toggle URL Context retrieval",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/code-exec",
        usage: "/code-exec [on|off]",
        description: "Toggle server-side Code Execution",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/persistent",
        usage: "/persistent [on|off]",
        description: "Toggle Persistent background mode",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/compact",
        usage: "/compact [focus]",
        description: "Compact session conversation history",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/send",
        usage: "/send <target> [--no-wait] [--mode <normal|steer|follow_up>] <message>",
        description: "Send a message to any agent by tree path (/, /<project>, @sibling, id:<id>)",
        takes_arg: true,
    },
    SlashCommandSpec {
        name: "/tree",
        usage: "/tree [path|branches]",
        description: "Refresh or jump within the unified AgentTree (or '/tree branches' alias)",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/branches",
        usage: "/branches",
        description: "Open the intra-session JSONL Branches timeline modal",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/tasks",
        usage: "/tasks",
        description: "Open the Background Tasks log modal",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/spawn",
        usage: "/spawn [name] [--parent <path>] [--skill <tag>] [--memory] [--privacy <tier>] [--new-board]",
        description: "Spawn a child or solo AgentNode with skills, memory, and privacy boundary",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/digest",
        usage: "/digest [target] [--project <slug>]",
        description: "Request a structured status digest for an agent subtree",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/new-session",
        usage: "/new-session [workspace_path]",
        description: "Create a new solo session",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/new-swarm",
        usage: "/new-swarm",
        description: "Create a new coordinated swarm",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/promote",
        usage: "/promote <swarm-id> [title]",
        description: "Promote active solo session into a swarm",
        takes_arg: true,
    },
    SlashCommandSpec {
        name: "/inbox",
        usage: "/inbox",
        description: "Open the Attention Inbox for pending approvals",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/diagnostics",
        usage: "/diagnostics",
        description: "Open on-demand mesh, daemon, policy, and spend diagnostics",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/trace",
        usage: "/trace [on|off]",
        description: "Show or hide raw execution trajectory (tool calls & thinking)",
        takes_arg: false,
    },
];

/// Return matching slash commands when `composer_text` begins with `/` and has no newline.
pub fn filter_slash_commands(composer_text: &str) -> Vec<&'static SlashCommandSpec> {
    let trimmed = composer_text.trim_start();
    if !trimmed.starts_with('/') || trimmed.contains('\n') {
        return Vec::new();
    }
    let token = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("/")
        .to_ascii_lowercase();
    // Hide autocomplete once user has already finished typing a command + space + args,
    // except keep showing matching command while typing the command token itself.
    if trimmed.contains(' ') {
        return Vec::new();
    }
    SLASH_COMMANDS
        .iter()
        .filter(|spec| {
            spec.name.starts_with(&token) || spec.name.contains(token.trim_start_matches('/'))
        })
        .collect()
}

/// Parse a `ThinkingLevel` from a case-insensitive label.
pub fn parse_thinking_level(raw: &str) -> Option<ThinkingLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Some(ThinkingLevel::Off),
        "minimal" | "min" => Some(ThinkingLevel::Minimal),
        "low" => Some(ThinkingLevel::Low),
        "medium" | "med" => Some(ThinkingLevel::Medium),
        "high" => Some(ThinkingLevel::High),
        "xhigh" | "x-high" => Some(ThinkingLevel::XHigh),
        "max" => Some(ThinkingLevel::Max),
        _ => None,
    }
}

/// Parse an optional `on`/`off` boolean override for toggle slash commands.
pub fn parse_toggle_arg(raw: &str, current: bool) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Some(!current),
        "on" | "true" | "1" | "enable" => Some(true),
        "off" | "false" | "0" | "disable" => Some(false),
        _ => None,
    }
}

/// Parsed inline arguments for `/spawn <name> [flags...]` (ADR 0028).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnSlashArgs {
    pub parent: Option<String>,
    pub name: String,
    pub project: Option<ProjectSlug>,
    pub workspace_mode: WorkspaceMode,
    pub skills: Vec<String>,
    pub has_memory: bool,
    pub privacy: PrivacyBoundary,
    pub model: Option<String>,
    pub brief: Option<String>,
    pub persistent: bool,
    pub new_board: bool,
}

/// Parsed canonical ADR 0028 AgentTree slash command (`/send`, `/tree`, `/spawn`, `/digest`,
/// `/branches`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSlashCommand {
    Send {
        target: String,
        prompt: String,
        mode: Option<String>,
        wait: bool,
    },
    Tree {
        target: Option<String>,
    },
    Branches,
    Spawn {
        args: Option<SpawnSlashArgs>,
    },
    Digest {
        target: Option<String>,
        project: Option<ProjectSlug>,
    },
}

fn parse_workspace_mode_flag(raw: &str) -> Result<WorkspaceMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(WorkspaceMode::None),
        "isolated" => Ok(WorkspaceMode::Isolated),
        "inherit" => Ok(WorkspaceMode::Inherit),
        "worktree" => Ok(WorkspaceMode::Worktree),
        "fork" => Ok(WorkspaceMode::Fork),
        _ => Err(format!(
            "invalid workspace mode '{raw}': expected none, isolated, inherit, worktree, or fork"
        )),
    }
}

/// Parse canonical ADR 0028 slash commands (`/send`, `/tree`, `/spawn`, `/digest`, `/branches`).
///
/// Returns `Ok(None)` when `raw` is not one of the five canonical ADR 0028 commands so callers
/// can fall through to other slash commands (`/model`, `/thinking`, `/compact`, etc.).
pub fn parse_slash_command(raw: &str) -> Result<Option<ParsedSlashCommand>, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return Ok(None);
    }
    let (cmd, rest) = match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    match cmd.to_ascii_lowercase().as_str() {
        "/branches" => Ok(Some(ParsedSlashCommand::Branches)),
        "/tree" => {
            if rest.is_empty() {
                Ok(Some(ParsedSlashCommand::Tree { target: None }))
            } else if matches!(rest.to_ascii_lowercase().as_str(), "branches" | "session") {
                // Keep `/tree branches` alias compat while `/branches` is canonical.
                Ok(Some(ParsedSlashCommand::Branches))
            } else {
                Ok(Some(ParsedSlashCommand::Tree {
                    target: Some(rest.to_owned()),
                }))
            }
        }
        "/send" => {
            if rest.is_empty() {
                return Err(
                    "Usage: /send <target> [--no-wait] [--mode <normal|steer|follow_up>] <message>"
                        .to_owned(),
                );
            }
            let mut wait = true;
            let mut mode: Option<String> = None;
            let mut target: Option<String> = None;
            let mut prompt_tokens: Vec<&str> = Vec::new();
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mut i = 0usize;
            while i < tokens.len() {
                let tok = tokens[i];
                if prompt_tokens.is_empty() && tok == "--no-wait" {
                    wait = false;
                    i += 1;
                    continue;
                }
                if prompt_tokens.is_empty() && tok == "--wait" {
                    wait = true;
                    i += 1;
                    continue;
                }
                if prompt_tokens.is_empty() && tok == "--mode" {
                    let Some(next) = tokens.get(i + 1) else {
                        return Err("Usage: --mode requires <normal|steer|follow_up>".to_owned());
                    };
                    mode = Some((*next).to_owned());
                    i += 2;
                    continue;
                }
                if target.is_none() {
                    target = Some(tok.to_owned());
                } else {
                    prompt_tokens.push(tok);
                }
                i += 1;
            }
            let Some(target) = target else {
                return Err("Usage: /send <target> [--no-wait] <message>".to_owned());
            };
            let prompt = prompt_tokens.join(" ");
            if prompt.trim().is_empty() {
                return Err("Usage: /send <target> [--no-wait] <message>".to_owned());
            }
            Ok(Some(ParsedSlashCommand::Send {
                target,
                prompt,
                mode,
                wait,
            }))
        }
        "/digest" => {
            if rest.is_empty() {
                return Ok(Some(ParsedSlashCommand::Digest {
                    target: None,
                    project: None,
                }));
            }
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mut target: Option<String> = None;
            let mut project: Option<ProjectSlug> = None;
            let mut i = 0usize;
            while i < tokens.len() {
                match tokens[i] {
                    "--project" | "-p" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err("Usage: /digest [target] [--project <slug>]".to_owned());
                        };
                        project = Some(ProjectSlug::from(*val));
                        i += 2;
                    }
                    tok => {
                        if target.is_none() {
                            target = Some(tok.to_owned());
                            i += 1;
                        } else {
                            return Err("Usage: /digest [target] [--project <slug>]".to_owned());
                        }
                    }
                }
            }
            Ok(Some(ParsedSlashCommand::Digest { target, project }))
        }
        "/spawn" => {
            if rest.is_empty() {
                return Ok(Some(ParsedSlashCommand::Spawn { args: None }));
            }
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mut parent: Option<String> = None;
            let mut name: Option<String> = None;
            let mut project: Option<ProjectSlug> = None;
            let mut workspace_mode = WorkspaceMode::default();
            let mut skills: Vec<String> = Vec::new();
            let mut has_memory = false;
            let mut privacy = PrivacyBoundary::Standard;
            let mut model: Option<String> = None;
            let mut brief_tokens: Vec<&str> = Vec::new();
            let mut persistent = false;
            let mut new_board = false;
            let mut i = 0usize;
            while i < tokens.len() {
                match tokens[i] {
                    "--parent" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err("Usage: --parent requires <path|id>".to_owned());
                        };
                        parent = Some((*val).to_owned());
                        i += 2;
                    }
                    "--project" | "-p" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err("Usage: --project requires <slug>".to_owned());
                        };
                        project = Some(ProjectSlug::from(*val));
                        i += 2;
                    }
                    "--workspace-mode" | "--workspace" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err("Usage: --workspace-mode requires <none|isolated|inherit|worktree|fork>".to_owned());
                        };
                        workspace_mode = parse_workspace_mode_flag(val)?;
                        i += 2;
                    }
                    "--skill" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err("Usage: --skill requires <tag>".to_owned());
                        };
                        skills.push((*val).to_owned());
                        i += 2;
                    }
                    "--memory" => {
                        has_memory = true;
                        i += 1;
                    }
                    "--sealed" => {
                        privacy = PrivacyBoundary::Sealed;
                        i += 1;
                    }
                    "--privacy" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err(
                                "Usage: --privacy requires <standard|owner_private|sealed>"
                                    .to_owned(),
                            );
                        };
                        privacy = PrivacyBoundary::parse(val)?;
                        i += 2;
                    }
                    "--model" => {
                        let Some(val) = tokens.get(i + 1) else {
                            return Err("Usage: --model requires <model-id>".to_owned());
                        };
                        model = Some((*val).to_owned());
                        i += 2;
                    }
                    "--persistent" => {
                        persistent = true;
                        i += 1;
                    }
                    "--new-board" => {
                        new_board = true;
                        i += 1;
                    }
                    "--brief" => {
                        if i + 1 >= tokens.len() {
                            return Err("Usage: --brief requires <text>".to_owned());
                        }
                        brief_tokens.extend_from_slice(&tokens[i + 1..]);
                        break;
                    }
                    tok if tok.starts_with("--") => {
                        return Err(format!("Unknown /spawn flag '{tok}'"));
                    }
                    tok => {
                        if name.is_none() {
                            name = Some(tok.to_owned());
                        } else {
                            brief_tokens.push(tok);
                        }
                        i += 1;
                    }
                }
            }
            let Some(name) = name else {
                return Err("Usage: /spawn <name> [--parent <path>] [--skill <tag>] [--memory] [--privacy <tier>] [--new-board]".to_owned());
            };
            let brief = if brief_tokens.is_empty() {
                None
            } else {
                Some(brief_tokens.join(" "))
            };
            Ok(Some(ParsedSlashCommand::Spawn {
                args: Some(SpawnSlashArgs {
                    parent,
                    name,
                    project,
                    workspace_mode,
                    skills,
                    has_memory,
                    privacy,
                    model,
                    brief,
                    persistent,
                    new_board,
                }),
            }))
        }
        _ => Ok(None),
    }
}

/// Semantic target executed when selecting a Command Palette entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteAction {
    OpenUserAgent,
    OpenSession(SessionId),
    OpenSwarm(SwarmKey),
    JumpToWorker { swarm_key: SwarmKey, name: String },
    ToggleTheme,
    ToggleTrace,
    CompactSession,
    RefreshMeshNodes,
    OpenPromoteModal,
    OpenDiagnostics,
    OpenInspector(InspectorTab),
    OpenModal(ActiveModal),
}

/// One filtered row displayed inside the `Cmd/Ctrl+K` Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteItem {
    pub category: &'static str,
    pub title: String,
    pub subtitle: String,
    pub badge: Option<String>,
    pub action: PaletteAction,
}

fn humanize_member_state(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "Working",
        MemberState::Waiting => "Waiting",
        MemberState::Stopped | MemberState::Killed => "Retired",
    }
}

fn member_state_rank(state: MemberState) -> u8 {
    match state {
        MemberState::Working => 0,
        MemberState::Waiting => 1,
        MemberState::Stopped | MemberState::Killed => 2,
    }
}

fn humanize_session_state(state: SessionState) -> &'static str {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => "Working",
        SessionState::Waiting => "Waiting",
        SessionState::Idle => "Idle",
    }
}

fn session_state_rank(state: SessionState) -> u8 {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => 0,
        SessionState::Waiting => 1,
        SessionState::Idle => 2,
    }
}

/// Unified reflection-session classifier shared across Sidebar and Command Palette (`ADR 0025`).
pub fn is_reflection_session(s: &WebSessionSummary) -> bool {
    s.session_id.as_str().starts_with("refl_")
        || s.title
            .as_deref()
            .is_some_and(|t| t.starts_with("self-reflect:"))
        || s.agent_name
            .as_deref()
            .is_some_and(|a| a.starts_with("self-reflect"))
}

fn collect_palette_candidates(state: &WebUiState, query: &str) -> Vec<PaletteItem> {
    let mut all = Vec::new();

    // 1. Chief of Staff (User Agent)
    let ua_sub = if let Some(ua) = &state.user_agent {
        format!(
            "User Agent · session {} · epoch {}",
            ua.session_id, ua.epoch
        )
    } else {
        "Initialize persistent singleton User Agent".to_owned()
    };
    all.push(PaletteItem {
        category: "Chief of Staff",
        title: "Chief of Staff".to_owned(),
        subtitle: ua_sub,
        badge: Some(if state.user_agent.is_some() {
            "active".to_owned()
        } else {
            "init".to_owned()
        }),
        action: PaletteAction::OpenUserAgent,
    });

    // 2. Projects (quick-jump to project's first swarm, else New Swarm modal)
    for proj in &state.projects {
        let budget_badge = proj.token_budget.as_ref().map(|b| {
            if let Some(max) = b.max_total_tokens {
                format!("{}/{} tok", b.spent_total_tokens, max)
            } else {
                format!("{} tok", b.spent_total_tokens)
            }
        });
        let target = state
            .swarms
            .iter()
            .find(|s| s.project.as_ref() == Some(&proj.slug))
            .map(|s| PaletteAction::OpenSwarm(s.key()))
            .or_else(|| {
                state
                    .swarm_rosters
                    .iter()
                    .find(|(_, r)| r.project.as_ref() == Some(&proj.slug))
                    .map(|(k, _)| PaletteAction::OpenSwarm(k.clone()))
            })
            .unwrap_or(PaletteAction::OpenModal(ActiveModal::NewSwarm));
        all.push(PaletteItem {
            category: "Project",
            title: proj.title.clone(),
            subtitle: format!("{} · {}", proj.slug, proj.repo_path),
            badge: budget_badge,
            action: target,
        });
    }

    // 3. Swarms (opens coordinator chat directly; running first) & 4. Agents (non-coordinator workers, running first)
    let mut worker_session_ids: BTreeSet<&str> = BTreeSet::new();
    let mut agent_items: Vec<(u8, PaletteItem)> = Vec::new();
    let mut swarm_items: Vec<(u8, PaletteItem)> = Vec::new();

    for sw in &state.swarms {
        let sw_key = sw.key();
        let node_str = sw
            .host_peer
            .as_ref()
            .map(|p| format!("{} · ", state.peer_display_label(p)))
            .unwrap_or_default();
        let proj_str = sw
            .project
            .as_ref()
            .map(|p| format!("proj:{p} · "))
            .unwrap_or_default();
        let active_count = state.swarm_active_member_count(&sw_key);
        let swarm_rank = if active_count > 0 { 0 } else { 1 };
        let count_desc = if active_count > 0 {
            format!("{active_count} active · {} total", sw.member_count)
        } else {
            format!("{} agents", sw.member_count)
        };
        let swarm_title = if sw.title.is_empty() {
            sw.swarm_id.as_str().to_owned()
        } else {
            sw.title.clone()
        };
        swarm_items.push((
            swarm_rank,
            PaletteItem {
                category: "Swarm",
                title: swarm_title.clone(),
                subtitle: format!("{node_str}{proj_str}{} ({count_desc})", sw.swarm_id),
                badge: Some(sw.swarm_id.as_str().to_owned()),
                action: PaletteAction::OpenSwarm(sw_key.clone()),
            },
        ));

        if let Some(roster) = state.swarm_rosters.get(&sw_key) {
            for member in roster.members.values() {
                // Always deduplicate every swarm member session (including coordinator) from Solo Chats.
                worker_session_ids.insert(member.session_id.as_str());
                // Coordinator is represented directly by the Swarm entry above (clicking a Swarm opens coordinator chat).
                if member.name == "coordinator" {
                    continue;
                }
                agent_items.push((
                    member_state_rank(member.state),
                    PaletteItem {
                        category: "Agent",
                        title: format!("{} / {}", sw.swarm_id, member.name),
                        subtitle: format!(
                            "{node_str}{proj_str}{swarm_title} · {} · {}",
                            member.model.model, member.session_id
                        ),
                        badge: Some(humanize_member_state(member.state).to_owned()),
                        action: PaletteAction::JumpToWorker {
                            swarm_key: sw_key.clone(),
                            name: member.name.clone(),
                        },
                    },
                ));
            }
        }
    }
    if let Some(roster) = &state.swarm_roster {
        for member in roster.members.values() {
            worker_session_ids.insert(member.session_id.as_str());
        }
    }

    swarm_items.sort_by_key(|(rank, _)| *rank);
    for (_, item) in swarm_items {
        all.push(item);
    }
    agent_items.sort_by_key(|(rank, _)| *rank);
    for (_, item) in agent_items {
        all.push(item);
    }

    // 5. Solo Chats (deduplicated against swarm agents, running & non-reflection prioritized first)
    let mut session_items: Vec<(u8, u8, PaletteItem)> = Vec::new();
    for s in &state.sessions {
        if worker_session_ids.contains(s.session_id.as_str()) {
            continue;
        }
        let refl_rank = u8::from(is_reflection_session(s));
        let title = s
            .title
            .clone()
            .unwrap_or_else(|| s.session_id.as_str().to_owned());
        session_items.push((
            session_state_rank(s.state),
            refl_rank,
            PaletteItem {
                category: "Chat",
                title,
                subtitle: format!("{} · {}", s.session_id, s.workspace_path),
                badge: Some(humanize_session_state(s.state).to_owned()),
                action: PaletteAction::OpenSession(s.session_id.clone()),
            },
        ));
    }
    session_items.sort_by_key(|(state_rank, refl_rank, _)| (*state_rank, *refl_rank));
    for (_, _, item) in session_items {
        all.push(item);
    }

    // 6. Quick Actions (no "Open Branches" entry in primary WebUI chrome; `/tree` stays available)
    all.push(PaletteItem {
        category: "Action",
        title: "New Session".to_owned(),
        subtitle: "Create a new solo workspace chat".to_owned(),
        badge: Some("/new-session".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::NewSession),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "New Swarm".to_owned(),
        subtitle: "Create a coordinated multi-agent swarm".to_owned(),
        badge: Some("/new-swarm".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::NewSwarm),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Nodes & Devices".to_owned(),
        subtitle: "Inspect connected mesh nodes, devices, and mobile pairing".to_owned(),
        badge: Some(format!("{} nodes", state.mesh_nodes.len())),
        action: PaletteAction::OpenModal(ActiveModal::Nodes),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Pair Mobile Device".to_owned(),
        subtitle: "Configure zero-knowledge E2E rendezvous pairing for mobile".to_owned(),
        badge: Some("mobile".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::PairMobile),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Attention Inbox".to_owned(),
        subtitle: "Global mesh-wide Approvals, Questions, and Alerts".to_owned(),
        badge: Some(if state.inbox_pending_count > 0 {
            format!("{} pending", state.inbox_pending_count)
        } else {
            "/inbox".to_owned()
        }),
        action: PaletteAction::OpenInspector(InspectorTab::Inbox),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Diagnostics".to_owned(),
        subtitle:
            "Inspect live mesh connectivity, daemon runtime, inbound policy, spend, and RPC errors"
                .to_owned(),
        badge: Some("/diagnostics".to_owned()),
        action: PaletteAction::OpenDiagnostics,
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Toggle Theme".to_owned(),
        subtitle: "Switch between Dark and Light appearance".to_owned(),
        badge: None,
        action: PaletteAction::ToggleTheme,
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Spawn Agent".to_owned(),
        subtitle: "Boot an agent with --skill tags and WorkspaceMode".to_owned(),
        badge: Some("/spawn".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::SpawnAgent),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Open Swarm Board".to_owned(),
        subtitle: "Switch to full-width swarm board, reports, and cards".to_owned(),
        badge: Some("⌘.".to_owned()),
        action: PaletteAction::OpenInspector(InspectorTab::Board),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Open Background Tasks".to_owned(),
        subtitle: "Inspect background command logs and stop running tasks".to_owned(),
        badge: Some("/tasks".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::Tasks),
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Compact Session".to_owned(),
        subtitle: "Summarize older turns to reclaim context window".to_owned(),
        badge: Some("/compact".to_owned()),
        action: PaletteAction::CompactSession,
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Refresh Mesh Nodes".to_owned(),
        subtitle: "Poll paired Personal Mesh peers for projects, swarms, and spend".to_owned(),
        badge: Some(format!("{} nodes", state.mesh_nodes.len())),
        action: PaletteAction::RefreshMeshNodes,
    });
    all.push(PaletteItem {
        category: "Action",
        title: "Promote Session to Swarm".to_owned(),
        subtitle: "Losslessly promote a solo session into a coordinated swarm".to_owned(),
        badge: Some("/promote".to_owned()),
        action: PaletteAction::OpenPromoteModal,
    });
    all.push(PaletteItem {
        category: "Action",
        title: if state.show_trace {
            "Hide Execution Trace".to_owned()
        } else {
            "Show Execution Trace".to_owned()
        },
        subtitle: "Toggle raw bash tool calls, stdout/stderr, and thinking blocks in conversation"
            .to_owned(),
        badge: Some("/trace".to_owned()),
        action: PaletteAction::ToggleTrace,
    });

    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return all;
    }
    let terms: Vec<&str> = q.split_whitespace().collect();
    all.into_iter()
        .filter(|item| {
            let hay = format!(
                "{} {} {} {}",
                item.category.to_ascii_lowercase(),
                item.title.to_ascii_lowercase(),
                item.subtitle.to_ascii_lowercase(),
                item.badge.as_deref().unwrap_or("").to_ascii_lowercase()
            );
            terms.iter().all(|term| hay.contains(term))
        })
        .collect()
}

/// Return the total number of matching Command Palette entries prior to capping at [`PALETTE_MAX_ITEMS`].
pub fn count_palette_matches(state: &WebUiState, query: &str) -> usize {
    collect_palette_candidates(state, query).len()
}

/// Build deterministic, filtered Command Palette items for `state` and `query`
/// (deduplicated, humanized, active-prioritized, capped at [`PALETTE_MAX_ITEMS`]).
pub fn build_palette_items(state: &WebUiState, query: &str) -> Vec<PaletteItem> {
    let mut items = collect_palette_candidates(state, query);
    items.truncate(PALETTE_MAX_ITEMS);
    items
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{ModelConfig, SwarmId, SwarmMember, SwarmRoster, WorkspaceMode};

    use super::*;
    use crate::state::{WebSessionSummary, WebSwarmSummary};

    #[test]
    fn palette_dedupes_workers_humanizes_badges_prioritizes_active_caps_at_50_and_includes_pair_mobile()
     {
        let mut state = WebUiState::new();
        let sw_id = SwarmId::from("sw-alpha");
        let sw_key = SwarmKey::local(sw_id.clone());

        let mut members = BTreeMap::new();
        members.insert(
            "a-retired".to_owned(),
            SwarmMember {
                name: "a-retired".to_owned(),
                session_id: SessionId::from("sess-worker-retired"),
                model: ModelConfig::new("gemini-4-neon"),
                state: MemberState::Stopped,
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/tmp".to_owned(),
                branch: None,
                parent: None,
                spawned_by: None,
                depth: 0,
                last_board_seq: 0,
                host_peer: None,
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            },
        );
        members.insert(
            "z-working".to_owned(),
            SwarmMember {
                name: "z-working".to_owned(),
                session_id: SessionId::from("sess-worker-working"),
                model: ModelConfig::new("gemini-4-neon"),
                state: MemberState::Working,
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/tmp".to_owned(),
                branch: None,
                parent: None,
                spawned_by: None,
                depth: 0,
                last_board_seq: 0,
                host_peer: None,
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            },
        );
        state.swarms.push(WebSwarmSummary {
            swarm_id: sw_id.clone(),
            title: "Alpha".to_owned(),
            member_count: 2,
            project: None,
            host_peer: None,
        });
        state.swarm_rosters.insert(
            sw_key,
            SwarmRoster {
                swarm_id: sw_id,
                title: "Alpha".to_owned(),
                base_repo_path: "/tmp".to_owned(),
                project: None,
                created_at_ms: 1,
                stall_timeout_ms: None,
                archived: false,
                archived_at_ms: None,
                members,
            },
        );

        // Duplicate swarm worker sessions + 80 solo sessions (one RunningTool)
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-worker-working"),
            title: Some("sw-alpha/z-working".to_owned()),
            workspace_path: "/tmp".to_owned(),
            state: SessionState::RunningTool,
            model: None,
            swarm_id: Some(SwarmId::from("sw-alpha")),
            agent_name: Some("z-working".to_owned()),
            project_key: None,
            host_peer: None,
        });
        for i in 0..80 {
            state.sessions.push(WebSessionSummary {
                session_id: SessionId::from(format!("sess-solo-{i}")),
                title: Some(format!("Solo {i}")),
                workspace_path: "/tmp".to_owned(),
                state: if i == 75 {
                    SessionState::RunningTool
                } else {
                    SessionState::Idle
                },
                model: None,
                swarm_id: None,
                agent_name: None,
                project_key: None,
                host_peer: None,
            });
        }

        let items = build_palette_items(&state, "");
        assert_eq!(items.len(), PALETTE_MAX_ITEMS);
        assert!(count_palette_matches(&state, "") > PALETTE_MAX_ITEMS);

        // Pair Mobile Device & Nodes & Devices actions present on query
        let pair_items = build_palette_items(&state, "pair mobile");
        assert!(pair_items.iter().any(|i| i.title == "Pair Mobile Device"
            && i.action == PaletteAction::OpenModal(ActiveModal::PairMobile)));
        let nodes_items = build_palette_items(&state, "nodes");
        assert!(nodes_items.iter().any(|i| i.title == "Nodes & Devices"
            && i.action == PaletteAction::OpenModal(ActiveModal::Nodes)));

        // "Open Branches" MUST NOT appear in Command Palette (Item 12)
        assert!(build_palette_items(&state, "branches").is_empty());

        // Swarm worker session MUST NOT be duplicated under "Chat"
        assert!(!items.iter().any(|i| i.category == "Chat"
            && i.action == PaletteAction::OpenSession(SessionId::from("sess-worker-working"))));

        // Active worker ("Working") sorts before retired worker ("Retired")
        let agents: Vec<&PaletteItem> = items.iter().filter(|i| i.category == "Agent").collect();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].title, "sw-alpha / z-working");
        assert_eq!(agents[0].badge.as_deref(), Some("Working"));
        assert_eq!(agents[1].title, "sw-alpha / a-retired");
        assert_eq!(agents[1].badge.as_deref(), Some("Retired"));

        // Active solo chat ("RunningTool" humanized to "Working") sorts first among Chats
        let chats: Vec<&PaletteItem> = items.iter().filter(|i| i.category == "Chat").collect();
        assert!(!chats.is_empty());
        assert_eq!(chats[0].title, "Solo 75");
        assert_eq!(chats[0].badge.as_deref(), Some("Working"));
        assert!(
            !chats
                .iter()
                .any(|s| s.badge.as_deref() == Some("runningtool"))
        );
    }

    #[test]
    fn palette_quick_jump_prioritizes_navigation_and_omits_duplicate_coordinator_and_branches() {
        let mut state = WebUiState::new();
        state.projects.push(
            serde_json::from_value(serde_json::json!({
                "slug": "epsilon",
                "title": "Epsilon Core",
                "repo_path": "/srv/epsilon",
                "created_at_ms": 1,
                "updated_at_ms": 1
            }))
            .expect("project record"),
        );
        let sw_id = SwarmId::from("sw-ui");
        let sw_key = SwarmKey::local(sw_id.clone());
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            SwarmMember {
                name: "coordinator".to_owned(),
                session_id: SessionId::from("sess-coord"),
                model: ModelConfig::new("gemini-4-neon"),
                state: MemberState::Working,
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/srv/epsilon".to_owned(),
                branch: None,
                parent: None,
                spawned_by: None,
                depth: 0,
                last_board_seq: 0,
                host_peer: None,
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            },
        );
        members.insert(
            "maker-1".to_owned(),
            SwarmMember {
                name: "maker-1".to_owned(),
                session_id: SessionId::from("sess-maker-1"),
                model: ModelConfig::new("gemini-4-neon"),
                state: MemberState::Waiting,
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: "/srv/epsilon".to_owned(),
                branch: None,
                parent: Some("coordinator".to_owned()),
                spawned_by: Some("coordinator".to_owned()),
                depth: 1,
                last_board_seq: 0,
                host_peer: None,
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            },
        );
        state.swarms.push(WebSwarmSummary {
            swarm_id: sw_id.clone(),
            title: "Calm Redesign".to_owned(),
            member_count: 2,
            project: Some(epsilon_proto::ProjectSlug::from("epsilon")),
            host_peer: None,
        });
        state.swarm_rosters.insert(
            sw_key,
            SwarmRoster {
                swarm_id: sw_id,
                title: "Calm Redesign".to_owned(),
                base_repo_path: "/srv/epsilon".to_owned(),
                project: Some(epsilon_proto::ProjectSlug::from("epsilon")),
                created_at_ms: 1,
                stall_timeout_ms: None,
                archived: false,
                archived_at_ms: None,
                members,
            },
        );
        // Coordinator session in `sessions` MUST still be deduplicated from Solo Chats
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-coord"),
            title: Some("coordinator".to_owned()),
            workspace_path: "/srv/epsilon".to_owned(),
            state: SessionState::Streaming,
            model: None,
            swarm_id: Some(SwarmId::from("sw-ui")),
            agent_name: Some("coordinator".to_owned()),
            project_key: None,
            host_peer: None,
        });
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-1"),
            title: Some("Scratchpad Notes".to_owned()),
            workspace_path: "/tmp".to_owned(),
            state: SessionState::Idle,
            model: None,
            swarm_id: None,
            agent_name: None,
            project_key: None,
            host_peer: None,
        });

        let items = build_palette_items(&state, "");
        // Order: Chief of Staff -> Project -> Swarm -> Agent -> Chat -> Action
        assert_eq!(items[0].category, "Chief of Staff");
        assert_eq!(items[1].category, "Project");
        assert_eq!(items[1].title, "Epsilon Core");
        assert_eq!(items[2].category, "Swarm");
        assert_eq!(items[2].title, "Calm Redesign");
        assert_eq!(items[3].category, "Agent");
        assert_eq!(items[3].title, "sw-ui / maker-1");
        assert_eq!(items[4].category, "Chat");
        assert_eq!(items[4].title, "Scratchpad Notes");
        assert_eq!(items[5].category, "Action");

        // Coordinator is NOT duplicated as Agent or Chat
        assert!(
            !items
                .iter()
                .any(|i| i.category == "Agent" && i.title.contains("coordinator"))
        );
        assert!(!items.iter().any(|i| i.category == "Chat"
            && i.action == PaletteAction::OpenSession(SessionId::from("sess-coord"))));

        // Multi-term matching across project + agent name
        let multi = build_palette_items(&state, "epsilon maker");
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].title, "sw-ui / maker-1");
    }
}
