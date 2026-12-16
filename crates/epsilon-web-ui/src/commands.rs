//! Slash-command autocomplete/execution and `Cmd/Ctrl+K` Command Palette (`[D65]`).

use epsilon_proto::{SessionId, ThinkingLevel};

use crate::state::{SwarmKey, WebUiState};
use crate::transport::{ActiveModal, InspectorTab};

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
        name: "/tree",
        usage: "/tree",
        description: "Open the Session Branches timeline modal",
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
        usage: "/spawn",
        description: "Spawn a unified agent with --skill and workspace mode",
        takes_arg: false,
    },
    SlashCommandSpec {
        name: "/user-agent",
        usage: "/user-agent",
        description: "Focus or initialize the persistent User Agent",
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

/// Build deterministic, filtered Command Palette items for `state` and `query`.
pub fn build_palette_items(state: &WebUiState, query: &str) -> Vec<PaletteItem> {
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

    // 2. Quick Actions
    all.push(PaletteItem {
        category: "Action",
        title: "New Session".to_owned(),
        subtitle: "Create a new solo workspace session".to_owned(),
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
        title: "Spawn Agent".to_owned(),
        subtitle: "Boot an agent with --skill tags and WorkspaceMode".to_owned(),
        badge: Some("/spawn".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::SpawnAgent),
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
        title: "Compact Session".to_owned(),
        subtitle: "Summarize older turns to reclaim context window".to_owned(),
        badge: Some("/compact".to_owned()),
        action: PaletteAction::CompactSession,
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
        title: "Open Branches".to_owned(),
        subtitle: "Visual timeline of session turns with Jump and Fork".to_owned(),
        badge: Some("⌘T".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::Branches),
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
        title: "Open Attention Inbox".to_owned(),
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
    all.push(PaletteItem {
        category: "Action",
        title: "Diagnostics".to_owned(),
        subtitle:
            "Inspect live mesh connectivity, daemon runtime, inbound policy, spend, and RPC errors"
                .to_owned(),
        badge: Some("/diagnostics".to_owned()),
        action: PaletteAction::OpenDiagnostics,
    });

    // 3. Projects
    for proj in &state.projects {
        let budget_badge = proj.token_budget.as_ref().map(|b| {
            if let Some(max) = b.max_total_tokens {
                format!("{}/{} tok", b.spent_total_tokens, max)
            } else {
                format!("{} tok", b.spent_total_tokens)
            }
        });
        // Selecting a project focuses its first swarm if any, else opens New Swarm modal.
        let target = state
            .swarm_rosters
            .iter()
            .find(|(_, r)| r.project.as_ref() == Some(&proj.slug))
            .map(|(k, _)| PaletteAction::OpenSwarm(k.clone()))
            .unwrap_or(PaletteAction::OpenModal(ActiveModal::NewSwarm));
        all.push(PaletteItem {
            category: "Project",
            title: proj.title.clone(),
            subtitle: format!("{} · {}", proj.slug, proj.repo_path),
            badge: budget_badge,
            action: target,
        });
    }

    // 4. Swarms & nested Workers (node-scoped via SwarmKey, #83)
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
        all.push(PaletteItem {
            category: "Swarm",
            title: if sw.title.is_empty() {
                sw.swarm_id.as_str().to_owned()
            } else {
                sw.title.clone()
            },
            subtitle: format!(
                "{node_str}{proj_str}{} ({} agents)",
                sw.swarm_id, sw.member_count
            ),
            badge: Some(sw.swarm_id.as_str().to_owned()),
            action: PaletteAction::OpenSwarm(sw_key.clone()),
        });

        if let Some(roster) = state.swarm_rosters.get(&sw_key) {
            for member in roster.members.values() {
                all.push(PaletteItem {
                    category: "Worker",
                    title: format!("{} / {}", sw.swarm_id, member.name),
                    subtitle: format!("{node_str}{} · {}", member.model.model, member.session_id),
                    badge: Some(format!("{:?}", member.state).to_ascii_lowercase()),
                    action: PaletteAction::JumpToWorker {
                        swarm_key: sw_key.clone(),
                        name: member.name.clone(),
                    },
                });
            }
        }
    }

    // 5. Solo Sessions
    for s in &state.sessions {
        let title = s
            .title
            .clone()
            .unwrap_or_else(|| s.session_id.as_str().to_owned());
        all.push(PaletteItem {
            category: "Session",
            title,
            subtitle: format!("{} · {}", s.session_id, s.workspace_path),
            badge: Some(format!("{:?}", s.state).to_ascii_lowercase()),
            action: PaletteAction::OpenSession(s.session_id.clone()),
        });
    }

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
