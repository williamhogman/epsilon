//! Slash-command autocomplete/execution and `Cmd/Ctrl+K` Command Palette (`[D65]`).

use std::collections::BTreeSet;

use epsilon_proto::{MemberState, SessionId, SessionState, ThinkingLevel};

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
        title: "Pair Mobile".to_owned(),
        subtitle: "Configure zero-knowledge E2E rendezvous pairing for mobile".to_owned(),
        badge: Some("mobile".to_owned()),
        action: PaletteAction::OpenModal(ActiveModal::PairMobile),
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

    // 4. Swarms & nested Workers (node-scoped via SwarmKey, #83), prioritizing active workers first
    let mut worker_session_ids: BTreeSet<&str> = BTreeSet::new();
    let mut worker_items: Vec<(u8, PaletteItem)> = Vec::new();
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
        swarm_items.push((
            swarm_rank,
            PaletteItem {
                category: "Swarm",
                title: if sw.title.is_empty() {
                    sw.swarm_id.as_str().to_owned()
                } else {
                    sw.title.clone()
                },
                subtitle: format!("{node_str}{proj_str}{} ({count_desc})", sw.swarm_id),
                badge: Some(sw.swarm_id.as_str().to_owned()),
                action: PaletteAction::OpenSwarm(sw_key.clone()),
            },
        ));

        if let Some(roster) = state.swarm_rosters.get(&sw_key) {
            for member in roster.members.values() {
                worker_session_ids.insert(member.session_id.as_str());
                worker_items.push((
                    member_state_rank(member.state),
                    PaletteItem {
                        category: "Worker",
                        title: format!("{} / {}", sw.swarm_id, member.name),
                        subtitle: format!(
                            "{node_str}{} · {}",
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
    worker_items.sort_by_key(|(rank, _)| *rank);
    for (_, item) in worker_items {
        all.push(item);
    }

    // 5. Solo Sessions (deduplicated against swarm workers, active & non-reflection prioritized first)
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
                category: "Session",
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

        // Pair Mobile action present
        assert!(items.iter().any(|i| i.title == "Pair Mobile"
            && i.action == PaletteAction::OpenModal(ActiveModal::PairMobile)));

        // Swarm worker session MUST NOT be duplicated under "Session"
        assert!(!items.iter().any(|i| i.category == "Session"
            && i.action == PaletteAction::OpenSession(SessionId::from("sess-worker-working"))));

        // Active worker ("Working") sorts before retired worker ("Retired")
        let workers: Vec<&PaletteItem> = items.iter().filter(|i| i.category == "Worker").collect();
        assert_eq!(workers.len(), 2);
        assert_eq!(workers[0].title, "sw-alpha / z-working");
        assert_eq!(workers[0].badge.as_deref(), Some("Working"));
        assert_eq!(workers[1].title, "sw-alpha / a-retired");
        assert_eq!(workers[1].badge.as_deref(), Some("Retired"));

        // Active solo session ("RunningTool" humanized to "Working") sorts first among Sessions
        let sessions: Vec<&PaletteItem> =
            items.iter().filter(|i| i.category == "Session").collect();
        assert!(!sessions.is_empty());
        assert_eq!(sessions[0].title, "Solo 75");
        assert_eq!(sessions[0].badge.as_deref(), Some("Working"));
        assert!(
            !sessions
                .iter()
                .any(|s| s.badge.as_deref() == Some("runningtool"))
        );
    }
}
