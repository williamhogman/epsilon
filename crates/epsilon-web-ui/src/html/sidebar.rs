//! Calm minimalist left navigation sidebar: User Agent, Attention Inbox,
//! Projects & Swarms, Solo Sessions, quiet Devices strip, and minimal footer
//! with on-demand Diagnostics status pill and Light/Dark toggle (`[D72]`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use epsilon_proto::{
    CrossNodeBudgetSummary, MemberState, NodeHealthState, ProjectRecord, UserAgentPlacement,
};

use crate::html::{
    escape_html, format_compact_tokens, format_transport_chip, member_dot_class,
    member_state_label, session_dot_class, short_path,
};
use crate::icons;
use crate::state::{SwarmKey, WebSwarmSummary, WebUiState};
use crate::transport::{ConnectionStatus, ThemeMode, WebView};

/// Minimal geometric mobile-device icon matching `icons.rs` stroke language.
const MOBILE_ICON: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="1.8" width="7" height="12.4" rx="1.6"/><line x1="7.2" y1="11.6" x2="8.8" y2="11.6"/></svg>"#;

pub(crate) fn render_sidebar(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<aside class="eps-sidebar" aria-label="Workspace navigation">"#);

    // Top bar: calm brand lockup + Command Palette trigger + collapse
    out.push_str(r#"<div class="eps-sidebar-top">"#);
    let _ = write!(
        out,
        r#"<div class="eps-brand-lockup">{}<span class="eps-brand">epsilon</span></div>"#,
        icons::BRAND_MARK
    );
    out.push_str(r#"<div class="eps-sidebar-top-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-kbd-trigger" data-action="open-modal" data-modal="command_palette" title="Command Palette (⌘K)" aria-label="Open Command Palette">{}<kbd>⌘K</kbd></button>"#,
        icons::SEARCH
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn" data-action="toggle-sidebar" title="Collapse sidebar (⌘B)" aria-label="Collapse sidebar">{}</button>"#,
        icons::SIDEBAR
    );
    out.push_str("</div></div>");

    // Scrollable navigation body
    out.push_str(r#"<div class="eps-sidebar-scroll" data-scroll-key="sidebar">"#);

    // 1. Primary cluster: User Agent card + quiet Attention Inbox shortcut
    out.push_str(r#"<div class="eps-sidebar-primary">"#);
    render_user_agent_card(state, out);
    render_inbox_shortcut(state, out);
    out.push_str("</div>");

    // 2. Projects with human names, subtle presence, clean budgets, and nested swarms (SwarmKey, #83)
    let mut rendered_swarm_keys: BTreeSet<SwarmKey> = BTreeSet::new();
    if !state.projects.is_empty() {
        out.push_str(r#"<section class="eps-sidebar-section eps-projects">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Projects</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-projects" title="Refresh projects" aria-label="Refresh projects">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_swarm" title="New swarm" aria-label="New swarm">{}</button></div></div>"#,
            icons::REFRESH,
            icons::PLUS
        );
        for proj in &state.projects {
            render_project_block(state, proj, &mut rendered_swarm_keys, out);
        }
        out.push_str("</section>");
    }

    // 3. Standalone Swarms (or empty Swarm-first entry point when no projects exist)
    let standalone_swarms: Vec<_> = state
        .swarms
        .iter()
        .filter(|sw| !rendered_swarm_keys.contains(&sw.key()))
        .collect();
    if !standalone_swarms.is_empty() || state.projects.is_empty() {
        out.push_str(r#"<section class="eps-sidebar-section eps-swarms-nav">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Swarms</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarms" aria-label="Refresh swarms">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_swarm" title="New swarm" aria-label="New swarm">{}</button></div></div>"#,
            icons::REFRESH,
            icons::PLUS
        );
        if standalone_swarms.is_empty() {
            out.push_str(r#"<div class="eps-sidebar-empty">No active swarms yet.</div>"#);
        } else {
            for sw in standalone_swarms {
                render_sidebar_swarm_group(state, sw, out);
            }
        }
        out.push_str("</section>");
    }

    // 4. Solo Sessions (secondary section with subtle Promote action)
    render_solo_sessions_section(state, out);

    // 5. Quiet Devices strip (human node labels only, zero protocol jargon)
    render_devices_strip(state, out);

    out.push_str("</div>");

    // 6. Quiet Sidebar Footer: Status Pill (On-Demand Diagnostics) + Mobile Pair + Light/Dark Toggle
    render_sidebar_footer(state, out);

    out.push_str("</aside>");
}

fn render_user_agent_card(state: &WebUiState, out: &mut String) {
    let (active_cls, presence_cls, subtitle) = if let Some(ua) = &state.user_agent {
        let is_active = state.active_session_id.as_ref() == Some(&ua.session_id);
        let placement_raw = match &ua.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        let placement = sanitize_human_label(placement_raw, "Personal device");
        (
            if is_active { " is-active" } else { "" },
            "is-online",
            format!("User Agent · {placement}"),
        )
    } else {
        (
            "",
            "is-offline",
            "User Agent · Personal assistant".to_owned(),
        )
    };
    let _ = write!(
        out,
        r#"<div class="eps-ua-wrap"><button type="button" class="eps-ua-card{active_cls}" data-action="open-user-agent"><span class="eps-ua-icon">{}</span><span class="eps-nav-item-text"><span class="eps-nav-title">Chief of Staff</span><span class="eps-nav-sub">{}</span></span><span class="eps-presence-dot {presence_cls}" aria-hidden="true"></span></button></div>"#,
        icons::SPARKLE,
        escape_html(&subtitle),
    );
}

fn render_inbox_shortcut(state: &WebUiState, out: &mut String) {
    let pending = state.inbox_pending_count;
    let is_active = state.active_view == WebView::Inbox;
    let active_cls = if is_active { " is-active" } else { "" };
    let pending_cls = if pending > 0 { " has-pending" } else { "" };
    let badge_cls = if pending > 0 {
        "eps-inbox-badge is-amber eps-tabular"
    } else {
        "eps-inbox-badge eps-tabular"
    };
    let _ = write!(
        out,
        r#"<div class="eps-inbox-shortcut-wrap"><button type="button" class="eps-inbox-shortcut{active_cls}{pending_cls}" data-action="open-inbox"><span class="eps-inbox-ico">{}</span><span class="eps-nav-title">Attention Inbox</span><span class="{badge_cls}">{pending}</span></button></div>"#,
        icons::INBOX
    );
}

fn render_project_block(
    state: &WebUiState,
    proj: &ProjectRecord,
    rendered_swarm_keys: &mut BTreeSet<SwarmKey>,
    out: &mut String,
) {
    // Collect swarms belonging to this project first so we can derive a calm presence dot.
    let mut project_swarms = Vec::new();
    for sw in &state.swarms {
        let sw_key = sw.key();
        let matches_proj = sw.project.as_ref() == Some(&proj.slug)
            || state
                .swarm_rosters
                .get(&sw_key)
                .and_then(|r| r.project.as_ref())
                == Some(&proj.slug);
        if matches_proj {
            project_swarms.push(sw);
        }
    }

    let presence_cls = project_presence_class(state, &project_swarms);
    out.push_str(r#"<div class="eps-project-card">"#);
    out.push_str(r#"<div class="eps-project-head">"#);
    let _ = write!(
        out,
        r#"<span class="eps-project-name">{}<span class="eps-project-title">{}</span></span>"#,
        icons::FOLDER,
        escape_html(&proj.title)
    );
    if let Some(dot_tone) = presence_cls {
        let _ = write!(
            out,
            r#"<span class="eps-presence-dot {dot_tone}" aria-hidden="true"></span>"#
        );
    }
    out.push_str("</div>");

    let cross_budget = state.cross_node_budget(&proj.slug);
    if let Some(budget) = &proj.token_budget {
        render_token_budget_bar(budget, cross_budget, out);
    } else if let Some(cb) = cross_budget {
        render_cross_node_budget_summary(cb, out);
    }

    if !project_swarms.is_empty() {
        out.push_str(r#"<div class="eps-project-swarms">"#);
        for sw in project_swarms {
            rendered_swarm_keys.insert(sw.key());
            render_sidebar_swarm_group(state, sw, out);
        }
        out.push_str("</div>");
    }

    out.push_str("</div>");
}

fn render_token_budget_bar(
    budget: &epsilon_proto::TokenBudget,
    cross_budget: Option<&CrossNodeBudgetSummary>,
    out: &mut String,
) {
    let local_spent = cross_budget
        .map(|cb| cb.local_spent_total)
        .unwrap_or(budget.spent_total_tokens);
    let local_cap = cross_budget
        .and_then(|cb| cb.local_cap_total)
        .or(budget.max_total_tokens);
    let show_mesh_pill = cross_budget
        .is_some_and(|cb| cb.aggregate_spent_total > cb.local_spent_total || cb.per_node.len() > 1);

    if let Some(max) = local_cap {
        let pct = local_spent
            .saturating_mul(100)
            .checked_div(max)
            .map_or(100, |v| v.min(100));
        let tone = if budget.exceeded().is_some() || pct >= 100 {
            " is-over"
        } else if pct >= 80 {
            " is-warn"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<div class="eps-budget{tone}"><div class="eps-budget-meta"><span>Usage</span><span class="eps-tabular">{} / {} ({pct}%)</span></div><progress class="eps-budget-progress" value="{pct}" max="100"></progress>"#,
            format_compact_tokens(local_spent),
            format_compact_tokens(max)
        );
        if show_mesh_pill && let Some(cb) = cross_budget {
            let _ = write!(
                out,
                r#"<div class="eps-budget-mesh"><span class="eps-budget-mesh-tag eps-tabular" title="Combined usage across {} devices">mesh total: {}</span></div>"#,
                cb.per_node.len().max(1),
                format_compact_tokens(cb.aggregate_spent_total)
            );
        }
        out.push_str("</div>");
    } else if local_spent > 0 || show_mesh_pill {
        out.push_str(
            r#"<div class="eps-budget"><div class="eps-budget-meta"><span>Usage</span><span class="eps-tabular">"#,
        );
        out.push_str(&format_compact_tokens(local_spent));
        out.push_str("</span></div>");
        if show_mesh_pill && let Some(cb) = cross_budget {
            let _ = write!(
                out,
                r#"<div class="eps-budget-mesh"><span class="eps-budget-mesh-tag eps-tabular">mesh total: {}</span></div>"#,
                format_compact_tokens(cb.aggregate_spent_total)
            );
        }
        out.push_str("</div>");
    }
}

fn render_cross_node_budget_summary(cb: &CrossNodeBudgetSummary, out: &mut String) {
    if let Some(max) = cb.local_cap_total {
        let pct = cb
            .local_spent_total
            .saturating_mul(100)
            .checked_div(max)
            .map_or(100, |v| v.min(100));
        let tone = if pct >= 100 {
            " is-over"
        } else if pct >= 80 {
            " is-warn"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<div class="eps-budget{tone}"><div class="eps-budget-meta"><span>Usage</span><span class="eps-tabular">{} / {} ({pct}%)</span></div><progress class="eps-budget-progress" value="{pct}" max="100"></progress>"#,
            format_compact_tokens(cb.local_spent_total),
            format_compact_tokens(max)
        );
        if cb.aggregate_spent_total > cb.local_spent_total || cb.per_node.len() > 1 {
            let _ = write!(
                out,
                r#"<div class="eps-budget-mesh"><span class="eps-budget-mesh-tag eps-tabular">mesh total: {}</span></div>"#,
                format_compact_tokens(cb.aggregate_spent_total)
            );
        }
        out.push_str("</div>");
    } else if cb.aggregate_spent_total > 0 || cb.local_spent_total > 0 {
        let _ = write!(
            out,
            r#"<div class="eps-budget"><div class="eps-budget-meta"><span>Usage</span><span class="eps-tabular">mesh total: {}</span></div></div>"#,
            format_compact_tokens(cb.aggregate_spent_total)
        );
    }
}

fn render_sidebar_swarm_group(state: &WebUiState, sw: &WebSwarmSummary, out: &mut String) {
    let sw_key = sw.key();
    let sid = escape_html(sw.swarm_id.as_str());
    let host_peer_attr = sw
        .host_peer
        .as_ref()
        .filter(|p| state.is_remote_peer(p))
        .map(|p| format!(r#" data-host-peer="{}""#, escape_html(p.as_str())))
        .unwrap_or_default();
    let collapsed = state.collapsed_swarms.contains(&sw_key);
    let is_active = state.active_swarm_key().as_ref() == Some(&sw_key);
    let active_cls = if is_active { " is-active" } else { "" };
    let unread = state.swarm_unread_mentions_for_key(&sw_key);
    let display_title = if sw.title.is_empty() {
        sw.swarm_id.as_str()
    } else {
        sw.title.as_str()
    };
    let swarm_dot = swarm_presence_class(state, &sw_key);

    out.push_str(r#"<div class="eps-swarm-group">"#);
    let _ = write!(
        out,
        r#"<div class="eps-swarm-group-head{active_cls}"><button type="button" class="eps-icon-btn eps-icon-btn-xs eps-swarm-chevron" data-action="toggle-swarm-group" data-swarm-id="{sid}"{host_peer_attr} aria-label="Toggle swarm">{}</button><button type="button" class="eps-swarm-group-btn" data-action="open-swarm" data-swarm-id="{sid}"{host_peer_attr}><span class="eps-presence-dot {swarm_dot}" aria-hidden="true"></span><span class="eps-nav-title">{}</span></button>"#,
        if collapsed {
            icons::CHEVRON_RIGHT
        } else {
            icons::CHEVRON_DOWN
        },
        escape_html(display_title)
    );
    if let Some(peer) = sw.host_peer.as_ref().filter(|p| state.is_remote_peer(p)) {
        let label = sanitize_human_label(&state.peer_label(peer), "remote");
        let esc_label = escape_html(&label);
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Hosted on {esc_label}">{esc_label}</span>"#
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-count-subtle eps-tabular">{}</span>"#,
        sw.member_count
    );
    if unread > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-unread-badge eps-tabular" title="Unread mentions">@{unread}</span>"#
        );
    }
    out.push_str("</div>");

    if !collapsed && let Some(roster) = state.swarm_rosters.get(&sw_key) {
        let rows = state.build_swarm_tree_rows_for(roster);
        if !rows.is_empty() {
            let (active_rows, retired_rows) = state.partition_swarm_tree_rows(&rows);
            let show_retired = state.show_retired_workers.contains(&sw_key);
            let visible_rows: Vec<&_> = if show_retired {
                rows.iter().collect()
            } else {
                active_rows
            };
            if !visible_rows.is_empty() {
                out.push_str(r#"<ul class="eps-agent-tree">"#);
                for row in visible_rows {
                    let mname = escape_html(&row.name);
                    let is_live = state.active_session_id.as_ref() == Some(&row.session_id);
                    let row_active = if is_live { " is-active" } else { "" };
                    let retired_cls =
                        if matches!(row.state, MemberState::Stopped | MemberState::Killed) {
                            " is-retired"
                        } else {
                            ""
                        };
                    let dot_cls = member_dot_class(row.state);
                    let m_unread = state.worker_unread_mentions_for_key(&sw_key, &row.name);
                    let clamped_depth = row.depth.min(4);
                    let _ = write!(
                        out,
                        r#"<li><button type="button" class="eps-agent-node{row_active}{retired_cls}" data-depth="{clamped_depth}" data-action="jump-worker" data-swarm-id="{sid}"{host_peer_attr} data-member="{mname}" title="{mname} ({})"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-agent-name">{mname}</span>"#,
                        member_state_label(row.state)
                    );
                    if let Some(peer) = &row.host_peer
                        && state.is_remote_peer(peer)
                    {
                        let label = sanitize_human_label(&state.peer_label(peer), "remote");
                        let esc_label = escape_html(&label);
                        let _ = write!(
                            out,
                            r#"<span class="eps-node-pill" title="Running on {esc_label}">{esc_label}</span>"#
                        );
                    }
                    if m_unread > 0 {
                        let _ = write!(
                            out,
                            r#"<span class="eps-unread-badge eps-tabular">@{m_unread}</span>"#
                        );
                    }
                    out.push_str("</button></li>");
                }
                out.push_str("</ul>");
            }
            if !retired_rows.is_empty() {
                let retired_count = retired_rows.len();
                let verb = if show_retired { "Hide" } else { "Show" };
                let _ = write!(
                    out,
                    r#"<div class="eps-retired-toggle-wrap"><button type="button" class="eps-retired-toggle eps-tabular" data-action="toggle-retired-workers" data-swarm-id="{sid}"{host_peer_attr}>{verb} {retired_count} retired</button></div>"#
                );
            }
        }
    }
    out.push_str("</div>");
}

fn render_solo_sessions_section(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-sidebar-section eps-sessions">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Solo Sessions</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-sessions" title="Refresh sessions" aria-label="Refresh sessions">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_session" title="New session" aria-label="New session">{}</button></div></div>"#,
        icons::REFRESH,
        icons::PLUS
    );
    let solo_sessions: Vec<_> = state
        .sessions
        .iter()
        .filter(|s| {
            s.swarm_id.is_none()
                && state
                    .user_agent
                    .as_ref()
                    .is_none_or(|ua| ua.session_id != s.session_id)
        })
        .collect();
    if solo_sessions.is_empty() && state.sessions.is_empty() {
        out.push_str(r#"<div class="eps-sidebar-empty">No solo sessions yet.</div>"#);
    } else {
        let display_list: Vec<_> = if solo_sessions.is_empty() {
            state.sessions.iter().collect()
        } else {
            solo_sessions
        };
        out.push_str(r#"<ul class="eps-nav-list eps-session-list">"#);
        for s in display_list {
            let sid = escape_html(s.session_id.as_str());
            let active = if state.active_session_id.as_ref() == Some(&s.session_id) {
                " is-active"
            } else {
                ""
            };
            let title = s.title.as_deref().unwrap_or(s.session_id.as_str());
            let dot_cls = session_dot_class(s.state);
            let is_promotable_solo = s.swarm_id.is_none()
                && state
                    .user_agent
                    .as_ref()
                    .is_none_or(|ua| ua.session_id != s.session_id);
            out.push_str(r#"<li class="eps-session-li">"#);
            let _ = write!(
                out,
                r#"<button type="button" class="eps-nav-item eps-session-row{active}" data-action="open-session" data-session-id="{sid}"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-item-text"><span class="eps-nav-title">{}</span><span class="eps-nav-sub">{}</span></span></button>"#,
                escape_html(title),
                escape_html(&short_path(&s.workspace_path, s.session_id.as_str()))
            );
            if is_promotable_solo {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-promote-btn" data-action="open-promote-modal" data-session-id="{sid}" title="Promote solo session to a Swarm">{} Promote</button>"#,
                    icons::PROMOTE
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_devices_strip(state: &WebUiState, out: &mut String) {
    if state.mesh_nodes.is_empty() {
        return;
    }
    out.push_str(r#"<section class="eps-sidebar-section eps-devices-section">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Devices</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-gateway" data-refresh-remote="true" title="Refresh devices" aria-label="Refresh devices">{}</button></div></div>"#,
        icons::REFRESH
    );
    out.push_str(r#"<div class="eps-devices-strip">"#);
    for node in &state.mesh_nodes {
        let health = state.effective_node_health(node);
        let dot_tone = match health {
            NodeHealthState::Online => "is-online",
            NodeHealthState::Degraded | NodeHealthState::VersionSkew => "is-warn",
            NodeHealthState::Revoked | NodeHealthState::AuthDenied => "is-revoked",
            NodeHealthState::Offline => "is-offline",
        };
        let label = sanitize_human_label(&node.label, "device");
        let status_word = if node.is_local {
            "This device"
        } else {
            health.as_str()
        };
        let transport_chip = format_transport_chip(node.transport_path, node.rtt_ms, node.is_local);
        let mut title_parts = vec![format!("{label} · {status_word}")];
        if let Some(chip) = &transport_chip {
            title_parts.push(chip.clone());
        }
        if let Some(ver) = node
            .daemon_version
            .as_deref()
            .filter(|v| !v.trim().is_empty())
        {
            title_parts.push(format!("v{ver}"));
        }
        if let Some(err) = node.last_error.as_deref().filter(|e| !e.trim().is_empty()) {
            title_parts.push(err.to_owned());
        }
        let title_attr = escape_html(&title_parts.join(" · "));
        let badge_html = match health {
            NodeHealthState::Revoked
            | NodeHealthState::VersionSkew
            | NodeHealthState::AuthDenied => {
                format!(
                    r#"<span class="eps-device-meta">{}</span>"#,
                    escape_html(health.as_str())
                )
            }
            _ => transport_chip
                .as_deref()
                .map(|c| {
                    format!(
                        r#"<span class="eps-device-meta eps-tabular">{}</span>"#,
                        escape_html(c)
                    )
                })
                .unwrap_or_default(),
        };
        let _ = write!(
            out,
            r#"<span class="eps-device-pill" title="{title_attr}"><span class="eps-presence-dot {dot_tone}" aria-hidden="true"></span><span class="eps-device-label">{}</span>{badge_html}</span>"#,
            escape_html(&label)
        );
    }
    out.push_str("</div></section>");
}

fn render_sidebar_footer(state: &WebUiState, out: &mut String) {
    let (status_tone, status_label) = match &state.connection {
        ConnectionStatus::Connected => ("is-online", "Connected"),
        ConnectionStatus::Connecting => ("is-warn", "Connecting"),
        ConnectionStatus::Reconnecting { .. } => ("is-warn", "Reconnecting"),
        ConnectionStatus::Disconnected { .. } => ("is-offline", "Offline"),
    };
    let online_nodes = state.mesh_nodes.iter().filter(|n| n.online).count();
    let diag_active = if state.diagnostics_open {
        " is-active"
    } else {
        ""
    };
    let (theme_icon, theme_label) = match state.theme {
        ThemeMode::Dark => (icons::SUN, "Switch to Light Mode"),
        ThemeMode::Light => (icons::MOON, "Switch to Dark Mode"),
    };
    let paired_cls = if state.rendezvous_pairing.is_some() {
        " is-paired"
    } else {
        ""
    };
    let pair_title = if state.rendezvous_pairing.is_some() {
        "Manage mobile pairing"
    } else {
        "Pair mobile device"
    };

    out.push_str(r#"<footer class="eps-sidebar-footer">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-status-pill {status_tone}{diag_active}" data-action="toggle-diagnostics" title="Open Diagnostics (/diagnostics)" aria-label="Open Diagnostics"><span class="eps-status-dot" aria-hidden="true"></span><span class="eps-status-label">{status_label}</span>"#
    );
    if online_nodes > 1 {
        let _ = write!(
            out,
            r#"<span class="eps-status-meta eps-tabular">· {online_nodes} nodes</span>"#
        );
    }
    out.push_str("</button>");

    out.push_str(r#"<div class="eps-sidebar-footer-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-footer-icon-btn{paired_cls}" data-action="open-modal" data-modal="pair_mobile" title="{pair_title}" aria-label="{pair_title}">{MOBILE_ICON}</button>"#
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-footer-icon-btn" data-action="toggle-theme" title="{theme_label}" aria-label="{theme_label}">{theme_icon}</button>"#
    );
    out.push_str("</div></footer>");
}

fn swarm_presence_class(state: &WebUiState, sw_key: &SwarmKey) -> &'static str {
    let Some(roster) = state.swarm_rosters.get(sw_key) else {
        return "is-offline";
    };
    let mut has_waiting = false;
    for member in roster.members.values() {
        match member.state {
            MemberState::Working => return "is-online",
            MemberState::Waiting => has_waiting = true,
            MemberState::Stopped | MemberState::Killed => {}
        }
    }
    if has_waiting { "is-warn" } else { "is-offline" }
}

fn project_presence_class(state: &WebUiState, swarms: &[&WebSwarmSummary]) -> Option<&'static str> {
    if swarms.is_empty() {
        return None;
    }
    let mut has_waiting = false;
    for sw in swarms {
        match swarm_presence_class(state, &sw.key()) {
            "is-online" => return Some("is-online"),
            "is-warn" => has_waiting = true,
            _ => {}
        }
    }
    if has_waiting {
        Some("is-warn")
    } else {
        Some("is-offline")
    }
}

/// Ensure sidebar labels stay human-readable and never leak raw 64-char hex PeerIds
/// or Unix socket paths into the default navigation surface (`[D72]`).
fn sanitize_human_label(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fallback.to_owned();
    }
    if trimmed.starts_with('/') || trimmed.ends_with(".sock") {
        return fallback.to_owned();
    }
    trimmed.to_owned()
}
