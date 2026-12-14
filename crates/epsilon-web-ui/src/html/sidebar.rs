//! Left navigation sidebar: Projects, Swarms, User Agent, Sessions, and quiet status footer (`[D72]`).

use std::fmt::Write as _;

use epsilon_proto::{CrossNodeBudgetSummary, ProjectRecord, UserAgentPlacement};

use crate::html::{
    escape_html, format_compact_tokens, member_dot_class, member_state_label, session_dot_class,
    short_path, trust_tier_class, trust_tier_label,
};
use crate::icons;
use crate::state::WebUiState;
use crate::transport::InspectorTab;

pub(crate) fn render_sidebar(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<aside class="eps-sidebar" aria-label="Workspace navigation">"#);

    // Top bar: brand + Cmd+K trigger + collapse
    out.push_str(r#"<div class="eps-sidebar-top">"#);
    let _ = write!(
        out,
        r#"<div class="eps-brand-lockup">{}<span class="eps-brand">epsilon</span></div>"#,
        icons::BRAND_MARK
    );
    out.push_str(r#"<div class="eps-sidebar-top-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-kbd-trigger" data-action="open-modal" data-modal="command_palette" title="Command Palette (⌘K)">{}<kbd>⌘K</kbd></button>"#,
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

    // 1. Pinned User Agent card + Attention Inbox shortcut pill
    render_user_agent_card(state, out);
    render_inbox_shortcut(state, out);

    // 1b. Mesh Nodes strip (compact pills with trust-tier & online status + refresh)
    render_mesh_nodes_strip(state, out);

    // 2. Projects with token budgets and nested swarms
    let mut rendered_swarm_ids = std::collections::BTreeSet::new();
    if !state.projects.is_empty() {
        out.push_str(r#"<section class="eps-sidebar-section eps-projects">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Projects</span><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-projects" title="Refresh projects">{}</button></div>"#,
            icons::REFRESH
        );
        for proj in &state.projects {
            render_project_block(state, proj, &mut rendered_swarm_ids, out);
        }
        out.push_str("</section>");
    }

    // 3. Standalone Swarms & hierarchical agent trees
    let standalone_swarms: Vec<_> = state
        .swarms
        .iter()
        .filter(|sw| !rendered_swarm_ids.contains(&sw.swarm_id))
        .collect();
    if !standalone_swarms.is_empty() {
        out.push_str(r#"<section class="eps-sidebar-section eps-swarms-nav">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Swarms</span><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarms">{}</button></div>"#,
            icons::REFRESH
        );
        for sw in standalone_swarms {
            render_sidebar_swarm_group(state, &sw.swarm_id, &sw.title, sw.member_count, out);
        }
        out.push_str("</section>");
    }

    // 4. Solo Sessions
    out.push_str(r#"<section class="eps-sidebar-section eps-sessions">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Sessions</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-sessions" title="Refresh sessions">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_session" title="New session">{}</button></div></div>"#,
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
                r#"<button type="button" class="eps-nav-item eps-session-row{active}" data-action="open-session" data-session-id="{sid}"><span class="eps-dot {dot_cls}"></span><span class="eps-nav-item-text"><span class="eps-nav-title">{}</span><span class="eps-nav-sub">{}</span></span></button>"#,
                escape_html(title),
                escape_html(&short_path(&s.workspace_path, s.session_id.as_str()))
            );
            if is_promotable_solo {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-promote-btn" data-action="open-promote-modal" data-session-id="{sid}" title="Promote solo session to a Swarm">{} Promote</button>"#,
                    icons::PROMOTE
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");

    out.push_str("</div>");

    // Sidebar footer quick actions
    out.push_str(r#"<div class="eps-sidebar-footer">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="open-modal" data-modal="new_session">{} New Session</button>"#,
        icons::PLUS
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="open-modal" data-modal="new_swarm">{} New Swarm</button>"#,
        icons::SWARM
    );
    out.push_str("</div></aside>");
}

fn render_user_agent_card(state: &WebUiState, out: &mut String) {
    let (active_cls, dot_cls, subtitle, badge) = if let Some(ua) = &state.user_agent {
        let is_active = state.active_session_id.as_ref() == Some(&ua.session_id);
        let server = match &ua.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        (
            if is_active { " is-active" } else { "" },
            "dot-ok",
            format!("{server} · epoch {}", ua.epoch),
            "pinned".to_owned(),
        )
    } else {
        (
            "",
            "dot-muted",
            "Not initialized yet".to_owned(),
            "Init".to_owned(),
        )
    };
    let _ = write!(
        out,
        r#"<div class="eps-ua-wrap"><button type="button" class="eps-ua-card{active_cls}" data-action="open-user-agent"><span class="eps-ua-icon">{}</span><span class="eps-nav-item-text"><span class="eps-nav-title">User Agent</span><span class="eps-nav-sub">{}</span></span><span class="eps-dot {dot_cls}"></span><span class="eps-chip eps-chip-subtle">{}</span></button></div>"#,
        icons::SPARKLE,
        escape_html(&subtitle),
        escape_html(&badge)
    );
}

fn render_inbox_shortcut(state: &WebUiState, out: &mut String) {
    let pending = state.inbox_pending_count;
    let is_active = state.inspector_open && state.inspector_tab == InspectorTab::Inbox;
    let active_cls = if is_active { " is-active" } else { "" };
    let pending_cls = if pending > 0 { " has-pending" } else { "" };
    let badge_cls = if pending > 0 {
        "eps-inbox-badge is-amber eps-tabular"
    } else {
        "eps-inbox-badge eps-tabular"
    };
    let _ = write!(
        out,
        r#"<div class="eps-inbox-shortcut-wrap"><button type="button" class="eps-inbox-shortcut{active_cls}{pending_cls}" data-action="switch-inspector-tab" data-tab="inbox"><span class="eps-inbox-ico">{}</span><span class="eps-nav-title">Attention Inbox</span><span class="{badge_cls}">{pending}</span></button></div>"#,
        icons::INBOX
    );
}

fn render_mesh_nodes_strip(state: &WebUiState, out: &mut String) {
    if state.mesh_nodes.is_empty() {
        return;
    }
    out.push_str(r#"<section class="eps-sidebar-section eps-nodes-section">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Mesh Nodes</span><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-gateway" data-refresh-remote="true" title="Refresh remote mesh nodes">{}</button></div>"#,
        icons::REFRESH
    );
    out.push_str(r#"<div class="eps-nodes-strip">"#);
    for node in &state.mesh_nodes {
        let dot_cls = if node.online { "dot-ok" } else { "dot-muted" };
        let tier_cls = trust_tier_class(node.trust_tier);
        let tier_lbl = trust_tier_label(node.trust_tier);
        let local_tag = if node.is_local { " (local)" } else { "" };
        let title_attr = escape_html(&format!("{}{} · {}", node.label, local_tag, tier_lbl));
        let _ = write!(
            out,
            r#"<span class="eps-node-chip {tier_cls}" title="{title_attr}"><span class="eps-dot {dot_cls}"></span>{}<span class="eps-node-label">{}</span></span>"#,
            icons::NODE,
            escape_html(&node.label)
        );
    }
    out.push_str("</div></section>");
}

fn render_project_block(
    state: &WebUiState,
    proj: &ProjectRecord,
    rendered_swarm_ids: &mut std::collections::BTreeSet<epsilon_proto::SwarmId>,
    out: &mut String,
) {
    out.push_str(r#"<div class="eps-project-card">"#);
    let _ = write!(
        out,
        r#"<div class="eps-project-head"><span class="eps-project-name">{}<span>{}</span></span><span class="eps-chip eps-chip-mono">{}</span></div>"#,
        icons::FOLDER,
        escape_html(&proj.title),
        escape_html(proj.slug.as_str())
    );

    let cross_budget = state.cross_node_budget(&proj.slug);
    if let Some(budget) = &proj.token_budget {
        render_token_budget_bar(budget, cross_budget, out);
    } else if let Some(cb) = cross_budget {
        render_cross_node_budget_summary(cb, out);
    }

    // Nested swarms belonging to this project
    for sw in &state.swarms {
        let matches_proj = sw.project.as_ref() == Some(&proj.slug)
            || state
                .swarm_rosters
                .get(&sw.swarm_id)
                .and_then(|r| r.project.as_ref())
                == Some(&proj.slug);
        if matches_proj {
            rendered_swarm_ids.insert(sw.swarm_id.clone());
            render_sidebar_swarm_group(state, &sw.swarm_id, &sw.title, sw.member_count, out);
        }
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
            r#"<div class="eps-budget{tone}"><div class="eps-budget-meta"><span>Budget</span><span class="eps-tabular">{} / {} ({pct}%)</span></div><progress class="eps-budget-progress" value="{pct}" max="100"></progress>"#,
            format_compact_tokens(local_spent),
            format_compact_tokens(max)
        );
        if show_mesh_pill && let Some(cb) = cross_budget {
            let _ = write!(
                out,
                r#"<div class="eps-budget-mesh"><span class="eps-chip eps-chip-subtle eps-tabular" title="Best-effort cross-node spend across {} node(s)">mesh total: {}</span></div>"#,
                cb.per_node.len().max(1),
                format_compact_tokens(cb.aggregate_spent_total)
            );
        }
        out.push_str("</div>");
    } else if local_spent > 0 || show_mesh_pill {
        out.push_str(r#"<div class="eps-budget"><div class="eps-budget-meta"><span>Tokens spent</span><span class="eps-tabular">"#);
        out.push_str(&format_compact_tokens(local_spent));
        out.push_str("</span></div>");
        if show_mesh_pill && let Some(cb) = cross_budget {
            let _ = write!(
                out,
                r#"<div class="eps-budget-mesh"><span class="eps-chip eps-chip-subtle eps-tabular">mesh total: {}</span></div>"#,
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
            r#"<div class="eps-budget{tone}"><div class="eps-budget-meta"><span>Budget</span><span class="eps-tabular">{} / {} ({pct}%)</span></div><progress class="eps-budget-progress" value="{pct}" max="100"></progress>"#,
            format_compact_tokens(cb.local_spent_total),
            format_compact_tokens(max)
        );
        if cb.aggregate_spent_total > cb.local_spent_total || cb.per_node.len() > 1 {
            let _ = write!(
                out,
                r#"<div class="eps-budget-mesh"><span class="eps-chip eps-chip-subtle eps-tabular">mesh total: {}</span></div>"#,
                format_compact_tokens(cb.aggregate_spent_total)
            );
        }
        out.push_str("</div>");
    } else if cb.aggregate_spent_total > 0 || cb.local_spent_total > 0 {
        let _ = write!(
            out,
            r#"<div class="eps-budget"><div class="eps-budget-meta"><span>Mesh spend</span><span class="eps-tabular">mesh total: {}</span></div></div>"#,
            format_compact_tokens(cb.aggregate_spent_total)
        );
    }
}

fn render_sidebar_swarm_group(
    state: &WebUiState,
    swarm_id: &epsilon_proto::SwarmId,
    title: &str,
    member_count: usize,
    out: &mut String,
) {
    let sid = escape_html(swarm_id.as_str());
    let collapsed = state.collapsed_swarms.contains(swarm_id);
    let is_active = state.active_swarm_id.as_ref() == Some(swarm_id);
    let active_cls = if is_active { " is-active" } else { "" };
    let unread = state.swarm_unread_mentions(swarm_id);
    let display_title = if title.is_empty() {
        swarm_id.as_str()
    } else {
        title
    };

    out.push_str(r#"<div class="eps-swarm-group">"#);
    let _ = write!(
        out,
        r#"<div class="eps-swarm-group-head{active_cls}"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="toggle-swarm-group" data-swarm-id="{sid}" aria-label="Toggle swarm">{}</button><button type="button" class="eps-swarm-group-btn" data-action="open-swarm" data-swarm-id="{sid}">{}<span class="eps-nav-title">{}</span></button>"#,
        if collapsed {
            icons::CHEVRON_RIGHT
        } else {
            icons::CHEVRON_DOWN
        },
        icons::SWARM,
        escape_html(display_title)
    );
    if let Some(peer) = state.swarm_host_peers.get(swarm_id)
        && state.is_remote_peer(peer)
    {
        let label = state.peer_label(peer);
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Hosted on remote node {}">{}</span>"#,
            escape_html(&label),
            escape_html(&label)
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-chip eps-chip-subtle eps-tabular">{member_count}</span>"#
    );
    if unread > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-unread-badge eps-tabular" title="Unread @mentions">@{unread}</span>"#
        );
    }
    out.push_str("</div>");

    if !collapsed && let Some(roster) = state.swarm_rosters.get(swarm_id) {
        let rows = state.build_swarm_tree_rows_for(roster);
        if !rows.is_empty() {
            out.push_str(r#"<ul class="eps-agent-tree">"#);
            for row in &rows {
                let mname = escape_html(&row.name);
                let is_live = state.active_session_id.as_ref() == Some(&row.session_id);
                let row_active = if is_live { " is-active" } else { "" };
                let dot_cls = member_dot_class(row.state);
                let m_unread = state.worker_unread_mentions(swarm_id, &row.name);
                let clamped_depth = row.depth.min(4);
                let _ = write!(
                    out,
                    r#"<li><button type="button" class="eps-agent-node{row_active}" data-depth="{clamped_depth}" data-action="jump-worker" data-swarm-id="{sid}" data-member="{mname}" title="Jump to {} ({})"><span class="eps-dot {dot_cls}"></span><span class="eps-agent-name">{mname}</span>"#,
                    mname,
                    member_state_label(row.state)
                );
                if let Some(peer) = &row.host_peer
                    && state.is_remote_peer(peer)
                {
                    let label = state.peer_label(peer);
                    let _ = write!(
                        out,
                        r#"<span class="eps-node-pill" title="Remote proxy worker on {}">{}</span>"#,
                        escape_html(&label),
                        escape_html(&label)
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
    }
    out.push_str("</div>");
}

// -----------------------------------------------------------------------------
// Center Workspace (Header + Transcript + Composer)
// -----------------------------------------------------------------------------
