//! Pure XSS-safe HTML escaping and Codex Desktop-caliber 3-pane declarative view
//! renderer (`[D55]`, `[D65]`).
//!
//! Every dynamic value interpolated into text or double-quoted attributes passes
//! through [`escape_html`] (or [`crate::markdown::render_markdown`], which
//! strictly escapes all untrusted text and allows zero raw HTML passthrough).

use std::fmt::Write as _;

use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, CrossNodeBudgetSummary, MemberState, NodeTrustTier,
    ProjectRecord, PromptMode, SessionState, TaskState, TokenUsage, UserAgentPlacement,
};

use crate::commands::{build_palette_items, filter_slash_commands};
use crate::icons;
use crate::markdown::{push_escaped, render_markdown};
use crate::rendezvous_crypto::render_pairing_qr_svg;
use crate::state::{
    ALL_THINKING_LEVELS, BashBlockView, ImageMarkerView, WebTranscriptItem, WebUiState,
    model_badges, thinking_level_label, truncate_single_line,
};
use crate::transport::{ActiveModal, ConnectionStatus, InspectorTab, ThemeMode, WebView};

pub use crate::markdown::escape_html;

/// Render the full 3-pane Codex Desktop-caliber WebUI application into an HTML string.
pub fn render_app_html(state: &WebUiState) -> String {
    let mut html = String::with_capacity(8192);
    let theme_class = match state.theme {
        ThemeMode::Dark => "theme-dark",
        ThemeMode::Light => "theme-light",
    };
    let show_inspector =
        state.inspector_open || matches!(state.active_view, WebView::Tree | WebView::Swarm);
    let effective_inspector_tab = match state.active_view {
        WebView::Tree if !state.inspector_open => InspectorTab::Tree,
        WebView::Swarm if !state.inspector_open => InspectorTab::Board,
        _ => state.inspector_tab,
    };

    let sidebar_cls = if state.sidebar_open {
        " has-sidebar"
    } else {
        " is-sidebar-collapsed"
    };
    let inspector_cls = if show_inspector {
        " has-inspector"
    } else {
        " is-inspector-collapsed"
    };

    let inspector_open_attr = if show_inspector { "1" } else { "0" };
    let _ = write!(
        html,
        r#"<div class="eps-shell {theme_class}{sidebar_cls}{inspector_cls}" data-inspector-open="{inspector_open_attr}">"#
    );

    if state.sidebar_open {
        render_sidebar(state, &mut html);
    }

    render_workspace(state, show_inspector, &mut html);

    if show_inspector {
        render_inspector(state, effective_inspector_tab, &mut html);
    }

    match state.active_modal {
        ActiveModal::None => {}
        ActiveModal::CommandPalette => render_command_palette(state, &mut html),
        ActiveModal::NewSession => render_new_session_modal(state, &mut html),
        ActiveModal::NewSwarm => render_new_swarm_modal(state, &mut html),
        ActiveModal::PromoteSession => render_promote_session_modal(state, &mut html),
        ActiveModal::PairMobile => render_pair_mobile_modal(state, &mut html),
    }

    html.push_str("</div>");
    html
}

// -----------------------------------------------------------------------------
// Left Sidebar
// -----------------------------------------------------------------------------

fn render_sidebar(state: &WebUiState, out: &mut String) {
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

fn render_workspace(state: &WebUiState, show_inspector: bool, out: &mut String) {
    out.push_str(r#"<div class="eps-workspace">"#);
    render_header(state, show_inspector, out);
    render_banners(state, out);

    // Scrollable single-column conversation stream
    out.push_str(r#"<div class="eps-scroll-area" data-scroll-key="transcript">"#);
    out.push_str(r#"<main class="eps-stream">"#);
    render_transcript_stream(state, out);
    out.push_str("</main></div>");

    // Floating Jump to latest button (toggled by app.js when scrolled up)
    let _ = write!(
        out,
        r#"<button type="button" class="eps-jump-latest" data-action="jump-latest" hidden>Jump to latest {}</button>"#,
        icons::ARROW_DOWN
    );

    render_composer_dock(state, out);
    out.push_str("</div>");
}

fn render_header(state: &WebUiState, show_inspector: bool, out: &mut String) {
    out.push_str(r#"<header class="eps-header">"#);

    // Left: sidebar toggle + breadcrumb + workspace/branch pill
    out.push_str(r#"<div class="eps-header-left">"#);
    if !state.sidebar_open {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn" data-action="toggle-sidebar" title="Open sidebar (⌘B)" aria-label="Open sidebar">{}</button>"#,
            icons::SIDEBAR
        );
    }

    out.push_str(r#"<div class="eps-breadcrumb">"#);
    if let Some(meta) = &state.session_meta {
        if let Some(sw) = &meta.swarm_id {
            let _ = write!(
                out,
                r#"<span class="eps-crumb-muted">{}</span><span class="eps-crumb-sep">/</span>"#,
                escape_html(sw.as_str())
            );
        }
        let title = meta
            .agent_name
            .as_deref()
            .or(meta.title.as_deref())
            .unwrap_or(meta.session_id.as_str());
        let _ = write!(
            out,
            r#"<span class="eps-crumb-title">{}</span>"#,
            escape_html(title)
        );
        let _ = write!(
            out,
            r#"<span class="eps-pill eps-pill-mono eps-session-id">{}</span>"#,
            escape_html(meta.session_id.as_str())
        );
        if !meta.workspace_path.is_empty() {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-subtle" title="{}">{}</span>"#,
                escape_html(&meta.workspace_path),
                escape_html(&short_path(&meta.workspace_path, ""))
            );
        }
        // Active swarm member git branch if known
        if let Some(branch) = active_member_branch(state) {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-branch">{}<span>{}</span></span>"#,
                icons::BRANCH,
                escape_html(branch)
            );
        }
    } else if let Some(sid) = &state.active_session_id {
        let _ = write!(
            out,
            r#"<span class="eps-crumb-title">{}</span>"#,
            escape_html(sid.as_str())
        );
    } else {
        out.push_str(r#"<span class="eps-crumb-title">epsilon</span>"#);
    }
    out.push_str("</div></div>");

    // Right: Model dropdown, Thinking dropdown, Tool toggle pills, /compact, Theme, Inspector, Connection
    out.push_str(r#"<div class="eps-header-controls">"#);

    // Model selector
    out.push_str(
        r#"<label class="eps-select-wrap" title="Model"><select class="eps-select" data-action="set-model" aria-label="Model">"#,
    );
    for m in state.model_selector_options() {
        let selected = if m == state.model_config.model {
            " selected"
        } else {
            ""
        };
        let em = escape_html(&m);
        let _ = write!(out, r#"<option value="{em}"{selected}>{em}</option>"#);
    }
    out.push_str("</select></label>");

    // Thinking level selector
    out.push_str(
        r#"<label class="eps-select-wrap" title="Thinking level"><select class="eps-select eps-select-thinking" data-action="set-thinking" aria-label="Thinking level">"#,
    );
    for level in ALL_THINKING_LEVELS {
        let lbl = thinking_level_label(level);
        let selected = if level == state.model_config.thinking_level {
            " selected"
        } else {
            ""
        };
        let _ = write!(out, r#"<option value="{lbl}"{selected}>({lbl})</option>"#);
    }
    out.push_str("</select></label>");

    // Tool & persistent-mode toggle pills
    out.push_str(r#"<div class="eps-tool-pills" role="group" aria-label="Model tools">"#);
    for (key, label, on) in [
        ("search", "Search", state.model_config.google_search),
        ("url", "URL", state.model_config.url_context),
        ("code", "Code", state.model_config.code_execution),
        (
            "persistent",
            "Persistent",
            state.model_config.persistent_mode,
        ),
    ] {
        let cls = if on { " is-on" } else { "" };
        let pressed = if on { "true" } else { "false" };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-tool-pill{cls}" data-action="toggle-tool" data-tool="{key}" aria-pressed="{pressed}">{label}</button>"#
        );
    }
    out.push_str("</div>");

    // /compact button
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn" data-action="compact-session" title="Compact session (/compact)" aria-label="Compact session">{}</button>"#,
        icons::COMPACT
    );

    // Theme toggle
    let (theme_ico, theme_title) = match state.theme {
        ThemeMode::Dark => (icons::SUN, "Switch to Light theme"),
        ThemeMode::Light => (icons::MOON, "Switch to Dark theme"),
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-theme-btn" data-action="toggle-theme" title="{theme_title}" aria-label="{theme_title}">{theme_ico}</button>"#
    );

    // Inspector toggle
    let insp_cls = if show_inspector { " is-active" } else { "" };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn{insp_cls}" data-action="toggle-inspector" title="Toggle inspector (⌘.)" aria-label="Toggle inspector">{}</button>"#,
        icons::INSPECTOR
    );

    // Pair Mobile / Zero-Knowledge Rendezvous button & status badge ([D49], [D52])
    let pair_cls = if state.rendezvous_pairing.is_some() {
        " is-active"
    } else {
        ""
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-tool-pill eps-pair-btn{pair_cls}" data-action="open-modal" data-modal="pair_mobile" title="Pair Mobile / Zero-Knowledge Rendezvous">Pair Mobile</button>"#
    );
    if let Some(pair) = &state.rendezvous_pairing {
        let _ = write!(
            out,
            r#"<span class="eps-zk-badge" title="Zero-Knowledge Rendezvous paired to {} (swarm {})"><span class="eps-dot"></span>Zero-Knowledge Rendezvous</span>"#,
            escape_html(&pair.rendezvous_url),
            escape_html(pair.swarm_id.as_str())
        );
    }

    // Calm live connection indicator
    let (conn_cls, conn_label) = connection_pill(&state.connection);
    let _ = write!(
        out,
        r#"<span class="eps-conn {conn_cls}" title="Daemon connection: {}"><span class="eps-dot"></span><span class="eps-conn-text">{}</span></span>"#,
        escape_html(&conn_label),
        escape_html(&conn_label)
    );

    out.push_str("</div></header>");
}

fn render_banners(state: &WebUiState, out: &mut String) {
    match &state.connection {
        ConnectionStatus::Reconnecting { attempt } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-warn" role="status">Reconnecting to daemon (attempt {attempt})... replay will resume seamlessly without duplicates.</div>"#
            );
        }
        ConnectionStatus::Disconnected { reason } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-error" role="alert">Disconnected: {}</div>"#,
                escape_html(reason)
            );
        }
        ConnectionStatus::Connecting | ConnectionStatus::Connected => {}
    }

    if let Some(remote) = &state.remote_session_view {
        let _ = write!(
            out,
            r#"<div class="eps-banner eps-banner-remote" role="status"><span class="eps-remote-banner-text">{} Viewing remote session on <strong>{}</strong></span><span class="eps-chip eps-chip-subtle">read-only</span></div>"#,
            icons::NODE,
            escape_html(&remote.node_label)
        );
    }

    if let Some(msg) = &state.status_banner {
        let _ = write!(
            out,
            r#"<div class="eps-banner eps-banner-info" role="status"><span>{}</span><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="dismiss-banner" aria-label="Dismiss">{}</button></div>"#,
            escape_html(msg),
            icons::CLOSE
        );
    }
}

fn render_transcript_stream(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-transcript" aria-label="Conversation transcript">"#);
    if state.transcript.is_empty() {
        render_empty_transcript(state, out);
    } else {
        for (idx, item) in state.transcript.iter().enumerate() {
            render_transcript_item(idx, item, out);
        }
    }
    out.push_str("</section>");
}

fn render_empty_transcript(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<div class="eps-empty-hero">"#);
    let _ = write!(
        out,
        r#"<div class="eps-empty-mark">{}</div>"#,
        icons::BRAND_MARK
    );
    if state.active_session_id.is_some() {
        out.push_str("<h2>Ready for your prompt</h2>");
        out.push_str(
            r#"<p>Ask epsilon to inspect code, run shell commands, or coordinate a swarm. Type <code>/</code> for commands or press <kbd>⌘K</kbd> to jump anywhere.</p>"#,
        );
    } else {
        out.push_str("<h2>Welcome to epsilon</h2>");
        out.push_str(
            r#"<p>Select a session or swarm worker from the sidebar, open your persistent User Agent, or start a new workspace session.</p>"#,
        );
        out.push_str(r#"<div class="eps-empty-actions">"#);
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-primary" data-action="open-modal" data-modal="new_session">{} New Session</button>"#,
            icons::PLUS
        );
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn" data-action="open-user-agent">{} User Agent</button>"#,
            icons::SPARKLE
        );
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn" data-action="open-modal" data-modal="command_palette">{} Command Palette</button>"#,
            icons::SEARCH
        );
        out.push_str("</div>");
    }
    out.push_str("</div>");
}

fn render_transcript_item(idx: usize, item: &WebTranscriptItem, out: &mut String) {
    match item {
        WebTranscriptItem::UserMessage { text, mode, .. } => {
            let mode_badge = match mode {
                PromptMode::Normal => "",
                PromptMode::Steer => r#"<span class="eps-chip eps-chip-accent">Steer</span>"#,
                PromptMode::FollowUp => {
                    r#"<span class="eps-chip eps-chip-subtle">Follow-up</span>"#
                }
            };
            let _ = write!(
                out,
                r#"<article class="eps-item eps-user"><div class="eps-item-head"><span class="eps-item-role">You</span>{mode_badge}</div><div class="eps-item-body eps-user-body">{}</div></article>"#,
                escape_html(text)
            );
        }
        WebTranscriptItem::AssistantTurn(turn) => {
            let streaming_cls = if turn.streaming { " is-streaming" } else { "" };
            let _ = write!(
                out,
                r#"<article class="eps-item eps-assistant{streaming_cls}">"#
            );

            // Collapsible Reasoning (Thought) Disclosure
            if let Some(thought) = &turn.thought {
                let open_cls = if thought.collapsed { "" } else { " is-open" };
                let pulse = if turn.streaming {
                    r#"<span class="eps-dot dot-pulse"></span>"#
                } else {
                    ""
                };
                let label = if turn.streaming {
                    "Thinking..."
                } else {
                    "Thought"
                };
                let chev = if thought.collapsed {
                    icons::CHEVRON_RIGHT
                } else {
                    icons::CHEVRON_DOWN
                };
                let _ = write!(
                    out,
                    r#"<div class="eps-thought{open_cls}"><button type="button" class="eps-thought-toggle" data-action="toggle-thought" data-turn-index="{idx}">{chev}{pulse}<span>{label}</span><span class="eps-thought-meta eps-tabular">{} chars</span></button>"#,
                    thought.text.chars().count()
                );
                if !thought.collapsed {
                    let _ = write!(
                        out,
                        r#"<div class="eps-thought-body">{}</div>"#,
                        escape_html(&thought.text)
                    );
                }
                out.push_str("</div>");
            }

            if !turn.text.is_empty() {
                out.push_str(r#"<div class="eps-prose">"#);
                out.push_str(&render_markdown(&turn.text));
                out.push_str("</div>");
            } else if turn.streaming && turn.thought.is_none() {
                out.push_str(
                    r#"<div class="eps-streaming-placeholder"><span class="eps-dot dot-pulse"></span><span>Generating response...</span></div>"#,
                );
            }

            if let Some(usage) = &turn.usage {
                let _ = write!(
                    out,
                    r#"<div class="eps-turn-usage eps-tabular">{}</div>"#,
                    format_usage(usage)
                );
            }
            out.push_str("</article>");
        }
        WebTranscriptItem::BashBlock(block) => {
            render_bash_block(block, out);
        }
        WebTranscriptItem::ImageAttachment(marker) => {
            render_image_card(marker, out);
        }
        WebTranscriptItem::SystemNotice { source, body, .. } => {
            let _ = write!(
                out,
                r#"<article class="eps-item eps-notice"><div class="eps-item-head"><span class="eps-chip eps-chip-subtle">notice</span><span class="eps-item-role">{}</span></div><div class="eps-item-body">{}</div></article>"#,
                escape_html(source),
                escape_html(body)
            );
        }
        WebTranscriptItem::Compaction {
            summary,
            replaces_through_id,
            ..
        } => {
            let _ = write!(
                out,
                r#"<div class="eps-divider eps-compaction"><span class="eps-divider-line"></span><span class="eps-divider-label">Compacted through {}</span><span class="eps-divider-line"></span></div><div class="eps-divider-note">{}</div>"#,
                escape_html(replaces_through_id.as_str()),
                escape_html(summary)
            );
        }
        WebTranscriptItem::BranchSummary { summary, .. } => {
            let _ = write!(
                out,
                r#"<div class="eps-divider eps-branch-summary"><span class="eps-divider-line"></span><span class="eps-divider-label">Branch summary</span><span class="eps-divider-line"></span></div><div class="eps-divider-note">{}</div>"#,
                escape_html(summary)
            );
        }
        WebTranscriptItem::ModelChange { model, .. } => {
            let badges = model_badges(model);
            let _ = write!(
                out,
                r#"<div class="eps-divider eps-model-change"><span class="eps-divider-line"></span><span class="eps-divider-label">Model: {} ({})"#,
                escape_html(&model.model),
                thinking_level_label(model.thinking_level)
            );
            for badge in badges {
                let _ = write!(out, " {}", escape_html(badge));
            }
            out.push_str(r#"</span><span class="eps-divider-line"></span></div>"#);
        }
        WebTranscriptItem::TurnError { message } => {
            let _ = write!(
                out,
                r#"<article class="eps-item eps-turn-error" role="alert"><span class="eps-chip eps-chip-err">Error</span><span class="eps-error-msg">{}</span></article>"#,
                escape_html(message)
            );
        }
        WebTranscriptItem::Cancelled { reason, .. } => {
            let detail = reason.as_deref().unwrap_or("turn cancelled");
            let _ = write!(
                out,
                r#"<div class="eps-divider eps-cancelled"><span class="eps-divider-line"></span><span class="eps-divider-label">Cancelled: {}</span><span class="eps-divider-line"></span></div>"#,
                escape_html(detail)
            );
        }
    }
}

fn render_bash_block(block: &BashBlockView, out: &mut String) {
    let status_cls = if block.running {
        " is-running"
    } else if block.is_failed() {
        " is-error"
    } else {
        " is-ok"
    };
    let collapsed_cls = if block.collapsed { " is-collapsed" } else { "" };
    let status_pill_cls = if block.running {
        "eps-chip-accent"
    } else if block.is_failed() {
        "eps-chip-err"
    } else if block.skipped {
        "eps-chip-warn"
    } else {
        "eps-chip-ok"
    };
    let status_label = if block.running {
        "running".to_owned()
    } else if block.skipped {
        "skipped".to_owned()
    } else if let Some(code) = block.exit_code {
        format!("exit {code}")
    } else if block.is_error {
        "error".to_owned()
    } else {
        "done".to_owned()
    };

    let chev = if block.collapsed {
        icons::CHEVRON_RIGHT
    } else {
        icons::CHEVRON_DOWN
    };

    let _ = write!(
        out,
        r#"<article class="eps-item eps-bash{status_cls}{collapsed_cls}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-bash-header"><button type="button" class="eps-bash-toggle" data-action="toggle-bash" data-call-id="{}">{chev}{}<code class="eps-bash-cmd">$ {}</code></button><div class="eps-bash-meta">"#,
        escape_html(&block.call_id),
        icons::TERMINAL,
        escape_html(&block.command)
    );
    if let Some(cwd) = &block.cwd {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-subtle eps-tabular" title="{}">{}</span>"#,
            escape_html(cwd),
            escape_html(&short_path(cwd, cwd))
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-chip {status_pill_cls} eps-tabular">{}</span><span class="eps-muted eps-tabular">{} lines</span><button type="button" class="eps-copy-btn" data-action="copy-text" data-copy-target="bash">Copy</button></div></div>"#,
        escape_html(&status_label),
        block.line_count()
    );

    if !block.collapsed {
        let output = block.combined_output();
        if !output.is_empty() {
            let _ = write!(
                out,
                r#"<pre class="eps-bash-out">{}</pre>"#,
                escape_html(&output)
            );
        } else if block.running {
            out.push_str(
                r#"<div class="eps-bash-empty"><span class="eps-dot dot-pulse"></span><span>Running command...</span></div>"#,
            );
        }
        if let Some(spill) = &block.spilled_log_path {
            let _ = write!(
                out,
                r#"<div class="eps-bash-spill">Output truncated · full log: <code>{}</code></div>"#,
                escape_html(spill)
            );
        }
    }
    out.push_str("</article>");
}

fn render_image_card(marker: &ImageMarkerView, out: &mut String) {
    let label = marker.path.as_deref().unwrap_or("image");
    if let Some(uri) = &marker.inline_data_uri
        && !marker.is_error
        && !marker.skipped
    {
        let _ = write!(
            out,
            r#"<figure class="eps-item eps-image-card"><img class="eps-image-preview" src="{uri}" alt="{}" loading="lazy" /><figcaption class="eps-image-caption">{}<span class="eps-image-path">{}</span><span class="eps-chip eps-chip-subtle eps-tabular">{}</span></figcaption></figure>"#,
            escape_html(label),
            icons::IMAGE,
            escape_html(label),
            escape_html(&marker.mime_type)
        );
        return;
    }

    // Safe metadata fallback (SVG rejected, invalid/oversized base64, error, or skipped)
    let _ = write!(
        out,
        r#"<article class="eps-item eps-image-fallback"><div class="eps-image-caption">{}<span class="eps-chip eps-chip-subtle">view_image</span><span class="eps-image-path">{}</span>"#,
        icons::IMAGE,
        escape_html(label)
    );
    if marker.is_error {
        let err_msg = marker.error_message.as_deref().unwrap_or("failed");
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-err">{}</span>"#,
            escape_html(err_msg)
        );
    } else if marker.skipped {
        out.push_str(r#"<span class="eps-chip eps-chip-warn">skipped</span>"#);
    } else if !marker.mime_type.is_empty() {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-subtle eps-tabular">{} · {} B</span>"#,
            escape_html(&marker.mime_type),
            marker.byte_len
        );
    }
    out.push_str("</div></article>");
}

// -----------------------------------------------------------------------------
// First-Class Composer + Slash Autocomplete + Queued Chips
// -----------------------------------------------------------------------------

fn render_composer_dock(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<div class="eps-composer-dock"><div class="eps-composer-wrap">"#);

    // Queued Steer / Follow-up chips while streaming
    if !state.queued_prompts.is_empty() {
        out.push_str(r#"<div class="eps-queued-bar" aria-label="Queued prompts">"#);
        for chip in &state.queued_prompts {
            let (lbl, cls) = match chip.mode {
                PromptMode::Steer => ("Steer", "eps-chip-accent"),
                PromptMode::FollowUp | PromptMode::Normal => ("Follow-up", "eps-chip-subtle"),
            };
            let _ = write!(
                out,
                r#"<span class="eps-queued-chip"><span class="eps-chip {cls}">{lbl}</span><span class="eps-queued-text">{}</span></span>"#,
                escape_html(&truncate_single_line(&chip.text, 64))
            );
        }
        out.push_str("</div>");
    }

    // Slash-command autocomplete menu
    let slash_matches = filter_slash_commands(&state.composer_text);
    if !slash_matches.is_empty() {
        let sel = state
            .slash_selected_index
            .min(slash_matches.len().saturating_sub(1));
        out.push_str(r#"<div class="eps-slash-menu" role="listbox" aria-label="Slash commands">"#);
        for (idx, spec) in slash_matches.iter().enumerate() {
            let active = if idx == sel { " is-selected" } else { "" };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-slash-item{active}" role="option" data-action="slash-select" data-index="{idx}"><span class="eps-slash-cmd">{}</span><span class="eps-slash-desc">{}</span></button>"#,
                escape_html(spec.usage),
                escape_html(spec.description)
            );
        }
        out.push_str("</div>");
    }

    let is_busy = state.is_session_busy();
    let is_remote_readonly = state.remote_session_view.is_some();
    let placeholder = if let Some(remote) = &state.remote_session_view {
        format!(
            "Read-only remote transcript on {} (type / for commands or switch to a local session)",
            remote.node_label
        )
    } else if is_busy {
        "Queue a Follow-up, or press ⌘⏎ to Steer mid-turn...".to_owned()
    } else {
        "Message epsilon... (type / for commands, ⌘K to switch)".to_owned()
    };

    let form_cls = if is_remote_readonly {
        "eps-composer is-readonly"
    } else {
        "eps-composer"
    };
    let _ = write!(
        out,
        r#"<form class="{form_cls}" data-action="submit-prompt"><textarea name="prompt" class="eps-composer-input" rows="2" placeholder="{}">{}</textarea>"#,
        escape_html(&placeholder),
        escape_html(&state.composer_text)
    );

    out.push_str(r#"<div class="eps-composer-bar">"#);

    // Inline footer pills (model, thinking, active capability badges, token usage)
    out.push_str(r#"<div class="eps-composer-pills">"#);
    let _ = write!(
        out,
        r#"<span class="eps-chip eps-chip-subtle eps-tabular">{} ({})</span>"#,
        escape_html(&state.model_config.model),
        thinking_level_label(state.model_config.thinking_level)
    );
    for badge in model_badges(&state.model_config) {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-accent">{}</span>"#,
            escape_html(badge)
        );
    }
    if state.total_usage.total_tokens > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-usage-summary eps-tabular" title="{}">{} tok</span>"#,
            format_usage(&state.total_usage),
            format_compact_tokens(state.total_usage.total_tokens)
        );
    }
    out.push_str("</div>");

    // Composer action buttons
    out.push_str(r#"<div class="eps-composer-actions">"#);
    if is_busy {
        let steer_active = if state.composer_mode == PromptMode::Steer {
            " is-active"
        } else {
            ""
        };
        let fu_active = if state.composer_mode != PromptMode::Steer {
            " is-active"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<div class="eps-mode-seg"><button type="button" class="eps-seg-btn{steer_active}" data-action="submit-prompt-mode" data-mode="steer" title="Interrupt after current tool (⌘⏎)">Steer</button><button type="button" class="eps-seg-btn{fu_active}" data-action="submit-prompt-mode" data-mode="follow_up" title="Queue after turn finishes">Follow-up</button></div>"#
        );
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-danger eps-btn-sm" data-action="cancel-turn" title="Cancel active turn">{} Stop</button>"#,
            icons::STOP
        );
    }
    let _ = write!(
        out,
        r#"<button type="submit" class="eps-btn eps-btn-primary eps-send-btn" title="Send (Enter)" aria-label="Send">{}</button>"#,
        icons::SEND
    );
    out.push_str("</div></div></form>");

    out.push_str(
        r#"<div class="eps-composer-hints"><span><kbd>Enter</kbd> send</span><span><kbd>⇧⏎</kbd> newline</span><span><kbd>⌘⏎</kbd> steer</span><span><kbd>/</kbd> commands</span><span><kbd>⌘K</kbd> palette</span></div>"#,
    );
    out.push_str("</div></div>");
}

// -----------------------------------------------------------------------------
// Right Inspector Drawer (Board / Tree / Tasks)
// -----------------------------------------------------------------------------

fn render_inspector(state: &WebUiState, active_tab: InspectorTab, out: &mut String) {
    out.push_str(r#"<aside class="eps-inspector" aria-label="Inspector drawer">"#);

    let board_count = state.board_messages.len();
    let tree_count = state.tree_entries.len();
    let running_tasks = state
        .tasks
        .iter()
        .filter(|t| matches!(t.state, TaskState::Running))
        .count();
    let total_tasks = state.tasks.len();

    out.push_str(r#"<div class="eps-inspector-top"><div class="eps-seg-tabs" role="tablist">"#);
    let pending_inbox = state.inbox_pending_count;
    for (tab, key, label, badge, tone_cls) in [
        (InspectorTab::Board, "board", "Board", board_count, ""),
        (InspectorTab::Tree, "tree", "Tree", tree_count, ""),
        (
            InspectorTab::Tasks,
            "tasks",
            "Tasks",
            if running_tasks > 0 {
                running_tasks
            } else {
                total_tasks
            },
            if running_tasks > 0 { " is-accent" } else { "" },
        ),
        (
            InspectorTab::Inbox,
            "inbox",
            "Inbox",
            pending_inbox,
            if pending_inbox > 0 { " is-amber" } else { "" },
        ),
    ] {
        let active = if active_tab == tab { " is-active" } else { "" };
        let _ = write!(
            out,
            r#"<button type="button" role="tab" class="eps-seg-tab{active}" data-action="switch-inspector-tab" data-tab="{key}"><span>{label}</span><span class="eps-tab-count{tone_cls} eps-tabular">{badge}</span></button>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="toggle-inspector" title="Close inspector (⌘.)" aria-label="Close inspector">{}</button></div>"#,
        icons::CLOSE
    );

    out.push_str(r#"<div class="eps-inspector-scroll" data-scroll-key="inspector">"#);
    match active_tab {
        InspectorTab::Board => render_board_inspector(state, out),
        InspectorTab::Tree => render_tree_inspector(state, out),
        InspectorTab::Tasks => render_tasks_inspector(state, out),
        InspectorTab::Inbox => render_inbox_inspector(state, out),
    }
    out.push_str("</div></aside>");
}

fn render_board_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-swarm">"#);
    out.push_str(r#"<div class="eps-panel-header"><h3>Swarm Board</h3>"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarm & board">{}</button></div>"#,
        icons::REFRESH
    );

    if state.swarms.len() > 1 {
        out.push_str(r#"<div class="eps-swarm-picker">"#);
        for sw in &state.swarms {
            let sid = escape_html(sw.swarm_id.as_str());
            let active = if state.active_swarm_id.as_ref() == Some(&sw.swarm_id) {
                " is-active"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-chip-btn{active}" data-action="open-swarm" data-swarm-id="{sid}">{sid} ({})</button>"#,
                sw.member_count
            );
        }
        out.push_str("</div>");
    }

    if let Some(roster) = &state.swarm_roster {
        let _ = write!(
            out,
            r#"<div class="eps-swarm-meta"><strong>{}</strong> <span class="eps-muted">({})</span>"#,
            escape_html(&roster.title),
            escape_html(roster.swarm_id.as_str())
        );
        if let Some(project) = &roster.project {
            let _ = write!(
                out,
                r#" <span class="eps-chip eps-chip-accent eps-project-badge">[proj:{}]</span>"#,
                escape_html(project.as_str())
            );
        }
        out.push_str("</div>");

        // Compact hierarchical roster inside Board tab for rapid inspection & Jump
        let rows = state.build_swarm_tree_rows();
        if !rows.is_empty() {
            out.push_str(r#"<ul class="eps-worker-tree">"#);
            for row in &rows {
                let name = escape_html(&row.name);
                let sel = if row.is_selected { " is-selected" } else { "" };
                let dot_cls = member_dot_class(row.state);
                let _ = write!(
                    out,
                    r#"<li class="eps-worker-row{sel}" data-depth="{}" data-member="{name}"><span class="eps-tree-prefix">{}</span><span class="eps-dot {dot_cls}"></span><button type="button" class="eps-worker-name" data-action="select-swarm-member" data-member="{name}">{name}</button><span class="eps-chip eps-chip-subtle eps-member-{}">{}</span>"#,
                    row.depth,
                    escape_html(&row.prefix),
                    member_state_label(row.state),
                    member_state_label(row.state)
                );
                if let Some(peer) = &row.host_peer
                    && state.is_remote_peer(peer)
                {
                    let label = state.peer_label(peer);
                    let _ = write!(
                        out,
                        r#"<span class="eps-node-pill" title="Remote node {}">{}</span>"#,
                        escape_html(&label),
                        escape_html(&label)
                    );
                }
                let roster_sid = escape_html(roster.swarm_id.as_str());
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="jump-worker" data-swarm-id="{roster_sid}" data-member="{name}">Jump</button></li>"#
                );
            }
            out.push_str("</ul>");
        }
    }

    if state.board_messages.is_empty() {
        out.push_str(r#"<div class="eps-empty">No board messages yet.</div>"#);
    } else {
        out.push_str(r#"<ol class="eps-board-list">"#);
        for msg in &state.board_messages {
            let is_urgent = is_urgent_board_body(&msg.body);
            let urgent_cls = if is_urgent { " is-urgent" } else { "" };
            let _ = write!(out, r#"<li class="eps-board-msg{urgent_cls}">"#);
            let _ = write!(
                out,
                r#"<div class="eps-board-head"><span class="eps-muted eps-tabular">#{}</span> <strong>{}</strong>"#,
                msg.seq,
                escape_html(&msg.from)
            );
            if is_urgent {
                out.push_str(r#" <span class="eps-chip eps-chip-err">urgent</span>"#);
            }
            for target in &msg.mentions {
                let _ = write!(
                    out,
                    r#" <span class="eps-chip eps-chip-accent eps-mention">@{}</span>"#,
                    escape_html(target)
                );
            }
            out.push_str(r#"</div><div class="eps-board-body">"#);
            render_board_body_with_mentions(&msg.body, out);
            out.push_str("</div></li>");
        }
        out.push_str("</ol>");
    }

    out.push_str(r#"<form class="eps-board-composer" data-action="post-board">"#);
    out.push_str(r#"<div class="eps-board-composer-row">"#);
    let _ = write!(
        out,
        r#"<input type="text" name="from" class="eps-input eps-input-sm" value="{}" placeholder="from" aria-label="Board sender" />"#,
        escape_html(&state.board_author)
    );
    out.push_str(
        r#"<label class="eps-check-inline"><input type="checkbox" name="urgent" /><span>Urgent</span></label></div>"#,
    );
    out.push_str(
        r#"<div class="eps-board-composer-row"><input type="text" name="body" class="eps-input" placeholder="Post to board (@worker to mention)..." aria-label="Board message" /><button type="submit" class="eps-btn eps-btn-primary eps-btn-sm">Post</button></div></form>"#,
    );
    out.push_str("</section>");
}

fn render_board_body_with_mentions(body: &str, out: &mut String) {
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut plain_start = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let preceded_by_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if !preceded_by_ident {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'-')
                {
                    end += 1;
                }
                if end > start {
                    push_escaped(out, &body[plain_start..i]);
                    out.push_str(r#"<span class="eps-inline-mention">"#);
                    push_escaped(out, &body[i..end]);
                    out.push_str("</span>");
                    i = end;
                    plain_start = i;
                    continue;
                }
            }
        }
        let ch_len = body[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    if plain_start < bytes.len() {
        push_escaped(out, &body[plain_start..]);
    }
}

fn render_tree_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-tree">"#);
    let _ = write!(
        out,
        r#"<div class="eps-panel-header"><h3>Session Tree (/tree)</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tree" title="Refresh tree">{}</button></div>"#,
        icons::REFRESH
    );
    let rows = state.build_tree_rows();
    if rows.is_empty() {
        out.push_str(r#"<div class="eps-empty">No session tree entries loaded.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-tree-list">"#);
        for row in &rows {
            let active_cls = if row.is_active_branch {
                " is-active-branch"
            } else {
                ""
            };
            let head_cls = if row.is_head { " is-head" } else { "" };
            let sel_cls = if row.is_selected { " is-selected" } else { "" };
            let eid = escape_html(row.entry_id.as_str());
            let _ = write!(
                out,
                r#"<li class="eps-tree-row{active_cls}{head_cls}{sel_cls}" data-entry-id="{eid}">"#
            );
            let _ = write!(
                out,
                r#"<button type="button" class="eps-tree-select" data-action="select-tree-node" data-entry-id="{eid}"><span class="eps-tree-prefix">{}</span><span class="eps-chip eps-chip-subtle">[{}]</span> <span class="eps-tree-label">{}</span>"#,
                escape_html(&row.prefix),
                escape_html(row.kind_badge),
                escape_html(&row.label)
            );
            if row.is_head {
                out.push_str(
                    r#" <span class="eps-chip eps-chip-accent eps-head-badge">HEAD</span>"#,
                );
            }
            out.push_str("</button>");
            if !row.is_head {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="switch-branch" data-entry-id="{eid}">Switch</button>"#
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_tasks_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-tasks">"#);
    let _ = write!(
        out,
        r#"<div class="eps-panel-header"><h3>Background Tasks</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-tasks" title="Refresh tasks">{}</button></div>"#,
        icons::REFRESH
    );
    if state.tasks.is_empty() {
        out.push_str(r#"<div class="eps-empty">No background bash tasks.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-task-list">"#);
        for task in &state.tasks {
            let tid = escape_html(task.id.as_str());
            let (pill_cls, pill_text, is_running) = match &task.state {
                TaskState::Running => ("eps-chip-accent", "running".to_owned(), true),
                TaskState::Exited { exit_code } => (
                    if *exit_code == 0 {
                        "eps-chip-ok"
                    } else {
                        "eps-chip-err"
                    },
                    format!("exit {exit_code}"),
                    false,
                ),
                TaskState::Killed => ("eps-chip-warn", "killed".to_owned(), false),
                TaskState::Failed { .. } => ("eps-chip-err", "failed".to_owned(), false),
            };
            let _ = write!(
                out,
                r#"<li class="eps-task-card"><div class="eps-task-head"><span class="eps-chip {pill_cls} eps-tabular">{}</span><span class="eps-muted eps-tabular">{tid}</span>"#,
                escape_html(&pill_text)
            );
            if is_running {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="kill-task" data-task-id="{tid}">Kill</button>"#
                );
            }
            let _ = write!(
                out,
                r#"</div><code class="eps-task-cmd">$ {}</code>"#,
                escape_html(&truncate_single_line(&task.command, 96))
            );
            if let Some(log) = &task.log_path {
                let _ = write!(
                    out,
                    r#"<div class="eps-task-meta">log: <code>{}</code></div>"#,
                    escape_html(log)
                );
            }
            if let TaskState::Failed { message } = &task.state {
                let _ = write!(
                    out,
                    r#"<div class="eps-task-err">{}</div>"#,
                    escape_html(message)
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_inbox_inspector(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-inbox">"#);
    out.push_str(r#"<div class="eps-panel-header"><h3>Attention Inbox</h3>"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-inbox" title="Refresh approvals">{}</button></div>"#,
        icons::REFRESH
    );

    if state.inbox_approvals.is_empty() {
        out.push_str(
            r#"<div class="eps-empty">No remote dispatch approvals yet. Incoming <code>ask</code>-policy requests from paired mesh nodes appear here.</div>"#,
        );
    } else {
        out.push_str(r#"<ul class="eps-approval-list">"#);
        for rec in &state.inbox_approvals {
            render_approval_card(rec, out);
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_approval_card(rec: &ApprovalRecord, out: &mut String) {
    let aid = escape_html(&rec.approval_id);
    let req_label = escape_html(&rec.requester_label);
    let tier_cls = trust_tier_class(rec.requester_tier);
    let tier_lbl = trust_tier_label(rec.requester_tier);
    let proj = escape_html(rec.project.as_str());
    let sw = escape_html(rec.swarm_id.as_str());
    let op = escape_html(&rec.op_summary);
    let (status_cls, status_lbl) = approval_status_badge(rec.status);
    let pending_cls = if rec.status == ApprovalStatus::Pending {
        " is-pending"
    } else {
        ""
    };

    let _ = write!(
        out,
        r#"<li class="eps-approval-card{pending_cls}" data-approval-id="{aid}"><div class="eps-approval-head"><span class="eps-approval-requester">{}<strong>{req_label}</strong><span class="eps-chip {tier_cls}">{tier_lbl}</span></span><span class="eps-chip {status_cls}">{status_lbl}</span></div>"#,
        icons::NODE
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-targets"><span class="eps-chip eps-chip-mono">proj:{proj}</span><span class="eps-chip eps-chip-subtle">swarm:{sw}</span></div>"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-op"><code>{op}</code></div>"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-approval-meta eps-tabular"><span>id: {aid}</span><span>expires: {} ms</span></div>"#,
        rec.expires_at_ms
    );

    if rec.status == ApprovalStatus::Pending {
        let _ = write!(
            out,
            r#"<div class="eps-approval-actions"><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="false">Approve Once</button><button type="button" class="eps-btn eps-btn-xs" data-action="approve-inbox" data-approval-id="{aid}" data-for-swarm="true">Approve for Swarm</button><button type="button" class="eps-btn eps-btn-danger eps-btn-xs" data-action="deny-inbox" data-approval-id="{aid}">Deny</button></div>"#
        );
    }
    out.push_str("</li>");
}

// -----------------------------------------------------------------------------
// Modals: Command Palette, New Session, New Swarm, Promote Session
// -----------------------------------------------------------------------------

fn render_command_palette(state: &WebUiState, out: &mut String) {
    let items = build_palette_items(state, &state.palette_query);
    let sel = if items.is_empty() {
        0
    } else {
        state.palette_selected_index.min(items.len() - 1)
    };

    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal" role="dialog" aria-modal="true" aria-label="Command Palette">"#,
    );
    out.push_str(r#"<div class="eps-modal eps-palette" data-stop-propagation="true">"#);
    let _ = write!(
        out,
        r#"<div class="eps-palette-search">{}<input type="text" name="palette_query" class="eps-palette-input" value="{}" placeholder="Jump to User Agent, project, swarm, worker, session, or action..." autocomplete="off" /><kbd>ESC</kbd></div>"#,
        icons::SEARCH,
        escape_html(&state.palette_query)
    );
    if items.is_empty() {
        out.push_str(r#"<div class="eps-palette-empty">No matching items.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-palette-list" role="listbox">"#);
        for (idx, item) in items.iter().enumerate() {
            let active = if idx == sel { " is-selected" } else { "" };
            let _ = write!(
                out,
                r#"<li><button type="button" class="eps-palette-item{active}" role="option" data-action="palette-select" data-index="{idx}"><span class="eps-chip eps-chip-subtle">{}</span><span class="eps-palette-text"><span class="eps-palette-title">{}</span><span class="eps-palette-sub">{}</span></span>"#,
                escape_html(item.category),
                escape_html(&item.title),
                escape_html(&item.subtitle)
            );
            if let Some(badge) = &item.badge {
                let _ = write!(
                    out,
                    r#"<span class="eps-chip eps-chip-mono">{}</span>"#,
                    escape_html(badge)
                );
            }
            out.push_str("</button></li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</div></div>");
}

fn render_new_session_modal(state: &WebUiState, out: &mut String) {
    let default_ws = state
        .session_meta
        .as_ref()
        .map(|m| m.workspace_path.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| state.projects.first().map(|p| p.repo_path.as_str()))
        .unwrap_or(".");

    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal" role="dialog" aria-modal="true" aria-label="New Session">"#,
    );
    out.push_str(r#"<div class="eps-modal" data-stop-propagation="true">"#);
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><h3>New Session</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<form class="eps-modal-form" data-action="create-session">"#);
    let _ = write!(
        out,
        r#"<label class="eps-field"><span>Workspace path</span><input type="text" name="workspace_path" class="eps-input" value="{}" placeholder="/path/to/repo" required /></label>"#,
        escape_html(default_ws)
    );
    out.push_str(
        r#"<label class="eps-field"><span>Title <em class="eps-muted">(optional)</em></span><input type="text" name="title" class="eps-input" placeholder="e.g. Refactor auth middleware" /></label>"#,
    );
    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Create Session</button></div></form></div></div>"#,
    );
}

fn render_new_swarm_modal(state: &WebUiState, out: &mut String) {
    let default_repo = state
        .projects
        .first()
        .map(|p| p.repo_path.as_str())
        .or_else(|| {
            state
                .session_meta
                .as_ref()
                .map(|m| m.workspace_path.as_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(".");

    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal" role="dialog" aria-modal="true" aria-label="New Swarm">"#,
    );
    out.push_str(r#"<div class="eps-modal" data-stop-propagation="true">"#);
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><h3>New Swarm</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<form class="eps-modal-form" data-action="create-swarm">"#);
    out.push_str(
        r#"<label class="eps-field"><span>Title</span><input type="text" name="title" class="eps-input" placeholder="e.g. Feature Delivery Swarm" required /></label>"#,
    );
    let _ = write!(
        out,
        r#"<label class="eps-field"><span>Base repository path</span><input type="text" name="base_repo_path" class="eps-input" value="{}" placeholder="/path/to/git/repo" required /></label>"#,
        escape_html(default_repo)
    );
    out.push_str(
        r#"<label class="eps-field"><span>Swarm ID <em class="eps-muted">(optional slug)</em></span><input type="text" name="swarm_id" class="eps-input" placeholder="e.g. delivery-01" /></label>"#,
    );
    if !state.projects.is_empty() {
        out.push_str(
            r#"<label class="eps-field"><span>Project <em class="eps-muted">(optional)</em></span><select name="project" class="eps-input"><option value="">None (standalone)</option>"#,
        );
        for proj in &state.projects {
            let slug = escape_html(proj.slug.as_str());
            let _ = write!(
                out,
                r#"<option value="{slug}">{} ({slug})</option>"#,
                escape_html(&proj.title)
            );
        }
        out.push_str("</select></label>");
    } else {
        out.push_str(
            r#"<label class="eps-field"><span>Project slug <em class="eps-muted">(optional)</em></span><input type="text" name="project" class="eps-input" placeholder="e.g. epsilon" /></label>"#,
        );
    }
    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Create Swarm</button></div></form></div></div>"#,
    );
}

fn render_promote_session_modal(state: &WebUiState, out: &mut String) {
    let default_sid = state
        .promote_target_session
        .as_ref()
        .or(state.active_session_id.as_ref())
        .map(|s| s.as_str())
        .unwrap_or("");
    let default_swarm_id = if default_sid.is_empty() {
        String::new()
    } else {
        format!("swarm-{}", default_sid.trim_start_matches("sess-"))
    };

    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal" role="dialog" aria-modal="true" aria-label="Promote Session to Swarm">"#,
    );
    out.push_str(r#"<div class="eps-modal" data-stop-propagation="true">"#);
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><h3>Promote Solo Session to Swarm</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<form class="eps-modal-form" data-action="promote-session">"#);
    let _ = write!(
        out,
        r#"<label class="eps-field"><span>Solo session ID</span><input type="text" name="session_id" class="eps-input" value="{}" placeholder="sess-..." required /></label>"#,
        escape_html(default_sid)
    );
    let _ = write!(
        out,
        r#"<label class="eps-field"><span>New Swarm ID</span><input type="text" name="swarm_id" class="eps-input" value="{}" placeholder="e.g. feature-swarm" required /></label>"#,
        escape_html(&default_swarm_id)
    );
    out.push_str(
        r#"<label class="eps-field"><span>Swarm title <em class="eps-muted">(optional)</em></span><input type="text" name="title" class="eps-input" placeholder="e.g. Promoted Refactor Swarm" /></label>"#,
    );
    if !state.projects.is_empty() {
        out.push_str(
            r#"<label class="eps-field"><span>Project <em class="eps-muted">(optional)</em></span><select name="project" class="eps-input"><option value="">None (standalone)</option>"#,
        );
        for proj in &state.projects {
            let slug = escape_html(proj.slug.as_str());
            let _ = write!(
                out,
                r#"<option value="{slug}">{} ({slug})</option>"#,
                escape_html(&proj.title)
            );
        }
        out.push_str("</select></label>");
    } else {
        out.push_str(
            r#"<label class="eps-field"><span>Project slug <em class="eps-muted">(optional)</em></span><input type="text" name="project" class="eps-input" placeholder="e.g. epsilon" /></label>"#,
        );
    }
    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Promote to Swarm</button></div></form></div></div>"#,
    );
}

fn render_pair_mobile_modal(state: &WebUiState, out: &mut String) {
    out.push_str(
        r#"<div class="eps-modal-backdrop" data-action="close-modal"><div class="eps-modal" role="dialog" aria-modal="true" aria-label="Pair Mobile / Rendezvous" data-stop-propagation="true">"#,
    );
    out.push_str(
        r#"<div class="eps-modal-head"><h3>Pair Mobile / Rendezvous</h3><button type="button" class="eps-icon-btn" data-action="close-modal" aria-label="Close">×</button></div>"#,
    );
    out.push_str(r#"<div class="eps-modal-body">"#);
    if let Some(pair) = &state.rendezvous_pairing {
        let short_hash = &pair.swarm_id_hash[..pair.swarm_id_hash.len().min(16)];
        let qr_svg = render_pairing_qr_svg(&pair.swarm_id_hash, pair.target_peer_id.as_str());
        let _ = write!(
            out,
            r#"<div class="eps-pair-status"><div class="eps-pair-status-meta"><span class="eps-zk-badge"><span class="eps-dot"></span>Zero-Knowledge Rendezvous</span><div class="eps-pair-row"><strong>URL:</strong> <span>{}</span></div><div class="eps-pair-row"><strong>Swarm:</strong> <span>{}</span></div><div class="eps-pair-row"><strong>Target Peer:</strong> <span>{}</span></div><div class="eps-pair-row"><strong>Routing Hash:</strong> <code>{}…</code></div><div class="eps-pair-row eps-muted">SwarmKey is held strictly in WASM memory (never rendered in DOM).</div><button type="button" class="eps-btn eps-btn-ghost" data-action="disconnect-rendezvous">Clear Pairing</button></div><div class="eps-pair-qr-wrap">{qr_svg}</div></div>"#,
            escape_html(&pair.rendezvous_url),
            escape_html(pair.swarm_id.as_str()),
            escape_html(pair.target_peer_id.as_str()),
            escape_html(short_hash),
        );
    }
    out.push_str(r#"<form class="eps-modal-form" data-action="pair-rendezvous">"#);
    out.push_str(
        r#"<label class="eps-field"><span>Pairing URI <em class="eps-muted">(#fragment only: epsilon-pair://v1#...)</em></span><input type="password" name="pairing_uri" class="eps-input" autocomplete="off" spellcheck="false" placeholder="epsilon-pair://v1#url=...&amp;swarm=...&amp;target=...&amp;key=..." /></label>"#,
    );
    out.push_str(r#"<div class="eps-pair-divider eps-muted">Or enter manual fields</div>"#);
    out.push_str(
        r#"<label class="eps-field"><span>Rendezvous URL</span><input type="text" name="rendezvous_url" class="eps-input" autocomplete="off" placeholder="https://rendezvous.example.invalid" /></label>"#,
    );
    out.push_str(
        r#"<label class="eps-field"><span>Swarm ID</span><input type="text" name="swarm_id" class="eps-input" autocomplete="off" placeholder="sw-alpha" /></label>"#,
    );
    out.push_str(
        r#"<label class="eps-field"><span>Target Peer ID</span><input type="text" name="target_peer_id" class="eps-input" autocomplete="off" placeholder="peer-id" /></label>"#,
    );
    out.push_str(
        r#"<label class="eps-field"><span>SwarmKey (64 lowercase hex)</span><input type="password" name="swarm_key_hex" class="eps-input" autocomplete="off" spellcheck="false" placeholder="64 lowercase hex characters" /></label>"#,
    );
    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Pair Zero-Knowledge</button></div></form></div></div></div>"#,
    );
}

// -----------------------------------------------------------------------------
// Formatting Helpers
// -----------------------------------------------------------------------------

const fn trust_tier_label(tier: NodeTrustTier) -> &'static str {
    match tier {
        NodeTrustTier::OwnerDevice => "OwnerDevice",
        NodeTrustTier::DevServer => "DevServer",
        NodeTrustTier::EphemeralVm => "EphemeralVm",
    }
}

const fn trust_tier_class(tier: NodeTrustTier) -> &'static str {
    match tier {
        NodeTrustTier::OwnerDevice => "eps-tier-owner",
        NodeTrustTier::DevServer => "eps-tier-dev",
        NodeTrustTier::EphemeralVm => "eps-tier-ephemeral",
    }
}

const fn approval_status_badge(status: ApprovalStatus) -> (&'static str, &'static str) {
    match status {
        ApprovalStatus::Pending => ("eps-chip-warn", "Pending"),
        ApprovalStatus::ApprovedOnce => ("eps-chip-ok", "ApprovedOnce"),
        ApprovalStatus::ApprovedForSwarm => ("eps-chip-accent", "ApprovedForSwarm"),
        ApprovalStatus::Denied => ("eps-chip-err", "Denied"),
        ApprovalStatus::Expired => ("eps-chip-subtle", "Expired"),
    }
}

fn active_member_branch(state: &WebUiState) -> Option<&str> {
    let sid = state.active_session_id.as_ref()?;
    if let Some(roster) = &state.swarm_roster
        && let Some(m) = roster.members.values().find(|m| &m.session_id == sid)
        && let Some(b) = &m.branch
    {
        return Some(b.as_str());
    }
    for roster in state.swarm_rosters.values() {
        if let Some(m) = roster.members.values().find(|m| &m.session_id == sid)
            && let Some(b) = &m.branch
        {
            return Some(b.as_str());
        }
    }
    None
}

fn short_path(path: &str, fallback: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        trimmed.to_owned()
    } else {
        format!("…/{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    }
}

fn format_compact_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn format_usage(u: &TokenUsage) -> String {
    format!(
        "tok: {} in / {} cached / {} thought / {} out ({} total)",
        u.prompt_tokens, u.cached_tokens, u.thought_tokens, u.output_tokens, u.total_tokens
    )
}

fn connection_pill(status: &ConnectionStatus) -> (&'static str, String) {
    match status {
        ConnectionStatus::Connecting => ("eps-conn-warn", "connecting".to_owned()),
        ConnectionStatus::Connected => ("eps-conn-ok", "connected".to_owned()),
        ConnectionStatus::Reconnecting { attempt } => {
            ("eps-conn-warn", format!("reconnecting #{attempt}"))
        }
        ConnectionStatus::Disconnected { .. } => ("eps-conn-err", "disconnected".to_owned()),
    }
}

const fn session_dot_class(state: SessionState) -> &'static str {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => {
            "dot-working"
        }
        SessionState::Waiting => "dot-waiting",
        SessionState::Idle => "dot-muted",
    }
}

const fn member_dot_class(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "dot-working",
        MemberState::Waiting => "dot-waiting",
        MemberState::Stopped | MemberState::Killed => "dot-muted",
    }
}

const fn member_state_label(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "working",
        MemberState::Waiting => "waiting",
        MemberState::Stopped => "stopped",
        MemberState::Killed => "killed",
    }
}

fn is_urgent_board_body(body: &str) -> bool {
    let trimmed = body.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("[urgent]") || lower.starts_with("urgent:") || lower.contains("[urgent]")
}
