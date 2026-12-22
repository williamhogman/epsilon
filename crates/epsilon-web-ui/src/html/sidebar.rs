//! Calm minimalist left navigation sidebar driven directly by canonical Layer-5
//! [`SidebarTreeView`]: pinned Chief of Staff & Attention Inbox, compact search +
//! Active/All filter bar, Project-first hierarchical Swarm & Agent tree with CSS
//! tree-rail connectors, Idle Projects folding drawer, unassigned Solo Sessions,
//! quiet Devices strip, and minimal footer (`[D72]`).

use std::fmt::Write as _;

use epsilon_proto::{
    CrossNodeBudgetSummary, MemberState, NodeHealthState, SessionId, SessionState,
    UserAgentPlacement,
};
#[cfg(test)]
use epsilon_ui_model::{OnboardingState, SurfaceCapabilities, derive_onboarding_view};
use epsilon_ui_model::{
    OnboardingView, SidebarFilterMode, SidebarProjectGroup, SidebarSwarmNode, SidebarTreeView,
    SwarmTreeRow, sanitize_human_label,
};

use crate::html::{
    escape_html, format_compact_tokens, format_concise_time, format_transport_chip,
    member_dot_class, member_state_label, render_tree_guides, session_dot_class, short_path,
};
use crate::icons::{self, MOBILE};
use crate::state::{WebSessionSummary, WebUiState};
use crate::transport::{ConnectionStatus, SwarmTab, ThemeMode, WebView};

#[cfg(test)]
pub(crate) fn render_sidebar(state: &WebUiState, out: &mut String) {
    let ob = derive_onboarding_view(
        state,
        SurfaceCapabilities::web(),
        &OnboardingState::default(),
    );
    let tree = crate::html::sidebar_tree_from_state(state);
    render_sidebar_with_views(state, &ob, &tree, out);
}

pub(crate) fn render_sidebar_with_views(
    state: &WebUiState,
    ob: &OnboardingView,
    tree: &SidebarTreeView,
    out: &mut String,
) {
    let collapsed_attrs = if state.sidebar_open {
        ""
    } else {
        r#" inert aria-hidden="true""#
    };
    let _ = write!(
        out,
        r#"<aside class="eps-sidebar" aria-label="Workspace navigation"{collapsed_attrs}>"#
    );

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

    // 1. Pinned Top Navigation above scroll: Chief of Staff + Attention Inbox + Filter Bar
    out.push_str(r#"<div class="eps-sidebar-primary">"#);
    render_pinned_session_row(state, tree, out);
    render_inbox_shortcut(state, tree, out);
    if !ob.onboarding_complete {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-setup-pill" data-action="onboarding-reopen" title="Open Setup Guide">{}<span>Setup Guide</span><span class="eps-tabular">{}/{}</span></button>"#,
            icons::SLIDERS,
            ob.completed_steps,
            ob.total_steps
        );
    }
    render_sidebar_filter_bar(tree, out);
    out.push_str("</div>");

    // Scrollable navigation body (keyboard-scrollable via tabindex="0")
    out.push_str(r#"<div class="eps-sidebar-scroll" data-scroll-key="sidebar" tabindex="0">"#);

    let has_query = !tree.sidebar_query.trim().is_empty();
    let show_all_projects = tree.filter_mode == SidebarFilterMode::All || has_query;

    // 2. Project-First Hierarchical Tree (Active Projects or All Projects)
    let primary_projects: &[SidebarProjectGroup] = if show_all_projects {
        &tree.projects
    } else {
        &tree.active_projects
    };

    let has_any_projects = !tree.projects.is_empty();
    if has_any_projects || !primary_projects.is_empty() {
        out.push_str(r#"<section class="eps-sidebar-section eps-projects">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Projects</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-projects" title="Refresh projects" aria-label="Refresh projects">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="register_project" title="Register project" aria-label="Register project">{}</button></div></div>"#,
            icons::REFRESH,
            icons::PLUS
        );
        if primary_projects.is_empty() && !has_query && tree.idle_projects_count > 0 {
            out.push_str(r#"<div class="eps-sidebar-quiet-note">No active projects</div>"#);
        } else {
            out.push_str(r#"<div class="eps-project-tree">"#);
            for proj in primary_projects {
                render_project_group(state, proj, out);
            }
            out.push_str("</div>");
        }
        out.push_str("</section>");
    }

    // 3. Standalone Swarms (unassigned to any project) — only render when non-empty
    //    (or as a minimal entry point when zero projects exist and no filter query is active).
    let show_empty_swarms_entry =
        !has_any_projects && tree.standalone_swarms.is_empty() && !has_query;
    if !tree.standalone_swarms.is_empty() || show_empty_swarms_entry {
        out.push_str(r#"<section class="eps-sidebar-section eps-swarms-nav">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Swarms</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-swarm" title="Refresh swarms" aria-label="Refresh swarms">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_swarm" title="New swarm" aria-label="New swarm">{}</button></div></div>"#,
            icons::REFRESH,
            icons::PLUS
        );
        if tree.standalone_swarms.is_empty() {
            out.push_str(r#"<div class="eps-sidebar-empty">No active swarms yet.</div>"#);
        } else {
            for sw in &tree.standalone_active_swarms {
                render_sidebar_swarm_node(state, sw, out);
            }
            for sw in &tree.standalone_idle_swarms {
                render_sidebar_swarm_node(state, sw, out);
            }
        }
        out.push_str("</section>");
    }

    // 4. Unassigned Solo Sessions (and folded reflections) — only render when non-empty.
    if !tree.solo_sessions.is_empty() || !tree.reflection_sessions.is_empty() {
        render_solo_sessions_section(state, tree, out);
    }

    // 5. Collapsible "Idle Projects (N)" Drawer (zero empty-project clutter!)
    if tree.filter_mode == SidebarFilterMode::Active && tree.idle_projects_count > 0 && !has_query {
        render_idle_projects_drawer(state, tree, out);
    }

    // Calm empty search result feedback
    if has_query
        && tree.projects.is_empty()
        && tree.standalone_swarms.is_empty()
        && tree.solo_sessions.is_empty()
        && tree.reflection_sessions.is_empty()
    {
        let _ = write!(
            out,
            r#"<div class="eps-sidebar-empty">No matches for “{}”</div>"#,
            escape_html(tree.sidebar_query.trim())
        );
    }

    // 6. Quiet Devices strip (ultra-compact human node labels)
    render_devices_strip(state, out);

    out.push_str("</div>");

    // 7. Quiet Sidebar Footer: Status Pill (On-Demand Diagnostics) + Mobile Pair + Light/Dark Toggle
    render_sidebar_footer(state, out);

    out.push_str("</aside>");
}

fn local_session_selected(state: &WebUiState, sid: &SessionId) -> bool {
    state.active_view == WebView::Transcript
        && state.remote_session_view.is_none()
        && state.active_session_id.as_ref() == Some(sid)
}

fn render_pinned_session_row(state: &WebUiState, tree: &SidebarTreeView, out: &mut String) {
    let mut title = "Chief of Staff (User Agent)".to_owned();
    let (selected, waiting) = if let Some(ua) = &tree.user_agent {
        let UserAgentPlacement::Pinned { server_id } = &ua.placement;
        let placement = sanitize_human_label(server_id.as_str(), "Personal device");
        let _ = write!(title, " · {placement}");
        let waiting = if state.remote_session_view.is_none()
            && state.active_session_id.as_ref() == Some(&ua.session_id)
        {
            state.session_state == SessionState::Waiting
        } else {
            state
                .sessions
                .iter()
                .any(|s| s.session_id == ua.session_id && s.state == SessionState::Waiting)
        };
        (local_session_selected(state, &ua.session_id), waiting)
    } else {
        (false, false)
    };
    let active = if selected { " is-active" } else { "" };
    let (dot_cls, status) = if tree.chief_of_staff_active {
        ("dot-working", "Working")
    } else if waiting {
        ("dot-waiting", "Waiting")
    } else {
        ("dot-muted", "")
    };
    if !status.is_empty() {
        let _ = write!(title, " · {status}");
    }
    let title = escape_html(&title);
    let session_attr = tree.user_agent.as_ref().map_or_else(String::new, |ua| {
        format!(
            r#" data-session-id="{}""#,
            escape_html(ua.session_id.as_str())
        )
    });
    let _ = write!(
        out,
        r#"<button type="button" class="eps-nav-item eps-session-row{active}" data-action="open-user-agent"{session_attr} title="{title}" aria-current="{selected}"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-item-text"><span class="eps-nav-title">Chief of Staff</span></span><span class="eps-sr-only">{status}</span></button>"#,
    );
}

fn render_inbox_shortcut(state: &WebUiState, tree: &SidebarTreeView, out: &mut String) {
    let pending = tree.inbox_badge_count;
    let is_active = state.active_view == WebView::Inbox;
    let active_cls = if is_active { " is-active" } else { "" };
    let pending_cls = if pending > 0 { " has-pending" } else { "" };
    let title = if pending > 0 {
        format!("Attention Inbox ({pending} pending)")
    } else {
        "Attention Inbox".to_owned()
    };
    let _ = write!(
        out,
        r#"<div class="eps-inbox-shortcut-wrap"><button type="button" class="eps-inbox-shortcut{active_cls}{pending_cls}" data-action="open-inbox" title="{}"><span class="eps-inbox-ico">{}</span><span class="eps-nav-title" title="Attention Inbox">Attention Inbox</span>"#,
        escape_html(&title),
        icons::INBOX
    );
    if pending > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-inbox-badge is-amber eps-tabular">{pending}</span>"#
        );
    }
    out.push_str("</button></div>");
}

fn render_sidebar_filter_bar(tree: &SidebarTreeView, out: &mut String) {
    let query_esc = escape_html(&tree.sidebar_query);
    let active_selected = tree.filter_mode == SidebarFilterMode::Active;
    let active_cls = if active_selected { " is-selected" } else { "" };
    let all_cls = if !active_selected { " is-selected" } else { "" };
    let active_pressed = if active_selected { "true" } else { "false" };
    let all_pressed = if !active_selected { "true" } else { "false" };

    out.push_str(r#"<div class="eps-sidebar-filterbar">"#);
    let _ = write!(
        out,
        r#"<div class="eps-sidebar-search-wrap"><span class="eps-sidebar-search-ico" aria-hidden="true">{}</span><input type="search" class="eps-sidebar-search" data-action="sidebar-query" value="{query_esc}" placeholder="Filter…" aria-label="Filter projects, swarms, and agents" autocomplete="off" />"#,
        icons::SEARCH
    );
    if !tree.sidebar_query.is_empty() {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-sidebar-search-clear" data-action="clear-sidebar-query" title="Clear filter" aria-label="Clear filter">{}</button>"#,
            icons::CLOSE
        );
    }
    out.push_str("</div>");

    let _ = write!(
        out,
        r#"<div class="eps-segmented" role="group" aria-label="Sidebar project filter"><button type="button" class="eps-seg-btn{active_cls}" data-action="set-sidebar-filter" data-mode="active" aria-pressed="{active_pressed}">Active</button><button type="button" class="eps-seg-btn{all_cls}" data-action="set-sidebar-filter" data-mode="all" aria-pressed="{all_pressed}">All</button></div>"#
    );
    out.push_str("</div>");
}

fn render_idle_projects_drawer(state: &WebUiState, tree: &SidebarTreeView, out: &mut String) {
    let expanded = tree.show_idle_projects;
    let expanded_attr = if expanded { "true" } else { "false" };
    let chevron = if expanded {
        icons::CHEVRON_DOWN
    } else {
        icons::CHEVRON_RIGHT
    };
    out.push_str(r#"<section class="eps-sidebar-section eps-idle-projects-section">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-idle-drawer-toggle" data-action="toggle-idle-projects" aria-expanded="{expanded_attr}"><span class="eps-idle-drawer-chevron" aria-hidden="true">{chevron}</span><span class="eps-idle-drawer-label">Idle Projects ({})</span></button>"#,
        tree.idle_projects_count
    );
    if expanded && !tree.idle_projects.is_empty() {
        out.push_str(r#"<div class="eps-project-tree eps-idle-projects-list">"#);
        for proj in &tree.idle_projects {
            render_project_group(state, proj, out);
        }
        out.push_str("</div>");
    }
    out.push_str("</section>");
}

fn render_project_group(state: &WebUiState, proj: &SidebarProjectGroup, out: &mut String) {
    let slug_esc = escape_html(proj.slug.as_str());
    let name_esc = escape_html(&proj.name);
    let idle_cls = if proj.is_idle { " is-idle" } else { "" };
    let collapsed_cls = if proj.collapsed { " is-collapsed" } else { "" };
    let expanded_attr = if proj.collapsed { "false" } else { "true" };
    let chevron = if proj.collapsed {
        icons::CHEVRON_RIGHT
    } else {
        icons::CHEVRON_DOWN
    };
    let head_title = if proj.repo_path.trim().is_empty() {
        proj.name.clone()
    } else {
        format!("{} · {}", proj.name, proj.repo_path)
    };
    let head_title_esc = escape_html(&head_title);

    let _ = write!(
        out,
        r#"<div class="eps-project-group{idle_cls}{collapsed_cls}" data-project-slug="{slug_esc}">"#
    );

    // Project Header Row
    out.push_str(r#"<div class="eps-project-head">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-project-toggle" data-action="toggle-project-group" data-project-slug="{slug_esc}" aria-expanded="{expanded_attr}" title="{head_title_esc}"><span class="eps-project-chevron" aria-hidden="true">{chevron}</span><span class="eps-project-folder" aria-hidden="true">{}</span><span class="eps-project-title">{name_esc}</span></button>"#,
        icons::FOLDER
    );

    out.push_str(r#"<div class="eps-project-head-right">"#);
    if let Some(host) = &proj.host_label {
        let lbl = sanitize_human_label(host, "remote");
        let esc_lbl = escape_html(&lbl);
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Hosted on {esc_lbl}">{esc_lbl}</span>"#
        );
    }
    if proj.active_agent_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-active-pill eps-tabular" title="{} active · {} total">{} active</span>"#,
            proj.active_agent_count, proj.total_agent_count, proj.active_agent_count
        );
    }
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-project-add-btn" data-action="open-modal" data-modal="new_swarm" title="Start new swarm in {name_esc}" aria-label="Start new swarm in {name_esc}">{}</button>"#,
        icons::PLUS
    );
    out.push_str("</div></div>");

    // Expanded Project Body (with clean CSS vertical guide rail)
    if !proj.collapsed {
        out.push_str(r#"<div class="eps-project-body">"#);

        // Token budget telemetry (when local ProjectRecord or cross-node budget is present)
        let local_budget = state
            .projects
            .iter()
            .find(|p| p.slug == proj.slug)
            .and_then(|p| p.token_budget.as_ref());
        if let Some(budget) = local_budget {
            render_token_budget_bar(budget, proj.cross_node_budget.as_ref(), out);
        } else if let Some(cb) = &proj.cross_node_budget {
            render_cross_node_budget_summary(cb, out);
        }

        // Active Swarms
        if !proj.active_swarms.is_empty() {
            out.push_str(r#"<div class="eps-project-swarms">"#);
            for sw in &proj.active_swarms {
                render_sidebar_swarm_node(state, sw, out);
            }
            out.push_str("</div>");
        }

        // Direct Project Sessions / Threads (Codex-App-style threads under Workspace)
        if !proj.sessions.is_empty() {
            out.push_str(r#"<ul class="eps-nav-list eps-project-sessions">"#);
            for s in &proj.sessions {
                render_project_session_row(state, s, out);
            }
            out.push_str("</ul>");
        }

        // Completed / Idle Swarms Disclosure
        if proj.idle_swarm_count > 0 && !proj.idle_swarms.is_empty() {
            let idle_expanded = if proj.show_idle_swarms {
                "true"
            } else {
                "false"
            };
            let idle_chev = if proj.show_idle_swarms {
                icons::CHEVRON_DOWN
            } else {
                icons::CHEVRON_RIGHT
            };
            let noun = if proj.idle_swarm_count == 1 {
                "completed swarm"
            } else {
                "completed swarms"
            };
            let _ = write!(
                out,
                r#"<div class="eps-idle-swarms-wrap"><button type="button" class="eps-idle-swarms-toggle" data-action="toggle-project-idle-swarms" data-project-slug="{slug_esc}" aria-expanded="{idle_expanded}"><span class="eps-idle-swarms-chevron" aria-hidden="true">{idle_chev}</span><span class="eps-tabular">{} {noun}</span></button>"#,
                proj.idle_swarm_count
            );
            if proj.show_idle_swarms && !proj.idle_swarms.is_empty() {
                out.push_str(r#"<div class="eps-idle-swarms-list">"#);
                for sw in &proj.idle_swarms {
                    render_sidebar_swarm_node(state, sw, out);
                }
                out.push_str("</div>");
            }
            out.push_str("</div>");
        }

        if proj.active_swarms.is_empty() && proj.sessions.is_empty() && proj.idle_swarm_count == 0 {
            out.push_str(r#"<div class="eps-project-empty">No threads or swarms yet</div>"#);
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

fn render_sidebar_swarm_node(state: &WebUiState, sw: &SidebarSwarmNode, out: &mut String) {
    let sw_key = &sw.key;
    let sid = escape_html(sw.swarm_id.as_str());
    let host_peer_attr = sw
        .host_peer
        .as_ref()
        .filter(|p| state.is_remote_peer(p))
        .map(|p| format!(r#" data-host-peer="{}""#, escape_html(p.as_str())))
        .unwrap_or_default();
    let expanded_attr = if sw.collapsed { "false" } else { "true" };
    let esc_title = escape_html(&sw.title);

    let swarm_dot = if sw.working_count > 0 {
        "is-working"
    } else if sw.waiting_count > 0 {
        "is-warn"
    } else {
        "is-offline"
    };

    // Guarantee strictly one `.is-active` highlight across the sidebar.
    let worker_view_allows_active = state.active_view == WebView::Transcript
        || (state.active_view == WebView::Swarm && state.swarm_tab == SwarmTab::Chat);
    let active_peer_matches =
        state.remote_session_view.as_ref().map(|r| &r.peer_id) == sw_key.host_peer.as_ref();
    let has_visible_active_worker = !sw.collapsed
        && worker_view_allows_active
        && active_peer_matches
        && sw
            .visible_rows
            .iter()
            .any(|row| state.active_session_id.as_ref() == Some(&row.session_id));

    let is_head_active = state.active_view == WebView::Swarm
        && state.active_swarm_key().as_ref() == Some(sw_key)
        && !(state.swarm_tab == SwarmTab::Chat && has_visible_active_worker);
    let active_cls = if is_head_active { " is-active" } else { "" };
    let idle_swarm_cls = if !sw.is_active { " is-idle" } else { "" };

    let count_title = format!(
        "{} active · {} retired",
        sw.active_member_count, sw.retired_count
    );
    let count_text = if sw.total_member_count > 0 {
        format!("{}/{}", sw.active_member_count, sw.total_member_count)
    } else {
        "0".to_owned()
    };

    let _ = write!(out, r#"<div class="eps-swarm-group{idle_swarm_cls}">"#);
    let _ = write!(
        out,
        r#"<div class="eps-swarm-group-head{active_cls}"><button type="button" class="eps-icon-btn eps-icon-btn-xs eps-swarm-chevron" data-action="toggle-swarm-group" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="{expanded_attr}" aria-label="Toggle swarm {esc_title}">{}</button><button type="button" class="eps-swarm-group-btn" data-action="open-swarm" data-swarm-id="{sid}"{host_peer_attr} title="{esc_title}"><span class="eps-presence-dot {swarm_dot}" aria-hidden="true"></span><span class="eps-nav-title" title="{esc_title}">{esc_title}</span></button>"#,
        if sw.collapsed {
            icons::CHEVRON_RIGHT
        } else {
            icons::CHEVRON_DOWN
        },
    );
    if let Some(host_lbl) = &sw.host_label {
        let label = sanitize_human_label(host_lbl, "remote");
        let esc_label = escape_html(&label);
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Hosted on {esc_label}">{esc_label}</span>"#
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-count-subtle eps-tabular" title="{}">{count_text}</span>"#,
        escape_html(&count_title)
    );
    if sw.unread_mentions > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-unread-badge eps-tabular" title="Unread mentions">@{}</span>"#,
            sw.unread_mentions
        );
    }
    out.push_str("</div>");

    if !sw.collapsed {
        if !sw.visible_rows.is_empty() {
            out.push_str(r#"<ul class="eps-agent-tree" role="tree">"#);
            for row in &sw.visible_rows {
                render_sidebar_agent_tree_row(
                    state,
                    sw,
                    row,
                    &sid,
                    &host_peer_attr,
                    worker_view_allows_active && active_peer_matches,
                    out,
                );
            }
            out.push_str("</ul>");
        }

        if sw.hidden_retired_count > 0 || (sw.show_retired_workers && sw.retired_count > 0) {
            let (verb, count, retired_expanded) = if sw.show_retired_workers {
                ("Hide", sw.retired_count, "true")
            } else {
                ("Show", sw.hidden_retired_count, "false")
            };
            let _ = write!(
                out,
                r#"<div class="eps-retired-toggle-wrap"><button type="button" class="eps-retired-toggle eps-tabular" data-action="toggle-retired-workers" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="{retired_expanded}">{verb} {count} retired</button></div>"#
            );
        }
    }
    out.push_str("</div>");
}

fn compact_role_tag(role_label: &str) -> (&'static str, &'static str) {
    match role_label.to_ascii_lowercase().as_str() {
        "coordinator" => ("Coord", "coordinator"),
        "director" => ("Dir", "director"),
        _ => ("", "worker"),
    }
}

fn render_sidebar_agent_tree_row(
    state: &WebUiState,
    _sw: &SidebarSwarmNode,
    row: &SwarmTreeRow,
    sid_esc: &str,
    host_peer_attr: &str,
    can_be_active: bool,
    out: &mut String,
) {
    let mname = escape_html(&row.name);
    let is_live = can_be_active && state.active_session_id.as_ref() == Some(&row.session_id);
    let row_active = if is_live { " is-active" } else { "" };
    let retired_cls =
        if row.is_retired || matches!(row.state, MemberState::Stopped | MemberState::Killed) {
            " is-retired"
        } else {
            ""
        };
    let dot_cls = member_dot_class(row.state);
    let state_lbl = member_state_label(row.state);
    let clamped_depth = row.depth.min(5);
    let role_title = if row.role_label.trim().is_empty() {
        state_lbl.to_owned()
    } else {
        format!("{} · {state_lbl}", row.role_label)
    };
    let esc_role_title = escape_html(&role_title);

    out.push_str(r#"<li class="eps-agent-tree-item" role="treeitem">"#);
    let _ = write!(
        out,
        r#"<div class="eps-agent-row{retired_cls}" data-depth="{clamped_depth}">"#
    );

    // Crisp CSS tree-rail connectors from canonical L5 `ancestor_continuations` + `is_last_sibling`
    render_tree_guides(row, out);

    // Optional collapse chevron for parent nodes
    if row.has_children {
        let chev_expanded = if row.is_collapsed { "false" } else { "true" };
        let chev_ico = if row.is_collapsed {
            icons::CHEVRON_RIGHT
        } else {
            icons::CHEVRON_DOWN
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-tree-chevron" data-action="toggle-swarm-tree-node" data-swarm-id="{sid_esc}"{host_peer_attr} data-member="{mname}" aria-expanded="{chev_expanded}" aria-label="Toggle {mname} children">{chev_ico}</button>"#
        );
    }

    let _ = write!(
        out,
        r#"<button type="button" class="eps-agent-node{row_active}{retired_cls}" data-depth="{clamped_depth}" data-action="jump-worker" data-swarm-id="{sid_esc}"{host_peer_attr} data-member="{mname}" title="{mname} ({esc_role_title})"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-agent-name" title="{mname}">{mname}</span>"#
    );

    let (role_short, role_slug) = compact_role_tag(&row.role_label);
    if !role_short.is_empty() {
        let _ = write!(
            out,
            r#"<span class="eps-role-tag is-{role_slug}" title="{}">{role_short}</span>"#,
            escape_html(&row.role_label)
        );
    }

    if row.is_collapsed && row.total_descendant_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-desc-pill eps-tabular" title="{} hidden ({} active)">+{}</span>"#,
            row.total_descendant_count, row.active_descendant_count, row.total_descendant_count
        );
    }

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

    if row.unread_mentions > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-unread-badge eps-tabular">@{}</span>"#,
            row.unread_mentions
        );
    }

    out.push_str("</button></div></li>");
}

fn render_project_session_row(state: &WebUiState, s: &WebSessionSummary, out: &mut String) {
    let sid = escape_html(s.session_id.as_str());
    let is_remote = s
        .host_peer
        .as_ref()
        .is_some_and(|p| state.is_remote_peer(p));
    let active_peer_matches =
        state.remote_session_view.as_ref().map(|r| &r.peer_id) == s.host_peer.as_ref();
    let is_active = state.active_view == WebView::Transcript
        && active_peer_matches
        && state.active_session_id.as_ref() == Some(&s.session_id);
    let active = if is_active { " is-active" } else { "" };
    let title = s.title.as_deref().unwrap_or(s.session_id.as_str());
    let esc_title = escape_html(title);
    let dot_cls = session_dot_class(s.state);

    let ts_html = state
        .session_meta
        .as_ref()
        .filter(|m| m.session_id == s.session_id)
        .and_then(|m| format_concise_time(m.created_at_ms))
        .map(|(iso, short)| {
            format!(
                r#"<time class="eps-ts" datetime="{}" title="{}">{}</time>"#,
                escape_html(&iso),
                escape_html(&iso),
                escape_html(&short)
            )
        })
        .unwrap_or_default();

    out.push_str(r#"<li class="eps-session-li eps-thread-li">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-nav-item eps-thread-row{active}" data-action="open-session" data-session-id="{sid}" title="{esc_title}" aria-current="{is_active}"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-item-text"><span class="eps-nav-title" title="{esc_title}">{esc_title}</span>{ts_html}</span>"#
    );
    if is_remote && let Some(peer) = &s.host_peer {
        let label = sanitize_human_label(&state.peer_label(peer), "remote");
        let esc_label = escape_html(&label);
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Hosted on {esc_label}">{esc_label}</span>"#
        );
    }
    out.push_str("</button>");
    if !is_remote {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-promote-btn" data-action="open-promote-modal" data-session-id="{sid}" title="Promote thread to a Swarm">{}<span class="eps-sr-only">Promote to Swarm</span></button>"#,
            icons::PROMOTE
        );
    }
    out.push_str("</li>");
}

fn render_solo_session_row(
    state: &WebUiState,
    s: &WebSessionSummary,
    allow_promote: bool,
    out: &mut String,
) {
    let sid = escape_html(s.session_id.as_str());
    let is_active = local_session_selected(state, &s.session_id);
    let active = if is_active { " is-active" } else { "" };
    let title = s.title.as_deref().unwrap_or(s.session_id.as_str());
    let esc_title = escape_html(title);
    let sub_path = short_path(&s.workspace_path, s.session_id.as_str());
    let esc_sub = escape_html(&sub_path);
    let dot_cls = session_dot_class(s.state);

    let ts_html = state
        .session_meta
        .as_ref()
        .filter(|m| m.session_id == s.session_id)
        .and_then(|m| format_concise_time(m.created_at_ms))
        .map(|(iso, short)| {
            format!(
                r#"<time class="eps-ts" datetime="{}" title="{}">{}</time>"#,
                escape_html(&iso),
                escape_html(&iso),
                escape_html(&short)
            )
        })
        .unwrap_or_default();

    out.push_str(r#"<li class="eps-session-li">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-nav-item eps-session-row{active}" data-action="open-session" data-session-id="{sid}" title="{esc_title}" aria-current="{is_active}"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-item-text"><span class="eps-nav-title" title="{esc_title}">{esc_title}</span><span class="eps-nav-meta"><span class="eps-nav-sub" title="{esc_sub}">{esc_sub}</span>{ts_html}</span></span></button>"#,
    );
    if allow_promote {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-promote-btn" data-action="open-promote-modal" data-session-id="{sid}" title="Promote solo session to a Swarm">{}<span class="eps-sr-only">Promote to Swarm</span></button>"#,
            icons::PROMOTE
        );
    }
    out.push_str("</li>");
}

fn render_solo_sessions_section(state: &WebUiState, tree: &SidebarTreeView, out: &mut String) {
    out.push_str(r#"<section class="eps-sidebar-section eps-sessions">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Solo Sessions</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-sessions" title="Refresh sessions" aria-label="Refresh sessions">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_session" title="New session" aria-label="New session">{}</button></div></div>"#,
        icons::REFRESH,
        icons::PLUS
    );

    if tree.solo_sessions.is_empty() {
        out.push_str(r#"<div class="eps-sidebar-empty">No solo sessions</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-nav-list eps-session-list">"#);
        for s in &tree.solo_sessions {
            render_solo_session_row(state, s, true, out);
        }
        out.push_str("</ul>");
    }

    if !tree.reflection_sessions.is_empty() {
        let expanded = if tree.show_reflections {
            "true"
        } else {
            "false"
        };
        let chevron = if tree.show_reflections {
            icons::CHEVRON_DOWN
        } else {
            icons::CHEVRON_RIGHT
        };
        let _ = write!(
            out,
            r#"<div class="eps-reflections-wrap"><button type="button" class="eps-reflections-toggle" data-action="toggle-reflections" aria-expanded="{expanded}"><span>Background reflections ({})</span>{chevron}</button>"#,
            tree.reflection_sessions.len()
        );
        if tree.show_reflections {
            out.push_str(r#"<ul class="eps-nav-list eps-session-list eps-reflections-list">"#);
            for s in &tree.reflection_sessions {
                // Never expose Promote action on background self-reflect sessions.
                render_solo_session_row(state, s, false, out);
            }
            out.push_str("</ul>");
        }
        out.push_str("</div>");
    }

    out.push_str("</section>");
}

fn render_devices_strip(state: &WebUiState, out: &mut String) {
    // A lone healthy local node is already represented by the footer status.
    if state
        .mesh_nodes
        .iter()
        .all(|node| node.is_local && state.effective_node_health(node) == NodeHealthState::Online)
    {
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

    let diag_expanded = if state.diagnostics_open {
        "true"
    } else {
        "false"
    };
    let status_aria = if online_nodes > 1 {
        format!("{status_label} · {online_nodes} nodes — Open Diagnostics")
    } else {
        format!("{status_label} — Open Diagnostics")
    };
    out.push_str(r#"<footer class="eps-sidebar-footer">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-status-pill {status_tone}{diag_active}" data-action="toggle-diagnostics" title="Open Diagnostics (/diagnostics)" aria-label="{}" aria-expanded="{diag_expanded}"><span class="eps-status-dot" aria-hidden="true"></span><span class="eps-status-label">{status_label}</span>"#,
        escape_html(&status_aria)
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
        r#"<button type="button" class="eps-footer-icon-btn{paired_cls}" data-action="open-modal" data-modal="pair_mobile" title="{pair_title}" aria-label="{pair_title}">{MOBILE}</button>"#
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-footer-icon-btn" data-action="toggle-theme" title="{theme_label}" aria-label="{theme_label}">{theme_icon}</button>"#
    );
    out.push_str("</div></footer>");
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        GatewayNodeSnapshot, ModelConfig, NodeCapabilities, PeerId, ProjectRecord, ProjectSlug,
        SessionId, SessionMeta, SessionState, SwarmId, SwarmMember, SwarmRoster, TransportPath,
        UserAgentRecord, WorkspaceMode,
    };

    use super::*;
    use crate::state::{SwarmKey, WebSwarmSummary};
    use crate::transport::{PlaintextJsonCodec, QueueTransport, TransportKind, UiEvent};

    fn sample_member(name: &str, sid: &str, state: MemberState) -> SwarmMember {
        SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(sid),
            model: ModelConfig::new("gemini-2.5-pro"),
            workspace_path: "/tmp/repo".to_owned(),
            branch: None,
            state,
            parent: None,
            spawned_by: None,
            depth: 0,
            last_board_seq: 0,
            workspace_mode: WorkspaceMode::Worktree,
            host_peer: None,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        }
    }

    fn sample_project(slug: &str, title: &str, repo_path: &str) -> ProjectRecord {
        ProjectRecord {
            slug: ProjectSlug::from(slug),
            title: title.to_owned(),
            repo_path: repo_path.to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: vec![],
            reflection_policy: epsilon_proto::ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn solo_sessions_fold_reflections_and_never_dump_swarm_workers() {
        let mut state = WebUiState::new();
        // Only swarm workers + background reflection sessions — zero human solo sessions.
        state.sessions = vec![
            WebSessionSummary {
                session_id: SessionId::from("sess-worker-1"),
                title: Some("Swarm Worker 1".to_owned()),
                workspace_path: "/tmp/repo".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: Some(SwarmId::from("sw-1")),
                agent_name: Some("worker-1".to_owned()),
                project_key: None,
                host_peer: None,
            },
            WebSessionSummary {
                session_id: SessionId::from("refl_sess-abc"),
                title: Some("self-reflect: sess-abc".to_owned()),
                workspace_path: "/tmp/repo".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: None,
                agent_name: Some("self-reflect".to_owned()),
                project_key: None,
                host_peer: None,
            },
            WebSessionSummary {
                session_id: SessionId::from("sess-refl-2"),
                title: Some("self-reflect: sess-def".to_owned()),
                workspace_path: "/tmp/repo".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: None,
                agent_name: None,
                project_key: None,
                host_peer: None,
            },
        ];

        let mut html = String::new();
        render_sidebar(&state, &mut html);

        // Booby-trap fallback deleted: zero swarm workers dumped into Solo Sessions!
        assert!(html.contains("No solo sessions"));
        assert!(!html.contains("Swarm Worker 1"));
        // Reflections folded behind collapsed toggle.
        assert!(html.contains(r#"data-action="toggle-reflections" aria-expanded="false""#));
        assert!(html.contains("Background reflections (2)"));
        assert!(!html.contains("refl_sess-abc"));

        // Expanding reflections reveals rows WITHOUT Promote button.
        state.show_reflections = true;
        let mut expanded_html = String::new();
        render_sidebar(&state, &mut expanded_html);
        assert!(expanded_html.contains(r#"data-action="toggle-reflections" aria-expanded="true""#));
        assert!(expanded_html.contains("refl_sess-abc"));
        assert!(
            !expanded_html.contains(r#"data-action="open-promote-modal""#),
            "reflection sessions must never show Promote button"
        );
    }

    #[test]
    fn single_active_highlight_gated_by_active_view_and_unified_active_counts() {
        let mut state = WebUiState::new();
        state.user_agent = Some(UserAgentRecord {
            session_id: SessionId::from("sess-cos"),
            epoch: 1,
            home_dir: "/tmp/ua".to_owned(),
            model: ModelConfig::new("gemini-2.5-pro"),
            placement: UserAgentPlacement::Pinned {
                server_id: "macbook".to_owned(),
            },
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_000_000,
        });
        let sw_id = SwarmId::from("sw-alpha");
        let sw_key = SwarmKey::local(sw_id.clone());
        state.swarms.push(WebSwarmSummary {
            swarm_id: sw_id.clone(),
            title: "Alpha Swarm".to_owned(),
            member_count: 5,
            project: None,
            host_peer: None,
        });
        let mut members = BTreeMap::new();
        members.insert(
            "coord".to_owned(),
            sample_member("coord", "sess-coord", MemberState::Working),
        );
        members.insert(
            "maker".to_owned(),
            sample_member("maker", "sess-maker", MemberState::Waiting),
        );
        members.insert(
            "old1".to_owned(),
            sample_member("old1", "sess-old1", MemberState::Stopped),
        );
        members.insert(
            "old2".to_owned(),
            sample_member("old2", "sess-old2", MemberState::Killed),
        );
        members.insert(
            "old3".to_owned(),
            sample_member("old3", "sess-old3", MemberState::Stopped),
        );
        state.swarm_rosters.insert(
            sw_key,
            SwarmRoster {
                swarm_id: sw_id.clone(),
                title: "Alpha Swarm".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                members,
                created_at_ms: 1_700_000_000_000,
                project: None,
                stall_timeout_ms: None,
                archived: false,
                archived_at_ms: None,
            },
        );
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-solo-1"),
            title: Some("Human Solo".to_owned()),
            workspace_path: "/tmp/repo".to_owned(),
            state: SessionState::Idle,
            model: None,
            swarm_id: None,
            agent_name: None,
            project_key: None,
            host_peer: None,
        });
        state.session_meta = Some(SessionMeta {
            session_id: SessionId::from("sess-solo-1"),
            project_key: "proj".to_owned(),
            workspace_path: "/tmp/repo".to_owned(),
            title: Some("Human Solo".to_owned()),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: 1_700_000_000_000,
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        });
        state.active_swarm_id = Some(sw_id);
        state.active_session_id = Some(SessionId::from("sess-cos"));

        // 1. Inbox view: ONLY Attention Inbox is .is-active; 0 inbox count hides badge pill
        state.active_view = WebView::Inbox;
        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert!(!html.contains("style=\""));
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-inbox-shortcut is-active""#));
        assert!(
            !html.contains("eps-inbox-badge"),
            "inbox badge pill must be hidden when pending count is 0"
        );
        // Primary cluster pinned ABOVE .eps-sidebar-scroll
        let primary_pos = html.find(r#"class="eps-sidebar-primary""#).unwrap();
        let scroll_pos = html.find(r#"class="eps-sidebar-scroll""#).unwrap();
        assert!(primary_pos < scroll_pos);
        assert!(
            html.contains(r#"class="eps-sidebar-scroll" data-scroll-key="sidebar" tabindex="0""#)
        );
        // Unified active/total count (2 active, 3 retired)
        assert!(html.contains(r#"title="2 active · 3 retired">2/5</span>"#));
        // ARIA expanded attributes on disclosure + retired toggle
        assert!(html.contains(r#"data-action="toggle-swarm-group""#));
        assert!(html.contains(r#"aria-expanded="true""#));
        assert!(html.contains(r#"data-action="toggle-retired-workers""#));
        assert!(html.contains(r#"aria-expanded="false">Show 3 retired"#));

        // 2. Swarm Board view: ONLY Swarm group head is .is-active
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;
        html.clear();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-swarm-group-head is-active""#));

        // 3. Worker chat view: ONLY worker row is .is-active
        state.active_view = WebView::Transcript;
        state.active_session_id = Some(SessionId::from("sess-coord"));
        html.clear();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-agent-node is-active""#));

        // 4. Solo session view: ONLY solo session row is .is-active + renders <time class="eps-ts">
        state.active_session_id = Some(SessionId::from("sess-solo-1"));
        html.clear();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-nav-item eps-session-row is-active""#));
        assert!(html.contains(r#"<time class="eps-ts""#));
        assert!(html.contains(r#"title="Human Solo""#));
    }

    #[test]
    fn project_first_tree_folds_idle_projects_renders_css_rails_and_node_collapse() {
        let mut state = WebUiState::new();
        let mut transport = QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
        state
            .projects
            .push(sample_project("epsilon", "Epsilon Core", "/repo/epsilon"));
        state
            .projects
            .push(sample_project("archive-1", "Dormant Lab", "/repo/dormant"));
        state
            .projects
            .push(sample_project("archive-2", "Cold Repo", "/repo/cold"));

        // Active swarm under `epsilon` with 3-level tree (coordinator -> director -> worker)
        let sw_id = SwarmId::from("sw-craft");
        state.swarms.push(WebSwarmSummary {
            swarm_id: sw_id.clone(),
            title: "UI Tree Craft".to_owned(),
            member_count: 3,
            project: Some(ProjectSlug::from("epsilon")),
            host_peer: None,
        });
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            sample_member("coordinator", "sess-c", MemberState::Working),
        );
        let mut director = sample_member("web-director", "sess-d", MemberState::Working);
        director.parent = Some("coordinator".to_owned());
        director.depth = 1;
        members.insert("web-director".to_owned(), director);
        let mut worker = sample_member("css-worker", "sess-w", MemberState::Waiting);
        worker.parent = Some("web-director".to_owned());
        worker.depth = 2;
        members.insert("css-worker".to_owned(), worker);
        state.swarm_rosters.insert(
            SwarmKey::local(sw_id.clone()),
            SwarmRoster {
                swarm_id: sw_id.clone(),
                title: "UI Tree Craft".to_owned(),
                base_repo_path: "/repo/epsilon".to_owned(),
                members,
                created_at_ms: 1,
                project: Some(ProjectSlug::from("epsilon")),
                stall_timeout_ms: None,
                archived: false,
                archived_at_ms: None,
            },
        );

        // Idle completed swarm under `epsilon`
        let idle_sw = SwarmId::from("sw-done");
        state.swarms.push(WebSwarmSummary {
            swarm_id: idle_sw.clone(),
            title: "Shipped Release".to_owned(),
            member_count: 1,
            project: Some(ProjectSlug::from("epsilon")),
            host_peer: None,
        });
        let mut done_members = BTreeMap::new();
        done_members.insert(
            "old-coord".to_owned(),
            sample_member("old-coord", "sess-old", MemberState::Stopped),
        );
        state.swarm_rosters.insert(
            SwarmKey::local(idle_sw.clone()),
            SwarmRoster {
                swarm_id: idle_sw,
                title: "Shipped Release".to_owned(),
                base_repo_path: "/repo/epsilon".to_owned(),
                members: done_members,
                created_at_ms: 1,
                project: Some(ProjectSlug::from("epsilon")),
                stall_timeout_ms: None,
                archived: false,
                archived_at_ms: None,
            },
        );

        // Direct project session under `epsilon`
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-thread-1"),
            title: Some("Design polish thread".to_owned()),
            workspace_path: "/repo/epsilon".to_owned(),
            state: SessionState::Idle,
            model: None,
            swarm_id: None,
            agent_name: None,
            project_key: Some("epsilon".to_owned()),
            host_peer: None,
        });

        // Default Active mode: active project expanded, idle projects folded in drawer!
        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert!(!html.contains("style=\""));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("3 active"));
        assert!(html.contains("UI Tree Craft"));
        assert!(html.contains("Design polish thread"));
        assert!(html.contains(r#"data-action="toggle-project-idle-swarms""#));
        assert!(html.contains("1 completed swarm"));
        assert!(!html.contains("Shipped Release"));
        // CSS tree-rail connectors rendered cleanly
        assert!(html.contains("eps-tree-guides"));
        assert!(html.contains("eps-tree-branch is-last"));
        assert!(html.contains("eps-tree-rail is-blank"));
        assert!(html.contains(r#"data-action="toggle-swarm-tree-node""#));
        // Idle projects folded cleanly behind "Idle Projects (2)"
        assert!(html.contains(r#"data-action="toggle-idle-projects" aria-expanded="false""#));
        assert!(html.contains("Idle Projects (2)"));
        assert!(!html.contains("Dormant Lab"));
        assert!(!html.contains("Cold Repo"));

        // Expanding idle projects drawer reveals dormant projects
        state.handle_ui_event(UiEvent::ToggleIdleProjects, &mut transport);
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains(r#"data-action="toggle-idle-projects" aria-expanded="true""#));
        assert!(html.contains("Dormant Lab"));
        assert!(html.contains("Cold Repo"));

        // Collapsing `web-director` node hides `css-worker` and renders `+1` pill
        state.handle_ui_event(
            UiEvent::ToggleSwarmTreeNode {
                swarm_id: "sw-craft".to_owned(),
                host_peer: None,
                member_name: "web-director".to_owned(),
            },
            &mut transport,
        );
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains("web-director"));
        assert!(!html.contains("css-worker"));
        assert!(html.contains(">+1</span>"));

        // Sidebar query auto-finds dormant project & shows clear button
        state.handle_ui_event(
            UiEvent::SetSidebarQuery {
                query: "Dormant".to_owned(),
            },
            &mut transport,
        );
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains("Dormant Lab"));
        assert!(html.contains(r#"data-action="clear-sidebar-query""#));
        assert!(!html.contains("Epsilon Core"));
    }

    #[test]
    fn footer_status_pill_preserves_connected_node_count_in_aria_label() {
        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Connected;
        for (i, label) in ["orcrist", "mac"].iter().enumerate() {
            state.mesh_nodes.push(GatewayNodeSnapshot {
                peer_id: PeerId::from(format!("peer-{i}")),
                label: (*label).to_owned(),
                trust_tier: epsilon_proto::NodeTrustTier::OwnerDevice,
                is_local: i == 0,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: None,
                health_state: Some(NodeHealthState::Online),
                transport_path: TransportPath::Local,
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            });
        }

        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert!(
            html.contains(r#"aria-label="Connected · 2 nodes — Open Diagnostics""#),
            "status pill aria-label must preserve visible connected node count: {html}"
        );
    }
}
