//! Calm minimalist left navigation sidebar: User Agent, Attention Inbox,
//! Projects & Swarms, Solo Sessions, quiet Devices strip, and minimal footer
//! with on-demand Diagnostics status pill and Light/Dark toggle (`[D72]`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use epsilon_proto::{
    CrossNodeBudgetSummary, MemberState, NodeHealthState, ProjectRecord, SessionState,
    UserAgentPlacement,
};

use epsilon_ui_model::OnboardingView;
#[cfg(test)]
use epsilon_ui_model::{OnboardingState, SurfaceCapabilities, derive_onboarding_view};

use crate::html::{
    escape_html, format_compact_tokens, format_concise_time, format_transport_chip,
    member_dot_class, member_state_label, session_dot_class, short_path,
};
use crate::icons;
use crate::state::{SwarmKey, WebSessionSummary, WebSwarmSummary, WebUiState};
use crate::transport::{ConnectionStatus, SwarmTab, ThemeMode, WebView};

/// Minimal geometric mobile-device icon matching `icons.rs` stroke language.
const MOBILE_ICON: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4.5" y="1.8" width="7" height="12.4" rx="1.6"/><line x1="7.2" y1="11.6" x2="8.8" y2="11.6"/></svg>"#;

#[cfg(test)]
pub(crate) fn render_sidebar(state: &WebUiState, out: &mut String) {
    let ob = derive_onboarding_view(
        state,
        SurfaceCapabilities::web(),
        &OnboardingState::default(),
    );
    render_sidebar_with_onboarding(state, &ob, out);
}

pub(crate) fn render_sidebar_with_onboarding(
    state: &WebUiState,
    ob: &OnboardingView,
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

    // 1. Primary cluster pinned above scroll: Chief of Staff + Attention Inbox (WUI-P1-05)
    out.push_str(r#"<div class="eps-sidebar-primary">"#);
    render_user_agent_card(state, out);
    render_inbox_shortcut(state, out);
    if !ob.onboarding_complete {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-setup-pill" data-action="onboarding-reopen" title="Open progressive Setup Guide"><span>Setup Guide</span><span class="eps-chip eps-chip-accent eps-tabular">{}/{}</span></button>"#,
            ob.completed_steps, ob.total_steps
        );
    }
    out.push_str("</div>");

    // Scrollable navigation body (keyboard-scrollable via tabindex="0", WUI-P1-19)
    out.push_str(r#"<div class="eps-sidebar-scroll" data-scroll-key="sidebar" tabindex="0">"#);

    // 2. Projects with human names, subtle presence, clean budgets, and nested swarms (SwarmKey, #83)
    let mut rendered_swarm_keys: BTreeSet<SwarmKey> = BTreeSet::new();
    if !state.projects.is_empty() {
        out.push_str(r#"<section class="eps-sidebar-section eps-projects">"#);
        let _ = write!(
            out,
            r#"<div class="eps-section-head"><span>Projects</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-projects" title="Refresh projects" aria-label="Refresh projects">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="register_project" title="Register project" aria-label="Register project">{}</button></div></div>"#,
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
        let is_active = state.active_view == WebView::Transcript
            && state.active_session_id.as_ref() == Some(&ua.session_id);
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
    let esc_sub = escape_html(&subtitle);
    let _ = write!(
        out,
        r#"<div class="eps-ua-wrap"><button type="button" class="eps-ua-card{active_cls}" data-action="open-user-agent" title="Chief of Staff — {esc_sub}"><span class="eps-ua-icon">{}</span><span class="eps-nav-item-text"><span class="eps-nav-title" title="Chief of Staff">Chief of Staff</span><span class="eps-nav-sub" title="{esc_sub}">{esc_sub}</span></span><span class="eps-presence-dot {presence_cls}" aria-hidden="true"></span></button></div>"#,
        icons::SPARKLE,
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
        r#"<div class="eps-inbox-shortcut-wrap"><button type="button" class="eps-inbox-shortcut{active_cls}{pending_cls}" data-action="open-inbox" title="Attention Inbox ({pending} pending)"><span class="eps-inbox-ico">{}</span><span class="eps-nav-title" title="Attention Inbox">Attention Inbox</span><span class="{badge_cls}">{pending}</span></button></div>"#,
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
    let esc_proj_title = escape_html(&proj.title);
    let _ = write!(
        out,
        r#"<span class="eps-project-name">{}<span class="eps-project-title" title="{esc_proj_title}">{esc_proj_title}</span></span>"#,
        icons::FOLDER,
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
    let expanded_attr = if collapsed { "false" } else { "true" };
    let unread = state.swarm_unread_mentions_for_key(&sw_key);
    let display_title = if sw.title.is_empty() {
        sw.swarm_id.as_str()
    } else {
        sw.title.as_str()
    };
    let esc_title = escape_html(display_title);
    let swarm_dot = swarm_presence_class(state, &sw_key);

    let roster_opt = state.swarm_rosters.get(&sw_key).or_else(|| {
        state
            .swarm_roster
            .as_ref()
            .filter(|_| state.active_swarm_key().as_ref() == Some(&sw_key))
    });

    // Compute visible worker rows up front so we guarantee strictly one `.is-active` highlight (WUI-P1-01).
    let worker_view_allows_active = state.active_view == WebView::Transcript
        || (state.active_view == WebView::Swarm && state.swarm_tab == SwarmTab::Chat);
    let active_peer_matches =
        state.remote_session_view.as_ref().map(|r| &r.peer_id) == sw_key.host_peer.as_ref();
    let show_retired = state.show_retired_workers.contains(&sw_key);

    let rows = if !collapsed {
        roster_opt
            .map(|r| state.build_swarm_tree_rows_for(r))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let (active_rows, retired_rows) = state.partition_swarm_tree_rows(&rows);
    let visible_rows: Vec<&_> = if show_retired {
        rows.iter().collect()
    } else {
        active_rows
    };
    let has_visible_active_worker = worker_view_allows_active
        && active_peer_matches
        && visible_rows
            .iter()
            .any(|row| state.active_session_id.as_ref() == Some(&row.session_id));

    let is_head_active = state.active_view == WebView::Swarm
        && state.active_swarm_key().as_ref() == Some(&sw_key)
        && !(state.swarm_tab == SwarmTab::Chat && has_visible_active_worker);
    let active_cls = if is_head_active { " is-active" } else { "" };

    // Unified active count (Working | Waiting) with active/retired tooltip (WUI-P1-02).
    let (count_display, count_title) = if let Some(roster) = roster_opt {
        let active_count = state.swarm_active_member_count(&sw_key);
        let retired_count = roster.members.len().saturating_sub(active_count);
        (
            active_count,
            format!("{active_count} active · {retired_count} retired"),
        )
    } else {
        (sw.member_count, format!("{} members", sw.member_count))
    };

    out.push_str(r#"<div class="eps-swarm-group">"#);
    let _ = write!(
        out,
        r#"<div class="eps-swarm-group-head{active_cls}"><button type="button" class="eps-icon-btn eps-icon-btn-xs eps-swarm-chevron" data-action="toggle-swarm-group" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="{expanded_attr}" aria-label="Toggle swarm {esc_title}">{}</button><button type="button" class="eps-swarm-group-btn" data-action="open-swarm" data-swarm-id="{sid}"{host_peer_attr} title="{esc_title}"><span class="eps-presence-dot {swarm_dot}" aria-hidden="true"></span><span class="eps-nav-title" title="{esc_title}">{esc_title}</span></button>"#,
        if collapsed {
            icons::CHEVRON_RIGHT
        } else {
            icons::CHEVRON_DOWN
        },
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
        r#"<span class="eps-count-subtle eps-tabular" title="{}">{count_display}</span>"#,
        escape_html(&count_title)
    );
    if unread > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-unread-badge eps-tabular" title="Unread mentions">@{unread}</span>"#
        );
    }
    out.push_str("</div>");

    if !collapsed && !rows.is_empty() {
        if !visible_rows.is_empty() {
            out.push_str(r#"<ul class="eps-agent-tree">"#);
            for row in visible_rows {
                let mname = escape_html(&row.name);
                let is_live = worker_view_allows_active
                    && active_peer_matches
                    && state.active_session_id.as_ref() == Some(&row.session_id);
                let row_active = if is_live { " is-active" } else { "" };
                let retired_cls = if matches!(row.state, MemberState::Stopped | MemberState::Killed)
                {
                    " is-retired"
                } else {
                    ""
                };
                let dot_cls = member_dot_class(row.state);
                let m_unread = state.worker_unread_mentions_for_key(&sw_key, &row.name);
                let clamped_depth = row.depth.min(4);
                let _ = write!(
                    out,
                    r#"<li><button type="button" class="eps-agent-node{row_active}{retired_cls}" data-depth="{clamped_depth}" data-action="jump-worker" data-swarm-id="{sid}"{host_peer_attr} data-member="{mname}" title="{mname} ({})"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-agent-name" title="{mname}">{mname}</span>"#,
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
            let retired_expanded = if show_retired { "true" } else { "false" };
            let _ = write!(
                out,
                r#"<div class="eps-retired-toggle-wrap"><button type="button" class="eps-retired-toggle eps-tabular" data-action="toggle-retired-workers" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="{retired_expanded}">{verb} {retired_count} retired</button></div>"#
            );
        }
    }
    out.push_str("</div>");
}

use epsilon_ui_model::{is_reflection_session, sanitize_human_label};

fn session_activity_rank(state: SessionState) -> u8 {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => 0,
        SessionState::Waiting => 1,
        SessionState::Idle => 2,
    }
}

fn render_solo_session_row(
    state: &WebUiState,
    s: &WebSessionSummary,
    allow_promote: bool,
    out: &mut String,
) {
    let sid = escape_html(s.session_id.as_str());
    let is_active = state.active_view == WebView::Transcript
        && state.remote_session_view.is_none()
        && state.active_session_id.as_ref() == Some(&s.session_id);
    let active = if is_active { " is-active" } else { "" };
    let title = s.title.as_deref().unwrap_or(s.session_id.as_str());
    let esc_title = escape_html(title);
    let sub_path = short_path(&s.workspace_path, s.session_id.as_str());
    let esc_sub = escape_html(&sub_path);
    let dot_cls = session_dot_class(s.state);

    // Format concise timestamp when session metadata exposes `created_at_ms` (WUI-P1-15).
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
        r#"<button type="button" class="eps-nav-item eps-session-row{active}" data-action="open-session" data-session-id="{sid}" title="{esc_title}"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-item-text"><span class="eps-nav-title" title="{esc_title}">{esc_title}</span><span class="eps-nav-sub" title="{esc_sub}">{esc_sub}</span></span>{ts_html}</button>"#,
    );
    if allow_promote {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-promote-btn" data-action="open-promote-modal" data-session-id="{sid}" title="Promote solo session to a Swarm">{} Promote</button>"#,
            icons::PROMOTE
        );
    }
    out.push_str("</li>");
}

fn render_solo_sessions_section(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-sidebar-section eps-sessions">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Solo Sessions</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-sessions" title="Refresh sessions" aria-label="Refresh sessions">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="new_session" title="New session" aria-label="New session">{}</button></div></div>"#,
        icons::REFRESH,
        icons::PLUS
    );

    let mut human_solo: Vec<&WebSessionSummary> = Vec::new();
    let mut reflection_sessions: Vec<&WebSessionSummary> = Vec::new();
    for s in &state.sessions {
        if s.swarm_id.is_some()
            || state
                .user_agent
                .as_ref()
                .is_some_and(|ua| ua.session_id == s.session_id)
        {
            continue;
        }
        if is_reflection_session(s) {
            reflection_sessions.push(s);
        } else {
            human_solo.push(s);
        }
    }

    // Sort human solo sessions with active sessions first and newest session IDs first (WUI-P0-08).
    human_solo.sort_by(|a, b| {
        session_activity_rank(a.state)
            .cmp(&session_activity_rank(b.state))
            .then_with(|| b.session_id.as_str().cmp(a.session_id.as_str()))
    });
    reflection_sessions.sort_by(|a, b| b.session_id.as_str().cmp(a.session_id.as_str()));

    // Never fall back to dumping all swarm workers when 0 human solo sessions exist (WUI-P0-08).
    if human_solo.is_empty() {
        out.push_str(r#"<div class="eps-sidebar-empty">No solo sessions</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-nav-list eps-session-list">"#);
        for s in human_solo {
            render_solo_session_row(state, s, true, out);
        }
        out.push_str("</ul>");
    }

    if !reflection_sessions.is_empty() {
        let expanded = if state.show_reflections {
            "true"
        } else {
            "false"
        };
        let chevron = if state.show_reflections {
            icons::CHEVRON_DOWN
        } else {
            icons::CHEVRON_RIGHT
        };
        let _ = write!(
            out,
            r#"<div class="eps-reflections-wrap"><button type="button" class="eps-reflections-toggle" data-action="toggle-reflections" aria-expanded="{expanded}"><span>Background reflections ({})</span>{chevron}</button>"#,
            reflection_sessions.len()
        );
        if state.show_reflections {
            out.push_str(r#"<ul class="eps-nav-list eps-session-list eps-reflections-list">"#);
            for s in reflection_sessions {
                // Never expose Promote action on background self-reflect sessions (WUI-P1-04).
                render_solo_session_row(state, s, false, out);
            }
            out.push_str("</ul>");
        }
        out.push_str("</div>");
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        GatewayNodeSnapshot, ModelConfig, NodeCapabilities, PeerId, SessionId, SessionMeta,
        SwarmId, SwarmMember, SwarmRoster, TransportPath, UserAgentRecord, WorkspaceMode,
    };

    use super::*;
    use crate::state::SwarmKey;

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
            },
            WebSessionSummary {
                session_id: SessionId::from("refl_sess-abc"),
                title: Some("self-reflect: sess-abc".to_owned()),
                workspace_path: "/tmp/repo".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: None,
                agent_name: Some("self-reflect".to_owned()),
            },
            WebSessionSummary {
                session_id: SessionId::from("sess-refl-2"),
                title: Some("self-reflect: sess-def".to_owned()),
                workspace_path: "/tmp/repo".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: None,
                agent_name: None,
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

        // 1. Inbox view: ONLY Attention Inbox is .is-active
        state.active_view = WebView::Inbox;
        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-inbox-shortcut is-active""#));
        // Primary cluster pinned ABOVE .eps-sidebar-scroll
        let primary_pos = html.find(r#"class="eps-sidebar-primary""#).unwrap();
        let scroll_pos = html.find(r#"class="eps-sidebar-scroll""#).unwrap();
        assert!(primary_pos < scroll_pos);
        assert!(
            html.contains(r#"class="eps-sidebar-scroll" data-scroll-key="sidebar" tabindex="0""#)
        );
        // Unified active count (2 active, 3 retired)
        assert!(html.contains(r#"title="2 active · 3 retired">2</span>"#));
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
