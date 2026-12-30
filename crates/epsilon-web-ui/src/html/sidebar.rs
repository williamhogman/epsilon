//! Calm chat-first left navigation sidebar driven directly by canonical Layer-5
//! [`SidebarTreeView`]: quiet `⌘K` Command Palette trigger, one-click `"Active only"`
//! filter, unified top chats (Chief of Staff + standalone solo chats & swarms),
//! expanded-by-default Projects with collapsed-by-default Swarms and flattened
//! worker trees, and a minimal `Connected · N nodes` footer (`[D72]`).

use std::fmt::Write as _;

use epsilon_proto::{
    AgentDisposition, CosBoundaryPolicy, CrossNodeBudgetSummary, MemberState, PrivacyBoundary,
    ProjectKind, SessionId, SessionState, UserAgentPlacement,
};
use epsilon_ui_model::{
    AgentTreeNodeView, AgentTreeSidebarView, OnboardingView, SidebarFilterMode,
    SidebarProjectGroup, SidebarSwarmNode, SidebarTreeView, SwarmTreeRow, sanitize_human_label,
};
#[cfg(test)]
use epsilon_ui_model::{OnboardingState, SurfaceCapabilities, derive_onboarding_view};

use crate::html::{
    escape_html, format_compact_tokens, member_dot_class, member_state_label, render_tree_guides,
};
use crate::icons;
use crate::state::{WebSessionSummary, WebUiState};
use crate::transport::{ActiveModal, ConnectionStatus, SwarmTab, ThemeMode, WebView};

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

    // Top bar: calm brand lockup + quiet ⌘K Command Palette pill + collapse
    out.push_str(r#"<div class="eps-sidebar-top">"#);
    let _ = write!(
        out,
        r#"<div class="eps-brand-lockup">{}<span class="eps-brand">epsilon</span></div>"#,
        icons::BRAND_MARK
    );
    out.push_str(r#"<div class="eps-sidebar-top-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-kbd-trigger" data-action="open-modal" data-modal="command_palette" title="Command Palette (⌘K)" aria-label="Open Command Palette">{}<kbd>⌘K</kbd></button>"#,
        icons::SEARCH
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn" data-action="toggle-sidebar" title="Collapse sidebar (⌘B)" aria-label="Collapse sidebar">{}</button>"#,
        icons::SIDEBAR
    );
    out.push_str("</div></div>");

    let use_unified_agent_tree = !tree.agent_tree.roots.is_empty()
        && (!state.agent_nodes.is_empty()
            || (state.user_agent.is_none()
                && state.projects.is_empty()
                && state.swarms.is_empty()
                && state.sessions.is_empty()));

    // 1. Quiet One-Click "Active only" Filter Row (+ optional Setup Guide pill)
    render_sidebar_controls(tree, ob, use_unified_agent_tree, out);

    // Scrollable navigation body (keyboard-scrollable via tabindex="0")
    out.push_str(r#"<div class="eps-sidebar-scroll" data-scroll-key="sidebar" tabindex="0">"#);

    let active_only = tree.filter_mode == SidebarFilterMode::Active;

    if use_unified_agent_tree {
        render_agent_tree_sidebar(state, &tree.agent_tree, active_only, out);
        out.push_str("</div>");
        render_sidebar_footer(state, out);
        out.push_str("</aside>");
        return;
    }

    // Legacy 5-bucket fallback (pre-ADR-0028 daemons without hydrated `agent_nodes`)
    // 2. Unified Top Chats List: Chief of Staff + standalone solo chats + standalone swarms
    let top_solo_sessions: &[WebSessionSummary] = if active_only {
        &tree.active_solo_sessions
    } else {
        &tree.solo_sessions
    };
    let top_standalone_swarms: &[SidebarSwarmNode] = if active_only {
        &tree.standalone_active_swarms
    } else {
        &tree.standalone_swarms
    };

    out.push_str(
        r#"<section class="eps-sidebar-section eps-sidebar-top-chats" aria-label="Chats">"#,
    );
    render_chief_of_staff_row(state, tree, out);
    if !top_solo_sessions.is_empty() {
        out.push_str(r#"<ul class="eps-nav-list eps-top-sessions">"#);
        for s in top_solo_sessions {
            render_chat_session_row(state, s, true, out);
        }
        out.push_str("</ul>");
    }
    if !top_standalone_swarms.is_empty() {
        out.push_str(r#"<div class="eps-standalone-swarms">"#);
        for sw in top_standalone_swarms {
            render_sidebar_swarm_node(state, sw, out);
        }
        out.push_str("</div>");
    }
    out.push_str("</section>");

    // 3. Projects Section (expanded by default; filtered cleanly in "Active only" mode)
    let visible_projects: &[SidebarProjectGroup] = if active_only {
        &tree.active_projects
    } else {
        &tree.projects
    };

    if active_only {
        if !visible_projects.is_empty() {
            render_projects_section(state, visible_projects, true, out);
        } else if tree.standalone_active_swarms.is_empty()
            && tree.active_solo_sessions.is_empty()
            && !tree.chief_of_staff_active
        {
            out.push_str(
                r#"<div class="eps-sidebar-empty-active"><span>No agents currently running</span><button type="button" class="eps-link-btn" data-action="toggle-active-only" data-mode="all">Show all</button></div>"#,
            );
        }
    } else if !visible_projects.is_empty() {
        render_projects_section(state, visible_projects, false, out);
    }

    // 4. Folded Background Reflections at bottom of scroll (All mode only)
    if !active_only && !tree.reflection_sessions.is_empty() {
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
            out.push_str(r#"<ul class="eps-nav-list eps-reflections-list">"#);
            for s in &tree.reflection_sessions {
                // Never expose Promote action on background self-reflect sessions.
                render_chat_session_row(state, s, false, out);
            }
            out.push_str("</ul>");
        }
        out.push_str("</div>");
    }

    out.push_str("</div>");

    // 5. Quiet Sidebar Footer: Connected · N nodes pill + Light/Dark Toggle
    render_sidebar_footer(state, out);

    out.push_str("</aside>");
}

pub(crate) fn disposition_badge_meta(
    disposition: &AgentDisposition,
) -> (&'static str, &'static str, &'static str, &'static str) {
    match disposition {
        AgentDisposition::Working => ("working", "Working", "eps-disp-working", "dot-working"),
        AgentDisposition::Waiting { .. } => {
            ("waiting", "Waiting", "eps-disp-waiting", "dot-waiting")
        }
        AgentDisposition::Blocked { .. } => {
            ("blocked", "Blocked", "eps-disp-blocked", "dot-waiting")
        }
        AgentDisposition::Idle { .. } => ("idle", "Idle", "eps-disp-idle", "dot-muted"),
        AgentDisposition::Faulted { .. } => {
            ("faulted", "Faulted", "eps-disp-faulted", "dot-danger")
        }
        AgentDisposition::Stopped { .. } => ("stopped", "Stopped", "eps-disp-stopped", "dot-muted"),
        AgentDisposition::Killed { .. } => ("killed", "Killed", "eps-disp-killed", "dot-danger"),
    }
}

fn agent_subtree_has_active(node: &AgentTreeNodeView) -> bool {
    if node.is_active || node.disposition.is_working() {
        return true;
    }
    node.children.iter().any(agent_subtree_has_active)
}

/// Render PR 4's unified recursive [`AgentTreeSidebarView`] (ADR 0028), replacing the legacy
/// 5-bucket sidebar boilerplate whenever canonical `agent_tree` nodes are populated.
pub(crate) fn render_agent_tree_sidebar(
    state: &WebUiState,
    agent_tree: &AgentTreeSidebarView,
    active_only: bool,
    out: &mut String,
) {
    // Canonical Route 1: Attention Inbox shortcut
    let inbox_active = state.active_view == WebView::Inbox;
    let inbox_cls = if inbox_active { " is-active" } else { "" };
    let inbox_aria = if inbox_active { "true" } else { "false" };
    out.push_str(
        r#"<section class="eps-sidebar-section eps-agent-tree-inbox-nav" aria-label="Attention Inbox">"#,
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-nav-item eps-chat-row{inbox_cls}" data-action="open-inbox" aria-current="{inbox_aria}"><span class="eps-row-chevron-spacer" aria-hidden="true"></span><span class="eps-nav-title">Inbox</span>"#
    );
    if agent_tree.unread_inbox_count > 0 {
        let n = agent_tree.unread_inbox_count;
        let _ = write!(
            out,
            r#"<span class="eps-inbox-count-pill eps-tabular" title="{n} open inbox items">{n}</span>"#
        );
    }
    out.push_str("</button></section>");

    // Canonical Route 2: Recursive AgentTree hierarchy
    out.push_str(
        r#"<section class="eps-sidebar-section eps-agent-tree-section" aria-label="Agent Tree">"#,
    );
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Agents</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="spawn_agent" title="Spawn Agent" aria-label="Spawn Agent">{}</button></div></div>"#,
        icons::PLUS
    );

    let visible_roots: Vec<&AgentTreeNodeView> = agent_tree
        .roots
        .iter()
        .filter(|root| !active_only || agent_subtree_has_active(root))
        .collect();

    if visible_roots.is_empty() {
        if active_only {
            out.push_str(
                r#"<div class="eps-sidebar-empty-active"><span>No agents currently running</span><button type="button" class="eps-link-btn" data-action="toggle-active-only" data-mode="all">Show all</button></div>"#,
            );
        } else {
            out.push_str(r#"<div class="eps-empty-inline">No agents in tree.</div>"#);
        }
    } else {
        out.push_str(r#"<ul class="eps-agent-tree-list" role="tree" aria-label="Agent Tree">"#);
        for root in visible_roots {
            render_agent_tree_node_view(
                root,
                agent_tree.selected_node_id.as_ref(),
                active_only,
                agent_tree.unread_inbox_count,
                out,
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

/// Recursive renderer for a single [`AgentTreeNodeView`] and its uncollapsed children (ADR 0028).
/// Strictly XSS-safe (`escape_html` on every user/agent string) and CSP-clean (zero `style=`).
pub(crate) fn render_agent_tree_node_view(
    node: &AgentTreeNodeView,
    selected_node_id: Option<&epsilon_proto::AgentId>,
    active_only: bool,
    unread_inbox_count: usize,
    out: &mut String,
) {
    if active_only && !agent_subtree_has_active(node) {
        return;
    }

    let id_esc = escape_html(node.id.as_str());
    let path_esc = escape_html(&node.path);
    let label_raw = if node.label.trim().is_empty() {
        node.slug.as_str()
    } else {
        node.label.as_str()
    };
    let label_esc = escape_html(label_raw);
    let sid_esc = escape_html(node.session_id.as_str());
    let has_children = !node.children.is_empty();
    let is_selected = selected_node_id == Some(&node.id);
    let active_cls = if is_selected { " is-active" } else { "" };
    let aria_current = if is_selected { "true" } else { "false" };
    let archived_cls = if node.archived { " is-archived" } else { "" };
    let (disp_slug, disp_label, disp_cls, dot_cls) = disposition_badge_meta(&node.disposition);
    let title_esc = escape_html(&format!("{} ({}) · {}", label_raw, node.path, disp_label));

    let expanded_attr = if has_children {
        if node.collapsed {
            r#" aria-expanded="false""#
        } else {
            r#" aria-expanded="true""#
        }
    } else {
        ""
    };

    let _ = write!(
        out,
        r#"<li class="eps-agent-tree-item{archived_cls}" role="treeitem"{expanded_attr} data-node-id="{id_esc}" data-agent-path="{path_esc}" data-depth="{}">"#,
        node.depth
    );
    let _ = write!(
        out,
        r#"<div class="eps-agent-tree-row{active_cls}" data-depth="{}">"#,
        node.depth
    );

    // Indentation rails via CSP-clean CSS spans (zero inline style=)
    if node.depth > 0 {
        out.push_str(r#"<span class="eps-tree-guides" aria-hidden="true">"#);
        for _ in 0..node.depth {
            out.push_str(r#"<span class="eps-tree-rail is-pipe"></span>"#);
        }
        out.push_str("</span>");
    }

    // Expand/collapse chevron dispatching ToggleAgentNodeCollapsed
    if has_children {
        let chevron = if node.collapsed {
            icons::CHEVRON_RIGHT
        } else {
            icons::CHEVRON_DOWN
        };
        let btn_expanded = if node.collapsed { "false" } else { "true" };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-agent-chevron-btn" data-action="toggle-agent-node" data-node-id="{id_esc}" aria-expanded="{btn_expanded}" aria-label="Toggle {label_esc} children">{chevron}</button>"#
        );
    } else {
        out.push_str(r#"<span class="eps-row-chevron-spacer" aria-hidden="true"></span>"#);
    }

    // Node selection button dispatching SelectAgentNode
    let _ = write!(
        out,
        r#"<button type="button" class="eps-nav-item eps-agent-tree-btn{active_cls}" data-action="select-agent-node" data-node-id="{id_esc}" data-session-id="{sid_esc}" data-agent-path="{path_esc}" aria-current="{aria_current}" title="{title_esc}">"#
    );
    let _ = write!(
        out,
        r#"<span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-agent-label">{label_esc}</span><span class="eps-agent-path">{path_esc}</span>"#
    );
    let _ = write!(
        out,
        r#"<span class="eps-pill eps-disposition-badge {disp_cls}" data-disposition="{disp_slug}">{disp_label}</span>"#
    );

    match node.privacy {
        PrivacyBoundary::Sealed => {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-sealed" data-privacy="sealed" title="Sealed privacy boundary">{}<span>Sealed</span></span>"#,
                icons::LOCK
            );
        }
        PrivacyBoundary::OwnerPrivate => {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-owner-private" data-privacy="owner_private" title="OwnerPrivate privacy boundary">{}<span>OwnerPrivate</span></span>"#,
                icons::LOCK
            );
        }
        PrivacyBoundary::Standard => {}
    }

    if node.has_memory {
        out.push_str(
            r#"<span class="eps-pill eps-pill-memory" data-indicator="memory" title="Private MEMORY.md enabled">MEM</span>"#,
        );
    }
    if node.board_scope_id.is_some() {
        out.push_str(
            r#"<span class="eps-pill eps-pill-board" data-indicator="board" title="Board attached">BOARD</span>"#,
        );
    }
    if node.unread_mentions > 0 {
        let n = node.unread_mentions;
        let _ = write!(
            out,
            r#"<span class="eps-inbox-count-pill eps-tabular" title="{n} unread mentions">{n}</span>"#
        );
    } else if node.is_root && unread_inbox_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-inbox-count-pill eps-tabular" title="{unread_inbox_count} open inbox items">{unread_inbox_count}</span>"#
        );
    }
    out.push_str("</button>");

    // Quick + Spawn Child action
    let proj_attr = node
        .project
        .as_ref()
        .map(|p| format!(r#" data-project-slug="{}""#, escape_html(p.as_str())))
        .unwrap_or_default();
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-agent-spawn-btn" data-action="open-spawn-child" data-parent-id="{path_esc}"{proj_attr} title="Spawn child under {path_esc}" aria-label="Spawn child under {path_esc}">{}</button>"#,
        icons::PLUS
    );
    out.push_str("</div>");

    // Recurse into children only when expanded
    if has_children && !node.collapsed {
        let visible_children: Vec<&AgentTreeNodeView> = node
            .children
            .iter()
            .filter(|c| !active_only || agent_subtree_has_active(c))
            .collect();
        if !visible_children.is_empty() {
            out.push_str(r#"<ul class="eps-agent-tree-children" role="group">"#);
            for child in visible_children {
                render_agent_tree_node_view(
                    child,
                    selected_node_id,
                    active_only,
                    unread_inbox_count,
                    out,
                );
            }
            out.push_str("</ul>");
        }
    }

    out.push_str("</li>");
}

fn render_sidebar_controls(
    tree: &SidebarTreeView,
    ob: &OnboardingView,
    use_unified_agent_tree: bool,
    out: &mut String,
) {
    let is_active = tree.filter_mode == SidebarFilterMode::Active;
    let is_active_cls = if is_active { " is-active" } else { "" };
    let next_mode = if is_active { "all" } else { "active" };
    let pressed = if is_active { "true" } else { "false" };
    let running_count = if use_unified_agent_tree {
        tree.agent_tree.active_nodes
    } else {
        tree.running_agents_total
    };

    out.push_str(r#"<div class="eps-sidebar-controls">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-active-filter-btn{is_active_cls}" data-action="toggle-active-only" data-mode="{next_mode}" aria-pressed="{pressed}"><span class="eps-dot dot-working" aria-hidden="true"></span><span>Active only</span>"#
    );
    if running_count > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-active-filter-count eps-tabular">{running_count}</span>"#
        );
    }
    out.push_str("</button>");
    let (modal_kind, btn_title) = if use_unified_agent_tree {
        ("spawn_agent", "Spawn agent")
    } else {
        ("new_session", "New chat")
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="{modal_kind}" title="{btn_title}" aria-label="{btn_title}">{}</button>"#,
        icons::PLUS
    );
    out.push_str("</div>");

    if !ob.onboarding_complete {
        let _ = write!(
            out,
            r#"<div class="eps-sidebar-setup-wrap"><button type="button" class="eps-setup-pill" data-action="onboarding-reopen" title="Open Setup Guide">{}<span>Setup Guide</span><span class="eps-tabular">{}/{}</span></button></div>"#,
            icons::SLIDERS,
            ob.completed_steps,
            ob.total_steps
        );
    }
}

fn render_projects_section(
    state: &WebUiState,
    projects: &[SidebarProjectGroup],
    active_only: bool,
    out: &mut String,
) {
    out.push_str(r#"<section class="eps-sidebar-section eps-projects">"#);
    let _ = write!(
        out,
        r#"<div class="eps-section-head"><span>Projects</span><div class="eps-section-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-projects" title="Refresh projects" aria-label="Refresh projects">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="open-modal" data-modal="register_project" title="Register project" aria-label="Register project">{}</button></div></div>"#,
        icons::REFRESH,
        icons::PLUS
    );
    out.push_str(r#"<div class="eps-project-tree">"#);
    for proj in projects {
        render_project_group(state, proj, active_only, out);
    }
    out.push_str("</div></section>");
}

fn local_session_selected(state: &WebUiState, sid: &SessionId) -> bool {
    state.active_view == WebView::Transcript
        && state.remote_session_view.is_none()
        && state.active_session_id.as_ref() == Some(sid)
}

fn chat_session_dot_class(state: SessionState) -> &'static str {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => {
            "dot-working"
        }
        SessionState::Waiting | SessionState::Idle => "dot-muted",
    }
}

fn render_chief_of_staff_row(state: &WebUiState, tree: &SidebarTreeView, out: &mut String) {
    let mut title = "Chief of Staff".to_owned();
    let cos_chat_selected = if let Some(ua) = &tree.user_agent {
        let UserAgentPlacement::Pinned { server_id } = &ua.placement;
        let placement = sanitize_human_label(server_id.as_str(), "Personal device");
        let _ = write!(title, " · {placement}");
        local_session_selected(state, &ua.session_id)
    } else {
        state.active_view == WebView::Transcript
            && state.remote_session_view.is_none()
            && state
                .session_meta
                .as_ref()
                .and_then(|m| m.agent_name.as_deref())
                == Some("user-agent")
    };
    let selected = cos_chat_selected || state.active_view == WebView::Inbox;
    let active = if selected { " is-active" } else { "" };
    let dot_cls = if tree.chief_of_staff_active {
        "dot-working"
    } else {
        "dot-muted"
    };
    if tree.chief_of_staff_active {
        title.push_str(" · Working");
    }
    let title_esc = escape_html(&title);
    let session_attr = tree.user_agent.as_ref().map_or_else(String::new, |ua| {
        format!(
            r#" data-session-id="{}""#,
            escape_html(ua.session_id.as_str())
        )
    });
    let _ = write!(
        out,
        r#"<div class="eps-chat-row-li"><button type="button" class="eps-nav-item eps-chat-row{active}" data-action="open-user-agent"{session_attr} title="{title_esc}" aria-current="{selected}"><span class="eps-row-chevron-spacer" aria-hidden="true"></span><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-title">Chief of Staff</span>"#
    );
    if tree.inbox_badge_count > 0 {
        let n = tree.inbox_badge_count;
        let _ = write!(
            out,
            r#"<span class="eps-inbox-count-pill eps-tabular" title="{n} open inbox items">{n}</span>"#
        );
    }
    out.push_str("</button></div>");
}

fn render_project_group(
    state: &WebUiState,
    proj: &SidebarProjectGroup,
    active_only: bool,
    out: &mut String,
) {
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

    // Project Header Row: split into (1) fold/unfold chevron button + (2) project row button
    // opening WebView::Project directly (zero extra tree level for cos.<slug>).
    let project_selected = state.active_view == WebView::Project
        && state.active_project_slug.as_ref() == Some(&proj.slug);
    let project_active_cls = if project_selected { " is-active" } else { "" };
    let project_aria_current = if project_selected { "true" } else { "false" };
    let project_icon = match proj.kind {
        ProjectKind::Area => icons::LAYERS,
        ProjectKind::Repo => icons::FOLDER,
    };

    out.push_str(r#"<div class="eps-project-head">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-project-chevron-btn" data-action="toggle-project-group" data-project-slug="{slug_esc}" aria-expanded="{expanded_attr}" aria-label="Toggle {name_esc} swarms" title="Fold or unfold {name_esc}">{chevron}</button>"#
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-project-row{project_active_cls}" data-action="open-project" data-project-slug="{slug_esc}" aria-current="{project_aria_current}" title="{head_title_esc}"><span class="eps-project-folder" aria-hidden="true">{project_icon}</span><span class="eps-project-title">{name_esc}</span>"#
    );
    if proj.boundary == CosBoundaryPolicy::Sealed {
        let _ = write!(
            out,
            r#"<span class="eps-project-lock" title="Sealed — hidden from Global Chief of Staff" aria-label="Sealed project">{}</span>"#,
            icons::LOCK
        );
    }
    if proj.cos_enabled && !proj.pinned_node_online && proj.pinned_node_label.is_some() {
        let node_lbl = proj.pinned_node_label.as_deref().unwrap_or("remote node");
        let _ = write!(
            out,
            r#"<span class="eps-dot dot-waiting eps-project-offline-dot" title="{} · offline (read-only)" aria-label="Pinned node offline"></span>"#,
            escape_html(node_lbl)
        );
    } else if proj.cos_active {
        out.push_str(
            r#"<span class="eps-dot dot-working eps-project-cos-dot" title="Project Chief of Staff working" aria-hidden="true"></span>"#,
        );
    }
    if proj.inbox_badge_count > 0 {
        let n = proj.inbox_badge_count;
        let _ = write!(
            out,
            r#"<span class="eps-inbox-count-pill eps-tabular" title="{n} open project inbox items">{n}</span>"#
        );
    }
    out.push_str("</button>");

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
            r#"<span class="eps-active-pill eps-tabular" title="{} active">{} active</span>"#,
            proj.active_agent_count, proj.active_agent_count
        );
    }
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-project-add-btn" data-action="open-modal" data-modal="new_swarm" data-project-slug="{slug_esc}" title="New swarm in {name_esc}" aria-label="New swarm in {name_esc}">{}</button>"#,
        icons::PLUS
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-project-chat-btn" data-action="open-modal" data-modal="new_session" data-project-slug="{slug_esc}" title="New chat in {name_esc}" aria-label="New chat in {name_esc}">{}</button>"#,
        icons::CHAT
    );
    out.push_str("</div></div>");

    // Expanded Project Body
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

        let swarms: &[SidebarSwarmNode] = if active_only {
            &proj.active_swarms
        } else {
            &proj.swarms
        };

        if !swarms.is_empty() {
            out.push_str(r#"<div class="eps-project-swarms">"#);
            for sw in swarms {
                render_sidebar_swarm_node(state, sw, out);
            }
            out.push_str("</div>");
        }

        if !proj.sessions.is_empty() {
            out.push_str(r#"<ul class="eps-nav-list eps-project-sessions">"#);
            for s in &proj.sessions {
                render_chat_session_row(state, s, true, out);
            }
            out.push_str("</ul>");
        }

        if swarms.is_empty() && proj.sessions.is_empty() {
            out.push_str(r#"<div class="eps-project-empty">No chats or swarms yet</div>"#);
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
    } else {
        "is-idle"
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

    let viewing_non_swarm_session = state.active_view == WebView::Transcript
        && (state.active_session_id.as_ref().is_some_and(|sid| {
            (state.remote_session_view.is_none() && state.is_user_agent_session(sid))
                || state
                    .sessions
                    .iter()
                    .any(|s| &s.session_id == sid && s.swarm_id.is_none())
        }) || state
            .session_meta
            .as_ref()
            .is_some_and(|m| m.swarm_id.is_none()));
    let in_this_swarm = state.active_view != WebView::Inbox
        && state.active_view != WebView::Project
        && !viewing_non_swarm_session
        && state.active_swarm_key().as_ref() == Some(sw_key);
    let is_head_active = in_this_swarm && !has_visible_active_worker;
    let active_cls = if is_head_active { " is-active" } else { "" };
    let idle_swarm_cls = if !sw.is_active { " is-idle" } else { "" };

    let has_children =
        sw.child_worker_count > 0 || !sw.visible_rows.is_empty() || sw.hidden_retired_count > 0;

    let _ = write!(out, r#"<div class="eps-swarm-group{idle_swarm_cls}">"#);
    let _ = write!(
        out,
        r#"<div class="eps-swarm-group-head eps-chat-row{active_cls}">"#
    );
    if has_children {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-icon-btn-xs eps-swarm-chevron" data-action="toggle-swarm-group" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="{expanded_attr}" aria-label="Toggle swarm {esc_title}">{}</button>"#,
            if sw.collapsed {
                icons::CHEVRON_RIGHT
            } else {
                icons::CHEVRON_DOWN
            }
        );
    } else {
        out.push_str(r#"<span class="eps-row-chevron-spacer" aria-hidden="true"></span>"#);
    }
    let _ = write!(
        out,
        r#"<button type="button" class="eps-swarm-group-btn" data-action="open-swarm" data-swarm-id="{sid}"{host_peer_attr} title="{esc_title}"><span class="eps-presence-dot {swarm_dot}" aria-hidden="true"></span><span class="eps-nav-title" title="{esc_title}">{esc_title}</span></button>"#
    );
    if let Some(host_lbl) = &sw.host_label {
        let label = sanitize_human_label(host_lbl, "remote");
        let esc_label = escape_html(&label);
        let _ = write!(
            out,
            r#"<span class="eps-node-pill" title="Hosted on {esc_label}">{esc_label}</span>"#
        );
    }
    if sw.working_count > 0 {
        let n = sw.working_count;
        let _ = write!(
            out,
            r#"<span class="eps-running-count eps-tabular" title="{n} running">{n}</span>"#
        );
    }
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

        let inactive_total = sw
            .visible_rows
            .iter()
            .filter(|r| r.state != MemberState::Working)
            .count();
        if !sw.show_retired_workers && sw.hidden_retired_count > 0 {
            let n = sw.hidden_retired_count;
            let noun = if n == 1 { "agent" } else { "agents" };
            let _ = write!(
                out,
                r#"<div class="eps-inactive-toggle-wrap"><button type="button" class="eps-inactive-toggle eps-tabular" data-action="toggle-retired-workers" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="false">… Show {n} inactive {noun}</button></div>"#
            );
        } else if sw.show_retired_workers && inactive_total > 0 {
            let noun = if inactive_total == 1 {
                "agent"
            } else {
                "agents"
            };
            let _ = write!(
                out,
                r#"<div class="eps-inactive-toggle-wrap"><button type="button" class="eps-inactive-toggle eps-tabular" data-action="toggle-retired-workers" data-swarm-id="{sid}"{host_peer_attr} aria-expanded="true">Hide {inactive_total} inactive {noun}</button></div>"#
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

fn render_chat_session_row(
    state: &WebUiState,
    s: &WebSessionSummary,
    allow_promote: bool,
    out: &mut String,
) {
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
    let dot_cls = chat_session_dot_class(s.state);

    out.push_str(r#"<li class="eps-session-li eps-chat-row-li">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-nav-item eps-chat-row{active}" data-action="open-session" data-session-id="{sid}" title="{esc_title}" aria-current="{is_active}"><span class="eps-row-chevron-spacer" aria-hidden="true"></span><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-nav-title" title="{esc_title}">{esc_title}</span>"#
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
    if allow_promote && !is_remote {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-promote-btn" data-action="open-promote-modal" data-session-id="{sid}" title="Promote chat to a Swarm">{}<span class="eps-sr-only">Promote to Swarm</span></button>"#,
            icons::PROMOTE
        );
    }
    out.push_str("</li>");
}

fn render_sidebar_footer(state: &WebUiState, out: &mut String) {
    let (status_tone, status_label) = match &state.connection {
        ConnectionStatus::Connected => ("is-online", "Connected"),
        ConnectionStatus::Connecting => ("is-warn", "Connecting"),
        ConnectionStatus::Reconnecting { .. } => ("is-warn", "Reconnecting"),
        ConnectionStatus::Disconnected { .. } => ("is-offline", "Offline"),
    };
    let online_nodes = state.mesh_nodes.iter().filter(|n| n.online).count();
    let node_count = if online_nodes > 0 {
        online_nodes
    } else {
        state.mesh_nodes.len()
    };
    let nodes_active = if matches!(
        state.active_modal,
        ActiveModal::Nodes | ActiveModal::PairMobile
    ) {
        " is-active"
    } else {
        ""
    };
    let (theme_icon, theme_label) = match state.theme {
        ThemeMode::Dark => (icons::SUN, "Switch to Light Mode"),
        ThemeMode::Light => (icons::MOON, "Switch to Dark Mode"),
    };

    let status_aria = if node_count > 0 {
        let noun = if node_count == 1 { "node" } else { "nodes" };
        format!("{status_label} · {node_count} {noun} — Nodes & Devices")
    } else {
        format!("{status_label} — Nodes & Devices")
    };
    out.push_str(r#"<footer class="eps-sidebar-footer">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-status-pill {status_tone}{nodes_active}" data-action="open-modal" data-modal="nodes" title="Nodes &amp; Devices" aria-label="{}"><span class="eps-status-dot" aria-hidden="true"></span><span class="eps-status-label">{status_label}</span>"#,
        escape_html(&status_aria)
    );
    if node_count > 0 {
        let noun = if node_count == 1 { "node" } else { "nodes" };
        let _ = write!(
            out,
            r#"<span class="eps-status-meta eps-tabular">· {node_count} {noun}</span>"#
        );
    }
    if !state.recent_rpc_errors.is_empty() {
        out.push_str(r#"<span class="eps-status-diag-dot" aria-hidden="true"></span>"#);
    }
    out.push_str("</button>");

    out.push_str(r#"<div class="eps-sidebar-footer-actions">"#);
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
        GatewayNodeSnapshot, ModelConfig, NodeCapabilities, NodeHealthState, PeerId, ProjectRecord,
        ProjectSlug, SessionId, SessionMeta, SessionState, SwarmId, SwarmMember, SwarmRoster,
        TransportPath, UserAgentRecord, WorkspaceMode,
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

        // Zero swarm workers dumped into top chats and zero disjoint "Solo Sessions" chrome!
        assert!(!html.contains("Solo Sessions"));
        assert!(!html.contains("Swarm Worker 1"));
        assert!(html.contains("eps-sidebar-top-chats"));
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
        state.active_swarm_id = Some(sw_id.clone());
        state.active_session_id = Some(SessionId::from("sess-cos"));

        // Swarms default collapsed until expanded!
        let mut collapsed_html = String::new();
        render_sidebar(&state, &mut collapsed_html);
        assert!(collapsed_html.contains(r#"data-action="toggle-swarm-group""#));
        assert!(collapsed_html.contains(r#"aria-expanded="false""#));
        assert!(!collapsed_html.contains("eps-sidebar-search"));
        assert!(!collapsed_html.contains("eps-inbox-shortcut"));

        // Expand swarm to inspect worker tree & inactive fold row.
        state.expanded_swarms.insert(SwarmKey::local(sw_id));

        // 1. Inbox view: ONLY Chief of Staff row is .is-active; 0 inbox count hides badge pill.
        state.active_view = WebView::Inbox;
        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert!(!html.contains("style=\""));
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(
            r#"class="eps-nav-item eps-chat-row is-active" data-action="open-user-agent""#
        ));
        assert!(
            !html.contains("eps-inbox-count-pill"),
            "inbox badge pill must be hidden when pending count is 0"
        );
        let controls_pos = html.find(r#"class="eps-sidebar-controls""#).unwrap();
        let scroll_pos = html.find(r#"class="eps-sidebar-scroll""#).unwrap();
        assert!(controls_pos < scroll_pos);
        assert!(
            html.contains(r#"class="eps-sidebar-scroll" data-scroll-key="sidebar" tabindex="0""#)
        );
        // Running-only badge (1 Working agent)
        assert!(
            html.contains(
                r#"<span class="eps-running-count eps-tabular" title="1 running">1</span>"#
            )
        );
        // ARIA expanded attributes on disclosure + inactive toggle (1 waiting + 3 stopped/killed = 4 inactive)
        assert!(html.contains(r#"data-action="toggle-swarm-group""#));
        assert!(html.contains(r#"aria-expanded="true""#));
        assert!(html.contains(r#"data-action="toggle-retired-workers""#));
        assert!(html.contains(r#"aria-expanded="false">… Show 4 inactive agents"#));

        // 2. Swarm Board view: ONLY Swarm group head is .is-active
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;
        html.clear();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-swarm-group-head eps-chat-row is-active""#));

        // 3. Worker chat view: ONLY worker row is .is-active
        state.active_view = WebView::Transcript;
        state.active_session_id = Some(SessionId::from("sess-coord"));
        state.session_meta = None;
        html.clear();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-agent-node is-active""#));

        // 4. Solo session view: ONLY unified chat row is .is-active (no ugly two-line path sub)
        state.active_session_id = Some(SessionId::from("sess-solo-1"));
        html.clear();
        render_sidebar(&state, &mut html);
        assert_eq!(html.matches(" is-active").count(), 1);
        assert!(html.contains(r#"class="eps-nav-item eps-chat-row is-active" data-action="open-session" data-session-id="sess-solo-1""#));
        assert!(!html.contains("eps-nav-sub"));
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

        // Default All mode: ALL projects expanded, ALL swarms collapsed, no Idle Projects drawer,
        // no "completed swarms" fold, running-only count (2 Working in UI Tree Craft)!
        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert!(!html.contains("style=\""));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("Dormant Lab"));
        assert!(html.contains("Cold Repo"));
        assert!(html.contains("2 active"));
        assert!(html.contains("UI Tree Craft"));
        assert!(html.contains("Shipped Release"));
        assert!(html.contains("Design polish thread"));
        assert!(!html.contains("Idle Projects"));
        assert!(!html.contains("completed swarm"));
        // Project header passes data-project-slug for both New Swarm and New Chat.
        assert!(html.contains(
            r#"data-action="open-modal" data-modal="new_swarm" data-project-slug="epsilon""#
        ));
        assert!(html.contains(
            r#"data-action="open-modal" data-modal="new_session" data-project-slug="epsilon""#
        ));
        // Swarms default collapsed (worker rows hidden until chevron toggled).
        assert!(!html.contains("web-director"));

        // Expand `sw-craft`: coordinator omitted, `web-director` promoted to depth 0, inactive `css-worker` folded.
        state.expanded_swarms.insert(SwarmKey::local(sw_id.clone()));
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains("web-director"));
        assert!(!html.contains(r#"data-member="coordinator""#));
        assert!(html.contains(r#"… Show 1 inactive agent"#));

        // Show inactive workers -> reveals `css-worker` at depth 1 with crisp CSS tree-rail connectors!
        state.show_retired_workers.insert(SwarmKey::local(sw_id));
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains("css-worker"));
        assert!(html.contains("eps-tree-guides"));
        assert!(html.contains("eps-tree-branch is-last"));
        assert!(html.contains(r#"data-action="toggle-swarm-tree-node""#));
        assert!(html.contains(r#"Hide 1 inactive agent"#));

        // Collapsing `web-director` node hides `css-worker` and renders `+1` pill.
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

        // One-click "Active only" filter hides dormant projects & idle swarms cleanly.
        state.handle_ui_event(
            UiEvent::SetSidebarFilterMode {
                mode: SidebarFilterMode::Active,
            },
            &mut transport,
        );
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains(r#"class="eps-active-filter-btn is-active" data-action="toggle-active-only" data-mode="all" aria-pressed="true""#));
        assert!(html.contains("Epsilon Core"));
        assert!(html.contains("UI Tree Craft"));
        assert!(!html.contains("Shipped Release"));
        assert!(!html.contains("Dormant Lab"));
        assert!(!html.contains("Cold Repo"));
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
            html.contains(r#"data-action="open-modal" data-modal="nodes""#),
            "footer status pill must open Nodes & Devices modal: {html}"
        );
        assert!(
            html.contains(r#"aria-label="Connected · 2 nodes — Nodes &amp; Devices""#),
            "status pill aria-label must preserve visible connected node count: {html}"
        );
        assert!(html.contains(r#"· 2 nodes"#));
        // Devices strip and separate Pair Mobile footer button are removed.
        assert!(!html.contains("eps-devices-strip"));
        assert!(!html.contains(r#"data-modal="pair_mobile""#));
        assert!(!html.contains("eps-status-diag-dot"));

        // Recording a quiet RPC error illuminates the subtle footer diagnostic dot.
        state
            .recent_rpc_errors
            .push_back(crate::state::DiagnosticErrorEntry {
                seq: 1,
                source: "swarm.list".to_owned(),
                code: Some(-32000),
                message: "timeout".to_owned(),
            });
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains("eps-status-diag-dot"));
    }

    #[test]
    fn active_only_empty_state_renders_show_all_action_and_zero_worker_swarm_omits_chevron() {
        let mut state = WebUiState::new();
        state.swarms.push(WebSwarmSummary {
            swarm_id: SwarmId::from("sw-solo"),
            title: "Solo Coord Swarm".to_owned(),
            member_count: 1,
            project: None,
            host_peer: None,
        });
        let mut html = String::new();
        render_sidebar(&state, &mut html);
        assert!(html.contains("Solo Coord Swarm"));
        assert!(!html.contains("eps-swarm-chevron"));
        assert!(html.contains("eps-row-chevron-spacer"));
        assert!(!html.contains("eps-running-count"));
        assert!(!html.contains("eps-presence-dot is-warn"));
        assert!(html.contains("eps-presence-dot is-idle"));

        state.sidebar_filter_mode = SidebarFilterMode::Active;
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(html.contains("No agents currently running"));
        assert!(
            html.contains(r#"data-action="toggle-active-only" data-mode="all">Show all</button>"#)
        );

        // When Chief of Staff is actively running, Active-only mode MUST NOT render the empty-active note.
        state.user_agent = Some(UserAgentRecord {
            session_id: SessionId::from("sess-cos-run"),
            epoch: 1,
            home_dir: "/tmp/ua".to_owned(),
            model: ModelConfig::new("gemini-2.5-pro"),
            placement: UserAgentPlacement::Pinned {
                server_id: "mac".to_owned(),
            },
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_000_000,
        });
        state.sessions.push(WebSessionSummary {
            session_id: SessionId::from("sess-cos-run"),
            title: Some("Chief of Staff".to_owned()),
            workspace_path: "/tmp/ua".to_owned(),
            state: SessionState::Streaming,
            model: None,
            swarm_id: None,
            agent_name: Some("user-agent".to_owned()),
            project_key: None,
            host_peer: None,
        });
        html.clear();
        render_sidebar(&state, &mut html);
        assert!(!html.contains("No agents currently running"));
    }
}
