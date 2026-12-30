//! Pure XSS-safe HTML escaping and minimalist Light/Dark declarative view
//! renderer (`[D55]`, `[D65]`, `[D72]`).
//!
//! Every dynamic value interpolated into text or double-quoted attributes passes
//! through [`escape_html`] (or [`crate::markdown::render_markdown`], which
//! strictly escapes all untrusted text and allows zero raw HTML passthrough).

pub mod artifact_drawer;
pub mod canvas;
pub mod diagnostics;
pub mod onboarding;
pub mod sidebar;
pub mod swarm_inbox;

use std::fmt::Write as _;

use epsilon_proto::{
    ApprovalStatus, MemberState, NodeHealthState, NodeTrustTier, PrivacyBoundary, TokenUsage,
    TransportPath, WorkspaceMode,
};
use epsilon_ui_model::{
    AgentsRosterView, IuiView, ModalView, OnboardingState, OnboardingView, SidebarTreeView,
    SpawnAgentModalState, SurfaceCapabilities, SwarmTreeRow, UiModel, derive_onboarding_view,
    sanitize_human_label,
};

use crate::commands::{PALETTE_MAX_ITEMS, build_palette_items, count_palette_matches};
use crate::icons;
use crate::iui_render;
use crate::markdown::{escape_html_attr, push_escaped};
use crate::state::WebUiState;
use crate::transport::{ActiveModal, ConnectionStatus, ProjectTab, SwarmTab, ThemeMode, WebView};

pub use crate::markdown::escape_html;

/// Render the persistent, honest Trust-Mode Badge (`style-src 'self'` clean: zero inline `style=`).
///
/// For `HostedOriginTrusted`, appends `· Signed vX.Y.Z` or `· Unverified` WITHOUT EVER hiding
/// `Origin-Trusted` (`[D4]` Never Lie).
pub(crate) fn render_trust_mode_badge(state: &WebUiState, out: &mut String) {
    let mode = state.effective_trust_mode();
    let modifier = mode.css_modifier();
    let slug = mode.slug();
    let release_slug = state.pwa_release.slug();
    let label = escape_html(&state.trust_badge_label());
    let title_text = if mode.is_hosted_origin_trusted() {
        format!(
            "{} Release: {}.",
            mode.disclosure_text(),
            state.pwa_release.diagnostic_label()
        )
    } else {
        mode.disclosure_text()
    };
    let title = escape_html_attr(&title_text);
    let _ = write!(
        out,
        r#"<span class="eps-trust-badge {modifier}" data-trust-mode="{slug}" data-release-status="{release_slug}" title="{title}"><span class="eps-trust-dot" aria-hidden="true"></span><span class="eps-trust-label">{label}</span></span>"#
    );
}

/// Render an explicit user-triggered Service Worker upgrade banner when a TOFU-verified newer
/// PWA release epoch has been staged (`style-src 'self'` clean: zero inline `style=`).
pub(crate) fn render_pwa_update_banner(state: &WebUiState, out: &mut String) {
    let Some(ref pending) = state.pending_pwa_update else {
        return;
    };
    let text = escape_html(&pending.banner_text());
    let _ = write!(
        out,
        r#"<div class="eps-pwa-update-banner" role="status" aria-live="polite" data-pwa-update-epoch="{}"><span class="eps-pwa-update-text">{text}</span><button type="button" class="eps-btn eps-btn-primary eps-btn-xs" data-action="activate-pwa-update">Reload to activate</button></div>"#,
        pending.epoch
    );
}

/// Render an explicit origin code-trust disclosure callout when running in `HostedOriginTrusted`
/// mode (used in pairing modals and diagnostics so origin trust is never hidden).
pub(crate) fn render_trust_mode_disclosure(state: &WebUiState, out: &mut String) {
    let mode = state.effective_trust_mode();
    let modifier = mode.css_modifier();
    let slug = mode.slug();
    let label = escape_html(&state.trust_badge_label());
    let disclosure = escape_html(&mode.disclosure_text());
    let _ = write!(
        out,
        r#"<div class="eps-trust-disclosure {modifier}" data-trust-mode="{slug}" role="note"><div class="eps-trust-disclosure-head"><span class="eps-trust-dot" aria-hidden="true"></span><strong>{label}</strong></div><p class="eps-trust-disclosure-body">{disclosure}</p></div>"#
    );
}

/// Project canonical L5 [`SidebarTreeView`] from a standalone [`WebUiState`] snapshot.
pub(crate) fn sidebar_tree_from_state(state: &WebUiState) -> SidebarTreeView {
    let mut model = UiModel::new(SurfaceCapabilities::web(), state.now_ms);
    *model.state_mut() = state.clone();
    model.sidebar_tree_view()
}

/// Project canonical L5 [`AgentsRosterView`] from a standalone [`WebUiState`] snapshot.
pub(crate) fn agents_roster_from_state(state: &WebUiState) -> AgentsRosterView {
    let mut model = UiModel::new(SurfaceCapabilities::web(), state.now_ms);
    *model.state_mut() = state.clone();
    model.agents_roster_view()
}

/// Render crisp CSP-clean CSS tree-rail connectors from canonical L5 [`SwarmTreeRow`]
/// topology (`ancestor_continuations` and `is_last_sibling`) — zero inline `style=`.
pub(crate) fn render_tree_guides(row: &SwarmTreeRow, out: &mut String) {
    if row.depth == 0 {
        return;
    }
    out.push_str(r#"<span class="eps-tree-guides" aria-hidden="true">"#);
    for &cont in row.ancestor_continuations.iter().skip(1) {
        if cont {
            out.push_str(r#"<span class="eps-tree-rail is-pipe"></span>"#);
        } else {
            out.push_str(r#"<span class="eps-tree-rail is-blank"></span>"#);
        }
    }
    if row.is_last_sibling {
        out.push_str(r#"<span class="eps-tree-branch is-last"></span>"#);
    } else {
        out.push_str(r#"<span class="eps-tree-branch is-mid"></span>"#);
    }
    out.push_str("</span>");
}

/// Render the full minimalist 2-pane WebUI application directly from canonical Layer-5 [`UiModel`]
/// (including live [`IuiView`], [`OnboardingView`], [`SidebarTreeView`], and [`AgentsRosterView`]
/// projections).
pub fn render_model_app_html(model: &UiModel) -> String {
    let iui = model.iui_view();
    let ob = model.onboarding_view();
    let sidebar_tree = model.sidebar_tree_view();
    let agents_roster = model.agents_roster_view();
    let modal = model.modal_view();
    render_app_html_with_views(
        model.state(),
        &iui,
        &ob,
        &sidebar_tree,
        &agents_roster,
        Some(&modal),
    )
}

/// Render the full minimalist 2-pane WebUI application into an HTML string (`#235`, `[D72]`).
/// The permanent right-hand inspector sidebar is retired so center workspaces (CoS chat,
/// Swarm Chat/Board/Agents, global Attention Inbox) enjoy full width.
pub fn render_app_html(state: &WebUiState) -> String {
    let iui = IuiView::default();
    let ob = derive_onboarding_view(
        state,
        SurfaceCapabilities::web(),
        &OnboardingState::default(),
    );
    let sidebar_tree = sidebar_tree_from_state(state);
    let agents_roster = agents_roster_from_state(state);
    render_app_html_with_views(state, &iui, &ob, &sidebar_tree, &agents_roster, None)
}

fn render_app_html_with_views(
    state: &WebUiState,
    iui: &IuiView,
    ob: &OnboardingView,
    sidebar_tree: &SidebarTreeView,
    agents_roster: &AgentsRosterView,
    modal_view: Option<&ModalView>,
) -> String {
    let mut html = String::with_capacity(8192);
    let (theme_class, theme_attr) = match state.theme {
        ThemeMode::Dark => ("theme-dark", "dark"),
        ThemeMode::Light => ("theme-light", "light"),
    };

    let sidebar_cls = if state.sidebar_open {
        " has-sidebar"
    } else {
        " is-sidebar-collapsed"
    };
    let diag_cls = if state.diagnostics_open {
        " has-diagnostics"
    } else {
        ""
    };
    let drawer_cls = if state.artifact_drawer.open {
        " has-artifact-drawer"
    } else {
        ""
    };

    let diag_open_attr = if state.diagnostics_open { "1" } else { "0" };
    let drawer_open_attr = if state.artifact_drawer.open { "1" } else { "0" };
    let _ = write!(
        html,
        r#"<div class="eps-shell {theme_class}{sidebar_cls}{diag_cls}{drawer_cls}" data-theme="{theme_attr}" data-diagnostics-open="{diag_open_attr}" data-artifact-drawer-open="{drawer_open_attr}">"#
    );

    html.push_str(r#"<div class="eps-region-slot" data-region="sidebar">"#);
    render_sidebar_region(state, ob, sidebar_tree, &mut html);
    html.push_str("</div>");

    html.push_str(r#"<div class="eps-region-slot" data-region="workspace">"#);
    canvas::render_workspace_with_views(state, iui, ob, Some(agents_roster), &mut html);
    html.push_str("</div>");

    html.push_str(r#"<div class="eps-region-slot" data-region="diagnostics">"#);
    if state.diagnostics_open {
        diagnostics::render_diagnostics_drawer(state, &mut html);
    }
    html.push_str("</div>");

    html.push_str(r#"<div class="eps-region-slot" data-region="modal">"#);
    render_active_modal(state, ob, modal_view, &mut html);
    html.push_str("</div>");

    html.push_str("</div>");
    html
}

/// Region selector constants for targeted incremental DOM patching (`DOM-1`/`DOM-5`).
pub const REGION_SIDEBAR: u32 = 1;
pub const REGION_WORKSPACE: u32 = 2;
pub const REGION_DIAGNOSTICS: u32 = 3;
pub const REGION_MODAL: u32 = 4;
pub const REGION_PALETTE_LIST: u32 = 5;
pub const REGION_SLASH_MENU: u32 = 6;
pub const REGION_STREAM_TAIL: u32 = 7;
pub const REGION_TRANSCRIPT: u32 = 8;
pub const REGION_HEADER: u32 = 9;
pub const REGION_SHELL_META: u32 = 10;
pub const REGION_STREAM_ARTICLE: u32 = 11;
pub const REGION_COMPOSER: u32 = 12;
pub const REGION_IUI: u32 = 13;

/// Render a single targeted HTML region (or JSON payload for `REGION_SHELL_META`/`REGION_IUI`)
/// directly from canonical Layer-5 [`UiModel`].
pub fn render_model_region_html(model: &UiModel, region: u32) -> String {
    let iui = model.iui_view();
    let ob = model.onboarding_view();
    let sidebar_tree = (region == REGION_SIDEBAR).then(|| model.sidebar_tree_view());
    let agents_roster = (region == REGION_WORKSPACE
        && model.state().active_view == WebView::Swarm
        && model.state().swarm_tab == SwarmTab::Agents)
        .then(|| model.agents_roster_view());
    let modal_view = (region == REGION_MODAL).then(|| model.modal_view());
    render_region_html_with_views(
        model.state(),
        &iui,
        &ob,
        sidebar_tree.as_ref(),
        agents_roster.as_ref(),
        modal_view.as_ref(),
        region,
    )
}

/// Render a single targeted HTML region (or shell metadata JSON for `REGION_SHELL_META`).
/// Every dynamic value remains strictly escaped via `escape_html` / `render_markdown`.
pub fn render_region_html(state: &WebUiState, region: u32) -> String {
    let iui = IuiView::default();
    let ob = derive_onboarding_view(
        state,
        SurfaceCapabilities::web(),
        &OnboardingState::default(),
    );
    render_region_html_with_views(state, &iui, &ob, None, None, None, region)
}

fn render_region_html_with_views(
    state: &WebUiState,
    iui: &IuiView,
    ob: &OnboardingView,
    sidebar_tree: Option<&SidebarTreeView>,
    agents_roster: Option<&AgentsRosterView>,
    modal_view: Option<&ModalView>,
    region: u32,
) -> String {
    let mut out = String::with_capacity(2048);
    match region {
        REGION_SIDEBAR => {
            if let Some(tree) = sidebar_tree {
                render_sidebar_region(state, ob, tree, &mut out);
            } else {
                let tree = sidebar_tree_from_state(state);
                render_sidebar_region(state, ob, &tree, &mut out);
            }
        }
        REGION_WORKSPACE => {
            canvas::render_workspace_with_views(state, iui, ob, agents_roster, &mut out);
        }
        REGION_DIAGNOSTICS => {
            if state.diagnostics_open {
                diagnostics::render_diagnostics_drawer(state, &mut out);
            }
        }
        REGION_MODAL => {
            render_active_modal(state, ob, modal_view, &mut out);
        }
        REGION_PALETTE_LIST => {
            render_palette_list_inner(state, &mut out);
        }
        REGION_SLASH_MENU => {
            canvas::render_slash_menu_inner(state, &mut out);
        }
        REGION_STREAM_TAIL => {
            canvas::render_streaming_tail_prose_with_iui(state, iui, &mut out);
        }
        REGION_STREAM_ARTICLE => {
            canvas::render_streaming_tail_article_with_iui(state, iui, &mut out);
        }
        REGION_COMPOSER => {
            canvas::render_composer_dock_with_onboarding(state, ob, &mut out);
        }
        REGION_TRANSCRIPT => {
            canvas::render_transcript_stream_with_views(state, iui, ob, &mut out);
        }
        REGION_HEADER => {
            canvas::render_header_and_banners_with_onboarding(state, ob, &mut out);
        }
        REGION_IUI => {
            out = iui_render::render_iui_blocks_json(iui);
        }
        REGION_SHELL_META => {
            let theme = match state.theme {
                ThemeMode::Dark => "dark",
                ThemeMode::Light => "light",
            };
            let view = match state.active_view {
                WebView::Transcript => "transcript",
                WebView::Inbox => "inbox",
                WebView::Project => match state.project_tab {
                    ProjectTab::Chat => {
                        let is_optin = state.active_project_slug.as_ref().is_some_and(|slug| {
                            state.project_cos(slug).is_none_or(|c| !c.enabled)
                                && state.active_session_id.is_none()
                                && !state.session_loading
                        });
                        if is_optin {
                            "project_optin"
                        } else {
                            "project_chat"
                        }
                    }
                    ProjectTab::Inbox => "project_inbox",
                },
                WebView::Swarm => match state.swarm_tab {
                    SwarmTab::Chat => "transcript",
                    SwarmTab::Board => "board",
                    SwarmTab::Agents => "agents",
                },
                WebView::Sessions => "sessions",
                WebView::Tree => "tree",
            };
            let swarm_tab = match state.swarm_tab {
                SwarmTab::Chat => "chat",
                SwarmTab::Board => "board",
                SwarmTab::Agents => "agents",
            };
            let active_swarm_key = state.active_swarm_key().map(|k| {
                format!(
                    "{}:{}",
                    k.host_peer.as_ref().map(|p| p.as_str()).unwrap_or("local"),
                    k.swarm_id.as_str()
                )
            });
            let is_cos = state.active_view == WebView::Inbox
                || state
                    .active_session_id
                    .as_ref()
                    .is_some_and(|sid| state.is_user_agent_session(sid));
            let meta = serde_json::json!({
                "theme": theme,
                "sidebar_open": state.sidebar_open,
                "diagnostics_open": state.diagnostics_open,
                "artifact_drawer_open": state.artifact_drawer.open,
                "active_modal_kind": state.active_modal_slug(),
                "active_view": view,
                "swarm_tab": swarm_tab,
                "active_swarm_id": state.active_swarm_id.as_ref().map(|s| s.as_str()),
                "active_swarm_host_peer": state.active_swarm_host_peer.as_ref().map(|p| p.as_str()),
                "active_swarm_key": active_swarm_key,
                "active_session_id": state.active_session_id.as_ref().map(|s| s.as_str()),
                "is_cos": is_cos,
                "transcript_version": state.transcript_version,
                "composer_text_version": state.composer_text_version,
                "show_trace": state.show_trace,
                "has_older_entries": state.has_older_entries,
                "is_empty": state.transcript.is_empty() && !state.is_session_busy() && !state.session_loading,
                "onboarding_stage": ob.stage_index,
                "onboarding_visible": ob.visible,
                "onboarding_healthy": ob.healthy,
                "pairing_v3_session_id": ob.pairing.session_id,
                "pairing_v3_state": ob.pairing.state,
            });
            out = meta.to_string();
        }
        _ => {}
    }
    out
}

/// Render the sidebar region with its mobile overlay scrim and always-mounted `<aside>`
/// so desktop collapse transitions and `<= 1024px` drawer scrims work cleanly (`WUI-P0-02`, `WUI-P1-05`).
fn render_sidebar_region(
    state: &WebUiState,
    ob: &OnboardingView,
    tree: &SidebarTreeView,
    out: &mut String,
) {
    out.push_str(
        r#"<div class="eps-sidebar-backdrop" data-action="close-sidebar" aria-hidden="true"></div>"#,
    );
    sidebar::render_sidebar_with_views(state, ob, tree, out);
}

fn render_active_modal(
    state: &WebUiState,
    ob: &OnboardingView,
    modal_view: Option<&ModalView>,
    out: &mut String,
) {
    match state.active_modal {
        ActiveModal::None => {}
        ActiveModal::CommandPalette => render_command_palette(state, out),
        ActiveModal::NewSession => render_new_session_modal(state, out),
        ActiveModal::NewSwarm => render_new_swarm_modal(state, out),
        // ADR 0028: `PromoteSession` is collapsed onto the unified `SpawnAgent` modal with
        // lazy board creation (`new_board = true`).
        ActiveModal::PromoteSession => {
            let mut form = modal_view
                .and_then(|mv| mv.spawn_agent.clone())
                .unwrap_or_else(|| state.spawn_agent_modal.clone());
            form.new_board = true;
            if form.parent_id.is_none()
                && let Some(sid) = state
                    .promote_target_session
                    .as_ref()
                    .or(state.active_session_id.as_ref())
            {
                let nodes = state.effective_agent_nodes();
                if let Some(node) = nodes.values().find(|n| &n.session_id == sid) {
                    form.parent_id = Some(state.canonical_agent_path(&node.id, &nodes));
                }
            }
            render_spawn_agent_modal(state, &form, out);
        }
        ActiveModal::PairMobile => onboarding::render_pair_mobile_v3_modal(state, ob, out),
        ActiveModal::Branches => swarm_inbox::render_branches_modal(state, out),
        ActiveModal::Tasks => swarm_inbox::render_tasks_modal(state, out),
        ActiveModal::SpawnAgent => {
            let form = modal_view
                .and_then(|mv| mv.spawn_agent.as_ref())
                .unwrap_or(&state.spawn_agent_modal);
            render_spawn_agent_modal(state, form, out);
        }
        ActiveModal::ReconcileBranch => render_reconcile_branch_modal(state, out),
        ActiveModal::RegisterProject => onboarding::render_register_project_modal(state, ob, out),
        ActiveModal::Onboarding => onboarding::render_onboarding_modal(state, ob, out),
        ActiveModal::Nodes => render_nodes_modal(state, out),
    }
}

// -----------------------------------------------------------------------------
// Modals: Command Palette, New Session, New Swarm, Promote Session, Pair Mobile
// -----------------------------------------------------------------------------

fn render_palette_list_inner(state: &WebUiState, out: &mut String) {
    let total_matches = count_palette_matches(state, &state.palette_query);
    let items = build_palette_items(state, &state.palette_query);
    let sel = if items.is_empty() {
        0
    } else {
        state.palette_selected_index.min(items.len() - 1)
    };
    if items.is_empty() {
        out.push_str(r#"<div class="eps-palette-empty">No matching items.</div>"#);
    } else {
        out.push_str(
            r#"<ul class="eps-palette-list" role="listbox" aria-label="Command palette results" data-scroll-key="palette-list" tabindex="0">"#,
        );
        for (idx, item) in items.iter().enumerate() {
            let is_selected = idx == sel;
            let active = if is_selected { " is-selected" } else { "" };
            let aria_sel = if is_selected { "true" } else { "false" };
            let _ = write!(
                out,
                r#"<li role="presentation"><button type="button" class="eps-palette-item{active}" role="option" aria-selected="{aria_sel}" data-action="palette-select" data-index="{idx}"><span class="eps-chip eps-chip-subtle">{}</span><span class="eps-palette-text"><span class="eps-palette-title">{}</span><span class="eps-palette-sub">{}</span></span>"#,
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
        if total_matches > PALETTE_MAX_ITEMS {
            let _ = write!(
                out,
                r#"<div class="eps-palette-empty eps-palette-overflow" role="status">Showing {} of {total_matches} matches — keep typing to filter</div>"#,
                items.len()
            );
        }
    }
}

fn render_nodes_modal(state: &WebUiState, out: &mut String) {
    let modal_kind = state.active_modal_slug();
    let (conn_cls, conn_label) = connection_pill(&state.connection);

    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal eps-nodes-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-nodes" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-modal-head-title"><h3 id="eps-modal-title-nodes">Nodes &amp; Devices</h3><span class="eps-conn-pill {conn_cls}"><span class="eps-dot" aria-hidden="true"></span><span>{}</span></span></div><div class="eps-modal-head-actions"><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="refresh-gateway" data-refresh-remote="true" title="Refresh nodes" aria-label="Refresh nodes">{}</button><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div></div>"#,
        escape_html(&conn_label),
        icons::REFRESH,
        icons::CLOSE
    );

    out.push_str(r#"<div class="eps-modal-body" tabindex="0"><ul class="eps-nodes-list">"#);
    if state.mesh_nodes.is_empty() {
        let dot_tone = match state.connection {
            ConnectionStatus::Connected => "is-online",
            ConnectionStatus::Connecting | ConnectionStatus::Reconnecting { .. } => "is-warn",
            ConnectionStatus::Disconnected { .. } => "is-offline",
        };
        let _ = write!(
            out,
            r#"<li class="eps-node-row"><div class="eps-node-row-main"><span class="eps-presence-dot {dot_tone}" aria-hidden="true"></span><span class="eps-node-row-name">Local daemon</span><span class="eps-diag-badge eps-diag-badge-ok">This device</span></div><div class="eps-node-row-meta"><span class="eps-chip eps-chip-subtle eps-tabular">local</span></div></li>"#
        );
    } else {
        for node in &state.mesh_nodes {
            let health = state.effective_node_health(node);
            let dot_tone = match health {
                NodeHealthState::Online => "is-online",
                NodeHealthState::Degraded | NodeHealthState::VersionSkew => "is-warn",
                NodeHealthState::Revoked | NodeHealthState::AuthDenied => "is-revoked",
                NodeHealthState::Offline => "is-offline",
            };
            let fallback = if node.is_local {
                "This device"
            } else {
                "Device"
            };
            let label = sanitize_human_label(&node.label, fallback);
            let (badge_cls, badge_lbl) = if node.is_local {
                ("eps-diag-badge-ok", "This device")
            } else {
                node_health_badge(health)
            };
            let transport_chip =
                format_transport_chip(node.transport_path, node.rtt_ms, node.is_local);

            let _ = write!(
                out,
                r#"<li class="eps-node-row"><div class="eps-node-row-main"><span class="eps-presence-dot {dot_tone}" aria-hidden="true"></span><span class="eps-node-row-name">{}</span><span class="eps-diag-badge {badge_cls}">{}</span></div><div class="eps-node-row-meta">"#,
                escape_html(&label),
                escape_html(badge_lbl)
            );
            if let Some(chip) = transport_chip {
                let _ = write!(
                    out,
                    r#"<span class="eps-chip eps-chip-subtle eps-tabular">{}</span>"#,
                    escape_html(&chip)
                );
            }
            if let Some(ver) = node
                .daemon_version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let _ = write!(
                    out,
                    r#"<span class="eps-node-version eps-tabular">v{}</span>"#,
                    escape_html(ver)
                );
            }
            out.push_str("</div></li>");
        }
    }
    out.push_str("</ul>");

    if let Some(ref relay) = state.mesh_relay
        && (relay.domain.is_some()
            || !relay.coords.is_empty()
            || !relay.relay_tunnels.is_empty()
            || relay.pwa_url.is_some())
    {
        out.push_str(
            r#"<section class="eps-nodes-relay-section" data-section="daemon-relay-summary">"#,
        );
        out.push_str(r#"<div class="eps-nodes-relay-head"><h4>Blind-Relay Infrastructure</h4>"#);
        if let Some(ref domain) = relay.domain
            && !domain.trim().is_empty()
        {
            out.push_str(r#"<span class="eps-chip eps-chip-subtle">"#);
            push_escaped(out, domain.trim());
            out.push_str("</span>");
        }
        out.push_str("</div>");

        if !relay.coords.is_empty() || !relay.relay_tunnels.is_empty() {
            out.push_str(r#"<ul class="eps-relay-list">"#);
            let entries: Vec<(&str, Option<bool>)> = if !relay.relay_tunnels.is_empty() {
                relay
                    .relay_tunnels
                    .iter()
                    .map(|t| (t.coord.as_str(), Some(t.connected)))
                    .collect()
            } else {
                relay.coords.iter().map(|c| (c.as_str(), None)).collect()
            };
            for (idx, (coord, connected)) in entries.into_iter().enumerate() {
                let role = if idx == 0 {
                    "coordA · Primary"
                } else {
                    "coordB · Failover"
                };
                let (badge_cls, badge_lbl) = match connected {
                    Some(true) => ("eps-diag-badge-ok", "Connected"),
                    Some(false) => ("eps-diag-badge-warn", "Connecting"),
                    None => ("eps-diag-badge-muted", "Configured"),
                };
                let _ = write!(
                    out,
                    r#"<li class="eps-relay-row"><span class="eps-relay-role">{role}</span><code class="eps-inline-code">"#
                );
                push_escaped(out, coord);
                let _ = write!(
                    out,
                    r#"</code><span class="eps-diag-badge {badge_cls}">{badge_lbl}</span></li>"#
                );
            }
            out.push_str("</ul>");
        }

        if let Some(ref pwa_url) = relay.pwa_url
            && !pwa_url.trim().is_empty()
        {
            out.push_str(r#"<div class="eps-nodes-pwa-row"><span class="eps-nodes-pwa-label">Hosted PWA URL</span><code class="eps-inline-code eps-nodes-pwa-url">"#);
            push_escaped(out, pwa_url.trim());
            out.push_str("</code></div>");
        }
        out.push_str("</section>");
    }

    out.push_str("</div>");

    out.push_str(r#"<div class="eps-modal-foot eps-nodes-footer">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="open-diagnostics-from-modal">{}<span>Diagnostics</span>"#,
        icons::DIAGNOSTICS
    );
    if !state.recent_rpc_errors.is_empty() {
        let _ = write!(
            out,
            r#"<span class="eps-diag-error-count eps-tabular">{}</span>"#,
            state.recent_rpc_errors.len()
        );
    }
    out.push_str("</button>");
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-primary eps-btn-sm" data-action="open-modal" data-modal="pair_mobile">{}<span>Pair Mobile Device</span></button>"#,
        icons::MOBILE
    );
    out.push_str("</div></div></div>");
}

fn render_command_palette(state: &WebUiState, out: &mut String) {
    let modal_kind = state.active_modal_slug();
    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal eps-palette" role="dialog" aria-modal="true" aria-label="Command Palette" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-palette-search">{}<input id="eps-palette-input" type="text" name="palette_query" class="eps-palette-input" value="{}" aria-label="Command palette search" placeholder="Jump to project, swarm, chat, agent, or action…" autocomplete="off" /><kbd>ESC</kbd></div>"#,
        icons::SEARCH,
        escape_html(&state.palette_query)
    );
    out.push_str(r#"<div class="eps-palette-results" data-region="palette-list">"#);
    render_palette_list_inner(state, out);
    out.push_str("</div>");
    out.push_str(
        r#"<div class="eps-palette-footer"><span class="eps-palette-hint"><kbd>↑</kbd><kbd>↓</kbd> Navigate</span><span class="eps-palette-hint"><kbd>↵</kbd> Open</span><span class="eps-palette-hint"><kbd>Esc</kbd> Close</span></div>"#,
    );
    out.push_str("</div></div>");
}

fn render_new_session_modal(state: &WebUiState, out: &mut String) {
    let selected_project = state
        .modal_project_slug
        .as_ref()
        .and_then(|slug| state.projects.iter().find(|p| &p.slug == slug));
    let default_ws = selected_project
        .map(|p| p.repo_path.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            state
                .session_meta
                .as_ref()
                .map(|m| m.workspace_path.as_str())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| state.projects.first().map(|p| p.repo_path.as_str()))
        .unwrap_or(".");
    let modal_kind = state.active_modal_slug();

    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal eps-create-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-new-session" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-modal-head-copy"><h3 id="eps-modal-title-new-session">New Chat</h3><p class="eps-modal-subtitle">Start a direct conversation in a workspace.</p></div><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<form class="eps-modal-form" data-action="create-session" tabindex="0">"#);
    out.push_str(
        r#"<label class="eps-field" for="eps-new-session-title"><span>Title</span><input id="eps-new-session-title" type="text" name="title" class="eps-input" placeholder="e.g. Investigate memory leak (optional)" autofocus /></label>"#,
    );
    if !state.projects.is_empty() {
        out.push_str(
            r#"<label class="eps-field" for="eps-new-session-project"><span>Project</span><select id="eps-new-session-project" name="project" class="eps-input">"#,
        );
        for proj in &state.projects {
            let slug = escape_html(proj.slug.as_str());
            let repo_attr = escape_html_attr(&proj.repo_path);
            let sel = if selected_project.is_some_and(|p| p.slug == proj.slug) {
                " selected"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<option value="{slug}" data-repo-path="{repo_attr}"{sel}>{}</option>"#,
                escape_html(&proj.title)
            );
        }
        let custom_sel = if selected_project.is_none() {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<option value=""{custom_sel}>Custom workspace path</option></select></label>"#
        );
    }
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-new-session-workspace"><span>Workspace path</span><input id="eps-new-session-workspace" type="text" name="workspace_path" class="eps-input" value="{}" placeholder="/path/to/repo" required /></label>"#,
        escape_html(default_ws)
    );
    let _ = write!(
        out,
        r#"<details class="eps-modal-advanced"><summary class="eps-modal-advanced-summary"><span>Advanced options</span>{}</summary><div class="eps-modal-advanced-body"><label class="eps-field" for="eps-new-session-ws-mode"><span>Workspace Mode</span><select id="eps-new-session-ws-mode" name="workspace_mode" class="eps-input"><option value="">Default (inherit)</option><option value="none">none — no repo checkout</option><option value="isolated">isolated — non-git state dir</option><option value="inherit">inherit — shared workspace</option><option value="worktree">worktree — isolated git worktree</option><option value="fork">fork — independent workspace clone</option></select></label><label class="eps-field" for="eps-new-session-skills"><span>Skills <em class="eps-muted">(--skill &lt;ns:name&gt;, comma-separated)</em></span><input id="eps-new-session-skills" type="text" name="skills" class="eps-input" placeholder="e.g. builtin:chief-of-staff, repo:reviewer" /></label></div></details>"#,
        icons::CHEVRON_DOWN
    );
    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Create Chat</button></div></form></div></div>"#,
    );
}

fn render_spawn_agent_modal(state: &WebUiState, form: &SpawnAgentModalState, out: &mut String) {
    let modal_kind = state.active_modal_slug();
    let parent_val = form.parent_id.as_deref().unwrap_or("");
    let name_val = form.name.as_str();
    let selected_project = form
        .project
        .as_ref()
        .or(state.modal_project_slug.as_ref())
        .or(state.active_project_slug.as_ref());
    let skills_val = form.skills.join(", ");
    let model_val = form.model.as_deref().unwrap_or("");
    let brief_val = form.brief.as_deref().unwrap_or("");
    let nodes = state.effective_agent_nodes();

    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal eps-modal-wide" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-spawn-agent" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-modal-head-copy"><h3 id="eps-modal-title-spawn-agent">Spawn Agent</h3><p class="eps-modal-subtitle">Create any AgentTree node with parent path, workspace mode, skills, memory, privacy boundary, and optional board.</p></div><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<form class="eps-modal-form" data-action="spawn-agent-node" tabindex="0">"#);

    // Parent target (supports canonical `/` path or AgentId with datalist suggestions)
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-spawn-parent"><span>Parent Target <em class="eps-muted">(canonical / path or empty for root)</em></span><input id="eps-spawn-parent" type="text" name="parent" list="eps-spawn-parent-options" class="eps-input" value="{}" placeholder="/ or /project/coordinator" /></label>"#,
        escape_html_attr(parent_val)
    );
    if !nodes.is_empty() {
        out.push_str(r#"<datalist id="eps-spawn-parent-options">"#);
        for id in nodes.keys() {
            let path = state.canonical_agent_path(id, &nodes);
            let _ = write!(
                out,
                r#"<option value="{}"></option>"#,
                escape_html_attr(&path)
            );
        }
        out.push_str("</datalist>");
    }

    // Name / slug
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-spawn-name"><span>Name</span><input id="eps-spawn-name" type="text" name="name" class="eps-input" value="{}" placeholder="e.g. reviewer-1" required /></label>"#,
        escape_html_attr(name_val)
    );

    // Project selector
    if !state.projects.is_empty() {
        out.push_str(
            r#"<label class="eps-field" for="eps-spawn-project"><span>Project <em class="eps-muted">(optional; inherited from parent)</em></span><select id="eps-spawn-project" name="project" class="eps-input"><option value="">Inherit / None</option>"#,
        );
        for proj in &state.projects {
            let slug = escape_html(proj.slug.as_str());
            let sel = if selected_project == Some(&proj.slug) {
                " selected"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<option value="{slug}"{sel}>{} ({slug})</option>"#,
                escape_html(&proj.title)
            );
        }
        out.push_str("</select></label>");
    } else {
        let proj_str = selected_project.map(|p| p.as_str()).unwrap_or("");
        let _ = write!(
            out,
            r#"<label class="eps-field" for="eps-spawn-project"><span>Project <em class="eps-muted">(optional)</em></span><input id="eps-spawn-project" type="text" name="project" class="eps-input" value="{}" placeholder="e.g. epsilon" /></label>"#,
            escape_html_attr(proj_str)
        );
    }

    // Workspace mode
    out.push_str(
        r#"<label class="eps-field" for="eps-spawn-ws-mode"><span>Workspace Mode</span><select id="eps-spawn-ws-mode" name="workspace_mode" class="eps-input">"#,
    );
    for (mode, desc) in [
        (WorkspaceMode::Worktree, "worktree — isolated git worktree"),
        (WorkspaceMode::Inherit, "inherit — shared workspace"),
        (WorkspaceMode::Isolated, "isolated — non-git state dir"),
        (WorkspaceMode::Fork, "fork — independent workspace clone"),
        (WorkspaceMode::None, "none — no repo checkout"),
    ] {
        let sel = if form.workspace_mode == mode {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<option value="{}"{sel}>{desc}</option>"#,
            mode.as_str()
        );
    }
    out.push_str("</select></label>");

    // Privacy boundary
    out.push_str(
        r#"<label class="eps-field" for="eps-spawn-privacy"><span>Privacy Boundary</span><select id="eps-spawn-privacy" name="privacy" class="eps-input">"#,
    );
    for (priv_tier, desc) in [
        (
            PrivacyBoundary::Standard,
            "Standard — visible to ancestor agents",
        ),
        (
            PrivacyBoundary::OwnerPrivate,
            "OwnerPrivate — owner & local subtree only",
        ),
        (
            PrivacyBoundary::Sealed,
            "Sealed — strict anti-oracle isolation",
        ),
    ] {
        let sel = if form.privacy == priv_tier {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<option value="{}"{sel}>{desc}</option>"#,
            priv_tier.as_str()
        );
    }
    out.push_str("</select></label>");

    // Boot skills + presets
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-spawn-skills"><span>Boot Skills <em class="eps-muted">(--skill &lt;ns:name&gt;, comma-separated)</em></span><input id="eps-spawn-skills" type="text" name="skills" class="eps-input" value="{}" placeholder="e.g. builtin:chief-of-staff, builtin:self-reflect" /></label>"#,
        escape_html_attr(&skills_val)
    );
    out.push_str(
        r#"<div class="eps-skill-presets"><span class="eps-muted">Presets:</span><button type="button" class="eps-chip-btn" data-action="append-skill" data-skill="builtin:chief-of-staff">builtin:chief-of-staff</button><button type="button" class="eps-chip-btn" data-action="append-skill" data-skill="builtin:self-reflect">builtin:self-reflect</button></div>"#,
    );

    // Orthogonal toggles: Memory, Lazy New Board, Persistent
    let mem_checked = if form.has_memory { " checked" } else { "" };
    let board_checked = if form.new_board { " checked" } else { "" };
    let persistent_checked = if form.persistent { " checked" } else { "" };
    out.push_str(r#"<div class="eps-spawn-toggles">"#);
    let _ = write!(
        out,
        r#"<label class="eps-checkbox-field"><input id="eps-spawn-memory" type="checkbox" name="has_memory"{mem_checked} /><span>Enable private MEMORY.md</span></label>"#
    );
    let _ = write!(
        out,
        r#"<label class="eps-checkbox-field"><input id="eps-spawn-new-board" type="checkbox" name="new_board"{board_checked} /><span>Attach new Board (lazy coordination)</span></label>"#
    );
    let _ = write!(
        out,
        r#"<label class="eps-checkbox-field"><input id="eps-spawn-persistent" type="checkbox" name="persistent"{persistent_checked} /><span>Persistent background agent</span></label>"#
    );
    out.push_str("</div>");

    // Optional model & initial brief
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-spawn-model"><span>Model <em class="eps-muted">(optional)</em></span><input id="eps-spawn-model" type="text" name="model" class="eps-input" value="{}" placeholder="default model" /></label>"#,
        escape_html_attr(model_val)
    );
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-spawn-brief"><span>Brief <em class="eps-muted">(optional initial instructions)</em></span><textarea id="eps-spawn-brief" name="brief" class="eps-input" rows="3" placeholder="Goal, scope, and constraints...">{}</textarea></label>"#,
        escape_html(brief_val)
    );

    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Spawn Agent</button></div></form></div></div>"#,
    );
}

fn render_reconcile_branch_modal(state: &WebUiState, out: &mut String) {
    let modal_kind = state.active_modal_slug();
    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal eps-reconcile-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-reconcile-branch" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><h3 id="eps-modal-title-reconcile-branch">Offline Branch Reconciliation</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<div class="eps-modal-body" tabindex="0">"#);
    if let Some(notice) = &state.divergent_branch {
        let node = escape_html(&notice.node_label);
        let turns_word = if notice.remote_turn_count == 1 {
            "turn"
        } else {
            "turns"
        };
        let _ = write!(
            out,
            r#"<p class="eps-reconcile-lead">This conversation was also continued offline on <strong>{node}</strong> ({} {turns_word}). Choose how to reconcile both branches.</p>"#,
            notice.remote_turn_count
        );
        if let Some(summary) = &notice.summary {
            let _ = write!(
                out,
                r#"<div class="eps-reconcile-summary"><span class="eps-chip eps-chip-subtle">{node}</span><p>{}</p></div>"#,
                escape_html(summary)
            );
        }
        out.push_str("</div>");
        out.push_str(r#"<div class="eps-modal-foot eps-reconcile-actions">"#);
        out.push_str(
            r#"<button type="button" class="eps-btn eps-btn-primary" data-action="reconcile-branch" data-strategy="summarize_fold_in">Summarize &amp; fold in</button>"#,
        );
        if notice.remote_head_id.is_some() {
            out.push_str(
                r#"<button type="button" class="eps-btn" data-action="reconcile-branch" data-strategy="switch_branch">Switch branch</button>"#,
            );
        }
        out.push_str(
            r#"<button type="button" class="eps-btn eps-btn-ghost" data-action="reconcile-branch" data-strategy="keep_separate">Keep separate</button>"#,
        );
        out.push_str("</div>");
    } else {
        out.push_str(r#"<div class="eps-empty">No divergent offline branch detected.</div></div>"#);
        out.push_str(
            r#"<div class="eps-modal-foot"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Close</button></div>"#,
        );
    }
    out.push_str("</div></div>");
}

fn render_new_swarm_modal(state: &WebUiState, out: &mut String) {
    let selected_project = state
        .modal_project_slug
        .as_ref()
        .and_then(|slug| state.projects.iter().find(|p| &p.slug == slug))
        .or_else(|| state.projects.first());
    let fallback_repo = state
        .session_meta
        .as_ref()
        .map(|m| m.workspace_path.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    let modal_kind = state.active_modal_slug();

    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal eps-create-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-new-swarm" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-modal-head-copy"><h3 id="eps-modal-title-new-swarm">New Swarm</h3><p class="eps-modal-subtitle">Start a coordinated multi-agent workspace.</p></div><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<form class="eps-modal-form" data-action="create-swarm" tabindex="0">"#);
    out.push_str(
        r#"<label class="eps-field" for="eps-new-swarm-title"><span>Title</span><input id="eps-new-swarm-title" type="text" name="title" class="eps-input" placeholder="e.g. Auth Refactor" required autofocus /></label>"#,
    );
    if !state.projects.is_empty() {
        out.push_str(
            r#"<label class="eps-field" for="eps-new-swarm-project"><span>Project</span><select id="eps-new-swarm-project" name="project" class="eps-input">"#,
        );
        for proj in &state.projects {
            let slug = escape_html(proj.slug.as_str());
            let repo_attr = escape_html_attr(&proj.repo_path);
            let sel = if selected_project.is_some_and(|p| p.slug == proj.slug) {
                " selected"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<option value="{slug}" data-repo-path="{repo_attr}"{sel}>{}</option>"#,
                escape_html(&proj.title)
            );
        }
        out.push_str(r#"<option value="">Standalone (no project)</option></select></label>"#);
    }

    if let Some(proj) = selected_project {
        let _ = write!(
            out,
            r#"<div class="eps-inherited-path" data-role="swarm-inherited-path">Repository: <code>{}</code></div>"#,
            escape_html(&proj.repo_path)
        );
        out.push_str(
            r#"<label class="eps-field eps-standalone-repo-field is-hidden" data-role="swarm-standalone-repo" for="eps-new-swarm-repo" hidden><span>Repository path</span><input id="eps-new-swarm-repo" type="text" name="base_repo_path" class="eps-input" value="" placeholder="/path/to/git/repo" /></label>"#,
        );
    } else {
        out.push_str(
            r#"<div class="eps-inherited-path is-hidden" data-role="swarm-inherited-path" hidden>Repository: <code></code></div>"#,
        );
        let _ = write!(
            out,
            r#"<label class="eps-field eps-standalone-repo-field" data-role="swarm-standalone-repo" for="eps-new-swarm-repo"><span>Repository path</span><input id="eps-new-swarm-repo" type="text" name="base_repo_path" class="eps-input" value="{}" placeholder="/path/to/git/repo" required /></label>"#,
            escape_html(fallback_repo)
        );
    }

    let _ = write!(
        out,
        r#"<details class="eps-modal-advanced"><summary class="eps-modal-advanced-summary"><span>Advanced options</span>{}</summary><div class="eps-modal-advanced-body"><label class="eps-field" for="eps-new-swarm-id"><span>Custom Swarm ID <em class="eps-muted">(optional slug)</em></span><input id="eps-new-swarm-id" type="text" name="swarm_id" class="eps-input" placeholder="e.g. auth-refactor" /></label></div></details>"#,
        icons::CHEVRON_DOWN
    );
    out.push_str(
        r#"<div class="eps-modal-actions"><button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button><button type="submit" class="eps-btn eps-btn-primary">Create Swarm</button></div></form></div></div>"#,
    );
}

// -----------------------------------------------------------------------------

// -----------------------------------------------------------------------------
// Shared Pure Helpers
// -----------------------------------------------------------------------------

pub(crate) const fn trust_tier_label(tier: NodeTrustTier) -> &'static str {
    match tier {
        NodeTrustTier::OwnerDevice => "OwnerDevice",
        NodeTrustTier::DevServer => "DevServer",
        NodeTrustTier::EphemeralVm => "EphemeralVm",
    }
}

pub(crate) const fn trust_tier_class(tier: NodeTrustTier) -> &'static str {
    match tier {
        NodeTrustTier::OwnerDevice => "eps-tier-owner",
        NodeTrustTier::DevServer => "eps-tier-dev",
        NodeTrustTier::EphemeralVm => "eps-tier-ephemeral",
    }
}

pub(crate) const fn approval_status_badge(status: ApprovalStatus) -> (&'static str, &'static str) {
    match status {
        ApprovalStatus::Pending => ("eps-chip-warn", "Pending"),
        ApprovalStatus::ApprovedOnce => ("eps-chip-ok", "ApprovedOnce"),
        ApprovalStatus::ApprovedForSwarm => ("eps-chip-accent", "ApprovedForSwarm"),
        ApprovalStatus::Denied => ("eps-chip-err", "Denied"),
        ApprovalStatus::Expired => ("eps-chip-subtle", "Expired"),
    }
}

pub(crate) fn active_member_branch(state: &WebUiState) -> Option<&str> {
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

pub(crate) fn short_path(path: &str, fallback: &str) -> String {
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

pub(crate) fn format_compact_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

pub(crate) fn format_usage(u: &TokenUsage) -> String {
    format!(
        "tok: {} in / {} cached / {} thought / {} out ({} total)",
        u.prompt_tokens, u.cached_tokens, u.thought_tokens, u.output_tokens, u.total_tokens
    )
}

pub(crate) fn connection_pill(status: &ConnectionStatus) -> (&'static str, String) {
    match status {
        ConnectionStatus::Connecting => ("eps-conn-warn", "connecting".to_owned()),
        ConnectionStatus::Connected => ("eps-conn-ok", "connected".to_owned()),
        ConnectionStatus::Reconnecting { attempt } => {
            ("eps-conn-warn", format!("reconnecting #{attempt}"))
        }
        ConnectionStatus::Disconnected { .. } => ("eps-conn-err", "disconnected".to_owned()),
    }
}

pub(crate) const fn member_dot_class(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "dot-working",
        MemberState::Waiting => "dot-waiting",
        MemberState::Stopped | MemberState::Killed => "dot-muted",
    }
}

pub(crate) const fn member_state_label(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "working",
        MemberState::Waiting => "waiting",
        MemberState::Stopped => "stopped",
        MemberState::Killed => "killed",
    }
}

pub(crate) fn is_urgent_board_body(body: &str) -> bool {
    let trimmed = body.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("[urgent]") || lower.starts_with("urgent:") || lower.contains("[urgent]")
}

/// Compact short prefix+suffix for displaying a PeerId in diagnostics.
pub(crate) fn short_peer_id(peer_id: &str) -> String {
    let count = peer_id.chars().count();
    if count <= 14 {
        peer_id.to_owned()
    } else {
        let head: String = peer_id.chars().take(8).collect();
        let tail: String = peer_id.chars().skip(count.saturating_sub(4)).collect();
        format!("{head}…{tail}")
    }
}

/// Concise transport path + RTT chip text (`local`, `direct 3ms`, `relay 35ms`, `unreachable`).
pub(crate) fn format_transport_chip(
    path: TransportPath,
    rtt_ms: Option<u32>,
    is_local: bool,
) -> Option<String> {
    if is_local || path == TransportPath::Local {
        return Some(match rtt_ms {
            Some(ms) => format!("local {ms}ms"),
            None => "local".to_owned(),
        });
    }
    match (path, rtt_ms) {
        (TransportPath::DirectQuic, Some(ms)) => Some(format!("direct {ms}ms")),
        (TransportPath::DirectQuic, None) => Some("direct".to_owned()),
        (TransportPath::Relay, Some(ms)) => Some(format!("relay {ms}ms")),
        (TransportPath::Relay, None) => Some("relay".to_owned()),
        (TransportPath::Unreachable, _) => Some("unreachable".to_owned()),
        (TransportPath::Unknown, Some(ms)) => Some(format!("{ms}ms")),
        (TransportPath::Unknown, None) => None,
        (TransportPath::Local, _) => unreachable!(),
    }
}

/// CSS badge tone class and display label for a mesh node's [`NodeHealthState`].
pub(crate) const fn node_health_badge(health: NodeHealthState) -> (&'static str, &'static str) {
    match health {
        NodeHealthState::Online => ("eps-diag-badge-ok", "online"),
        NodeHealthState::Degraded => ("eps-diag-badge-warn", "degraded"),
        NodeHealthState::Offline => ("eps-diag-badge-local", "offline"),
        NodeHealthState::Revoked => ("eps-diag-badge-revoked", "Revoked"),
        NodeHealthState::VersionSkew => ("eps-diag-badge-warn", "version_skew"),
        NodeHealthState::AuthDenied => ("eps-diag-badge-err", "auth_denied"),
    }
}

/// Format an epoch millisecond timestamp into `(iso_utc, concise_label)` for `<time class="eps-ts">` (`WUI-P1-15`).
///
/// Returns `None` for zero or pre-2000 synthetic timestamps so test fixtures stay deterministic.
pub(crate) fn format_concise_time(ms: u64) -> Option<(String, String)> {
    const Y2K_MS: u64 = 946_684_800_000;
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if ms < Y2K_MS {
        return None;
    }
    let total_secs = ms / 1_000;
    let days = (total_secs / 86_400) as i64;
    let sec_of_day = total_secs % 86_400;
    let hour = sec_of_day / 3_600;
    let min = (sec_of_day % 3_600) / 60;
    let sec = sec_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + i64::from(month <= 2);

    let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z");
    let mon = MONTHS[(month.saturating_sub(1) as usize).min(11)];
    let short = format!("{mon} {day} {hour:02}:{min:02}");
    Some((iso, short))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::WebSessionSummary;
    use epsilon_proto::{SessionId, SessionState, SwarmId};

    #[test]
    fn sidebar_region_keeps_mounted_aside_and_backdrop_when_collapsed() {
        let mut state = WebUiState::new();
        state.sidebar_open = false;

        let html = render_app_html(&state);
        assert!(html.contains(r#"class="eps-sidebar-backdrop" data-action="close-sidebar""#));
        assert!(html.contains(r#"<aside class="eps-sidebar" aria-label="Workspace navigation" inert aria-hidden="true">"#));

        let region = render_region_html(&state, REGION_SIDEBAR);
        assert!(region.contains(r#"class="eps-sidebar-backdrop" data-action="close-sidebar""#));
        assert!(region.contains(r#"inert aria-hidden="true""#));

        state.sidebar_open = true;
        let open_region = render_region_html(&state, REGION_SIDEBAR);
        assert!(
            open_region
                .contains(r#"<aside class="eps-sidebar" aria-label="Workspace navigation">"#)
        );
        assert!(!open_region.contains(r#"inert aria-hidden="true""#));
    }

    #[test]
    fn modals_emit_modal_kind_and_place_dialog_aria_on_inner_modal() {
        let modals = [
            (ActiveModal::CommandPalette, "palette", false),
            (ActiveModal::NewSession, "new_session", false),
            (ActiveModal::NewSwarm, "new_swarm", false),
            (ActiveModal::PromoteSession, "promote_session", true),
            (ActiveModal::SpawnAgent, "spawn_agent", true),
            (ActiveModal::PairMobile, "pair_mobile", true),
            (ActiveModal::ReconcileBranch, "reconcile_branch", false),
            (ActiveModal::RegisterProject, "register_project", false),
            (ActiveModal::Onboarding, "onboarding", true),
            (ActiveModal::Nodes, "nodes", false),
        ];

        for (modal, slug, expect_wide) in modals {
            let mut state = WebUiState::new();
            state.active_modal = modal;
            let html = render_region_html(&state, REGION_MODAL);

            let backdrop_marker = format!(
                r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{slug}">"#
            );
            assert!(
                html.contains(&backdrop_marker),
                "missing backdrop data-modal-kind for {slug}: {html}"
            );
            assert!(
                !html.contains(r#"eps-modal-backdrop" data-action="close-modal" role="dialog""#),
                "role=dialog must not be on backdrop for {slug}"
            );
            assert!(
                html.contains(r#"role="dialog" aria-modal="true""#),
                "inner .eps-modal must have role=dialog aria-modal=true for {slug}"
            );
            assert!(
                html.contains(&format!(
                    r#"data-modal-kind="{slug}" data-stop-propagation="true""#
                )),
                "inner .eps-modal must emit data-modal-kind for {slug}"
            );
            if expect_wide {
                assert!(
                    html.contains("eps-modal-wide"),
                    "wide modal {slug} must include eps-modal-wide"
                );
            }
        }
    }

    #[test]
    fn command_palette_renders_aria_listbox_options_and_overflow_notice() {
        let mut state = WebUiState::new();
        state.active_modal = ActiveModal::CommandPalette;
        for i in 0..70 {
            state.sessions.push(WebSessionSummary {
                session_id: SessionId::from(format!("sess-pal-{i:03}")),
                title: Some(format!("Session {i}")),
                workspace_path: "/tmp/ws".to_owned(),
                state: SessionState::Idle,
                model: None,
                swarm_id: None,
                agent_name: None,
                project_key: None,
                host_peer: None,
            });
        }

        let html = render_region_html(&state, REGION_MODAL);
        assert!(html.contains(r#"aria-label="Command palette search""#));
        assert!(html.contains(r#"placeholder="Jump to project, swarm, chat, agent, or action…""#));
        assert!(html.contains(r#"class="eps-palette-footer""#));
        assert!(html.contains("Navigate"));
        assert!(html.contains("Open"));
        assert!(html.contains("Close"));
        assert!(html.contains(
            r#"<ul class="eps-palette-list" role="listbox" aria-label="Command palette results" data-scroll-key="palette-list" tabindex="0">"#
        ));
        assert!(html.contains(r#"role="option" aria-selected="true""#));
        assert!(html.contains(r#"role="option" aria-selected="false""#));

        let total = count_palette_matches(&state, "");
        assert!(total > PALETTE_MAX_ITEMS);
        let expected_notice =
            format!("Showing {PALETTE_MAX_ITEMS} of {total} matches — keep typing to filter");
        assert!(
            html.contains(&expected_notice),
            "missing overflow notice: {html}"
        );
    }

    #[test]
    fn shell_meta_includes_modal_kind_and_swarm_context() {
        let mut state = WebUiState::new();
        state.active_modal = ActiveModal::SpawnAgent;
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Agents;
        state.active_swarm_id = Some(SwarmId::from("sw-alpha"));

        let meta_str = render_region_html(&state, REGION_SHELL_META);
        let meta: serde_json::Value = serde_json::from_str(&meta_str).expect("valid JSON");
        assert_eq!(meta["active_modal_kind"], "spawn_agent");
        assert_eq!(meta["active_view"], "agents");
        assert_eq!(meta["swarm_tab"], "agents");
        assert_eq!(meta["active_swarm_id"], "sw-alpha");
        assert_eq!(meta["active_swarm_key"], "local:sw-alpha");
        assert_eq!(meta["sidebar_open"], true);

        state.active_modal = ActiveModal::Nodes;
        let nodes_meta: serde_json::Value =
            serde_json::from_str(&render_region_html(&state, REGION_SHELL_META))
                .expect("valid JSON");
        assert_eq!(nodes_meta["active_modal_kind"], "nodes");
    }

    #[test]
    fn nodes_modal_renders_nodes_diagnostics_with_errors_pair_button_and_escapes_xss() {
        use epsilon_proto::{GatewayNodeSnapshot, NodeCapabilities, PeerId};

        let mut state = WebUiState::new();
        state.connection = ConnectionStatus::Connected;
        state.active_modal = ActiveModal::Nodes;

        // Empty mesh_nodes renders calm single local daemon fallback.
        let fallback_html = render_region_html(&state, REGION_MODAL);
        assert!(fallback_html.contains("eps-nodes-modal"));
        assert!(fallback_html.contains("Nodes &amp; Devices"));
        assert!(fallback_html.contains("Local daemon"));
        assert!(fallback_html.contains("This device"));
        assert!(fallback_html.contains(r#"data-action="open-diagnostics-from-modal""#));
        assert!(fallback_html.contains(r#"data-action="open-modal" data-modal="pair_mobile""#));
        assert!(fallback_html.contains("Pair Mobile Device"));
        assert!(!fallback_html.contains("eps-diag-error-count"));
        assert!(!fallback_html.contains("style="));

        // Multi-node mesh with untrusted label + daemon version + quiet error count badge.
        state.mesh_nodes.push(GatewayNodeSnapshot {
            peer_id: PeerId::from("peer-local"),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            is_local: true,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: Vec::new(),
            swarms: Vec::new(),
            sessions: Vec::new(),
            cos_agents: Vec::new(),
            last_refreshed_ms: None,
            health_state: Some(NodeHealthState::Online),
            transport_path: TransportPath::Local,
            rtt_ms: Some(1),
            active_addr: None,
            daemon_version: Some("0.9.1".to_owned()),
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        });
        state.mesh_nodes.push(GatewayNodeSnapshot {
            peer_id: PeerId::from("peer-remote"),
            label: r#"<script>alert("x")</script>"#.to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            is_local: false,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: Vec::new(),
            swarms: Vec::new(),
            sessions: Vec::new(),
            cos_agents: Vec::new(),
            last_refreshed_ms: None,
            health_state: Some(NodeHealthState::Online),
            transport_path: TransportPath::DirectQuic,
            rtt_ms: Some(14),
            active_addr: None,
            daemon_version: Some("0.9.1".to_owned()),
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        });
        state
            .recent_rpc_errors
            .push_back(crate::state::DiagnosticErrorEntry {
                seq: 1,
                source: "mesh.status".to_owned(),
                code: Some(-32000),
                message: "timeout".to_owned(),
            });

        let html = render_region_html(&state, REGION_MODAL);
        assert!(html.contains("orcrist"));
        assert!(html.contains("local 1ms"));
        assert!(html.contains("direct 14ms"));
        assert!(html.contains("v0.9.1"));
        assert!(html.contains(r#"<span class="eps-diag-error-count eps-tabular">1</span>"#));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("style="));
    }

    #[test]
    fn new_swarm_and_new_chat_modals_inherit_project_repo_hide_advanced_and_escape_xss() {
        use epsilon_proto::{ProjectKind, ProjectRecord, ProjectSlug, ReflectionPolicy};

        let mut state = WebUiState::new();
        state.projects.push(ProjectRecord {
            slug: ProjectSlug::from("epsilon"),
            title: "Epsilon Core".to_owned(),
            repo_path: "/code/epsilon".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        });
        state.projects.push(ProjectRecord {
            slug: ProjectSlug::from("docs"),
            title: "Docs <script>".to_owned(),
            repo_path: "/code/docs\"repo".to_owned(),
            kind: ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: ReflectionPolicy::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 2,
            updated_at_ms: 2,
        });

        // New Swarm with modal_project_slug pre-selected: read-only inherited path, hidden standalone repo input!
        state.active_modal = ActiveModal::NewSwarm;
        state.modal_project_slug = Some(ProjectSlug::from("docs"));
        let swarm_html = render_region_html(&state, REGION_MODAL);
        assert!(swarm_html.contains("eps-create-modal"));
        assert!(
            swarm_html.contains(r#"value="docs" data-repo-path="/code/docs&quot;repo" selected"#)
        );
        assert!(swarm_html.contains(r#"data-role="swarm-inherited-path">Repository: <code>/code/docs&quot;repo</code></div>"#));
        assert!(swarm_html.contains(r#"class="eps-field eps-standalone-repo-field is-hidden" data-role="swarm-standalone-repo" for="eps-new-swarm-repo" hidden"#));
        assert!(swarm_html.contains(r#"<details class="eps-modal-advanced">"#));
        assert!(swarm_html.contains("Custom Swarm ID"));
        assert!(!swarm_html.contains("<script>"));
        assert!(!swarm_html.contains("style="));

        // New Swarm without any projects: visible required standalone repo input.
        let mut standalone_state = WebUiState::new();
        standalone_state.active_modal = ActiveModal::NewSwarm;
        let standalone_html = render_region_html(&standalone_state, REGION_MODAL);
        assert!(standalone_html.contains(
            r#"class="eps-field eps-standalone-repo-field" data-role="swarm-standalone-repo""#
        ));
        assert!(standalone_html.contains(r#"name="base_repo_path""#));
        assert!(standalone_html.contains(" required"));
        assert!(!standalone_html.contains("style="));

        // New Chat with modal_project_slug pre-selected: workspace pre-filled & advanced options collapsed.
        state.active_modal = ActiveModal::NewSession;
        state.modal_project_slug = Some(ProjectSlug::from("epsilon"));
        let chat_html = render_region_html(&state, REGION_MODAL);
        assert!(chat_html.contains("eps-create-modal"));
        assert!(chat_html.contains(">New Chat</h3>"));
        assert!(chat_html.contains(r#"value="epsilon" data-repo-path="/code/epsilon" selected"#));
        assert!(chat_html.contains(r#"id="eps-new-session-workspace" type="text" name="workspace_path" class="eps-input" value="/code/epsilon""#));
        assert!(chat_html.contains(r#"<details class="eps-modal-advanced">"#));
        assert!(chat_html.contains("Create Chat"));
        assert!(!chat_html.contains("style="));
    }

    #[test]
    fn nodes_modal_renders_escaped_relay_infra_summary_without_inline_styles() {
        let mut state = WebUiState::new();
        state.active_modal = ActiveModal::Nodes;
        state.mesh_relay = Some(epsilon_proto::MeshRelaySummary {
            domain: Some("coord.example.com".to_owned()),
            coords: vec![
                "https://coord-a.example.com".to_owned(),
                "https://coord-b.example.com".to_owned(),
            ],
            pwa_url: Some("https://coord-a.example.com".to_owned()),
            relay_tunnels: vec![
                epsilon_proto::RelayTunnelStatusSummary {
                    coord: "https://coord-a.example.com".to_owned(),
                    connected: true,
                },
                epsilon_proto::RelayTunnelStatusSummary {
                    coord: "https://coord-b.example.com/<script>".to_owned(),
                    connected: false,
                },
            ],
        });

        let html = render_region_html(&state, REGION_MODAL);
        assert!(html.contains("Blind-Relay Infrastructure"));
        assert!(html.contains("coord.example.com"));
        assert!(html.contains("coordA · Primary"));
        assert!(html.contains("coordB · Failover"));
        assert!(html.contains("Connected"));
        assert!(html.contains("Connecting"));
        assert!(html.contains("Hosted PWA URL"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("style="));
    }
}
