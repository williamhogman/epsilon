//! Pure XSS-safe HTML escaping and minimalist Light/Dark declarative view
//! renderer (`[D55]`, `[D65]`, `[D72]`).
//!
//! Every dynamic value interpolated into text or double-quoted attributes passes
//! through [`escape_html`] (or [`crate::markdown::render_markdown`], which
//! strictly escapes all untrusted text and allows zero raw HTML passthrough).

pub mod canvas;
pub mod diagnostics;
pub mod sidebar;
pub mod swarm_inbox;

use std::fmt::Write as _;

use epsilon_proto::{ApprovalStatus, MemberState, NodeTrustTier, SessionState, TokenUsage};

use crate::commands::build_palette_items;
use crate::icons;
use crate::rendezvous_crypto::render_pairing_qr_svg;
use crate::state::WebUiState;
use crate::transport::{ActiveModal, ConnectionStatus, InspectorTab, ThemeMode, WebView};

pub use crate::markdown::escape_html;

/// Render the full minimalist WebUI application into an HTML string.
pub fn render_app_html(state: &WebUiState) -> String {
    let mut html = String::with_capacity(8192);
    let (theme_class, theme_attr) = match state.theme {
        ThemeMode::Dark => ("theme-dark", "dark"),
        ThemeMode::Light => ("theme-light", "light"),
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
    let diag_cls = if state.diagnostics_open {
        " has-diagnostics"
    } else {
        ""
    };

    let inspector_open_attr = if show_inspector { "1" } else { "0" };
    let diag_open_attr = if state.diagnostics_open { "1" } else { "0" };
    let _ = write!(
        html,
        r#"<div class="eps-shell {theme_class}{sidebar_cls}{inspector_cls}{diag_cls}" data-theme="{theme_attr}" data-inspector-open="{inspector_open_attr}" data-diagnostics-open="{diag_open_attr}">"#
    );

    if state.sidebar_open {
        sidebar::render_sidebar(state, &mut html);
    }

    canvas::render_workspace(state, show_inspector, &mut html);

    if show_inspector {
        swarm_inbox::render_inspector(state, effective_inspector_tab, &mut html);
    }

    if state.diagnostics_open {
        diagnostics::render_diagnostics_drawer(state, &mut html);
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
// Modals: Command Palette, New Session, New Swarm, Promote Session, Pair Mobile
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

pub(crate) const fn session_dot_class(state: SessionState) -> &'static str {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => {
            "dot-working"
        }
        SessionState::Waiting => "dot-waiting",
        SessionState::Idle => "dot-muted",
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
