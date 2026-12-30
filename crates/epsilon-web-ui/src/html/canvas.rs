//! Primary conversation canvas: minimalist header, banners, calm editorial
//! transcript, quiet tool disclosures, and floating composer (`[D72]`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use epsilon_proto::{
    AgentId, MemberState, PrivacyBoundary, ProjectKind, ProjectSlug, PromptMode, SessionState,
    TaskState,
};

use epsilon_ui_model::{
    AgentTab, AgentsRosterView, DelegationHandoffPill, DelegationPillStatus, IuiBlockView,
    IuiTextSegment, IuiView, OnboardingView, ProjectTab, ReadOnlyReason, WritabilityCheck,
    classify_user_message, extract_delegation_pill_from_bash, extract_delegation_pill_from_notice,
    push_dedup_delegation_pill, sanitize_human_label, split_iui_segments,
};
#[cfg(test)]
use epsilon_ui_model::{OnboardingState, SurfaceCapabilities, derive_onboarding_view};

use crate::artifact_state::TurnArtifactItem;
use crate::commands::filter_slash_commands;
use crate::html::{
    active_member_branch, artifact_drawer, escape_html, format_compact_tokens, format_concise_time,
    format_transport_chip, format_usage, onboarding, short_path, short_peer_id, swarm_inbox,
};
use crate::icons;
use crate::iui_render;
use crate::markdown::{escape_html_attr, render_markdown, strip_ansi};
use crate::state::{
    ALL_THINKING_LEVELS, AssistantTurnView, BashBlockView, ImageMarkerView, WebTranscriptItem,
    WebUiState, model_badges, thinking_level_label, truncate_single_line,
};
use crate::transport::{ActiveModal, ConnectionStatus, SwarmTab, ThemeMode, WebView};

pub(crate) fn render_header_and_banners_with_onboarding(
    state: &WebUiState,
    ob: &OnboardingView,
    out: &mut String,
) {
    render_header(state, out);
    render_banners(state, ob, out);
}

pub(crate) fn render_transcript_stream_with_views(
    state: &WebUiState,
    iui: &IuiView,
    ob: &OnboardingView,
    out: &mut String,
) {
    render_transcript_stream_inner(state, iui, ob, out);
}

pub(crate) fn render_streaming_tail_prose_with_iui(
    state: &WebUiState,
    iui: &IuiView,
    out: &mut String,
) {
    if let Some(WebTranscriptItem::AssistantTurn(turn)) = state.transcript.last()
        && turn.streaming
        && !turn.text.is_empty()
    {
        let active_sid = state.active_session_id.as_ref().map(|s| s.as_str());
        render_assistant_prose(turn, active_sid, iui, out);
    }
}

pub(crate) fn render_streaming_tail_article_with_iui(
    state: &WebUiState,
    iui: &IuiView,
    out: &mut String,
) {
    if let Some((idx, item)) = state.transcript.iter().enumerate().next_back()
        && matches!(item, WebTranscriptItem::AssistantTurn(t) if t.streaming)
    {
        let ts_ms = item_entry_id(item).and_then(|eid| {
            state
                .tree_entries
                .iter()
                .find(|e| e.id.as_str() == eid && e.ts_ms > 0)
                .map(|e| e.ts_ms)
        });
        let active_sid = state.active_session_id.as_ref().map(|s| s.as_str());
        render_transcript_item(
            idx,
            item,
            ts_ms,
            state.show_trace,
            None,
            &[],
            active_sid,
            iui,
            out,
        );
    }
}

fn find_iui_block_for_turn<'a>(
    iui: &'a IuiView,
    turn: &AssistantTurnView,
    active_session_id: Option<&str>,
    block_index: usize,
) -> Option<&'a IuiBlockView> {
    if turn.streaming {
        if let Some(sid) = active_session_id {
            let expected = format!("stream:{sid}:b{block_index}");
            if let Some(b) = iui
                .blocks
                .iter()
                .find(|b| b.streaming && b.block_id == expected && b.block_index == block_index)
            {
                return Some(b);
            }
        }
        return iui
            .blocks
            .iter()
            .find(|b| b.streaming && b.block_index == block_index);
    }
    if let Some(eid) = turn.id.as_ref().map(|e| e.as_str()) {
        return iui.blocks.iter().find(|b| {
            !b.streaming && b.message_id.as_deref() == Some(eid) && b.block_index == block_index
        });
    }
    iui.blocks
        .iter()
        .find(|b| !b.streaming && b.message_id.is_none() && b.block_index == block_index)
}

fn build_clean_assistant_copy_text(
    turn: &AssistantTurnView,
    active_session_id: Option<&str>,
    iui: &IuiView,
) -> String {
    let segments = split_iui_segments(&turn.text);
    let has_iui = segments
        .iter()
        .any(|s| matches!(s, IuiTextSegment::IuiBlock { .. }));
    if !has_iui {
        return turn.text.clone();
    }
    let mut out = String::new();
    for seg in segments {
        match seg {
            IuiTextSegment::Markdown { text } => {
                if !text.trim().is_empty() {
                    if !out.is_empty() {
                        out.push_str("\n\n");
                    }
                    out.push_str(text.trim());
                }
            }
            IuiTextSegment::IuiBlock {
                block_index, title, ..
            } => {
                if let Some(block) =
                    find_iui_block_for_turn(iui, turn, active_session_id, block_index)
                    && !block.fallback_markdown.trim().is_empty()
                {
                    if !out.is_empty() {
                        out.push_str("\n\n");
                    }
                    out.push_str(block.fallback_markdown.trim());
                } else if let Some(t) = title.as_deref().filter(|s| !s.trim().is_empty()) {
                    if !out.is_empty() {
                        out.push_str("\n\n");
                    }
                    out.push_str(t.trim());
                }
            }
        }
    }
    out
}

fn render_assistant_prose(
    turn: &AssistantTurnView,
    active_session_id: Option<&str>,
    iui: &IuiView,
    out: &mut String,
) {
    let segments = split_iui_segments(&turn.text);
    let has_iui = segments
        .iter()
        .any(|s| matches!(s, IuiTextSegment::IuiBlock { .. }));
    if !has_iui {
        out.push_str(&render_markdown(&turn.text));
        return;
    }
    for seg in segments {
        match seg {
            IuiTextSegment::Markdown { text } => {
                if !text.trim().is_empty() {
                    out.push_str(&render_markdown(&text));
                }
            }
            IuiTextSegment::IuiBlock {
                block_index,
                internal_id,
                title,
                is_html_sandbox,
            } => {
                if let Some(block) =
                    find_iui_block_for_turn(iui, turn, active_session_id, block_index)
                {
                    iui_render::render_iui_block(block, out);
                } else {
                    iui_render::render_iui_placeholder(
                        &internal_id,
                        title.as_deref(),
                        is_html_sandbox,
                        out,
                    );
                }
            }
        }
    }
}

pub(crate) fn render_slash_menu_inner(state: &WebUiState, out: &mut String) {
    let slash_matches = filter_slash_commands(&state.composer_text);
    if !slash_matches.is_empty() {
        let sel = state
            .slash_selected_index
            .min(slash_matches.len().saturating_sub(1));
        out.push_str(r#"<div class="eps-slash-menu" role="listbox" aria-label="Slash commands">"#);
        for (idx, spec) in slash_matches.iter().enumerate() {
            let active = if idx == sel { " is-selected" } else { "" };
            let aria_sel = if idx == sel { "true" } else { "false" };
            let _ = write!(
                out,
                r#"<button type="button" class="eps-slash-item{active}" role="option" aria-selected="{aria_sel}" data-action="slash-select" data-index="{idx}"><span class="eps-slash-cmd">{}</span><span class="eps-slash-desc">{}</span></button>"#,
                escape_html(spec.usage),
                escape_html(spec.description)
            );
        }
        out.push_str("</div>");
    }
}

#[cfg(test)]
pub(crate) fn render_workspace(state: &WebUiState, out: &mut String) {
    let iui = IuiView::default();
    let ob = derive_onboarding_view(
        state,
        SurfaceCapabilities::web(),
        &OnboardingState::default(),
    );
    render_workspace_with_views(state, &iui, &ob, None, out);
}

pub(crate) fn render_workspace_with_views(
    state: &WebUiState,
    iui: &IuiView,
    ob: &OnboardingView,
    agents_roster: Option<&AgentsRosterView>,
    out: &mut String,
) {
    out.push_str(r#"<div class="eps-workspace-shell">"#);
    out.push_str(r#"<div class="eps-workspace" id="eps-main-content" tabindex="-1">"#);
    out.push_str(r#"<div class="eps-region-slot" data-region="header">"#);
    render_header(state, out);
    render_banners(state, ob, out);
    out.push_str("</div>");

    if state.active_view != WebView::Inbox
        && let Some(node_id) = &state.active_agent_id
    {
        if state.active_agent_tab == AgentTab::Board {
            swarm_inbox::render_agent_board_canvas(state, node_id, out);
        } else {
            let empty_cls = if state.transcript.is_empty()
                && !state.is_session_busy()
                && !state.session_loading
            {
                " is-empty"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<div class="eps-scroll-area{empty_cls}" data-scroll-key="transcript" tabindex="0">"#
            );
            out.push_str(r#"<main class="eps-stream" data-region="transcript">"#);
            render_transcript_stream_inner(state, iui, ob, out);
            out.push_str("</main></div>");

            out.push_str(r#"<div data-region="composer">"#);
            render_composer_dock_with_onboarding(state, ob, out);
            out.push_str("</div>");
        }
        out.push_str("</div>");
        artifact_drawer::render_artifact_drawer(state, out);
        out.push_str("</div>");
        return;
    }

    match state.active_view {
        WebView::Inbox => {
            swarm_inbox::render_inbox_canvas_with_onboarding(state, ob, out);
        }
        WebView::Project if state.project_tab == ProjectTab::Inbox => {
            if let Some(slug) = &state.active_project_slug {
                swarm_inbox::render_project_inbox_canvas_with_onboarding(state, slug, ob, out);
            } else {
                swarm_inbox::render_inbox_canvas_with_onboarding(state, ob, out);
            }
        }
        WebView::Project
            if state.active_project_slug.as_ref().is_some_and(|slug| {
                state.project_cos(slug).is_none_or(|c| !c.enabled)
                    && state.active_session_id.is_none()
                    && !state.session_loading
            }) =>
        {
            if let Some(slug) = &state.active_project_slug {
                render_project_cos_opt_in_canvas(state, slug, out);
            }
        }
        WebView::Swarm if state.swarm_tab == SwarmTab::Board => {
            swarm_inbox::render_swarm_board_canvas(state, out);
        }
        WebView::Swarm if state.swarm_tab == SwarmTab::Agents => {
            if let Some(roster) = agents_roster {
                swarm_inbox::render_swarm_agents_canvas_with_roster(state, roster, out);
            } else {
                swarm_inbox::render_swarm_agents_canvas(state, out);
            }
        }
        _ => {
            // Scrollable single-column conversation stream
            let empty_cls = if state.transcript.is_empty()
                && !state.is_session_busy()
                && !state.session_loading
            {
                " is-empty"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<div class="eps-scroll-area{empty_cls}" data-scroll-key="transcript" tabindex="0">"#
            );
            out.push_str(r#"<main class="eps-stream" data-region="transcript">"#);
            render_transcript_stream_inner(state, iui, ob, out);
            out.push_str("</main></div>");

            out.push_str(r#"<div data-region="composer">"#);
            render_composer_dock_with_onboarding(state, ob, out);
            out.push_str("</div>");
        }
    }

    out.push_str("</div>");
    artifact_drawer::render_artifact_drawer(state, out);
    out.push_str("</div>");
}

use epsilon_ui_model::{
    ActivityPillView, ActivitySummary, UserPromptKind, build_turn_artifact_map,
    is_internal_wakeup_prompt, is_raw_hex_id, item_entry_id,
};

fn render_project_cos_opt_in_canvas(state: &WebUiState, slug: &ProjectSlug, out: &mut String) {
    let proj_rec = state.project_record(slug);
    let title = proj_rec
        .map(|p| p.title.trim())
        .filter(|t| !t.is_empty())
        .unwrap_or(slug.as_str());
    let slug_esc = escape_html(slug.as_str());
    let title_esc = escape_html(title);
    let is_sealed_default = state.is_project_sealed(slug);
    let checked_attr = if is_sealed_default { " checked" } else { "" };
    let icon = match proj_rec.map(|p| p.kind).unwrap_or(ProjectKind::Repo) {
        ProjectKind::Area => icons::LAYERS,
        ProjectKind::Repo => icons::FOLDER,
    };

    out.push_str(
        r#"<div class="eps-scroll-area is-empty" data-scroll-key="transcript" tabindex="0"><main class="eps-stream" data-region="transcript">"#,
    );
    out.push_str(
        r#"<section class="eps-project-optin" aria-label="Enable Project Chief of Staff">"#,
    );
    let _ = write!(
        out,
        r#"<div class="eps-project-optin-card"><div class="eps-project-optin-icon" aria-hidden="true">{icon}</div><h2>Enable <code>cos.{slug_esc}</code> for {title_esc}</h2><p>Give <strong>{title_esc}</strong> its own dedicated Chief of Staff with isolated memory, direct swarm delegation, and optional Sealed privacy containment. Your project Inbox tab is already available above.</p>"#
    );
    let _ = write!(
        out,
        r#"<label class="eps-project-optin-boundary"><input type="checkbox" class="eps-project-optin-sealed-input" id="eps-enable-cos-sealed" data-project-slug="{slug_esc}"{checked_attr} /><span>{} <strong>Sealed boundary</strong> — hide this project and its Inbox items from Global Chief of Staff</span></label>"#,
        icons::LOCK
    );
    let _ = write!(
        out,
        r#"<div class="eps-project-optin-actions"><button type="button" class="eps-btn eps-btn-primary" data-action="enable-project-cos" data-project-slug="{slug_esc}">Enable cos.{slug_esc}</button><button type="button" class="eps-btn eps-btn-ghost" data-action="open-user-agent">Open Global Chief of Staff</button></div></div></section>"#
    );
    out.push_str("</main></div>");
}

fn render_delegation_strip(pills: &[DelegationHandoffPill], out: &mut String) {
    if pills.is_empty() {
        return;
    }
    out.push_str(
        r#"<div class="eps-delegation-strip" role="group" aria-label="Delegated project handoffs">"#,
    );
    for pill in pills {
        let slug_esc = escape_html(pill.target_slug.as_str());
        let cos_id_esc = escape_html(pill.target_cos_id.as_str());
        let summary_esc = escape_html_attr(&pill.summary);
        let focus_attr = pill
            .target_entry_id
            .as_ref()
            .map(|e| format!(r#" data-focus-entry-id="{}""#, escape_html(e.as_str())))
            .unwrap_or_default();
        let (status_cls, status_lbl) = match pill.status {
            DelegationPillStatus::Completed => ("is-completed", "Done"),
            DelegationPillStatus::InProgress => ("is-in-progress", "Working…"),
            DelegationPillStatus::Queued => ("is-queued", "Queued"),
            DelegationPillStatus::Failed => ("is-failed", "Failed"),
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-delegation-pill {status_cls}" data-action="open-project-cos" data-project-slug="{slug_esc}"{focus_attr} title="{summary_esc}"><span class="eps-delegation-arrow" aria-hidden="true">→</span><span class="eps-delegation-label">Delegated to {cos_id_esc}</span><span class="eps-delegation-status">{status_lbl}</span></button>"#
        );
    }
    out.push_str("</div>");
}

fn resolve_swarm_title<'a>(state: &'a WebUiState, swarm_id: &'a str) -> &'a str {
    let target_peer = state.remote_session_view.as_ref().map(|r| &r.peer_id);
    if let Some(sw) = state
        .swarms
        .iter()
        .find(|s| s.swarm_id.as_str() == swarm_id && s.host_peer.as_ref() == target_peer)
        .or_else(|| {
            state
                .swarms
                .iter()
                .find(|s| s.swarm_id.as_str() == swarm_id)
        })
        && !sw.title.is_empty()
    {
        return sw.title.as_str();
    }
    if is_raw_hex_id(swarm_id) {
        "Swarm"
    } else {
        swarm_id
    }
}

fn resolve_remote_peer_label(state: &WebUiState) -> Option<String> {
    if !state.is_viewing_remote() {
        return None;
    }
    if let Some(remote) = &state.remote_session_view {
        let trimmed = remote.node_label.trim();
        if !trimmed.is_empty() && !is_raw_hex_id(trimmed) {
            return Some(trimmed.to_owned());
        }
        return Some(short_peer_id(remote.peer_id.as_str()));
    }
    if let Some(peer) = &state.active_swarm_host_peer {
        if let Some(lbl) = state
            .peer_labels
            .get(peer)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !is_raw_hex_id(s))
        {
            return Some(lbl.to_owned());
        }
        if let Some(node) = state.mesh_node(peer) {
            let trimmed = node.label.trim();
            if !trimmed.is_empty() && !is_raw_hex_id(trimmed) {
                return Some(trimmed.to_owned());
            }
        }
        return Some(short_peer_id(peer.as_str()));
    }
    None
}

fn is_active_session_retired(state: &WebUiState) -> bool {
    let Some(sid) = &state.active_session_id else {
        return false;
    };
    let roster = state.active_swarm_key().and_then(|k| {
        state.swarm_rosters.get(&k).or_else(|| {
            state
                .swarm_roster
                .as_ref()
                .filter(|r| r.swarm_id == k.swarm_id)
        })
    });
    roster.is_some_and(|r| {
        r.members.values().any(|m| {
            &m.session_id == sid && matches!(m.state, MemberState::Stopped | MemberState::Killed)
        })
    })
}

fn resolve_session_title(state: &WebUiState) -> (Option<&str>, &str) {
    // WUI-P0-07: Optimistic provisional breadcrumb while cold session.open is in flight.
    if state.session_loading
        && let Some(pending) = state
            .pending_session_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        if pending == "Chief of Staff" {
            return (None, "Chief of Staff");
        }
        if let Some((sw, member)) = pending.split_once(" / ") {
            return (Some(resolve_swarm_title(state, sw)), member);
        }
        return (None, pending);
    }

    if let Some(meta) = &state.session_meta {
        if (state.remote_session_view.is_none() && state.is_user_agent_session(&meta.session_id))
            || meta.agent_name.as_deref() == Some("user-agent")
        {
            return (None, "Chief of Staff");
        }
        let swarm_crumb = meta
            .swarm_id
            .as_ref()
            .map(|sw| resolve_swarm_title(state, sw.as_str()));

        // WUI-P1-06: For solo and reflector sessions, prefer human meta.title BEFORE meta.agent_name
        // so breadcrumbs never show unhelpful "solo" or "self-reflect".
        let is_solo_or_reflector = meta.swarm_id.is_none() || meta.is_reflector;
        if is_solo_or_reflector {
            if let Some(title) = meta
                .title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return (swarm_crumb, title);
            }
            if let Some(summary) = state
                .sessions
                .iter()
                .find(|s| s.session_id == meta.session_id)
                && let Some(title) = summary
                    .title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                return (swarm_crumb, title);
            }
            if let Some(agent) = meta
                .agent_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !matches!(*s, "solo" | "self-reflect"))
            {
                return (swarm_crumb, agent);
            }
            let fallback = if meta.is_reflector {
                "Reflection"
            } else if is_raw_hex_id(meta.session_id.as_str()) {
                "Session"
            } else {
                meta.session_id.as_str()
            };
            return (swarm_crumb, fallback);
        }

        let direct = meta
            .agent_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "solo")
            .or_else(|| {
                meta.title
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        if let Some(title) = direct {
            return (swarm_crumb, title);
        }
        if let Some(summary) = state
            .sessions
            .iter()
            .find(|s| s.session_id == meta.session_id)
            && let Some(title) = summary
                .title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return (swarm_crumb, title);
        }
        let fallback = if is_raw_hex_id(meta.session_id.as_str()) {
            "Session"
        } else {
            meta.session_id.as_str()
        };
        return (swarm_crumb, fallback);
    }

    if let Some(sid) = &state.active_session_id {
        if state.remote_session_view.is_none() && state.is_user_agent_session(sid) {
            return (None, "Chief of Staff");
        }
        if let Some(summary) = state.sessions.iter().find(|s| &s.session_id == sid)
            && let Some(title) = summary.title.as_deref().filter(|s| !s.is_empty())
        {
            return (None, title);
        }
        let fallback = if is_raw_hex_id(sid.as_str()) {
            "Session"
        } else {
            sid.as_str()
        };
        return (None, fallback);
    }

    (None, "Home")
}

fn render_header(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<header class="eps-header">"#);

    // Left: sidebar toggle (when collapsed) + calm human breadcrumb + Swarm center tabs
    out.push_str(r#"<div class="eps-header-left">"#);
    if !state.sidebar_open {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn" data-action="toggle-sidebar" title="Open sidebar (⌘B)" aria-label="Open sidebar" aria-expanded="false">{}</button>"#,
            icons::SIDEBAR
        );
    }

    if state.active_view != WebView::Inbox
        && let Some(node_id) = &state.active_agent_id
    {
        render_unified_agent_header_left(state, node_id, out);
        out.push_str("</div>");
        render_header_right_controls(state, out);
        out.push_str("</header>");
        return;
    }

    let is_project_surface =
        state.active_view == WebView::Project && state.active_project_slug.is_some();

    let is_cos_surface = !is_project_surface
        && (state.active_view == WebView::Inbox
            || (state.active_view == WebView::Transcript
                && state.pending_session_title.as_deref() == Some("Chief of Staff"))
            || (state.active_view == WebView::Transcript
                && state.remote_session_view.is_none()
                && state
                    .active_session_id
                    .as_ref()
                    .is_some_and(|sid| state.is_user_agent_session(sid)))
            || (state.active_view == WebView::Transcript
                && state
                    .session_meta
                    .as_ref()
                    .and_then(|m| m.agent_name.as_deref())
                    == Some("user-agent")));

    out.push_str(r#"<div class="eps-breadcrumb">"#);
    if is_project_surface && let Some(slug) = &state.active_project_slug {
        let proj_rec = state.project_record(slug);
        let proj_title = proj_rec
            .map(|p| p.title.trim())
            .filter(|t| !t.is_empty())
            .unwrap_or(slug.as_str());
        let proj_icon = match proj_rec.map(|p| p.kind).unwrap_or(ProjectKind::Repo) {
            ProjectKind::Area => icons::LAYERS,
            ProjectKind::Repo => icons::FOLDER,
        };
        let _ = write!(
            out,
            r#"<span class="eps-crumb-icon">{proj_icon}</span><span class="eps-crumb-title">{}</span>"#,
            escape_html(proj_title)
        );
        if state.is_project_sealed(slug) {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-sealed" title="Sealed — hidden from Global Chief of Staff">{}<span>Sealed</span></span>"#,
                icons::LOCK
            );
        }
        if let Some(cos) = state.project_cos(slug)
            && cos.enabled
        {
            let (node_lbl_opt, online) = state.cos_pinned_node_status(cos);
            if let Some(node_lbl) = node_lbl_opt {
                let safe_lbl = escape_html(&sanitize_human_label(&node_lbl, "remote node"));
                if online {
                    let _ = write!(
                        out,
                        r#"<span class="eps-pill eps-pill-pinned" title="Pinned to {safe_lbl}"><span>Pinned · {safe_lbl}</span></span>"#
                    );
                } else {
                    let _ = write!(
                        out,
                        r#"<span class="eps-pill eps-pill-offline" title="Pinned node {safe_lbl} is offline — read-only"><span class="eps-dot dot-waiting" aria-hidden="true"></span><span>{safe_lbl} · offline</span></span>"#
                    );
                }
            }
        }
    } else if is_cos_surface {
        out.push_str(r#"<span class="eps-crumb-title">Chief of Staff</span>"#);
    } else if state.active_view == WebView::Swarm
        && let Some(sw_id) = &state.active_swarm_id
    {
        let sw_title = resolve_swarm_title(state, sw_id.as_str());
        let _ = write!(
            out,
            r#"<span class="eps-crumb-icon">{}</span><span class="eps-crumb-title">{}</span>"#,
            icons::SWARM,
            escape_html(sw_title)
        );
        if let Some(peer_label) = resolve_remote_peer_label(state) {
            let escaped = escape_html(&peer_label);
            let _ = write!(
                out,
                r#"<span class="eps-peer-badge" title="Remote peer {escaped}">[{escaped}]</span>"#
            );
        }
    } else {
        let (swarm_crumb, session_title) = resolve_session_title(state);
        let is_coordinator = session_title == "coordinator"
            || state
                .session_meta
                .as_ref()
                .and_then(|m| m.agent_name.as_deref())
                == Some("coordinator");
        if let Some(sw_title) = swarm_crumb {
            if is_coordinator {
                let _ = write!(
                    out,
                    r#"<span class="eps-crumb-icon">{}</span><span class="eps-crumb-title">{}</span>"#,
                    icons::SWARM,
                    escape_html(sw_title)
                );
            } else {
                let _ = write!(
                    out,
                    r#"<span class="eps-crumb-muted">{}</span><span class="eps-crumb-sep" aria-hidden="true">/</span><span class="eps-crumb-title">{}</span>"#,
                    escape_html(sw_title),
                    escape_html(session_title)
                );
            }
        } else {
            let _ = write!(
                out,
                r#"<span class="eps-crumb-title">{}</span>"#,
                escape_html(session_title)
            );
        }
        if let Some(peer_label) = resolve_remote_peer_label(state) {
            let escaped = escape_html(&peer_label);
            let _ = write!(
                out,
                r#"<span class="eps-peer-badge" title="Remote peer {escaped}">[{escaped}]</span>"#
            );
        }
        if let Some(branch) = active_member_branch(state) {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-branch" title="Git branch">{}<span>{}</span></span>"#,
                icons::BRANCH,
                escape_html(branch)
            );
        }
    }
    out.push_str("</div>");

    // Project workspace secondary tabs: Chat | Inbox (N)
    if is_project_surface && let Some(slug) = &state.active_project_slug {
        let chat_active = state.project_tab == ProjectTab::Chat;
        let inbox_active = state.project_tab == ProjectTab::Inbox;
        let chat_cls = if chat_active { " is-active" } else { "" };
        let inbox_cls = if inbox_active { " is-active" } else { "" };
        let chat_sel = if chat_active { "true" } else { "false" };
        let inbox_sel = if inbox_active { "true" } else { "false" };
        let chat_tabindex = if chat_active { "0" } else { "-1" };
        let inbox_tabindex = if inbox_active { "0" } else { "-1" };
        let proj_pending = state.project_inbox_open_count(slug);

        out.push_str(
            r#"<nav class="eps-view-tabs eps-project-tabs" role="tablist" aria-label="Project views">"#,
        );
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{chat_sel}" tabindex="{chat_tabindex}" class="eps-view-tab eps-project-tab{chat_cls}" data-action="switch-project-tab" data-tab="chat"><span>Chat</span></button>"#
        );
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{inbox_sel}" tabindex="{inbox_tabindex}" class="eps-view-tab eps-project-tab{inbox_cls}" data-action="switch-project-tab" data-tab="inbox"><span>Inbox</span>"#
        );
        if proj_pending > 0 {
            let _ = write!(
                out,
                r#"<span class="eps-tab-badge eps-tabular">{proj_pending}</span>"#
            );
        }
        out.push_str("</button></nav>");
    }

    // Chief of Staff views: Chat | Inbox
    if is_cos_surface {
        let inbox_active = state.active_view == WebView::Inbox;
        let chat_active = !inbox_active;
        let chat_cls = if chat_active { " is-active" } else { "" };
        let inbox_cls = if inbox_active { " is-active" } else { "" };
        let chat_sel = if chat_active { "true" } else { "false" };
        let inbox_sel = if inbox_active { "true" } else { "false" };
        let chat_tabindex = if chat_active { "0" } else { "-1" };
        let inbox_tabindex = if inbox_active { "0" } else { "-1" };
        let pending = if state.inbox_projection.counts.all_open() > 0 {
            state.inbox_projection.counts.all_open()
        } else {
            state.inbox_pending_count
        };

        out.push_str(
            r#"<nav class="eps-view-tabs eps-cos-tabs" role="tablist" aria-label="Chief of Staff views">"#,
        );
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{chat_sel}" tabindex="{chat_tabindex}" class="eps-view-tab eps-cos-tab{chat_cls}" data-action="open-user-agent"><span>Chat</span></button>"#
        );
        let _ = write!(
            out,
            r#"<button type="button" role="tab" aria-selected="{inbox_sel}" tabindex="{inbox_tabindex}" class="eps-view-tab eps-cos-tab{inbox_cls}" data-action="open-inbox"><span>Inbox</span>"#
        );
        if pending > 0 {
            let _ = write!(
                out,
                r#"<span class="eps-tab-badge eps-tabular">{pending}</span>"#
            );
        }
        out.push_str("</button></nav>");
    }

    // First-class Swarm center tabs (Chat | Board | Org Tree) whenever a Swarm is in context
    let in_swarm_context = !is_cos_surface
        && (state.active_view == WebView::Swarm
            || state
                .session_meta
                .as_ref()
                .and_then(|m| m.swarm_id.as_ref())
                .is_some()
            || (state.active_view == WebView::Transcript
                && state.active_swarm_id.is_some()
                && state.session_loading));
    if in_swarm_context && let Some(swarm_key) = state.active_swarm_key() {
        let active_tab = if state.active_view == WebView::Swarm {
            state.swarm_tab
        } else {
            SwarmTab::Chat
        };
        // The Board may be paged. Its loaded row count is not a total.
        let unread = state.swarm_unread_mentions_for_key(&swarm_key);
        let board_title = (unread > 0).then(|| format!("Unread mentions: {unread}"));
        let active_agents = state.swarm_active_member_count(&swarm_key);
        let agents_title = if active_agents > 0 {
            format!("{active_agents} running")
        } else {
            "Org Tree".to_owned()
        };

        out.push_str(
            r#"<nav class="eps-view-tabs eps-swarm-tabs" role="tablist" aria-label="Swarm views">"#,
        );
        for (tab, key, label, badge_opt, title_opt) in [
            (SwarmTab::Chat, "chat", "Chat", None, None),
            (
                SwarmTab::Board,
                "board",
                "Board",
                None,
                board_title.as_deref(),
            ),
            (
                SwarmTab::Agents,
                "agents",
                "Org Tree",
                (active_agents > 0).then_some(active_agents),
                Some(agents_title.as_str()),
            ),
        ] {
            let is_active = active_tab == tab;
            let active_cls = if is_active { " is-active" } else { "" };
            let aria_sel = if is_active { "true" } else { "false" };
            let tabindex = if is_active { "0" } else { "-1" };
            let title_attr = title_opt
                .map(|t| format!(r#" title="{}""#, escape_html(t)))
                .unwrap_or_default();
            let _ = write!(
                out,
                r#"<button type="button" role="tab" aria-selected="{aria_sel}" tabindex="{tabindex}" class="eps-view-tab eps-swarm-tab{active_cls}" data-action="switch-swarm-tab" data-tab="{key}"{title_attr}><span>{label}</span>"#
            );
            if let Some(badge) = badge_opt {
                let _ = write!(
                    out,
                    r#"<span class="eps-tab-count eps-tabular">{badge}</span>"#
                );
            } else if tab == SwarmTab::Board && unread > 0 {
                let _ = write!(
                    out,
                    r#"<span class="eps-dot dot-waiting" aria-hidden="true"></span><span class="eps-sr-only">{unread} unread mentions</span>"#
                );
            }
            out.push_str("</button>");
        }
        out.push_str("</nav>");
    }

    out.push_str("</div>");
    render_header_right_controls(state, out);
    out.push_str("</header>");
}

/// Render the unified ADR 0028 `UiRoute::Agent { node_id, tab }` header: canonical `/` path,
/// label, disposition badge, model, workspace mode, privacy pill, memory indicator, `Chat | Board`
/// tab switcher, and quick `+ Spawn Child` button.
fn render_unified_agent_header_left(state: &WebUiState, node_id: &AgentId, out: &mut String) {
    let nodes = state.effective_agent_nodes();
    let canonical_path = state.canonical_agent_path(node_id, &nodes);
    let path_esc = escape_html(&canonical_path);
    let id_esc = escape_html(node_id.as_str());

    out.push_str(r#"<div class="eps-breadcrumb eps-agent-header" data-agent-node-id=""#);
    out.push_str(&id_esc);
    out.push_str(r#"" data-agent-path=""#);
    out.push_str(&path_esc);
    out.push_str(r#"">"#);

    if let Some(node) = nodes.get(node_id) {
        let label_raw = if node.label.trim().is_empty() {
            node.slug.as_str()
        } else {
            node.label.as_str()
        };
        let label_esc = escape_html(label_raw);
        let (disp_slug, disp_label, disp_cls, dot_cls) =
            crate::html::sidebar::disposition_badge_meta(&node.disposition);
        let model_esc = escape_html(&node.model.model);
        let ws_mode_esc = escape_html(node.workspace_mode.as_str());

        let _ = write!(
            out,
            r#"<span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-crumb-title">{label_esc}</span><code class="eps-agent-header-path">{path_esc}</code>"#
        );
        let _ = write!(
            out,
            r#"<span class="eps-pill eps-disposition-badge {disp_cls}" data-disposition="{disp_slug}">{disp_label}</span>"#
        );
        if !node.model.model.trim().is_empty() {
            let _ = write!(
                out,
                r#"<span class="eps-pill eps-pill-model" title="Model">{model_esc}</span>"#
            );
        }
        let _ = write!(
            out,
            r#"<span class="eps-pill eps-pill-workspace-mode" title="Workspace mode">{ws_mode_esc}</span>"#
        );
        match node.privacy {
            PrivacyBoundary::Sealed => {
                let _ = write!(
                    out,
                    r#"<span class="eps-pill eps-pill-sealed" data-privacy="sealed" title="Sealed — strict anti-oracle isolation">{}<span>Sealed</span></span>"#,
                    icons::LOCK
                );
            }
            PrivacyBoundary::OwnerPrivate => {
                let _ = write!(
                    out,
                    r#"<span class="eps-pill eps-pill-owner-private" data-privacy="owner_private" title="OwnerPrivate — owner &amp; local subtree only">{}<span>OwnerPrivate</span></span>"#,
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

        let proj_attr = node
            .project
            .as_ref()
            .map(|p| format!(r#" data-project-slug="{}""#, escape_html(p.as_str())))
            .unwrap_or_default();
        out.push_str("</div>");

        // Canonical Agent tabs: Chat | Board
        out.push_str(
            r#"<nav class="eps-view-tabs eps-agent-tabs" role="tablist" aria-label="Agent views">"#,
        );
        for (tab, key, label) in [
            (AgentTab::Chat, "chat", "Chat"),
            (AgentTab::Board, "board", "Board"),
        ] {
            let is_active = state.active_agent_tab == tab;
            let active_cls = if is_active { " is-active" } else { "" };
            let aria_sel = if is_active { "true" } else { "false" };
            let tabindex = if is_active { "0" } else { "-1" };
            let _ = write!(
                out,
                r#"<button type="button" role="tab" aria-selected="{aria_sel}" tabindex="{tabindex}" class="eps-view-tab eps-agent-tab{active_cls}" data-action="select-agent-node" data-node-id="{id_esc}" data-tab="{key}"><span>{label}</span>"#
            );
            if tab == AgentTab::Board && node.board.is_some() {
                out.push_str(r#"<span class="eps-dot dot-working" aria-hidden="true"></span>"#);
            }
            out.push_str("</button>");
        }
        out.push_str("</nav>");

        // Quick + Spawn Child button
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-xs eps-spawn-child-btn" data-action="open-spawn-child" data-parent-id="{path_esc}"{proj_attr} title="Spawn child agent under {path_esc}">{}<span>+ Spawn Child</span></button>"#,
            icons::PLUS
        );
    } else {
        let _ = write!(
            out,
            r#"<span class="eps-crumb-title">{id_esc}</span><code class="eps-agent-header-path">{path_esc}</code></div>"#
        );
    }
}

fn render_header_right_controls(state: &WebUiState, out: &mut String) {
    // Right: restrained contextual controls (Offline branch reconciliation, running Tasks pill,
    // Trace toggle when open, and compact Nodes + Theme when sidebar is collapsed)
    out.push_str(r#"<div class="eps-header-controls">"#);

    // Offline-branch reconciliation pill
    if let Some(notice) = &state.divergent_branch {
        let node = escape_html(&notice.node_label);
        let _ = write!(
            out,
            r#"<button type="button" class="eps-header-pill eps-reconcile-pill" data-action="open-modal" data-modal="reconcile_branch" title="Compare and reconcile divergent offline branch">{}<span>Also continued offline on {node} · Compare</span></button>"#,
            icons::BRANCH
        );
    }

    // Quiet running-only Background Tasks pill (no red failure badges shouting in the topbar)
    let running_tasks = state
        .tasks
        .iter()
        .filter(|t| {
            !state.dismissed_task_ids.contains(t.id.as_str())
                && matches!(t.state, TaskState::Running)
        })
        .count();
    if running_tasks > 0 {
        let w = if running_tasks == 1 { "task" } else { "tasks" };
        let label = format!("{running_tasks} {w} running");
        let _ = write!(
            out,
            r#"<button type="button" class="eps-header-pill eps-tasks-pill eps-pill-tasks is-running" data-action="open-tasks-modal" title="Inspect background task logs (/tasks)"><span class="eps-dot dot-working" aria-hidden="true"></span><span class="eps-tabular">{}</span></button>"#,
            escape_html(&label)
        );
    }

    let is_transcript_view = state.active_view != WebView::Inbox
        && !(state.active_view == WebView::Swarm && state.swarm_tab != SwarmTab::Chat)
        && !(state.active_view == WebView::Project && state.project_tab != ProjectTab::Chat);

    if let Some(pair) = &state.rendezvous_pairing {
        let _ = write!(
            out,
            r#"<span class="eps-zk-badge" title="Zero-Knowledge Rendezvous active (swarm {})"><span class="eps-dot"></span>Zero-Knowledge Rendezvous</span>"#,
            escape_html(pair.swarm_id.as_str())
        );
    }

    // Persistent honest Trust-Mode Badge (strictly CSS classes only, zero inline style=).
    crate::html::render_trust_mode_badge(state, out);

    // Explicit user-confirmed TOFU-verified PWA update banner (never silent skipWaiting).
    crate::html::render_pwa_update_banner(state, out);

    if is_transcript_view && state.show_trace {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-trace-toggle is-active" data-action="toggle-trace" aria-pressed="true" title="Hide execution trace (/trace)">{}<span>Hide trace</span></button>"#,
            icons::TERMINAL
        );
    }

    if !state.sidebar_open {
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
        let status_aria = if node_count > 0 {
            let noun = if node_count == 1 { "node" } else { "nodes" };
            format!("{status_label} · {node_count} {noun} — Nodes & Devices")
        } else {
            format!("{status_label} — Nodes & Devices")
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-header-pill eps-status-pill {status_tone}{nodes_active}" data-action="open-modal" data-modal="nodes" title="Nodes &amp; Devices" aria-label="{}"><span class="eps-status-dot" aria-hidden="true"></span><span class="eps-status-label">{status_label}</span>"#,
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

        let (theme_ico, theme_title) = match state.theme {
            ThemeMode::Dark => (icons::SUN, "Switch to Light mode"),
            ThemeMode::Light => (icons::MOON, "Switch to Dark mode"),
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-theme-btn" data-action="toggle-theme" title="{theme_title}" aria-label="{theme_title}">{theme_ico}</button>"#
        );
    }

    out.push_str("</div>");
}

fn render_banners(state: &WebUiState, ob: &OnboardingView, out: &mut String) {
    match &state.connection {
        ConnectionStatus::Reconnecting { attempt } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-warn" role="status"><span>Reconnecting to daemon (attempt {attempt})…</span><button type="button" class="eps-banner-link" data-action="onboarding-retry-connect">Retry Connection</button><button type="button" class="eps-banner-link" data-action="open-diagnostics">Inspect Diagnostics</button></div>"#
            );
        }
        ConnectionStatus::Disconnected { reason } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-error" role="alert"><span>Disconnected: {}</span><button type="button" class="eps-banner-link" data-action="onboarding-retry-connect">Retry Connection</button><button type="button" class="eps-banner-link" data-action="open-diagnostics">Inspect Diagnostics</button></div>"#,
                escape_html(reason)
            );
        }
        ConnectionStatus::Connecting => {
            if !ob.healthy && ob.offline_recovery.is_some() && !state.transcript.is_empty() {
                onboarding::render_stage0_offline_banner(ob, out);
            }
        }
        ConnectionStatus::Connected => {}
    }

    if let WritabilityCheck::ReadOnly {
        reason: ReadOnlyReason::PinnedNodeOffline { node_label },
    } = state.active_project_cos_writability()
    {
        let _ = write!(
            out,
            r#"<div class="eps-banner eps-banner-warn eps-banner-pinned-offline" role="status"><span class="eps-remote-banner-text">{} Pinned node <strong>{}</strong> is offline — read-only. Your unsent draft is preserved.</span><span class="eps-chip eps-chip-subtle">read-only</span></div>"#,
            icons::NODE,
            escape_html(&node_label)
        );
    } else if let Some(remote) = &state.remote_session_view {
        let read_only = !state.is_peer_writable(&remote.peer_id);
        let (path, rtt_ms, is_local) = state.peer_transport_telemetry(&remote.peer_id);
        let transport_chip = format_transport_chip(path, rtt_ms, is_local);
        if read_only {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-remote" role="status"><span class="eps-remote-banner-text">{} Viewing remote session on <strong>{}</strong></span><span class="eps-chip eps-chip-subtle">read-only</span></div>"#,
                icons::NODE,
                escape_html(&remote.node_label)
            );
        } else {
            let chip_label = transport_chip.as_deref().unwrap_or("mesh");
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-remote" role="status"><span class="eps-remote-banner-text">{} Connected to remote session on <strong>{}</strong></span><span class="eps-chip eps-chip-accent">{}</span></div>"#,
                icons::NODE,
                escape_html(&remote.node_label),
                escape_html(chip_label)
            );
        }
    }

    if let Some(msg) = &state.status_banner {
        let (cls, role) = if state.status_banner_is_error {
            ("eps-banner eps-banner-error", "alert")
        } else {
            ("eps-banner eps-banner-info", "status")
        };
        let _ = write!(
            out,
            r#"<div class="{cls}" role="{role}"><span>{}</span><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="dismiss-banner" aria-label="Dismiss">{}</button></div>"#,
            escape_html(msg),
            icons::CLOSE
        );
    }
}

/// Calm activity disclosure: tool runs and failures stay quietly folded into the
/// turn's collapsible trace disclosure (`N steps ▸`) without red alert strips.
fn render_activity(pill: &ActivityPillView, idx: usize, out: &mut String) {
    if pill.is_live {
        let _ = write!(
            out,
            r#"<details class="eps-activity-row is-live"><summary class="eps-activity-pill" id="eps-live-activity-{idx}"><span class="eps-dot dot-working" aria-hidden="true"></span>Working…{}</summary><div class="eps-activity-detail">"#,
            icons::CHEVRON_RIGHT
        );
        if pill.label != "Working…" {
            let _ = write!(out, "<span>{}</span>", escape_html(&pill.label));
        }
        if let Some(cmd) = pill
            .command_preview
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let _ = write!(
                out,
                r#"<code class="eps-activity-cmd">$ {}</code>"#,
                escape_html(&truncate_single_line(&strip_ansi(cmd), 64))
            );
        }
        let _ = write!(
            out,
            r#"<button type="button" class="eps-activity-pill" data-action="toggle-trace" data-turn-index="{idx}">Inspect full trace {}</button></div></details>"#,
            icons::CHEVRON_RIGHT
        );
    } else {
        let steps = pill.steps.max(1);
        let noun = if steps == 1 { "step" } else { "steps" };
        let label = escape_html(&pill.label);
        let _ = write!(
            out,
            r#"<button type="button" class="eps-activity-pill" data-action="toggle-trace" data-turn-index="{idx}" aria-label="{label}. Inspect execution trace" title="{label}. Inspect execution trace (/trace)">{steps} {noun}{}</button>"#,
            icons::CHEVRON_RIGHT
        );
    }
}

/// Format a millisecond timestamp into a semantic `<time class="eps-ts">` element (`WUI-P1-15`).
fn render_time_el(ts_ms: u64, out: &mut String) {
    if let Some((iso, short)) = format_concise_time(ts_ms) {
        let _ = write!(
            out,
            r#"<time class="eps-ts" datetime="{iso}" title="{iso}">{short} UTC</time>"#
        );
    }
}

fn render_loading_skeleton(state: &WebUiState, out: &mut String) {
    let loading_label = state
        .pending_session_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|title| format!("Loading {title}…"))
        .unwrap_or_else(|| "Loading conversation…".to_owned());
    let _ = write!(
        out,
        r#"<div class="eps-transcript-loading eps-loading-state" role="status" aria-live="polite"><div class="eps-skeleton eps-skeleton-title"></div><div class="eps-skeleton eps-skeleton-line"></div><div class="eps-skeleton eps-skeleton-line is-short"></div><div class="eps-skeleton eps-skeleton-card"></div><div class="eps-loading-label"><span class="eps-dot dot-pulse" aria-hidden="true"></span><span>{}</span></div></div>"#,
        escape_html(&loading_label)
    );
}

#[cfg(test)]
fn render_transcript_stream(state: &WebUiState, out: &mut String) {
    let iui = IuiView::default();
    let ob = derive_onboarding_view(
        state,
        SurfaceCapabilities::web(),
        &OnboardingState::default(),
    );
    render_transcript_stream_inner(state, &iui, &ob, out);
}

fn render_transcript_stream_inner(
    state: &WebUiState,
    iui: &IuiView,
    ob: &OnboardingView,
    out: &mut String,
) {
    let trace_attr = if state.show_trace { "1" } else { "0" };
    let active_sid = state.active_session_id.as_ref().map(|s| s.as_str());
    let focus_attr = state
        .pending_focus_entry_id
        .as_ref()
        .map(|e| format!(r#" data-focus-entry-id="{}""#, escape_html(e.as_str())))
        .unwrap_or_default();
    let _ = write!(
        out,
        r#"<section class="eps-transcript" role="log" aria-live="polite" tabindex="0" data-trace-visible="{trace_attr}"{focus_attr} aria-label="Conversation transcript">"#
    );
    if state.session_loading {
        render_loading_skeleton(state, out);
        out.push_str("</section>");
        return;
    }
    if state.has_older_entries {
        let remaining = state
            .session_total_entries
            .saturating_sub(state.loaded_transcript_entry_count());
        let label = if state.loading_older_entries {
            "Loading earlier messages…".to_owned()
        } else if remaining > 0 {
            format!("Load earlier messages ({remaining} older entries)")
        } else {
            "Load earlier messages".to_owned()
        };
        let _ = write!(
            out,
            r#"<div class="eps-load-older-bar"><button type="button" class="eps-load-older-btn" data-action="load-older-entries">{}</button></div>"#,
            escape_html(&label)
        );
    }
    let entry_ts: BTreeMap<&str, u64> = state
        .tree_entries
        .iter()
        .filter(|e| e.ts_ms > 0)
        .map(|e| (e.id.as_str(), e.ts_ms))
        .collect();
    let artifacts_by_turn = build_turn_artifact_map(state);
    // Waiting accepts queued prompts, but no tool or stream is active.
    let waiting = state.session_state == SessionState::Waiting;
    if state.transcript.is_empty() && !state.is_session_busy() {
        let show_living_guide =
            ob.visible && (state.active_session_id.is_none() || !ob.ready_for_turns);
        if show_living_guide {
            onboarding::render_onboarding_panel(state, ob, false, out);
        } else {
            render_empty_transcript(state, ob, out);
        }
    } else if state.show_trace {
        for (idx, item) in state.transcript.iter().enumerate() {
            let ts_ms = item_entry_id(item).and_then(|eid| entry_ts.get(eid).copied());
            let turn_arts = artifacts_by_turn
                .get(&idx)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            render_transcript_item(
                idx, item, ts_ms, true, None, turn_arts, active_sid, iui, out,
            );
            match item {
                WebTranscriptItem::BashBlock(block) => {
                    if let Some(pill) = extract_delegation_pill_from_bash(block) {
                        render_delegation_strip(&[pill], out);
                    }
                }
                WebTranscriptItem::SystemNotice { source, body, .. } => {
                    if let Some(pill) = extract_delegation_pill_from_notice(source, body) {
                        render_delegation_strip(&[pill], out);
                    }
                }
                _ => {}
            }
        }
        if state.is_session_busy()
            && !waiting
            && !matches!(
                state.transcript.last(),
                Some(WebTranscriptItem::AssistantTurn(t)) if t.streaming
            )
            && !matches!(
                state.transcript.last(),
                Some(WebTranscriptItem::BashBlock(b)) if b.running
            )
        {
            let label = if state.session_state == SessionState::Compacting {
                "Compacting conversation context…"
            } else {
                "Working…"
            };
            let _ = write!(
                out,
                r#"<div class="eps-streaming-placeholder is-live"><span class="eps-dot dot-pulse" aria-hidden="true"></span>{label}</div>"#,
            );
        }
    } else {
        // [D77] Fold the execution trace into the response or a single live disclosure,
        // while keeping persisted DelegationHandoffPills visible in calm mode too.
        let mut activity = ActivitySummary::default();
        let mut pending_delegations: Vec<DelegationHandoffPill> = Vec::new();
        let last_idx = state.transcript.len().saturating_sub(1);
        let mut tail_is_streaming_text = false;
        for (idx, item) in state.transcript.iter().enumerate() {
            let is_tail = idx == last_idx;
            let ts_ms = item_entry_id(item).and_then(|eid| entry_ts.get(eid).copied());
            match item {
                WebTranscriptItem::BashBlock(block) => {
                    activity.steps += 1;
                    if let Some(pill) = extract_delegation_pill_from_bash(block) {
                        push_dedup_delegation_pill(&mut pending_delegations, pill);
                    }
                    if block.running {
                        activity.running = true;
                        activity.active_tool = Some("bash".to_owned());
                        // Keep the HTML stable across output chunks to preserve
                        // open details. The full trace still shows live line counts.
                        activity.active_command = Some(block.command.clone());
                    }
                    if block.is_failed() {
                        activity.failed += 1;
                    }
                }
                WebTranscriptItem::SystemNotice { source, body, .. } => {
                    activity.steps += 1;
                    if let Some(pill) = extract_delegation_pill_from_notice(source, body) {
                        push_dedup_delegation_pill(&mut pending_delegations, pill);
                    }
                }
                WebTranscriptItem::Compaction { .. }
                | WebTranscriptItem::BranchSummary { .. }
                | WebTranscriptItem::ModelChange { .. } => {
                    activity.steps += 1;
                }
                WebTranscriptItem::UserMessage { text, .. } if is_internal_wakeup_prompt(text) => {
                    activity.steps += 1;
                }
                WebTranscriptItem::AssistantTurn(turn) => {
                    if turn.thought.is_some() {
                        activity.steps += 1;
                        if is_tail && turn.streaming && turn.text.is_empty() {
                            activity.running = true;
                            activity.thinking_active = true;
                        }
                    }
                    if !turn.text.is_empty() {
                        let mut summary = activity.flush_pill(None);
                        if let Some(pill) = summary.take_if(|p| p.is_live) {
                            render_activity(&pill, idx, out);
                        }
                        if !pending_delegations.is_empty() {
                            render_delegation_strip(&pending_delegations, out);
                            pending_delegations.clear();
                        }
                        let turn_arts = artifacts_by_turn
                            .get(&idx)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        render_transcript_item(
                            idx,
                            item,
                            ts_ms,
                            false,
                            summary.as_ref(),
                            turn_arts,
                            active_sid,
                            iui,
                            out,
                        );
                        if is_tail && turn.streaming {
                            tail_is_streaming_text = true;
                        }
                    } else if is_tail && turn.streaming {
                        activity.running = true;
                    }
                }
                WebTranscriptItem::UserMessage { .. }
                | WebTranscriptItem::ImageAttachment(_)
                | WebTranscriptItem::TurnError { .. }
                | WebTranscriptItem::Cancelled { .. } => {
                    if let Some(pill) = activity.flush_pill(None) {
                        render_activity(&pill, idx, out);
                    }
                    if !pending_delegations.is_empty() {
                        render_delegation_strip(&pending_delegations, out);
                        pending_delegations.clear();
                    }
                    render_transcript_item(
                        idx,
                        item,
                        ts_ms,
                        false,
                        None,
                        &[],
                        active_sid,
                        iui,
                        out,
                    );
                }
            }
        }
        let tail_state = if state.is_session_busy() && !waiting && !tail_is_streaming_text {
            Some(state.session_state)
        } else {
            None
        };
        if let Some(pill) = activity.flush_pill(tail_state) {
            render_activity(&pill, state.transcript.len(), out);
        }
        if !pending_delegations.is_empty() {
            render_delegation_strip(&pending_delegations, out);
        }
    }
    if waiting {
        out.push_str(
            r#"<div class="eps-streaming-placeholder is-waiting"><span class="eps-dot dot-waiting" aria-hidden="true"></span>Waiting</div>"#,
        );
    }
    out.push_str("</section>");
}

fn remote_readonly(state: &WebUiState) -> bool {
    state.is_remote_session_read_only()
        || (state.remote_session_view.is_none() && state.active_swarm_host_peer.is_some())
}

fn render_empty_transcript(state: &WebUiState, ob: &OnboardingView, out: &mut String) {
    out.push_str(r#"<div class="eps-empty-hero">"#);
    let _ = write!(
        out,
        r#"<div class="eps-empty-mark" aria-hidden="true">{}{}{}</div>"#,
        icons::BRANCHES,
        icons::BRAND_MARK,
        icons::BRANCHES
    );
    if remote_readonly(state) || is_active_session_retired(state) {
        out.push_str("<h2>No messages yet</h2><p>This transcript is read-only.</p></div>");
        return;
    }
    out.push_str("<h2>What would you like to build?</h2>");
    out.push_str("<p>Edit a prompt or write your own.</p>");
    out.push_str(r#"<div class="eps-empty-starters">"#);
    for (icon, label, prompt) in [
        (
            icons::FOLDER,
            "Explore this repository",
            "Explore this repository and summarize its architecture.",
        ),
        (
            icons::TERMINAL,
            "Run verification checks",
            "Run the project verification suite and summarize any findings.",
        ),
        (
            icons::SWARM,
            "Plan a coordinated swarm",
            "Help me design a multi-agent swarm plan for this feature.",
        ),
    ] {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-starter-chip" data-action="use-starter" data-prompt="{}">{icon}<span>{}</span>{}</button>"#,
            escape_html_attr(prompt),
            escape_html(label),
            icons::CHEVRON_RIGHT
        );
    }
    out.push_str("</div>");
    out.push_str(r#"<div class="eps-empty-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-quick-pill" data-action="open-modal" data-modal="new_swarm">{}<span>New Swarm</span></button>"#,
        icons::SWARM
    );
    if !ob.onboarding_complete {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-quick-pill" data-action="onboarding-reopen">{}<span>Setup Guide</span></button>"#,
            icons::DIAGNOSTICS
        );
    }
    out.push_str("</div></div>");
}

#[allow(clippy::too_many_arguments)]
fn render_transcript_item(
    idx: usize,
    item: &WebTranscriptItem,
    ts_ms: Option<u64>,
    show_trace: bool,
    activity: Option<&ActivityPillView>,
    turn_artifacts: &[TurnArtifactItem],
    active_session_id: Option<&str>,
    iui: &IuiView,
    out: &mut String,
) {
    let item_id_attr = match item_entry_id(item) {
        Some(eid) => escape_html(eid),
        None => format!("idx-{idx}"),
    };
    match item {
        WebTranscriptItem::UserMessage {
            text,
            mode,
            from,
            delegated_by,
            ..
        } => {
            let mode_chip = match mode {
                PromptMode::Normal => "",
                PromptMode::Steer => r#"<span class="eps-chip eps-chip-accent">Steer</span>"#,
                PromptMode::FollowUp => {
                    r#"<span class="eps-chip eps-chip-subtle">Follow-up</span>"#
                }
            };
            let copy_attr = escape_html_attr(text);
            let prompt_kind = classify_user_message(text, from.as_deref(), delegated_by.as_deref());
            match prompt_kind {
                UserPromptKind::CosDelegation => {
                    let raw_chain = match (delegated_by.as_deref(), from.as_deref()) {
                        (Some(db), Some(fr)) if !db.trim().is_empty() && !fr.trim().is_empty() => {
                            format!("{db} → {fr}")
                        }
                        (Some(db), _) if !db.trim().is_empty() => db.replace("->", " → "),
                        (_, Some(fr)) if !fr.trim().is_empty() => format!("user → {fr}"),
                        _ => "user → chief-of-staff".to_owned(),
                    };
                    let title_esc = escape_html_attr(&format!("Delegation chain: {raw_chain}"));
                    let _ = write!(
                        out,
                        r#"<article class="eps-item eps-user eps-user-cos-delegated" data-item-id="{item_id_attr}"><div class="eps-item-head eps-cos-delegation-head"><span class="eps-delegation-from" title="{title_esc}">From Global CoS · on behalf of you</span>{mode_chip}"#
                    );
                    if let Some(ts) = ts_ms {
                        render_time_el(ts, out);
                    }
                    out.push_str(
                        r#"<button type="button" class="eps-delegation-back" data-action="open-user-agent" title="Return to Global Chief of Staff">← Global CoS</button></div>"#,
                    );
                    let _ = write!(
                        out,
                        r#"<div class="eps-item-body eps-user-body">{}</div><div class="eps-msg-actions"><button type="button" class="eps-msg-copy-btn" data-action="copy-text" data-copy-target="user" data-copy-text="{copy_attr}" title="Copy delegated brief">{}<span>Copy</span></button></div></article>"#,
                        escape_html(text),
                        icons::COPY
                    );
                }
                UserPromptKind::Daemon
                | UserPromptKind::SystemNotice
                | UserPromptKind::SwarmMention
                | UserPromptKind::DelegatedBrief => {
                    let (article_cls, chip_cls, chip_label, copy_title) = match prompt_kind {
                        UserPromptKind::Daemon => (
                            "eps-item eps-notice eps-user-system",
                            "eps-chip-subtle",
                            "Daemon",
                            "Copy daemon notice",
                        ),
                        UserPromptKind::SystemNotice => (
                            "eps-item eps-notice eps-user-system",
                            "eps-chip-subtle",
                            "System Notice",
                            "Copy system notice",
                        ),
                        UserPromptKind::SwarmMention => (
                            "eps-item eps-notice eps-user-system",
                            "eps-chip-subtle",
                            "Swarm Mention",
                            "Copy swarm mention",
                        ),
                        UserPromptKind::DelegatedBrief => (
                            "eps-item eps-notice eps-user-delegated",
                            "eps-chip-accent",
                            "Delegated brief",
                            "Copy delegated brief",
                        ),
                        UserPromptKind::Human | UserPromptKind::CosDelegation => unreachable!(),
                    };
                    let _ = write!(
                        out,
                        r#"<article class="{article_cls}" data-item-id="{item_id_attr}"><div class="eps-item-head"><span class="eps-chip {chip_cls}">{chip_label}</span>{mode_chip}"#
                    );
                    if let Some(ts) = ts_ms {
                        render_time_el(ts, out);
                    }
                    let _ = write!(
                        out,
                        r#"</div><div class="eps-item-body eps-user-body">{}</div><div class="eps-msg-actions"><button type="button" class="eps-msg-copy-btn" data-action="copy-text" data-copy-target="user" data-copy-text="{copy_attr}" title="{copy_title}">{}<span>Copy</span></button></div></article>"#,
                        escape_html(text),
                        icons::COPY
                    );
                }
                UserPromptKind::Human => {
                    let _ = write!(
                        out,
                        r#"<article class="eps-item eps-user" data-item-id="{item_id_attr}">"#
                    );
                    if !mode_chip.is_empty() || ts_ms.is_some() {
                        let _ = write!(
                            out,
                            r#"<div class="eps-item-head eps-user-mode">{mode_chip}"#
                        );
                        if let Some(ts) = ts_ms {
                            render_time_el(ts, out);
                        }
                        out.push_str("</div>");
                    }
                    let _ = write!(
                        out,
                        r#"<div class="eps-item-body eps-user-body">{}</div><div class="eps-msg-actions"><button type="button" class="eps-msg-copy-btn" data-action="copy-text" data-copy-target="user" data-copy-text="{copy_attr}" title="Copy message">{}<span>Copy</span></button></div></article>"#,
                        escape_html(text),
                        icons::COPY
                    );
                }
            }
        }
        WebTranscriptItem::AssistantTurn(turn) => {
            let streaming_cls = if turn.streaming { " is-streaming" } else { "" };
            let _ = write!(
                out,
                r#"<article class="eps-item eps-assistant{streaming_cls}" data-item-id="{item_id_attr}">"#
            );

            // Ultra-quiet auto-collapsed reasoning / thought disclosure (trace mode only per [D77])
            if show_trace && let Some(thought) = &turn.thought {
                let state_cls = if thought.collapsed {
                    " is-collapsed"
                } else {
                    " is-open"
                };
                let expanded = if thought.collapsed { "false" } else { "true" };
                let pulse = if turn.streaming {
                    r#"<span class="eps-dot dot-pulse"></span>"#
                } else {
                    ""
                };
                let label = if turn.streaming {
                    "Thinking…"
                } else {
                    "Thinking"
                };
                let chev = if thought.collapsed {
                    icons::CHEVRON_RIGHT
                } else {
                    icons::CHEVRON_DOWN
                };
                let _ = write!(
                    out,
                    r#"<div class="eps-thought{state_cls}"><button type="button" class="eps-thought-toggle" data-action="toggle-thought" data-turn-index="{idx}" aria-expanded="{expanded}">{chev}{pulse}<span>{label}</span><span class="eps-thought-meta eps-tabular">{} chars</span></button>"#,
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
                let _ = write!(
                    out,
                    r#"<div class="eps-item-head">{}<span class="eps-item-role">Assistant</span>"#,
                    icons::BRAND_MARK
                );
                if let Some(ts) = ts_ms {
                    render_time_el(ts, out);
                }
                if !turn.streaming || activity.is_some() {
                    out.push_str(r#"<div class="eps-msg-actions eps-assistant-actions">"#);
                    if let Some(pill) = activity {
                        render_activity(pill, idx, out);
                    }
                    if !turn.streaming {
                        let copy_text =
                            build_clean_assistant_copy_text(turn, active_session_id, iui);
                        let copy_attr = escape_html_attr(&copy_text);
                        let _ = write!(
                            out,
                            r#"<button type="button" class="eps-msg-copy-btn" data-action="copy-text" data-copy-target="assistant" data-copy-text="{copy_attr}" title="Copy response">{}<span>Copy</span></button>"#,
                            icons::COPY
                        );
                    }
                    out.push_str("</div>");
                }
                out.push_str(r#"</div><div class="eps-prose">"#);
                render_assistant_prose(turn, active_session_id, iui, out);
                out.push_str("</div>");
            } else if turn.streaming && (!show_trace || turn.thought.is_none()) {
                out.push_str(
                    r#"<div class="eps-streaming-placeholder"><span class="eps-dot dot-pulse"></span><span>Working…</span></div>"#,
                );
            }

            if !turn_artifacts.is_empty() {
                artifact_drawer::render_turn_artifact_strip(turn_artifacts, out);
            }

            if show_trace && let Some(usage) = &turn.usage {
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
            let clean_body = strip_ansi(body);
            let _ = write!(
                out,
                r#"<article class="eps-item eps-notice" data-item-id="{item_id_attr}"><div class="eps-item-head"><span class="eps-chip eps-chip-subtle">Notice</span><span class="eps-item-role">{}</span>"#,
                escape_html(source)
            );
            if let Some(ts) = ts_ms {
                render_time_el(ts, out);
            }
            let _ = write!(
                out,
                r#"</div><div class="eps-item-body">{}</div></article>"#,
                escape_html(&clean_body)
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
                r#"<article class="eps-item eps-turn-error" role="alert"><span class="eps-chip eps-chip-err">Error</span><span class="eps-error-msg">{}</span><button type="button" class="eps-banner-link" data-action="open-diagnostics">Inspect Diagnostics</button></article>"#,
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
    let status_dot_cls = if block.running {
        "dot-working"
    } else if block.is_failed() {
        "dot-err"
    } else if block.skipped {
        "dot-waiting"
    } else {
        "dot-ok"
    };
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

    let lines = block.line_count();
    let lines_word = if lines == 1 { "line" } else { "lines" };
    let clean_cmd = strip_ansi(&block.command);
    let escaped_call_id = escape_html(&block.call_id);

    // Ultra-calm single-line disclosure pill when collapsed
    if block.collapsed {
        let short_cmd = truncate_single_line(&clean_cmd, 72);
        let _ = write!(
            out,
            r#"<article class="eps-item eps-bash{status_cls} is-collapsed" data-item-id="bash-{escaped_call_id}"><button type="button" class="eps-bash-pill" data-action="toggle-bash" data-call-id="{escaped_call_id}" aria-expanded="false" title="$ {}">{chev}<span class="eps-dot {status_dot_cls}"></span><code class="eps-bash-cmd">$ {}</code><span class="eps-bash-pill-sep" aria-hidden="true">·</span><span class="eps-bash-pill-meta eps-tabular">{lines} {lines_word} · {}</span></button></article>"#,
            escape_html(&clean_cmd),
            escape_html(&short_cmd),
            escape_html(&status_label),
            chev = icons::CHEVRON_RIGHT
        );
        return;
    }

    // WUI-P0-15: Strip raw ANSI CSI/OSC escapes before escaping bash output.
    let raw_output = block.combined_output();
    let clean_output = strip_ansi(&raw_output);
    let short_cmd = truncate_single_line(&clean_cmd, 80);

    // Expanded (or running / failed) structured terminal card
    let _ = write!(
        out,
        r#"<article class="eps-item eps-bash{status_cls}" data-item-id="bash-{escaped_call_id}">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-bash-header"><button type="button" class="eps-bash-toggle" data-action="toggle-bash" data-call-id="{escaped_call_id}" aria-expanded="true">{}{}<code class="eps-bash-cmd">$ {}</code></button><div class="eps-bash-meta">"#,
        icons::CHEVRON_DOWN,
        icons::TERMINAL,
        escape_html(&short_cmd)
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
        r#"<span class="eps-chip {status_pill_cls} eps-tabular">{}</span><span class="eps-bash-lines eps-tabular">{lines} {lines_word}</span>"#,
        escape_html(&status_label)
    );
    let cmd_copy_attr = escape_html_attr(&clean_cmd);
    if !clean_output.is_empty() {
        let out_copy_attr = escape_html_attr(&clean_output);
        if !clean_cmd.trim().is_empty() {
            let _ = write!(
                out,
                r#"<button type="button" class="eps-copy-btn" data-action="copy-text" data-copy-target="bash" data-copy-scope="cmd" data-copy-text="{cmd_copy_attr}" data-copy-label="Copy cmd" title="Copy command">Copy cmd</button>"#
            );
        }
        let _ = write!(
            out,
            r#"<button type="button" class="eps-copy-btn" data-action="copy-text" data-copy-target="bash" data-copy-text="{out_copy_attr}" title="Copy output">Copy</button>"#
        );
    } else {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-copy-btn" data-action="copy-text" data-copy-target="bash" data-copy-scope="cmd" data-copy-text="{cmd_copy_attr}" title="Copy command">Copy</button>"#
        );
    }
    out.push_str("</div></div>");

    // WUI-P1-14: Render full multiline command when expanded instead of truncating to 1 single line.
    if !clean_cmd.trim().is_empty() {
        let _ = write!(
            out,
            r#"<pre class="eps-bash-cmd-full">{}</pre>"#,
            escape_html(&clean_cmd)
        );
    }

    if !clean_output.is_empty() {
        let _ = write!(
            out,
            r#"<pre class="eps-bash-out">{}</pre>"#,
            escape_html(&clean_output)
        );
    } else if block.running {
        out.push_str(
            r#"<div class="eps-bash-empty"><span class="eps-dot dot-pulse"></span><span>Running command…</span></div>"#,
        );
    }
    if let Some(spill) = &block.spilled_log_path {
        let _ = write!(
            out,
            r#"<div class="eps-bash-spill">Output truncated · full log: <code>{}</code></div>"#,
            escape_html(spill)
        );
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
// Sleek Floating Minimalist Composer + Model Popover + Slash Autocomplete
// -----------------------------------------------------------------------------

fn render_model_popover(state: &WebUiState, out: &mut String) {
    let thinking_lbl = thinking_level_label(state.model_config.thinking_level);
    let mut model_title = format!("{} · {thinking_lbl} thinking", state.model_config.model);
    for badge in model_badges(&state.model_config) {
        model_title.push(' ');
        model_title.push_str(badge);
    }
    let open_attr = if state.model_popover_open {
        " open"
    } else {
        ""
    };
    // WUI-P0-13: Disable local-only session mutation controls whenever viewing remote or retired sessions.
    let controls_disabled = state.is_viewing_remote() || is_active_session_retired(state);
    let disabled_attr = if controls_disabled {
        r#" disabled aria-disabled="true""#
    } else {
        ""
    };
    let _ = write!(
        out,
        r#"<details class="eps-model-popover" data-popover="model"{open_attr}>"#
    );
    let model_title = escape_html_attr(&model_title);
    let _ = write!(
        out,
        r#"<summary class="eps-model-trigger" title="{model_title}" aria-label="Model settings, {model_title}">{}<span class="eps-model-trigger-name">{}</span><span class="eps-model-trigger-think">({thinking_lbl})</span>{}</summary>"#,
        icons::SLIDERS,
        escape_html(&state.model_config.model),
        icons::CHEVRON_DOWN
    );

    out.push_str(r#"<div class="eps-model-popover-panel">"#);

    // Model selector
    let _ = write!(
        out,
        r#"<label class="eps-popover-field"><span class="eps-popover-label">Model</span><select class="eps-select" data-action="set-model" aria-label="Model"{disabled_attr}>"#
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
    let _ = write!(
        out,
        r#"<label class="eps-popover-field"><span class="eps-popover-label">Thinking</span><select class="eps-select eps-select-thinking" data-action="set-thinking" aria-label="Thinking level"{disabled_attr}>"#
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

    // Capability toggles
    out.push_str(r#"<div class="eps-popover-section"><span class="eps-popover-label">Capabilities</span><div class="eps-tool-pills" role="group" aria-label="Model capabilities">"#);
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
            r#"<button type="button" class="eps-tool-pill{cls}" data-action="toggle-tool" data-tool="{key}" aria-pressed="{pressed}"{disabled_attr}>{label}</button>"#
        );
    }
    out.push_str("</div></div>");

    // Quiet secondary session utilities tucked inside popover
    out.push_str(r#"<div class="eps-popover-footer">"#);
    if state.total_usage.total_tokens > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-usage-summary eps-tabular" title="{}">{} tokens</span>"#,
            format_usage(&state.total_usage),
            format_compact_tokens(state.total_usage.total_tokens)
        );
    }
    let _ = write!(
        out,
        r#"<button type="button" class="eps-popover-action" data-action="compact-session" title="Compact session (/compact)"{disabled_attr}>{}<span>Compact</span></button>"#,
        icons::COMPACT
    );
    out.push_str("</div></div></details>");
}

pub(crate) fn render_composer_dock_with_onboarding(
    state: &WebUiState,
    ob: &OnboardingView,
    out: &mut String,
) {
    out.push_str(r#"<div class="eps-composer-dock"><div class="eps-composer-wrap">"#);

    // WUI-P0-11: Floating Jump to latest button anchored inside .eps-composer-wrap
    // (`bottom: calc(100% + 12px)`) so it never collides with multiline or mobile composers.
    let _ = write!(
        out,
        r#"<button type="button" class="eps-jump-latest" data-action="jump-latest" hidden>{}<span>Jump to latest</span></button>"#,
        icons::ARROW_DOWN
    );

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

    // Slash-command autocomplete popover (persistent slot for zero-reflow incremental patching)
    out.push_str(r#"<div class="eps-region-slot" data-region="slash-menu">"#);
    render_slash_menu_inner(state, out);
    out.push_str("</div>");

    let is_busy = state.is_session_busy();
    let is_retired = is_active_session_retired(state);
    let pinned_offline_label = match state.active_project_cos_writability() {
        WritabilityCheck::ReadOnly {
            reason: ReadOnlyReason::PinnedNodeOffline { node_label },
        } => Some(node_label),
        _ => None,
    };
    let is_pinned_offline = pinned_offline_label.is_some();
    let is_remote_readonly = !is_pinned_offline && remote_readonly(state);
    let textarea_disabled = is_remote_readonly || is_retired;
    let composer_disabled = textarea_disabled || is_pinned_offline;
    let textarea_disabled_attr = if textarea_disabled {
        r#" disabled aria-disabled="true""#
    } else {
        ""
    };
    let disabled_attr = if composer_disabled {
        r#" disabled aria-disabled="true""#
    } else {
        ""
    };
    let placeholder = if let Some(ref node_lbl) = pinned_offline_label {
        format!("Pinned node '{node_lbl}' is offline — draft preserved (read-only)")
    } else if is_retired {
        "Retired agent transcript — read-only".to_owned()
    } else if let Some(remote) = &state.remote_session_view {
        if is_remote_readonly {
            format!(
                "Read-only remote transcript on {} — controls disabled",
                remote.node_label
            )
        } else {
            format!(
                "Send prompt to {}… (type / for commands)",
                remote.node_label
            )
        }
    } else if is_remote_readonly {
        "Read-only remote view — controls disabled".to_owned()
    } else if is_busy {
        if state.pending_prompt_mode == PromptMode::Steer {
            "Steer after this tool…".to_owned()
        } else {
            "Queue for the next turn…".to_owned()
        }
    } else if !ob.healthy || (ob.visible && !ob.ready_for_turns) {
        "Type / for commands…".to_owned()
    } else {
        "Message or / for commands…".to_owned()
    };

    let form_cls = if is_pinned_offline {
        "eps-composer is-readonly is-pinned-offline"
    } else if composer_disabled {
        "eps-composer is-readonly"
    } else if ob.visible && !ob.ready_for_turns && state.transcript.is_empty() && !is_busy {
        // Slash commands and drafts remain available while setup blocks model turns.
        "eps-composer is-setup"
    } else {
        "eps-composer"
    };
    let _ = write!(
        out,
        r#"<form class="{form_cls}" data-action="submit-prompt"><textarea name="prompt" class="eps-composer-input" rows="1" aria-label="Message prompt" placeholder="{}" title="Enter to send, Shift+Enter for a new line, / for commands"{textarea_disabled_attr}>{}</textarea>"#,
        escape_html(&placeholder),
        escape_html(&state.composer_text)
    );

    out.push_str(r#"<div class="eps-composer-bar">"#);

    render_model_popover(state, out);

    // Right: Steer/Follow-up pending mode toggle (WUI-P1-13) + Stop (when busy) + Send button
    out.push_str(r#"<div class="eps-composer-actions">"#);
    if is_busy {
        let steer_selected = state.pending_prompt_mode == PromptMode::Steer;
        let steer_active = if steer_selected { " is-active" } else { "" };
        let fu_active = if !steer_selected { " is-active" } else { "" };
        let steer_pressed = if steer_selected { "true" } else { "false" };
        let fu_pressed = if !steer_selected { "true" } else { "false" };
        let _ = write!(
            out,
            r#"<div class="eps-mode-seg" role="group" aria-label="Queued prompt mode"><button type="button" class="eps-seg-btn{steer_active}" data-action="set-prompt-mode" data-mode="steer" aria-pressed="{steer_pressed}" title="Interrupt after current tool (⌘⏎)"{disabled_attr}>Steer</button><button type="button" class="eps-seg-btn{fu_active}" data-action="set-prompt-mode" data-mode="followup" aria-pressed="{fu_pressed}" title="Queue after turn finishes"{disabled_attr}>Follow-up</button></div>"#
        );
        let _ = write!(
            out,
            r#"<button type="button" class="eps-stop-btn" data-action="cancel-turn" title="Stop active turn" aria-label="Stop active turn"{disabled_attr}>{}</button>"#,
            icons::STOP
        );
    }
    // Home has no transcript title identifying the recipient. Keep it visible
    // while editing, including when a starter has filled the textarea.
    let home_draft = state.active_session_id.is_none()
        && state.remote_session_view.is_none()
        && !state.session_loading
        && !is_busy
        && !composer_disabled
        && ob.ready_for_turns;
    if home_draft {
        out.push_str(r#"<span class="eps-draft-recipient">To Chief of Staff</span>"#);
    }
    let send_label = match (is_busy, state.pending_prompt_mode) {
        (true, PromptMode::Steer) => "Steer after the current tool",
        (true, _) => "Queue follow-up",
        _ if home_draft => "Send to Chief of Staff",
        _ => "Send",
    };
    let _ = write!(
        out,
        r#"<button type="submit" class="eps-send-btn" title="{send_label} (Enter)" aria-label="{send_label}"{disabled_attr}>{}</button>"#,
        icons::SEND
    );
    out.push_str("</div></div></form>");

    out.push_str("</div></div>");
}

#[cfg(test)]
mod tests {

    use epsilon_proto::{
        EntryId, EntryKind, ModelConfig, PeerId, SessionEntry, SessionId, SessionMeta, SwarmId,
        SwarmMember, SwarmRoster, TaskId, TaskInfo, WorkspaceMode,
    };

    use super::*;
    use crate::state::{AssistantTurnView, RemoteSessionContext, SwarmKey};

    fn make_member(name: &str, sid: &str, state: MemberState) -> SwarmMember {
        SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(sid),
            state,
            model: ModelConfig::new("gemini-2.5-pro"),
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: "/tmp/repo".to_owned(),
            branch: None,
            spawned_by: None,
            parent: None,
            host_peer: None,
            depth: 0,
            last_board_seq: 0,
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        }
    }

    #[test]
    fn empty_transcript_starters_only_target_writable_composers() {
        let mut state = WebUiState::new();
        let ob = derive_onboarding_view(
            &state,
            SurfaceCapabilities::web(),
            &OnboardingState::default(),
        );
        let mut local = String::new();
        render_empty_transcript(&state, &ob, &mut local);
        assert!(local.contains(r#"data-action="use-starter" data-prompt="#));
        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: PeerId::from("peer-mac-1"),
            node_label: "mac".to_owned(),
            session_id: SessionId::from("sess-rem-1"),
        });
        let mut remote = String::new();
        render_empty_transcript(&state, &ob, &mut remote);
        assert!(remote.contains("read-only"));
        assert!(!remote.contains(r#"data-action="use-starter""#));
    }

    #[test]
    fn loading_skeleton_provisional_breadcrumb_and_solo_title_preference() {
        let mut state = WebUiState::new();
        state.session_loading = true;
        state.pending_session_title = Some("self-host / coordinator".to_owned());
        // Even if stale transcript entries exist, session_loading renders the skeleton only.
        state.transcript.push(WebTranscriptItem::UserMessage {
            id: None,
            text: "stale previous session text".to_owned(),
            mode: PromptMode::Normal,
            from: None,
            delegated_by: None,
        });

        let mut html = String::new();
        render_workspace(&state, &mut html);
        assert!(html.contains("eps-transcript-loading"));
        assert!(html.contains("eps-skeleton"));
        assert!(html.contains("Loading self-host / coordinator…"));
        assert!(!html.contains("stale previous session text"));
        assert!(!html.contains("What would you like to build?"));
        // Swarm = Coordinator Chat: never render redundant "self-host / coordinator" crumb.
        assert!(html.contains(r#"<span class="eps-crumb-title">self-host</span>"#));
        assert!(!html.contains(r#"<span class="eps-crumb-title">coordinator</span>"#));
        assert!(!html.contains("style="));

        // Non-coordinator worker still renders "Swarm / worker" breadcrumb.
        state.pending_session_title = Some("self-host / worker-1".to_owned());
        let mut worker_html = String::new();
        render_header(&state, &mut worker_html);
        assert!(worker_html.contains(r#"<span class="eps-crumb-muted">self-host</span>"#));
        assert!(worker_html.contains(r#"<span class="eps-crumb-title">worker-1</span>"#));

        // WUI-P1-06: Solo and reflector sessions prefer meta.title over "solo" / "self-reflect".
        state.session_loading = false;
        state.pending_session_title = None;
        state.session_meta = Some(SessionMeta {
            session_id: SessionId::from("sess-solo-1"),
            project_key: "proj".to_owned(),
            workspace_path: "/tmp/repo".to_owned(),
            title: Some("Fix login cookie flow".to_owned()),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: 1_700_000_000_000,
            head_id: None,
            swarm_id: None,
            agent_name: Some("solo".to_owned()),
            is_reflector: false,
            direnv_mode: None,
        });
        let mut solo_html = String::new();
        render_header(&state, &mut solo_html);
        assert!(
            solo_html.contains(r#"<span class="eps-crumb-title">Fix login cookie flow</span>"#)
        );
        assert!(!solo_html.contains(r#"<span class="eps-crumb-title">solo</span>"#));

        state.session_meta.as_mut().unwrap().is_reflector = true;
        state.session_meta.as_mut().unwrap().agent_name = Some("self-reflect".to_owned());
        state.session_meta.as_mut().unwrap().title = Some("Reflect on deploy".to_owned());
        let mut refl_html = String::new();
        render_header(&state, &mut refl_html);
        assert!(refl_html.contains(r#"<span class="eps-crumb-title">Reflect on deploy</span>"#));
        assert!(!refl_html.contains("self-reflect"));
    }

    #[test]
    fn jump_latest_inside_composer_wrap_and_canvas_aria_landmarks() {
        let state = WebUiState::new();
        let mut html = String::new();
        render_workspace(&state, &mut html);

        assert!(
            html.contains(r#"<div class="eps-workspace" id="eps-main-content" tabindex="-1">"#)
        );
        assert!(html.contains(r#"data-scroll-key="transcript" tabindex="0""#));
        assert!(html.contains(
            r#"<section class="eps-transcript" role="log" aria-live="polite" tabindex="0""#
        ));
        assert!(html.contains(r#"aria-label="Message prompt""#));

        // WUI-P0-11: Jump to latest MUST live inside .eps-composer-wrap, never before data-region="composer".
        let composer_pos = html
            .find(r#"<div class="eps-composer-wrap">"#)
            .expect("composer wrap");
        let jump_pos = html
            .find(r#"class="eps-jump-latest""#)
            .expect("jump latest button");
        assert!(
            jump_pos > composer_pos,
            "jump-latest must be inside .eps-composer-wrap"
        );
        assert_eq!(
            html.matches(r#"class="eps-jump-latest""#).count(),
            1,
            "exactly one jump-latest button"
        );
        assert!(!html.contains("style="));
    }

    #[test]
    fn clean_copy_attrs_timestamps_and_system_delegated_prompt_styling() {
        let mut state = WebUiState::new();
        let ts_user = 1_700_000_000_000u64;
        let ts_asst = 1_700_000_060_000u64;
        state.tree_entries = vec![
            SessionEntry {
                id: EntryId::from("e-u1"),
                parent_id: None,
                ts_ms: ts_user,
                kind: EntryKind::UserMessage {
                    text: "Line 1\nLine 2".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("e-a1"),
                parent_id: Some(EntryId::from("e-u1")),
                ts_ms: ts_asst,
                kind: EntryKind::UserMessage {
                    text: String::new(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
        ];
        state.transcript = vec![
            WebTranscriptItem::UserMessage {
                id: Some(EntryId::from("e-u1")),
                text: "Line 1\nLine 2".to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            },
            WebTranscriptItem::UserMessage {
                id: None,
                text: "[daemon self-upgrade complete] restarted cleanly".to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            },
            WebTranscriptItem::UserMessage {
                id: None,
                text: "You are Maker maker-s6 in swarm webui-p0-p1-fixes.\nFix canvas.rs"
                    .to_owned(),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            },
            WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from("e-a1")),
                thought: None,
                text: "First paragraph\n\n```rust\nfn main() {}\n```".to_owned(),
                streaming: false,
                usage: None,
                finish_reason: None,
            }),
        ];

        let mut html = String::new();
        render_transcript_stream(&state, &mut html);

        // WUI-P0-12: Exact raw markdown with &#10; newlines and zero <lang>Copy chrome.
        assert!(html.contains(
            r#"data-action="copy-text" data-copy-target="assistant" data-copy-text="First paragraph&#10;&#10;```rust&#10;fn main() {}&#10;```""#
        ));
        assert!(html.contains(
            r#"data-action="copy-text" data-copy-target="user" data-copy-text="Line 1&#10;Line 2""#
        ));
        assert!(html.contains("eps-msg-actions eps-assistant-actions"));

        // WUI-P1-15: <time class="eps-ts"> timestamps + distinct daemon & delegated styling.
        assert!(html.contains(r#"<time class="eps-ts" datetime="2023-11-14T22:13:20Z""#));
        assert!(html.contains(r#"<time class="eps-ts" datetime="2023-11-14T22:14:20Z""#));
        assert!(html.contains("eps-user-system"));
        assert!(html.contains(">Daemon</span>"));
        assert!(html.contains("eps-user-delegated"));
        assert!(html.contains(">Delegated brief</span>"));
        assert!(!html.contains("style="));
    }

    #[test]
    fn remote_readonly_disables_controls_and_renders_peer_badge() {
        let mut state = WebUiState::new();
        state.remote_session_view = Some(RemoteSessionContext {
            peer_id: PeerId::from("peer-mac-1"),
            node_label: "mac".to_owned(),
            session_id: SessionId::from("sess-rem-1"),
        });
        state.model_popover_open = true;
        state.session_state = SessionState::Streaming;
        state.pending_prompt_mode = PromptMode::Steer;

        let mut html = String::new();
        render_workspace(&state, &mut html);

        assert!(
            html.contains(r#"<span class="eps-peer-badge" title="Remote peer mac">[mac]</span>"#)
        );
        assert!(html.contains(r#"<details class="eps-model-popover" data-popover="model" open>"#));
        assert!(html.contains("eps-composer is-readonly"));
        assert!(html.contains(
            r#"name="prompt" class="eps-composer-input" rows="1" aria-label="Message prompt""#
        ));
        assert!(html.contains(r#"disabled aria-disabled="true""#));
        // Model, Thinking, 4 tools, Compact, Textarea, Steer, Follow-up, Stop, Send = 12 disabled controls.
        assert!(html.matches(r#"disabled aria-disabled="true""#).count() >= 10);
        // WUI-P1-13: Steer/Follow-up dispatch set-prompt-mode with aria-pressed.
        assert!(html.contains(
            r#"class="eps-seg-btn is-active" data-action="set-prompt-mode" data-mode="steer" aria-pressed="true""#
        ));
        assert!(html.contains(
            r#"class="eps-seg-btn" data-action="set-prompt-mode" data-mode="followup" aria-pressed="false""#
        ));
        assert!(!html.contains("style="));
    }

    #[test]
    fn bash_strips_ansi_and_renders_multiline_command_with_copy() {
        let mut state = WebUiState::new();
        state.show_trace = true;
        state
            .transcript
            .push(WebTranscriptItem::BashBlock(BashBlockView {
                call_id: "call-ansi-1".to_owned(),
                task_id: None,
                command: "echo line1\necho line2\ncargo test".to_owned(),
                cwd: Some("/tmp/repo".to_owned()),
                stdout: "\x1b[1m\x1b[92mPASS\x1b[0m all tests\n".to_owned(),
                stderr: "\x1b[31mwarn\x1b[0m".to_owned(),
                output_summary: None,
                collapsed: false,
                user_toggled: true,
                running: false,
                exit_code: Some(0),
                is_error: false,
                skipped: false,
                spilled_log_path: None,
            }));

        let mut html = String::new();
        render_transcript_stream(&state, &mut html);

        // WUI-P0-15: Zero raw ESC / CSI sequences rendered.
        assert!(!html.contains('\x1b'));
        assert!(!html.contains("[1m"));
        assert!(!html.contains("[92m"));
        assert!(html.contains("PASS all tests"));
        assert!(html.contains("warn"));

        // WUI-P1-14: Full multiline command rendered in <pre class="eps-bash-cmd-full"> with Copy cmd.
        assert!(
            html.contains(
                "<pre class=\"eps-bash-cmd-full\">echo line1\necho line2\ncargo test</pre>"
            )
        );
        assert!(html.contains(
            r#"data-copy-scope="cmd" data-copy-text="echo line1&#10;echo line2&#10;cargo test""#
        ));
        assert!(!html.contains("style="));
    }

    #[test]
    fn header_tasks_pill_swarm_active_count_and_collapsed_sidebar_controls() {
        let mut state = WebUiState::new();
        state.sidebar_open = false;
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;
        state.active_swarm_id = Some(SwarmId::from("sw-1"));
        let key = SwarmKey::local(SwarmId::from("sw-1"));
        let mut members = BTreeMap::new();
        members.insert(
            "coordinator".to_owned(),
            make_member("coordinator", "s1", MemberState::Working),
        );
        members.insert(
            "maker".to_owned(),
            make_member("maker", "s2", MemberState::Waiting),
        );
        members.insert(
            "old-1".to_owned(),
            make_member("old-1", "s3", MemberState::Stopped),
        );
        members.insert(
            "old-2".to_owned(),
            make_member("old-2", "s4", MemberState::Killed),
        );
        state.swarm_rosters.insert(
            key,
            SwarmRoster {
                swarm_id: SwarmId::from("sw-1"),
                title: "WebUI Fixes".to_owned(),
                base_repo_path: "/tmp/repo".to_owned(),
                project: None,
                created_at_ms: 1,
                stall_timeout_ms: None,
                members,
                archived: false,
                archived_at_ms: None,
            },
        );

        state.tasks = vec![
            TaskInfo {
                id: TaskId::from("t-run-1"),
                session_id: SessionId::from("s1"),
                command: "cargo build".to_owned(),
                cwd: "/tmp".to_owned(),
                started_at_ms: 1,
                finished_at_ms: None,
                state: TaskState::Running,
                log_path: Some("/tmp/1.log".to_owned()),
            },
            TaskInfo {
                id: TaskId::from("t-run-2"),
                session_id: SessionId::from("s1"),
                command: "cargo test".to_owned(),
                cwd: "/tmp".to_owned(),
                started_at_ms: 2,
                finished_at_ms: None,
                state: TaskState::Running,
                log_path: Some("/tmp/2.log".to_owned()),
            },
            TaskInfo {
                id: TaskId::from("t-fail-1"),
                session_id: SessionId::from("s1"),
                command: "false".to_owned(),
                cwd: "/tmp".to_owned(),
                started_at_ms: 3,
                finished_at_ms: Some(4),
                state: TaskState::Failed {
                    message: "boom".to_owned(),
                },
                log_path: Some("/tmp/3.log".to_owned()),
            },
            TaskInfo {
                id: TaskId::from("t-dismissed"),
                session_id: SessionId::from("s1"),
                command: "old".to_owned(),
                cwd: "/tmp".to_owned(),
                started_at_ms: 0,
                finished_at_ms: Some(1),
                state: TaskState::Failed {
                    message: "old".to_owned(),
                },
                log_path: Some("/tmp/0.log".to_owned()),
            },
        ];
        state.dismissed_task_ids.insert("t-dismissed".to_owned());

        let mut html = String::new();
        render_header(&state, &mut html);

        // Calm Tasks pill: running count only, NO red failure badges shouting in the topbar.
        assert!(html.contains("eps-pill-tasks is-running"));
        assert!(html.contains("2 tasks running"));
        assert!(!html.contains("has-failed"));
        assert!(!html.contains("1 failed"));

        // Running-only Org Tree badge (1 Working, excluding Waiting/Stopped/Killed) + roving tabindex.
        assert!(html.contains(r#"data-tab="agents" title="1 running"><span>Org Tree</span><span class="eps-tab-count eps-tabular">1</span>"#));
        assert!(html.contains(r#"role="tab" aria-selected="true" tabindex="0" class="eps-view-tab eps-swarm-tab is-active" data-action="switch-swarm-tab" data-tab="board""#));
        assert!(html.contains(r#"role="tab" aria-selected="false" tabindex="-1" class="eps-view-tab eps-swarm-tab" data-action="switch-swarm-tab" data-tab="chat""#));

        // Branches button is removed from topbar.
        assert!(!html.contains("eps-branches-pill"));

        // Collapsed sidebar shows ONE compact Nodes status pill + theme toggle (no separate Pair/Diagnostics buttons).
        assert!(html.contains(r#"data-action="open-modal" data-modal="nodes""#));
        assert!(!html.contains(r#"eps-pair-quick-btn"#));
        assert!(!html.contains(r#"eps-diag-quick-btn"#));
        assert!(html.contains(r#"data-action="toggle-theme""#));
        assert!(!html.contains("style="));
    }

    #[test]
    fn cos_surface_renders_chat_and_inbox_tabs_and_quiet_failures_fold_in_calm_mode() {
        let mut state = WebUiState::new();
        state.active_view = WebView::Inbox;
        state.inbox_pending_count = 3;

        let mut hdr = String::new();
        render_header(&state, &mut hdr);
        assert!(hdr.contains(r#"<span class="eps-crumb-title">Chief of Staff</span>"#));
        assert!(!hdr.contains("Attention Inbox"));
        assert!(hdr.contains(r#"class="eps-view-tabs eps-cos-tabs""#));
        assert!(hdr.contains(r#"aria-selected="false" tabindex="-1" class="eps-view-tab eps-cos-tab" data-action="open-user-agent"><span>Chat</span>"#));
        assert!(hdr.contains(r#"aria-selected="true" tabindex="0" class="eps-view-tab eps-cos-tab is-active" data-action="open-inbox"><span>Inbox</span><span class="eps-tab-badge eps-tabular">3</span>"#));
        assert!(!hdr.contains("style="));

        // Badge hides cleanly when pending == 0.
        state.inbox_pending_count = 0;
        hdr.clear();
        render_header(&state, &mut hdr);
        assert!(!hdr.contains("eps-tab-badge"));

        // CoS Chat | Inbox tabs render immediately with zero flicker while CoS is loading.
        let mut loading_cos = WebUiState::new();
        loading_cos.active_view = WebView::Transcript;
        loading_cos.session_loading = true;
        loading_cos.pending_session_title = Some("Chief of Staff".to_owned());
        let mut loading_cos_hdr = String::new();
        render_header(&loading_cos, &mut loading_cos_hdr);
        assert!(loading_cos_hdr.contains(r#"class="eps-view-tabs eps-cos-tabs""#));
        assert!(loading_cos_hdr.contains(r#"aria-selected="true" tabindex="0" class="eps-view-tab eps-cos-tab is-active" data-action="open-user-agent""#));

        // Swarm Chat | Board | Org Tree tabs stay visible while coordinator chat is cold-loading.
        let mut loading_swarm = WebUiState::new();
        loading_swarm.active_view = WebView::Transcript;
        loading_swarm.active_swarm_id = Some(SwarmId::from("sw-cold"));
        loading_swarm.session_loading = true;
        loading_swarm.pending_session_title = Some("sw-cold / coordinator".to_owned());
        let mut loading_swarm_hdr = String::new();
        render_header(&loading_swarm, &mut loading_swarm_hdr);
        assert!(loading_swarm_hdr.contains(r#"class="eps-view-tabs eps-swarm-tabs""#));
        assert!(loading_swarm_hdr.contains(r#"data-tab="chat""#));
        assert!(loading_swarm_hdr.contains(r#"data-tab="board""#));
        assert!(loading_swarm_hdr.contains(r#"data-tab="agents""#));

        // Explicit non-RPC fail-closed / validation error banners render with role="alert" & XSS escaping,
        // while info notices render with role="status".
        let mut banner_state = WebUiState::new();
        banner_state.status_banner = Some("Pairing rejected: <script>alert(1)</script>".to_owned());
        banner_state.status_banner_is_error = true;
        let ob = derive_onboarding_view(
            &banner_state,
            SurfaceCapabilities::web(),
            &OnboardingState::default(),
        );
        let mut err_banner = String::new();
        render_banners(&banner_state, &ob, &mut err_banner);
        assert!(err_banner.contains(r#"<div class="eps-banner eps-banner-error" role="alert">"#));
        assert!(err_banner.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!err_banner.contains("<script>"));

        banner_state.status_banner = Some("Saved settings".to_owned());
        banner_state.status_banner_is_error = false;
        let mut info_banner = String::new();
        render_banners(&banner_state, &ob, &mut info_banner);
        assert!(info_banner.contains(r#"<div class="eps-banner eps-banner-info" role="status">"#));
        assert!(info_banner.contains("Saved settings"));

        // Calm mode folds failed bash runs quietly into turn disclosure with zero red failure strips.
        state.active_view = WebView::Transcript;
        state.show_trace = false;
        state.transcript = vec![
            WebTranscriptItem::BashBlock(BashBlockView {
                call_id: "c1".to_owned(),
                task_id: None,
                command: "false".to_owned(),
                cwd: None,
                stdout: String::new(),
                stderr: "boom".to_owned(),
                output_summary: None,
                collapsed: true,
                user_toggled: false,
                running: false,
                exit_code: Some(1),
                is_error: true,
                skipped: false,
                spilled_log_path: None,
            }),
            WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: None,
                thought: None,
                text: "Recovered cleanly.".to_owned(),
                streaming: false,
                usage: None,
                finish_reason: Some("stop".to_owned()),
            }),
        ];
        let mut calm_html = String::new();
        render_transcript_stream(&state, &mut calm_html);
        assert!(calm_html.contains("Recovered cleanly."));
        assert!(calm_html.contains("1 step"));
        assert!(!calm_html.contains("eps-activity-pill is-error"));
        assert!(!calm_html.contains("eps-activity-failure"));
        assert!(!calm_html.contains("style="));

        // Trace mode reveals full bash block details.
        state.show_trace = true;
        if let Some(WebTranscriptItem::BashBlock(b)) = state.transcript.first_mut() {
            b.collapsed = false;
        }
        let mut trace_html = String::new();
        render_transcript_stream(&state, &mut trace_html);
        assert!(trace_html.contains("eps-bash"));
        assert!(trace_html.contains("exit 1"));
        assert!(trace_html.contains("boom"));
        assert!(!trace_html.contains("style="));
    }

    #[test]
    fn turn_artifacts_attach_by_entry_id_and_fallback_to_latest_completed_assistant_turn() {
        use crate::artifact_state::{ArtifactDrawerState, ArtifactTabItem, TurnArtifactItem};

        let mut state = WebUiState::new();
        state.transcript = vec![
            WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from("e-turn-1")),
                thought: None,
                text: "First reply".to_owned(),
                streaming: false,
                usage: None,
                finish_reason: None,
            }),
            WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from("e-turn-2")),
                thought: None,
                text: "Second reply".to_owned(),
                streaming: false,
                usage: None,
                finish_reason: None,
            }),
        ];
        state.turn_artifacts = vec![
            TurnArtifactItem {
                card_id: "art-first".to_owned(),
                scope_id: "solo-1".to_owned(),
                title: "First Diff".to_owned(),
                media_type: "text/x-diff".to_owned(),
                filename: "first.diff".to_owned(),
                file_count: 1,
                is_snapshot: true,
                node_label: None,
                short_sha: Some("112233".to_owned()),
                uri: "epsilon://artifact/art-first".to_owned(),
                tool_call_id: None,
                entry_id: Some("e-turn-1".to_owned()),
            },
            TurnArtifactItem {
                card_id: "art-unmatched".to_owned(),
                scope_id: "solo-1".to_owned(),
                title: "Latest Report".to_owned(),
                media_type: "text/markdown".to_owned(),
                filename: "report.md".to_owned(),
                file_count: 2,
                is_snapshot: false,
                node_label: Some("orcrist".to_owned()),
                short_sha: None,
                uri: "epsilon://artifact/art-unmatched".to_owned(),
                tool_call_id: None,
                entry_id: None,
            },
        ];
        state.artifact_drawer = ArtifactDrawerState {
            open: true,
            title: "Latest Report".to_owned(),
            tabs: vec![ArtifactTabItem {
                title: "Latest Report".to_owned(),
                filename: "report.md".to_owned(),
                media_type: "text/markdown".to_owned(),
                ..Default::default()
            }],
            content_text: Some("# Summary".to_owned()),
            ..Default::default()
        };

        let mut html = String::new();
        render_workspace(&state, &mut html);

        assert!(html.contains(r#"<div class="eps-workspace-shell">"#));
        assert!(html.contains(r#"<aside class="eps-artifact-drawer""#));
        let pos_turn_1 = html.find("First reply").expect("turn 1");
        let pos_art_1 = html.find("First Diff").expect("art 1");
        let pos_turn_2 = html.find("Second reply").expect("turn 2");
        let pos_art_2 = html.find("Latest Report").expect("art 2");
        assert!(pos_turn_1 < pos_art_1 && pos_art_1 < pos_turn_2);
        assert!(pos_turn_2 < pos_art_2);
        assert!(!html.contains("style="));
    }

    #[test]
    fn find_iui_block_for_turn_never_falls_back_across_messages() {
        use epsilon_proto::{
            DaemonEvent, EntryId, EventEnvelope, EventScope, ServerFrame, SessionId,
        };
        use epsilon_ui_model::{SurfaceCapabilities, UiModel, UiWireInput};

        let turn1_src =
            ":::ui title=\"Turn One Card\"\n<Text value=\"Unique Turn 1 Content\" />\n:::";
        let turn2_src =
            ":::ui title=\"Turn Two Card\"\n<Text value=\"Unique Turn 2 Content\" />\n:::";

        // Build an IuiView containing ONLY Turn 1's finalized block (`msg:m-1:b0`).
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        let sid = SessionId::from("sess-strict-iui");
        model.state_mut().active_session_id = Some(sid.clone());
        model
            .state_mut()
            .transcript
            .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from("m-1")),
                thought: None,
                text: turn1_src.to_owned(),
                streaming: false,
                usage: None,
                finish_reason: Some("stop".to_owned()),
            }));
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 1,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("m-1"),
                    usage: None,
                },
            })),
        });
        let iui = model.iui_view();
        assert_eq!(iui.blocks.len(), 1);
        assert_eq!(iui.blocks[0].message_id.as_deref(), Some("m-1"));

        let turn1 = AssistantTurnView {
            id: Some(EntryId::from("m-1")),
            thought: None,
            text: turn1_src.to_owned(),
            streaming: false,
            usage: None,
            finish_reason: Some("stop".to_owned()),
        };
        let turn2_finalized = AssistantTurnView {
            id: Some(EntryId::from("m-2")),
            thought: None,
            text: turn2_src.to_owned(),
            streaming: false,
            usage: None,
            finish_reason: Some("stop".to_owned()),
        };
        let turn3_streaming = AssistantTurnView {
            id: None,
            thought: None,
            text: turn2_src.to_owned(),
            streaming: true,
            usage: None,
            finish_reason: None,
        };
        let turn4_idless_finalized = AssistantTurnView {
            id: None,
            thought: None,
            text: turn2_src.to_owned(),
            streaming: false,
            usage: None,
            finish_reason: Some("stop".to_owned()),
        };

        assert!(find_iui_block_for_turn(&iui, &turn1, Some(sid.as_str()), 0).is_some());
        assert!(find_iui_block_for_turn(&iui, &turn2_finalized, Some(sid.as_str()), 0).is_none());
        assert!(find_iui_block_for_turn(&iui, &turn3_streaming, Some(sid.as_str()), 0).is_none());
        assert!(
            find_iui_block_for_turn(&iui, &turn4_idless_finalized, Some(sid.as_str()), 0).is_none()
        );

        let mut turn2_html = String::new();
        render_assistant_prose(&turn2_finalized, Some(sid.as_str()), &iui, &mut turn2_html);
        assert!(
            !turn2_html.contains("Unique Turn 1 Content"),
            "Turn 2 MUST NEVER render Turn 1's IUI block: {turn2_html}"
        );
        assert!(turn2_html.contains("Turn Two Card"));
    }
}
