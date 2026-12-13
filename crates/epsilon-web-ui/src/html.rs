//! Pure XSS-safe HTML escaping and declarative view rendering (`[D55]`).
//!
//! Every dynamic value interpolated into text or double-quoted attributes passes
//! through [`escape_html`] so untrusted model output, bash stdout/stderr, swarm
//! board messages, and branch names can never inject markup or script tags.

use std::fmt::Write as _;

use epsilon_proto::{MemberState, PromptMode, SessionState, TokenUsage};

use crate::state::{
    BashBlockView, WebTranscriptItem, WebUiState, model_badges, thinking_level_label,
};
use crate::transport::{ConnectionStatus, ThemeMode, WebView};

/// Escape HTML special characters for safe interpolation into text nodes and
/// double-quoted HTML attributes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render the full Pi-style minimalist WebUI application into an HTML string.
pub fn render_app_html(state: &WebUiState) -> String {
    let mut html = String::with_capacity(4096);
    let theme_class = match state.theme {
        ThemeMode::Dark => "theme-dark",
        ThemeMode::Light => "theme-light",
    };

    let _ = write!(html, r#"<div class="eps-shell {theme_class}">"#);
    render_header(state, &mut html);
    render_banners(state, &mut html);

    html.push_str(r#"<main class="eps-main">"#);
    match state.active_view {
        WebView::Transcript => render_transcript_view(state, &mut html),
        WebView::Tree => render_tree_view(state, &mut html),
        WebView::Swarm => render_swarm_view(state, &mut html),
        WebView::Sessions => render_sessions_view(state, &mut html),
    }
    html.push_str("</main></div>");
    html
}

fn render_header(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<header class="eps-header">"#);
    out.push_str(r#"<div class="eps-brand-row">"#);
    out.push_str(r#"<span class="eps-brand">epsilon</span>"#);

    if let Some(sid) = &state.active_session_id {
        let _ = write!(
            out,
            r#"<span class="eps-pill eps-session-id">{}</span>"#,
            escape_html(sid.as_str())
        );
    }

    let _ = write!(
        out,
        r#"<span class="eps-pill eps-model-pill">{} ({})</span>"#,
        escape_html(&state.model_config.model),
        thinking_level_label(state.model_config.thinking_level)
    );

    for badge in model_badges(&state.model_config) {
        let _ = write!(
            out,
            r#"<span class="eps-badge eps-cap-badge">{}</span>"#,
            escape_html(badge)
        );
    }

    let _ = write!(
        out,
        r#"<span class="eps-pill eps-state-pill">{}</span>"#,
        session_state_label(state.session_state)
    );

    if state.total_usage.total_tokens > 0 {
        let _ = write!(
            out,
            r#"<span class="eps-usage-summary">{}</span>"#,
            format_usage(&state.total_usage)
        );
    }

    let (conn_class, conn_label) = connection_pill(&state.connection);
    let _ = write!(
        out,
        r#"<span class="eps-pill {conn_class}">{}</span>"#,
        escape_html(&conn_label)
    );
    out.push_str("</div>");

    // Navigation tabs
    out.push_str(r#"<nav class="eps-nav">"#);
    for (view, key, label) in [
        (WebView::Transcript, "transcript", "Transcript"),
        (WebView::Tree, "tree", "/tree"),
        (WebView::Swarm, "swarm", "Swarm"),
        (WebView::Sessions, "sessions", "Sessions"),
    ] {
        let active = if state.active_view == view {
            " is-active"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-tab{active}" data-action="switch-view" data-view="{key}">{label}</button>"#
        );
    }
    let theme_label = match state.theme {
        ThemeMode::Dark => "Light",
        ThemeMode::Light => "Dark",
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-tab eps-theme-btn" data-action="toggle-theme">{theme_label}</button>"#
    );
    out.push_str("</nav></header>");
}

fn render_banners(state: &WebUiState, out: &mut String) {
    match &state.connection {
        ConnectionStatus::Reconnecting { attempt } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-warn" role="status">Reconnecting to daemon (attempt {attempt})... replay cursor preserved.</div>"#
            );
        }
        ConnectionStatus::Disconnected { reason } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-error" role="alert">Disconnected: {}</div>"#,
                escape_html(reason)
            );
        }
        ConnectionStatus::Connecting => {
            out.push_str(
                r#"<div class="eps-banner eps-banner-info" role="status">Connecting to local epsilon daemon...</div>"#,
            );
        }
        ConnectionStatus::Connected => {}
    }

    if let Some(msg) = &state.status_banner {
        let _ = write!(
            out,
            r#"<div class="eps-banner eps-banner-error" role="alert">{}</div>"#,
            escape_html(msg)
        );
    }
}

fn render_transcript_view(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-transcript">"#);
    if state.transcript.is_empty() {
        out.push_str(
            r#"<div class="eps-empty">No transcript entries yet. Select a session or send a prompt.</div>"#,
        );
    } else {
        for (idx, item) in state.transcript.iter().enumerate() {
            render_transcript_item(idx, item, out);
        }
    }
    out.push_str("</section>");

    // Minimalist Pi-style composer
    let is_busy = !matches!(state.session_state, SessionState::Idle);
    out.push_str(r#"<form class="eps-composer" data-action="submit-prompt">"#);
    let _ = write!(
        out,
        r#"<textarea name="prompt" class="eps-composer-input" rows="3" placeholder="Message epsilon...">{}</textarea>"#,
        escape_html(&state.composer_text)
    );
    out.push_str(r#"<div class="eps-composer-actions">"#);
    out.push_str(
        r#"<button type="submit" class="eps-btn eps-btn-primary" data-mode="normal">Send</button>"#,
    );
    out.push_str(
        r#"<button type="button" class="eps-btn" data-action="submit-prompt-mode" data-mode="steer">Steer</button>"#,
    );
    out.push_str(
        r#"<button type="button" class="eps-btn" data-action="submit-prompt-mode" data-mode="follow_up">Follow-up</button>"#,
    );
    if is_busy {
        out.push_str(
            r#"<button type="button" class="eps-btn eps-btn-danger" data-action="cancel-turn">Cancel</button>"#,
        );
    }
    out.push_str("</div></form>");
}

fn render_transcript_item(idx: usize, item: &WebTranscriptItem, out: &mut String) {
    match item {
        WebTranscriptItem::UserMessage { text, mode, .. } => {
            out.push_str(r#"<article class="eps-item eps-user">"#);
            let mode_badge = match mode {
                PromptMode::Normal => "",
                PromptMode::Steer => r#" <span class="eps-badge">[steer]</span>"#,
                PromptMode::FollowUp => r#" <span class="eps-badge">[follow-up]</span>"#,
            };
            let _ = write!(out, r#"<div class="eps-item-role">you{mode_badge}</div>"#);
            let _ = write!(
                out,
                r#"<div class="eps-item-body">{}</div>"#,
                escape_html(text)
            );
            out.push_str("</article>");
        }
        WebTranscriptItem::AssistantTurn(turn) => {
            let streaming_cls = if turn.streaming { " is-streaming" } else { "" };
            let _ = write!(
                out,
                r#"<article class="eps-item eps-assistant{streaming_cls}">"#
            );
            out.push_str(r#"<div class="eps-item-role">epsilon</div>"#);
            if let Some(thought) = &turn.thought {
                let toggle_label = if thought.collapsed {
                    "Show thought"
                } else {
                    "Hide thought"
                };
                let _ = write!(
                    out,
                    r#"<div class="eps-thought"><button type="button" class="eps-collapse-btn" data-action="toggle-thought" data-turn-index="{idx}">{toggle_label}</button>"#
                );
                if !thought.collapsed {
                    let _ = write!(
                        out,
                        r#"<pre class="eps-thought-body">{}</pre>"#,
                        escape_html(&thought.text)
                    );
                }
                out.push_str("</div>");
            }
            if !turn.text.is_empty() {
                let _ = write!(
                    out,
                    r#"<div class="eps-item-body">{}</div>"#,
                    escape_html(&turn.text)
                );
            }
            if let Some(usage) = &turn.usage {
                let _ = write!(
                    out,
                    r#"<footer class="eps-turn-usage">{}</footer>"#,
                    format_usage(usage)
                );
            }
            out.push_str("</article>");
        }
        WebTranscriptItem::BashBlock(block) => render_bash_block(block, out),
        WebTranscriptItem::ImageAttachment(img) => {
            out.push_str(r#"<article class="eps-item eps-image-marker">"#);
            let path = img.path.as_deref().unwrap_or("(image)");
            let _ = write!(
                out,
                r#"<span class="eps-badge">[view_image]</span> {} ({}, {} b64 bytes)"#,
                escape_html(path),
                escape_html(&img.mime_type),
                img.byte_len
            );
            if let Some(err) = &img.error_message {
                let _ = write!(
                    out,
                    r#"<div class="eps-error-text">{}</div>"#,
                    escape_html(err)
                );
            }
            out.push_str("</article>");
        }
        WebTranscriptItem::SystemNotice { source, body, .. } => {
            let _ = write!(
                out,
                r#"<article class="eps-item eps-notice"><span class="eps-badge">[{}]</span> {}</article>"#,
                escape_html(source),
                escape_html(body)
            );
        }
        WebTranscriptItem::Compaction { summary, .. } => {
            let _ = write!(
                out,
                r#"<article class="eps-item eps-compaction"><span class="eps-badge">[compaction]</span> {}</article>"#,
                escape_html(summary)
            );
        }
        WebTranscriptItem::BranchSummary { summary, .. } => {
            let _ = write!(
                out,
                r#"<article class="eps-item eps-branch-summary"><span class="eps-badge">[branch]</span> {}</article>"#,
                escape_html(summary)
            );
        }
        WebTranscriptItem::ModelChange { model, .. } => {
            out.push_str(r#"<article class="eps-item eps-model-change">"#);
            let _ = write!(
                out,
                r#"<span class="eps-badge">[model]</span> {} ({})"#,
                escape_html(&model.model),
                thinking_level_label(model.thinking_level)
            );
            for badge in model_badges(model) {
                let _ = write!(
                    out,
                    r#" <span class="eps-badge eps-cap-badge">{}</span>"#,
                    escape_html(badge)
                );
            }
            out.push_str("</article>");
        }
        WebTranscriptItem::TurnError { message } => {
            let _ = write!(
                out,
                r#"<article class="eps-item eps-turn-error" role="alert"><span class="eps-badge">[error]</span> {}</article>"#,
                escape_html(message)
            );
        }
        WebTranscriptItem::Cancelled { reason, .. } => {
            let detail = reason.as_deref().unwrap_or("turn cancelled");
            let _ = write!(
                out,
                r#"<article class="eps-item eps-cancelled"><span class="eps-badge">[cancelled]</span> {}</article>"#,
                escape_html(detail)
            );
        }
    }
}

fn render_bash_block(block: &BashBlockView, out: &mut String) {
    let status_cls = if block.running {
        " is-running"
    } else if block.is_error {
        " is-error"
    } else {
        " is-ok"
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

    let _ = write!(out, r#"<article class="eps-item eps-bash{status_cls}">"#);
    let _ = write!(
        out,
        r#"<div class="eps-bash-header"><button type="button" class="eps-collapse-btn" data-action="toggle-bash" data-call-id="{}">$ {}</button><span class="eps-badge">{}</span><span class="eps-muted">{} lines</span></div>"#,
        escape_html(&block.call_id),
        escape_html(&block.command),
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
        }
        if let Some(spill) = &block.spilled_log_path {
            let _ = write!(
                out,
                r#"<div class="eps-muted">full log: {}</div>"#,
                escape_html(spill)
            );
        }
    }
    out.push_str("</article>");
}

fn render_tree_view(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-tree">"#);
    out.push_str(
        r#"<div class="eps-panel-header"><h2>Session Tree (/tree)</h2><button type="button" class="eps-btn" data-action="refresh-tree">Refresh</button></div>"#,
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
                r#"<li class="eps-tree-row{active_cls}{head_cls}{sel_cls}" data-entry-id="{eid}">"#,
            );
            let _ = write!(
                out,
                r#"<button type="button" class="eps-tree-select" data-action="select-tree-node" data-entry-id="{eid}"><span class="eps-tree-prefix">{}</span><span class="eps-badge">[{}]</span> <span class="eps-tree-label">{}</span>"#,
                escape_html(&row.prefix),
                escape_html(row.kind_badge),
                escape_html(&row.label)
            );
            if row.is_head {
                out.push_str(r#" <span class="eps-badge eps-head-badge">HEAD</span>"#);
            }
            out.push_str("</button>");
            if !row.is_head {
                let _ = write!(
                    out,
                    r#"<button type="button" class="eps-btn eps-btn-sm" data-action="switch-branch" data-entry-id="{eid}">Switch</button>"#
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
}

fn render_swarm_view(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-swarm">"#);
    out.push_str(r#"<div class="eps-panel-header"><h2>Swarm</h2>"#);
    if !state.swarms.is_empty() {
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
                r#"<button type="button" class="eps-btn eps-btn-sm{active}" data-action="open-swarm" data-swarm-id="{sid}">{sid} ({})</button>"#,
                sw.member_count
            );
        }
        out.push_str("</div>");
    }
    out.push_str(
        r#"<button type="button" class="eps-btn" data-action="refresh-swarm">Refresh</button></div>"#,
    );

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
                r#" <span class="eps-badge eps-project-badge">[proj:{}]</span>"#,
                escape_html(project.as_str())
            );
        }
        out.push_str("</div>");
    }

    // Hierarchical parent-child worker tree ([D45])
    out.push_str(
        r#"<div class="eps-swarm-grid"><div class="eps-swarm-roster"><h3>Worker Hierarchy</h3>"#,
    );
    let rows = state.build_swarm_tree_rows();
    if rows.is_empty() {
        out.push_str(r#"<div class="eps-empty">No active swarm roster loaded.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-worker-tree">"#);
        for row in &rows {
            let name = escape_html(&row.name);
            let sel = if row.is_selected { " is-selected" } else { "" };
            let _ = write!(
                out,
                r#"<li class="eps-worker-row{sel}" data-depth="{}" data-member="{name}">"#,
                row.depth
            );
            let _ = write!(
                out,
                r#"<span class="eps-tree-prefix">{}</span><button type="button" class="eps-worker-name" data-action="select-swarm-member" data-member="{name}">{name}</button> <span class="eps-badge eps-member-{}">{}</span> <span class="eps-muted">{}</span>"#,
                escape_html(&row.prefix),
                member_state_label(row.state),
                member_state_label(row.state),
                escape_html(&row.model.model)
            );
            for badge in model_badges(&row.model) {
                let _ = write!(
                    out,
                    r#" <span class="eps-badge eps-cap-badge">{}</span>"#,
                    escape_html(badge)
                );
            }
            if let Some(branch) = &row.branch {
                let _ = write!(
                    out,
                    r#" <span class="eps-muted">[{}]</span>"#,
                    escape_html(branch)
                );
            }
            let _ = write!(
                out,
                r#" <button type="button" class="eps-btn eps-btn-sm" data-action="jump-worker" data-member="{name}">Jump</button></li>"#
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("</div>");

    // Durable board + @mention composer
    out.push_str(r#"<div class="eps-swarm-board"><h3>Board</h3>"#);
    if state.board_messages.is_empty() {
        out.push_str(r#"<div class="eps-empty">No board messages yet.</div>"#);
    } else {
        out.push_str(r#"<ol class="eps-board-list">"#);
        for msg in &state.board_messages {
            out.push_str(r#"<li class="eps-board-msg">"#);
            let _ = write!(
                out,
                r#"<div class="eps-board-head"><span class="eps-muted">#{}</span> <strong>{}</strong>"#,
                msg.seq,
                escape_html(&msg.from)
            );
            if !msg.mentions.is_empty() {
                for target in &msg.mentions {
                    let _ = write!(
                        out,
                        r#" <span class="eps-badge eps-mention">@{}</span>"#,
                        escape_html(target)
                    );
                }
            }
            let _ = write!(
                out,
                r#"</div><div class="eps-board-body">{}</div></li>"#,
                escape_html(&msg.body)
            );
        }
        out.push_str("</ol>");
    }

    out.push_str(r#"<form class="eps-board-composer" data-action="post-board">"#);
    let _ = write!(
        out,
        r#"<input type="text" name="from" class="eps-input eps-input-sm" value="{}" placeholder="from" />"#,
        escape_html(&state.board_author)
    );
    out.push_str(
        r#"<input type="text" name="body" class="eps-input" placeholder="Post to board (use @worker to mention)..." />"#,
    );
    out.push_str(r#"<button type="submit" class="eps-btn eps-btn-primary">Post</button></form>"#);
    out.push_str("</div></div></section>");
}

fn render_sessions_view(state: &WebUiState, out: &mut String) {
    out.push_str(r#"<section class="eps-panel eps-sessions">"#);
    out.push_str(
        r#"<div class="eps-panel-header"><h2>Sessions</h2><button type="button" class="eps-btn" data-action="refresh-sessions">Refresh</button></div>"#,
    );
    if state.sessions.is_empty() {
        out.push_str(r#"<div class="eps-empty">No daemon sessions found.</div>"#);
    } else {
        out.push_str(r#"<ul class="eps-session-list">"#);
        for s in &state.sessions {
            let sid = escape_html(s.session_id.as_str());
            let active = if state.active_session_id.as_ref() == Some(&s.session_id) {
                " is-active"
            } else {
                ""
            };
            let title = s.title.as_deref().unwrap_or(s.session_id.as_str());
            let _ = write!(
                out,
                r#"<li class="eps-session-row{active}"><div><strong>{}</strong> <span class="eps-badge">{}</span> <span class="eps-muted">{}</span></div><button type="button" class="eps-btn eps-btn-sm" data-action="open-session" data-session-id="{sid}">Open</button></li>"#,
                escape_html(title),
                session_state_label(s.state),
                escape_html(&s.workspace_path)
            );
        }
        out.push_str("</ul>");
    }
    out.push_str("</section>");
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

const fn session_state_label(state: SessionState) -> &'static str {
    match state {
        SessionState::Idle => "idle",
        SessionState::Streaming => "streaming",
        SessionState::RunningTool => "running_tool",
        SessionState::Compacting => "compacting",
        SessionState::Waiting => "waiting",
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
