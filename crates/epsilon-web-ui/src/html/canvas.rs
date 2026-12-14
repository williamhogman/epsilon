//! Primary conversation canvas: header, banners, streaming transcript, tool cards, and floating composer (`[D72]`).

use std::fmt::Write as _;

use epsilon_proto::PromptMode;

use crate::commands::filter_slash_commands;
use crate::html::{
    active_member_branch, connection_pill, escape_html, format_compact_tokens, format_usage,
    short_path,
};
use crate::icons;
use crate::markdown::render_markdown;
use crate::state::{
    ALL_THINKING_LEVELS, BashBlockView, ImageMarkerView, WebTranscriptItem, WebUiState,
    model_badges, thinking_level_label, truncate_single_line,
};
use crate::transport::{ConnectionStatus, ThemeMode};

pub(crate) fn render_workspace(state: &WebUiState, show_inspector: bool, out: &mut String) {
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
