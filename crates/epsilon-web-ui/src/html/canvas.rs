//! Primary conversation canvas: minimalist header, banners, calm editorial
//! transcript, quiet tool disclosures, and floating composer (`[D72]`).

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
    let empty_cls = if state.transcript.is_empty() {
        " is-empty"
    } else {
        ""
    };
    let _ = write!(
        out,
        r#"<div class="eps-scroll-area{empty_cls}" data-scroll-key="transcript">"#
    );
    out.push_str(r#"<main class="eps-stream">"#);
    render_transcript_stream(state, out);
    out.push_str("</main></div>");

    // Floating Jump to latest button (toggled by app.js when scrolled up)
    let _ = write!(
        out,
        r#"<button type="button" class="eps-jump-latest" data-action="jump-latest" hidden>{}<span>Jump to latest</span></button>"#,
        icons::ARROW_DOWN
    );

    render_composer_dock(state, out);
    out.push_str("</div>");
}

fn is_raw_hex_id(s: &str) -> bool {
    s.len() >= 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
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

fn resolve_session_title(state: &WebUiState) -> (Option<&str>, &str) {
    if let Some(meta) = &state.session_meta {
        let swarm_crumb = meta
            .swarm_id
            .as_ref()
            .map(|sw| resolve_swarm_title(state, sw.as_str()));
        let direct = meta
            .agent_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| meta.title.as_deref().filter(|s| !s.is_empty()));
        if let Some(title) = direct {
            return (swarm_crumb, title);
        }
        if let Some(summary) = state
            .sessions
            .iter()
            .find(|s| s.session_id == meta.session_id)
            && let Some(title) = summary.title.as_deref().filter(|s| !s.is_empty())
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

    (None, "epsilon")
}

fn render_header(state: &WebUiState, show_inspector: bool, out: &mut String) {
    out.push_str(r#"<header class="eps-header">"#);

    // Left: sidebar toggle (when collapsed) + calm human breadcrumb + subtle branch pill
    out.push_str(r#"<div class="eps-header-left">"#);
    if !state.sidebar_open {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn" data-action="toggle-sidebar" title="Open sidebar (⌘B)" aria-label="Open sidebar">{}</button>"#,
            icons::SIDEBAR
        );
    }

    let (swarm_crumb, session_title) = resolve_session_title(state);
    out.push_str(r#"<div class="eps-breadcrumb">"#);
    if let Some(sw_title) = swarm_crumb {
        let _ = write!(
            out,
            r#"<span class="eps-crumb-muted">{}</span><span class="eps-crumb-sep" aria-hidden="true">/</span>"#,
            escape_html(sw_title)
        );
    }
    let _ = write!(
        out,
        r#"<span class="eps-crumb-title">{}</span>"#,
        escape_html(session_title)
    );
    if let Some(branch) = active_member_branch(state) {
        let _ = write!(
            out,
            r#"<span class="eps-pill eps-pill-branch" title="Git branch">{}<span>{}</span></span>"#,
            icons::BRANCH,
            escape_html(branch)
        );
    }
    out.push_str("</div></div>");

    // Right: quiet minimalist controls (paired badge if active, Diagnostics quick dot when
    // sidebar is collapsed, Theme toggle, Inspector toggle)
    out.push_str(r#"<div class="eps-header-controls">"#);

    if let Some(pair) = &state.rendezvous_pairing {
        let _ = write!(
            out,
            r#"<span class="eps-zk-badge" title="Zero-Knowledge Rendezvous active (swarm {})"><span class="eps-dot"></span>Zero-Knowledge Rendezvous</span>"#,
            escape_html(pair.swarm_id.as_str())
        );
    }

    if !state.sidebar_open {
        let (conn_cls, conn_label) = connection_pill(&state.connection);
        let diag_active = if state.diagnostics_open {
            " is-active"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-icon-btn eps-diag-quick-btn {conn_cls}{diag_active}" data-action="toggle-diagnostics" title="Diagnostics ({})" aria-label="System Diagnostics"><span class="eps-dot"></span></button>"#,
            escape_html(&conn_label)
        );
    }

    if has_trace_items(state) || state.show_trace {
        let trace_active = if state.show_trace { " is-active" } else { "" };
        let trace_label = if state.show_trace {
            "Hide trace"
        } else {
            "Show trace"
        };
        let _ = write!(
            out,
            r#"<button type="button" class="eps-trace-toggle{trace_active}" data-action="toggle-trace" title="Toggle raw execution trajectory (/trace)">{}<span>{trace_label}</span></button>"#,
            icons::TERMINAL
        );
    }

    let (theme_ico, theme_title) = match state.theme {
        ThemeMode::Dark => (icons::SUN, "Switch to Light mode"),
        ThemeMode::Light => (icons::MOON, "Switch to Dark mode"),
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-theme-btn" data-action="toggle-theme" title="{theme_title}" aria-label="{theme_title}">{theme_ico}</button>"#
    );

    let insp_cls = if show_inspector { " is-active" } else { "" };
    let inbox_dot = if state.inbox_pending_count > 0 && !show_inspector {
        r#"<span class="eps-icon-indicator" aria-hidden="true"></span>"#
    } else {
        ""
    };
    let _ = write!(
        out,
        r#"<button type="button" class="eps-icon-btn eps-inspector-toggle{insp_cls}" data-action="toggle-inspector" title="Toggle inspector (⌘.)" aria-label="Toggle inspector">{}{inbox_dot}</button>"#,
        icons::INSPECTOR
    );

    out.push_str("</div></header>");
}

fn render_banners(state: &WebUiState, out: &mut String) {
    match &state.connection {
        ConnectionStatus::Reconnecting { attempt } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-warn" role="status"><span>Reconnecting to daemon (attempt {attempt})... replay will resume seamlessly without duplicates.</span><button type="button" class="eps-banner-link" data-action="open-diagnostics">Inspect Diagnostics</button></div>"#
            );
        }
        ConnectionStatus::Disconnected { reason } => {
            let _ = write!(
                out,
                r#"<div class="eps-banner eps-banner-error" role="alert"><span>Disconnected: {}</span><button type="button" class="eps-banner-link" data-action="open-diagnostics">Inspect Diagnostics</button></div>"#,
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

fn is_internal_wakeup_prompt(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("[System Notice (") || trimmed.starts_with("[SwarmMention]")
}

fn has_trace_items(state: &WebUiState) -> bool {
    state.transcript.iter().any(|item| match item {
        WebTranscriptItem::BashBlock(_)
        | WebTranscriptItem::SystemNotice { .. }
        | WebTranscriptItem::Compaction { .. }
        | WebTranscriptItem::BranchSummary { .. }
        | WebTranscriptItem::ModelChange { .. } => true,
        WebTranscriptItem::UserMessage { text, .. } => is_internal_wakeup_prompt(text),
        WebTranscriptItem::AssistantTurn(turn) => turn.thought.is_some() || turn.usage.is_some(),
        WebTranscriptItem::ImageAttachment(_)
        | WebTranscriptItem::TurnError { .. }
        | WebTranscriptItem::Cancelled { .. } => false,
    })
}

struct ActivitySummary {
    steps: usize,
    running: bool,
    failed: usize,
}

impl ActivitySummary {
    fn flush(&mut self, out: &mut String) {
        if self.steps == 0 && !self.running {
            return;
        }
        let (state_cls, dot_cls, label) = if self.running {
            (" is-running", "dot-working", "Working…".to_owned())
        } else if self.failed > 0 {
            let step_word = if self.steps == 1 { "step" } else { "steps" };
            (
                " is-error",
                "dot-waiting",
                format!(
                    "Completed {} {step_word} · {} failed",
                    self.steps, self.failed
                ),
            )
        } else {
            let step_word = if self.steps == 1 { "step" } else { "steps" };
            (
                "",
                "dot-ok",
                format!("Completed in {} {step_word}", self.steps),
            )
        };
        let _ = write!(
            out,
            r#"<div class="eps-activity-row"><button type="button" class="eps-activity-pill{state_cls}" data-action="toggle-trace" title="Click to inspect full execution trace"><span class="eps-dot {dot_cls}" aria-hidden="true"></span><span class="eps-activity-label">{}</span><span class="eps-activity-meta">Show trace</span>{}</button></div>"#,
            escape_html(&label),
            icons::CHEVRON_RIGHT
        );
        self.steps = 0;
        self.running = false;
        self.failed = 0;
    }
}

fn render_transcript_stream(state: &WebUiState, out: &mut String) {
    let trace_attr = if state.show_trace { "1" } else { "0" };
    let _ = write!(
        out,
        r#"<section class="eps-transcript" data-trace-visible="{trace_attr}" aria-label="Conversation transcript">"#
    );
    if state.transcript.is_empty() {
        render_empty_transcript(out);
    } else if state.show_trace {
        for (idx, item) in state.transcript.iter().enumerate() {
            render_transcript_item(idx, item, true, out);
        }
    } else {
        // [D77] Calm human-focused primary view: fold raw trajectory items into a single
        // quiet collapsed activity pill per run while surfacing clean user/assistant prose,
        // visual artifacts, and actionable errors.
        let mut activity = ActivitySummary {
            steps: 0,
            running: false,
            failed: 0,
        };
        let last_idx = state.transcript.len().saturating_sub(1);
        for (idx, item) in state.transcript.iter().enumerate() {
            let is_tail = idx == last_idx;
            match item {
                WebTranscriptItem::BashBlock(block) => {
                    activity.steps += 1;
                    if block.running {
                        activity.running = true;
                    }
                    if block.is_failed() {
                        activity.failed += 1;
                    }
                }
                WebTranscriptItem::SystemNotice { .. }
                | WebTranscriptItem::Compaction { .. }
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
                        }
                    }
                    if !turn.text.is_empty() {
                        activity.flush(out);
                        render_transcript_item(idx, item, false, out);
                    } else if is_tail && turn.streaming {
                        activity.running = true;
                    }
                }
                WebTranscriptItem::UserMessage { .. }
                | WebTranscriptItem::ImageAttachment(_)
                | WebTranscriptItem::TurnError { .. }
                | WebTranscriptItem::Cancelled { .. } => {
                    activity.flush(out);
                    render_transcript_item(idx, item, false, out);
                }
            }
        }
        activity.flush(out);
    }
    out.push_str("</section>");
}

fn render_empty_transcript(out: &mut String) {
    out.push_str(r#"<div class="eps-empty-hero">"#);
    let _ = write!(
        out,
        r#"<div class="eps-empty-mark">{}</div>"#,
        icons::BRAND_MARK
    );
    out.push_str("<h2>What would you like to build?</h2>");
    out.push_str(
        r#"<p>Write a prompt below to get started, spin up a focused swarm, or jump anywhere with <kbd>⌘K</kbd>.</p>"#,
    );
    out.push_str(r#"<div class="eps-empty-starters">"#);
    for (label, prompt) in [
        (
            "Explore this repository",
            "Explore this repository and summarize its architecture.",
        ),
        (
            "Run verification checks",
            "Run the project verification suite and summarize any findings.",
        ),
        (
            "Plan a coordinated swarm",
            "Help me design a multi-agent swarm plan for this feature.",
        ),
    ] {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-starter-chip" data-action="use-starter" data-prompt="{}">{}</button>"#,
            escape_html(prompt),
            escape_html(label)
        );
    }
    out.push_str("</div>");
    out.push_str(r#"<div class="eps-empty-actions">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-quick-pill" data-action="open-modal" data-modal="new_swarm">{}<span>New Swarm</span></button>"#,
        icons::SWARM
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-quick-pill" data-action="open-user-agent">{}<span>User Agent</span></button>"#,
        icons::SPARKLE
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-quick-pill" data-action="open-modal" data-modal="command_palette">{}<span>Command Palette</span><kbd>⌘K</kbd></button>"#,
        icons::SEARCH
    );
    out.push_str("</div></div>");
}

fn render_transcript_item(
    idx: usize,
    item: &WebTranscriptItem,
    show_trace: bool,
    out: &mut String,
) {
    match item {
        WebTranscriptItem::UserMessage { text, mode, .. } => {
            let mode_head = match mode {
                PromptMode::Normal => "",
                PromptMode::Steer => {
                    r#"<div class="eps-user-mode"><span class="eps-chip eps-chip-accent">Steer</span></div>"#
                }
                PromptMode::FollowUp => {
                    r#"<div class="eps-user-mode"><span class="eps-chip eps-chip-subtle">Follow-up</span></div>"#
                }
            };
            let _ = write!(
                out,
                r#"<article class="eps-item eps-user">{mode_head}<div class="eps-item-body eps-user-body">{}</div></article>"#,
                escape_html(text)
            );
        }
        WebTranscriptItem::AssistantTurn(turn) => {
            let streaming_cls = if turn.streaming { " is-streaming" } else { "" };
            let _ = write!(
                out,
                r#"<article class="eps-item eps-assistant{streaming_cls}">"#
            );

            // Ultra-quiet auto-collapsed reasoning / thought disclosure (trace mode only per [D77])
            if show_trace && let Some(thought) = &turn.thought {
                let state_cls = if thought.collapsed {
                    " is-collapsed"
                } else {
                    " is-open"
                };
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
                    r#"<div class="eps-thought{state_cls}"><button type="button" class="eps-thought-toggle" data-action="toggle-thought" data-turn-index="{idx}">{chev}{pulse}<span>{label}</span><span class="eps-thought-meta eps-tabular">{} chars</span></button>"#,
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
                if !turn.streaming {
                    let _ = write!(
                        out,
                        r#"<div class="eps-assistant-actions"><button type="button" class="eps-msg-copy-btn" data-action="copy-text" data-copy-target="assistant" title="Copy response">{}<span>Copy</span></button></div>"#,
                        icons::COPY
                    );
                }
            } else if turn.streaming && (!show_trace || turn.thought.is_none()) {
                out.push_str(
                    r#"<div class="eps-streaming-placeholder"><span class="eps-dot dot-pulse"></span><span>Working…</span></div>"#,
                );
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
            let _ = write!(
                out,
                r#"<article class="eps-item eps-notice"><div class="eps-item-head"><span class="eps-chip eps-chip-subtle">Notice</span><span class="eps-item-role">{}</span></div><div class="eps-item-body">{}</div></article>"#,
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

    // Ultra-calm single-line disclosure pill when collapsed
    if block.collapsed {
        let short_cmd = truncate_single_line(&block.command, 72);
        let _ = write!(
            out,
            r#"<article class="eps-item eps-bash{status_cls} is-collapsed"><button type="button" class="eps-bash-pill" data-action="toggle-bash" data-call-id="{}" title="$ {}">{chev}<span class="eps-dot {status_dot_cls}"></span><code class="eps-bash-cmd">$ {}</code><span class="eps-bash-pill-sep" aria-hidden="true">·</span><span class="eps-bash-pill-meta eps-tabular">{lines} {lines_word} · {}</span></button></article>"#,
            escape_html(&block.call_id),
            escape_html(&block.command),
            escape_html(&short_cmd),
            escape_html(&status_label),
            chev = icons::CHEVRON_RIGHT
        );
        return;
    }

    // Expanded (or running / failed) structured terminal card
    let _ = write!(out, r#"<article class="eps-item eps-bash{status_cls}">"#);
    let _ = write!(
        out,
        r#"<div class="eps-bash-header"><button type="button" class="eps-bash-toggle" data-action="toggle-bash" data-call-id="{}">{}{}<code class="eps-bash-cmd">$ {}</code></button><div class="eps-bash-meta">"#,
        escape_html(&block.call_id),
        icons::CHEVRON_DOWN,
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
        r#"<span class="eps-chip {status_pill_cls} eps-tabular">{}</span><span class="eps-bash-lines eps-tabular">{lines} {lines_word}</span><button type="button" class="eps-copy-btn" data-action="copy-text" data-copy-target="bash">Copy</button></div></div>"#,
        escape_html(&status_label)
    );

    let output = block.combined_output();
    if !output.is_empty() {
        let _ = write!(
            out,
            r#"<pre class="eps-bash-out">{}</pre>"#,
            escape_html(&output)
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
    out.push_str(r#"<details class="eps-model-popover">"#);
    let _ = write!(
        out,
        r#"<summary class="eps-model-trigger" title="Model, thinking &amp; capabilities"><span class="eps-model-trigger-name eps-tabular">{}</span><span class="eps-model-trigger-think">({thinking_lbl})</span>{}</summary>"#,
        escape_html(&state.model_config.model),
        icons::CHEVRON_DOWN
    );

    out.push_str(r#"<div class="eps-model-popover-panel">"#);

    // Model selector
    out.push_str(
        r#"<label class="eps-popover-field"><span class="eps-popover-label">Model</span><select class="eps-select" data-action="set-model" aria-label="Model">"#,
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
        r#"<label class="eps-popover-field"><span class="eps-popover-label">Thinking</span><select class="eps-select eps-select-thinking" data-action="set-thinking" aria-label="Thinking level">"#,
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
            r#"<button type="button" class="eps-tool-pill{cls}" data-action="toggle-tool" data-tool="{key}" aria-pressed="{pressed}">{label}</button>"#
        );
    }
    out.push_str("</div></div>");

    // Quiet secondary session utilities tucked inside popover
    let pair_cls = if state.rendezvous_pairing.is_some() {
        " is-on"
    } else {
        ""
    };
    out.push_str(r#"<div class="eps-popover-footer">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-popover-action" data-action="compact-session" title="Compact session (/compact)">{}<span>Compact</span></button>"#,
        icons::COMPACT
    );
    let _ = write!(
        out,
        r#"<button type="button" class="eps-popover-action{pair_cls}" data-action="open-modal" data-modal="pair_mobile" title="Pair Mobile / Zero-Knowledge Rendezvous"><span>Pair Mobile</span></button>"#
    );
    out.push_str("</div></div></details>");
}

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

    // Slash-command autocomplete popover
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
            "Read-only remote transcript on {} — type / for commands",
            remote.node_label
        )
    } else if is_busy {
        "Queue a follow-up, or press ⌘⏎ to steer mid-turn…".to_owned()
    } else {
        "Ask anything… (type / for commands)".to_owned()
    };

    let form_cls = if is_remote_readonly {
        "eps-composer is-readonly"
    } else {
        "eps-composer"
    };
    let _ = write!(
        out,
        r#"<form class="{form_cls}" data-action="submit-prompt"><textarea name="prompt" class="eps-composer-input" rows="1" placeholder="{}">{}</textarea>"#,
        escape_html(&placeholder),
        escape_html(&state.composer_text)
    );

    out.push_str(r#"<div class="eps-composer-bar">"#);

    // Left: subtle model popover + quiet active capability badges + token usage
    out.push_str(r#"<div class="eps-composer-pills">"#);
    render_model_popover(state, out);
    for badge in model_badges(&state.model_config) {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-accent eps-cap-badge">{}</span>"#,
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

    // Right: Steer/Follow-up mode toggle + Stop (when busy) + circular Send button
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
            r#"<button type="button" class="eps-stop-btn" data-action="cancel-turn" title="Stop active turn" aria-label="Stop active turn">{}</button>"#,
            icons::STOP
        );
    }
    let _ = write!(
        out,
        r#"<button type="submit" class="eps-send-btn" title="Send (Enter)" aria-label="Send">{}</button>"#,
        icons::SEND
    );
    out.push_str("</div></div></form>");

    out.push_str(
        r#"<div class="eps-composer-hints"><span><kbd>Enter</kbd> send</span><span><kbd>⇧⏎</kbd> newline</span><span><kbd>⌘⏎</kbd> steer</span><span><kbd>/</kbd> commands</span><span><kbd>⌘K</kbd> palette</span></div>"#,
    );
    out.push_str("</div></div>");
}
