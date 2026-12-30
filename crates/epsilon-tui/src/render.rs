//! Pi-inspired minimalist `ratatui` renderer for solo transcript, `/tree`,
//! Swarm view, and `/sessions` overlays (ADR 0005, ADR 0010).
//!
//! Guaranteed panic-free at every terminal dimension, including `0x0` and `20x6`.

use epsilon_proto::{
    AgentDisposition, InboxTier, MemberState, PrivacyBoundary, PromptMode, SessionState,
    SystemNoticeKind, WorkspaceMode, is_forbidden_bidi_or_invisible,
};
use epsilon_ui_model::{
    AssistantTurnView, BashBlockView, ImageMarkerView, IuiBlockView, IuiTextSegment,
    SidebarFilterMode, TurnArtifactItem, WebTranscriptItem, split_iui_segments,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};

use crate::iui_render::{IuiRenderFocus, render_iui_block_lines, render_iui_placeholder_lines};
use crate::onboarding_render::{
    push_onboarding_empty_transcript_lines, render_inbox_empty_state, render_onboarding_overlay,
};
use crate::state::{
    ActiveView, AgentTreeNavRow, AppState, ProjectTreeNavRow, SessionsNavigatorMode, SwarmBoardTab,
    TuiArtifactItem, member_state_label, session_state_label, thinking_level_label,
};
use crate::transport::ConnectionStatus;

/// Render the full TUI frame from immutable [`AppState`].
pub fn render(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let banner_height = connection_banner_height(state, area.height);
    let status_bar_height = u16::from(area.height >= 1);
    let notice_height = u16::from(state.status_message.is_some() && area.height >= 5);

    let remaining_for_body = area
        .height
        .saturating_sub(banner_height)
        .saturating_sub(status_bar_height)
        .saturating_sub(notice_height);

    let composer_height = compute_composer_height(state, remaining_for_body);

    let mut constraints: Vec<Constraint> = Vec::with_capacity(5);
    if banner_height > 0 {
        constraints.push(Constraint::Length(banner_height));
    }
    constraints.push(Constraint::Min(0));
    if notice_height > 0 {
        constraints.push(Constraint::Length(notice_height));
    }
    if composer_height > 0 {
        constraints.push(Constraint::Length(composer_height));
    }
    if status_bar_height > 0 {
        constraints.push(Constraint::Length(status_bar_height));
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let mut idx = 0usize;
    if banner_height > 0 {
        render_connection_banner(frame, chunks[idx], state);
        idx += 1;
    }

    let transcript_area = chunks[idx];
    idx += 1;
    if transcript_area.width > 0 && transcript_area.height > 0 {
        render_transcript(frame, transcript_area, state);
    }

    if notice_height > 0 {
        render_status_notice(frame, chunks[idx], state);
        idx += 1;
    }

    if composer_height > 0 {
        let composer_area = chunks[idx];
        idx += 1;
        render_composer(frame, composer_area, state);
    }

    if status_bar_height > 0 && idx < chunks.len() {
        render_status_bar(frame, chunks[idx], state);
    }

    match state.active_view {
        ActiveView::Transcript => {}
        ActiveView::TreeOverlay => render_tree_overlay(frame, area, state),
        ActiveView::SwarmOverlay => render_swarm_overlay(frame, area, state),
        ActiveView::SessionsOverlay => render_sessions_overlay(frame, area, state),
        ActiveView::InboxOverlay => render_inbox_overlay(frame, area, state),
        ActiveView::ArtifactsOverlay => render_artifacts_overlay(frame, area, state),
        ActiveView::OnboardingOverlay => render_onboarding_overlay(frame, area, state),
    }
}

fn connection_banner_height(state: &AppState, total_height: u16) -> u16 {
    if total_height < 2 {
        return 0;
    }
    match state.connection_status {
        ConnectionStatus::Connected { .. } => 0,
        ConnectionStatus::Reconnecting { .. } | ConnectionStatus::Disconnected { .. } => 1,
    }
}

fn compute_composer_height(state: &AppState, available: u16) -> u16 {
    if available <= 1 {
        return 0;
    }
    let desired_lines = state.composer.line_count().clamp(1, 6) as u16;
    if available <= 4 {
        // On very tiny terminals (e.g. 20x6), drop the separator line to preserve transcript space.
        return 1;
    }
    // 1 line hairline separator + desired composer lines, leaving at least 2 lines for transcript.
    let max_composer = available.saturating_sub(2).max(1);
    (desired_lines + 1).min(max_composer)
}

fn render_connection_banner(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let (text, style) = match &state.connection_status {
        ConnectionStatus::Connected { .. } => return,
        ConnectionStatus::Reconnecting {
            target,
            attempt,
            last_error,
        } => {
            let err_suffix = last_error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            (
                format!(
                    " Reconnecting to {} (attempt {}){} — remote turns keep running ",
                    target.short_label(),
                    attempt,
                    err_suffix
                ),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        }
        ConnectionStatus::Disconnected { target, reason } => {
            let onboarding = state.ui_model.onboarding_view();
            let cli_hint = onboarding
                .offline_recovery
                .as_ref()
                .map(|r| format!(" · run `{}`", sanitize_tui_single_line(&r.cli_hint)))
                .unwrap_or_default();
            let suffix = reason
                .as_deref()
                .map(|r| format!(": {r}"))
                .unwrap_or_default();
            (
                format!(
                    " Disconnected from {}{}{} ",
                    target.short_label(),
                    suffix,
                    cli_hint
                ),
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            )
        }
    };

    let para = Paragraph::new(Line::from(Span::styled(text, style))).style(style);
    frame.render_widget(para, area);
}

fn render_transcript(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let ui_state = state.ui_model.state();

    if ui_state.transcript.is_empty() && ui_state.turn_artifacts.is_empty() {
        let project = ui_state
            .session_meta
            .as_ref()
            .map(|m| m.workspace_path.as_str())
            .unwrap_or("no session attached");
        let onboarding = state.ui_model.onboarding_view();
        push_onboarding_empty_transcript_lines(
            &mut lines,
            &onboarding,
            ui_state.daemon_info.is_some(),
            project,
            area.width as usize,
        );
    } else {
        for (idx, item) in ui_state.transcript.iter().enumerate() {
            if idx > 0 {
                lines.push(Line::default());
            }
            push_transcript_item_lines(&mut lines, item, state, area.width);
        }
        for artifact in &ui_state.turn_artifacts {
            if !lines.is_empty() {
                lines.push(Line::default());
            }
            push_turn_artifact_lines(&mut lines, artifact, state);
        }
    }

    let paragraph = Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false });
    let total_visual_lines = paragraph.line_count(area.width);
    let viewport = area.height as usize;
    let max_scroll = total_visual_lines.saturating_sub(viewport);
    let clamped_from_bottom = state.transcript_scroll_from_bottom.min(max_scroll);
    let scroll_y = max_scroll
        .saturating_sub(clamped_from_bottom)
        .min(u16::MAX as usize) as u16;

    frame.render_widget(paragraph.scroll((scroll_y, 0)), area);
}

fn push_turn_artifact_lines(
    lines: &mut Vec<Line<'static>>,
    artifact: &TurnArtifactItem,
    state: &AppState,
) {
    let count_suffix = if artifact.file_count > 1 {
        format!(" ({} files)", artifact.file_count)
    } else {
        String::new()
    };
    if let Some((index, label, is_snapshot)) = state.badge_for_card_id(&artifact.card_id) {
        let clean_label = sanitize_tui_single_line(&label);
        let badge_color = if is_snapshot {
            Color::Yellow
        } else {
            Color::Cyan
        };
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format!("[{index}] "),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{clean_label}{count_suffix}"),
                Style::default().fg(badge_color),
            ),
            Span::styled("  [Ctrl+F]", Style::default().fg(Color::DarkGray)),
        ]));
    } else {
        let clean_card_id = sanitize_tui_single_line(&artifact.card_id);
        let clean_title = sanitize_tui_single_line(&artifact.title);
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format!("[{clean_card_id}] "),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{clean_title} · snap{count_suffix}"),
                Style::default().fg(Color::Yellow),
            ),
            Span::styled("  [Ctrl+F]", Style::default().fg(Color::DarkGray)),
        ]));
    }
}

fn push_transcript_item_lines(
    lines: &mut Vec<Line<'static>>,
    item: &WebTranscriptItem,
    state: &AppState,
    available_width: u16,
) {
    match item {
        WebTranscriptItem::UserMessage { text, mode, .. } => {
            let mode_tag = match mode {
                PromptMode::Normal => None,
                PromptMode::Steer => Some("[steer] "),
                PromptMode::FollowUp => Some("[follow-up] "),
            };
            for (line_idx, raw_line) in text.split('\n').enumerate() {
                let mut spans = Vec::new();
                if line_idx == 0 {
                    spans.push(Span::styled(
                        "> ",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ));
                    if let Some(tag) = mode_tag {
                        let tag_color = if *mode == PromptMode::Steer {
                            Color::Yellow
                        } else {
                            Color::Blue
                        };
                        spans.push(Span::styled(
                            tag.to_owned(),
                            Style::default().fg(tag_color).add_modifier(Modifier::BOLD),
                        ));
                    }
                } else {
                    spans.push(Span::raw("  "));
                }
                spans.push(Span::styled(
                    raw_line.to_owned(),
                    Style::default().add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::from(spans));
            }
            push_inline_artifact_badges_line(lines, &state.inline_badges_for_text(text));
        }
        WebTranscriptItem::AssistantTurn(turn) => {
            push_assistant_turn_lines(lines, turn, state, available_width);
            push_inline_artifact_badges_line(lines, &state.inline_badges_for_text(&turn.text));
        }
        WebTranscriptItem::BashBlock(block) => {
            push_bash_block_lines(lines, block, state.default_bash_collapsed);
        }
        WebTranscriptItem::ImageAttachment(img) => push_image_marker_lines(lines, img),
        WebTranscriptItem::SystemNotice {
            kind, source, body, ..
        } => {
            let kind_label = match kind {
                SystemNoticeKind::TaskCompleted => "task",
                SystemNoticeKind::ScheduleTriggered => "schedule",
                SystemNoticeKind::SwarmMention => "mention",
                SystemNoticeKind::StallCheck => "stall",
                SystemNoticeKind::Info => "info",
                SystemNoticeKind::DrainResumed => "drain",
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  [{kind_label}:{source}] "),
                    Style::default().fg(Color::Magenta),
                ),
                Span::styled(body.clone(), Style::default().fg(Color::Gray)),
            ]));
        }
        WebTranscriptItem::Compaction {
            summary,
            replaces_through_id,
            ..
        } => {
            lines.push(Line::from(Span::styled(
                format!("── compaction (through {replaces_through_id}) ──"),
                Style::default()
                    .fg(Color::DarkGray)
                    .add_modifier(Modifier::DIM),
            )));
            if !summary.is_empty() {
                for s_line in summary.lines() {
                    lines.push(Line::from(Span::styled(
                        format!("  {s_line}"),
                        Style::default()
                            .fg(Color::DarkGray)
                            .add_modifier(Modifier::ITALIC),
                    )));
                }
            }
        }
        WebTranscriptItem::BranchSummary {
            summary,
            abandoned_head_id,
            ..
        } => {
            lines.push(Line::from(Span::styled(
                format!("── branch summary (from {abandoned_head_id}) ──"),
                Style::default().fg(Color::DarkGray),
            )));
            for s_line in summary.lines() {
                lines.push(Line::from(Span::styled(
                    format!("  {s_line}"),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
        WebTranscriptItem::ModelChange { model, .. } => {
            let badges = format_server_tool_badges(model);
            let badge_suffix = if badges.is_empty() {
                String::new()
            } else {
                format!(" {badges}")
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "── model: {} ({}){badge_suffix} ──",
                    model.model,
                    thinking_level_label(model.thinking_level)
                ),
                Style::default().fg(Color::DarkGray),
            )));
        }
        WebTranscriptItem::Cancelled { reason, .. } => {
            let suffix = reason
                .as_deref()
                .map(|r| format!(": {r}"))
                .unwrap_or_default();
            lines.push(Line::from(Span::styled(
                format!("── cancelled{suffix} ──"),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        WebTranscriptItem::TurnError { message } => {
            let style = Style::default().fg(Color::Red).add_modifier(Modifier::BOLD);
            for (line_idx, raw_line) in message.split('\n').enumerate() {
                if line_idx == 0 {
                    lines.push(Line::from(Span::styled(
                        format!("error: {raw_line}"),
                        style,
                    )));
                } else {
                    lines.push(Line::from(Span::styled(
                        format!("       {raw_line}"),
                        style,
                    )));
                }
            }
        }
    }
}

fn push_assistant_turn_lines(
    lines: &mut Vec<Line<'static>>,
    turn: &AssistantTurnView,
    state: &AppState,
    available_width: u16,
) {
    if let Some(thought) = &turn.thought {
        let count = thought.text.lines().count().max(1);
        let thought_style = Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::ITALIC);
        let collapsed = if thought.user_toggled {
            thought.collapsed
        } else {
            state.default_thoughts_collapsed
        };
        if collapsed {
            lines.push(Line::from(Span::styled(
                format!("  ▸ thought ({count} lines) [Ctrl+T]"),
                thought_style,
            )));
        } else {
            lines.push(Line::from(Span::styled(
                format!("  ▾ thought ({count} lines) [Ctrl+T]"),
                thought_style,
            )));
            for t_line in thought.text.lines() {
                lines.push(Line::from(Span::styled(
                    format!("    {t_line}"),
                    thought_style,
                )));
            }
        }
    }

    if !turn.text.is_empty() {
        let segments = split_iui_segments(&turn.text);
        let has_iui = segments
            .iter()
            .any(|seg| matches!(seg, IuiTextSegment::IuiBlock { .. }));

        if !has_iui {
            push_markdown_text_lines(lines, &turn.text, turn.streaming);
        } else {
            let iui_view = state.ui_model.iui_view();
            let focus = IuiRenderFocus {
                focused_block_id: if state.iui_focus.active {
                    state.iui_focus.focused_block_id.as_deref()
                } else {
                    None
                },
                focused_node_id: if state.iui_focus.active {
                    state.iui_focus.focused_node_id.as_deref()
                } else {
                    None
                },
                editing_input_buffer: if state.iui_focus.active && state.iui_focus.editing_input {
                    Some(state.iui_focus.input_buffer.as_str())
                } else {
                    None
                },
            };
            let last_seg = segments.len().saturating_sub(1);
            for (seg_idx, seg) in segments.into_iter().enumerate() {
                let is_last = seg_idx == last_seg;
                match seg {
                    IuiTextSegment::Markdown { text } => {
                        push_markdown_text_lines(lines, &text, turn.streaming && is_last);
                    }
                    IuiTextSegment::IuiBlock {
                        block_index,
                        title,
                        is_html_sandbox,
                        ..
                    } => {
                        if let Some(block_view) =
                            find_iui_block_for_turn(&iui_view.blocks, turn, block_index)
                        {
                            lines.extend(render_iui_block_lines(
                                block_view,
                                available_width,
                                focus,
                                &state.iui_focus.collapsible_overrides,
                            ));
                        } else {
                            lines.extend(render_iui_placeholder_lines(
                                title.as_deref(),
                                is_html_sandbox,
                                available_width,
                            ));
                        }
                        if turn.streaming && is_last {
                            lines.push(Line::from(Span::styled(
                                "▍",
                                Style::default().fg(Color::Cyan),
                            )));
                        }
                    }
                }
            }
        }
    } else if turn.streaming {
        lines.push(Line::from(Span::styled(
            "▍",
            Style::default().fg(Color::Cyan),
        )));
    }
}

fn find_iui_block_for_turn<'a>(
    blocks: &'a [IuiBlockView],
    turn: &AssistantTurnView,
    block_index: usize,
) -> Option<&'a IuiBlockView> {
    if turn.streaming {
        blocks
            .iter()
            .find(|b| b.streaming && b.block_index == block_index)
    } else if let Some(entry_id) = &turn.id {
        blocks.iter().find(|b| {
            !b.streaming
                && b.message_id.as_deref() == Some(entry_id.as_str())
                && b.block_index == block_index
        })
    } else {
        blocks
            .iter()
            .find(|b| !b.streaming && b.message_id.is_none() && b.block_index == block_index)
    }
}

fn push_markdown_text_lines(lines: &mut Vec<Line<'static>>, text: &str, trailing_cursor: bool) {
    let mut in_code_fence = false;
    let raw_lines: Vec<&str> = text.split('\n').collect();
    let last_idx = raw_lines.len().saturating_sub(1);
    for (idx, raw) in raw_lines.into_iter().enumerate() {
        let mut spans = Vec::new();
        if raw.trim_start().starts_with("```") {
            in_code_fence = !in_code_fence;
            spans.push(Span::styled(
                raw.to_owned(),
                Style::default().fg(Color::DarkGray),
            ));
        } else if in_code_fence {
            spans.push(Span::styled(
                raw.to_owned(),
                Style::default().fg(Color::Green),
            ));
        } else if raw.starts_with('#') {
            spans.push(Span::styled(
                raw.to_owned(),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.extend(render_inline_code_spans(raw));
        }

        if trailing_cursor && idx == last_idx {
            spans.push(Span::styled("▍", Style::default().fg(Color::Cyan)));
        }
        lines.push(Line::from(spans));
    }
}

fn push_bash_block_lines(
    lines: &mut Vec<Line<'static>>,
    block: &BashBlockView,
    default_collapsed: bool,
) {
    let collapsed = if block.user_toggled {
        block.collapsed
    } else {
        default_collapsed
    };
    let glyph = if collapsed { "▸" } else { "▾" };
    let (badge_text, badge_style) = if block.skipped {
        ("[skipped]".to_owned(), Style::default().fg(Color::Yellow))
    } else if block.running {
        (
            "[running]".to_owned(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else if let Some(code) = block.exit_code {
        let color = if code == 0 && !block.is_error {
            Color::Green
        } else {
            Color::Red
        };
        (format!("[exit {code}]"), Style::default().fg(color))
    } else if block.is_error {
        ("[error]".to_owned(), Style::default().fg(Color::Red))
    } else {
        ("[done]".to_owned(), Style::default().fg(Color::Green))
    };

    let mut header_spans = vec![
        Span::styled(
            format!("  {glyph} $ "),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(
            if block.command.is_empty() {
                "(bash)".to_owned()
            } else {
                block.command.clone()
            },
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(badge_text, badge_style),
    ];

    if let Some(path) = &block.spilled_log_path {
        header_spans.push(Span::styled(
            format!(" (log: {path})"),
            Style::default().fg(Color::DarkGray),
        ));
    }

    let line_count = block.line_count();
    if collapsed && line_count > 0 {
        header_spans.push(Span::styled(
            format!(" ({line_count} lines, Ctrl+O)"),
            Style::default().fg(Color::DarkGray),
        ));
    }
    lines.push(Line::from(header_spans));

    if !collapsed {
        if !block.stdout.is_empty() {
            for out_line in block.stdout.lines() {
                lines.push(Line::from(Span::styled(
                    format!("    {out_line}"),
                    Style::default().fg(Color::Gray),
                )));
            }
        }
        if !block.stderr.is_empty() {
            for err_line in block.stderr.lines() {
                lines.push(Line::from(Span::styled(
                    format!("    {err_line}"),
                    Style::default().fg(Color::LightRed),
                )));
            }
        }
        if block.stdout.is_empty()
            && block.stderr.is_empty()
            && let Some(summary) = &block.output_summary
        {
            for out_line in summary.lines() {
                lines.push(Line::from(Span::styled(
                    format!("    {out_line}"),
                    Style::default().fg(Color::Gray),
                )));
            }
        }
        if let Some(path) = &block.spilled_log_path {
            lines.push(Line::from(Span::styled(
                format!("    spilled log: {path}"),
                Style::default().fg(Color::DarkGray),
            )));
        }
    }
}

fn push_image_marker_lines(lines: &mut Vec<Line<'static>>, img: &ImageMarkerView) {
    let target = img.path.as_deref().unwrap_or("inline");
    let status = if img.skipped {
        " [skipped]".to_owned()
    } else if img.is_error {
        let detail = img
            .error_message
            .as_deref()
            .map(|e| format!(": {e}"))
            .unwrap_or_default();
        format!(" [error{detail}]")
    } else {
        String::new()
    };
    let color = if img.is_error {
        Color::Red
    } else if img.skipped {
        Color::Yellow
    } else {
        Color::Magenta
    };
    lines.push(Line::from(Span::styled(
        format!("  [image] {target} ({}){status}", img.mime_type),
        Style::default().fg(color),
    )));
}

fn render_status_notice(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    if let Some(msg) = &state.status_message {
        let para = Paragraph::new(Line::from(Span::styled(
            format!(" {}", sanitize_tui_single_line(msg)),
            Style::default().fg(Color::Yellow),
        )));
        frame.render_widget(para, area);
    }
}

fn render_composer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let (input_area, has_hairline) = if area.height >= 2 {
        let sep_area = Rect {
            x: area.x,
            y: area.y,
            width: area.width,
            height: 1,
        };
        let hint_owned = if let Some((idx, total)) = state.iui_focus_progress() {
            if state.iui_focus.editing_input {
                format!(" [IUI Input {idx}/{total}] Type text | Enter: commit | Esc: done ")
            } else {
                format!(
                    " [IUI Focus {idx}/{total}] Tab/Shift+Tab: next | Enter/Space: activate | ←/→: adjust | Esc: exit "
                )
            }
        } else if state.is_busy() {
            " Enter: follow-up | Alt+Enter/Ctrl+S: steer | Esc: cancel ".to_owned()
        } else {
            String::new()
        };
        let sep_line = build_hairline(area.width as usize, &hint_owned);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                sep_line,
                Style::default().fg(Color::DarkGray),
            ))),
            sep_area,
        );
        (
            Rect {
                x: area.x,
                y: area.y.saturating_add(1),
                width: area.width,
                height: area.height.saturating_sub(1),
            },
            true,
        )
    } else {
        (area, false)
    };
    let _ = has_hairline;

    if input_area.width == 0 || input_area.height == 0 {
        return;
    }

    let prompt_glyph = if state.is_busy() { "» " } else { "› " };
    let prompt_color = if state.is_busy() {
        Color::Yellow
    } else {
        Color::Cyan
    };

    let (cursor_row, cursor_col) = state.composer.cursor_row_col();
    let visible_rows = input_area.height as usize;
    let scroll_row = cursor_row.saturating_sub(visible_rows.saturating_sub(1));
    let text_viewport_width = (input_area.width as usize).saturating_sub(2);

    let raw_lines: Vec<&str> = state.composer.text().split('\n').collect();
    let active_line = raw_lines.get(cursor_row).copied().unwrap_or("");
    let cursor_display_col = display_width_of_prefix_chars(active_line, cursor_col);
    let scroll_col = if text_viewport_width == 0 {
        0
    } else {
        cursor_display_col.saturating_sub(text_viewport_width.saturating_sub(1))
    };

    let mut rendered_lines: Vec<Line<'static>> = Vec::with_capacity(raw_lines.len());
    for (idx, line) in raw_lines.into_iter().enumerate() {
        let line_scroll_col = if idx == cursor_row { scroll_col } else { 0 };
        let visible_text = slice_line_from_display_col(line, line_scroll_col, text_viewport_width);
        if idx == 0 {
            rendered_lines.push(Line::from(vec![
                Span::styled(
                    prompt_glyph,
                    Style::default()
                        .fg(prompt_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(visible_text),
            ]));
        } else {
            rendered_lines.push(Line::from(vec![
                Span::styled("  ", Style::default().fg(Color::DarkGray)),
                Span::raw(visible_text),
            ]));
        }
    }

    let para = Paragraph::new(Text::from(rendered_lines)).scroll((scroll_row as u16, 0));
    frame.render_widget(para, input_area);

    if state.active_view == ActiveView::Transcript {
        let rel_row = cursor_row.saturating_sub(scroll_row) as u16;
        let cursor_y = input_area.y.saturating_add(rel_row);
        let rel_col = cursor_display_col
            .saturating_sub(scroll_col)
            .min(u16::MAX as usize) as u16;
        let cursor_x = input_area.x.saturating_add(2).saturating_add(rel_col);
        let max_x = input_area.right().saturating_sub(1);
        let max_y = input_area.bottom().saturating_sub(1);
        if input_area.width > 0 && input_area.height > 0 {
            frame.set_cursor_position((cursor_x.min(max_x), cursor_y.min(max_y)));
        }
    }
}

fn render_status_bar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let mut segments: Vec<String> = Vec::with_capacity(8);
    let model_cfg = state.model_config();
    segments.push(model_cfg.model.clone());
    segments.push(format!(
        "think:{}",
        thinking_level_label(model_cfg.thinking_level)
    ));
    let tool_badges = format_server_tool_badges(model_cfg);
    if !tool_badges.is_empty() {
        segments.push(tool_badges);
    }
    segments.push(format_token_usage(state));
    segments.push(format_connection_badge(&state.connection_status));
    segments.push(format!("bg:{}", state.running_task_count()));

    // Multi-CoS status bar badges driven strictly by `state.ui_model`:
    // `[cos.<slug>]`, `[Sealed]`, `[<node> · offline RO]`.
    let ui_state = state.ui_model.state();
    let active_cos_slug = if ui_state.active_view == epsilon_ui_model::WebView::Project {
        ui_state.active_project_slug.clone()
    } else {
        ui_state.active_session_id.as_ref().and_then(|sid| {
            ui_state
                .cos_instances
                .values()
                .find(|c| &c.session_id == sid)
                .and_then(|c| c.project.clone())
        })
    };
    if let Some(ref slug) = active_cos_slug {
        segments.push(format!("[cos.{}]", slug.as_str()));
        if ui_state.is_project_sealed(slug) {
            segments.push("[Sealed]".to_owned());
        }
        if let epsilon_ui_model::WritabilityCheck::ReadOnly {
            reason: epsilon_ui_model::ReadOnlyReason::PinnedNodeOffline { node_label },
        } = ui_state.active_project_cos_writability()
        {
            segments.push(format!("[{node_label} · offline RO]"));
        }
    }

    if let Some(project) = &state.active_project {
        segments.push(format!("[proj:{}]", project.slug));
        let cross_budget = state.cross_node_budget(&project.slug);
        if let Some(budget) = &project.token_budget
            && let Some(max_total) = budget.max_total_tokens
        {
            if let Some(cb) = cross_budget
                && (cb.aggregate_spent_total > cb.local_spent_total || cb.per_node.len() > 1)
            {
                segments.push(format!(
                    "[budget: {}/{} mesh:{}]",
                    budget.spent_total_tokens, max_total, cb.aggregate_spent_total
                ));
            } else {
                segments.push(format!(
                    "[budget: {}/{}]",
                    budget.spent_total_tokens, max_total
                ));
            }
        } else if let Some(cb) = cross_budget
            && cb.aggregate_spent_total > 0
        {
            segments.push(format!("[mesh:{}]", cb.aggregate_spent_total));
        }
    } else if !state.cross_node_budgets().is_empty() {
        let total: u64 = state
            .cross_node_budgets()
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.aggregate_spent_total));
        if total > 0 {
            segments.push(format!("[mesh:{total}]"));
        }
    }

    if !state.mesh_nodes().is_empty() {
        segments.push(format!("mesh:{} nodes", state.mesh_nodes().len()));
    }
    let inbox_open = state.inbox_active_count();
    if inbox_open > 0 {
        segments.push(format!("inbox:{inbox_open} pending"));
    }

    if let Some(swarm_id) = state.active_swarm_id() {
        let total = state.swarm_overlay.total_member_count();
        if total > 0 {
            let active = state.swarm_overlay.active_worker_count();
            segments.push(format!("swarm:{swarm_id}({active}/{total})"));
        } else {
            segments.push(format!("swarm:{swarm_id}"));
        }
    } else {
        segments.push("solo".to_owned());
    }

    if state.session_state() != SessionState::Idle {
        segments.push(format!("[{}]", session_state_label(state.session_state())));
    }

    let bar_text = format!(" {} ", segments.join(" | "));
    let bar_style = Style::default().fg(Color::White).bg(Color::DarkGray);
    let para = Paragraph::new(Line::from(Span::styled(bar_text, bar_style))).style(bar_style);
    frame.render_widget(para, area);
}

fn format_connection_badge(status: &ConnectionStatus) -> String {
    match status {
        ConnectionStatus::Connected { target } => target.label(),
        ConnectionStatus::Reconnecting { target, .. } => {
            format!("{} · reconnecting", target.short_label())
        }
        ConnectionStatus::Disconnected { target, .. } => {
            format!("{} · disconnected", target.short_label())
        }
    }
}

fn render_tree_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal = centered_rect(86, 80, area);
    if modal.width < 4 || modal.height < 3 {
        return;
    }
    frame.render_widget(Clear, modal);

    let block = Block::default()
        .title(" Session Branches (/branches) — Enter: switch | Esc: close ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if state.tree_overlay.rows.is_empty() {
        frame.render_widget(
            Paragraph::new("No session entries yet.").style(Style::default().fg(Color::DarkGray)),
            inner,
        );
        return;
    }

    let viewport = inner.height as usize;
    let selected = state
        .tree_overlay
        .selected
        .min(state.tree_overlay.rows.len().saturating_sub(1));
    let scroll = selected.saturating_sub(viewport.saturating_sub(1));

    let lines: Vec<Line<'static>> = state
        .tree_overlay
        .rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let is_selected = idx == selected;
            let marker = if row.is_active_head {
                "*"
            } else if row.is_on_active_branch {
                "·"
            } else {
                " "
            };
            let branch_tag = if row.is_branch_point { " [fork]" } else { "" };
            let text = format!("{marker} {}{}{}", row.prefix, row.label, branch_tag);
            let style = if is_selected {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else if row.is_active_head {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else if row.is_on_active_branch {
                Style::default().fg(Color::White)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Line::from(Span::styled(text, style))
        })
        .collect();

    let para = Paragraph::new(Text::from(lines)).scroll((scroll as u16, 0));
    frame.render_widget(para, inner);
}

fn render_swarm_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal = centered_rect(92, 86, area);
    if modal.width < 4 || modal.height < 3 {
        return;
    }
    frame.render_widget(Clear, modal);

    let roster_view = state.ui_model.agents_roster_view();
    let title = match &state.swarm_overlay.roster {
        Some(roster) => {
            let host_badge = roster_view
                .host_label
                .as_deref()
                .map(|h| format!(" [{}]", sanitize_tui_single_line(h)))
                .unwrap_or_default();
            format!(
                " Swarm: {} ({}){} — Enter: inspect | Space: fold | r: retired | m: post | Tab/Esc: close ",
                sanitize_tui_single_line(&roster.title),
                sanitize_tui_single_line(roster.swarm_id.as_str()),
                host_badge
            )
        }
        None => " Swarm View — No active swarm | Tab/Esc: close ".to_owned(),
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let compose_height = u16::from(state.swarm_overlay.composing_board && inner.height >= 4);
    let body_height = inner.height.saturating_sub(compose_height);

    let (roster_area, board_area, compose_area) = if body_height <= 3 {
        (inner, Rect::default(), Rect::default())
    } else {
        let mut constraints = vec![Constraint::Percentage(45), Constraint::Percentage(55)];
        if compose_height > 0 {
            constraints.push(Constraint::Length(1));
        }
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints(constraints)
            .split(inner);
        let c_area = if compose_height > 0 && parts.len() > 2 {
            parts[2]
        } else {
            Rect::default()
        };
        (parts[0], parts[1], c_area)
    };

    render_swarm_roster(frame, roster_area, state);
    if board_area.width > 0 && board_area.height > 0 {
        render_swarm_board(frame, board_area, state);
    }
    if compose_area.width > 0 && compose_area.height > 0 {
        let line = Line::from(vec![
            Span::styled(
                "board> ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(state.swarm_overlay.board_composer.text().to_owned()),
        ]);
        frame.render_widget(Paragraph::new(line), compose_area);
        let col = Line::from(state.swarm_overlay.board_composer.cursor_line_prefix()).width();
        let cx = compose_area
            .x
            .saturating_add(7)
            .saturating_add(col as u16)
            .min(compose_area.right().saturating_sub(1));
        frame.set_cursor_position((cx, compose_area.y));
    }
}

fn role_badge_from_label(role_label: &str) -> &'static str {
    match role_label {
        "Coordinator" => "[C]",
        "Director" => "[D]",
        "Worker" => "[W]",
        _ => "[W]",
    }
}

fn member_state_glyph(state: MemberState) -> (&'static str, Color) {
    match state {
        MemberState::Working => ("●", Color::Green),
        MemberState::Waiting => ("◐", Color::Yellow),
        MemberState::Stopped => ("○", Color::DarkGray),
        MemberState::Killed => ("✕", Color::Red),
    }
}

fn session_state_glyph(state: SessionState) -> (&'static str, Color) {
    match state {
        SessionState::Streaming | SessionState::RunningTool | SessionState::Compacting => {
            ("●", Color::Green)
        }
        SessionState::Waiting => ("◐", Color::Yellow),
        SessionState::Idle => ("○", Color::DarkGray),
    }
}

fn render_swarm_roster(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    if state.swarm_overlay.roster.is_none() {
        frame.render_widget(
            Paragraph::new("No swarm members loaded.").style(Style::default().fg(Color::DarkGray)),
            area,
        );
        return;
    }

    let roster_view = state.ui_model.agents_roster_view();
    let retired_total = roster_view.stopped_count + roster_view.killed_count;

    let (summary_area, table_area) = if area.height >= 3 {
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(area);
        (Some(parts[0]), parts[1])
    } else {
        (None, area)
    };

    if let Some(s_area) = summary_area {
        let retired_hint = if retired_total == 0 {
            "[r: retired]".to_owned()
        } else if roster_view.show_retired {
            "[r: hide retired]".to_owned()
        } else {
            format!("[r: show +{} retired]", roster_view.hidden_retired_count)
        };
        let mut spans = vec![
            Span::styled("● ", Style::default().fg(Color::Green)),
            Span::styled(
                format!("Working: {}", roster_view.working_count),
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · ", Style::default().fg(Color::DarkGray)),
            Span::styled("◐ ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format!("Waiting: {}", roster_view.waiting_count),
                Style::default().fg(Color::Yellow),
            ),
            Span::styled(" · ", Style::default().fg(Color::DarkGray)),
            Span::styled("○ ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("Retired: {retired_total} "),
                Style::default().fg(Color::Gray),
            ),
            Span::styled(retired_hint, Style::default().fg(Color::Cyan)),
        ];
        if let Some(host) = &roster_view.host_label {
            spans.push(Span::styled(" · ", Style::default().fg(Color::DarkGray)));
            spans.push(Span::styled(
                format!("[node:{}]", sanitize_tui_single_line(host)),
                Style::default().fg(Color::Magenta),
            ));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), s_area);
    }

    if roster_view.rows.is_empty() {
        let msg = if roster_view.total_count > 0 && roster_view.hidden_retired_count > 0 {
            format!(
                "All {} member(s) retired — press 'r' to show retired.",
                roster_view.hidden_retired_count
            )
        } else {
            "No swarm members loaded.".to_owned()
        };
        frame.render_widget(
            Paragraph::new(msg).style(Style::default().fg(Color::DarkGray)),
            table_area,
        );
        return;
    }

    let header = Row::new(["Agent", "State", "Model", "Workspace"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let selected = state
        .swarm_overlay
        .selected_member
        .min(roster_view.rows.len().saturating_sub(1));
    let body_viewport = (table_area.height.saturating_sub(1) as usize).max(1);
    let scroll = selected.saturating_sub(body_viewport.saturating_sub(1));

    let rows: Vec<Row<'static>> = roster_view
        .rows
        .iter()
        .enumerate()
        .skip(scroll)
        .map(|(idx, tree_row)| {
            let is_selected = idx == selected;
            let (state_glyph, state_color) = member_state_glyph(tree_row.state);
            let role_badge = role_badge_from_label(&tree_row.role_label);
            let ws_mode = match tree_row.workspace_mode {
                WorkspaceMode::Inherit => "inherit",
                WorkspaceMode::Worktree => "worktree",
                WorkspaceMode::Fork => "fork",
                WorkspaceMode::None => "none",
                WorkspaceMode::Isolated => "isolated",
            };
            let ws_label = match &tree_row.branch {
                Some(branch) => format!("{ws_mode}:{}", sanitize_tui_single_line(branch)),
                None => ws_mode.to_owned(),
            };
            let active_marker = if state.active_session_id() == Some(&tree_row.session_id) {
                "*"
            } else {
                " "
            };
            let fold_indicator = if tree_row.has_children {
                if tree_row.is_collapsed {
                    "▸ "
                } else {
                    "▾ "
                }
            } else {
                ""
            };
            let collapsed_count = if tree_row.is_collapsed {
                if roster_view.show_retired {
                    tree_row.total_descendant_count
                } else if tree_row.active_descendant_count > 0 {
                    tree_row.active_descendant_count
                } else {
                    tree_row.total_descendant_count
                }
            } else {
                0
            };
            let collapsed_badge = if collapsed_count > 0 {
                format!(" (+{collapsed_count})")
            } else {
                String::new()
            };
            let mention_badge = if tree_row.unread_mentions > 0 {
                format!(" @{}", tree_row.unread_mentions)
            } else {
                String::new()
            };
            let node_pill = match &tree_row.host_peer {
                Some(peer_id) => format!(
                    " [node:{}]",
                    sanitize_tui_single_line(&state.peer_label(peer_id))
                ),
                None => String::new(),
            };
            let agent_label = format!(
                "{active_marker}{}{fold_indicator}{}{collapsed_badge}{node_pill} {role_badge}{mention_badge}",
                tree_row.prefix,
                sanitize_tui_single_line(&tree_row.name)
            );
            let state_text = format!("{state_glyph} {}", member_state_label(tree_row.state));
            let row_style = if is_selected {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else if tree_row.is_retired {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
            };
            let state_cell = if is_selected {
                Cell::from(state_text)
            } else {
                Cell::from(Span::styled(state_text, Style::default().fg(state_color)))
            };
            Row::new(vec![
                Cell::from(agent_label),
                state_cell,
                Cell::from(sanitize_tui_single_line(&tree_row.model.model)),
                Cell::from(ws_label),
            ])
            .style(row_style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(42),
            Constraint::Percentage(15),
            Constraint::Percentage(22),
            Constraint::Percentage(21),
        ],
    )
    .header(header);
    frame.render_widget(table, table_area);
}

fn render_swarm_board(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let tab = state.swarm_overlay.board_tab;
    let title = format!(
        " Durable Board [{}] (t: tab | threads:{} cards:{}) ",
        tab.label(),
        state.swarm_overlay.threads.len(),
        state.swarm_overlay.cards.len(),
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::TOP)
        .border_style(Style::default().fg(Color::DarkGray));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let lines: Vec<Line<'static>> = match tab {
        SwarmBoardTab::Messages => {
            if state.swarm_overlay.board.is_empty() {
                frame.render_widget(
                    Paragraph::new("No board messages yet.")
                        .style(Style::default().fg(Color::DarkGray)),
                    inner,
                );
                return;
            }
            state
                .swarm_overlay
                .board
                .iter()
                .map(|msg| {
                    let mut spans = vec![
                        Span::styled(
                            format!("#{} ", msg.seq),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(
                            format!("{}: ", msg.from),
                            Style::default()
                                .fg(Color::Green)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ];
                    spans.extend(render_mention_spans(&msg.body));
                    Line::from(spans)
                })
                .collect()
        }
        SwarmBoardTab::Threads => {
            if state.swarm_overlay.threads.is_empty() && state.swarm_overlay.entries.is_empty() {
                frame.render_widget(
                    Paragraph::new("No Board v2 threads yet. Press 't' to switch tabs.")
                        .style(Style::default().fg(Color::DarkGray)),
                    inner,
                );
                return;
            }
            let mut out = Vec::new();
            for (idx, thread) in state.swarm_overlay.threads.iter().enumerate() {
                let selected = idx == state.swarm_overlay.selected_thread;
                let marker = if selected { "> " } else { "  " };
                let state_tag = if thread.resolved {
                    "resolved".to_owned()
                } else if thread.open_decision_count > 0 {
                    format!("open({} decision)", thread.open_decision_count)
                } else {
                    "open".to_owned()
                };
                let style = if selected {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                out.push(Line::from(Span::styled(
                    format!(
                        "{marker}{} [{}|{}] entries={} @{}: {}",
                        thread.thread_id,
                        thread.root_kind,
                        state_tag,
                        thread.entry_count,
                        thread.root_from,
                        thread.root_body_preview
                    ),
                    style,
                )));
            }
            if let Some(active_tid) = &state.swarm_overlay.active_thread_id
                && !state.swarm_overlay.entries.is_empty()
            {
                out.push(Line::from(Span::styled(
                    format!("── Thread {active_tid} entries ──"),
                    Style::default().fg(Color::Yellow),
                )));
                for resolved in &state.swarm_overlay.entries {
                    let entry = &resolved.entry;
                    let delegated = entry
                        .delegated_by
                        .as_deref()
                        .map(|d| format!(" (delegated by {d})"))
                        .unwrap_or_default();
                    let status = if resolved.is_resolved {
                        " [RESOLVED]"
                    } else {
                        ""
                    };
                    out.push(Line::from(Span::styled(
                        format!(
                            "  #{} [{}] {}{delegated}{status}: {}",
                            entry.seq, entry.kind, entry.from, entry.body
                        ),
                        Style::default().fg(Color::Gray),
                    )));
                }
            }
            out
        }
        SwarmBoardTab::Cards => {
            if state.swarm_overlay.cards.is_empty() {
                frame.render_widget(
                    Paragraph::new("No Cards yet.").style(Style::default().fg(Color::DarkGray)),
                    inner,
                );
                return;
            }
            state
                .swarm_overlay
                .cards
                .iter()
                .map(|card| {
                    let delegated = card
                        .delegated_by
                        .as_deref()
                        .map(|d| format!(" (delegated by {d})"))
                        .unwrap_or_default();
                    let title = card
                        .title
                        .as_deref()
                        .filter(|t| !t.trim().is_empty())
                        .unwrap_or_else(|| card.kind.summary_text());
                    Line::from(Span::styled(
                        format!(
                            "{} [{}|{}] {}{delegated} (replies={}): {}",
                            card.card_id,
                            card.kind.kind_name(),
                            card.state,
                            card.from,
                            card.responses.len(),
                            title
                        ),
                        Style::default().fg(Color::White),
                    ))
                })
                .collect()
        }
    };

    let para = Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false });
    let total_visual = para.line_count(inner.width);
    let viewport = inner.height as usize;
    let max_scroll = total_visual.saturating_sub(viewport);
    let clamped = state.swarm_overlay.board_scroll_from_bottom.min(max_scroll);
    let scroll_y = max_scroll.saturating_sub(clamped).min(u16::MAX as usize) as u16;

    frame.render_widget(para.scroll((scroll_y, 0)), inner);
}

fn render_sessions_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    match state.sessions_overlay.mode {
        SessionsNavigatorMode::AgentTree => render_agent_tree_overlay(frame, area, state),
        SessionsNavigatorMode::ProjectTree => render_project_tree_overlay(frame, area, state),
    }
}

fn render_project_tree_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal = centered_rect(90, 84, area);
    if modal.width < 4 || modal.height < 3 {
        return;
    }
    frame.render_widget(Clear, modal);

    let sidebar = state.ui_model.sidebar_tree_view();
    let filter_tag = match sidebar.filter_mode {
        SidebarFilterMode::Active => "Active",
        SidebarFilterMode::All => "All",
    };
    let title = format!(
        " Workspaces [{filter_tag}] — Space/←→: fold | Enter: open | a: active/all | i: idle | r: retired | Esc: close "
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let nav_rows = state.project_tree_nav_rows();
    if nav_rows.is_empty() {
        frame.render_widget(
            Paragraph::new("No workspaces or sessions reported by daemon.")
                .style(Style::default().fg(Color::DarkGray)),
            inner,
        );
        return;
    }

    let viewport = inner.height as usize;
    let selected = state
        .sessions_overlay
        .tree_selected
        .min(nav_rows.len().saturating_sub(1));
    let scroll = selected.saturating_sub(viewport.saturating_sub(1));
    let selected_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);

    let lines: Vec<Line<'static>> = nav_rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let is_selected = idx == selected;
            let cursor = if is_selected { "▸ " } else { "  " };
            render_project_tree_row(row, cursor, is_selected, selected_style, state)
        })
        .collect();

    let para = Paragraph::new(Text::from(lines)).scroll((scroll.min(u16::MAX as usize) as u16, 0));
    frame.render_widget(para, inner);
}

fn render_project_tree_row(
    row: &ProjectTreeNavRow,
    cursor: &'static str,
    is_selected: bool,
    selected_style: Style,
    state: &AppState,
) -> Line<'static> {
    match row {
        ProjectTreeNavRow::ChiefOfStaff { active, .. } => {
            let status_suffix = if *active { " ● active" } else { "" };
            if is_selected {
                Line::from(Span::styled(
                    format!("{cursor}★ Chief of Staff{status_suffix}"),
                    selected_style,
                ))
            } else {
                let mut spans = vec![
                    Span::raw(cursor),
                    Span::styled(
                        "★ Chief of Staff",
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                ];
                if *active {
                    spans.push(Span::styled(
                        " ● active",
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                Line::from(spans)
            }
        }
        ProjectTreeNavRow::AttentionInbox { badge_count } => {
            let badge = if *badge_count > 0 {
                format!(" ({badge_count})")
            } else {
                String::new()
            };
            if is_selected {
                Line::from(Span::styled(
                    format!("{cursor}▪ Attention Inbox{badge}"),
                    selected_style,
                ))
            } else {
                let mut spans = vec![
                    Span::raw(cursor),
                    Span::styled(
                        "▪ Attention Inbox",
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                ];
                if *badge_count > 0 {
                    spans.push(Span::styled(
                        badge,
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                Line::from(spans)
            }
        }
        ProjectTreeNavRow::ProjectHeader {
            slug,
            name,
            active_agent_count,
            total_agent_count,
            is_idle,
            is_remote_only,
            host_label,
            collapsed,
            cos_enabled,
            boundary,
            pinned_node_label,
            pinned_node_online,
            inbox_badge_count,
            ..
        } => {
            let chevron = if *collapsed { "▸" } else { "▾" };
            let count_badge = if *is_idle {
                if *total_agent_count > 0 {
                    format!(" ({total_agent_count} idle)")
                } else {
                    " (idle)".to_owned()
                }
            } else {
                format!(" ({active_agent_count} active)")
            };
            let cos_badge = if *cos_enabled {
                format!(" [cos.{}]", slug.as_str())
            } else {
                String::new()
            };
            let sealed_badge = if *boundary == epsilon_proto::CosBoundaryPolicy::Sealed {
                " [Sealed]"
            } else {
                ""
            };
            let offline_badge = if *cos_enabled && !*pinned_node_online {
                pinned_node_label
                    .as_deref()
                    .map(|lbl| format!(" [{} · offline]", sanitize_tui_single_line(lbl)))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let inbox_badge = if *inbox_badge_count > 0 {
                format!(" [inbox:{inbox_badge_count}]")
            } else {
                String::new()
            };
            let remote_badge = match (is_remote_only, host_label) {
                (_, Some(host)) => format!(" [{}]", sanitize_tui_single_line(host)),
                (true, None) => " [remote]".to_owned(),
                (false, None) => String::new(),
            };
            let clean_name = sanitize_tui_single_line(name);
            if is_selected {
                Line::from(Span::styled(
                    format!(
                        "{cursor}{chevron} 📁 {clean_name}{count_badge}{cos_badge}{sealed_badge}{offline_badge}{inbox_badge}{remote_badge}"
                    ),
                    selected_style,
                ))
            } else {
                let name_style = if *is_idle {
                    Style::default().fg(Color::Gray)
                } else {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                };
                let count_style = if *is_idle {
                    Style::default().fg(Color::DarkGray)
                } else {
                    Style::default().fg(Color::Green)
                };
                let mut spans = vec![
                    Span::raw(cursor),
                    Span::styled(format!("{chevron} 📁 {clean_name}"), name_style),
                    Span::styled(count_badge, count_style),
                ];
                if !cos_badge.is_empty() {
                    spans.push(Span::styled(cos_badge, Style::default().fg(Color::Blue)));
                }
                if !sealed_badge.is_empty() {
                    spans.push(Span::styled(
                        sealed_badge,
                        Style::default().fg(Color::Yellow),
                    ));
                }
                if !offline_badge.is_empty() {
                    spans.push(Span::styled(
                        offline_badge,
                        Style::default().fg(Color::Yellow),
                    ));
                }
                if !inbox_badge.is_empty() {
                    spans.push(Span::styled(inbox_badge, Style::default().fg(Color::Cyan)));
                }
                if !remote_badge.is_empty() {
                    spans.push(Span::styled(
                        remote_badge,
                        Style::default().fg(Color::Magenta),
                    ));
                }
                Line::from(spans)
            }
        }
        ProjectTreeNavRow::ProjectIdleSwarmsToggle {
            count,
            expanded,
            connector,
            ..
        } => {
            let chevron = if *expanded { "▾" } else { "▸" };
            let text = format!("{cursor}  {connector}{chevron} Idle Swarms ({count})");
            let style = if is_selected {
                selected_style
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Line::from(Span::styled(text, style))
        }
        ProjectTreeNavRow::SwarmHeader {
            title,
            host_label,
            active_member_count,
            total_member_count,
            working_count,
            waiting_count,
            unread_mentions,
            collapsed,
            connector,
            has_killed_member,
            ..
        } => {
            let chevron = if *collapsed { "▸" } else { "▾" };
            let (dot, dot_color) = if *working_count > 0 {
                ("●", Color::Green)
            } else if *waiting_count > 0 {
                ("◐", Color::Yellow)
            } else if *active_member_count == 0 && *has_killed_member {
                ("✕", Color::Red)
            } else {
                ("○", Color::DarkGray)
            };
            let clean_title = sanitize_tui_single_line(title);
            let counts = format!("{active_member_count}/{total_member_count}");
            let mention_badge = if *unread_mentions > 0 {
                format!(" @{unread_mentions}")
            } else {
                String::new()
            };
            let remote_badge = host_label
                .as_deref()
                .map(|h| format!(" [{}]", sanitize_tui_single_line(h)))
                .unwrap_or_default();
            let indent = if connector.is_empty() { "" } else { "  " };
            if is_selected {
                Line::from(Span::styled(
                    format!(
                        "{cursor}{indent}{connector}{chevron} {clean_title} {dot} {counts}{mention_badge}{remote_badge}"
                    ),
                    selected_style,
                ))
            } else {
                let mut spans = vec![
                    Span::raw(cursor),
                    Span::styled(
                        format!("{indent}{connector}"),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("{chevron} {clean_title} "),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("{dot} "), Style::default().fg(dot_color)),
                    Span::styled(counts, Style::default().fg(Color::Gray)),
                ];
                if !mention_badge.is_empty() {
                    spans.push(Span::styled(
                        mention_badge,
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if !remote_badge.is_empty() {
                    spans.push(Span::styled(
                        remote_badge,
                        Style::default().fg(Color::Magenta),
                    ));
                }
                Line::from(spans)
            }
        }
        ProjectTreeNavRow::SwarmAgent {
            row: agent,
            rail_prefix,
            ..
        } => {
            let role = role_badge_from_label(&agent.role_label);
            let (glyph, state_color) = member_state_glyph(agent.state);
            let state_word = member_state_label(agent.state);
            let fold_prefix = if agent.has_children && agent.is_collapsed {
                "▸ "
            } else {
                ""
            };
            let collapsed_badge = if agent.is_collapsed && agent.total_descendant_count > 0 {
                format!(" (+{})", agent.total_descendant_count)
            } else {
                String::new()
            };
            let active_star = if state.active_session_id() == Some(&agent.session_id) {
                "*"
            } else {
                ""
            };
            let clean_name = sanitize_tui_single_line(&agent.name);
            let clean_model = sanitize_tui_single_line(&agent.model.model);
            let model_suffix = if clean_model.is_empty() {
                String::new()
            } else {
                format!("  {clean_model}")
            };
            let mention_badge = if agent.unread_mentions > 0 {
                format!(" @{}", agent.unread_mentions)
            } else {
                String::new()
            };
            if is_selected {
                Line::from(Span::styled(
                    format!(
                        "{cursor}  {rail_prefix}{fold_prefix}{role} {active_star}{clean_name}{collapsed_badge}  {glyph} {state_word}{model_suffix}{mention_badge}"
                    ),
                    selected_style,
                ))
            } else {
                let name_style = if agent.is_retired {
                    Style::default().fg(Color::DarkGray)
                } else {
                    Style::default().fg(Color::White)
                };
                let mut spans = vec![
                    Span::raw(cursor),
                    Span::styled(
                        format!("  {rail_prefix}{fold_prefix}"),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(format!("{role} "), Style::default().fg(Color::Cyan)),
                    Span::styled(
                        format!("{active_star}{clean_name}{collapsed_badge}  "),
                        name_style,
                    ),
                    Span::styled(
                        format!("{glyph} {state_word}"),
                        Style::default().fg(state_color),
                    ),
                ];
                if !model_suffix.is_empty() {
                    spans.push(Span::styled(
                        model_suffix,
                        Style::default().fg(Color::DarkGray),
                    ));
                }
                if !mention_badge.is_empty() {
                    spans.push(Span::styled(
                        mention_badge,
                        Style::default().fg(Color::Yellow),
                    ));
                }
                Line::from(spans)
            }
        }
        ProjectTreeNavRow::RetiredWorkersToggle {
            hidden_count,
            rail_prefix,
            ..
        } => {
            let text = format!("{cursor}  {rail_prefix}▸ +{hidden_count} retired (r to show)");
            let style = if is_selected {
                selected_style
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Line::from(Span::styled(text, style))
        }
        ProjectTreeNavRow::DirectSession {
            session,
            is_active_session,
            connector,
        } => {
            let (glyph, state_color) = session_state_glyph(session.state);
            let title = session
                .title
                .as_deref()
                .filter(|t| !t.trim().is_empty())
                .or(session.agent_name.as_deref())
                .unwrap_or(session.session_id.as_str());
            let clean_title = sanitize_tui_single_line(title);
            let star = if *is_active_session { "*" } else { "" };
            let indent = if connector.is_empty() { "" } else { "  " };
            let state_tag = format!("[{}]", session_state_label(session.state));
            if is_selected {
                Line::from(Span::styled(
                    format!("{cursor}{indent}{connector}◇ {star}{clean_title} {glyph} {state_tag}"),
                    selected_style,
                ))
            } else {
                let title_style = if *is_active_session {
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                Line::from(vec![
                    Span::raw(cursor),
                    Span::styled(
                        format!("{indent}{connector}"),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled("◇ ", Style::default().fg(Color::Blue)),
                    Span::styled(format!("{star}{clean_title} "), title_style),
                    Span::styled(
                        format!("{glyph} {state_tag}"),
                        Style::default().fg(state_color),
                    ),
                ])
            }
        }
        ProjectTreeNavRow::IdleProjectsToggle {
            count,
            expanded,
            filter_mode: _,
        } => {
            let chevron = if *expanded { "▾" } else { "▸" };
            let action_word = if *expanded { "collapse" } else { "expand" };
            let text = format!(
                "{cursor}{chevron} Idle Projects ({count}) [i: {action_word} | a: active/all]"
            );
            let style = if is_selected {
                selected_style
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Line::from(Span::styled(text, style))
        }
    }
}

fn disposition_glyph_and_label(
    disposition: &AgentDisposition,
) -> (&'static str, &'static str, Color) {
    match disposition {
        AgentDisposition::Working => ("●", "working", Color::Green),
        AgentDisposition::Waiting { .. } => ("◌", "waiting", Color::Yellow),
        AgentDisposition::Blocked { .. } => ("⊘", "blocked", Color::Yellow),
        AgentDisposition::Idle { .. } => ("○", "idle", Color::DarkGray),
        AgentDisposition::Faulted { .. } => ("✕", "faulted", Color::Red),
        AgentDisposition::Stopped { .. } => ("■", "stopped", Color::DarkGray),
        AgentDisposition::Killed { .. } => ("✕", "killed", Color::Red),
    }
}

fn render_agent_tree_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal = centered_rect(90, 84, area);
    if modal.width < 4 || modal.height < 3 {
        return;
    }
    frame.render_widget(Clear, modal);

    let sidebar = state.ui_model.sidebar_tree_view();
    let filter_tag = match sidebar.filter_mode {
        SidebarFilterMode::Active => "Active",
        SidebarFilterMode::All => "All",
    };
    let title = format!(
        " AgentTree (/tree) [{filter_tag}] — Space/←→: fold | Enter: open | a: active/all | i: inbox | v: projects | Esc: close "
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let rows = state.agent_tree_nav_rows();
    if rows.is_empty() {
        frame.render_widget(
            Paragraph::new("No agents in AgentTree yet. Use /spawn <name> to create one.")
                .style(Style::default().fg(Color::DarkGray)),
            inner,
        );
        return;
    }

    let viewport = inner.height as usize;
    let selected = state
        .sessions_overlay
        .tree_selected
        .min(rows.len().saturating_sub(1));
    let scroll = selected.saturating_sub(viewport.saturating_sub(1));

    let lines: Vec<Line<'static>> = rows
        .iter()
        .enumerate()
        .map(|(idx, row)| render_agent_tree_nav_row(row, idx == selected))
        .collect();

    let para = Paragraph::new(Text::from(lines)).scroll((scroll as u16, 0));
    frame.render_widget(para, inner);
}

fn render_agent_tree_nav_row(row: &AgentTreeNavRow, is_selected: bool) -> Line<'static> {
    let selected_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let cursor = if is_selected { "▶ " } else { "  " };

    match row {
        AgentTreeNavRow::AttentionInbox { badge_count } => {
            let badge = if *badge_count > 0 {
                format!(" ({badge_count})")
            } else {
                String::new()
            };
            let text = format!("{cursor}▪ Attention Inbox{badge}");
            let style = if is_selected {
                selected_style
            } else if *badge_count > 0 {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            Line::from(Span::styled(text, style))
        }
        AgentTreeNavRow::Node {
            view,
            rail_prefix,
            has_children,
            is_active_session,
            ..
        } => {
            let chevron = if *has_children {
                if view.collapsed { "▸ " } else { "▾ " }
            } else {
                "  "
            };
            let star = if *is_active_session { "*" } else { "" };
            let raw_label = if view.label.trim().is_empty() {
                view.slug.as_str()
            } else {
                view.label.as_str()
            };
            let clean_label = sanitize_tui_text(raw_label);
            let clean_path = sanitize_tui_text(&view.path);
            let (glyph, disp_label, disp_color) = disposition_glyph_and_label(&view.disposition);

            let mut pills = String::new();
            match view.privacy {
                PrivacyBoundary::Sealed => pills.push_str(" [Sealed]"),
                PrivacyBoundary::OwnerPrivate => pills.push_str(" [OwnerPrivate]"),
                PrivacyBoundary::Standard => {}
            }
            if view.has_memory {
                pills.push_str(" [MEM]");
            }
            if view.board_scope_id.is_some() {
                pills.push_str(" [BOARD]");
            }
            if view.unread_mentions > 0 {
                pills.push_str(&format!(" @{}", view.unread_mentions));
            }

            let session_tag =
                if view.label.trim().is_empty() || view.slug == view.session_id.as_str() {
                    String::new()
                } else {
                    format!(" ({})", view.session_id)
                };

            if is_selected {
                Line::from(Span::styled(
                    format!(
                        "{cursor}{rail_prefix}{chevron}{star}{clean_label} [{clean_path}]{session_tag} {glyph} {disp_label}{pills}"
                    ),
                    selected_style,
                ))
            } else {
                let label_style = if *is_active_session {
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                let mut spans = vec![
                    Span::raw(cursor),
                    Span::styled(rail_prefix.clone(), Style::default().fg(Color::DarkGray)),
                    Span::styled(chevron, Style::default().fg(Color::Cyan)),
                    Span::styled(format!("{star}{clean_label} "), label_style),
                    Span::styled(
                        format!("[{clean_path}]{session_tag} "),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("{glyph} {disp_label}"),
                        Style::default().fg(disp_color),
                    ),
                ];
                if !pills.is_empty() {
                    let pill_color = match view.privacy {
                        PrivacyBoundary::Sealed => Color::Magenta,
                        PrivacyBoundary::OwnerPrivate => Color::Yellow,
                        PrivacyBoundary::Standard => Color::Cyan,
                    };
                    spans.push(Span::styled(pills, Style::default().fg(pill_color)));
                }
                Line::from(spans)
            }
        }
    }
}

fn inbox_tier_heading(tier: InboxTier) -> (&'static str, Color) {
    match tier {
        InboxTier::NeedsApproval => ("Needs Approval", Color::Red),
        InboxTier::Questions => ("Questions", Color::Yellow),
        InboxTier::AlertsAndUpdates => ("Alerts & Updates", Color::Cyan),
        InboxTier::Snoozed => ("Snoozed", Color::Magenta),
        InboxTier::Resolved => ("Resolved", Color::DarkGray),
    }
}

fn render_inbox_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal = centered_rect(92, 86, area);
    if modal.width < 4 || modal.height < 3 {
        return;
    }
    frame.render_widget(Clear, modal);

    let scope_label = match &state.inbox_overlay.project_scope {
        Some(slug) => format!("Project: {}", slug.as_str()),
        None => "All Projects".to_owned(),
    };
    let title = format!(
        " Attention Inbox [{scope_label}] — a: approve | d: deny | c: discuss | p: scope | r/Enter: reply | s: snooze | R: refresh | Esc: close "
    );
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let counts = state.inbox_overlay.snapshot.counts;
    let summary_height = u16::from(inner.height >= 3);
    let reply_height = u16::from(state.inbox_overlay.replying && inner.height >= 4);
    let mut constraints = Vec::with_capacity(3);
    if summary_height > 0 {
        constraints.push(Constraint::Length(summary_height));
    }
    constraints.push(Constraint::Min(0));
    if reply_height > 0 {
        constraints.push(Constraint::Length(reply_height));
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);
    let mut idx = 0usize;

    if summary_height > 0 {
        let remote_suffix = if state.inbox_overlay.remote_nodes.is_empty() {
            String::new()
        } else {
            let ok_nodes = state
                .inbox_overlay
                .remote_nodes
                .iter()
                .filter(|n| n.ok)
                .count();
            format!(
                " | remote:{}/{}",
                ok_nodes,
                state.inbox_overlay.remote_nodes.len()
            )
        };
        let summary_line = format!(
            "Approvals:{} | Questions:{} | Alerts:{} | Snoozed:{} | Resolved:{}{remote_suffix}",
            counts.needs_approval,
            counts.questions,
            counts.alerts_and_updates,
            counts.snoozed,
            counts.resolved,
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                summary_line,
                Style::default().fg(Color::Gray),
            ))),
            chunks[idx],
        );
        idx += 1;
    }

    let list_area = chunks[idx];
    idx += 1;

    let visible_owned = state.visible_inbox_overlay_items();
    let visible: Vec<&epsilon_proto::InboxProjectionItem> = visible_owned.iter().collect();
    if visible.is_empty() {
        let active = state.active_agents_count();
        let onboarding = state.ui_model.onboarding_view();
        render_inbox_empty_state(
            frame,
            list_area,
            &onboarding,
            active,
            state.ui_model.state().daemon_info.is_some(),
        );
    } else if list_area.width > 0 && list_area.height > 0 {
        let selected_idx = state
            .inbox_overlay
            .selected
            .min(visible.len().saturating_sub(1));
        let mut lines: Vec<Line<'static>> = Vec::new();
        let mut selected_visual_line = 0usize;
        let mut flat_idx = 0usize;

        for &tier in InboxTier::ALL {
            let tier_items: Vec<_> = visible
                .iter()
                .copied()
                .filter(|item| item.tier == tier)
                .collect();
            if tier_items.is_empty() {
                continue;
            }
            let (heading, color) = inbox_tier_heading(tier);
            lines.push(Line::from(Span::styled(
                format!("── {heading} ({}) ──", tier_items.len()),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )));
            for item in tier_items {
                let is_selected = flat_idx == selected_idx;
                if is_selected {
                    selected_visual_line = lines.len();
                }
                let marker = if is_selected { ">" } else { " " };
                let origin_tag = item
                    .node_label
                    .as_deref()
                    .filter(|l| !l.is_empty())
                    .map(|l| format!("[{l}] "))
                    .or_else(|| {
                        item.peer_id
                            .as_ref()
                            .map(|p| format!("[{}] ", state.peer_label(p)))
                    })
                    .unwrap_or_default();
                let actor = item.from.as_deref().unwrap_or("agent");
                let delegated_badge = item
                    .delegated_by
                    .as_deref()
                    .filter(|d| !d.is_empty())
                    .map(|d| {
                        if d.contains("->") {
                            format!(
                                " ({})",
                                epsilon_ui_model::format_delegation_chain_display(d)
                            )
                        } else {
                            format!(" (delegated by {d})")
                        }
                    })
                    .unwrap_or_default();
                let snooze_badge = item
                    .snoozed_until_ms
                    .map(|ts| format!(" [snoozed:{ts}]"))
                    .unwrap_or_default();
                let quiet_badge = if epsilon_ui_model::is_quiet_handoff_item(item) {
                    " [quiet handoff]"
                } else {
                    ""
                };
                let label = if !item.title.trim().is_empty() {
                    item.title.as_str()
                } else {
                    item.summary.as_str()
                };
                let text = format!(
                    "{marker} {origin_tag}{actor}{delegated_badge}: {label}{snooze_badge}{quiet_badge}"
                );
                let style = if is_selected {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                lines.push(Line::from(Span::styled(text, style)));
                if let Some(triage) = epsilon_ui_model::extract_cos_triage(&item.metadata) {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "    Advisory · {} recommends: {}",
                            sanitize_tui_single_line(&triage.by),
                            sanitize_tui_single_line(&triage.recommendation)
                        ),
                        Style::default().fg(Color::DarkGray),
                    )));
                }
                if let Some(delivery) = epsilon_ui_model::extract_answer_delivery(&item.metadata) {
                    let (delivery_text, delivery_color) = if delivery.is_recorded_not_resumed() {
                        (
                            "    [answer: recorded (target not resumed)]".to_owned(),
                            Color::Yellow,
                        )
                    } else if delivery.is_resumed() {
                        if delivery.resumed_targets.is_empty() {
                            ("    [answer: resumed]".to_owned(), Color::Green)
                        } else {
                            let targets = delivery
                                .resumed_targets
                                .iter()
                                .map(|t| {
                                    format!(
                                        "@{}",
                                        sanitize_tui_single_line(t.trim_start_matches('@'))
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join(", ");
                            (format!("    [answer: resumed {targets}]"), Color::Green)
                        }
                    } else {
                        (
                            format!(
                                "    [answer: {}]",
                                sanitize_tui_single_line(&delivery.status)
                            ),
                            Color::DarkGray,
                        )
                    };
                    lines.push(Line::from(Span::styled(
                        delivery_text,
                        Style::default().fg(delivery_color),
                    )));
                }
                flat_idx += 1;
            }
        }

        let viewport = (list_area.height as usize).max(1);
        let scroll = selected_visual_line.saturating_sub(viewport.saturating_sub(1));
        let para = Paragraph::new(Text::from(lines)).scroll((scroll as u16, 0));
        frame.render_widget(para, list_area);
    }

    if reply_height > 0 && idx < chunks.len() {
        let reply_line = format!(
            "Reply: {}_  (Enter: send | Esc: cancel)",
            state.inbox_overlay.reply_composer.text()
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                reply_line,
                Style::default().fg(Color::Yellow),
            ))),
            chunks[idx],
        );
    }
}

fn format_token_usage(state: &AppState) -> String {
    let usage = state.token_usage();
    let total = if usage.total_tokens > 0 {
        usage.total_tokens
    } else {
        usage
            .prompt_tokens
            .saturating_add(usage.output_tokens)
            .saturating_add(usage.thought_tokens)
    };
    if usage.cached_tokens > 0 {
        format!("tok:{total} (cache:{})", usage.cached_tokens)
    } else {
        format!("tok:{total}")
    }
}

fn render_inline_code_spans(line: &str) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut in_code = false;
    for segment in line.split('`') {
        if !segment.is_empty() {
            if in_code {
                spans.push(Span::styled(
                    format!("`{segment}`"),
                    Style::default().fg(Color::Yellow),
                ));
            } else {
                spans.push(Span::raw(segment.to_owned()));
            }
        }
        in_code = !in_code;
    }
    if spans.is_empty() {
        spans.push(Span::raw(String::new()));
    }
    spans
}

fn render_mention_spans(body: &str) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut first = true;
    for token in body.split(' ') {
        if !first {
            spans.push(Span::raw(" "));
        }
        first = false;
        if token.starts_with('@') && token.len() > 1 {
            spans.push(Span::styled(
                token.to_owned(),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.push(Span::raw(token.to_owned()));
        }
    }
    spans
}

fn build_hairline(width: usize, hint: &str) -> String {
    if width == 0 {
        return String::new();
    }
    let hint_chars = hint.chars().count();
    if hint_chars == 0 || hint_chars + 4 >= width {
        return "─".repeat(width);
    }
    let left = 2usize;
    let right = width.saturating_sub(left + hint_chars);
    format!("{}{}{}", "─".repeat(left), hint, "─".repeat(right))
}

fn display_width_of_prefix_chars(line: &str, char_count: usize) -> usize {
    let byte_end = line
        .char_indices()
        .nth(char_count)
        .map_or(line.len(), |(idx, _)| idx);
    Span::raw(&line[..byte_end]).width()
}

fn slice_line_from_display_col(line: &str, scroll_col: usize, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    let mut col = 0usize;
    let mut out = String::new();
    let mut out_width = 0usize;
    let mut started = scroll_col == 0;

    for ch in line.chars() {
        let mut buf = [0u8; 4];
        let ch_str: &str = ch.encode_utf8(&mut buf);
        let ch_w = Span::raw(ch_str).width();

        if !started {
            if col + ch_w <= scroll_col {
                col += ch_w;
                continue;
            }
            started = true;
            if col < scroll_col {
                let pad = (col + ch_w) - scroll_col;
                if pad > max_width {
                    break;
                }
                for _ in 0..pad {
                    out.push(' ');
                }
                out_width += pad;
                col += ch_w;
                continue;
            }
        }

        if out_width + ch_w > max_width {
            break;
        }
        out.push(ch);
        out_width += ch_w;
        col += ch_w;
    }

    out
}

pub(crate) fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    if area.width == 0 || area.height == 0 {
        return Rect::default();
    }
    let width = ((u32::from(area.width) * u32::from(percent_x.min(100))) / 100)
        .max(1)
        .min(u32::from(area.width)) as u16;
    let height = ((u32::from(area.height) * u32::from(percent_y.min(100))) / 100)
        .max(1)
        .min(u32::from(area.height)) as u16;
    let x = area.x.saturating_add(area.width.saturating_sub(width) / 2);
    let y = area
        .y
        .saturating_add(area.height.saturating_sub(height) / 2);
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn push_inline_artifact_badges_line(
    lines: &mut Vec<Line<'static>>,
    badges: &[(usize, String, bool)],
) {
    if badges.is_empty() {
        return;
    }
    let mut spans: Vec<Span<'static>> = vec![Span::raw("  ")];
    for (idx, (num, label, is_snapshot)) in badges.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw("  "));
        }
        let clean = sanitize_tui_single_line(label);
        let label_color = if *is_snapshot {
            Color::Yellow
        } else {
            Color::Gray
        };
        spans.push(Span::styled(
            format!("[{num}]"),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(clean, Style::default().fg(label_color)));
    }
    lines.push(Line::from(spans));
}

/// Strip ANSI/VT escape sequences (CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC, C1 CSI/OSC),
/// Unicode BiDi/invisible spoofing controls, and non-printable control characters
/// (preserving only `\n` and `\t`).
pub fn sanitize_tui_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\x1b' => {
                // Skip ANSI / VT escape sequences completely.
                match chars.peek().copied() {
                    Some('[') => {
                        // CSI: ESC '[' params (0x30..=0x3F) intermediates (0x20..=0x2F) final (0x40..=0x7E)
                        chars.next();
                        for next in chars.by_ref() {
                            if ('\x40'..='\x7e').contains(&next) {
                                break;
                            }
                        }
                    }
                    Some(']') | Some('P') | Some('X') | Some('^') | Some('_') => {
                        // OSC / DCS / SOS / PM / APC: terminated by BEL (\x07) or ST (ESC '\\').
                        chars.next();
                        while let Some(next) = chars.next() {
                            if next == '\x07' {
                                break;
                            }
                            if next == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some(next) if ('\x20'..='\x2f').contains(&next) => {
                        // nF escape sequence: intermediate bytes (0x20..=0x2F) + final byte (0x30..=0x7E).
                        chars.next();
                        for ch in chars.by_ref() {
                            if ('\x30'..='\x7e').contains(&ch) {
                                break;
                            }
                        }
                    }
                    Some(next) if ('\x30'..='\x7e').contains(&next) => {
                        // 2-byte escape sequence (e.g., ESC c, ESC 7, ESC =).
                        chars.next();
                    }
                    _ => {}
                }
            }
            '\u{009B}' => {
                // 8-bit C1 CSI
                for next in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&next) {
                        break;
                    }
                }
            }
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                // 8-bit C1 OSC / DCS / SOS / PM / APC terminated by C1 ST (\u{009C}), BEL, or ESC '\\'.
                while let Some(next) = chars.next() {
                    if next == '\u{009C}' || next == '\x07' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            '\r' => {
                // Normalize CRLF -> LF; drop lone CR.
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    out.push('\n');
                }
            }
            '\n' | '\t' => out.push(c),
            ch if is_forbidden_bidi_or_invisible(ch) => {}
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }

    out
}

pub(crate) fn sanitize_tui_single_line(raw: &str) -> String {
    sanitize_tui_text(raw)
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect()
}

pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars == 1 {
        return "…".to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn format_byte_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn render_artifacts_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let popup = if area.width <= 30 || area.height <= 10 {
        area
    } else {
        centered_rect(92, 86, area)
    };
    if popup.width == 0 || popup.height == 0 {
        return;
    }

    frame.render_widget(Clear, popup);

    let overlay = &state.artifacts_overlay;
    let title = truncate_chars(
        &format!(" Artifacts ({}) · Ctrl+F / q:close ", overlay.items.len()),
        popup.width.saturating_sub(2) as usize,
    );
    let outer = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let has_footer = inner.height >= 3;
    let (main_area, footer_area) = if has_footer {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(1), Constraint::Length(1)])
            .split(inner);
        (split[0], Some(split[1]))
    } else {
        (inner, None)
    };

    let (list_area, preview_area) = if main_area.width >= 60 {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
            .split(main_area);
        (split[0], split[1])
    } else if main_area.height >= 4 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(main_area);
        (split[0], split[1])
    } else {
        (main_area, Rect::default())
    };

    render_artifacts_list_pane(frame, list_area, overlay);
    if preview_area.width > 0 && preview_area.height > 0 {
        render_artifacts_preview_pane(frame, preview_area, overlay);
    }

    if let Some(footer) = footer_area
        && footer.width > 0
        && footer.height > 0
    {
        let footer_text = if let Some(msg) = &overlay.status_message {
            truncate_chars(&sanitize_tui_single_line(msg), footer.width as usize)
        } else {
            truncate_chars(
                "j/k:nav  g/G:ends  J/K:scroll  o:$PAGER  e:$EDITOR  y:copy  q:close",
                footer.width as usize,
            )
        };
        let footer_style = if overlay.status_message.is_some() {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(footer_text, footer_style))),
            footer,
        );
    }
}

fn render_artifacts_list_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    overlay: &crate::state::ArtifactsOverlayState,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let block = Block::default()
        .title(truncate_chars(
            " List ",
            area.width.saturating_sub(2) as usize,
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    let inner = if area.width >= 3 && area.height >= 3 {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    } else {
        area
    };

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if overlay.items.is_empty() {
        let msg = truncate_chars(
            "No artifacts or epsilon:// citations yet.",
            inner.width as usize,
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                msg,
                Style::default().fg(Color::DarkGray),
            ))),
            inner,
        );
        return;
    }

    let rows_per_item = if inner.height >= 4 { 2usize } else { 1usize };
    let visible_items = ((inner.height as usize) / rows_per_item).max(1);
    let max_start = overlay.items.len().saturating_sub(visible_items);
    let start = overlay
        .selected
        .saturating_sub(visible_items.saturating_sub(1))
        .min(max_start);
    let end = (start + visible_items).min(overlay.items.len());

    let mut lines: Vec<Line<'static>> = Vec::with_capacity((end - start) * rows_per_item);
    for (idx, item) in overlay.items[start..end].iter().enumerate() {
        let abs_idx = start + idx;
        let is_selected = abs_idx == overlay.selected;
        let prefix = if is_selected { "> " } else { "  " };
        let clean_title = sanitize_tui_single_line(&item.title);
        let line_suffix = match (item.line_start, item.line_end) {
            (Some(s), Some(e)) if s == e => format!(":{s}"),
            (Some(s), Some(e)) => format!(":{s}-{e}"),
            (Some(s), None) => format!(":{s}"),
            _ => String::new(),
        };
        let row1 = truncate_chars(
            &format!("{prefix}[{}] {clean_title}{line_suffix}", item.index),
            inner.width as usize,
        );
        let row1_style = if is_selected {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        lines.push(Line::from(Span::styled(row1, row1_style)));

        if rows_per_item == 2 {
            let clean_badge = sanitize_tui_single_line(&item.provenance_badge);
            let size_part = item
                .size_bytes
                .map(|b| format!(" · {}", format_byte_size(b)))
                .unwrap_or_default();
            let row2 = truncate_chars(
                &format!("    [{clean_badge}]{size_part}"),
                inner.width as usize,
            );
            let badge_color = if item.is_snapshot {
                Color::Yellow
            } else if item.node_label.is_some() {
                Color::Magenta
            } else {
                Color::Green
            };
            lines.push(Line::from(Span::styled(
                row2,
                Style::default().fg(badge_color),
            )));
        }
    }

    frame.render_widget(Paragraph::new(Text::from(lines)), inner);
}

fn render_artifacts_preview_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    overlay: &crate::state::ArtifactsOverlayState,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let Some(item) = overlay.selected_item() else {
        let block = Block::default()
            .title(truncate_chars(
                " Preview ",
                area.width.saturating_sub(2) as usize,
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray));
        frame.render_widget(block, area);
        return;
    };

    let clean_filename = sanitize_tui_single_line(&item.filename);
    let block = Block::default()
        .title(truncate_chars(
            &format!(" Preview: {clean_filename} "),
            area.width.saturating_sub(2) as usize,
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    let inner = if area.width >= 3 && area.height >= 3 {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    } else {
        area
    };

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let ro_banner = item.read_only_banner();
    let show_meta = inner.height >= 3;
    let show_ro_banner = ro_banner.is_some() && inner.height >= 2;

    let mut constraints = Vec::with_capacity(3);
    if show_meta {
        constraints.push(Constraint::Length(1));
    }
    if show_ro_banner {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(0));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    let mut cidx = 0usize;
    if show_meta {
        let meta_line = build_preview_meta_line(item, inner.width as usize);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                meta_line,
                Style::default().fg(Color::DarkGray),
            ))),
            chunks[cidx],
        );
        cidx += 1;
    }

    if let Some(banner) = ro_banner
        && show_ro_banner
    {
        let clean_banner = sanitize_tui_single_line(&banner);
        let cache_suffix = item
            .read_only_cache_path
            .as_deref()
            .map(|p| format!(" · {}", sanitize_tui_single_line(p)))
            .unwrap_or_default();
        let full_banner = truncate_chars(
            &format!(" {clean_banner}{cache_suffix} "),
            inner.width as usize,
        );
        let style = Style::default()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(full_banner, style))).style(style),
            chunks[cidx],
        );
        cidx += 1;
    }

    let body_area = chunks[cidx];
    if body_area.width == 0 || body_area.height == 0 {
        return;
    }

    let mut body_lines: Vec<Line<'static>> = Vec::new();
    if let Some(raw_preview) = &item.preview_text {
        let sanitized = sanitize_tui_text(raw_preview).replace('\t', "    ");
        let start_line = item.line_start.unwrap_or(1);
        for (offset, text_line) in sanitized.split('\n').enumerate() {
            let line_no = start_line.saturating_add(offset as u32);
            body_lines.push(Line::from(vec![
                Span::styled(
                    format!("{line_no:>4}│ "),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::raw(text_line.to_owned()),
            ]));
        }
    } else {
        let clean_uri = sanitize_tui_single_line(&item.uri);
        body_lines.push(Line::from(Span::styled(
            format!("URI:  {clean_uri}"),
            Style::default().fg(Color::Cyan),
        )));
        body_lines.push(Line::from(Span::styled(
            format!("Path: {}", sanitize_tui_single_line(&item.copyable_path())),
            Style::default().fg(Color::Gray),
        )));
        body_lines.push(Line::from(Span::styled(
            "Press 'o' for $PAGER, 'e' for $EDITOR, or 'y' to copy path.",
            Style::default().fg(Color::DarkGray),
        )));
    }

    let para = Paragraph::new(Text::from(body_lines)).wrap(Wrap { trim: false });
    let total_lines = para.line_count(body_area.width);
    let viewport = body_area.height as usize;
    let max_scroll = total_lines.saturating_sub(viewport);
    let scroll_y = overlay.scroll_offset.min(max_scroll).min(u16::MAX as usize) as u16;

    frame.render_widget(para.scroll((scroll_y, 0)), body_area);
}

fn build_preview_meta_line(item: &TuiArtifactItem, width: usize) -> String {
    let badge = sanitize_tui_single_line(&item.provenance_badge);
    let media = sanitize_tui_single_line(&item.media_type);
    let size = item
        .size_bytes
        .map(|b| format!(" · {}", format_byte_size(b)))
        .unwrap_or_default();
    truncate_chars(&format!("[{badge}] · {media}{size}"), width)
}

fn format_server_tool_badges(model: &epsilon_proto::ModelConfig) -> String {
    let mut badges: Vec<&str> = Vec::with_capacity(5);
    if model.google_search {
        badges.push("[search]");
    }
    if model.url_context {
        badges.push("[url]");
    }
    if model.code_execution {
        badges.push("[code]");
    }
    if model.cached_content.is_some() {
        badges.push("[cache]");
    }
    if model.persistent_mode {
        badges.push("[persistent]");
    }
    badges.join(" ")
}
