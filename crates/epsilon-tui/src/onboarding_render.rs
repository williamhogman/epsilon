//! Thin `ratatui` Stage 0–3 Onboarding & QR Mobile Pairing Views driven strictly
//! by `UiModel::onboarding_view()` (`ADR 0025`, `ADR 0010`).
//!
//! Security & Correctness Invariants:
//! - Guaranteed panic-free at every terminal size (`0x0`, `20x6`, `80x24`, `160x50`).
//! - API key input is strictly masked (`*`) at render time and NEVER echoed into
//!   transcript, status notices, or logs.
//! - NEVER renders false-green `"All clear"` when disconnected or unpaired.

use epsilon_ui_model::{EmptyStateKind, OnboardingStage, OnboardingStepStatus, OnboardingView};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use crate::render::{centered_rect, sanitize_tui_single_line, sanitize_tui_text, truncate_chars};
use crate::state::{AppState, OnboardingFocusField, OnboardingProviderChoice, OnboardingSection};

/// Render calm inline onboarding/offline guidance inside an empty transcript viewport.
/// Never traps power users — composer and slash commands remain immediately usable.
pub fn push_onboarding_empty_transcript_lines(
    lines: &mut Vec<Line<'static>>,
    onboarding: &OnboardingView,
    has_daemon_info: bool,
    workspace_label: &str,
    max_width: usize,
) {
    if max_width == 0 {
        return;
    }

    // Stage 0: Daemon offline / reconnecting — prominent honest status + recovery CLI hint.
    if !onboarding.daemon_connected {
        lines.push(Line::from(Span::styled(
            truncate_chars(&onboarding.empty_state.title, max_width),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            truncate_chars(&onboarding.empty_state.subtitle, max_width),
            Style::default().fg(Color::Gray),
        )));
        if let Some(recovery) = &onboarding.offline_recovery {
            lines.push(Line::from(Span::styled(
                truncate_chars(
                    &format!(
                        "Socket: {}  ·  Start daemon: `{}`",
                        sanitize_tui_single_line(&recovery.socket_path),
                        sanitize_tui_single_line(&recovery.cli_hint)
                    ),
                    max_width,
                ),
                Style::default().fg(Color::Yellow),
            )));
            if let Some(err) = &recovery.last_error {
                lines.push(Line::from(Span::styled(
                    truncate_chars(
                        &format!("Last error: {}", sanitize_tui_single_line(err)),
                        max_width,
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
        }
        lines.push(Line::from(Span::styled(
            truncate_chars(
                "Type /onboarding for connection & setup diagnostics.",
                max_width,
            ),
            Style::default().fg(Color::DarkGray),
        )));
        return;
    }

    // Stage 1: Connected, daemon_info loaded, but no model provider configured yet.
    if has_daemon_info && !onboarding.ready_for_turns && !onboarding.dismissed {
        lines.push(Line::from(Span::styled(
            truncate_chars(
                &format!(
                    "Setup ({}/{}) · {}",
                    onboarding.completed_steps,
                    onboarding.total_steps,
                    sanitize_tui_single_line(&onboarding.empty_state.title)
                ),
                max_width,
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            truncate_chars(&onboarding.empty_state.subtitle, max_width),
            Style::default().fg(Color::Gray),
        )));
        if let Some(auth_err) = &onboarding.readiness.model_auth_error {
            lines.push(Line::from(Span::styled(
                truncate_chars(&sanitize_tui_single_line(auth_err), max_width),
                Style::default().fg(Color::Red),
            )));
        }
        lines.push(Line::from(Span::styled(
            truncate_chars(
                "Run /onboarding (or /setup) to add a Gemini/OpenAI key, or /reload-config.",
                max_width,
            ),
            Style::default().fg(Color::Cyan),
        )));
        return;
    }

    // Stage 2: Ready for turns, no session attached yet — Day-1 Chief of Staff hint.
    if has_daemon_info
        && onboarding.stage == OnboardingStage::Stage2FirstWorkspace
        && !onboarding.dismissed
    {
        lines.push(Line::from(Span::styled(
            truncate_chars(&onboarding.empty_state.title, max_width),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            truncate_chars(&onboarding.empty_state.subtitle, max_width),
            Style::default().fg(Color::Gray),
        )));
        lines.push(Line::from(Span::styled(
            truncate_chars(
                "Start typing to wake Chief of Staff, or run /onboarding, /project-add, /pair, /cos.",
                max_width,
            ),
            Style::default().fg(Color::DarkGray),
        )));
        return;
    }

    // Calm default transcript empty state.
    lines.push(Line::from(Span::styled(
        truncate_chars(&format!("epsilon — {workspace_label}"), max_width),
        Style::default().fg(Color::DarkGray),
    )));
    lines.push(Line::from(Span::styled(
        truncate_chars(
            "Type a prompt, /tree, /swarm, /sessions, /cos, /pair, or /onboarding.",
            max_width,
        ),
        Style::default().fg(Color::DarkGray),
    )));
}

/// Render the Inbox overlay empty state without EVER emitting false-green `"All clear"`
/// when disconnected, unpaired, or explicitly unconfigured.
pub fn render_inbox_empty_state(
    frame: &mut Frame<'_>,
    area: Rect,
    onboarding: &OnboardingView,
    active_agents: usize,
    has_daemon_info: bool,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let width = area.width as usize;

    // 1. Offline / unhealthy: NEVER green "All clear".
    if !onboarding.healthy {
        let mut lines = vec![Line::from(Span::styled(
            truncate_chars(
                &format!(
                    "! {}",
                    sanitize_tui_single_line(&onboarding.empty_state.title)
                ),
                width,
            ),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ))];
        lines.push(Line::from(Span::styled(
            truncate_chars(
                &sanitize_tui_single_line(&onboarding.empty_state.subtitle),
                width,
            ),
            Style::default().fg(Color::Gray),
        )));
        if let Some(recovery) = &onboarding.offline_recovery {
            lines.push(Line::from(Span::styled(
                truncate_chars(
                    &format!("Start daemon: `{}` · /onboarding", recovery.cli_hint),
                    width,
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false }),
            area,
        );
        return;
    }

    // 2. Connected, daemon_info reports model unconfigured: NEVER green "All clear".
    if has_daemon_info && onboarding.empty_state.kind == EmptyStateKind::ProviderNotConfigured {
        let lines = vec![
            Line::from(Span::styled(
                truncate_chars(
                    &format!(
                        "! {}",
                        sanitize_tui_single_line(&onboarding.empty_state.title)
                    ),
                    width,
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                truncate_chars(
                    &sanitize_tui_single_line(&onboarding.empty_state.subtitle),
                    width,
                ),
                Style::default().fg(Color::Gray),
            )),
            Line::from(Span::styled(
                truncate_chars("Run /onboarding or /reload-config to finish setup.", width),
                Style::default().fg(Color::Cyan),
            )),
        ];
        frame.render_widget(
            Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false }),
            area,
        );
        return;
    }

    // 3. Connected & healthy -> calm All clear.
    let calm = truncate_chars(&format!("All clear — {active_agents} agents active"), width);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            calm,
            Style::default().fg(Color::Green),
        ))),
        area,
    );
}

/// Render the interactive Stage 0–3 Onboarding & QR Mobile Pairing overlay.
pub fn render_onboarding_overlay(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let modal = if area.width <= 36 || area.height <= 12 {
        area
    } else {
        centered_rect(90, 88, area)
    };
    if modal.width == 0 || modal.height == 0 {
        return;
    }

    frame.render_widget(Clear, modal);

    let onboarding = state.ui_model.onboarding_view();
    let effective_section = state.effective_onboarding_section(&onboarding);
    let stage_label = match effective_section {
        OnboardingSection::Stage0Health => "Stage 0 · Health",
        OnboardingSection::Stage1Provider => "Stage 1 · Provider",
        OnboardingSection::Stage2Project => "Stage 2 · Project & CoS",
        OnboardingSection::Stage3Pairing => "Stage 3 · Mobile Pair & Launch",
        OnboardingSection::Auto => "Setup",
    };

    let title = truncate_chars(
        &format!(
            " Onboarding ({}/{}) · {stage_label} · Esc:close ",
            onboarding.completed_steps, onboarding.total_steps
        ),
        modal.width.saturating_sub(2) as usize,
    );
    let border_color = if !onboarding.daemon_connected {
        Color::Red
    } else if !onboarding.ready_for_turns {
        Color::Yellow
    } else {
        Color::Cyan
    };

    let outer = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color));
    let inner = if modal.width >= 3 && modal.height >= 3 {
        let i = outer.inner(modal);
        frame.render_widget(outer, modal);
        i
    } else {
        modal
    };

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let show_steps = inner.height >= 4;
    let show_footer = inner.height >= 3;
    let mut constraints = Vec::with_capacity(3);
    if show_steps {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(0));
    if show_footer {
        constraints.push(Constraint::Length(1));
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    let mut idx = 0usize;
    if show_steps {
        render_steps_header(frame, chunks[idx], &onboarding, effective_section);
        idx += 1;
    }

    let body_area = chunks[idx];
    idx += 1;

    if body_area.width > 0 && body_area.height > 0 {
        let mut lines = Vec::new();
        let w = body_area.width as usize;
        match effective_section {
            OnboardingSection::Stage0Health => {
                push_stage0_lines(&mut lines, &onboarding, w);
            }
            OnboardingSection::Stage1Provider => {
                push_stage1_lines(&mut lines, &onboarding, state, w);
            }
            OnboardingSection::Stage2Project => {
                push_stage2_lines(&mut lines, &onboarding, state, w);
            }
            OnboardingSection::Stage3Pairing | OnboardingSection::Auto => {
                push_stage3_lines(&mut lines, &onboarding, state, w);
            }
        }
        if let Some(note) = &state.onboarding_overlay.status_note {
            lines.push(Line::default());
            lines.push(Line::from(Span::styled(
                truncate_chars(&sanitize_tui_single_line(note), w),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
        }

        let para = Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false });
        frame.render_widget(para, body_area);
    }

    if show_footer && idx < chunks.len() {
        let footer = chunks[idx];
        let hint = match effective_section {
            OnboardingSection::Stage0Health => {
                "[r] Retry/Reload  [1-4] Switch Stage  [d] Dismiss  [Esc] Close"
            }
            OnboardingSection::Stage1Provider => {
                "[Tab] Next Field  [Space/←/→] Provider  [Enter] Save  [r] Reload  [1-4] Stage  [Esc] Close"
            }
            OnboardingSection::Stage2Project => {
                "[Tab] Next Field  [Enter] Submit  [1-4] Stage  [Esc] Close"
            }
            OnboardingSection::Stage3Pairing | OnboardingSection::Auto => {
                "[r] Refresh QR  [p] Poll  [c] Cancel Pair  [l] Launch CoS  [1-4] Stage  [Esc] Close"
            }
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                truncate_chars(hint, footer.width as usize),
                Style::default().fg(Color::DarkGray),
            ))),
            footer,
        );
    }
}

fn render_steps_header(
    frame: &mut Frame<'_>,
    area: Rect,
    onboarding: &OnboardingView,
    active_section: OnboardingSection,
) {
    let active_idx = match active_section {
        OnboardingSection::Stage0Health => 0u8,
        OnboardingSection::Stage1Provider => 1u8,
        OnboardingSection::Stage2Project => 2u8,
        OnboardingSection::Stage3Pairing => 3u8,
        OnboardingSection::Auto => onboarding.stage_index,
    };

    let mut spans = Vec::new();
    for (i, step) in onboarding.steps.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  ", Style::default().fg(Color::DarkGray)));
        }
        let (icon, base_color) = match step.status {
            OnboardingStepStatus::Done => ("✓", Color::Green),
            OnboardingStepStatus::ActionNeeded => ("!", Color::Yellow),
            OnboardingStepStatus::Ready => ("·", Color::Cyan),
            OnboardingStepStatus::Locked => (" ", Color::DarkGray),
        };
        let is_active = step.stage_index == active_idx;
        let label = format!(
            "[{}] {}.{}",
            icon,
            step.stage_index + 1,
            sanitize_tui_single_line(&step.title)
        );
        let style = if is_active {
            Style::default()
                .fg(Color::Black)
                .bg(base_color)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(base_color)
        };
        spans.push(Span::styled(label, style));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn push_stage0_lines(lines: &mut Vec<Line<'static>>, onboarding: &OnboardingView, width: usize) {
    let status_color = if onboarding.daemon_connected {
        Color::Green
    } else {
        Color::Red
    };
    let status_text = if onboarding.daemon_connected {
        "Daemon connected and healthy."
    } else {
        "Daemon offline — connection required."
    };
    lines.push(Line::from(Span::styled(
        truncate_chars(status_text, width),
        Style::default()
            .fg(status_color)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        truncate_chars(
            &sanitize_tui_single_line(&onboarding.empty_state.subtitle),
            width,
        ),
        Style::default().fg(Color::Gray),
    )));

    if let Some(recovery) = &onboarding.offline_recovery {
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Span::styled("Socket:    ", Style::default().fg(Color::DarkGray)),
            Span::raw(truncate_chars(
                &sanitize_tui_single_line(&recovery.socket_path),
                width.saturating_sub(11).max(1),
            )),
        ]));
        lines.push(Line::from(vec![
            Span::styled("CLI Hint:  ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                truncate_chars(
                    &sanitize_tui_single_line(&recovery.cli_hint),
                    width.saturating_sub(11).max(1),
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        if recovery.reconnect_attempt > 0 {
            lines.push(Line::from(Span::styled(
                truncate_chars(
                    &format!("Reconnect attempt: {}", recovery.reconnect_attempt),
                    width,
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
        if let Some(err) = &recovery.last_error {
            lines.push(Line::from(Span::styled(
                truncate_chars(
                    &format!("Last error: {}", sanitize_tui_single_line(err)),
                    width,
                ),
                Style::default().fg(Color::Red),
            )));
        }
    }
}

fn push_stage1_lines(
    lines: &mut Vec<Line<'static>>,
    onboarding: &OnboardingView,
    state: &AppState,
    width: usize,
) {
    let r = &onboarding.readiness;
    let ob = &state.onboarding_overlay;

    // Live provider readiness summary.
    let gemini_badge = if r.gemini_configured {
        Span::styled("● Gemini: ready", Style::default().fg(Color::Green))
    } else {
        Span::styled(
            "○ Gemini: not configured",
            Style::default().fg(Color::Yellow),
        )
    };
    let openai_badge = if r.openai_configured {
        Span::styled("● OpenAI: ready", Style::default().fg(Color::Green))
    } else {
        Span::styled(
            "○ OpenAI: not configured",
            Style::default().fg(Color::Yellow),
        )
    };
    lines.push(Line::from(vec![
        gemini_badge,
        Span::raw("   "),
        openai_badge,
    ]));

    let env_path = if r.env_file_path.is_empty() {
        "~/.epsilon/daemon.env"
    } else {
        r.env_file_path.as_str()
    };
    let reload_suffix = if r.reload_in_flight {
        " · reloading..."
    } else if let Some(st) = &r.last_reload_status {
        if st == "ok" {
            " · verified"
        } else {
            " · reload error"
        }
    } else {
        ""
    };
    lines.push(Line::from(Span::styled(
        truncate_chars(
            &format!(
                "Default model: {}  ·  Env: {}{reload_suffix}",
                sanitize_tui_single_line(&r.default_model),
                sanitize_tui_single_line(env_path),
            ),
            width,
        ),
        Style::default().fg(Color::DarkGray),
    )));

    if let Some(err) = r
        .last_reload_error
        .as_deref()
        .or(r.model_auth_error.as_deref())
    {
        lines.push(Line::from(Span::styled(
            truncate_chars(
                &format!("Auth diagnostic: {}", sanitize_tui_single_line(err)),
                width,
            ),
            Style::default().fg(Color::Red),
        )));
    }

    lines.push(Line::default());

    // 1. Provider selector
    let prov_focused = ob.focus == OnboardingFocusField::ProviderToggle;
    let gem = if ob.provider == OnboardingProviderChoice::Gemini {
        "[● Gemini]"
    } else {
        "[  Gemini]"
    };
    let oai = if ob.provider == OnboardingProviderChoice::OpenAi {
        "[● OpenAI]"
    } else {
        "[  OpenAI]"
    };
    lines.push(Line::from(Span::styled(
        truncate_chars(
            &format!(
                "{}Provider:  {gem}  {oai}",
                if prov_focused { "▶ " } else { "  " }
            ),
            width,
        ),
        focus_field_style(prov_focused, Style::default().fg(Color::White)),
    )));

    // 2. Masked API key input (`*` masking ONLY — NEVER echoes plaintext!).
    let key_focused = ob.focus == OnboardingFocusField::ApiKeyInput;
    let masked = "*".repeat(ob.api_key_char_len());
    let key_display = if masked.is_empty() {
        if key_focused {
            "▍ (paste or type key — masked)".to_owned()
        } else {
            "(enter API key — saved mode 0600)".to_owned()
        }
    } else if key_focused {
        format!("{masked}▍")
    } else {
        masked
    };
    lines.push(Line::from(Span::styled(
        truncate_chars(
            &format!(
                "{}API Key:   [ {key_display} ]",
                if key_focused { "▶ " } else { "  " }
            ),
            width,
        ),
        focus_field_style(key_focused, Style::default().fg(Color::Cyan)),
    )));

    // 3. Optional Default Model input
    let model_focused = ob.focus == OnboardingFocusField::DefaultModelInput;
    let model_placeholder = match ob.provider {
        OnboardingProviderChoice::Gemini => "gemini-2.5-pro",
        OnboardingProviderChoice::OpenAi => "gpt-5",
    };
    let model_display = if ob.default_model_input.is_empty() {
        if model_focused {
            format!("▍ ({model_placeholder})")
        } else {
            format!("optional ({model_placeholder})")
        }
    } else if model_focused {
        format!("{}▍", sanitize_tui_single_line(&ob.default_model_input))
    } else {
        sanitize_tui_single_line(&ob.default_model_input)
    };
    lines.push(Line::from(Span::styled(
        truncate_chars(
            &format!(
                "{}Model:     [ {model_display} ]",
                if model_focused { "▶ " } else { "  " }
            ),
            width,
        ),
        focus_field_style(model_focused, Style::default().fg(Color::White)),
    )));

    lines.push(Line::default());

    // 4. Action buttons: Save & Verify + Reload Config
    let save_focused = ob.focus == OnboardingFocusField::SaveVerifyButton;
    let reload_focused = ob.focus == OnboardingFocusField::ReloadConfigButton;
    lines.push(Line::from(vec![
        Span::styled(
            if save_focused {
                "▶ [ Save & Verify ] ◀"
            } else {
                "  [ Save & Verify ]  "
            },
            focus_field_style(
                save_focused,
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
        ),
        Span::raw("   "),
        Span::styled(
            if reload_focused {
                "▶ [ Reload Config (r) ] ◀"
            } else {
                "  [ Reload Config (r) ]  "
            },
            focus_field_style(reload_focused, Style::default().fg(Color::Cyan)),
        ),
    ]));
}

fn push_stage2_lines(
    lines: &mut Vec<Line<'static>>,
    onboarding: &OnboardingView,
    state: &AppState,
    width: usize,
) {
    let ob = &state.onboarding_overlay;
    lines.push(Line::from(Span::styled(
        truncate_chars(
            "Register your first project or launch Chief of Staff",
            width,
        ),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        truncate_chars(
            &format!("Registered projects: {}", state.projects().len()),
            width,
        ),
        Style::default().fg(Color::DarkGray),
    )));
    lines.push(Line::default());

    let slug_focused = ob.focus == OnboardingFocusField::ProjectSlugInput;
    let path_focused = ob.focus == OnboardingFocusField::ProjectPathInput;
    let title_focused = ob.focus == OnboardingFocusField::ProjectTitleInput;
    let reg_focused = ob.focus == OnboardingFocusField::RegisterProjectButton;
    let cos_focused = ob.focus == OnboardingFocusField::LaunchCosButton;

    lines.push(render_text_input_line(
        "Slug:      ",
        &ob.project_slug_input,
        "e.g. epsilon",
        slug_focused,
        width,
    ));
    lines.push(render_text_input_line(
        "Repo Path: ",
        &ob.project_path_input,
        "e.g. /path/to/repo",
        path_focused,
        width,
    ));
    lines.push(render_text_input_line(
        "Title:     ",
        &ob.project_title_input,
        "optional display title",
        title_focused,
        width,
    ));

    lines.push(Line::default());
    lines.push(Line::from(vec![
        Span::styled(
            if reg_focused {
                "▶ [ Register Project ] ◀"
            } else {
                "  [ Register Project ]  "
            },
            focus_field_style(
                reg_focused,
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
        ),
        Span::raw("   "),
        Span::styled(
            if cos_focused {
                "▶ [ Launch Chief of Staff ] ◀"
            } else {
                "  [ Launch Chief of Staff ]  "
            },
            focus_field_style(cos_focused, Style::default().fg(Color::Cyan)),
        ),
    ]));

    if !onboarding.starter_actions.is_empty() {
        lines.push(Line::default());
        lines.push(Line::from(Span::styled(
            truncate_chars("Day-1 Starter Actions:", width),
            Style::default().fg(Color::DarkGray),
        )));
        for act in &onboarding.starter_actions {
            lines.push(Line::from(Span::styled(
                truncate_chars(
                    &format!(
                        "  • {} — {}",
                        sanitize_tui_single_line(&act.label),
                        sanitize_tui_single_line(&act.description)
                    ),
                    width,
                ),
                Style::default().fg(Color::Gray),
            )));
        }
    }
}

fn push_stage3_lines(
    lines: &mut Vec<Line<'static>>,
    onboarding: &OnboardingView,
    state: &AppState,
    width: usize,
) {
    let p = &onboarding.pairing;
    lines.push(Line::from(Span::styled(
        truncate_chars(
            "Pair Mobile Device (epsilon-pair://v3#) & Launch CoS",
            width,
        ),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )));

    if let Some(err) = &p.error {
        lines.push(Line::from(Span::styled(
            truncate_chars(
                &format!("Pairing error: {}", sanitize_tui_single_line(err)),
                width,
            ),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )));
    }

    if p.in_flight {
        lines.push(Line::from(Span::styled(
            truncate_chars("Generating ephemeral v3 pairing QR...", width),
            Style::default().fg(Color::Yellow),
        )));
    } else if let Some(qr) = &p.qr_utf8 {
        // Status & expiry header line.
        let status = p
            .state
            .as_deref()
            .map(sanitize_tui_single_line)
            .unwrap_or_else(|| "awaiting_scan".to_owned());
        let expiry_text = match p.expires_at_ms {
            Some(exp) if exp > state.now_ms() => {
                let rem_s = (exp - state.now_ms()) / 1000;
                format!("expires in {}:{:02}", rem_s / 60, rem_s % 60)
            }
            Some(_) => "expired".to_owned(),
            None => "single-use".to_owned(),
        };
        let sas_part = p
            .sas_code
            .as_deref()
            .map(|s| format!("  ·  SAS: {}", sanitize_tui_single_line(s)))
            .unwrap_or_default();
        lines.push(Line::from(Span::styled(
            truncate_chars(
                &format!("Status: {status}  ·  {expiry_text}{sas_part}"),
                width,
            ),
            Style::default().fg(Color::Green),
        )));

        // Real ISO/IEC 18004 UTF-8 half-block QR rendered verbatim with crisp contrast.
        let qr_style = Style::default().fg(Color::Black).bg(Color::White);
        for raw_line in sanitize_tui_text(qr).lines() {
            lines.push(Line::from(Span::styled(
                truncate_chars(raw_line, width),
                qr_style,
            )));
        }

        if let Some(uri) = &p.pairing_uri {
            lines.push(Line::from(Span::styled(
                truncate_chars(&format!("URI: {}", sanitize_tui_single_line(uri)), width),
                Style::default().fg(Color::DarkGray),
            )));
        }
        if let Some(host) = &p.host_peer_id {
            lines.push(Line::from(Span::styled(
                truncate_chars(&format!("Host: {}", sanitize_tui_single_line(host)), width),
                Style::default().fg(Color::DarkGray),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            truncate_chars(
                "Press [r] (or run /pair) to generate a single-use epsilon-pair://v3 QR code.",
                width,
            ),
            Style::default().fg(Color::Gray),
        )));
        lines.push(Line::from(Span::styled(
            truncate_chars(
                "Press [l] (or run /cos) to launch Chief of Staff right away.",
                width,
            ),
            Style::default().fg(Color::Cyan),
        )));
    }
}

fn render_text_input_line(
    label: &str,
    value: &str,
    placeholder: &str,
    focused: bool,
    width: usize,
) -> Line<'static> {
    let clean = sanitize_tui_single_line(value);
    let display = if clean.is_empty() {
        if focused {
            format!("▍ ({placeholder})")
        } else {
            placeholder.to_owned()
        }
    } else if focused {
        format!("{clean}▍")
    } else {
        clean
    };
    let prefix = if focused { "▶ " } else { "  " };
    Line::from(Span::styled(
        truncate_chars(&format!("{prefix}{label}[ {display} ]"), width),
        focus_field_style(focused, Style::default().fg(Color::White)),
    ))
}

fn focus_field_style(focused: bool, base: Style) -> Style {
    if focused {
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        base
    }
}
