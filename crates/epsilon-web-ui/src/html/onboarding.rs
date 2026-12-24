//! Pure thin Web HTML renderer for canonical Layer-5 [`OnboardingView`] Stages 0–3,
//! Living Guide setup panel/modal, Register Project modal, v3 QR Mobile Pairing modal,
//! and calm non-lying empty states (`ADR 0025`, `ADR 0017`).
//!
//! Security & Correctness Invariants:
//! - Strictly reads `OnboardingView` from `epsilon_ui_model::UiModel` (zero duplicated
//!   readiness, stage progression, or empty-state logic).
//! - Password-masked API key inputs (`type="password"`, `autocomplete="off"`) are ALWAYS
//!   rendered with empty `value=""` and NEVER echo secrets in DOM, attributes, or errors.
//! - Real ISO/IEC 18004 `qr_svg` from `PairingV3View` passes a strict fail-closed SVG
//!   allowlist (`is_safe_qr_svg`) before embedding — zero scripts, zero event handlers,
//!   zero inline `style=""` attributes.
//! - NEVER renders false-green `"All clear"` unless `onboarding.empty_state.kind == EmptyStateKind::InboxAllClear`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use epsilon_ui_model::{
    EmptyStateKind, OnboardingStage, OnboardingStepStatus, OnboardingView, PairingV3View,
    StarterAction,
};

use crate::html::{escape_html, format_concise_time};
use crate::icons;
use crate::markdown::escape_html_attr;
use crate::state::{FALLBACK_MODELS, WebUiState};

/// Strict allowlist of SVG attribute names permitted on daemon-generated ISO/IEC 18004 QR SVGs.
const ALLOWED_QR_SVG_ATTRS: [&str; 12] = [
    "class",
    "xmlns",
    "viewBox",
    "width",
    "height",
    "shape-rendering",
    "role",
    "aria-label",
    "fill",
    "x",
    "y",
    "d",
];

fn is_safe_qr_attr_value(val: &str) -> bool {
    if val.bytes().any(|b| {
        b == b'<' || b == b'>' || b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
    }) {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    for forbidden in [
        "javascript:",
        "vbscript:",
        "data:",
        "url(",
        "expression(",
        "&#",
    ] {
        if lower.contains(forbidden) {
            return false;
        }
    }
    true
}

fn parse_qr_svg_attrs(mut rest: &str, self_closing: bool) -> Option<&str> {
    let mut seen_mask: u16 = 0;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if self_closing {
            if let Some(after) = rest.strip_prefix("/>") {
                return Some(after);
            }
        } else if let Some(after) = rest.strip_prefix('>') {
            return Some(after);
        }

        // Parse strict attribute name.
        let name_end = rest
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':'))
            .unwrap_or(rest.len());
        if name_end == 0 {
            return None;
        }
        let name = &rest[..name_end];
        let attr_idx = ALLOWED_QR_SVG_ATTRS.iter().position(|&a| a == name)?;
        let bit = 1u16 << attr_idx;
        if (seen_mask & bit) != 0 {
            return None;
        }
        seen_mask |= bit;
        rest = &rest[name_end..];

        // Allow optional ASCII whitespace around `=`.
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        rest = rest.strip_prefix('=')?;
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());

        // Require quoted attribute value (`"..."` or `'...'`).
        let quote = rest.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        rest = &rest[1..];
        let val_end = rest.bytes().position(|b| b == quote)?;
        let val = &rest[..val_end];
        if !is_safe_qr_attr_value(val) {
            return None;
        }
        rest = &rest[val_end + 1..];

        // Require whitespace before next attribute or tag terminator.
        let valid_sep = if self_closing {
            rest.starts_with("/>")
                || rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
        } else {
            rest.starts_with('>')
                || rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
        };
        if !valid_sep {
            return None;
        }
    }
}

/// Fail-closed structural tag + attribute allowlist validator for daemon-generated
/// ISO/IEC 18004 QR SVGs (`epsilon_proto::qr::QrCode::to_svg`).
///
/// Enforces:
/// - Single `<svg ...>` root with matching `</svg>` at end (no nested `<svg>` or trailing markup).
/// - Strictly self-closing `<rect .../>` and `<path .../>` children only (zero comments, CDATA,
///   text nodes, scripts, foreignObject, image, use, animate, or style tags).
/// - Strict attribute name allowlist (handling whitespace around `=`) and safe value validation.
#[must_use]
pub(crate) fn is_safe_qr_svg(svg: &str) -> bool {
    let trimmed = svg.trim();
    if trimmed.is_empty() || trimmed.len() > 256 * 1024 {
        return false;
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
    {
        return false;
    }

    // Must start with `<svg` followed by ASCII whitespace or `>`.
    let Some(after_svg_tag) = trimmed.strip_prefix("<svg") else {
        return false;
    };
    if !after_svg_tag
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
    {
        return false;
    }
    let Some(mut rest) = parse_qr_svg_attrs(after_svg_tag, false) else {
        return false;
    };

    // Only self-closing `<rect .../>` and `<path .../>` children allowed before closing `</svg>`.
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if rest == "</svg>" {
            return true;
        }
        let child_after = if let Some(r) = rest.strip_prefix("<rect") {
            r
        } else if let Some(r) = rest.strip_prefix("<path") {
            r
        } else {
            return false;
        };
        if !child_after.starts_with("/>")
            && !child_after
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_whitespace())
        {
            return false;
        }
        let Some(next) = parse_qr_svg_attrs(child_after, true) else {
            return false;
        };
        rest = next;
    }
}

/// Render a calm Stage 0 offline/reconnecting banner with actionable recovery controls.
pub(crate) fn render_stage0_offline_banner(onboarding: &OnboardingView, out: &mut String) {
    let Some(rec) = &onboarding.offline_recovery else {
        return;
    };
    let headline = if rec.reconnect_attempt > 0 {
        format!(
            "Daemon offline — reconnecting (attempt #{})",
            rec.reconnect_attempt
        )
    } else {
        onboarding.empty_state.title.clone()
    };
    out.push_str(r#"<div class="eps-banner eps-banner-warn eps-ob-offline-banner" role="status">"#);
    let _ = write!(
        out,
        r#"<div class="eps-ob-offline-copy"><strong>{}</strong><span class="eps-ob-offline-sub">Run <code class="eps-inline-code">{}</code> or retry connection.</span></div>"#,
        escape_html(&headline),
        escape_html(&rec.cli_hint)
    );
    out.push_str(r#"<div class="eps-ob-offline-actions">"#);
    out.push_str(
        r#"<button type="button" class="eps-btn eps-btn-xs eps-btn-primary" data-action="onboarding-retry-connect">Retry Connection</button>"#,
    );
    out.push_str(
        r#"<button type="button" class="eps-banner-link" data-action="onboarding-reopen">Setup Guide</button>"#,
    );
    out.push_str(
        r#"<button type="button" class="eps-banner-link" data-action="open-diagnostics">Diagnostics</button>"#,
    );
    out.push_str("</div></div>");
}

/// Render the canonical Living Guide Onboarding Stage 0–3 card (used inline in empty Day-1
/// workspace and inside `ActiveModal::Onboarding`).
pub(crate) fn render_onboarding_panel(
    state: &WebUiState,
    onboarding: &OnboardingView,
    in_modal: bool,
    out: &mut String,
) {
    let container_cls = if in_modal {
        "eps-ob-panel is-modal"
    } else {
        "eps-ob-panel is-inline"
    };
    let _ = write!(
        out,
        r#"<section class="{container_cls}" data-onboarding-stage="{}" aria-label="Setup Guide">"#,
        onboarding.stage_index
    );

    if !in_modal {
        out.push_str(r#"<div class="eps-ob-head">"#);
        let _ = write!(
            out,
            r#"<h2 class="eps-ob-title">{}Setup Guide</h2>"#,
            icons::BRAND_MARK
        );
        if onboarding.stage != OnboardingStage::Stage0ConnectionHealth {
            out.push_str(
                r#"<button type="button" class="eps-btn eps-btn-sm eps-btn-ghost" data-action="onboarding-dismiss">Dismiss</button>"#,
            );
        }
        out.push_str("</div>");
    }

    let _ = write!(
        out,
        r#"<ol class="eps-ob-steps" aria-label="Setup progress, {} of {} complete">"#,
        onboarding.completed_steps, onboarding.total_steps
    );
    for step in &onboarding.steps {
        let (st_cls, status) = match step.status {
            OnboardingStepStatus::Done => ("is-done", "Done"),
            OnboardingStepStatus::ActionNeeded => ("is-current", "Action needed"),
            OnboardingStepStatus::Ready => ("is-ready", "Ready"),
            OnboardingStepStatus::Locked => ("is-locked", "Waiting"),
        };
        let current = if step.stage_index == onboarding.stage_index {
            r#" aria-current="step""#
        } else {
            ""
        };
        let label = match step.action_id.as_str() {
            "reconnect_daemon" => "Daemon",
            "configure_provider" => "Provider",
            "register_project" => "Project",
            "launch_cos" => "Launch",
            _ => &step.title,
        };
        let _ = write!(
            out,
            r#"<li class="eps-ob-step {st_cls}" data-step-index="{}"{current} title="{} · {status}"><span class="eps-ob-step-num eps-tabular" aria-hidden="true">"#,
            step.stage_index,
            escape_html_attr(&step.title),
        );
        if step.status == OnboardingStepStatus::Done {
            out.push_str(icons::CHECK);
        } else {
            let _ = write!(out, "{}", step.stage_index + 1);
        }
        let _ = write!(
            out,
            r#"</span><span>{}</span><span class="eps-sr-only">{status}. {}</span></li>"#,
            escape_html(label),
            escape_html(&step.detail)
        );
    }
    out.push_str("</ol>");

    // Active stage interactive card
    out.push_str(r#"<div class="eps-ob-stage-body">"#);
    match onboarding.stage {
        OnboardingStage::Stage0ConnectionHealth => {
            render_stage0_card(state, onboarding, out);
        }
        OnboardingStage::Stage1ProviderSetup => {
            render_stage1_provider_card(state, onboarding, in_modal, out);
        }
        OnboardingStage::Stage2FirstWorkspace => {
            render_stage2_workspace_card(state, onboarding, in_modal, out);
        }
        OnboardingStage::Stage3PairAndLaunch => {
            render_stage3_pair_and_launch_card(state, onboarding, out);
        }
    }
    out.push_str("</div>");

    // Quick secondary access to Provider Config & Pairing when past Stage 1
    if in_modal && onboarding.stage != OnboardingStage::Stage1ProviderSetup && onboarding.healthy {
        out.push_str(
            r#"<details class="eps-ob-secondary-disclosure"><summary>Provider credentials &amp; default model</summary><div class="eps-ob-secondary-body">"#,
        );
        render_stage1_provider_card(state, onboarding, true, out);
        out.push_str("</div></details>");
    }

    out.push_str("</section>");
}

fn render_stage0_card(state: &WebUiState, onboarding: &OnboardingView, out: &mut String) {
    out.push_str(r#"<div class="eps-ob-card eps-ob-stage0">"#);
    let _ = write!(
        out,
        r#"<h3>{}</h3><p class="eps-ob-card-desc">{}</p>"#,
        escape_html(&onboarding.empty_state.title),
        escape_html(&onboarding.empty_state.subtitle)
    );
    if let Some(rec) = &onboarding.offline_recovery {
        out.push_str(r#"<dl class="eps-ob-meta-grid">"#);
        let _ = write!(
            out,
            r#"<div><dt>Socket</dt><dd><code class="eps-inline-code">{}</code></dd></div>"#,
            escape_html(&rec.socket_path)
        );
        let _ = write!(
            out,
            r#"<div><dt>Start locally</dt><dd><code class="eps-inline-code">{}</code></dd></div>"#,
            escape_html(&rec.cli_hint)
        );
        if rec.reconnect_attempt > 0 {
            let _ = write!(
                out,
                r#"<div><dt>Reconnect attempts</dt><dd class="eps-tabular">{}</dd></div>"#,
                rec.reconnect_attempt
            );
        }
        if let Some(err) = rec.last_error.as_deref().filter(|s| !s.trim().is_empty()) {
            let _ = write!(
                out,
                r#"<div class="eps-ob-meta-full"><dt>Last error</dt><dd class="eps-ob-error-text">{}</dd></div>"#,
                escape_html(err)
            );
        }
        out.push_str("</dl>");
    }
    out.push_str(r#"<div class="eps-ob-actions">"#);
    out.push_str(
        r#"<button type="button" class="eps-btn eps-btn-primary" data-action="onboarding-retry-connect">Retry Connection</button>"#,
    );
    out.push_str(
        r#"<button type="button" class="eps-btn eps-btn-ghost" data-action="open-diagnostics">Inspect Diagnostics</button>"#,
    );
    out.push_str("</div></div>");

    render_blind_relay_onboarding_section(state, out);
}

/// First-class Blind-Relay-Only & `[coordA, coordB]` failover onboarding card
/// (`style-src 'self'` clean: strictly zero inline `style=`).
pub(crate) fn render_blind_relay_onboarding_section(state: &WebUiState, out: &mut String) {
    let primary_val = state
        .relay_failover
        .relays
        .first()
        .map(String::as_str)
        .unwrap_or("");
    let failover_val = state
        .relay_failover
        .relays
        .get(1)
        .map(String::as_str)
        .unwrap_or("");

    out.push_str(r#"<section class="eps-ob-card eps-blind-relay-card" data-section="blind-relay-onboarding">"#);
    out.push_str(r#"<div class="eps-blind-relay-head">"#);
    out.push_str(r#"<h3>Blind-Relay-Only &amp; Failover Setup</h3>"#);
    crate::html::render_trust_mode_badge(state, out);
    out.push_str("</div>");
    out.push_str(
        r#"<p class="eps-ob-card-desc">Load the UI from your own trusted origin (local <code>epsilon web</code> or self-hosted VPS) and connect end-to-end encrypted (<code>Noise_IK</code>) through primary and optional failover blind relays. Relays observe only opaque ciphertext.</p>"#,
    );

    if !state.relay_failover.relays.is_empty() {
        out.push_str(r#"<ul class="eps-relay-list">"#);
        for (idx, relay) in state.relay_failover.relays.iter().enumerate() {
            let role = if idx == 0 {
                "coordA · Primary"
            } else {
                "coordB · Failover"
            };
            let is_active = state.relay_failover.active_relay_index == Some(idx)
                || state.relay_failover.active_relay.as_deref() == Some(relay.as_str());
            let active_cls = if is_active { " is-active" } else { "" };
            let _ = write!(
                out,
                r#"<li class="eps-relay-row{active_cls}"><span class="eps-relay-role">{role}</span><code class="eps-inline-code">{}</code>"#,
                escape_html(relay)
            );
            if is_active {
                out.push_str(r#"<span class="eps-relay-active">Active</span>"#);
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }

    out.push_str(r#"<form class="eps-blind-relay-form" data-form="blind-relay-config" data-action="blind-relay-config">"#);
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-relay-primary"><span>Primary Blind Relay (coordA)</span><input id="eps-relay-primary" type="url" name="primary_relay_url" class="eps-input" placeholder="https://coord-a.example.com" value="{}" required autocomplete="off" /></label>"#,
        escape_html_attr(primary_val)
    );
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-relay-failover"><span>Failover Blind Relay (coordB, optional)</span><input id="eps-relay-failover" type="url" name="failover_relay_url" class="eps-input" placeholder="https://coord-b.example.com" value="{}" autocomplete="off" /></label>"#,
        escape_html_attr(failover_val)
    );
    out.push_str(
        r#"<label class="eps-field" for="eps-relay-invite"><span>Pairing Invite URI or PIN (optional)</span><input id="eps-relay-invite" type="text" name="pairing_invite" class="eps-input" placeholder="epsilon://pair/v3/... or 6-digit PIN" autocomplete="off" /></label>"#,
    );
    out.push_str(r#"<div class="eps-ob-actions">"#);
    out.push_str(
        r#"<button type="submit" class="eps-btn eps-btn-primary">Connect Blind Relay</button>"#,
    );
    if !state.relay_failover.relays.is_empty() {
        out.push_str(
            r#"<button type="button" class="eps-btn eps-btn-ghost" data-action="clear-blind-relay-config">Clear Relay Config</button>"#,
        );
    }
    out.push_str("</div></form></section>");
}

fn render_stage1_provider_card(
    state: &WebUiState,
    onboarding: &OnboardingView,
    in_modal: bool,
    out: &mut String,
) {
    let r = &onboarding.readiness;
    out.push_str(r#"<div class="eps-ob-card eps-ob-stage1">"#);
    out.push_str(
        r#"<h3>Connect a model provider</h3><p class="eps-ob-card-desc">Enter a Gemini or OpenAI key and choose a default model. Your local daemon saves the key in <code class="eps-inline-code">daemon.env</code> with owner-only access.</p>"#,
    );

    // Live readiness badges
    out.push_str(r#"<div class="eps-ob-readiness-row" role="status">"#);
    let (gem_cls, gem_lbl) = if r.gemini_configured {
        ("eps-chip-ok", "Gemini · Ready")
    } else {
        ("eps-chip-warn", "Gemini · Missing key")
    };
    let (oai_cls, oai_lbl) = if r.openai_configured {
        ("eps-chip-ok", "OpenAI · Ready")
    } else {
        ("eps-chip-subtle", "OpenAI · Missing key")
    };
    let _ = write!(
        out,
        r#"<span class="eps-chip {gem_cls}">{gem_lbl}</span><span class="eps-chip {oai_cls}">{oai_lbl}</span>"#
    );
    if !r.default_model.trim().is_empty() {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-accent">Default: {}</span>"#,
            escape_html(&r.default_model)
        );
    }
    if !r.env_file_path.trim().is_empty() {
        let loaded_lbl = if r.env_file_loaded {
            "loaded"
        } else {
            "not created yet"
        };
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-subtle" title="{}">daemon.env ({loaded_lbl})</span>"#,
            escape_html_attr(&r.env_file_path)
        );
    }
    out.push_str("</div>");

    // Live feedback / errors
    if let Some(status) = r
        .last_reload_status
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let _ = write!(
            out,
            r#"<div class="eps-ob-feedback is-ok" role="status">{}</div>"#,
            escape_html(status)
        );
    }
    for err_opt in [
        r.last_reload_error.as_deref(),
        r.model_auth_error.as_deref(),
        r.gemini_error.as_deref(),
        r.openai_error.as_deref(),
    ] {
        if let Some(err) = err_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = write!(
                out,
                r#"<div class="eps-ob-feedback is-err" role="alert">{}</div>"#,
                escape_html(err)
            );
            break;
        }
    }

    let id_prefix = if in_modal { "modal" } else { "inline" };
    // Provider key entry form (STRICTLY password-masked, autocomplete="off", empty value="")
    out.push_str(
        r#"<form class="eps-modal-form eps-ob-form" data-action="onboarding-configure-provider" autocomplete="off">"#,
    );
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-ob-{id_prefix}-gemini-key"><span>Gemini API key <em class="eps-muted">(GEMINI_API_KEY)</em></span><input id="eps-ob-{id_prefix}-gemini-key" type="password" name="gemini_api_key" class="eps-input" value="" autocomplete="off" spellcheck="false" placeholder="AIza…" /></label>"#,
    );
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-ob-{id_prefix}-openai-key"><span>OpenAI API key <em class="eps-muted">(OPENAI_API_KEY)</em></span><input id="eps-ob-{id_prefix}-openai-key" type="password" name="openai_api_key" class="eps-input" value="" autocomplete="off" spellcheck="false" placeholder="sk-…" /></label>"#,
    );

    // Default model selector seeded from available_models + FALLBACK_MODELS + readiness.default_model
    let mut model_choices: BTreeSet<&str> = BTreeSet::new();
    if !r.default_model.trim().is_empty() {
        model_choices.insert(r.default_model.trim());
    }
    for m in &state.available_models {
        if !m.trim().is_empty() {
            model_choices.insert(m.trim());
        }
    }
    for m in FALLBACK_MODELS {
        model_choices.insert(m);
    }
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-ob-{id_prefix}-default-model"><span>Default Model</span><select id="eps-ob-{id_prefix}-default-model" name="default_model" class="eps-input">"#,
    );
    for m in model_choices {
        let selected = if m == r.default_model.trim() {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<option value="{}"{selected}>{}</option>"#,
            escape_html_attr(m),
            escape_html(m)
        );
    }
    out.push_str("</select></label>");

    let busy_attr = if r.reload_in_flight { " disabled" } else { "" };
    let save_lbl = if r.reload_in_flight {
        "Verifying…"
    } else {
        "Save &amp; Verify"
    };
    let reload_lbl = if r.reload_in_flight {
        "Reloading…"
    } else {
        "Reload daemon.env &amp; Re-check"
    };
    let _ = write!(
        out,
        r#"<div class="eps-ob-actions"><button type="submit" class="eps-btn eps-btn-primary"{busy_attr}>{save_lbl}</button><button type="button" class="eps-btn eps-btn-ghost" data-action="onboarding-reload-config"{busy_attr}>{reload_lbl}</button></div></form>"#
    );
    out.push_str("</div>");
}

fn render_stage2_workspace_card(
    state: &WebUiState,
    onboarding: &OnboardingView,
    in_modal: bool,
    out: &mut String,
) {
    out.push_str(r#"<div class="eps-ob-card eps-ob-stage2">"#);
    out.push_str(
        r#"<h3>Register your first project</h3><p class="eps-ob-card-desc">Choose a local Git repository for your first swarm.</p>"#,
    );
    let id_prefix = if in_modal { "modal" } else { "inline" };
    render_register_project_form_inner(state, false, id_prefix, out);

    // The form already provides the primary register_project action.
    let mut alternatives = onboarding
        .starter_actions
        .iter()
        .filter(|action| action.id != "register_project")
        .peekable();
    if alternatives.peek().is_some() {
        out.push_str(r#"<div class="eps-ob-starters-wrap"><span class="eps-ob-starters-label">Need help getting started?</span><div class="eps-ob-starters">"#);
        for action in alternatives {
            render_starter_action_buttons(std::slice::from_ref(action), out);
        }
        out.push_str("</div></div>");
    }
    out.push_str("</div>");
}

fn render_stage3_pair_and_launch_card(
    _state: &WebUiState,
    onboarding: &OnboardingView,
    out: &mut String,
) {
    out.push_str(r#"<div class="eps-ob-card eps-ob-stage3">"#);
    out.push_str(
        r#"<h3>Start working with epsilon</h3><p class="eps-ob-card-desc">Launch Chief of Staff to coordinate projects, or create a swarm for a specific task.</p>"#,
    );

    render_pairing_v3_section(&onboarding.pairing, onboarding.device_paired, out);

    out.push_str(r#"<div class="eps-ob-actions eps-ob-stage3-cta">"#);
    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-btn-primary" data-action="onboarding-launch-cos">{}<span>Launch Chief of Staff</span></button>"#,
        icons::CHAT
    );
    out.push_str(
        r#"<button type="button" class="eps-btn eps-btn-ghost" data-action="open-modal" data-modal="new_swarm">New Swarm</button>"#,
    );
    out.push_str("</div></div>");
}

fn format_pairing_status_badge(raw_state: Option<&str>) -> (&'static str, String) {
    let raw = raw_state
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("pending");
    match raw.to_ascii_lowercase().as_str() {
        "pending" | "waiting" | "created" | "ready" => {
            ("is-waiting", "Waiting for scan".to_owned())
        }
        "scanned" | "confirm" | "confirming" | "sas_confirm" | "awaiting_confirm" => {
            ("is-confirm", "Confirm code".to_owned())
        }
        "paired" | "complete" | "completed" | "confirmed" => ("is-ok", "Paired".to_owned()),
        "expired" | "cancelled" | "canceled" | "failed" => ("is-expired", "Expired".to_owned()),
        _ => ("is-waiting", raw.to_owned()),
    }
}

fn format_grouped_sas_code(sas: &str) -> String {
    let trimmed = sas.trim();
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        format!("{} {}", &trimmed[..3], &trimmed[3..])
    } else {
        trimmed.to_owned()
    }
}

/// Render the real ISO/IEC 18004 QR v3 pairing section (`PairingV3View`) in a clean
/// 2-column layout (QR card + status bar on the left; numbered steps, SAS verification
/// card, copyable link box, and quiet actions on the right).
pub(crate) fn render_pairing_v3_section(
    pairing: &PairingV3View,
    device_paired: bool,
    out: &mut String,
) {
    out.push_str(r#"<div class="eps-pair-v3">"#);

    if device_paired {
        out.push_str(
            r#"<div class="eps-ob-feedback is-ok" role="status">Personal Mesh peer paired and ready.</div>"#,
        );
    }

    if let Some(err) = pairing.error.as_deref().filter(|s| !s.trim().is_empty()) {
        let _ = write!(
            out,
            r#"<div class="eps-ob-feedback is-err" role="alert">{}</div>"#,
            escape_html(err)
        );
    }

    let has_active_session = pairing
        .session_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let busy_attr = if pairing.in_flight { " disabled" } else { "" };

    out.push_str(r#"<div class="eps-pair-layout">"#);

    // Left column: crisp white QR card + status bar
    out.push_str(r#"<div class="eps-pair-qr-panel">"#);
    if has_active_session {
        if let Some(svg) = pairing.qr_svg.as_deref().filter(|s| is_safe_qr_svg(s)) {
            let _ = write!(out, r#"<div class="eps-pair-qr-card">{svg}</div>"#);
        } else {
            out.push_str(
                r#"<div class="eps-pair-qr-card is-empty"><span class="eps-muted">QR ready on active session</span></div>"#,
            );
        }

        let (tone, status_label) = format_pairing_status_badge(pairing.state.as_deref());
        let _ = write!(
            out,
            r#"<div class="eps-pair-status-bar"><span class="eps-pair-status-badge {tone}">{}</span>"#,
            escape_html(&status_label)
        );
        if let Some(exp_ms) = pairing.expires_at_ms {
            if let Some((iso, short)) = format_concise_time(exp_ms) {
                let _ = write!(
                    out,
                    r#"<span class="eps-pair-expiry eps-tabular">Expires <time datetime="{iso}">{short} UTC</time></span>"#
                );
            } else {
                let _ = write!(
                    out,
                    r#"<span class="eps-pair-expiry eps-tabular">Expires @{exp_ms}ms</span>"#
                );
            }
        }
        out.push_str("</div>");
    } else {
        let gen_lbl = if pairing.in_flight {
            "Generating Pairing QR…"
        } else {
            "Generate Pairing QR"
        };
        let _ = write!(
            out,
            r#"<div class="eps-pair-qr-card is-idle"><span class="eps-pair-qr-placeholder-ico" aria-hidden="true">{}</span><p class="eps-muted">One-time encrypted QR code for a trusted phone or tablet.</p><button type="button" class="eps-btn eps-btn-primary" data-action="onboarding-start-pair-v3"{busy_attr}>{gen_lbl}</button></div>"#,
            icons::MOBILE
        );
    }
    out.push_str("</div>");

    // Right column: clear 3-step instructions, SAS code card, pairing link box, quiet actions
    out.push_str(r#"<div class="eps-pair-steps-panel">"#);
    out.push_str(
        r#"<ol class="eps-pair-steps"><li>Open Epsilon on your mobile device and choose <strong>Pair Device</strong>.</li><li>Scan the QR code or copy the one-time pairing link below.</li><li>Verify the 6-digit confirmation code matches on both screens.</li></ol>"#,
    );

    if has_active_session {
        let sid = pairing.session_id.as_deref().unwrap_or("");
        let sid_attr = escape_html_attr(sid);

        if let Some(sas) = pairing.sas_code.as_deref().filter(|s| !s.trim().is_empty()) {
            let formatted = format_grouped_sas_code(sas);
            let _ = write!(
                out,
                r#"<div class="eps-pair-sas-card"><span class="eps-pair-sas-label">Verification code</span><strong class="eps-pair-sas-code eps-tabular">{}</strong></div>"#,
                escape_html(&formatted)
            );
        }

        if let Some(uri) = pairing
            .pairing_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let _ = write!(
                out,
                r#"<div class="eps-pair-code-box"><code class="eps-pair-code-text">{}</code><button type="button" class="eps-btn eps-btn-ghost eps-btn-xs" data-action="copy-text" data-copy-target="pairing" data-copy-text="{}" title="Copy pairing link" aria-label="Copy pairing link">{}<span>Copy</span></button></div>"#,
                escape_html(uri),
                escape_html_attr(uri),
                icons::COPY
            );
        }

        out.push_str(r#"<div class="eps-pair-v3-actions">"#);
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="onboarding-poll-pair-v3" data-session-id="{sid_attr}">Check status</button>"#
        );
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="onboarding-start-pair-v3"{busy_attr}>Regenerate</button>"#
        );
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="onboarding-cancel-pair-v3" data-session-id="{sid_attr}">Cancel</button>"#
        );
        out.push_str("</div>");
    }

    out.push_str("</div></div></div>");
}

fn render_register_project_form_inner(
    state: &WebUiState,
    show_cancel: bool,
    id_prefix: &str,
    out: &mut String,
) {
    let default_repo = state
        .session_meta
        .as_ref()
        .map(|m| m.workspace_path.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    out.push_str(r#"<form class="eps-modal-form eps-ob-form" data-action="onboarding-register-project" tabindex="0">"#);
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-proj-{id_prefix}-slug"><span>Project Slug</span><input id="eps-proj-{id_prefix}-slug" type="text" name="slug" class="eps-input" placeholder="e.g. epsilon" autocomplete="off" required /></label>"#,
    );
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-proj-{id_prefix}-repo"><span>Repository Path</span><input id="eps-proj-{id_prefix}-repo" type="text" name="repo_path" class="eps-input" value="{}" placeholder="/path/to/local/git/repo" autocomplete="off" required /></label>"#,
        escape_html_attr(default_repo)
    );
    let _ = write!(
        out,
        r#"<label class="eps-field" for="eps-proj-{id_prefix}-title"><span>Display Title <em class="eps-muted">(optional)</em></span><input id="eps-proj-{id_prefix}-title" type="text" name="title" class="eps-input" placeholder="e.g. Epsilon Core" autocomplete="off" /></label>"#,
    );
    out.push_str(r#"<div class="eps-modal-actions">"#);
    if show_cancel {
        out.push_str(
            r#"<button type="button" class="eps-btn eps-btn-ghost" data-action="close-modal">Cancel</button>"#,
        );
    }
    out.push_str(r#"<button type="submit" class="eps-btn eps-btn-primary">Register Project</button></div></form>"#);
}

/// Render starter action buttons from `OnboardingView::starter_actions` or `EmptyStateView::actions`.
pub(crate) fn render_starter_action_buttons(actions: &[StarterAction], out: &mut String) {
    for act in actions {
        let cls = if act.primary {
            "eps-btn eps-btn-primary eps-btn-sm"
        } else {
            "eps-btn eps-btn-secondary eps-btn-sm"
        };
        let label = escape_html(&act.label);
        let desc_attr = escape_html_attr(&act.description);
        match act.id.as_str() {
            "reconnect_daemon" | "start_local_daemon" => {
                let _ = write!(
                    out,
                    r#"<button type="button" class="{cls}" data-action="onboarding-retry-connect" title="{desc_attr}">{label}</button>"#
                );
            }
            "configure_provider" => {
                let _ = write!(
                    out,
                    r#"<button type="button" class="{cls}" data-action="onboarding-reopen" title="{desc_attr}">{label}</button>"#
                );
            }
            "reload_daemon_config" => {
                let _ = write!(
                    out,
                    r#"<button type="button" class="{cls}" data-action="onboarding-reload-config" title="{desc_attr}">{label}</button>"#
                );
            }
            "register_project" => {
                let _ = write!(
                    out,
                    r#"<button type="button" class="{cls}" data-action="open-modal" data-modal="register_project" title="{desc_attr}">{label}</button>"#
                );
            }
            "pair_mobile_v3" | "scan_qr_v3" | "paste_pair_uri" => {
                let _ = write!(
                    out,
                    r#"<button type="button" class="{cls}" data-action="open-modal" data-modal="pair_mobile" title="{desc_attr}">{label}</button>"#
                );
            }
            _ => {
                if let Some(prompt) = act.prompt.as_deref().filter(|s| !s.trim().is_empty()) {
                    let _ = write!(
                        out,
                        r#"<button type="button" class="{cls}" data-action="onboarding-launch-cos" data-prompt="{}" title="{desc_attr}">{label}</button>"#,
                        escape_html_attr(prompt)
                    );
                } else {
                    let _ = write!(
                        out,
                        r#"<button type="button" class="{cls}" data-action="onboarding-launch-cos" title="{desc_attr}">{label}</button>"#
                    );
                }
            }
        }
    }
}

/// Render the canonical calm empty state for Inbox (NEVER false-green `"All clear"` when
/// `!onboarding.healthy` or `!onboarding.ready_for_turns`!).
pub(crate) fn render_canonical_inbox_empty_state(
    state: &WebUiState,
    onboarding: &OnboardingView,
    out: &mut String,
) {
    let es = &onboarding.empty_state;
    match es.kind {
        EmptyStateKind::InboxAllClear => {
            let active_agents = state.total_active_agents_count();
            let title = match active_agents {
                0 => "All clear — 0 agents active".to_owned(),
                1 => "All clear — 1 agent active".to_owned(),
                n => format!("All clear — {n} agents active"),
            };
            let snoozed = state.inbox_projection.counts.snoozed;
            let snoozed_html = if snoozed > 0 {
                format!(
                    r#"<p class="eps-empty-snoozed eps-tabular">{snoozed} snoozed (wake-on-activity enabled)</p>"#
                )
            } else {
                String::new()
            };
            let _ = write!(
                out,
                r#"<div class="eps-empty eps-inbox-empty is-healthy"><span class="eps-empty-ico">{}</span><p class="eps-empty-title">{}</p>{snoozed_html}<p class="eps-empty-desc">Approvals, blocking Questions, and Alerts across your Personal Mesh land here when human judgment is needed.</p>"#,
                icons::INBOX,
                escape_html(&title)
            );
            if let Some(meta) = es.secondary_meta.as_deref().filter(|s| !s.is_empty()) {
                let _ = write!(
                    out,
                    r#"<p class="eps-empty-meta">{}</p>"#,
                    escape_html(meta)
                );
            }
            out.push_str("</div>");
        }
        other => {
            let tone_cls = match other {
                EmptyStateKind::DaemonOffline => "is-offline",
                EmptyStateKind::ProviderNotConfigured => "is-warn",
                _ => "is-dayone",
            };
            let _ = write!(
                out,
                r#"<div class="eps-empty eps-inbox-empty {tone_cls}"><span class="eps-empty-ico">{}</span><p class="eps-empty-title">{}</p><p class="eps-empty-desc">{}</p>"#,
                icons::INBOX,
                escape_html(&es.title),
                escape_html(&es.subtitle)
            );
            if let Some(meta) = es.secondary_meta.as_deref().filter(|s| !s.is_empty()) {
                let _ = write!(
                    out,
                    r#"<p class="eps-empty-meta">{}</p>"#,
                    escape_html(meta)
                );
            }
            if !es.actions.is_empty() {
                out.push_str(r#"<div class="eps-empty-cta-row">"#);
                render_starter_action_buttons(&es.actions, out);
                out.push_str("</div>");
            }
            out.push_str("</div>");
        }
    }
}

// -----------------------------------------------------------------------------
// Modals: Onboarding, RegisterProject, Upgraded PairMobile v3
// -----------------------------------------------------------------------------

pub(crate) fn render_onboarding_modal(
    state: &WebUiState,
    onboarding: &OnboardingView,
    out: &mut String,
) {
    let modal_kind = state.active_modal_slug();
    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}"><div class="eps-modal eps-modal-wide eps-ob-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-onboarding" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><h3 id="eps-modal-title-onboarding">Setup Guide</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    out.push_str(r#"<div class="eps-modal-body" tabindex="0">"#);
    render_onboarding_panel(state, onboarding, true, out);
    out.push_str("</div></div></div>");
}

pub(crate) fn render_register_project_modal(
    state: &WebUiState,
    _onboarding: &OnboardingView,
    out: &mut String,
) {
    let modal_kind = state.active_modal_slug();
    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}"><div class="eps-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-register-project" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><h3 id="eps-modal-title-register-project">Register Project</h3><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CLOSE
    );
    render_register_project_form_inner(state, true, "modal", out);
    out.push_str("</div></div>");
}

pub(crate) fn render_pair_mobile_v3_modal(
    state: &WebUiState,
    onboarding: &OnboardingView,
    out: &mut String,
) {
    let modal_kind = state.active_modal_slug();
    let _ = write!(
        out,
        r#"<div class="eps-modal-backdrop" data-action="close-modal" data-modal-kind="{modal_kind}"><div class="eps-modal eps-modal-wide eps-pair-modal" role="dialog" aria-modal="true" aria-labelledby="eps-modal-title-pair-mobile" data-modal-kind="{modal_kind}" data-stop-propagation="true">"#
    );
    let _ = write!(
        out,
        r#"<div class="eps-modal-head"><div class="eps-modal-head-title"><button type="button" class="eps-icon-btn eps-icon-btn-xs eps-modal-back-btn" data-action="open-modal" data-modal="nodes" title="Back to Nodes &amp; Devices" aria-label="Back to Nodes &amp; Devices">{}</button><h3 id="eps-modal-title-pair-mobile">Pair Mobile Device</h3></div><button type="button" class="eps-icon-btn eps-icon-btn-xs" data-action="close-modal" aria-label="Close">{}</button></div>"#,
        icons::CHEVRON_LEFT,
        icons::CLOSE
    );
    out.push_str(r#"<div class="eps-modal-body" tabindex="0">"#);

    if state.effective_trust_mode().is_hosted_origin_trusted() {
        crate::html::render_trust_mode_disclosure(state, out);
    }

    render_pairing_v3_section(&onboarding.pairing, onboarding.device_paired, out);
    render_blind_relay_onboarding_section(state, out);

    if let Some(pair) = &state.rendezvous_pairing {
        let short_hash = &pair.swarm_id_hash[..pair.swarm_id_hash.len().min(16)];
        let _ = write!(
            out,
            r#"<div class="eps-pair-status"><div class="eps-pair-status-meta"><span class="eps-zk-badge"><span class="eps-dot"></span>Zero-Knowledge Rendezvous</span><div class="eps-pair-row"><strong>Swarm:</strong> <span>{}</span></div><div class="eps-pair-row"><strong>Target Peer:</strong> <span>{}</span></div><div class="eps-pair-row"><strong>Routing Hash:</strong> <code>{}…</code></div><button type="button" class="eps-btn eps-btn-ghost eps-btn-sm" data-action="disconnect-rendezvous">Clear Session</button></div></div>"#,
            escape_html(pair.swarm_id.as_str()),
            escape_html(pair.target_peer_id.as_str()),
            escape_html(short_hash),
        );
    }

    out.push_str("</div>");
    out.push_str(r#"<div class="eps-modal-foot eps-pair-v3-footer">"#);
    out.push_str(
        r#"<button type="button" class="eps-btn eps-btn-ghost" data-action="open-modal" data-modal="nodes">Back to Nodes</button>"#,
    );
    out.push_str(
        r#"<button type="button" class="eps-btn eps-btn-primary" data-action="close-modal">Done</button>"#,
    );
    out.push_str("</div></div></div>");
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{RpcId, RpcResponse, ServerFrame};
    use epsilon_ui_model::{
        ConnectionStatus, DaemonInfoSnapshot, SurfaceCapabilities, UiEffect, UiIntent, UiModel,
        UiWireInput,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn setup_progress_identifies_current_stage_and_escapes_details() {
        let model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        let mut ob = model.onboarding_view();
        let selected = ob.stage_index;
        ob.steps[usize::from(selected)].detail = "<script>unsafe()</script>".to_owned();
        for in_modal in [false, true] {
            let mut panel = String::new();
            render_onboarding_panel(model.state(), &ob, in_modal, &mut panel);
            assert_eq!(panel.matches(r#"aria-current="step""#).count(), 1);
            assert!(panel.contains(&format!(
                r#"data-step-index="{selected}" aria-current="step""#
            )));
            assert!(panel.contains("&lt;script&gt;"));
            assert!(!panel.contains("<script>"));
        }
    }

    #[test]
    fn stage0_offline_renders_recovery_card_and_never_all_clear() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        let _ = model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Disconnected {
                reason: "socket closed".to_owned(),
            },
            transport_path: None,
        });
        let ob = model.onboarding_view();
        assert_eq!(ob.stage, OnboardingStage::Stage0ConnectionHealth);
        assert!(!ob.healthy);

        let mut panel = String::new();
        render_onboarding_panel(model.state(), &ob, false, &mut panel);
        assert!(panel.contains("Daemon offline"));
        assert!(panel.contains("epsilon daemon"));
        assert!(panel.contains("Retry Connection"));
        assert!(!panel.contains("All clear"));
        assert!(!panel.contains("style="));

        let mut inbox_empty = String::new();
        render_canonical_inbox_empty_state(model.state(), &ob, &mut inbox_empty);
        assert!(inbox_empty.contains("Daemon offline"));
        assert!(!inbox_empty.contains("All clear"));
        assert!(!inbox_empty.contains("style="));
    }

    #[test]
    fn stage1_provider_form_masks_keys_never_leaks_secrets_and_shows_readiness() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        model.state_mut().connection = ConnectionStatus::Connected;
        model.state_mut().daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: false,
            model_auth_error: Some("missing GEMINI_API_KEY".to_owned()),
            env_file_path: "/Users/dev/.epsilon/daemon.env".to_owned(),
            ..DaemonInfoSnapshot::default()
        });

        let secret_key = "AIzaSySuperSecretKeyValue123456";
        let _ = model.dispatch(UiIntent::ConfigureProviderKeys {
            gemini_api_key: Some(secret_key.to_owned()),
            openai_api_key: None,
            default_model: Some("gemini-2.5-pro".to_owned()),
        });

        let ob = model.onboarding_view();
        assert_eq!(ob.stage, OnboardingStage::Stage1ProviderSetup);

        let mut html = String::new();
        render_onboarding_panel(model.state(), &ob, false, &mut html);
        assert!(html.contains(r#"type="password" name="gemini_api_key""#));
        assert!(html.contains(r#"type="password" name="openai_api_key""#));
        assert!(html.contains(r#"autocomplete="off""#));
        assert!(html.contains("Gemini · Missing key"));
        assert!(html.contains("Save &amp; Verify") || html.contains("Verifying…"));
        assert!(html.contains("Reloading…") || html.contains("Reload daemon.env &amp; Re-check"));
        assert!(
            !html.contains(secret_key),
            "secret API key MUST NEVER appear in DOM"
        );
        assert!(!html.contains("style="));
    }

    #[test]
    fn stage2_register_project_form_and_starter_chips() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        model.state_mut().connection = ConnectionStatus::Connected;
        model.state_mut().daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: true,
            projects_count: 0,
            ..DaemonInfoSnapshot::default()
        });

        let ob = model.onboarding_view();
        assert_eq!(ob.stage, OnboardingStage::Stage2FirstWorkspace);

        let mut html = String::new();
        render_onboarding_panel(model.state(), &ob, false, &mut html);
        assert!(html.contains(r#"data-action="onboarding-register-project""#));
        assert!(html.contains(r#"name="slug""#));
        assert!(html.contains(r#"name="repo_path""#));
        assert!(html.contains("Register Project"));
        assert!(html.contains("Meet Chief of Staff"));
        assert!(!html.contains("style="));
    }

    #[test]
    fn stage3_and_pair_mobile_modal_render_real_iso_svg_qr_and_retire_legacy_swarmkey_jargon() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        model.state_mut().connection = ConnectionStatus::Connected;
        model.state_mut().daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: true,
            projects_count: 1,
            ..DaemonInfoSnapshot::default()
        });

        let upd = model.dispatch(UiIntent::StartMobilePairingV3 {
            label: Some("WebUI".to_owned()),
            include_qr_svg: true,
            include_qr_utf8: false,
        });
        let rpc_id = upd
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { id, method, .. } if method == "mesh.pair.start" => Some(*id),
                _ => None,
            })
            .expect("mesh.pair.start rpc");

        let real_qr =
            epsilon_proto::qr::QrCode::encode_auto(b"epsilon-pair://v3#s=sess-pair-1&k=deadbeef")
                .expect("qr")
                .to_svg(2);

        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::Number(rpc_id),
                json!({
                    "session_id": "sess-pair-1",
                    "pairing_uri": "epsilon-pair://v3#s=sess-pair-1&k=deadbeef",
                    "qr_svg": real_qr,
                    "host_peer_id": "peer-mac",
                    "expires_at_ms": 1_700_000_300_000u64,
                    "state": "pending"
                }),
            )),
        });

        let ob = model.onboarding_view();
        assert_eq!(ob.stage, OnboardingStage::Stage3PairAndLaunch);
        assert!(ob.pairing.qr_svg.is_some());

        let mut modal_html = String::new();
        render_pair_mobile_v3_modal(model.state(), &ob, &mut modal_html);
        assert!(modal_html.contains("eps-pair-modal"));
        assert!(modal_html.contains("eps-pair-layout"));
        assert!(modal_html.contains("eps-pair-qr-card"));
        assert!(modal_html.contains(r#"<svg class="eps-pair-qr""#));
        assert!(modal_html.contains("Waiting for scan"));
        assert!(modal_html.contains("eps-pair-steps"));
        assert!(modal_html.contains("eps-pair-code-box"));
        assert!(modal_html.contains(r#"data-copy-target="pairing""#));
        assert!(modal_html.contains(r#"data-action="onboarding-poll-pair-v3""#));
        assert!(modal_html.contains(r#"data-action="onboarding-start-pair-v3""#));
        assert!(modal_html.contains(r#"data-action="onboarding-cancel-pair-v3""#));
        assert!(modal_html.contains(r#"data-action="open-modal" data-modal="nodes""#));
        assert!(modal_html.contains("Back to Nodes"));
        assert!(!modal_html.contains("Launch Chief of Staff"));
        assert!(!modal_html.contains("SwarmKey (64 lowercase hex)"));
        assert!(!modal_html.contains("style="));

        // Verify SAS code grouping and XSS escaping.
        let mut ob_sas = ob.clone();
        ob_sas.pairing.sas_code = Some("482913".to_owned());
        ob_sas.pairing.state = Some("sas_confirm".to_owned());
        let mut sas_html = String::new();
        render_pair_mobile_v3_modal(model.state(), &ob_sas, &mut sas_html);
        assert!(sas_html.contains("Confirm code"));
        assert!(sas_html.contains("eps-pair-sas-card"));
        assert!(sas_html.contains("482 913"));
        assert!(!sas_html.contains("style="));
    }

    #[test]
    fn qr_svg_validator_rejects_xss_and_inline_styles() {
        let valid = epsilon_proto::qr::QrCode::encode_auto(b"epsilon-pair://v3#test")
            .unwrap()
            .to_svg(2);
        assert!(is_safe_qr_svg(&valid));

        for bad in [
            "<svg><script>alert(1)</script></svg>",
            "<svg onload=\"alert(1)\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg onload = \"alert(1)\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg style=\"color:red\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg style = \"color:red\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg autofocus onfocus=\"alert(1)\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg tabindex=\"0\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg><foreignObject><div>xss</div></foreignObject></svg>",
            "<svg><image href=\"https://evil.example/x.png\"/></svg>",
            "<svg><use xlink:href=\"#x\"/></svg>",
            "<svg><animate attributeName=\"x\"/></svg>",
            "<svg><style>rect{fill:red}</style></svg>",
            "<svg><!-- comment --><rect width=\"1\" height=\"1\"/></svg>",
            "<svg><![CDATA[x]]><rect width=\"1\" height=\"1\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><rect width=\"1\" height=\"1\"/></svg><svg viewBox=\"0 0 10 10\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg viewBox=\"0 0 10 10\"><svg viewBox=\"0 0 1 1\"></svg></svg>",
            "<svg class=\"url(javascript:alert(1))\"><rect width=\"1\" height=\"1\"/></svg>",
            "<svg><rect width=\"1\" height=\"1\"></rect></svg>",
        ] {
            assert!(
                !is_safe_qr_svg(bad),
                "expected malicious/invalid SVG to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn onboarding_form_ids_do_not_collide_between_inline_and_modal() {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        model.state_mut().connection = ConnectionStatus::Connected;
        model.state_mut().daemon_info = Some(DaemonInfoSnapshot {
            default_model: "gemini-2.5-pro".to_owned(),
            model_configured: false,
            ..DaemonInfoSnapshot::default()
        });
        let ob = model.onboarding_view();
        let mut inline_html = String::new();
        let mut modal_html = String::new();
        render_onboarding_panel(model.state(), &ob, false, &mut inline_html);
        render_onboarding_panel(model.state(), &ob, true, &mut modal_html);

        assert!(inline_html.contains(r#"id="eps-ob-inline-gemini-key""#));
        assert!(modal_html.contains(r#"id="eps-ob-modal-gemini-key""#));
        assert!(!inline_html.contains(r#"id="eps-ob-modal-gemini-key""#));
        assert!(!modal_html.contains(r#"id="eps-ob-inline-gemini-key""#));
    }
}
