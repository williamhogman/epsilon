//! Bounded Host Bridge actions, fail-closed validator, tier inference, and
//! Markdown fallback rendering for Interactive UI (IUI).
//!
//! All host interactions are restricted to exactly 5 bounded [`HostAction`]
//! variants validated fail-closed by [`HostBridgeValidator`], parameterized
//! over host card limits, URI validation, and forbidden target-card policies.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ast::{IuiBlock, IuiNode, IuiPropValue, IuiTree, PrimitiveKind, StateSlotKey};
use crate::runtime::{
    IuiValue, RenderedIuiBlock, RenderedIuiNode, RenderedIuiTree, RenderedPropValue, RuntimeLimits,
};

/// Maximum UTF-8 byte length for [`HostAction::PrefillPrompt`].
pub const MAX_PREFILL_PROMPT_BYTES: usize = 4096;
/// Maximum UTF-8 byte length for [`HostAction::CopyToClipboard`].
pub const MAX_CLIPBOARD_BYTES: usize = 16 * 1024;
/// Maximum UTF-8 byte length for `card_id` in [`HostAction::RespondToCard`].
pub const MAX_CARD_ID_BYTES: usize = 256;
/// Maximum UTF-8 byte length for `action` in [`HostAction::RespondToCard`].
pub const MAX_RESPOND_ACTION_BYTES: usize = 128;

/// Default maximum UTF-8 byte length for card text, choices, and fallback Markdown (64 KiB).
pub const DEFAULT_MAX_CARD_BODY_BYTES: usize = 64 * 1024;
/// Default maximum number of `selected_choices` in [`HostAction::RespondToCard`].
pub const DEFAULT_MAX_CARD_CHOICES: usize = 64;
/// Default maximum JSON byte length for `data_json` in [`HostAction::RespondToCard`] (32 KiB).
pub const DEFAULT_MAX_CARD_DATA_JSON_BYTES: usize = 32 * 1024;

/// Host-configurable limits for card response payloads and fallback Markdown generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCardLimits {
    pub max_card_body_bytes: usize,
    pub max_card_choices: usize,
    pub max_card_data_json_bytes: usize,
}

impl Default for HostCardLimits {
    fn default() -> Self {
        Self {
            max_card_body_bytes: DEFAULT_MAX_CARD_BODY_BYTES,
            max_card_choices: DEFAULT_MAX_CARD_CHOICES,
            max_card_data_json_bytes: DEFAULT_MAX_CARD_DATA_JSON_BYTES,
        }
    }
}

/// Strictly 5 bounded Host Bridge actions permitted from IUI event handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostAction {
    /// Mutates a reactive `useState` slot inside the current IUI block.
    SetState { slot: StateSlotKey, value: IuiValue },
    /// Requests the host to open a read-only host-validated file or artifact reference.
    OpenFileRef { uri: String },
    /// Submits a structured response to a non-approval host card.
    RespondToCard {
        card_id: String,
        action: Option<String>,
        selected_choices: Vec<String>,
        text: Option<String>,
        data_json: Option<serde_json::Value>,
    },
    /// Places bounded text into the user's prompt input box (never auto-sends).
    PrefillPrompt { text: String },
    /// Copies bounded text to the user's clipboard.
    CopyToClipboard { text: String },
}

/// Fail-closed validation errors returned by [`HostBridgeValidator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostBridgeError {
    /// Caller attempted to invoke a disallowed action (shell, RPC, approval auto-sign, etc.).
    ForbiddenAction { name: String, reason: String },
    /// Caller attempted to auto-sign or programmatically respond to a forbidden approval card.
    ApprovalAutoSignForbidden { card_id: String },
    /// `OpenFileRef` URI failed strict host URI parsing/validation.
    InvalidFileUri { uri: String, reason: String },
    /// Action payload exceeded its hard byte or count limit.
    PayloadTooLarge { action: String, max_bytes: usize },
    /// A required field was empty or whitespace-only.
    EmptyField { field: String },
}

impl fmt::Display for HostBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenAction { name, reason } => {
                write!(f, "forbidden host action '{name}': {reason}")
            }
            Self::ApprovalAutoSignForbidden { card_id } => {
                write!(
                    f,
                    "approval auto-signing is forbidden for approval card '{card_id}'"
                )
            }
            Self::InvalidFileUri { uri, reason } => {
                write!(f, "invalid file URI '{uri}': {reason}")
            }
            Self::PayloadTooLarge { action, max_bytes } => {
                write!(
                    f,
                    "host action '{action}' payload exceeds limit of {max_bytes} bytes"
                )
            }
            Self::EmptyField { field } => {
                write!(f, "host action field '{field}' must not be empty")
            }
        }
    }
}

impl std::error::Error for HostBridgeError {}

/// Stateless, deterministic, fail-closed validator for IUI Host Bridge actions.
pub struct HostBridgeValidator;

impl HostBridgeValidator {
    /// Explicitly rejects silent shell execution, arbitrary RPC/network calls, and
    /// approval auto-signing action names fail-closed.
    pub fn validate_action_name(name: &str) -> Result<(), HostBridgeError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(HostBridgeError::EmptyField {
                field: "action_name".to_string(),
            });
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "bash" | "sh" | "zsh" | "fish" | "cmd" | "powershell" | "exec" | "shell"
            | "run_command" | "runcommand" | "spawn" | "system" | "popen" => {
                Err(HostBridgeError::ForbiddenAction {
                    name: trimmed.to_string(),
                    reason: "silent shell execution is strictly forbidden in IUI".to_string(),
                })
            }
            "rpc" | "daemon_rpc" | "daemonrpc" | "call_rpc" | "callrpc" | "send_rpc"
            | "invoke_rpc" | "fetch" | "http" | "https" | "xmlhttprequest" | "xhr"
            | "websocket" => Err(HostBridgeError::ForbiddenAction {
                name: trimmed.to_string(),
                reason: "arbitrary RPC and network calls are strictly forbidden in IUI".to_string(),
            }),
            "approve" | "sign_approval" | "signapproval" | "approve_card" | "approvecard"
            | "auto_approve" | "autoapprove" | "sign_decision" => {
                Err(HostBridgeError::ForbiddenAction {
                    name: trimmed.to_string(),
                    reason: "approval auto-signing is strictly forbidden in IUI".to_string(),
                })
            }
            _ => Ok(()),
        }
    }

    /// Validates a single [`HostAction`] using [`HostCardLimits::default()`].
    ///
    /// Fails closed on [`HostAction::OpenFileRef`] by default because no host file
    /// URI validator is configured. Host applications that permit file references
    /// must call [`Self::validate_action_with`] with their strict URI validator.
    pub fn validate_action(action: &HostAction) -> Result<(), HostBridgeError> {
        let limits = HostCardLimits::default();
        Self::validate_action_with(action, &limits, reject_all_file_uris)
    }

    /// Validates a single [`HostAction`] against `limits` and a host-supplied
    /// `uri_validator` for [`HostAction::OpenFileRef`] fail-closed.
    pub fn validate_action_with<F>(
        action: &HostAction,
        limits: &HostCardLimits,
        uri_validator: F,
    ) -> Result<(), HostBridgeError>
    where
        F: FnOnce(&str) -> Result<(), String>,
    {
        match action {
            HostAction::SetState { slot, value } => {
                if slot.block_id.trim().is_empty() {
                    return Err(HostBridgeError::EmptyField {
                        field: "slot.block_id".to_string(),
                    });
                }
                if slot.name.trim().is_empty() {
                    return Err(HostBridgeError::EmptyField {
                        field: "slot.name".to_string(),
                    });
                }
                let rt_limits = RuntimeLimits::default();
                if value.validate_limits(&rt_limits).is_err() {
                    return Err(HostBridgeError::PayloadTooLarge {
                        action: "setState".to_string(),
                        max_bytes: rt_limits.max_memory_bytes,
                    });
                }
                Ok(())
            }
            HostAction::OpenFileRef { uri } => {
                if uri.trim().is_empty() {
                    return Err(HostBridgeError::EmptyField {
                        field: "uri".to_string(),
                    });
                }
                uri_validator(uri).map_err(|reason| HostBridgeError::InvalidFileUri {
                    uri: uri.clone(),
                    reason,
                })?;
                Ok(())
            }
            HostAction::RespondToCard {
                card_id,
                action,
                selected_choices,
                text,
                data_json,
            } => {
                if card_id.trim().is_empty() {
                    return Err(HostBridgeError::EmptyField {
                        field: "card_id".to_string(),
                    });
                }
                if card_id.len() > MAX_CARD_ID_BYTES {
                    return Err(HostBridgeError::PayloadTooLarge {
                        action: "respondToCard.card_id".to_string(),
                        max_bytes: MAX_CARD_ID_BYTES,
                    });
                }
                if let Some(act) = action {
                    if act.trim().is_empty() {
                        return Err(HostBridgeError::EmptyField {
                            field: "action".to_string(),
                        });
                    }
                    if act.len() > MAX_RESPOND_ACTION_BYTES {
                        return Err(HostBridgeError::PayloadTooLarge {
                            action: "respondToCard.action".to_string(),
                            max_bytes: MAX_RESPOND_ACTION_BYTES,
                        });
                    }
                }
                if selected_choices.len() > limits.max_card_choices {
                    return Err(HostBridgeError::PayloadTooLarge {
                        action: "respondToCard.selected_choices".to_string(),
                        max_bytes: limits.max_card_choices,
                    });
                }
                for choice in selected_choices {
                    if choice.trim().is_empty() {
                        return Err(HostBridgeError::EmptyField {
                            field: "selected_choices".to_string(),
                        });
                    }
                    if choice.len() > limits.max_card_body_bytes {
                        return Err(HostBridgeError::PayloadTooLarge {
                            action: "respondToCard.selected_choices".to_string(),
                            max_bytes: limits.max_card_body_bytes,
                        });
                    }
                }
                if let Some(t) = text
                    && t.len() > limits.max_card_body_bytes
                {
                    return Err(HostBridgeError::PayloadTooLarge {
                        action: "respondToCard.text".to_string(),
                        max_bytes: limits.max_card_body_bytes,
                    });
                }
                if let Some(val) = data_json {
                    let encoded = serde_json::to_vec(val).map_err(|err| {
                        HostBridgeError::ForbiddenAction {
                            name: "respondToCard".to_string(),
                            reason: format!("invalid data_json: {err}"),
                        }
                    })?;
                    if encoded.len() > limits.max_card_data_json_bytes {
                        return Err(HostBridgeError::PayloadTooLarge {
                            action: "respondToCard.data_json".to_string(),
                            max_bytes: limits.max_card_data_json_bytes,
                        });
                    }
                }
                Ok(())
            }
            HostAction::PrefillPrompt { text } => {
                if text.trim().is_empty() {
                    return Err(HostBridgeError::EmptyField {
                        field: "text".to_string(),
                    });
                }
                if text.len() > MAX_PREFILL_PROMPT_BYTES {
                    return Err(HostBridgeError::PayloadTooLarge {
                        action: "prefillPrompt".to_string(),
                        max_bytes: MAX_PREFILL_PROMPT_BYTES,
                    });
                }
                Ok(())
            }
            HostAction::CopyToClipboard { text } => {
                if text.trim().is_empty() {
                    return Err(HostBridgeError::EmptyField {
                        field: "text".to_string(),
                    });
                }
                if text.len() > MAX_CLIPBOARD_BYTES {
                    return Err(HostBridgeError::PayloadTooLarge {
                        action: "copyToClipboard".to_string(),
                        max_bytes: MAX_CLIPBOARD_BYTES,
                    });
                }
                Ok(())
            }
        }
    }

    /// Validates a [`HostAction::RespondToCard`] against `limits` and a host
    /// policy flag `is_forbidden_target` (e.g. `true` for approval cards).
    ///
    /// **HARD-REJECTS forbidden targets** with
    /// [`HostBridgeError::ApprovalAutoSignForbidden`] so IUI code can never
    /// auto-sign an owner approval decision.
    pub fn validate_respond_to_card_with(
        action: &HostAction,
        is_forbidden_target: bool,
        limits: &HostCardLimits,
    ) -> Result<(), HostBridgeError> {
        match action {
            HostAction::RespondToCard { card_id, .. } => {
                Self::validate_action_with(action, limits, |_| Ok(()))?;
                if is_forbidden_target {
                    return Err(HostBridgeError::ApprovalAutoSignForbidden {
                        card_id: card_id.clone(),
                    });
                }
                Ok(())
            }
            _ => Err(HostBridgeError::ForbiddenAction {
                name: "respondToCard".to_string(),
                reason: "validate_respond_to_card requires a RespondToCard action".to_string(),
            }),
        }
    }
}

pub(crate) fn reject_all_file_uris(_uri: &str) -> Result<(), String> {
    Err("no host file URI validator configured".to_string())
}

/// Infers the interactive rendering tier (`1..=3`) for a parsed [`IuiTree`]:
/// - `3` if any `HtmlSandbox` block or node is present,
/// - `2` if any `Tier2Placeholder` node is present,
/// - `1` otherwise (pure-Rust deterministic reactive).
#[must_use]
pub fn infer_interactive_tier(tree: &IuiTree) -> u8 {
    let mut tier = 1u8;
    for block in &tree.blocks {
        match block {
            IuiBlock::HtmlSandbox(_) => return 3,
            IuiBlock::Ui(ui) => {
                for node in &ui.nodes {
                    tier = tier.max(infer_node_tier(node));
                    if tier == 3 {
                        return 3;
                    }
                }
            }
            IuiBlock::Markdown(_) | IuiBlock::DegradedMarkdown { .. } => {}
        }
    }
    tier
}

fn infer_node_tier(node: &IuiNode) -> u8 {
    match node {
        IuiNode::Element { kind, children, .. } => {
            let mut tier = match kind {
                PrimitiveKind::HtmlSandbox => return 3,
                PrimitiveKind::Tier2Placeholder => 2,
                _ => 1,
            };
            for child in children {
                tier = tier.max(infer_node_tier(child));
                if tier == 3 {
                    return 3;
                }
            }
            tier
        }
        IuiNode::Text { .. } | IuiNode::ExprText { .. } | IuiNode::EscapedMarkdown { .. } => 1,
    }
}

/// Generates a clean, human-readable Markdown fallback for older/text/TUI clients,
/// bounded by `max_bytes`.
///
/// The returned string is guaranteed to be non-empty, bounded by `max_bytes`
/// (except when `max_bytes` is smaller than `"Interactive UI"`), and includes
/// `[o] Open in Web/Desktop` cues for Tier 2 and Tier 3 blocks.
#[must_use]
pub fn generate_fallback_markdown_with_limit(
    tree: &IuiTree,
    rendered: Option<&RenderedIuiTree>,
    max_bytes: usize,
) -> String {
    let mut out = String::new();

    if let Some(rt) = rendered {
        for block in &rt.blocks {
            append_rendered_block(&mut out, block, max_bytes);
        }
    } else {
        for block in &tree.blocks {
            append_ast_block(&mut out, block, max_bytes);
        }
    }

    let trimmed = out.trim();
    if trimmed.is_empty() {
        return "Interactive UI".to_string();
    }

    truncate_utf8_bytes(trimmed, max_bytes)
}

/// Generates a Markdown fallback using [`DEFAULT_MAX_CARD_BODY_BYTES`].
#[must_use]
pub fn generate_fallback_markdown(tree: &IuiTree, rendered: Option<&RenderedIuiTree>) -> String {
    generate_fallback_markdown_with_limit(tree, rendered, DEFAULT_MAX_CARD_BODY_BYTES)
}

fn push_section_sep(out: &mut String) {
    if !out.is_empty() && !out.ends_with("\n\n") {
        if out.ends_with('\n') {
            out.push('\n');
        } else {
            out.push_str("\n\n");
        }
    }
}

fn append_rendered_block(out: &mut String, block: &RenderedIuiBlock, max_bytes: usize) {
    match block {
        RenderedIuiBlock::Markdown(md) => {
            let t = md.trim();
            if !t.is_empty() {
                push_section_sep(out);
                out.push_str(t);
            }
        }
        RenderedIuiBlock::DegradedMarkdown { markdown, .. } => {
            let t = markdown.trim();
            if !t.is_empty() {
                push_section_sep(out);
                out.push_str(t);
            }
        }
        RenderedIuiBlock::HtmlSandbox(sb) => {
            push_section_sep(out);
            if let Some(title) = &sb.title {
                out.push_str("### ");
                out.push_str(title.trim());
                out.push('\n');
            }
            out.push_str("> Interactive HTML Sandbox — [o] Open in Web/Desktop");
        }
        RenderedIuiBlock::Ui(ui) => {
            push_section_sep(out);
            if let Some(title) = &ui.title {
                out.push_str("### ");
                out.push_str(title.trim());
                out.push('\n');
            }
            for node in &ui.nodes {
                append_rendered_node(out, node, 0, max_bytes);
            }
        }
    }
}

fn rendered_prop_str(
    props: &std::collections::BTreeMap<String, RenderedPropValue>,
    key: &str,
) -> Option<String> {
    match props.get(key) {
        Some(RenderedPropValue::Value(IuiValue::Null)) | None => None,
        Some(RenderedPropValue::Value(v)) => {
            let s = v.to_display_string();
            if s.trim().is_empty() { None } else { Some(s) }
        }
        Some(RenderedPropValue::Action(_)) => None,
    }
}

fn append_rendered_node(out: &mut String, node: &RenderedIuiNode, depth: usize, max_bytes: usize) {
    if out.len() >= max_bytes {
        return;
    }
    match node {
        RenderedIuiNode::Text { text, .. } => {
            let t = text.trim();
            if !t.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(t);
            }
        }
        RenderedIuiNode::EscapedMarkdown { markdown, .. } => {
            let t = markdown.trim();
            if !t.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(t);
            }
        }
        RenderedIuiNode::Element {
            kind,
            props,
            children,
            ..
        } => {
            let indent = "  ".repeat(depth.min(4));
            match kind {
                PrimitiveKind::Divider => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("---\n");
                }
                PrimitiveKind::Metric => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let label =
                        rendered_prop_str(props, "label").unwrap_or_else(|| "Metric".into());
                    let value = rendered_prop_str(props, "value").unwrap_or_else(|| "-".into());
                    out.push_str(&format!("{indent}- **{label}**: {value}\n"));
                }
                PrimitiveKind::Badge => {
                    let label = rendered_prop_str(props, "label")
                        .or_else(|| rendered_prop_str(props, "text"));
                    if let Some(l) = label {
                        if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push('`');
                        out.push_str(&l);
                        out.push('`');
                    }
                }
                PrimitiveKind::Code => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let lang = rendered_prop_str(props, "language").unwrap_or_default();
                    out.push_str("```");
                    out.push_str(&lang);
                    out.push('\n');
                    if let Some(code) = rendered_prop_str(props, "code")
                        .or_else(|| rendered_prop_str(props, "value"))
                    {
                        out.push_str(&code);
                        if !code.ends_with('\n') {
                            out.push('\n');
                        }
                    } else {
                        for child in children {
                            append_rendered_node(out, child, depth + 1, max_bytes);
                        }
                        if !out.ends_with('\n') {
                            out.push('\n');
                        }
                    }
                    out.push_str("```\n");
                    return;
                }
                PrimitiveKind::FileChip => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let label = rendered_prop_str(props, "label")
                        .or_else(|| rendered_prop_str(props, "uri"))
                        .or_else(|| rendered_prop_str(props, "path"))
                        .unwrap_or_else(|| "file".into());
                    out.push_str(&format!("{indent}- File: `{label}`\n"));
                }
                PrimitiveKind::Button => {
                    let label = rendered_prop_str(props, "label");
                    if let Some(l) = label {
                        if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push_str(&format!("[{l}]"));
                    }
                }
                PrimitiveKind::Slider
                | PrimitiveKind::Input
                | PrimitiveKind::Select
                | PrimitiveKind::Toggle
                | PrimitiveKind::Checkbox => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let label = rendered_prop_str(props, "label")
                        .unwrap_or_else(|| kind.as_tag_name().to_string());
                    let val = rendered_prop_str(props, "value")
                        .or_else(|| rendered_prop_str(props, "checked"))
                        .unwrap_or_else(|| "-".into());
                    out.push_str(&format!("{indent}- {label}: `{val}`\n"));
                }
                PrimitiveKind::Tier2Placeholder => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let label = rendered_prop_str(props, "title")
                        .or_else(|| rendered_prop_str(props, "label"))
                        .unwrap_or_else(|| "Rich Interactive View".into());
                    let action_label = rendered_prop_str(props, "actionLabel")
                        .unwrap_or_else(|| "[o] Open in Web/Desktop".into());
                    if action_label.contains("[o] Open in Web/Desktop") {
                        out.push_str(&format!("> {label} — {action_label}\n"));
                    } else {
                        out.push_str(&format!("> {label} — [o] Open in Web/Desktop\n"));
                    }
                }
                PrimitiveKind::HtmlSandbox => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("> Interactive HTML Sandbox — [o] Open in Web/Desktop\n");
                }
                PrimitiveKind::Card | PrimitiveKind::Collapsible => {
                    if let Some(title) = rendered_prop_str(props, "title") {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        out.push_str(&format!("**{title}**\n"));
                    }
                }
                PrimitiveKind::Text => {
                    if let Some(val) = rendered_prop_str(props, "value")
                        .or_else(|| rendered_prop_str(props, "text"))
                    {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        out.push_str(&val);
                        out.push('\n');
                    }
                }
                _ => {
                    if let Some(title) = rendered_prop_str(props, "title")
                        .or_else(|| rendered_prop_str(props, "label"))
                    {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        out.push_str(&format!("{indent}- {title}\n"));
                    }
                }
            }
            for child in children {
                append_rendered_node(out, child, depth + 1, max_bytes);
            }
            if matches!(kind, PrimitiveKind::Text | PrimitiveKind::Row)
                && !out.is_empty()
                && !out.ends_with('\n')
            {
                out.push('\n');
            }
        }
    }
}

fn append_ast_block(out: &mut String, block: &IuiBlock, max_bytes: usize) {
    match block {
        IuiBlock::Markdown(md) => {
            let t = md.trim();
            if !t.is_empty() {
                push_section_sep(out);
                out.push_str(t);
            }
        }
        IuiBlock::DegradedMarkdown { markdown, .. } => {
            let t = markdown.trim();
            if !t.is_empty() {
                push_section_sep(out);
                out.push_str(t);
            }
        }
        IuiBlock::HtmlSandbox(sb) => {
            push_section_sep(out);
            if let Some(title) = &sb.title {
                out.push_str("### ");
                out.push_str(title.trim());
                out.push('\n');
            }
            out.push_str("> Interactive HTML Sandbox — [o] Open in Web/Desktop");
        }
        IuiBlock::Ui(ui) => {
            push_section_sep(out);
            if let Some(title) = &ui.title {
                out.push_str("### ");
                out.push_str(title.trim());
                out.push('\n');
            }
            for node in &ui.nodes {
                append_ast_node(out, node, 0, max_bytes);
            }
        }
    }
}

fn ast_prop_str(
    props: &std::collections::BTreeMap<String, IuiPropValue>,
    key: &str,
) -> Option<String> {
    match props.get(key) {
        Some(IuiPropValue::LiteralString(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(IuiPropValue::LiteralNumber(n)) => Some(n.to_string()),
        Some(IuiPropValue::LiteralBool(b)) => Some(b.to_string()),
        Some(IuiPropValue::Expr(e)) if !e.trim().is_empty() => Some(format!("{{{e}}}")),
        _ => None,
    }
}

fn append_ast_node(out: &mut String, node: &IuiNode, depth: usize, max_bytes: usize) {
    if out.len() >= max_bytes {
        return;
    }
    match node {
        IuiNode::Text { text, .. } => {
            let t = text.trim();
            if !t.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(t);
            }
        }
        IuiNode::ExprText { expr, .. } => {
            if !out.is_empty() && !out.ends_with('\n') && !out.ends_with(' ') {
                out.push(' ');
            }
            out.push('{');
            out.push_str(expr.trim());
            out.push('}');
        }
        IuiNode::EscapedMarkdown { markdown, .. } => {
            let t = markdown.trim();
            if !t.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(t);
            }
        }
        IuiNode::Element {
            kind,
            props,
            children,
            ..
        } => {
            let indent = "  ".repeat(depth.min(4));
            match kind {
                PrimitiveKind::Tier2Placeholder => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let label = ast_prop_str(props, "title")
                        .or_else(|| ast_prop_str(props, "label"))
                        .unwrap_or_else(|| "Rich Interactive View".into());
                    out.push_str(&format!("> {label} — [o] Open in Web/Desktop\n"));
                }
                PrimitiveKind::HtmlSandbox => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("> Interactive HTML Sandbox — [o] Open in Web/Desktop\n");
                }
                PrimitiveKind::Metric => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let label = ast_prop_str(props, "label").unwrap_or_else(|| "Metric".into());
                    let val = ast_prop_str(props, "value").unwrap_or_else(|| "-".into());
                    out.push_str(&format!("{indent}- **{label}**: {val}\n"));
                }
                PrimitiveKind::Divider => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("---\n");
                }
                _ => {
                    if let Some(title) =
                        ast_prop_str(props, "title").or_else(|| ast_prop_str(props, "label"))
                    {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                        }
                        out.push_str(&format!("{indent}- {title}\n"));
                    }
                }
            }
            for child in children {
                append_ast_node(out, child, depth + 1, max_bytes);
            }
        }
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let suffix = "\n…";
    if max_bytes < suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s[..end].to_string();
    }
    let target = max_bytes - suffix.len();
    let mut end = target;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = s[..end].to_string();
    truncated.push_str(suffix);
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{IuiNodeId, IuiUiBlock};
    use crate::parser::parse_iui_oneshot;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn host_bridge_open_file_ref_delegates_to_uri_validator() {
        let limits = HostCardLimits::default();
        let allow_scheme = |uri: &str| {
            if uri.starts_with("app://file/") {
                Ok(())
            } else {
                Err("unsupported scheme".to_string())
            }
        };

        let ok = HostAction::OpenFileRef {
            uri: "app://file/src/lib.rs".to_string(),
        };
        assert!(HostBridgeValidator::validate_action_with(&ok, &limits, allow_scheme).is_ok());

        let bad = HostAction::OpenFileRef {
            uri: "javascript:alert(1)".to_string(),
        };
        let err = HostBridgeValidator::validate_action_with(&bad, &limits, allow_scheme)
            .expect_err("disallowed URI must be rejected");
        assert!(matches!(err, HostBridgeError::InvalidFileUri { .. }));
    }

    #[test]
    fn host_bridge_validate_action_fails_closed_on_open_file_ref_by_default() {
        for uri in [
            "app://file/src/lib.rs",
            "epsilon://ws/README.md",
            "ssh://evil.example/x",
            "javascript:alert(1)",
        ] {
            let err = HostBridgeValidator::validate_action(&HostAction::OpenFileRef {
                uri: uri.to_string(),
            })
            .expect_err("default validate_action must fail closed on OpenFileRef");
            assert_eq!(
                err,
                HostBridgeError::InvalidFileUri {
                    uri: uri.to_string(),
                    reason: "no host file URI validator configured".to_string(),
                }
            );
        }

        let empty_err = HostBridgeValidator::validate_action(&HostAction::OpenFileRef {
            uri: "   ".to_string(),
        })
        .expect_err("empty URI must fail closed");
        assert_eq!(
            empty_err,
            HostBridgeError::EmptyField {
                field: "uri".to_string(),
            }
        );

        // Non-OpenFileRef actions continue to validate normally under default limits.
        assert!(
            HostBridgeValidator::validate_action(&HostAction::PrefillPrompt {
                text: "Explain this diff".to_string(),
            })
            .is_ok()
        );
    }

    #[test]
    fn truncate_utf8_bytes_never_exceeds_small_max_bytes() {
        for input in ["abcdef", "éééé", "🦀🦀"] {
            for max_bytes in 0..=6 {
                let out = truncate_utf8_bytes(input, max_bytes);
                assert!(
                    out.len() <= max_bytes,
                    "input={input:?} max_bytes={max_bytes} produced len={} ({out:?})",
                    out.len()
                );
            }
        }
    }

    #[test]
    fn host_bridge_hard_rejects_forbidden_card_target() {
        let limits = HostCardLimits::default();
        let respond = HostAction::RespondToCard {
            card_id: "card-approval-42".to_string(),
            action: Some("approve".to_string()),
            selected_choices: vec![],
            text: None,
            data_json: None,
        };
        let err = HostBridgeValidator::validate_respond_to_card_with(&respond, true, &limits)
            .expect_err("forbidden card target must fail closed");
        assert_eq!(
            err,
            HostBridgeError::ApprovalAutoSignForbidden {
                card_id: "card-approval-42".to_string()
            }
        );

        assert!(
            HostBridgeValidator::validate_respond_to_card_with(&respond, false, &limits).is_ok()
        );
    }

    #[test]
    fn host_bridge_rejects_shell_rpc_and_approval_action_names() {
        for forbidden in [
            "bash",
            "sh",
            "exec",
            "shell",
            "run_command",
            "spawn",
            "rpc",
            "daemon_rpc",
            "call_rpc",
            "fetch",
            "http",
            "approve",
            "sign_approval",
            "approve_card",
            "auto_approve",
            "BASH",
            "Sign_Approval",
        ] {
            let err = HostBridgeValidator::validate_action_name(forbidden)
                .expect_err("forbidden action name must be rejected");
            assert!(
                matches!(err, HostBridgeError::ForbiddenAction { .. }),
                "expected ForbiddenAction for {forbidden}, got {err:?}"
            );
        }

        for allowed in [
            "openFile",
            "respondToCard",
            "prefillPrompt",
            "copyToClipboard",
            "setCount",
        ] {
            assert!(HostBridgeValidator::validate_action_name(allowed).is_ok());
        }
    }

    #[test]
    fn host_bridge_enforces_prefill_clipboard_and_data_json_caps() {
        let limits = HostCardLimits::default();
        let ok_prefill = HostAction::PrefillPrompt {
            text: "a".repeat(MAX_PREFILL_PROMPT_BYTES),
        };
        assert!(
            HostBridgeValidator::validate_action_with(&ok_prefill, &limits, |_| Ok(())).is_ok()
        );

        let too_big_prefill = HostAction::PrefillPrompt {
            text: "a".repeat(MAX_PREFILL_PROMPT_BYTES + 1),
        };
        assert_eq!(
            HostBridgeValidator::validate_action_with(&too_big_prefill, &limits, |_| Ok(())),
            Err(HostBridgeError::PayloadTooLarge {
                action: "prefillPrompt".to_string(),
                max_bytes: MAX_PREFILL_PROMPT_BYTES,
            })
        );

        let ok_clip = HostAction::CopyToClipboard {
            text: "b".repeat(MAX_CLIPBOARD_BYTES),
        };
        assert!(HostBridgeValidator::validate_action_with(&ok_clip, &limits, |_| Ok(())).is_ok());

        let too_big_clip = HostAction::CopyToClipboard {
            text: "b".repeat(MAX_CLIPBOARD_BYTES + 1),
        };
        assert_eq!(
            HostBridgeValidator::validate_action_with(&too_big_clip, &limits, |_| Ok(())),
            Err(HostBridgeError::PayloadTooLarge {
                action: "copyToClipboard".to_string(),
                max_bytes: MAX_CLIPBOARD_BYTES,
            })
        );

        let oversized_data = HostAction::RespondToCard {
            card_id: "card-1".to_string(),
            action: Some("submit".to_string()),
            selected_choices: vec![],
            text: None,
            data_json: Some(json!({ "blob": "x".repeat(limits.max_card_data_json_bytes + 10) })),
        };
        assert!(matches!(
            HostBridgeValidator::validate_action_with(&oversized_data, &limits, |_| Ok(())),
            Err(HostBridgeError::PayloadTooLarge {
                max_bytes: DEFAULT_MAX_CARD_DATA_JSON_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn infer_interactive_tier_and_fallback_include_open_in_web_desktop_cue() {
        let html_src = ":::ui html title=\"Diagram\"\n<svg></svg>\n:::";
        let html_tree = parse_iui_oneshot(html_src);
        assert_eq!(infer_interactive_tier(&html_tree), 3);
        let html_md = generate_fallback_markdown(&html_tree, None);
        assert!(html_md.contains("[o] Open in Web/Desktop"));

        let tier2_tree = IuiTree {
            blocks: vec![IuiBlock::Ui(IuiUiBlock {
                id: "b0".to_string(),
                title: Some("Rich Chart".to_string()),
                states: vec![],
                derived: vec![],
                handlers: vec![],
                nodes: vec![IuiNode::Element {
                    id: IuiNodeId::from_fnv1a(&[b"tier2"]),
                    kind: PrimitiveKind::Tier2Placeholder,
                    key: None,
                    props: BTreeMap::new(),
                    children: vec![],
                    auto_closed: false,
                }],
                closed: true,
                degraded: false,
            })],
            diagnostics: vec![],
            sealed: true,
            total_nodes: 1,
            source_bytes: 16,
        };
        assert_eq!(infer_interactive_tier(&tier2_tree), 2);
        let tier2_md = generate_fallback_markdown(&tier2_tree, None);
        assert!(tier2_md.contains("[o] Open in Web/Desktop"));
    }

    #[test]
    fn fallback_markdown_is_never_empty_and_truncates_utf8_safely() {
        let empty_tree = IuiTree {
            blocks: vec![],
            diagnostics: vec![],
            sealed: true,
            total_nodes: 0,
            source_bytes: 0,
        };
        assert_eq!(
            generate_fallback_markdown(&empty_tree, None),
            "Interactive UI"
        );

        let huge_md_tree = IuiTree {
            blocks: vec![IuiBlock::Markdown("é".repeat(DEFAULT_MAX_CARD_BODY_BYTES))],
            diagnostics: vec![],
            sealed: true,
            total_nodes: 0,
            source_bytes: DEFAULT_MAX_CARD_BODY_BYTES * 2,
        };
        let truncated = generate_fallback_markdown(&huge_md_tree, None);
        assert!(!truncated.is_empty());
        assert!(truncated.len() <= DEFAULT_MAX_CARD_BODY_BYTES);
        assert!(truncated.ends_with('…'));

        // Custom smaller limit works too.
        let small = generate_fallback_markdown_with_limit(&huge_md_tree, None, 128);
        assert!(!small.is_empty());
        assert!(small.len() <= 128);
        assert!(small.ends_with('…'));

        // HostAction + HostBridgeError serde round-trip check
        let act = HostAction::OpenFileRef {
            uri: "app://ws/README.md".to_string(),
        };
        let json = serde_json::to_string(&act).expect("serialize HostAction");
        let back: HostAction = serde_json::from_str(&json).expect("deserialize HostAction");
        assert_eq!(back, act);

        let err = HostBridgeError::PayloadTooLarge {
            action: "prefillPrompt".to_string(),
            max_bytes: MAX_PREFILL_PROMPT_BYTES,
        };
        let err_json = serde_json::to_string(&err).expect("serialize HostBridgeError");
        let err_back: HostBridgeError =
            serde_json::from_str(&err_json).expect("deserialize HostBridgeError");
        assert_eq!(err_back, err);
    }
}
