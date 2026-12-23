//! Thin `ratatui` renderer and deterministic keyboard focus collector for
//! Epsilon Intelligent UI (`:::ui`) blocks (`ADR 0026`, `ADR 0010`, `ADR 0025`).
//!
//! Strictly pure & panic-free at every terminal width (including `0x0` and `20x6`):
//! - Reads evaluated `IuiBlockView` projections from `UiModel::iui_view()`.
//! - Sanitizes every string through `sanitize_tui_text` / `sanitize_tui_single_line`.
//! - Never executes HTML/JS inside the terminal (`HtmlSandbox` renders a safe notice).

use std::collections::BTreeMap;

use epsilon_ui_model::{IuiBlockView, IuiView};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use serde::Deserialize;

use crate::render::{sanitize_tui_single_line, sanitize_tui_text, truncate_chars};

/// Maximum nesting depth rendered inside a single IUI block (defense-in-depth).
const MAX_RENDER_DEPTH: usize = 20;

/// Thin serde mirror of `epsilon_iui::PrimitiveKind` covering all 27 variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum TuiPrimitiveKind {
    // Layout (8)
    Box,
    Stack,
    Row,
    Grid,
    Card,
    Divider,
    Tabs,
    Collapsible,
    // Data & Engineering (11)
    Text,
    Metric,
    Badge,
    Table,
    Diff,
    Code,
    Tree,
    Chart,
    Timeline,
    FileChip,
    Image,
    // Interactive Controls (6)
    Button,
    Toggle,
    Checkbox,
    Slider,
    Select,
    Input,
    // Tier 2 & Tier 3
    Tier2Placeholder,
    HtmlSandbox,
}

/// Thin serde mirror of `epsilon_iui::IuiValue`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub enum TuiIuiValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<TuiIuiValue>),
    Object(BTreeMap<String, TuiIuiValue>),
}

impl TuiIuiValue {
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::String(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "1" | "on" | "yes" => Some(true),
                "false" | "0" | "off" | "no" => Some(false),
                _ => None,
            },
            Self::Number(n) => Some(*n != 0.0),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) if n.is_finite() => Some(*n),
            Self::String(s) => s.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[TuiIuiValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, TuiIuiValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    #[must_use]
    pub fn display_compact(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => b.to_string(),
            Self::Number(n) => format_number(*n),
            Self::String(s) => s.clone(),
            Self::Array(items) => items
                .iter()
                .map(Self::display_compact)
                .collect::<Vec<_>>()
                .join(", "),
            Self::Object(map) => map
                .iter()
                .map(|(k, v)| format!("{k}: {}", v.display_compact()))
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

/// Thin serde mirror of `epsilon_iui::RenderedPropValue`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub enum TuiRenderedPropValue {
    Value(TuiIuiValue),
    Action(String),
}

/// Thin serde mirror of `epsilon_iui::RenderedIuiNode`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub enum TuiRenderedIuiNode {
    Element {
        id: String,
        kind: TuiPrimitiveKind,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        props: BTreeMap<String, TuiRenderedPropValue>,
        #[serde(default)]
        children: Vec<TuiRenderedIuiNode>,
        #[serde(default)]
        auto_closed: bool,
    },
    Text {
        id: String,
        text: String,
    },
    EscapedMarkdown {
        id: String,
        markdown: String,
        reason: String,
    },
}

/// Thin serde mirror of `epsilon_iui::RenderedUiBlock`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TuiRenderedUiBlock {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub derived_values: BTreeMap<String, TuiIuiValue>,
    #[serde(default)]
    pub nodes: Vec<TuiRenderedIuiNode>,
    #[serde(default)]
    pub closed: bool,
    #[serde(default)]
    pub degraded: bool,
}

/// Thin serde mirror of `epsilon_iui::HtmlSandboxBlock`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TuiHtmlSandboxBlock {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub html: String,
    #[serde(default)]
    pub sandbox_attr: String,
    #[serde(default)]
    pub interactive_opt_in_label: String,
    #[serde(default)]
    pub interactive_enabled: bool,
}

/// Thin serde mirror of `epsilon_iui::RenderedIuiBlock`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub enum TuiRenderedIuiBlock {
    Markdown(String),
    Ui(TuiRenderedUiBlock),
    HtmlSandbox(TuiHtmlSandboxBlock),
    DegradedMarkdown { markdown: String, reason: String },
}

/// Thin serde mirror of `epsilon_iui::DiagnosticSeverity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum TuiDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Thin serde mirror of `epsilon_iui::IuiDiagnostic`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TuiIuiDiagnostic {
    pub code: String,
    pub message: String,
    pub severity: TuiDiagnosticSeverity,
    pub line: usize,
    pub col: usize,
}

/// Thin serde mirror of `epsilon_iui::RenderedIuiTree`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TuiRenderedIuiTree {
    #[serde(default)]
    pub blocks: Vec<TuiRenderedIuiBlock>,
    #[serde(default)]
    pub diagnostics: Vec<TuiIuiDiagnostic>,
    #[serde(default)]
    pub total_nodes: usize,
    #[serde(default)]
    pub fuel_consumed: u64,
}

/// Focusable interactive IUI control collected deterministically in document order.
#[derive(Debug, Clone, PartialEq)]
pub struct FocusableIuiControl {
    pub block_id: String,
    pub node_id: String,
    pub kind: TuiPrimitiveKind,
    pub label: String,
    pub on_click: Option<String>,
    pub on_change: Option<String>,
    pub on_submit: Option<String>,
    pub checked: bool,
    pub slider_value: f64,
    pub slider_min: f64,
    pub slider_max: f64,
    pub slider_step: f64,
    pub options: Vec<String>,
    pub selected_index: usize,
    pub input_value: String,
    pub file_path: Option<String>,
    pub file_uri: Option<String>,
    pub state_key: Option<String>,
    pub state_keys: Vec<String>,
}

impl FocusableIuiControl {
    /// Resolve the target IUI state key for this control, preferring its explicit
    /// `stateKey` / `bind` / `state` prop before falling back to the block's first slot.
    #[must_use]
    pub fn resolved_state_key(&self) -> Option<&str> {
        self.state_key
            .as_deref()
            .or_else(|| self.state_keys.first().map(String::as_str))
    }
}

/// Active focus/editing visual context passed into [`render_iui_block_lines`].
#[derive(Debug, Clone, Copy, Default)]
pub struct IuiRenderFocus<'a> {
    pub focused_block_id: Option<&'a str>,
    pub focused_node_id: Option<&'a str>,
    pub editing_input_buffer: Option<&'a str>,
}

impl<'a> IuiRenderFocus<'a> {
    #[must_use]
    fn is_focused(self, block_id: &str, node_id: &str) -> bool {
        self.focused_block_id == Some(block_id) && self.focused_node_id == Some(node_id)
    }
}

/// Deserialize an [`IuiBlockView`]'s rendered tree into our typed TUI mirror.
#[must_use]
pub fn parse_rendered_tree(block: &IuiBlockView) -> Option<TuiRenderedIuiTree> {
    let val = serde_json::to_value(&block.rendered).ok()?;
    serde_json::from_value(val).ok()
}

/// Collect every enabled focusable interactive control across all blocks in [`IuiView`].
#[must_use]
pub fn collect_focusable_controls(
    iui_view: &IuiView,
    collapsible_overrides: &BTreeMap<String, bool>,
) -> Vec<FocusableIuiControl> {
    let mut controls = Vec::new();
    for block in &iui_view.blocks {
        let Some(tree) = parse_rendered_tree(block) else {
            continue;
        };
        let state_keys: Vec<String> = block.state_snapshot.keys().cloned().collect();
        for rendered_block in &tree.blocks {
            if let TuiRenderedIuiBlock::Ui(ui) = rendered_block {
                collect_controls_from_nodes(
                    &block.block_id,
                    &ui.nodes,
                    &state_keys,
                    collapsible_overrides,
                    &mut controls,
                    0,
                );
            }
        }
    }
    controls
}

fn collect_controls_from_nodes(
    block_id: &str,
    nodes: &[TuiRenderedIuiNode],
    state_keys: &[String],
    collapsible_overrides: &BTreeMap<String, bool>,
    out: &mut Vec<FocusableIuiControl>,
    depth: usize,
) {
    if depth > MAX_RENDER_DEPTH {
        return;
    }
    for node in nodes {
        if let TuiRenderedIuiNode::Element {
            id,
            kind,
            props,
            children,
            ..
        } = node
        {
            let disabled = prop_bool(props, "disabled").unwrap_or(false);
            if !disabled {
                let state_key = prop_state_key(props);
                match kind {
                    TuiPrimitiveKind::Button => {
                        let label = prop_string(props, "label")
                            .or_else(|| prop_string(props, "title"))
                            .or_else(|| collect_text_content(children))
                            .unwrap_or_else(|| "Action".to_owned());
                        out.push(FocusableIuiControl {
                            block_id: block_id.to_owned(),
                            node_id: id.clone(),
                            kind: *kind,
                            label,
                            on_click: prop_action(props, "onClick")
                                .or_else(|| prop_action(props, "onPress")),
                            on_change: prop_action(props, "onChange"),
                            on_submit: None,
                            checked: false,
                            slider_value: 0.0,
                            slider_min: 0.0,
                            slider_max: 100.0,
                            slider_step: 1.0,
                            options: Vec::new(),
                            selected_index: 0,
                            input_value: String::new(),
                            file_path: prop_string(props, "path"),
                            file_uri: prop_string(props, "uri")
                                .or_else(|| prop_string(props, "href")),
                            state_key,
                            state_keys: state_keys.to_vec(),
                        });
                    }
                    TuiPrimitiveKind::Toggle | TuiPrimitiveKind::Checkbox => {
                        let checked = prop_bool(props, "checked")
                            .or_else(|| prop_bool(props, "value"))
                            .unwrap_or(false);
                        let label = prop_string(props, "label")
                            .or_else(|| prop_string(props, "title"))
                            .or_else(|| collect_text_content(children))
                            .unwrap_or_else(|| {
                                if *kind == TuiPrimitiveKind::Toggle {
                                    "Toggle".to_owned()
                                } else {
                                    "Checkbox".to_owned()
                                }
                            });
                        out.push(FocusableIuiControl {
                            block_id: block_id.to_owned(),
                            node_id: id.clone(),
                            kind: *kind,
                            label,
                            on_click: prop_action(props, "onClick")
                                .or_else(|| prop_action(props, "onToggle")),
                            on_change: prop_action(props, "onChange")
                                .or_else(|| prop_action(props, "onToggle")),
                            on_submit: None,
                            checked,
                            slider_value: 0.0,
                            slider_min: 0.0,
                            slider_max: 100.0,
                            slider_step: 1.0,
                            options: Vec::new(),
                            selected_index: 0,
                            input_value: String::new(),
                            file_path: None,
                            file_uri: None,
                            state_key,
                            state_keys: state_keys.to_vec(),
                        });
                    }
                    TuiPrimitiveKind::Slider => {
                        let min = prop_f64(props, "min").unwrap_or(0.0);
                        let max = prop_f64(props, "max").unwrap_or(100.0).max(min);
                        let step = prop_f64(props, "step").filter(|s| *s > 0.0).unwrap_or(1.0);
                        let val = prop_f64(props, "value").unwrap_or(min).clamp(min, max);
                        let label = prop_string(props, "label")
                            .or_else(|| prop_string(props, "title"))
                            .unwrap_or_else(|| "Slider".to_owned());
                        out.push(FocusableIuiControl {
                            block_id: block_id.to_owned(),
                            node_id: id.clone(),
                            kind: *kind,
                            label,
                            on_click: None,
                            on_change: prop_action(props, "onChange"),
                            on_submit: None,
                            checked: false,
                            slider_value: val,
                            slider_min: min,
                            slider_max: max,
                            slider_step: step,
                            options: Vec::new(),
                            selected_index: 0,
                            input_value: String::new(),
                            file_path: None,
                            file_uri: None,
                            state_key,
                            state_keys: state_keys.to_vec(),
                        });
                    }
                    TuiPrimitiveKind::Select | TuiPrimitiveKind::Tabs => {
                        let (options, selected_index) = extract_options_and_index(props);
                        let label = prop_string(props, "label")
                            .or_else(|| prop_string(props, "title"))
                            .unwrap_or_else(|| {
                                if *kind == TuiPrimitiveKind::Tabs {
                                    "Tabs".to_owned()
                                } else {
                                    "Select".to_owned()
                                }
                            });
                        out.push(FocusableIuiControl {
                            block_id: block_id.to_owned(),
                            node_id: id.clone(),
                            kind: *kind,
                            label,
                            on_click: prop_action(props, "onClick"),
                            on_change: prop_action(props, "onChange")
                                .or_else(|| prop_action(props, "onSelect")),
                            on_submit: None,
                            checked: false,
                            slider_value: 0.0,
                            slider_min: 0.0,
                            slider_max: 100.0,
                            slider_step: 1.0,
                            options,
                            selected_index,
                            input_value: String::new(),
                            file_path: None,
                            file_uri: None,
                            state_key,
                            state_keys: state_keys.to_vec(),
                        });
                    }
                    TuiPrimitiveKind::Input => {
                        let label = prop_string(props, "label")
                            .or_else(|| prop_string(props, "placeholder"))
                            .unwrap_or_else(|| "Input".to_owned());
                        let input_value = prop_string(props, "value").unwrap_or_default();
                        out.push(FocusableIuiControl {
                            block_id: block_id.to_owned(),
                            node_id: id.clone(),
                            kind: *kind,
                            label,
                            on_click: None,
                            on_change: prop_action(props, "onChange"),
                            on_submit: prop_action(props, "onSubmit"),
                            checked: false,
                            slider_value: 0.0,
                            slider_min: 0.0,
                            slider_max: 100.0,
                            slider_step: 1.0,
                            options: Vec::new(),
                            selected_index: 0,
                            input_value,
                            file_path: None,
                            file_uri: None,
                            state_key,
                            state_keys: state_keys.to_vec(),
                        });
                    }
                    TuiPrimitiveKind::Collapsible => {
                        let default_open = prop_bool(props, "defaultOpen")
                            .or_else(|| prop_bool(props, "open"))
                            .unwrap_or(false);
                        let key = collapsible_key(block_id, id);
                        let open = collapsible_overrides
                            .get(&key)
                            .copied()
                            .unwrap_or(default_open);
                        let label = prop_string(props, "title")
                            .or_else(|| prop_string(props, "label"))
                            .unwrap_or_else(|| "Details".to_owned());
                        out.push(FocusableIuiControl {
                            block_id: block_id.to_owned(),
                            node_id: id.clone(),
                            kind: *kind,
                            label,
                            on_click: prop_action(props, "onToggle")
                                .or_else(|| prop_action(props, "onClick")),
                            on_change: prop_action(props, "onChange"),
                            on_submit: None,
                            checked: open,
                            slider_value: 0.0,
                            slider_min: 0.0,
                            slider_max: 100.0,
                            slider_step: 1.0,
                            options: Vec::new(),
                            selected_index: 0,
                            input_value: String::new(),
                            file_path: None,
                            file_uri: None,
                            state_key,
                            state_keys: state_keys.to_vec(),
                        });
                        if !open {
                            continue;
                        }
                    }
                    TuiPrimitiveKind::FileChip => {
                        let interactive = prop_bool(props, "interactive").unwrap_or(true);
                        if interactive {
                            let path = prop_string(props, "path")
                                .or_else(|| prop_string(props, "filename"))
                                .or_else(|| prop_string(props, "name"));
                            let uri =
                                prop_string(props, "uri").or_else(|| prop_string(props, "href"));
                            let label = prop_string(props, "label")
                                .or_else(|| path.clone())
                                .or_else(|| uri.clone())
                                .unwrap_or_else(|| "file".to_owned());
                            out.push(FocusableIuiControl {
                                block_id: block_id.to_owned(),
                                node_id: id.clone(),
                                kind: *kind,
                                label,
                                on_click: prop_action(props, "onClick"),
                                on_change: None,
                                on_submit: None,
                                checked: false,
                                slider_value: 0.0,
                                slider_min: 0.0,
                                slider_max: 100.0,
                                slider_step: 1.0,
                                options: Vec::new(),
                                selected_index: 0,
                                input_value: String::new(),
                                file_path: path,
                                file_uri: uri,
                                state_key,
                                state_keys: state_keys.to_vec(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            collect_controls_from_nodes(
                block_id,
                children,
                state_keys,
                collapsible_overrides,
                out,
                depth + 1,
            );
        }
    }
}

/// Stable deterministic key for per-node collapsible open overrides.
#[must_use]
pub fn collapsible_key(block_id: &str, node_id: &str) -> String {
    format!("{block_id}::{node_id}")
}

/// Render one [`IuiBlockView`] into styled `ratatui` transcript lines.
///
/// Panic-free at any `available_width` (including `0`, `1`, `20`, `80`, `160`).
#[must_use]
pub fn render_iui_block_lines(
    block: &IuiBlockView,
    available_width: u16,
    focus: IuiRenderFocus<'_>,
    collapsible_overrides: &BTreeMap<String, bool>,
) -> Vec<Line<'static>> {
    if available_width == 0 {
        return Vec::new();
    }
    let width = available_width as usize;
    let Some(tree) = parse_rendered_tree(block) else {
        return render_fallback_markdown_lines(&block.fallback_markdown, width);
    };

    let mut lines = Vec::new();
    let ctx = RenderCtx {
        block_id: &block.block_id,
        focus,
        collapsible_overrides,
    };

    for rendered_block in &tree.blocks {
        match rendered_block {
            TuiRenderedIuiBlock::Markdown(md) => {
                for raw in sanitize_tui_text(md).lines() {
                    lines.push(Line::from(Span::raw(truncate_chars(raw, width))));
                }
            }
            TuiRenderedIuiBlock::DegradedMarkdown { markdown, reason } => {
                let notice = truncate_chars(
                    &format!("! IUI fallback ({})", sanitize_tui_single_line(reason)),
                    width,
                );
                lines.push(Line::from(Span::styled(
                    notice,
                    Style::default().fg(Color::Yellow),
                )));
                lines.extend(render_fallback_markdown_lines(markdown, width));
            }
            TuiRenderedIuiBlock::HtmlSandbox(sb) => {
                render_html_sandbox_notice(
                    &mut lines,
                    sb.title.as_deref(),
                    &block.fallback_markdown,
                    width,
                );
            }
            TuiRenderedIuiBlock::Ui(ui) => {
                let has_outer_card = ui.nodes.len() == 1
                    && matches!(
                        ui.nodes.first(),
                        Some(TuiRenderedIuiNode::Element {
                            kind: TuiPrimitiveKind::Card,
                            ..
                        })
                    );
                if has_outer_card {
                    for node in &ui.nodes {
                        render_node(&mut lines, node, &ctx, 0, width);
                    }
                } else {
                    let mut inner_lines = Vec::new();
                    let inner_w = width.saturating_sub(4).max(1);
                    for node in &ui.nodes {
                        render_node(&mut inner_lines, node, &ctx, 0, inner_w);
                    }
                    let title = ui
                        .title
                        .as_deref()
                        .map(sanitize_tui_single_line)
                        .filter(|s| !s.is_empty());
                    let streaming_badge = if block.streaming { " · live" } else { "" };
                    let header = match title {
                        Some(t) => format!("{t}{streaming_badge}"),
                        None if block.streaming => "UI · live".to_owned(),
                        None => "UI".to_owned(),
                    };
                    if inner_lines.is_empty() && !block.fallback_markdown.trim().is_empty() {
                        inner_lines.extend(render_fallback_markdown_lines(
                            &block.fallback_markdown,
                            inner_w,
                        ));
                    }
                    wrap_in_box(&mut lines, Some(&header), inner_lines, width, Color::Cyan);
                }
            }
        }
    }

    let error_count = tree
        .diagnostics
        .iter()
        .filter(|d| d.severity == TuiDiagnosticSeverity::Error)
        .count();
    if error_count > 0 {
        let diag_line = truncate_chars(&format!("  ⚠ {error_count} IUI diagnostic(s)"), width);
        lines.push(Line::from(Span::styled(
            diag_line,
            Style::default().fg(Color::Yellow),
        )));
    }

    lines
}

/// Render a safe placeholder when an IUI segment has not yet materialized in `IuiView`.
#[must_use]
pub fn render_iui_placeholder_lines(
    title: Option<&str>,
    is_html_sandbox: bool,
    available_width: u16,
) -> Vec<Line<'static>> {
    if available_width == 0 {
        return Vec::new();
    }
    let width = available_width as usize;
    if is_html_sandbox {
        let mut lines = Vec::new();
        render_html_sandbox_notice(&mut lines, title, "", width);
        return lines;
    }
    let label = title
        .map(sanitize_tui_single_line)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Interactive UI".to_owned());
    let inner = vec![Line::from(Span::styled(
        truncate_chars(&format!("Loading {label}…"), width.saturating_sub(4).max(1)),
        Style::default().fg(Color::DarkGray),
    ))];
    let mut lines = Vec::new();
    wrap_in_box(&mut lines, Some(&label), inner, width, Color::DarkGray);
    lines
}

#[derive(Clone, Copy)]
struct RenderCtx<'a> {
    block_id: &'a str,
    focus: IuiRenderFocus<'a>,
    collapsible_overrides: &'a BTreeMap<String, bool>,
}

fn render_node(
    out: &mut Vec<Line<'static>>,
    node: &TuiRenderedIuiNode,
    ctx: &RenderCtx<'_>,
    depth: usize,
    max_width: usize,
) {
    if max_width == 0 || depth > MAX_RENDER_DEPTH {
        return;
    }
    match node {
        TuiRenderedIuiNode::Text { text, .. } => {
            let clean = sanitize_tui_text(text);
            if !clean.trim().is_empty() {
                for raw in clean.lines() {
                    out.push(Line::from(Span::raw(truncate_chars(raw, max_width))));
                }
            }
        }
        TuiRenderedIuiNode::EscapedMarkdown {
            markdown, reason, ..
        } => {
            let header = truncate_chars(
                &format!("[fallback: {}]", sanitize_tui_single_line(reason)),
                max_width,
            );
            out.push(Line::from(Span::styled(
                header,
                Style::default().fg(Color::DarkGray),
            )));
            out.extend(render_fallback_markdown_lines(markdown, max_width));
        }
        TuiRenderedIuiNode::Element {
            id,
            kind,
            props,
            children,
            ..
        } => render_element(out, id, *kind, props, children, ctx, depth, max_width),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_element(
    out: &mut Vec<Line<'static>>,
    node_id: &str,
    kind: TuiPrimitiveKind,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    children: &[TuiRenderedIuiNode],
    ctx: &RenderCtx<'_>,
    depth: usize,
    max_width: usize,
) {
    let focused = ctx.focus.is_focused(ctx.block_id, node_id);
    match kind {
        TuiPrimitiveKind::Card => {
            let title = prop_string(props, "title")
                .or_else(|| prop_string(props, "heading"))
                .map(|s| sanitize_tui_single_line(&s));
            let subtitle = prop_string(props, "subtitle")
                .or_else(|| prop_string(props, "description"))
                .map(|s| sanitize_tui_single_line(&s));
            let variant = prop_string(props, "variant").unwrap_or_default();
            let border_color = variant_border_color(&variant);
            let inner_w = max_width.saturating_sub(4).max(1);
            let mut inner = Vec::new();
            if let Some(sub) = subtitle
                && !sub.is_empty()
            {
                inner.push(Line::from(Span::styled(
                    truncate_chars(&sub, inner_w),
                    Style::default().fg(Color::DarkGray),
                )));
            }
            render_optional_list_kv_progress(&mut inner, props, inner_w);
            for child in children {
                render_node(&mut inner, child, ctx, depth + 1, inner_w);
            }
            if let Some(footer) = prop_string(props, "footer") {
                let clean = sanitize_tui_single_line(&footer);
                if !clean.is_empty() {
                    inner.push(Line::from(Span::styled(
                        truncate_chars(&clean, inner_w),
                        Style::default().fg(Color::DarkGray),
                    )));
                }
            }
            wrap_in_box(out, title.as_deref(), inner, max_width, border_color);
        }
        TuiPrimitiveKind::Box => {
            let variant = prop_string(props, "variant").unwrap_or_default();
            let title = prop_string(props, "title").map(|s| sanitize_tui_single_line(&s));
            let bordered = prop_bool(props, "border").unwrap_or(false)
                || matches!(
                    variant.as_str(),
                    "callout" | "section" | "info" | "warning" | "error" | "success"
                );
            if bordered {
                let inner_w = max_width.saturating_sub(4).max(1);
                let mut inner = Vec::new();
                render_optional_list_kv_progress(&mut inner, props, inner_w);
                for child in children {
                    render_node(&mut inner, child, ctx, depth + 1, inner_w);
                }
                wrap_in_box(
                    out,
                    title.as_deref(),
                    inner,
                    max_width,
                    variant_border_color(&variant),
                );
            } else {
                if let Some(t) = title
                    && !t.is_empty()
                {
                    out.push(Line::from(Span::styled(
                        truncate_chars(&t, max_width),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )));
                }
                render_optional_list_kv_progress(out, props, max_width);
                for child in children {
                    render_node(out, child, ctx, depth + 1, max_width);
                }
            }
        }
        TuiPrimitiveKind::Stack => {
            let direction =
                prop_string(props, "direction").unwrap_or_else(|| "vertical".to_owned());
            if direction.eq_ignore_ascii_case("horizontal") && max_width >= 32 {
                render_inline_row(out, children, ctx, depth + 1, max_width);
            } else {
                render_optional_list_kv_progress(out, props, max_width);
                for child in children {
                    render_node(out, child, ctx, depth + 1, max_width);
                }
            }
        }
        TuiPrimitiveKind::Row => {
            if max_width >= 24 && children.iter().all(is_compact_inline_node) {
                render_inline_row(out, children, ctx, depth + 1, max_width);
            } else {
                for child in children {
                    render_node(out, child, ctx, depth + 1, max_width);
                }
            }
        }
        TuiPrimitiveKind::Grid => {
            let requested_cols = prop_f64(props, "columns").unwrap_or(2.0).round() as usize;
            let cols = requested_cols.clamp(1, 4);
            let min_col_w = 14usize;
            let effective_cols = if max_width < min_col_w * 2 {
                1
            } else {
                cols.min((max_width / min_col_w).max(1))
            };
            if effective_cols <= 1 || children.len() <= 1 {
                for child in children {
                    render_node(out, child, ctx, depth + 1, max_width);
                }
            } else {
                let sep_w = 2usize;
                let col_w = max_width.saturating_sub(sep_w * effective_cols.saturating_sub(1))
                    / effective_cols;
                let col_w = col_w.max(4);
                for chunk in children.chunks(effective_cols) {
                    let mut col_lines: Vec<Vec<Line<'static>>> = Vec::with_capacity(chunk.len());
                    let mut max_h = 0usize;
                    for child in chunk {
                        let mut cell = Vec::new();
                        render_node(&mut cell, child, ctx, depth + 1, col_w);
                        max_h = max_h.max(cell.len());
                        col_lines.push(cell);
                    }
                    for row_idx in 0..max_h {
                        let mut spans: Vec<Span<'static>> = Vec::new();
                        for (c_idx, cell) in col_lines.iter().enumerate() {
                            if c_idx > 0 {
                                spans.push(Span::raw("  "));
                            }
                            if let Some(line) = cell.get(row_idx) {
                                let text_len = line_char_len(line);
                                spans.extend(line.spans.clone());
                                if c_idx + 1 < col_lines.len() && text_len < col_w {
                                    spans.push(Span::raw(" ".repeat(col_w - text_len)));
                                }
                            } else if c_idx + 1 < col_lines.len() {
                                spans.push(Span::raw(" ".repeat(col_w)));
                            }
                        }
                        out.push(Line::from(spans));
                    }
                }
            }
        }
        TuiPrimitiveKind::Divider => {
            let label = prop_string(props, "label")
                .or_else(|| prop_string(props, "title"))
                .map(|s| sanitize_tui_single_line(&s))
                .filter(|s| !s.is_empty());
            let line = match label {
                Some(lbl) => {
                    let core = format!("── {lbl} ");
                    let fill = max_width.saturating_sub(core.chars().count());
                    truncate_chars(&format!("{core}{}", "─".repeat(fill)), max_width)
                }
                None => "─".repeat(max_width.min(60)),
            };
            out.push(Line::from(Span::styled(
                line,
                Style::default().fg(Color::DarkGray),
            )));
        }
        TuiPrimitiveKind::Tabs => {
            let (options, selected_index) = extract_options_and_index(props);
            let mut spans = Vec::new();
            if focused {
                spans.push(Span::styled(
                    "▶ ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            if options.is_empty() {
                spans.push(Span::styled(
                    "[Tabs]",
                    focus_or_style(focused, Style::default().fg(Color::Cyan)),
                ));
            } else {
                for (idx, opt) in options.iter().enumerate() {
                    if idx > 0 {
                        spans.push(Span::raw(" "));
                    }
                    let clean = sanitize_tui_single_line(opt);
                    let active = idx == selected_index;
                    let style = if active && focused {
                        Style::default()
                            .fg(Color::Black)
                            .bg(Color::Cyan)
                            .add_modifier(Modifier::BOLD)
                    } else if active {
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    };
                    spans.push(Span::styled(
                        if active {
                            format!("[ {clean} ]")
                        } else {
                            format!("  {clean}  ")
                        },
                        style,
                    ));
                }
            }
            out.push(Line::from(spans));
            // Render active tab child if children align with tabs, otherwise render all children.
            if !options.is_empty() && children.len() == options.len() {
                if let Some(active_child) = children.get(selected_index) {
                    render_node(out, active_child, ctx, depth + 1, max_width);
                }
            } else {
                for child in children {
                    render_node(out, child, ctx, depth + 1, max_width);
                }
            }
        }
        TuiPrimitiveKind::Collapsible => {
            let default_open = prop_bool(props, "defaultOpen")
                .or_else(|| prop_bool(props, "open"))
                .unwrap_or(false);
            let key = collapsible_key(ctx.block_id, node_id);
            let open = ctx
                .collapsible_overrides
                .get(&key)
                .copied()
                .unwrap_or(default_open);
            let title = prop_string(props, "title")
                .or_else(|| prop_string(props, "label"))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Details".to_owned());
            let glyph = if open { "▾" } else { "▸" };
            let header = truncate_chars(&format!("{glyph} {title}"), max_width);
            let style = if focused {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            };
            out.push(Line::from(Span::styled(header, style)));
            if open {
                let inner_w = max_width.saturating_sub(2).max(1);
                let mut child_lines = Vec::new();
                for child in children {
                    render_node(&mut child_lines, child, ctx, depth + 1, inner_w);
                }
                for line in child_lines {
                    let mut spans = vec![Span::raw("  ")];
                    spans.extend(line.spans);
                    out.push(Line::from(spans));
                }
            }
        }
        TuiPrimitiveKind::Text => {
            let variant = prop_string(props, "variant").unwrap_or_else(|| "body".to_owned());
            let content = prop_string(props, "value")
                .or_else(|| prop_string(props, "text"))
                .or_else(|| prop_string(props, "content"))
                .or_else(|| collect_text_content(children))
                .unwrap_or_default();
            let clean = sanitize_tui_text(&content);
            let style = text_variant_style(&variant);
            if matches!(
                variant.as_str(),
                "callout" | "info" | "warning" | "error" | "success"
            ) {
                let prefix = match variant.as_str() {
                    "warning" => "⚠ ",
                    "error" => "✖ ",
                    "success" => "✓ ",
                    _ => "ℹ ",
                };
                for (idx, raw) in clean.lines().enumerate() {
                    let line_txt = if idx == 0 {
                        format!("{prefix}{raw}")
                    } else {
                        format!("  {raw}")
                    };
                    out.push(Line::from(Span::styled(
                        truncate_chars(&line_txt, max_width),
                        style,
                    )));
                }
            } else {
                for raw in clean.lines() {
                    out.push(Line::from(Span::styled(
                        truncate_chars(raw, max_width),
                        style,
                    )));
                }
            }
            render_optional_list_kv_progress(out, props, max_width);
        }
        TuiPrimitiveKind::Metric => {
            let label = prop_string(props, "label")
                .or_else(|| prop_string(props, "title"))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Metric".to_owned());
            let value = prop_compact(props, "value")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "—".to_owned());
            let unit = prop_string(props, "unit")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_default();
            let delta = prop_compact(props, "delta")
                .or_else(|| prop_compact(props, "change"))
                .map(|s| sanitize_tui_single_line(&s));
            let trend = prop_string(props, "trend").unwrap_or_else(|| "neutral".to_owned());
            let (arrow, trend_color) = match trend.as_str() {
                "up" | "positive" | "good" => ("▲", Color::Green),
                "down" | "negative" | "bad" => ("▼", Color::Red),
                _ => ("•", Color::Cyan),
            };
            let mut spans = vec![
                Span::styled(format!("{label}: "), Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{value}{unit}"),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
            ];
            if let Some(d) = delta
                && !d.is_empty()
            {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(
                    format!("{arrow} {d}"),
                    Style::default().fg(trend_color),
                ));
            } else if trend != "neutral" {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(arrow, Style::default().fg(trend_color)));
            }
            out.push(truncate_line(Line::from(spans), max_width));
            render_optional_list_kv_progress(out, props, max_width);
        }
        TuiPrimitiveKind::Badge => {
            let label = prop_compact(props, "label")
                .or_else(|| prop_compact(props, "value"))
                .or_else(|| prop_compact(props, "text"))
                .or_else(|| collect_text_content(children))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "badge".to_owned());
            let variant = prop_string(props, "variant").unwrap_or_else(|| "neutral".to_owned());
            let style = badge_variant_style(&variant);
            out.push(Line::from(Span::styled(
                truncate_chars(&format!("[{label}]"), max_width),
                style,
            )));
        }
        TuiPrimitiveKind::Table => {
            render_table(out, props, max_width);
        }
        TuiPrimitiveKind::Diff => {
            render_diff(out, props, max_width);
        }
        TuiPrimitiveKind::Code => {
            render_code(out, props, children, max_width);
        }
        TuiPrimitiveKind::Tree => {
            render_tree(out, props, children, max_width);
        }
        TuiPrimitiveKind::Chart => {
            render_chart(out, props, max_width);
        }
        TuiPrimitiveKind::Timeline => {
            render_timeline(out, props, max_width);
        }
        TuiPrimitiveKind::FileChip => {
            let path = prop_string(props, "path")
                .or_else(|| prop_string(props, "filename"))
                .or_else(|| prop_string(props, "label"))
                .or_else(|| prop_string(props, "uri"))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "artifact".to_owned());
            let line_suffix = prop_f64(props, "line")
                .map(|n| format!(":{}", n as u64))
                .unwrap_or_default();
            let text = truncate_chars(&format!("[📄 {path}{line_suffix}]"), max_width);
            let style = if focused {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::UNDERLINED)
            };
            out.push(Line::from(Span::styled(text, style)));
        }
        TuiPrimitiveKind::Image => {
            let alt = prop_string(props, "alt")
                .or_else(|| prop_string(props, "caption"))
                .or_else(|| prop_string(props, "title"))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "image".to_owned());
            let src = prop_string(props, "src")
                .map(|s| format!(" ({})", sanitize_tui_single_line(&s)))
                .unwrap_or_default();
            out.push(Line::from(Span::styled(
                truncate_chars(&format!("[🖼 {alt}{src}]"), max_width),
                Style::default().fg(Color::Magenta),
            )));
        }
        TuiPrimitiveKind::Button => {
            let label = prop_string(props, "label")
                .or_else(|| prop_string(props, "title"))
                .or_else(|| collect_text_content(children))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Button".to_owned());
            let disabled = prop_bool(props, "disabled").unwrap_or(false);
            let variant = prop_string(props, "variant").unwrap_or_else(|| "secondary".to_owned());
            let text = if focused {
                format!("▶ [ {label} ] ◀")
            } else {
                format!("[ {label} ]")
            };
            let base = if disabled {
                Style::default().fg(Color::DarkGray)
            } else if variant == "primary" {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else if variant == "danger" || variant == "destructive" {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let style = focus_or_style(focused && !disabled, base);
            out.push(Line::from(Span::styled(
                truncate_chars(&text, max_width),
                style,
            )));
        }
        TuiPrimitiveKind::Toggle => {
            let checked = prop_bool(props, "checked")
                .or_else(|| prop_bool(props, "value"))
                .unwrap_or(false);
            let label = prop_string(props, "label")
                .or_else(|| collect_text_content(children))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Toggle".to_owned());
            let state_pill = if checked { "[● ON ]" } else { "[○ OFF]" };
            let text = if focused {
                format!("▶ {state_pill} {label}")
            } else {
                format!("{state_pill} {label}")
            };
            let base = if checked {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Gray)
            };
            out.push(Line::from(Span::styled(
                truncate_chars(&text, max_width),
                focus_or_style(focused, base),
            )));
        }
        TuiPrimitiveKind::Checkbox => {
            let checked = prop_bool(props, "checked")
                .or_else(|| prop_bool(props, "value"))
                .unwrap_or(false);
            let label = prop_string(props, "label")
                .or_else(|| collect_text_content(children))
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Checkbox".to_owned());
            let mark = if checked { "[✓]" } else { "[ ]" };
            let text = if focused {
                format!("▶ {mark} {label}")
            } else {
                format!("{mark} {label}")
            };
            let base = if checked {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::White)
            };
            out.push(Line::from(Span::styled(
                truncate_chars(&text, max_width),
                focus_or_style(focused, base),
            )));
        }
        TuiPrimitiveKind::Slider => {
            let min = prop_f64(props, "min").unwrap_or(0.0);
            let max = prop_f64(props, "max").unwrap_or(100.0).max(min);
            let val = prop_f64(props, "value").unwrap_or(min).clamp(min, max);
            let label = prop_string(props, "label")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Slider".to_owned());
            let ratio = if (max - min).abs() < f64::EPSILON {
                0.0
            } else {
                ((val - min) / (max - min)).clamp(0.0, 1.0)
            };
            let bar_slots = 12usize.min(max_width.saturating_sub(8).max(4));
            let knob = ((ratio * (bar_slots.saturating_sub(1)) as f64).round() as usize)
                .min(bar_slots.saturating_sub(1));
            let bar = format!(
                "{}●{}",
                "━".repeat(knob),
                "─".repeat(bar_slots.saturating_sub(1).saturating_sub(knob))
            );
            let prefix = if focused { "▶ " } else { "" };
            let text = format!(
                "{prefix}{label} [{bar}] {} / {}",
                format_number(val),
                format_number(max)
            );
            out.push(Line::from(Span::styled(
                truncate_chars(&text, max_width),
                focus_or_style(focused, Style::default().fg(Color::Cyan)),
            )));
        }
        TuiPrimitiveKind::Select => {
            let (options, selected_index) = extract_options_and_index(props);
            let label = prop_string(props, "label")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Select".to_owned());
            let current = options
                .get(selected_index)
                .map(|s| sanitize_tui_single_line(s))
                .or_else(|| prop_compact(props, "value").map(|s| sanitize_tui_single_line(&s)))
                .unwrap_or_else(|| "—".to_owned());
            let prefix = if focused { "▶ " } else { "" };
            let text = format!("{prefix}{label}: ‹ {current} ›");
            out.push(Line::from(Span::styled(
                truncate_chars(&text, max_width),
                focus_or_style(focused, Style::default().fg(Color::White)),
            )));
        }
        TuiPrimitiveKind::Input => {
            let label = prop_string(props, "label")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Input".to_owned());
            let placeholder = prop_string(props, "placeholder")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_default();
            let raw_val = if focused {
                ctx.focus
                    .editing_input_buffer
                    .map(str::to_owned)
                    .or_else(|| prop_string(props, "value"))
                    .unwrap_or_default()
            } else {
                prop_string(props, "value").unwrap_or_default()
            };
            let clean_val = sanitize_tui_single_line(&raw_val);
            let editing = focused && ctx.focus.editing_input_buffer.is_some();
            let display = if clean_val.is_empty() && !editing {
                if placeholder.is_empty() {
                    "…".to_owned()
                } else {
                    placeholder
                }
            } else if editing {
                format!("{clean_val}▍")
            } else {
                clean_val
            };
            let prefix = if focused { "▶ " } else { "" };
            let text = format!("{prefix}{label}: [ {display} ]");
            let style = if editing {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                focus_or_style(focused, Style::default().fg(Color::White))
            };
            out.push(Line::from(Span::styled(
                truncate_chars(&text, max_width),
                style,
            )));
        }
        TuiPrimitiveKind::Tier2Placeholder => {
            let title = prop_string(props, "title")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Interactive Widget".to_owned());
            let action_label = prop_string(props, "actionLabel")
                .map(|s| sanitize_tui_single_line(&s))
                .unwrap_or_else(|| "Open in Web/Desktop".to_owned());
            let inner_w = max_width.saturating_sub(4).max(1);
            let inner = vec![Line::from(Span::styled(
                truncate_chars(&format!("{title} · {action_label}"), inner_w),
                Style::default().fg(Color::Yellow),
            ))];
            wrap_in_box(out, Some("Tier 2 UI"), inner, max_width, Color::Yellow);
        }
        TuiPrimitiveKind::HtmlSandbox => {
            let title = prop_string(props, "title");
            render_html_sandbox_notice(out, title.as_deref(), "", max_width);
        }
    }
}

fn render_optional_list_kv_progress(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    max_width: usize,
) {
    // Progress bar (`progress` or `percent`, 0..=100 or 0.0..=1.0).
    if let Some(raw) = prop_f64(props, "progress").or_else(|| prop_f64(props, "percent")) {
        let ratio = if raw > 1.0 {
            (raw / 100.0).clamp(0.0, 1.0)
        } else {
            raw.clamp(0.0, 1.0)
        };
        let bar_w = 16usize.min(max_width.saturating_sub(10).max(4));
        let filled = ((ratio * bar_w as f64).round() as usize).min(bar_w);
        let pct = (ratio * 100.0).round() as u64;
        let line = format!(
            "[{}{}] {pct}%",
            "█".repeat(filled),
            "░".repeat(bar_w.saturating_sub(filled))
        );
        out.push(Line::from(Span::styled(
            truncate_chars(&line, max_width),
            Style::default().fg(Color::Cyan),
        )));
    }

    // Key-Value entries (`entries` or `pairs`).
    if let Some(val) = prop_value(props, "entries").or_else(|| prop_value(props, "pairs")) {
        if let Some(map) = val.as_object() {
            for (k, v) in map {
                let line = format!(
                    "{}: {}",
                    sanitize_tui_single_line(k),
                    sanitize_tui_single_line(&v.display_compact())
                );
                out.push(Line::from(Span::styled(
                    truncate_chars(&line, max_width),
                    Style::default().fg(Color::Gray),
                )));
            }
        } else if let Some(arr) = val.as_array() {
            for entry in arr {
                if let Some(obj) = entry.as_object() {
                    let k = obj
                        .get("key")
                        .or_else(|| obj.get("label"))
                        .map(TuiIuiValue::display_compact)
                        .unwrap_or_default();
                    let v = obj
                        .get("value")
                        .map(TuiIuiValue::display_compact)
                        .unwrap_or_default();
                    let line = format!(
                        "{}: {}",
                        sanitize_tui_single_line(&k),
                        sanitize_tui_single_line(&v)
                    );
                    out.push(Line::from(Span::styled(
                        truncate_chars(&line, max_width),
                        Style::default().fg(Color::Gray),
                    )));
                }
            }
        }
    }

    // Bulleted list (`items`).
    if let Some(arr) = prop_value(props, "items").and_then(TuiIuiValue::as_array) {
        for item in arr {
            let text = sanitize_tui_single_line(&item.display_compact());
            if !text.is_empty() {
                out.push(Line::from(Span::raw(truncate_chars(
                    &format!("• {text}"),
                    max_width,
                ))));
            }
        }
    }
}

fn render_inline_row(
    out: &mut Vec<Line<'static>>,
    children: &[TuiRenderedIuiNode],
    ctx: &RenderCtx<'_>,
    depth: usize,
    max_width: usize,
) {
    let mut combined: Vec<Span<'static>> = Vec::new();
    let mut cur_len = 0usize;
    for child in children {
        let mut child_lines = Vec::new();
        render_node(&mut child_lines, child, ctx, depth, max_width);
        for line in child_lines {
            let seg_len = line_char_len(&line);
            if !combined.is_empty() && cur_len + 2 + seg_len > max_width {
                out.push(Line::from(std::mem::take(&mut combined)));
                cur_len = 0;
            }
            if !combined.is_empty() {
                combined.push(Span::raw("  "));
                cur_len += 2;
            }
            combined.extend(line.spans);
            cur_len += seg_len;
        }
    }
    if !combined.is_empty() {
        out.push(truncate_line(Line::from(combined), max_width));
    }
}

fn is_compact_inline_node(node: &TuiRenderedIuiNode) -> bool {
    match node {
        TuiRenderedIuiNode::Text { .. } => true,
        TuiRenderedIuiNode::Element { kind, .. } => matches!(
            kind,
            TuiPrimitiveKind::Badge
                | TuiPrimitiveKind::Button
                | TuiPrimitiveKind::Metric
                | TuiPrimitiveKind::Text
                | TuiPrimitiveKind::FileChip
                | TuiPrimitiveKind::Toggle
                | TuiPrimitiveKind::Checkbox
        ),
        TuiRenderedIuiNode::EscapedMarkdown { .. } => false,
    }
}

fn render_table(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    max_width: usize,
) {
    let mut col_keys: Vec<String> = Vec::new();
    let mut col_labels: Vec<String> = Vec::new();
    if let Some(cols) = prop_value(props, "columns").and_then(TuiIuiValue::as_array) {
        for c in cols {
            match c {
                TuiIuiValue::String(s) => {
                    col_keys.push(s.clone());
                    col_labels.push(sanitize_tui_single_line(s));
                }
                TuiIuiValue::Object(map) => {
                    let key = map
                        .get("key")
                        .or_else(|| map.get("id"))
                        .or_else(|| map.get("label"))
                        .map(TuiIuiValue::display_compact)
                        .unwrap_or_default();
                    let label = map
                        .get("label")
                        .or_else(|| map.get("header"))
                        .or_else(|| map.get("key"))
                        .map(TuiIuiValue::display_compact)
                        .unwrap_or_else(|| key.clone());
                    col_keys.push(key);
                    col_labels.push(sanitize_tui_single_line(&label));
                }
                other => {
                    let s = sanitize_tui_single_line(&other.display_compact());
                    col_keys.push(s.clone());
                    col_labels.push(s);
                }
            }
        }
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    if let Some(raw_rows) = prop_value(props, "rows")
        .or_else(|| prop_value(props, "data"))
        .and_then(TuiIuiValue::as_array)
    {
        for row in raw_rows {
            match row {
                TuiIuiValue::Array(cells) => {
                    rows.push(
                        cells
                            .iter()
                            .map(|c| sanitize_tui_single_line(&c.display_compact()))
                            .collect(),
                    );
                }
                TuiIuiValue::Object(map) => {
                    if col_keys.is_empty() {
                        for k in map.keys() {
                            col_keys.push(k.clone());
                            col_labels.push(sanitize_tui_single_line(k));
                        }
                    }
                    let cells = col_keys
                        .iter()
                        .map(|k| {
                            map.get(k)
                                .map(|v| sanitize_tui_single_line(&v.display_compact()))
                                .unwrap_or_default()
                        })
                        .collect();
                    rows.push(cells);
                }
                other => {
                    rows.push(vec![sanitize_tui_single_line(&other.display_compact())]);
                }
            }
        }
    }

    let col_count = col_labels
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0));
    if col_count == 0 {
        out.push(Line::from(Span::styled(
            truncate_chars("(empty table)", max_width),
            Style::default().fg(Color::DarkGray),
        )));
        return;
    }

    let mut col_widths = vec![1usize; col_count];
    for (idx, lbl) in col_labels.iter().enumerate() {
        col_widths[idx] = col_widths[idx].max(lbl.chars().count());
    }
    for row in &rows {
        for (idx, cell) in row.iter().enumerate() {
            if idx < col_count {
                col_widths[idx] = col_widths[idx].max(cell.chars().count());
            }
        }
    }

    // Clamp column widths to fit `max_width` deterministically.
    let sep_total = 3 * col_count.saturating_sub(1);
    let budget = max_width.saturating_sub(sep_total).max(col_count);
    let sum: usize = col_widths.iter().sum();
    if sum > budget {
        let cap = (budget / col_count).max(1);
        for w in &mut col_widths {
            *w = (*w).min(cap);
        }
    }

    if !col_labels.is_empty() {
        let header = format_table_row(&col_labels, &col_widths);
        out.push(Line::from(Span::styled(
            truncate_chars(&header, max_width),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        let sep = col_widths
            .iter()
            .map(|w| "─".repeat(*w))
            .collect::<Vec<_>>()
            .join("─┼─");
        out.push(Line::from(Span::styled(
            truncate_chars(&sep, max_width),
            Style::default().fg(Color::DarkGray),
        )));
    }

    for row in &rows {
        let formatted = format_table_row(row, &col_widths);
        out.push(Line::from(Span::raw(truncate_chars(&formatted, max_width))));
    }
}

fn format_table_row(cells: &[String], widths: &[usize]) -> String {
    widths
        .iter()
        .enumerate()
        .map(|(idx, &w)| {
            let raw = cells.get(idx).map(String::as_str).unwrap_or("");
            let clipped = truncate_chars(raw, w);
            let pad = w.saturating_sub(clipped.chars().count());
            format!("{clipped}{}", " ".repeat(pad))
        })
        .collect::<Vec<_>>()
        .join(" │ ")
}

fn render_diff(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    max_width: usize,
) {
    let title = prop_string(props, "title")
        .or_else(|| prop_string(props, "path"))
        .map(|s| sanitize_tui_single_line(&s));
    let mode = prop_string(props, "mode").unwrap_or_else(|| "unified".to_owned());
    if let Some(t) = title
        && !t.is_empty()
    {
        out.push(Line::from(Span::styled(
            truncate_chars(&format!("diff ({mode}): {t}"), max_width),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
    }

    if let Some(patch) = prop_string(props, "diff")
        .or_else(|| prop_string(props, "patch"))
        .or_else(|| prop_string(props, "content"))
    {
        for raw in sanitize_tui_text(&patch).lines() {
            out.push(style_diff_line(raw, max_width));
        }
        return;
    }

    let before = prop_string(props, "before")
        .or_else(|| prop_string(props, "old"))
        .unwrap_or_default();
    let after = prop_string(props, "after")
        .or_else(|| prop_string(props, "new"))
        .unwrap_or_default();
    let before_clean = sanitize_tui_text(&before);
    let after_clean = sanitize_tui_text(&after);
    let before_lines: Vec<&str> = before_clean.lines().collect();
    let after_lines: Vec<&str> = after_clean.lines().collect();

    if mode.eq_ignore_ascii_case("split") && max_width >= 24 {
        let half = max_width.saturating_sub(3) / 2;
        let rows = before_lines.len().max(after_lines.len());
        for idx in 0..rows {
            let l = before_lines.get(idx).copied().unwrap_or("");
            let r = after_lines.get(idx).copied().unwrap_or("");
            let changed = l != r;
            let l_clip = truncate_chars(l, half);
            let l_pad = half.saturating_sub(l_clip.chars().count());
            let r_clip = truncate_chars(r, half);
            let l_style = if changed && !l.is_empty() {
                Style::default().fg(Color::Red)
            } else {
                Style::default().fg(Color::Gray)
            };
            let r_style = if changed && !r.is_empty() {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Gray)
            };
            out.push(Line::from(vec![
                Span::styled(format!("{l_clip}{}", " ".repeat(l_pad)), l_style),
                Span::styled(" │ ", Style::default().fg(Color::DarkGray)),
                Span::styled(r_clip, r_style),
            ]));
        }
    } else {
        for l in &before_lines {
            out.push(style_diff_line(&format!("- {l}"), max_width));
        }
        for r in &after_lines {
            out.push(style_diff_line(&format!("+ {r}"), max_width));
        }
    }
}

fn style_diff_line(raw: &str, max_width: usize) -> Line<'static> {
    let style = if raw.starts_with("@@") {
        Style::default().fg(Color::Cyan)
    } else if raw.starts_with('+') && !raw.starts_with("+++") {
        Style::default().fg(Color::Green)
    } else if raw.starts_with('-') && !raw.starts_with("---") {
        Style::default().fg(Color::Red)
    } else {
        Style::default().fg(Color::Gray)
    };
    Line::from(Span::styled(truncate_chars(raw, max_width), style))
}

fn render_code(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    children: &[TuiRenderedIuiNode],
    max_width: usize,
) {
    let lang = prop_string(props, "language")
        .or_else(|| prop_string(props, "lang"))
        .map(|s| sanitize_tui_single_line(&s))
        .unwrap_or_else(|| "text".to_owned());
    let show_lines = prop_bool(props, "showLineNumbers").unwrap_or(false);
    let source = prop_string(props, "code")
        .or_else(|| prop_string(props, "value"))
        .or_else(|| prop_string(props, "content"))
        .or_else(|| collect_text_content(children))
        .unwrap_or_default();
    let clean = sanitize_tui_text(&source);
    let inner_w = max_width.saturating_sub(4).max(1);
    let mut inner = Vec::new();
    for (idx, line) in clean.lines().enumerate() {
        if show_lines {
            let num = format!("{:>3}│ ", idx + 1);
            let body_w = inner_w.saturating_sub(num.chars().count()).max(1);
            inner.push(Line::from(vec![
                Span::styled(num, Style::default().fg(Color::DarkGray)),
                Span::styled(
                    truncate_chars(line, body_w),
                    Style::default().fg(Color::Green),
                ),
            ]));
        } else {
            inner.push(Line::from(Span::styled(
                truncate_chars(line, inner_w),
                Style::default().fg(Color::Green),
            )));
        }
    }
    wrap_in_box(out, Some(&lang), inner, max_width, Color::DarkGray);
}

fn render_tree(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    children: &[TuiRenderedIuiNode],
    max_width: usize,
) {
    if let Some(items) = prop_value(props, "nodes")
        .or_else(|| prop_value(props, "items"))
        .or_else(|| prop_value(props, "data"))
        .and_then(TuiIuiValue::as_array)
    {
        render_tree_values(out, items, "", max_width, 0);
        return;
    }
    if let Some(text) = collect_text_content(children) {
        for raw in sanitize_tui_text(&text).lines() {
            out.push(Line::from(Span::raw(truncate_chars(raw, max_width))));
        }
    }
}

fn render_tree_values(
    out: &mut Vec<Line<'static>>,
    items: &[TuiIuiValue],
    prefix: &str,
    max_width: usize,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    let last_idx = items.len().saturating_sub(1);
    for (idx, item) in items.iter().enumerate() {
        let is_last = idx == last_idx;
        let branch = if is_last { "└─ " } else { "├─ " };
        match item {
            TuiIuiValue::Object(map) => {
                let label = map
                    .get("label")
                    .or_else(|| map.get("name"))
                    .or_else(|| map.get("title"))
                    .map(TuiIuiValue::display_compact)
                    .unwrap_or_else(|| "node".to_owned());
                let line = format!("{prefix}{branch}{}", sanitize_tui_single_line(&label));
                out.push(Line::from(Span::raw(truncate_chars(&line, max_width))));
                if let Some(kids) = map.get("children").and_then(TuiIuiValue::as_array) {
                    let next_prefix = format!("{prefix}{}", if is_last { "   " } else { "│  " });
                    render_tree_values(out, kids, &next_prefix, max_width, depth + 1);
                }
            }
            other => {
                let line = format!(
                    "{prefix}{branch}{}",
                    sanitize_tui_single_line(&other.display_compact())
                );
                out.push(Line::from(Span::raw(truncate_chars(&line, max_width))));
            }
        }
    }
}

fn render_chart(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    max_width: usize,
) {
    let chart_type = prop_string(props, "type").unwrap_or_else(|| "bar".to_owned());
    let title = prop_string(props, "title").map(|s| sanitize_tui_single_line(&s));
    if let Some(t) = title
        && !t.is_empty()
    {
        out.push(Line::from(Span::styled(
            truncate_chars(&format!("{t} ({chart_type})"), max_width),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
    }

    let points = extract_chart_points(props);
    if points.is_empty() {
        out.push(Line::from(Span::styled(
            truncate_chars("(no chart data)", max_width),
            Style::default().fg(Color::DarkGray),
        )));
        return;
    }

    let min_val = points.iter().map(|(_, v)| *v).fold(f64::INFINITY, f64::min);
    let max_val = points
        .iter()
        .map(|(_, v)| *v)
        .fold(f64::NEG_INFINITY, f64::max);

    if matches!(chart_type.as_str(), "line" | "sparkline" | "area") {
        const SPARK: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        let span = (max_val - min_val).abs();
        let spark: String = points
            .iter()
            .map(|(_, v)| {
                let norm = if span < f64::EPSILON {
                    0.5
                } else {
                    ((*v - min_val) / span).clamp(0.0, 1.0)
                };
                let idx = ((norm * 7.0).round() as usize).min(7);
                SPARK[idx]
            })
            .collect();
        let summary = format!(
            "{spark}  min:{} max:{}",
            format_number(min_val),
            format_number(max_val)
        );
        out.push(Line::from(Span::styled(
            truncate_chars(&summary, max_width),
            Style::default().fg(Color::Cyan),
        )));
    } else {
        // Horizontal ASCII/Unicode bar chart (`bar`, `pie`, etc.)
        let label_w = points
            .iter()
            .map(|(lbl, _)| lbl.chars().count())
            .max()
            .unwrap_or(4)
            .min(max_width / 3)
            .max(1);
        let bar_budget = max_width.saturating_sub(label_w + 10).clamp(4, 28);
        let scale = max_val.abs().max(min_val.abs()).max(1e-9);
        for (lbl, val) in &points {
            let clipped_lbl = truncate_chars(lbl, label_w);
            let pad = label_w.saturating_sub(clipped_lbl.chars().count());
            let fill = ((val.abs() / scale).clamp(0.0, 1.0) * bar_budget as f64).round() as usize;
            let bar = "█".repeat(fill.max(usize::from(*val > 0.0)));
            let line = format!(
                "{clipped_lbl}{} │ {bar} {}",
                " ".repeat(pad),
                format_number(*val)
            );
            out.push(Line::from(Span::styled(
                truncate_chars(&line, max_width),
                Style::default().fg(Color::Cyan),
            )));
        }
    }
}

fn extract_chart_points(props: &BTreeMap<String, TuiRenderedPropValue>) -> Vec<(String, f64)> {
    let mut points = Vec::new();
    let source = prop_value(props, "data")
        .or_else(|| prop_value(props, "series"))
        .or_else(|| prop_value(props, "values"));
    if let Some(arr) = source.and_then(TuiIuiValue::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            match item {
                TuiIuiValue::Number(n) if n.is_finite() => {
                    points.push((format!("#{}", idx + 1), *n));
                }
                TuiIuiValue::Object(map) => {
                    let lbl = map
                        .get("label")
                        .or_else(|| map.get("name"))
                        .or_else(|| map.get("x"))
                        .map(|v| sanitize_tui_single_line(&v.display_compact()))
                        .unwrap_or_else(|| format!("#{}", idx + 1));
                    let val = map
                        .get("value")
                        .or_else(|| map.get("y"))
                        .or_else(|| map.get("count"))
                        .and_then(TuiIuiValue::as_f64);
                    if let Some(v) = val {
                        points.push((lbl, v));
                    }
                }
                _ => {}
            }
        }
    }
    points
}

fn render_timeline(
    out: &mut Vec<Line<'static>>,
    props: &BTreeMap<String, TuiRenderedPropValue>,
    max_width: usize,
) {
    let items = prop_value(props, "items")
        .or_else(|| prop_value(props, "events"))
        .and_then(TuiIuiValue::as_array);
    let Some(items) = items else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let is_last = idx + 1 == items.len();
        let (title, meta, status) = match item {
            TuiIuiValue::Object(map) => {
                let t = map
                    .get("title")
                    .or_else(|| map.get("label"))
                    .map(|v| sanitize_tui_single_line(&v.display_compact()))
                    .unwrap_or_else(|| format!("Step {}", idx + 1));
                let m = map
                    .get("time")
                    .or_else(|| map.get("timestamp"))
                    .or_else(|| map.get("detail"))
                    .map(|v| sanitize_tui_single_line(&v.display_compact()));
                let s = map
                    .get("status")
                    .and_then(TuiIuiValue::as_str)
                    .unwrap_or("done")
                    .to_owned();
                (t, m, s)
            }
            other => (
                sanitize_tui_single_line(&other.display_compact()),
                None,
                "done".to_owned(),
            ),
        };
        let (dot, color) = match status.as_str() {
            "error" | "failed" => ("✖", Color::Red),
            "pending" | "queued" => ("○", Color::DarkGray),
            "active" | "running" => ("◉", Color::Yellow),
            _ => ("●", Color::Green),
        };
        let suffix = meta.map(|m| format!(" · {m}")).unwrap_or_default();
        out.push(Line::from(vec![
            Span::styled(format!("{dot} "), Style::default().fg(color)),
            Span::raw(truncate_chars(
                &format!("{title}{suffix}"),
                max_width.saturating_sub(2).max(1),
            )),
        ]));
        if !is_last {
            out.push(Line::from(Span::styled(
                "│",
                Style::default().fg(Color::DarkGray),
            )));
        }
    }
}

fn render_html_sandbox_notice(
    out: &mut Vec<Line<'static>>,
    title: Option<&str>,
    fallback_markdown: &str,
    max_width: usize,
) {
    let inner_w = max_width.saturating_sub(4).max(1);
    let mut inner = Vec::new();
    if let Some(t) = title
        .map(sanitize_tui_single_line)
        .filter(|s| !s.is_empty())
    {
        inner.push(Line::from(Span::styled(
            truncate_chars(&t, inner_w),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )));
    }
    inner.push(Line::from(Span::styled(
        truncate_chars(
            "HTML sandbox does not execute in terminal (safe fallback).",
            inner_w,
        ),
        Style::default().fg(Color::Yellow),
    )));
    inner.push(Line::from(Span::styled(
        truncate_chars("Open in Web or Desktop to run interactively.", inner_w),
        Style::default().fg(Color::DarkGray),
    )));
    if !fallback_markdown.trim().is_empty() {
        for raw in sanitize_tui_text(fallback_markdown).lines().take(3) {
            if !raw.trim().is_empty() {
                inner.push(Line::from(Span::styled(
                    truncate_chars(raw, inner_w),
                    Style::default().fg(Color::Gray),
                )));
            }
        }
    }
    wrap_in_box(
        out,
        Some("HTML Sandbox · Terminal Safe"),
        inner,
        max_width,
        Color::Yellow,
    );
}

fn render_fallback_markdown_lines(markdown: &str, max_width: usize) -> Vec<Line<'static>> {
    sanitize_tui_text(markdown)
        .lines()
        .map(|raw| Line::from(Span::raw(truncate_chars(raw, max_width))))
        .collect()
}

fn wrap_in_box(
    out: &mut Vec<Line<'static>>,
    title: Option<&str>,
    inner: Vec<Line<'static>>,
    max_width: usize,
    border_color: Color,
) {
    if max_width == 0 {
        return;
    }
    let border_style = Style::default().fg(border_color);
    if max_width < 6 {
        if let Some(t) = title {
            out.push(Line::from(Span::styled(
                truncate_chars(t, max_width),
                border_style.add_modifier(Modifier::BOLD),
            )));
        }
        for line in inner {
            out.push(truncate_line(line, max_width));
        }
        return;
    }

    let box_w = max_width.min(100);
    let inner_w = box_w.saturating_sub(4);

    // Top border: ┌─ Title ───┐
    let top = match title.filter(|s| !s.is_empty()) {
        Some(t) => {
            let clipped = truncate_chars(t, box_w.saturating_sub(6).max(1));
            let prefix = format!("┌─ {clipped} ");
            let fill = box_w.saturating_sub(prefix.chars().count() + 1);
            format!("{prefix}{}┐", "─".repeat(fill))
        }
        None => format!("┌{}┐", "─".repeat(box_w.saturating_sub(2))),
    };
    out.push(Line::from(Span::styled(top, border_style)));

    if inner.is_empty() {
        out.push(Line::from(vec![
            Span::styled("│ ", border_style),
            Span::raw(" ".repeat(inner_w)),
            Span::styled(" │", border_style),
        ]));
    } else {
        for line in inner {
            let clipped = truncate_line(line, inner_w);
            let pad = inner_w.saturating_sub(line_char_len(&clipped));
            let mut spans = Vec::with_capacity(clipped.spans.len() + 3);
            spans.push(Span::styled("│ ", border_style));
            spans.extend(clipped.spans);
            if pad > 0 {
                spans.push(Span::raw(" ".repeat(pad)));
            }
            spans.push(Span::styled(" │", border_style));
            out.push(Line::from(spans));
        }
    }

    let bottom = format!("└{}┘", "─".repeat(box_w.saturating_sub(2)));
    out.push(Line::from(Span::styled(bottom, border_style)));
}

fn line_char_len(line: &Line<'_>) -> usize {
    line.spans.iter().map(|s| s.content.chars().count()).sum()
}

fn truncate_line(line: Line<'static>, max_chars: usize) -> Line<'static> {
    if max_chars == 0 {
        return Line::default();
    }
    let total = line_char_len(&line);
    if total <= max_chars {
        return line;
    }
    let mut remaining = max_chars;
    let mut spans = Vec::with_capacity(line.spans.len());
    for span in line.spans {
        if remaining == 0 {
            break;
        }
        let len = span.content.chars().count();
        if len <= remaining {
            remaining -= len;
            spans.push(span);
        } else {
            let clipped = truncate_chars(&span.content, remaining);
            spans.push(Span::styled(clipped, span.style));
            break;
        }
    }
    Line::from(spans)
}

fn extract_options_and_index(
    props: &BTreeMap<String, TuiRenderedPropValue>,
) -> (Vec<String>, usize) {
    let mut options = Vec::new();
    let source = prop_value(props, "options")
        .or_else(|| prop_value(props, "tabs"))
        .or_else(|| prop_value(props, "items"));
    if let Some(arr) = source.and_then(TuiIuiValue::as_array) {
        for item in arr {
            match item {
                TuiIuiValue::String(s) => options.push(s.clone()),
                TuiIuiValue::Object(map) => {
                    let lbl = map
                        .get("label")
                        .or_else(|| map.get("title"))
                        .or_else(|| map.get("value"))
                        .map(TuiIuiValue::display_compact)
                        .unwrap_or_default();
                    if !lbl.is_empty() {
                        options.push(lbl);
                    }
                }
                other => options.push(other.display_compact()),
            }
        }
    }

    let selected = if let Some(val_str) = prop_string(props, "value")
        .or_else(|| prop_string(props, "active"))
        .or_else(|| prop_string(props, "activeTab"))
    {
        options.iter().position(|o| o == &val_str).unwrap_or(0)
    } else if let Some(idx_f) = prop_f64(props, "value")
        .or_else(|| prop_f64(props, "activeIndex"))
        .or_else(|| prop_f64(props, "selectedIndex"))
    {
        (idx_f.max(0.0).round() as usize).min(options.len().saturating_sub(1))
    } else {
        0
    };

    (options, selected)
}

fn collect_text_content(children: &[TuiRenderedIuiNode]) -> Option<String> {
    let mut parts = Vec::new();
    for child in children {
        if let TuiRenderedIuiNode::Text { text, .. } = child {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_owned());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn prop_value<'a>(
    props: &'a BTreeMap<String, TuiRenderedPropValue>,
    key: &str,
) -> Option<&'a TuiIuiValue> {
    match props.get(key) {
        Some(TuiRenderedPropValue::Value(v)) => Some(v),
        _ => None,
    }
}

fn prop_string(props: &BTreeMap<String, TuiRenderedPropValue>, key: &str) -> Option<String> {
    prop_value(props, key).and_then(|v| match v {
        TuiIuiValue::String(s) => Some(s.clone()),
        TuiIuiValue::Number(n) => Some(format_number(*n)),
        TuiIuiValue::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

fn prop_state_key(props: &BTreeMap<String, TuiRenderedPropValue>) -> Option<String> {
    prop_string(props, "stateKey")
        .or_else(|| prop_string(props, "bind"))
        .or_else(|| prop_string(props, "state"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn prop_compact(props: &BTreeMap<String, TuiRenderedPropValue>, key: &str) -> Option<String> {
    prop_value(props, key).map(TuiIuiValue::display_compact)
}

fn prop_bool(props: &BTreeMap<String, TuiRenderedPropValue>, key: &str) -> Option<bool> {
    prop_value(props, key).and_then(TuiIuiValue::as_bool)
}

fn prop_f64(props: &BTreeMap<String, TuiRenderedPropValue>, key: &str) -> Option<f64> {
    prop_value(props, key).and_then(TuiIuiValue::as_f64)
}

fn prop_action(props: &BTreeMap<String, TuiRenderedPropValue>, key: &str) -> Option<String> {
    match props.get(key) {
        Some(TuiRenderedPropValue::Action(a)) if !a.trim().is_empty() => Some(a.clone()),
        _ => None,
    }
}

fn focus_or_style(focused: bool, base: Style) -> Style {
    if focused {
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        base
    }
}

fn variant_border_color(variant: &str) -> Color {
    match variant.to_ascii_lowercase().as_str() {
        "success" | "ok" => Color::Green,
        "warning" | "warn" => Color::Yellow,
        "error" | "danger" | "destructive" => Color::Red,
        "info" | "callout" | "primary" => Color::Cyan,
        _ => Color::Gray,
    }
}

fn text_variant_style(variant: &str) -> Style {
    match variant.to_ascii_lowercase().as_str() {
        "heading" | "h1" | "h2" | "h3" | "title" => Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
        "subtitle" | "muted" | "caption" => Style::default().fg(Color::DarkGray),
        "code" | "mono" => Style::default().fg(Color::Yellow),
        "success" => Style::default().fg(Color::Green),
        "warning" => Style::default().fg(Color::Yellow),
        "error" | "danger" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        "info" | "callout" => Style::default().fg(Color::Cyan),
        _ => Style::default().fg(Color::White),
    }
}

fn badge_variant_style(variant: &str) -> Style {
    match variant.to_ascii_lowercase().as_str() {
        "success" | "ok" | "green" => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        "warning" | "warn" | "yellow" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "error" | "danger" | "red" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        "info" | "primary" | "cyan" => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        _ => Style::default().fg(Color::Gray),
    }
}

fn format_number(n: f64) -> String {
    if !n.is_finite() {
        return "0".to_owned();
    }
    if (n - n.round()).abs() < 1e-9 && n.abs() < 1e15 {
        format!("{}", n.round() as i64)
    } else {
        format!("{n:.2}")
    }
}
