//! Thin, XSS-safe, CSP-compliant (`style-src 'self'`) Web HTML renderer for
//! Layer-5 Intelligent UI (`:::ui`) blocks (`ADR 0026`, `ADR 0025`).
//!
//! Security & Correctness Invariants:
//! - Reads pre-evaluated `IuiBlockView` / `IuiView` directly from `epsilon_ui_model::UiModel`
//!   (never duplicates reactive state, expression evaluation, or host validation).
//! - ALL untrusted text and attribute values are strictly HTML-escaped via
//!   [`escape_html`] / [`escape_html_attr`].
//! - ZERO inline `style="..."` attributes (strict CSP `style-src 'self'`).
//! - ALL links and external image URLs pass through [`is_safe_href`] (or
//!   [`build_safe_image_data_uri`] for allowlisted raster data URIs).
//! - Tier-3 `<HtmlSandbox>` is default-closed with an explicit opt-in button
//!   (`DEFAULT_HTML_SANDBOX_OPT_IN_LABEL`), strictly gated on `block.html_sandbox_opted_in`,
//!   and per ADR 0026 §3 NEVER emits `<iframe srcdoc=...>` or `allow-same-origin` (renders
//!   a safe static viewer card with escaped HTML source disclosure + fallback summary until
//!   isolated `preview.localhost` hosting is attached).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use epsilon_proto::artifact::parse_epsilon_uri;
use epsilon_ui_model::{IuiBlockView, IuiView, validate_artifact_rel_path};
use serde::Deserialize;

use crate::icons;
use crate::markdown::{
    build_safe_image_data_uri, escape_html, escape_html_attr, highlight_code, is_safe_href,
    render_markdown,
};

/// Default 1-click opt-in label for Tier-3 `:::ui html` interactive execution
/// (mirrors `epsilon_iui::DEFAULT_HTML_SANDBOX_OPT_IN_LABEL`).
pub const DEFAULT_HTML_SANDBOX_OPT_IN_LABEL: &str = "Run Interactive Sandbox";

/// Maximum render recursion depth to guard against pathological payloads.
const MAX_RENDER_DEPTH: usize = 24;

/// Maximum chart data points rendered in one inline SVG chart.
const MAX_CHART_POINTS: usize = 64;

/// Maximum table rows / columns rendered in one IUI table.
const MAX_TABLE_ROWS: usize = 200;
const MAX_TABLE_COLS: usize = 32;

/// Minimal geometric document icon matching `icons.rs` stroke language.
const FILE_ICON: &str = r#"<svg class="eps-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 2.2h5.2L12.5 5.5v8.3a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V3.2a1 1 0 0 1 1-1Z"/><polyline points="9 2.2 9 5.6 12.5 5.6"/></svg>"#;

// -----------------------------------------------------------------------------
// Lossless Serde Mirror DTOs for `epsilon_iui::RenderedIuiTree`
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RenderedTreeDto {
    #[serde(default)]
    blocks: Vec<RenderedBlockDto>,
    #[serde(default)]
    diagnostics: Vec<IuiDiagnosticDto>,
}

#[derive(Debug, Deserialize)]
enum RenderedBlockDto {
    Markdown(String),
    Ui(RenderedUiBlockDto),
    HtmlSandbox(HtmlSandboxDto),
    DegradedMarkdown { markdown: String, reason: String },
}

#[derive(Debug, Deserialize)]
struct RenderedUiBlockDto {
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    nodes: Vec<RenderedNodeDto>,
    #[serde(default)]
    closed: bool,
    #[serde(default)]
    degraded: bool,
}

#[derive(Debug, Deserialize)]
struct HtmlSandboxDto {
    #[allow(dead_code)]
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    html: String,
    #[serde(default)]
    #[allow(dead_code)]
    sandbox_attr: String,
    #[serde(default)]
    interactive_opt_in_label: String,
    #[serde(default)]
    interactive_enabled: bool,
}

#[derive(Debug, Deserialize)]
enum RenderedNodeDto {
    Element {
        id: String,
        kind: PrimitiveKindDto,
        #[serde(default)]
        #[allow(dead_code)]
        key: Option<String>,
        #[serde(default)]
        props: BTreeMap<String, RenderedPropDto>,
        #[serde(default)]
        children: Vec<RenderedNodeDto>,
        #[serde(default)]
        #[allow(dead_code)]
        auto_closed: bool,
    },
    Text {
        #[allow(dead_code)]
        id: String,
        text: String,
    },
    EscapedMarkdown {
        #[allow(dead_code)]
        id: String,
        markdown: String,
        #[serde(default)]
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
enum PrimitiveKindDto {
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

#[derive(Debug, Deserialize)]
enum RenderedPropDto {
    Value(IuiValueDto),
    Action(String),
}

#[derive(Debug, Clone, Deserialize)]
enum IuiValueDto {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<IuiValueDto>),
    Object(BTreeMap<String, IuiValueDto>),
}

#[derive(Debug, Deserialize)]
struct IuiDiagnosticDto {
    code: String,
    message: String,
    severity: DiagnosticSeverityDto,
    #[serde(default)]
    line: usize,
    #[serde(default)]
    col: usize,
}

#[derive(Debug, Clone, Copy, Deserialize)]
enum DiagnosticSeverityDto {
    Info,
    Warning,
    Error,
}

// -----------------------------------------------------------------------------
// Public Rendering Entry Points
// -----------------------------------------------------------------------------

/// Render one [`IuiBlockView`] into a standalone HTML string.
#[must_use]
pub fn render_iui_block_html(block: &IuiBlockView) -> String {
    let mut out = String::with_capacity(1024);
    render_iui_block(block, &mut out);
    out
}

/// Render all blocks in an [`IuiView`] as a deterministic JSON map `{ block_id: html }`
/// for surgical zero-flicker DOM patching (`REGION_IUI`).
#[must_use]
pub fn render_iui_blocks_json(view: &IuiView) -> String {
    let mut map: BTreeMap<&str, String> = BTreeMap::new();
    for block in &view.blocks {
        map.insert(block.block_id.as_str(), render_iui_block_html(block));
    }
    serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_owned())
}

/// Render a calm placeholder when a `:::ui` segment appears in a transcript rendered without
/// a hydrated [`IuiBlockView`] (never dumps raw `:::ui` fence syntax).
pub fn render_iui_placeholder(
    internal_id: &str,
    title: Option<&str>,
    is_html_sandbox: bool,
    out: &mut String,
) {
    let heading = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if is_html_sandbox {
            "Interactive HTML Sandbox"
        } else {
            "Interactive UI"
        });
    let _ = write!(
        out,
        r#"<div class="eps-iui-block is-placeholder" data-iui-internal-id="{}"><div class="eps-iui-block-head"><span class="eps-iui-block-title">{}</span><span class="eps-chip eps-chip-subtle">Loading…</span></div></div>"#,
        escape_html_attr(internal_id),
        escape_html(heading)
    );
}

/// Render one [`IuiBlockView`] into `out`.
pub fn render_iui_block(block: &IuiBlockView, out: &mut String) {
    let bid_attr = escape_html_attr(&block.block_id);
    let streaming_cls = if block.streaming { " is-streaming" } else { "" };
    let _ = write!(
        out,
        r#"<div class="eps-iui-block{streaming_cls}" data-iui-block-root="{bid_attr}" data-iui-tier="{}">"#,
        block.tier
    );

    let parsed_tree: Option<RenderedTreeDto> = serde_json::to_value(&block.rendered)
        .ok()
        .and_then(|v| serde_json::from_value(v).ok());
    let top_diags: Vec<IuiDiagnosticDto> = serde_json::to_value(&block.diagnostics)
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();

    let mut degraded_or_empty = false;

    if let Some(tree) = parsed_tree {
        if tree.blocks.is_empty() {
            degraded_or_empty = true;
        }
        for rblock in &tree.blocks {
            match rblock {
                RenderedBlockDto::Markdown(md) => {
                    if !md.trim().is_empty() {
                        out.push_str(r#"<div class="eps-iui-md">"#);
                        out.push_str(&render_markdown(md));
                        out.push_str("</div>");
                    }
                }
                RenderedBlockDto::DegradedMarkdown { markdown, reason } => {
                    degraded_or_empty = true;
                    let _ = write!(
                        out,
                        r#"<div class="eps-iui-degraded"><div class="eps-iui-degraded-head"><span class="eps-chip eps-chip-warn">Degraded UI</span><span>{}</span></div><div class="eps-iui-md">{}</div></div>"#,
                        escape_html(reason),
                        render_markdown(markdown)
                    );
                }
                RenderedBlockDto::Ui(ui) => {
                    if ui.degraded {
                        degraded_or_empty = true;
                    }
                    let ctx = RenderCtx {
                        block_id: &block.block_id,
                        html_sandbox_opted_in: block.html_sandbox_opted_in,
                        fallback_markdown: &block.fallback_markdown,
                    };
                    render_ui_block(ctx, block.streaming, ui, out);
                }
                RenderedBlockDto::HtmlSandbox(sb) => {
                    render_html_sandbox_block(
                        &block.block_id,
                        sb.title.as_deref(),
                        &sb.html,
                        &block.fallback_markdown,
                        &sb.interactive_opt_in_label,
                        block.html_sandbox_opted_in && sb.interactive_enabled,
                        out,
                    );
                }
            }
        }
        let all_diags = if !top_diags.is_empty() {
            &top_diags
        } else {
            &tree.diagnostics
        };
        if !all_diags.is_empty() || degraded_or_empty {
            render_diagnostics_disclosure(
                all_diags,
                &block.fallback_markdown,
                degraded_or_empty,
                out,
            );
        }
    } else {
        degraded_or_empty = true;
        render_diagnostics_disclosure(&top_diags, &block.fallback_markdown, degraded_or_empty, out);
    }

    out.push_str("</div>");
}

#[derive(Clone, Copy)]
struct RenderCtx<'a> {
    block_id: &'a str,
    html_sandbox_opted_in: bool,
    fallback_markdown: &'a str,
}

fn render_ui_block(ctx: RenderCtx<'_>, streaming: bool, ui: &RenderedUiBlockDto, out: &mut String) {
    let has_head = ui
        .title
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || streaming
        || !ui.closed;
    if has_head {
        out.push_str(r#"<div class="eps-iui-block-head">"#);
        let title = ui
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&ui.id);
        let _ = write!(
            out,
            r#"<span class="eps-iui-block-title">{}</span>"#,
            escape_html(title)
        );
        if streaming || !ui.closed {
            out.push_str(
                r#"<span class="eps-chip eps-chip-accent"><span class="eps-dot dot-pulse" aria-hidden="true"></span>Streaming</span>"#,
            );
        }
        out.push_str("</div>");
    }
    out.push_str(r#"<div class="eps-iui-body">"#);
    for node in &ui.nodes {
        render_node(ctx, node, 0, out);
    }
    out.push_str("</div>");
}

fn render_diagnostics_disclosure(
    diagnostics: &[IuiDiagnosticDto],
    fallback_markdown: &str,
    show_fallback: bool,
    out: &mut String,
) {
    if diagnostics.is_empty() && (!show_fallback || fallback_markdown.trim().is_empty()) {
        return;
    }
    let summary = if diagnostics.is_empty() {
        "Fallback summary".to_owned()
    } else {
        let count = diagnostics.len();
        let word = if count == 1 {
            "diagnostic"
        } else {
            "diagnostics"
        };
        format!("UI {word} ({count})")
    };
    let _ = write!(
        out,
        r#"<details class="eps-iui-diag-disclosure"><summary class="eps-iui-diag-summary"><span>{}</span></summary><div class="eps-iui-diag-body">"#,
        escape_html(&summary)
    );
    if !diagnostics.is_empty() {
        out.push_str(r#"<ul class="eps-iui-diag-list">"#);
        for d in diagnostics {
            let sev_cls = match d.severity {
                DiagnosticSeverityDto::Error => "eps-chip-err",
                DiagnosticSeverityDto::Warning => "eps-chip-warn",
                DiagnosticSeverityDto::Info => "eps-chip-subtle",
            };
            let sev_lbl = match d.severity {
                DiagnosticSeverityDto::Error => "error",
                DiagnosticSeverityDto::Warning => "warn",
                DiagnosticSeverityDto::Info => "info",
            };
            let _ = write!(
                out,
                r#"<li class="eps-iui-diag-item"><span class="eps-chip {sev_cls}">{sev_lbl}</span><code class="eps-inline-code">{}</code><span>{}</span>"#,
                escape_html(&d.code),
                escape_html(&d.message)
            );
            if d.line > 0 {
                let _ = write!(
                    out,
                    r#"<span class="eps-muted eps-tabular">L{}:C{}</span>"#,
                    d.line, d.col
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    if show_fallback && !fallback_markdown.trim().is_empty() {
        out.push_str(r#"<div class="eps-iui-fallback-md">"#);
        out.push_str(&render_markdown(fallback_markdown));
        out.push_str("</div>");
    }
    out.push_str("</div></details>");
}

// -----------------------------------------------------------------------------
// Tier-3 HtmlSandbox (Strict Default-Closed Opt-In, Zero srcdoc / allow-same-origin)
// -----------------------------------------------------------------------------

fn render_html_sandbox_block(
    block_id: &str,
    title: Option<&str>,
    html_src: &str,
    fallback_markdown: &str,
    opt_in_label: &str,
    opted_in: bool,
    out: &mut String,
) {
    let bid_attr = escape_html_attr(block_id);
    let heading = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Interactive HTML Sandbox");
    let btn_label = if opt_in_label.trim().is_empty() {
        DEFAULT_HTML_SANDBOX_OPT_IN_LABEL
    } else {
        opt_in_label.trim()
    };

    out.push_str(r#"<div class="eps-iui-sandbox">"#);
    let badge_lbl = if opted_in {
        "Static Sandbox View"
    } else {
        "Isolated Sandbox"
    };
    let _ = write!(
        out,
        r#"<div class="eps-iui-sandbox-head"><span class="eps-iui-block-title">{}</span><span class="eps-chip eps-chip-warn">{badge_lbl}</span>"#,
        escape_html(heading)
    );
    if opted_in {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-btn eps-btn-xs eps-btn-ghost" data-action="iui-sandbox-opt-in" data-iui-block="{bid_attr}" data-opted-in="false">Disable preview</button>"#
        );
    }
    out.push_str("</div>");

    if opted_in {
        // ADR 0026 §3 SECURITY INVARIANT: NEVER emit `srcdoc` or `allow-same-origin`, and
        // never execute inline `<script>` under the parent CSP (`script-src 'self'`).
        // Render a safe static opted-in viewer card with status note, safe fallback summary,
        // and escaped HTML source disclosure.
        out.push_str(r#"<div class="eps-iui-sandbox-viewer">"#);
        out.push_str(
            r#"<p class="eps-iui-sandbox-note">Sandboxed preview.localhost isolation required for live script execution; showing safe static view</p>"#,
        );
        if !fallback_markdown.trim().is_empty() {
            out.push_str(r#"<div class="eps-iui-md">"#);
            out.push_str(&render_markdown(fallback_markdown));
            out.push_str("</div>");
        }
        let _ = write!(
            out,
            r#"<details class="eps-iui-sandbox-source" open><summary>HTML source (escaped)</summary><pre class="eps-iui-code"><code>{}</code></pre></details>"#,
            escape_html(html_src)
        );
        out.push_str("</div>");
    } else {
        let _ = write!(
            out,
            r#"<div class="eps-iui-sandbox-gate"><p class="eps-iui-sandbox-note">HTML sandbox execution is paused by default for safety. Sandboxed preview.localhost isolation is required for live script execution.</p><button type="button" class="eps-btn eps-btn-primary eps-btn-sm" data-action="iui-sandbox-opt-in" data-iui-block="{bid_attr}" data-opted-in="true">{}</button></div>"#,
            escape_html(btn_label)
        );
    }

    out.push_str("</div>");
}

// -----------------------------------------------------------------------------
// Recursive Node & Primitive Renderer (All 27 PrimitiveKind Variants)
// -----------------------------------------------------------------------------

fn render_node(ctx: RenderCtx<'_>, node: &RenderedNodeDto, depth: usize, out: &mut String) {
    if depth > MAX_RENDER_DEPTH {
        out.push_str(r#"<span class="eps-muted">[depth limit]</span>"#);
        return;
    }
    match node {
        RenderedNodeDto::Text { text, .. } => {
            if !text.is_empty() {
                out.push_str(&escape_html(text));
            }
        }
        RenderedNodeDto::EscapedMarkdown {
            markdown, reason, ..
        } => {
            let _ = write!(
                out,
                r#"<div class="eps-iui-escaped" title="{}">{}</div>"#,
                escape_html_attr(reason),
                render_markdown(markdown)
            );
        }
        RenderedNodeDto::Element {
            id,
            kind,
            props,
            children,
            ..
        } => {
            render_element(ctx, id, *kind, props, children, depth, out);
        }
    }
}

fn render_children(
    ctx: RenderCtx<'_>,
    children: &[RenderedNodeDto],
    depth: usize,
    out: &mut String,
) {
    for child in children {
        render_node(ctx, child, depth + 1, out);
    }
}

fn render_element(
    ctx: RenderCtx<'_>,
    node_id: &str,
    kind: PrimitiveKindDto,
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    depth: usize,
    out: &mut String,
) {
    match kind {
        PrimitiveKindDto::Box => {
            let pad = padding_class(prop_str(props, "padding").as_deref());
            let variant = variant_class(prop_str(props, "variant").as_deref());
            let _ = write!(out, r#"<div class="eps-iui-box {pad} {variant}">"#);
            render_children(ctx, children, depth, out);
            out.push_str("</div>");
        }
        PrimitiveKindDto::Stack => {
            let dir = match prop_str(props, "direction").as_deref() {
                Some("horizontal" | "row") => "is-horizontal",
                _ => "is-vertical",
            };
            let gap = gap_class(prop_str(props, "gap").as_deref());
            let _ = write!(out, r#"<div class="eps-iui-stack {dir} {gap}">"#);
            render_children(ctx, children, depth, out);
            out.push_str("</div>");
        }
        PrimitiveKindDto::Row => {
            let gap = gap_class(prop_str(props, "gap").as_deref());
            let align = align_class(prop_str(props, "align").as_deref());
            let wrap = if prop_bool(props, "wrap").unwrap_or(false) {
                " is-wrap"
            } else {
                ""
            };
            let _ = write!(out, r#"<div class="eps-iui-row {gap} {align}{wrap}">"#);
            render_children(ctx, children, depth, out);
            out.push_str("</div>");
        }
        PrimitiveKindDto::Grid => {
            let cols = prop_f64(props, "columns")
                .map(|n| (n.round() as i64).clamp(1, 6) as usize)
                .unwrap_or(2);
            let gap = gap_class(prop_str(props, "gap").as_deref());
            let _ = write!(
                out,
                r#"<div class="eps-iui-grid eps-iui-grid-cols-{cols} {gap}">"#
            );
            render_children(ctx, children, depth, out);
            out.push_str("</div>");
        }
        PrimitiveKindDto::Card => {
            let pad = padding_class(prop_str(props, "padding").as_deref());
            let variant = variant_class(prop_str(props, "variant").as_deref());
            let _ = write!(out, r#"<section class="eps-iui-card {pad} {variant}">"#);
            let title = prop_str(props, "title");
            let subtitle = prop_str(props, "subtitle").or_else(|| prop_str(props, "description"));
            if title.is_some() || subtitle.is_some() {
                out.push_str(r#"<header class="eps-iui-card-head">"#);
                if let Some(t) = title {
                    let _ = write!(
                        out,
                        r#"<h4 class="eps-iui-card-title">{}</h4>"#,
                        escape_html(&t)
                    );
                }
                if let Some(sub) = subtitle {
                    let _ = write!(
                        out,
                        r#"<p class="eps-iui-card-sub">{}</p>"#,
                        escape_html(&sub)
                    );
                }
                out.push_str("</header>");
            }
            out.push_str(r#"<div class="eps-iui-card-body">"#);
            render_children(ctx, children, depth, out);
            out.push_str("</div></section>");
        }
        PrimitiveKindDto::Divider => {
            let orient = match prop_str(props, "orientation").as_deref() {
                Some("vertical") => "is-vertical",
                _ => "is-horizontal",
            };
            let _ = write!(out, r#"<hr class="eps-iui-divider {orient}" />"#);
        }
        PrimitiveKindDto::Tabs => {
            render_tabs(ctx, props, children, depth, out);
        }
        PrimitiveKindDto::Collapsible => {
            let open = prop_bool(props, "open")
                .or_else(|| prop_bool(props, "defaultOpen"))
                .unwrap_or(false);
            let open_attr = if open { " open" } else { "" };
            let title = prop_str(props, "title")
                .or_else(|| prop_str(props, "label"))
                .unwrap_or_else(|| "Details".to_owned());
            let _ = write!(
                out,
                r#"<details class="eps-iui-collapsible"{open_attr}><summary class="eps-iui-collapsible-summary">{}</summary><div class="eps-iui-collapsible-body">"#,
                escape_html(&title)
            );
            render_children(ctx, children, depth, out);
            out.push_str("</div></details>");
        }
        PrimitiveKindDto::Text => {
            render_text(ctx, props, children, depth, out);
        }
        PrimitiveKindDto::Metric => {
            render_metric(props, out);
        }
        PrimitiveKindDto::Badge => {
            let label = prop_str(props, "label")
                .or_else(|| prop_str(props, "text"))
                .or_else(|| prop_str(props, "value"));
            let tone = badge_tone_class(
                prop_str(props, "variant")
                    .or_else(|| prop_str(props, "tone"))
                    .as_deref(),
            );
            let _ = write!(out, r#"<span class="eps-iui-badge {tone}">"#);
            if let Some(lbl) = label {
                out.push_str(&escape_html(&lbl));
            }
            render_children(ctx, children, depth, out);
            out.push_str("</span>");
        }
        PrimitiveKindDto::Table => {
            render_table(props, out);
        }
        PrimitiveKindDto::Diff => {
            render_diff(props, out);
        }
        PrimitiveKindDto::Code => {
            render_code(props, children, out);
        }
        PrimitiveKindDto::Tree => {
            render_tree(props, children, ctx, depth, out);
        }
        PrimitiveKindDto::Chart => {
            render_chart(props, out);
        }
        PrimitiveKindDto::Timeline => {
            render_timeline(props, children, ctx, depth, out);
        }
        PrimitiveKindDto::FileChip => {
            render_file_chip(props, out);
        }
        PrimitiveKindDto::Image => {
            render_image(props, out);
        }
        PrimitiveKindDto::Button => {
            render_button(ctx, props, children, depth, out);
        }
        PrimitiveKindDto::Toggle => {
            render_toggle_or_checkbox(ctx.block_id, node_id, props, true, out);
        }
        PrimitiveKindDto::Checkbox => {
            render_toggle_or_checkbox(ctx.block_id, node_id, props, false, out);
        }
        PrimitiveKindDto::Slider => {
            render_slider(ctx.block_id, node_id, props, out);
        }
        PrimitiveKindDto::Select => {
            render_select(ctx.block_id, node_id, props, out);
        }
        PrimitiveKindDto::Input => {
            render_input(ctx.block_id, node_id, props, out);
        }
        PrimitiveKindDto::Tier2Placeholder => {
            let title =
                prop_str(props, "title").unwrap_or_else(|| "Rich Interactive View".to_owned());
            let action_lbl =
                prop_str(props, "actionLabel").unwrap_or_else(|| "Open in Web/Desktop".to_owned());
            let _ = write!(
                out,
                r#"<div class="eps-iui-tier2"><span class="eps-iui-tier2-title">{}</span><span class="eps-chip eps-chip-accent">{}</span></div>"#,
                escape_html(&title),
                escape_html(&action_lbl)
            );
        }
        PrimitiveKindDto::HtmlSandbox => {
            let title = prop_str(props, "title");
            let html = prop_str(props, "html").unwrap_or_default();
            let opt_in_label = prop_str(props, "interactiveOptInLabel")
                .unwrap_or_else(|| DEFAULT_HTML_SANDBOX_OPT_IN_LABEL.to_owned());
            let opted_in = ctx.html_sandbox_opted_in
                && prop_bool(props, "interactiveEnabled").unwrap_or(false);
            render_html_sandbox_block(
                ctx.block_id,
                title.as_deref(),
                &html,
                ctx.fallback_markdown,
                &opt_in_label,
                opted_in,
                out,
            );
        }
    }
}

fn render_text(
    ctx: RenderCtx<'_>,
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    depth: usize,
    out: &mut String,
) {
    let variant = prop_str(props, "variant").unwrap_or_else(|| "body".to_owned());
    let cls = match variant.as_str() {
        "title" | "h1" => "eps-iui-text is-h1",
        "heading" | "h2" => "eps-iui-text is-h2",
        "subheading" | "h3" | "subtitle" => "eps-iui-text is-h3",
        "caption" | "muted" | "secondary" => "eps-iui-text is-muted",
        "code" | "mono" => "eps-iui-text is-mono",
        _ => "eps-iui-text",
    };
    let text_val = prop_str(props, "value").or_else(|| prop_str(props, "text"));
    let href = prop_str(props, "href");

    if let Some(url) = href.as_deref().filter(|u| is_safe_href(u)) {
        let _ = write!(
            out,
            r#"<a class="{cls} eps-iui-link" href="{}" target="_blank" rel="noopener noreferrer">"#,
            escape_html_attr(url)
        );
        if let Some(t) = text_val {
            out.push_str(&escape_html(&t));
        }
        render_children(ctx, children, depth, out);
        out.push_str("</a>");
    } else {
        let _ = write!(out, r#"<span class="{cls}">"#);
        if let Some(t) = text_val {
            out.push_str(&escape_html(&t));
        }
        render_children(ctx, children, depth, out);
        out.push_str("</span>");
    }
}

fn render_metric(props: &BTreeMap<String, RenderedPropDto>, out: &mut String) {
    let label = prop_str(props, "label").unwrap_or_default();
    let value = prop_str(props, "value").unwrap_or_else(|| "—".to_owned());
    let unit = prop_str(props, "unit");
    let delta = prop_str(props, "delta").or_else(|| prop_str(props, "change"));
    let trend = prop_str(props, "trend").unwrap_or_else(|| "neutral".to_owned());
    let trend_cls = match trend.as_str() {
        "up" | "positive" => "is-up",
        "down" | "negative" => "is-down",
        _ => "is-neutral",
    };

    out.push_str(r#"<div class="eps-iui-metric">"#);
    if !label.is_empty() {
        let _ = write!(
            out,
            r#"<span class="eps-iui-metric-label">{}</span>"#,
            escape_html(&label)
        );
    }
    out.push_str(r#"<div class="eps-iui-metric-row">"#);
    let _ = write!(
        out,
        r#"<span class="eps-iui-metric-value eps-tabular">{}</span>"#,
        escape_html(&value)
    );
    if let Some(u) = unit.filter(|s| !s.is_empty()) {
        let _ = write!(
            out,
            r#"<span class="eps-iui-metric-unit">{}</span>"#,
            escape_html(&u)
        );
    }
    if let Some(d) = delta.filter(|s| !s.is_empty()) {
        let _ = write!(
            out,
            r#"<span class="eps-iui-metric-delta {trend_cls} eps-tabular">{}</span>"#,
            escape_html(&d)
        );
    }
    out.push_str("</div></div>");
}

fn render_tabs(
    ctx: RenderCtx<'_>,
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    depth: usize,
    out: &mut String,
) {
    let active = prop_str(props, "value")
        .or_else(|| prop_str(props, "active"))
        .or_else(|| prop_str(props, "activeTab"))
        .unwrap_or_default();
    let handler = prop_action(props, "onChange")
        .or_else(|| prop_action(props, "onSelect"))
        .or_else(|| prop_action(props, "onTabChange"));
    let state_key = prop_state_key(props);
    let items = extract_labeled_options(props.get("tabs").or_else(|| props.get("items")));

    out.push_str(r#"<div class="eps-iui-tabs">"#);
    if !items.is_empty() {
        out.push_str(r#"<div class="eps-iui-tablist" role="tablist">"#);
        let bid_attr = escape_html_attr(ctx.block_id);
        for (idx, (val, lbl)) in items.iter().enumerate() {
            let is_active = if active.is_empty() {
                idx == 0
            } else {
                active == *val
            };
            let active_cls = if is_active { " is-active" } else { "" };
            let aria_sel = if is_active { "true" } else { "false" };
            let val_attr = escape_html_attr(val);
            let _ = write!(
                out,
                r#"<button type="button" role="tab" aria-selected="{aria_sel}" class="eps-iui-tab{active_cls}" data-action="iui-event" data-iui-block="{bid_attr}" data-iui-arg="{val_attr}""#
            );
            if let Some(h) = &handler {
                let _ = write!(out, r#" data-iui-handler="{}""#, escape_html_attr(h));
            }
            if let Some(k) = &state_key {
                let _ = write!(out, r#" data-iui-state-key="{}""#, escape_html_attr(k));
            }
            let _ = write!(out, ">{}</button>", escape_html(lbl));
        }
        out.push_str("</div>");
    }
    if !children.is_empty() {
        out.push_str(r#"<div class="eps-iui-tabpanel" role="tabpanel">"#);
        render_children(ctx, children, depth, out);
        out.push_str("</div>");
    }
    out.push_str("</div>");
}

fn render_table(props: &BTreeMap<String, RenderedPropDto>, out: &mut String) {
    let compact = if prop_bool(props, "compact").unwrap_or(false) {
        " is-compact"
    } else {
        ""
    };
    let columns: Vec<(String, String)> = match prop_val(props, "columns") {
        Some(IuiValueDto::Array(arr)) => arr
            .iter()
            .take(MAX_TABLE_COLS)
            .map(|item| match item {
                IuiValueDto::Object(map) => {
                    let key = map
                        .get("key")
                        .or_else(|| map.get("id"))
                        .or_else(|| map.get("label"))
                        .map(iui_val_to_string)
                        .unwrap_or_default();
                    let label = map
                        .get("label")
                        .or_else(|| map.get("title"))
                        .or_else(|| map.get("key"))
                        .map(iui_val_to_string)
                        .unwrap_or_else(|| key.clone());
                    (key, label)
                }
                other => {
                    let s = iui_val_to_string(other);
                    (s.clone(), s)
                }
            })
            .collect(),
        _ => Vec::new(),
    };

    let rows: Vec<&IuiValueDto> = match prop_val(props, "rows").or_else(|| prop_val(props, "data"))
    {
        Some(IuiValueDto::Array(arr)) => arr.iter().take(MAX_TABLE_ROWS).collect(),
        _ => Vec::new(),
    };

    let _ = write!(
        out,
        r#"<div class="eps-iui-table-wrap"><table class="eps-iui-table{compact}">"#
    );
    if !columns.is_empty() {
        out.push_str("<thead><tr>");
        for (_, lbl) in &columns {
            let _ = write!(out, "<th>{}</th>", escape_html(lbl));
        }
        out.push_str("</tr></thead>");
    }
    out.push_str("<tbody>");
    for row in rows {
        out.push_str("<tr>");
        match row {
            IuiValueDto::Array(cells) => {
                for cell in cells.iter().take(MAX_TABLE_COLS) {
                    let _ = write!(out, "<td>{}</td>", escape_html(&iui_val_to_string(cell)));
                }
            }
            IuiValueDto::Object(map) => {
                if !columns.is_empty() {
                    for (key, _) in &columns {
                        let txt = map.get(key).map(iui_val_to_string).unwrap_or_default();
                        let _ = write!(out, "<td>{}</td>", escape_html(&txt));
                    }
                } else {
                    for v in map.values().take(MAX_TABLE_COLS) {
                        let _ = write!(out, "<td>{}</td>", escape_html(&iui_val_to_string(v)));
                    }
                }
            }
            other => {
                let _ = write!(out, "<td>{}</td>", escape_html(&iui_val_to_string(other)));
            }
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
}

fn render_diff(props: &BTreeMap<String, RenderedPropDto>, out: &mut String) {
    let text = prop_str(props, "patch")
        .or_else(|| prop_str(props, "diff"))
        .or_else(|| prop_str(props, "value"))
        .or_else(|| prop_str(props, "content"))
        .unwrap_or_default();
    let title = prop_str(props, "filename").or_else(|| prop_str(props, "title"));

    out.push_str(r#"<div class="eps-iui-diff">"#);
    if let Some(t) = title.filter(|s| !s.is_empty()) {
        let _ = write!(
            out,
            r#"<div class="eps-iui-diff-head"><code>{}</code></div>"#,
            escape_html(&t)
        );
    }
    out.push_str(r#"<pre class="eps-iui-diff-body"><code>"#);
    for line in text.lines().take(500) {
        let cls = if line.starts_with("@@") {
            "eps-diff-line eps-diff-hunk"
        } else if line.starts_with('+') && !line.starts_with("+++") {
            "eps-diff-line eps-diff-add"
        } else if line.starts_with('-') && !line.starts_with("---") {
            "eps-diff-line eps-diff-del"
        } else {
            "eps-diff-line"
        };
        let _ = write!(out, r#"<span class="{cls}">{}</span>"#, escape_html(line));
    }
    out.push_str("</code></pre></div>");
}

fn render_code(
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    out: &mut String,
) {
    let lang = prop_str(props, "language").unwrap_or_else(|| "text".to_owned());
    let mut code = prop_str(props, "code")
        .or_else(|| prop_str(props, "value"))
        .unwrap_or_default();
    if code.is_empty() {
        for ch in children {
            if let RenderedNodeDto::Text { text, .. } = ch {
                code.push_str(text);
            }
        }
    }
    let copy_attr = escape_html_attr(&code);
    let highlighted = highlight_code(&code, &lang);
    let _ = write!(
        out,
        r#"<div class="eps-iui-code"><div class="eps-iui-code-head"><span class="eps-iui-code-lang">{}</span><button type="button" class="eps-btn eps-btn-xs eps-btn-ghost" data-action="copy-text" data-copy-target="code" data-copy-text="{copy_attr}">{}<span>Copy</span></button></div><pre class="eps-code-block"><code>{highlighted}</code></pre></div>"#,
        escape_html(&lang),
        icons::COPY
    );
}

fn render_tree(
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    ctx: RenderCtx<'_>,
    depth: usize,
    out: &mut String,
) {
    let default_expanded = prop_bool(props, "defaultExpanded").unwrap_or(false);
    out.push_str(r#"<ul class="eps-iui-tree">"#);
    if let Some(IuiValueDto::Array(items)) =
        prop_val(props, "items").or_else(|| prop_val(props, "nodes"))
    {
        for item in items.iter().take(128) {
            render_tree_value(item, default_expanded, 0, out);
        }
    }
    for child in children {
        out.push_str(r#"<li class="eps-iui-tree-item">"#);
        render_node(ctx, child, depth + 1, out);
        out.push_str("</li>");
    }
    out.push_str("</ul>");
}

fn render_tree_value(item: &IuiValueDto, default_expanded: bool, depth: usize, out: &mut String) {
    if depth > 8 {
        return;
    }
    match item {
        IuiValueDto::Object(map) => {
            let label = map
                .get("label")
                .or_else(|| map.get("name"))
                .or_else(|| map.get("title"))
                .map(iui_val_to_string)
                .unwrap_or_else(|| "item".to_owned());
            let sub_items = map.get("children").and_then(|v| match v {
                IuiValueDto::Array(a) if !a.is_empty() => Some(a),
                _ => None,
            });
            out.push_str(r#"<li class="eps-iui-tree-item">"#);
            if let Some(sub) = sub_items {
                let open = if default_expanded { " open" } else { "" };
                let _ = write!(
                    out,
                    r#"<details{open}><summary class="eps-iui-tree-label">{}</summary><ul class="eps-iui-tree">"#,
                    escape_html(&label)
                );
                for ch in sub.iter().take(64) {
                    render_tree_value(ch, default_expanded, depth + 1, out);
                }
                out.push_str("</ul></details>");
            } else {
                let _ = write!(
                    out,
                    r#"<span class="eps-iui-tree-leaf">{}</span>"#,
                    escape_html(&label)
                );
            }
            out.push_str("</li>");
        }
        other => {
            let _ = write!(
                out,
                r#"<li class="eps-iui-tree-item"><span class="eps-iui-tree-leaf">{}</span></li>"#,
                escape_html(&iui_val_to_string(other))
            );
        }
    }
}

fn render_chart(props: &BTreeMap<String, RenderedPropDto>, out: &mut String) {
    let chart_type = prop_str(props, "type").unwrap_or_else(|| "line".to_owned());
    let title = prop_str(props, "title").unwrap_or_else(|| "Chart".to_owned());
    let points =
        extract_chart_points(prop_val(props, "data").or_else(|| prop_val(props, "series")));

    out.push_str(r#"<figure class="eps-iui-chart">"#);
    if !title.is_empty() {
        let _ = write!(
            out,
            r#"<figcaption class="eps-iui-chart-title">{}</figcaption>"#,
            escape_html(&title)
        );
    }

    if points.is_empty() {
        out.push_str(r#"<div class="eps-muted">No chart data</div></figure>"#);
        return;
    }

    let min_val = points
        .iter()
        .map(|(_, v)| *v)
        .fold(f64::INFINITY, f64::min)
        .min(0.0);
    let max_val = points
        .iter()
        .map(|(_, v)| *v)
        .fold(f64::NEG_INFINITY, f64::max)
        .max(1.0);
    let raw_span = max_val - min_val;
    if !raw_span.is_finite() || raw_span < 0.0 {
        out.push_str(r#"<div class="eps-muted">Chart values out of range</div></figure>"#);
        return;
    }
    let span = raw_span.max(1e-6);

    const W: f64 = 320.0;
    const H: f64 = 120.0;
    const PAD_X: f64 = 12.0;
    const PAD_Y: f64 = 12.0;
    let plot_w = W - PAD_X * 2.0;
    let plot_h = H - PAD_Y * 2.0;

    let _ = write!(
        out,
        r#"<svg class="eps-iui-chart-svg" viewBox="0 0 320 120" role="img" aria-label="{}">"#,
        escape_html_attr(&title)
    );
    // Subtle baseline axis
    let _ = write!(
        out,
        r#"<line class="eps-iui-chart-axis" x1="{PAD_X:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}"/>"#,
        H - PAD_Y,
        W - PAD_X,
        H - PAD_Y
    );

    if chart_type == "bar" {
        let n = points.len() as f64;
        let slot = plot_w / n.max(1.0);
        let bar_w = (slot * 0.68).clamp(3.0, 36.0);
        for (i, (lbl, v)) in points.iter().enumerate() {
            let diff = *v - min_val;
            let norm = if diff.is_finite() {
                (diff / span).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let bar_h = (norm * plot_h).max(2.0);
            let x = PAD_X + (i as f64) * slot + (slot - bar_w) * 0.5;
            let y = H - PAD_Y - bar_h;
            let _ = write!(
                out,
                r#"<rect class="eps-iui-chart-bar" x="{x:.1}" y="{y:.1}" width="{bar_w:.1}" height="{bar_h:.1}" rx="2"><title>{}: {v:.2}</title></rect>"#,
                escape_html(lbl)
            );
        }
    } else {
        let n = points.len();
        let mut coords = String::new();
        let mut dots = String::new();
        for (i, (lbl, v)) in points.iter().enumerate() {
            let x = if n <= 1 {
                PAD_X + plot_w * 0.5
            } else {
                PAD_X + (i as f64) * (plot_w / ((n - 1) as f64))
            };
            let diff = *v - min_val;
            let norm = if diff.is_finite() {
                (diff / span).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let y = H - PAD_Y - norm * plot_h;
            if !coords.is_empty() {
                coords.push(' ');
            }
            let _ = write!(coords, "{x:.1},{y:.1}");
            let _ = write!(
                dots,
                r#"<circle class="eps-iui-chart-dot" cx="{x:.1}" cy="{y:.1}" r="2.6"><title>{}: {v:.2}</title></circle>"#,
                escape_html(lbl)
            );
        }
        let _ = write!(
            out,
            r#"<polyline class="eps-iui-chart-line" fill="none" points="{coords}"/>{dots}"#
        );
    }
    out.push_str("</svg>");

    // Accessible compact legend / labels strip
    out.push_str(r#"<div class="eps-iui-chart-labels">"#);
    for (lbl, v) in points.iter().take(8) {
        let _ = write!(
            out,
            r#"<span class="eps-iui-chart-pill"><span>{}</span><strong class="eps-tabular">{:.2}</strong></span>"#,
            escape_html(lbl),
            v
        );
    }
    out.push_str("</div></figure>");
}

fn render_timeline(
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    ctx: RenderCtx<'_>,
    depth: usize,
    out: &mut String,
) {
    let orient = match prop_str(props, "orientation").as_deref() {
        Some("horizontal") => " is-horizontal",
        _ => " is-vertical",
    };
    let _ = write!(out, r#"<ol class="eps-iui-timeline{orient}">"#);
    if let Some(IuiValueDto::Array(items)) =
        prop_val(props, "items").or_else(|| prop_val(props, "events"))
    {
        for item in items.iter().take(64) {
            out.push_str(r#"<li class="eps-iui-timeline-item">"#);
            match item {
                IuiValueDto::Object(map) => {
                    let title = map
                        .get("title")
                        .or_else(|| map.get("label"))
                        .map(iui_val_to_string)
                        .unwrap_or_default();
                    let detail = map
                        .get("detail")
                        .or_else(|| map.get("description"))
                        .map(iui_val_to_string);
                    let time = map
                        .get("time")
                        .or_else(|| map.get("timestamp"))
                        .map(iui_val_to_string);
                    let _ = write!(
                        out,
                        r#"<span class="eps-dot dot-ok" aria-hidden="true"></span><div class="eps-iui-timeline-content"><div class="eps-iui-timeline-head"><strong>{}</strong>"#,
                        escape_html(&title)
                    );
                    if let Some(t) = time.filter(|s| !s.is_empty()) {
                        let _ = write!(
                            out,
                            r#"<span class="eps-muted eps-tabular">{}</span>"#,
                            escape_html(&t)
                        );
                    }
                    out.push_str("</div>");
                    if let Some(d) = detail.filter(|s| !s.is_empty()) {
                        let _ = write!(out, r#"<p class="eps-muted">{}</p>"#, escape_html(&d));
                    }
                    out.push_str("</div>");
                }
                other => {
                    let _ = write!(
                        out,
                        r#"<span class="eps-dot dot-muted" aria-hidden="true"></span><span>{}</span>"#,
                        escape_html(&iui_val_to_string(other))
                    );
                }
            }
            out.push_str("</li>");
        }
    }
    for ch in children {
        out.push_str(r#"<li class="eps-iui-timeline-item">"#);
        render_node(ctx, ch, depth + 1, out);
        out.push_str("</li>");
    }
    out.push_str("</ol>");
}

fn render_file_chip(props: &BTreeMap<String, RenderedPropDto>, out: &mut String) {
    let raw_uri = prop_str(props, "uri").or_else(|| prop_str(props, "href"));
    let raw_path = prop_str(props, "path");
    let label = prop_str(props, "label")
        .or_else(|| raw_path.clone())
        .or_else(|| raw_uri.clone())
        .unwrap_or_else(|| "File".to_owned());

    let resolved_uri = if let Some(u) = raw_uri.as_deref().filter(|u| parse_epsilon_uri(u).is_ok())
    {
        Some(u.to_owned())
    } else if let Some(p) = raw_path.as_deref() {
        validate_artifact_rel_path(p)
            .ok()
            .map(|clean| format!("epsilon://ws/{clean}"))
            .filter(|u| parse_epsilon_uri(u).is_ok())
    } else {
        None
    };

    if let Some(uri) = resolved_uri {
        let _ = write!(
            out,
            r#"<button type="button" class="eps-iui-file-chip" data-action="open-file-ref" data-uri="{}" data-title="{}">{}<span>{}</span></button>"#,
            escape_html_attr(&uri),
            escape_html_attr(&label),
            FILE_ICON,
            escape_html(&label)
        );
    } else {
        let _ = write!(
            out,
            r#"<span class="eps-iui-file-chip is-static">{}<span>{}</span></span>"#,
            FILE_ICON,
            escape_html(&label)
        );
    }
}

fn render_image(props: &BTreeMap<String, RenderedPropDto>, out: &mut String) {
    let src = prop_str(props, "src").unwrap_or_default();
    let alt = prop_str(props, "alt").unwrap_or_else(|| "Image".to_owned());
    let fit = match prop_str(props, "fit").as_deref() {
        Some("cover") => "is-cover",
        _ => "is-contain",
    };

    let trimmed = src.trim();
    let lower = trimmed.to_ascii_lowercase();
    let safe_src = if (lower.starts_with("https://") || lower.starts_with("http://"))
        && is_safe_href(trimmed)
    {
        Some(trimmed.to_owned())
    } else if let Some(rest) = trimmed.strip_prefix("data:")
        && let Some((mime_part, b64)) = rest.split_once(";base64,")
    {
        build_safe_image_data_uri(mime_part, b64)
    } else {
        None
    };

    if let Some(url) = safe_src {
        let _ = write!(
            out,
            r#"<img class="eps-iui-img {fit}" src="{}" alt="{}" loading="lazy" referrerpolicy="no-referrer" />"#,
            escape_html_attr(&url),
            escape_html_attr(&alt)
        );
    } else {
        let _ = write!(
            out,
            r#"<span class="eps-chip eps-chip-subtle" title="Blocked unsafe image source">Image blocked: {}</span>"#,
            escape_html(&alt)
        );
    }
}

fn render_button(
    ctx: RenderCtx<'_>,
    props: &BTreeMap<String, RenderedPropDto>,
    children: &[RenderedNodeDto],
    depth: usize,
    out: &mut String,
) {
    let variant = match prop_str(props, "variant").as_deref() {
        Some("primary") => "eps-btn-primary",
        Some("danger" | "destructive") => "eps-btn-danger",
        Some("ghost") => "eps-btn-ghost",
        _ => "eps-btn-secondary",
    };
    let disabled = prop_bool(props, "disabled").unwrap_or(false);
    let label = prop_str(props, "label").or_else(|| prop_str(props, "text"));
    let href = prop_str(props, "href");

    if let Some(url) = href.as_deref().filter(|u| is_safe_href(u)) {
        let _ = write!(
            out,
            r#"<a class="eps-btn eps-iui-btn {variant}" href="{}" target="_blank" rel="noopener noreferrer">"#,
            escape_html_attr(url)
        );
        if let Some(lbl) = label {
            out.push_str(&escape_html(&lbl));
        }
        render_children(ctx, children, depth, out);
        out.push_str("</a>");
        return;
    }

    let handler = prop_action(props, "onClick").or_else(|| prop_action(props, "onPress"));
    let state_key = prop_state_key(props);
    let arg = prop_str(props, "arg").or_else(|| prop_str(props, "value"));
    let dis_attr = if disabled { " disabled" } else { "" };

    let _ = write!(
        out,
        r#"<button type="button" class="eps-btn eps-iui-btn {variant}" data-action="iui-event" data-iui-block="{}"{dis_attr}"#,
        escape_html_attr(ctx.block_id)
    );
    if let Some(h) = handler {
        let _ = write!(out, r#" data-iui-handler="{}""#, escape_html_attr(&h));
    }
    if let Some(k) = state_key {
        let _ = write!(out, r#" data-iui-state-key="{}""#, escape_html_attr(&k));
    }
    if let Some(a) = arg {
        let _ = write!(out, r#" data-iui-arg="{}""#, escape_html_attr(&a));
    }
    out.push('>');
    if let Some(lbl) = label {
        out.push_str(&escape_html(&lbl));
    }
    render_children(ctx, children, depth, out);
    out.push_str("</button>");
}

fn render_toggle_or_checkbox(
    block_id: &str,
    node_id: &str,
    props: &BTreeMap<String, RenderedPropDto>,
    is_toggle: bool,
    out: &mut String,
) {
    let checked = prop_bool(props, "checked")
        .or_else(|| prop_bool(props, "value"))
        .unwrap_or(false);
    let disabled = prop_bool(props, "disabled").unwrap_or(false);
    let label = prop_str(props, "label").unwrap_or_default();
    let handler = prop_action(props, "onChange")
        .or_else(|| prop_action(props, "onToggle"))
        .or_else(|| prop_action(props, "onClick"));
    let state_key = prop_state_key(props);
    let cls = if is_toggle {
        "eps-iui-toggle"
    } else {
        "eps-iui-checkbox"
    };
    let ctrl = if is_toggle { "toggle" } else { "checkbox" };
    let checked_attr = if checked { " checked" } else { "" };
    let dis_attr = if disabled { " disabled" } else { "" };

    let _ = write!(
        out,
        r#"<label class="{cls}"><input type="checkbox" class="eps-iui-check-input" data-iui-node="{}" data-iui-control="{ctrl}" data-iui-block="{}"{checked_attr}{dis_attr}"#,
        escape_html_attr(node_id),
        escape_html_attr(block_id)
    );
    if let Some(h) = handler {
        let _ = write!(out, r#" data-iui-handler="{}""#, escape_html_attr(&h));
    }
    if let Some(k) = state_key {
        let _ = write!(out, r#" data-iui-state-key="{}""#, escape_html_attr(&k));
    }
    let _ = write!(out, r#" /><span>{}</span></label>"#, escape_html(&label));
}

fn render_slider(
    block_id: &str,
    node_id: &str,
    props: &BTreeMap<String, RenderedPropDto>,
    out: &mut String,
) {
    let mut min = prop_f64(props, "min").unwrap_or(0.0);
    let mut max = prop_f64(props, "max").unwrap_or(100.0);
    if !min.is_finite() {
        min = 0.0;
    }
    if !max.is_finite() {
        max = 100.0;
    }
    if min > max {
        std::mem::swap(&mut min, &mut max);
    }
    let step = prop_f64(props, "step")
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or(1.0);
    let val = prop_f64(props, "value")
        .filter(|v| v.is_finite())
        .unwrap_or(min)
        .clamp(min, max);
    let disabled = prop_bool(props, "disabled").unwrap_or(false);
    let label = prop_str(props, "label").unwrap_or_default();
    let handler = prop_action(props, "onChange").or_else(|| prop_action(props, "onInput"));
    let state_key = prop_state_key(props);
    let dis_attr = if disabled { " disabled" } else { "" };

    out.push_str(r#"<label class="eps-iui-slider">"#);
    out.push_str(r#"<div class="eps-iui-slider-head">"#);
    let _ = write!(
        out,
        r#"<span>{}</span><span class="eps-iui-slider-val eps-tabular">{val}</span>"#,
        escape_html(&label)
    );
    out.push_str("</div>");
    let _ = write!(
        out,
        r#"<input type="range" class="eps-iui-range" data-iui-node="{}" data-iui-control="slider" data-iui-block="{}" min="{min}" max="{max}" step="{step}" value="{val}"{dis_attr}"#,
        escape_html_attr(node_id),
        escape_html_attr(block_id)
    );
    if let Some(h) = handler {
        let _ = write!(out, r#" data-iui-handler="{}""#, escape_html_attr(&h));
    }
    if let Some(k) = state_key {
        let _ = write!(out, r#" data-iui-state-key="{}""#, escape_html_attr(&k));
    }
    out.push_str(" /></label>");
}

fn render_select(
    block_id: &str,
    node_id: &str,
    props: &BTreeMap<String, RenderedPropDto>,
    out: &mut String,
) {
    let value = prop_str(props, "value").unwrap_or_default();
    let label = prop_str(props, "label").unwrap_or_default();
    let disabled = prop_bool(props, "disabled").unwrap_or(false);
    let handler = prop_action(props, "onChange").or_else(|| prop_action(props, "onSelect"));
    let state_key = prop_state_key(props);
    let options = extract_labeled_options(props.get("options").or_else(|| props.get("items")));
    let dis_attr = if disabled { " disabled" } else { "" };

    out.push_str(r#"<label class="eps-iui-select">"#);
    if !label.is_empty() {
        let _ = write!(out, r#"<span>{}</span>"#, escape_html(&label));
    }
    let _ = write!(
        out,
        r#"<select class="eps-input eps-iui-select-el" data-iui-node="{}" data-iui-control="select" data-iui-block="{}"{dis_attr}"#,
        escape_html_attr(node_id),
        escape_html_attr(block_id)
    );
    if let Some(h) = handler {
        let _ = write!(out, r#" data-iui-handler="{}""#, escape_html_attr(&h));
    }
    if let Some(k) = state_key {
        let _ = write!(out, r#" data-iui-state-key="{}""#, escape_html_attr(&k));
    }
    out.push('>');
    for (opt_val, opt_lbl) in options {
        let sel = if opt_val == value { " selected" } else { "" };
        let _ = write!(
            out,
            r#"<option value="{}"{sel}>{}</option>"#,
            escape_html_attr(&opt_val),
            escape_html(&opt_lbl)
        );
    }
    out.push_str("</select></label>");
}

fn render_input(
    block_id: &str,
    node_id: &str,
    props: &BTreeMap<String, RenderedPropDto>,
    out: &mut String,
) {
    let raw_type = prop_str(props, "type").unwrap_or_else(|| "text".to_owned());
    let safe_type = match raw_type.as_str() {
        "number" | "search" | "email" | "url" => raw_type.as_str(),
        _ => "text",
    };
    let value = prop_str(props, "value").unwrap_or_default();
    let placeholder = prop_str(props, "placeholder").unwrap_or_default();
    let label = prop_str(props, "label").unwrap_or_default();
    let disabled = prop_bool(props, "disabled").unwrap_or(false);
    let handler = prop_action(props, "onChange").or_else(|| prop_action(props, "onInput"));
    let state_key = prop_state_key(props);
    let dis_attr = if disabled { " disabled" } else { "" };

    out.push_str(r#"<label class="eps-iui-input-field">"#);
    if !label.is_empty() {
        let _ = write!(out, r#"<span>{}</span>"#, escape_html(&label));
    }
    let _ = write!(
        out,
        r#"<input type="{safe_type}" class="eps-input eps-iui-input-el" data-iui-node="{}" data-iui-control="input" data-iui-block="{}" value="{}" placeholder="{}" autocomplete="off"{dis_attr}"#,
        escape_html_attr(node_id),
        escape_html_attr(block_id),
        escape_html_attr(&value),
        escape_html_attr(&placeholder)
    );
    if let Some(h) = handler {
        let _ = write!(out, r#" data-iui-handler="{}""#, escape_html_attr(&h));
    }
    if let Some(k) = state_key {
        let _ = write!(out, r#" data-iui-state-key="{}""#, escape_html_attr(&k));
    }
    out.push_str(" /></label>");
}

// -----------------------------------------------------------------------------
// Prop & Layout Helpers
// -----------------------------------------------------------------------------

fn prop_val<'a>(
    props: &'a BTreeMap<String, RenderedPropDto>,
    name: &str,
) -> Option<&'a IuiValueDto> {
    match props.get(name) {
        Some(RenderedPropDto::Value(v)) => Some(v),
        _ => None,
    }
}

fn prop_str(props: &BTreeMap<String, RenderedPropDto>, name: &str) -> Option<String> {
    prop_val(props, name).and_then(|v| match v {
        IuiValueDto::Null => None,
        other => Some(iui_val_to_string(other)),
    })
}

fn prop_bool(props: &BTreeMap<String, RenderedPropDto>, name: &str) -> Option<bool> {
    match prop_val(props, name) {
        Some(IuiValueDto::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn prop_f64(props: &BTreeMap<String, RenderedPropDto>, name: &str) -> Option<f64> {
    match prop_val(props, name) {
        Some(IuiValueDto::Number(n)) if n.is_finite() => Some(*n),
        Some(IuiValueDto::String(s)) => s.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
        _ => None,
    }
}

fn prop_action(props: &BTreeMap<String, RenderedPropDto>, name: &str) -> Option<String> {
    match props.get(name) {
        Some(RenderedPropDto::Action(expr)) if !expr.trim().is_empty() => {
            Some(expr.trim().to_owned())
        }
        Some(RenderedPropDto::Value(IuiValueDto::String(expr))) if !expr.trim().is_empty() => {
            Some(expr.trim().to_owned())
        }
        _ => None,
    }
}

fn prop_state_key(props: &BTreeMap<String, RenderedPropDto>) -> Option<String> {
    prop_str(props, "stateKey")
        .or_else(|| prop_str(props, "bind"))
        .or_else(|| prop_str(props, "state"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn iui_val_to_string(val: &IuiValueDto) -> String {
    match val {
        IuiValueDto::Null => String::new(),
        IuiValueDto::Bool(b) => b.to_string(),
        IuiValueDto::Number(n) => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                format!("{:.0}", n)
            } else {
                format!("{n}")
            }
        }
        IuiValueDto::String(s) => s.clone(),
        IuiValueDto::Array(arr) => arr
            .iter()
            .map(iui_val_to_string)
            .collect::<Vec<_>>()
            .join(", "),
        IuiValueDto::Object(map) => map
            .iter()
            .map(|(k, v)| format!("{k}: {}", iui_val_to_string(v)))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn extract_labeled_options(prop: Option<&RenderedPropDto>) -> Vec<(String, String)> {
    let Some(RenderedPropDto::Value(IuiValueDto::Array(arr))) = prop else {
        return Vec::new();
    };
    arr.iter()
        .take(64)
        .map(|item| match item {
            IuiValueDto::Object(map) => {
                let val = map
                    .get("value")
                    .or_else(|| map.get("id"))
                    .or_else(|| map.get("key"))
                    .or_else(|| map.get("label"))
                    .map(iui_val_to_string)
                    .unwrap_or_default();
                let lbl = map
                    .get("label")
                    .or_else(|| map.get("title"))
                    .or_else(|| map.get("value"))
                    .map(iui_val_to_string)
                    .unwrap_or_else(|| val.clone());
                (val, lbl)
            }
            other => {
                let s = iui_val_to_string(other);
                (s.clone(), s)
            }
        })
        .collect()
}

fn extract_chart_points(val: Option<&IuiValueDto>) -> Vec<(String, f64)> {
    let Some(IuiValueDto::Array(arr)) = val else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, item) in arr.iter().take(MAX_CHART_POINTS).enumerate() {
        match item {
            IuiValueDto::Number(n) if n.is_finite() => {
                out.push((format!("#{}", idx + 1), *n));
            }
            IuiValueDto::Object(map) => {
                let v = map
                    .get("value")
                    .or_else(|| map.get("y"))
                    .and_then(|x| match x {
                        IuiValueDto::Number(n) if n.is_finite() => Some(*n),
                        _ => None,
                    });
                if let Some(num) = v {
                    let lbl = map
                        .get("label")
                        .or_else(|| map.get("x"))
                        .or_else(|| map.get("name"))
                        .map(iui_val_to_string)
                        .unwrap_or_else(|| format!("#{}", idx + 1));
                    out.push((lbl, num));
                }
            }
            _ => {}
        }
    }
    out
}

fn gap_class(gap: Option<&str>) -> &'static str {
    match gap {
        Some("none" | "0") => "eps-iui-gap-none",
        Some("xs") => "eps-iui-gap-xs",
        Some("sm") => "eps-iui-gap-sm",
        Some("lg") => "eps-iui-gap-lg",
        _ => "eps-iui-gap-md",
    }
}

fn padding_class(pad: Option<&str>) -> &'static str {
    match pad {
        Some("sm") => "eps-iui-pad-sm",
        Some("md") => "eps-iui-pad-md",
        Some("lg") => "eps-iui-pad-lg",
        _ => "eps-iui-pad-none",
    }
}

fn align_class(align: Option<&str>) -> &'static str {
    match align {
        Some("start" | "top") => "eps-iui-align-start",
        Some("end" | "bottom") => "eps-iui-align-end",
        Some("stretch") => "eps-iui-align-stretch",
        _ => "eps-iui-align-center",
    }
}

fn variant_class(variant: Option<&str>) -> &'static str {
    match variant {
        Some("subtle" | "muted") => "is-subtle",
        Some("info" | "accent") => "is-info",
        Some("warn" | "warning") => "is-warn",
        Some("error" | "danger") => "is-error",
        Some("success" | "ok") => "is-success",
        _ => "is-default",
    }
}

fn badge_tone_class(tone: Option<&str>) -> &'static str {
    match tone {
        Some("accent" | "info" | "primary") => "eps-chip-accent",
        Some("ok" | "success" | "green") => "eps-chip-ok",
        Some("warn" | "warning" | "yellow") => "eps-chip-warn",
        Some("err" | "error" | "danger" | "red") => "eps-chip-err",
        _ => "eps-chip-subtle",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epsilon_proto::{DaemonEvent, EntryId, EventEnvelope, EventScope, ServerFrame, SessionId};
    use epsilon_ui_model::{SurfaceCapabilities, UiIntent, UiModel, UiWireInput};

    fn model_with_iui_message(msg_id: &str, text: &str) -> UiModel {
        let mut model = UiModel::new(SurfaceCapabilities::web(), 1_700_000_000_000);
        let sid = SessionId::from("sess-iui-1");
        model.state_mut().active_session_id = Some(sid.clone());
        model
            .state_mut()
            .transcript
            .push(crate::state::WebTranscriptItem::AssistantTurn(
                crate::state::AssistantTurnView {
                    id: Some(EntryId::from(msg_id)),
                    thought: None,
                    text: text.to_owned(),
                    streaming: false,
                    usage: None,
                    finish_reason: Some("stop".to_owned()),
                },
            ));
        // Trigger TurnCompleted so UiModel syncs IuiManager cleanly.
        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Event(Box::new(EventEnvelope {
                seq: 1,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnCompleted {
                    session_id: sid,
                    entry_id: EntryId::from(msg_id),
                    usage: None,
                },
            })),
        });
        model
    }

    #[test]
    fn renders_all_composable_primitives_with_interactive_bindings_and_zero_inline_styles() {
        let src = r#"Intro prose.

:::ui id="dash" title="Release Dashboard"
---js
const [count, setCount] = useState(3);
const [enabled, setEnabled] = useState(true);
const [rate, setRate] = useState(42);
const [env, setEnv] = useState("staging");
const [note, setNote] = useState("ready");
const [tab, setTab] = useState("overview");
function bump() { setCount(count + 1); }
---
<Card title="Metrics" subtitle="Live status">
  <Stack gap="md">
    <Grid columns={2} gap="sm">
      <Metric label="Deploys" value={count} delta="+2" trend="up" unit="today" />
      <Badge label="Healthy" variant="success" />
    </Grid>
    <Divider />
    <Tabs value={tab} tabs={["overview", "logs"]} onChange={setTab} stateKey="tab">
      <Text value="Active tab content" variant="body" />
    </Tabs>
    <Row gap="sm" wrap={true}>
      <Button label="Increment" variant="primary" onClick={bump} />
      <Toggle label="Auto-ship" checked={enabled} onChange={setEnabled} stateKey="enabled" />
      <Checkbox label="Confirm" checked={enabled} onChange={setEnabled} />
    </Row>
    <Slider label="Rollout %" min={0} max={100} step={5} value={rate} onChange={setRate} stateKey="rate" />
    <Select label="Environment" value={env} options={["staging", "prod"]} onChange={setEnv} stateKey="env" />
    <Input label="Release Note" value={note} placeholder="Notes" onChange={setNote} stateKey="note" />
    <Table columns={["Service", "Status"]} rows={[["api", "ok"], ["web", "ok"]]} />
    <Diff filename="src/lib.rs" patch="@@ -1 +1 @@\n-old\n+new" />
    <Code language="rust" code="fn main() {}" />
    <Chart type="bar" title="Throughput" data={[10, 25, 18]} />
    <Tree items={["crates", "docs"]} />
    <Timeline items={["Build", "Verify"]} />
    <Collapsible title="More">
      <Box padding="sm">
        <FileChip path="crates/epsilon-web-ui/src/lib.rs" label="lib.rs" />
        <Image src="https://example.com/ok.png" alt="Diagram" />
      </Box>
    </Collapsible>
  </Stack>
</Card>
:::"#;

        let model = model_with_iui_message("m-dash", src);
        let view = model.iui_view();
        assert_eq!(view.blocks.len(), 1);
        let html = render_iui_block_html(&view.blocks[0]);

        assert!(html.contains(r#"data-iui-block-root="msg:m-dash:b0""#));
        assert!(html.contains("Release Dashboard"));
        assert!(html.contains("eps-iui-grid-cols-2"));
        assert!(html.contains("eps-iui-metric-value"));
        assert!(html.contains("Healthy"));
        assert!(html.contains(r#"role="tab""#));
        assert!(html.contains(r#"data-iui-handler="bump""#));
        assert!(html.contains(r#"data-iui-control="toggle""#));
        assert!(html.contains(r#"data-iui-control="checkbox""#));
        assert!(html.contains(r#"data-iui-control="slider""#));
        assert!(html.contains(r#"data-iui-control="select""#));
        assert!(html.contains(r#"data-iui-control="input""#));
        assert!(html.contains(r#"data-iui-state-key="rate""#));
        assert!(html.contains("eps-iui-table"));
        assert!(html.contains("eps-diff-add"));
        assert!(html.contains("eps-iui-chart-svg"));
        assert!(html.contains("eps-iui-chart-bar"));
        assert!(html.contains("eps-iui-tree"));
        assert!(html.contains("eps-iui-timeline"));
        assert!(html.contains(r#"data-action="open-file-ref""#));
        assert!(html.contains(r#"data-uri="epsilon://ws/crates/epsilon-web-ui/src/lib.rs""#));
        assert!(html.contains(r#"src="https://example.com/ok.png""#));
        assert!(
            !html.contains("style="),
            "CSP forbids inline style=: {html}"
        );
    }

    #[test]
    fn html_sandbox_defaults_closed_and_opt_in_forbids_srcdoc_and_allow_same_origin() {
        let src = ":::ui html title=\"Widget\"\n<div onclick=\"x()\">Hello</div><script>alert(1)</script>\n:::";
        let mut model = model_with_iui_message("m-sb", src);

        // Default-closed: NO iframe, NO srcdoc, NO allow-same-origin, explicit opt-in button present.
        let v0 = model.iui_view();
        assert_eq!(v0.blocks.len(), 1);
        let html0 = render_iui_block_html(&v0.blocks[0]);
        assert!(html0.contains(DEFAULT_HTML_SANDBOX_OPT_IN_LABEL));
        assert!(html0.contains(r#"data-action="iui-sandbox-opt-in""#));
        assert!(html0.contains(r#"data-opted-in="true""#));
        assert!(!html0.contains("<iframe"));
        assert!(!html0.contains("srcdoc"));
        assert!(!html0.contains("allow-same-origin"));
        assert!(!html0.contains("style="));

        // Explicit opt-in -> ADR 0026 §3 safe static preview card: ZERO srcdoc, ZERO allow-same-origin,
        // ZERO inline script execution, escaped HTML source disclosure + Disable preview button.
        let _ = model.dispatch(UiIntent::IuiSetHtmlSandboxOptIn {
            block_id: "msg:m-sb:b0".to_owned(),
            opted_in: true,
        });
        let v1 = model.iui_view();
        let html1 = render_iui_block_html(&v1.blocks[0]);
        assert!(!html1.contains("<iframe"));
        assert!(!html1.contains("srcdoc"));
        assert!(!html1.contains("allow-same-origin"));
        assert!(!html1.contains("<script>alert(1)</script>"));
        assert!(html1.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html1.contains(
            "Sandboxed preview.localhost isolation required for live script execution; showing safe static view"
        ));
        assert!(html1.contains("Disable preview"));
        assert!(html1.contains(r#"data-opted-in="false""#));
        assert!(!html1.contains("style="));
    }

    #[test]
    fn primitive_html_sandbox_never_trusts_node_prop_without_block_opt_in() {
        let mut props = BTreeMap::new();
        props.insert(
            "title".to_owned(),
            RenderedPropDto::Value(IuiValueDto::String("Injected".to_owned())),
        );
        props.insert(
            "html".to_owned(),
            RenderedPropDto::Value(IuiValueDto::String("<script>alert(1)</script>".to_owned())),
        );
        props.insert(
            "interactiveEnabled".to_owned(),
            RenderedPropDto::Value(IuiValueDto::Bool(true)),
        );
        let ctx_closed = RenderCtx {
            block_id: "msg:m-gate:b0",
            html_sandbox_opted_in: false,
            fallback_markdown: "Safe fallback",
        };
        let mut html = String::new();
        render_element(
            ctx_closed,
            "n-1",
            PrimitiveKindDto::HtmlSandbox,
            &props,
            &[],
            0,
            &mut html,
        );
        assert!(html.contains(DEFAULT_HTML_SANDBOX_OPT_IN_LABEL));
        assert!(!html.contains("Disable preview"));
        assert!(!html.contains("srcdoc"));
        assert!(!html.contains("allow-same-origin"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn slider_min_greater_than_max_normalizes_without_panic() {
        let src = r#":::ui title="Slider Bounds"
<Slider label="Bounded" min={200} value={300} />
:::"#;
        let model = model_with_iui_message("m-slider", src);
        let html = render_iui_block_html(&model.iui_view().blocks[0]);
        assert!(html.contains(r#"min="100" max="200""#));
        assert!(html.contains(r#"value="200""#));
        assert!(!html.contains("style="));
    }

    #[test]
    fn chart_guards_against_huge_float_overflow() {
        let mut props = BTreeMap::new();
        props.insert(
            "type".to_owned(),
            RenderedPropDto::Value(IuiValueDto::String("bar".to_owned())),
        );
        props.insert(
            "title".to_owned(),
            RenderedPropDto::Value(IuiValueDto::String("Extreme".to_owned())),
        );
        props.insert(
            "data".to_owned(),
            RenderedPropDto::Value(IuiValueDto::Array(vec![
                IuiValueDto::Number(-1e308),
                IuiValueDto::Number(1e308),
            ])),
        );
        let mut html = String::new();
        render_chart(&props, &mut html);
        assert!(html.contains("Chart values out of range"));
        assert!(!html.contains("NaN"));
        assert!(!html.contains("inf"));
    }

    #[test]
    fn xss_escaping_and_unsafe_href_and_image_blocking() {
        let src = r#":::ui title="<script>xss</script>"
<Card title="<img src=x onerror=1>">
  <Text value="<script>alert(1)</script>" href="javascript:alert(1)" />
  <Button label="Evil Link" href="javascript:alert(2)" />
  <Image src="data:image/svg+xml;base64,PHN2Zz4=" alt="bad svg" />
  <Image src="mailto:user@example.com" alt="bad mailto" />
  <FileChip path="../../etc/passwd" label="escape" />
  <FileChip uri="epsilon://workspace/src/lib.rs" label="wrong authority" />
  <FileChip uri="epsilon://ws/src/lib.rs#L10" label="valid ws" />
</Card>
:::"#;
        let model = model_with_iui_message("m-xss", src);
        let html = render_iui_block_html(&model.iui_view().blocks[0]);

        assert!(!html.contains("<script>"));
        assert!(!html.contains("javascript:"));
        assert!(!html.contains("<img "));
        assert!(!html.contains("image/svg+xml"));
        assert!(!html.contains("mailto:"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Image blocked: bad svg"));
        assert!(html.contains("Image blocked: bad mailto"));
        assert!(!html.contains("epsilon://workspace/"));
        assert!(html.contains(r#"data-uri="epsilon://ws/src/lib.rs#L10""#));
        assert!(!html.contains("style="));
    }
}
