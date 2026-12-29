//! Opt-in streaming parser for `:::ui` / `---js` / `:::ui html` (ADR 0026 + ADR 0011).
//!
//! Guarantees:
//! - **Chunk-split byte-equivalence**: strictly character/byte-driven state machine
//!   whose transitions depend only on the byte sequence and EOF, never on chunk boundaries.
//! - **Plain Markdown fast path**: Markdown outside `:::ui` streams straight through,
//!   tracking fenced code blocks (```` ``` ```` / `~~~`) so `:::ui` inside code fences
//!   and Rust generics (`Pin<Box<dyn Future>>`, `Vec<Row>`) are never touched.
//! - **Anti-flicker `snapshot()`**: unclosed `<tag...`, `{expr...`, `---js...`, and
//!   directive prefixes are withheld from live snapshots without mutating parser state,
//!   while open elements auto-close cleanly with stable deterministic FNV-1a `IuiNodeId`s.
//! - **Fail-closed (`PR-08`)**: unknown/HTML tags, forbidden props, and resource cap
//!   overflows degrade deterministically to escaped Markdown with zero raw HTML.

use std::collections::BTreeMap;

use crate::ast::{
    DerivedDecl, DiagnosticSeverity, FiniteF64, HandlerDecl, HtmlSandboxBlock, IuiBlock,
    IuiDiagnostic, IuiLimits, IuiNode, IuiNodeId, IuiPropValue, IuiTree, IuiUiBlock, PrimitiveKind,
    StateDecl, StateSlotKey,
};

/// Escapes `<`, `>`, `&`, `` ` ``, `*`, `_`, `[`, `]`, and `\` so degraded output is
/// safe escaped Markdown with zero raw HTML.
#[must_use]
pub fn escape_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' => out.push_str("\\\\"),
            '`' => out.push_str("\\`"),
            '*' => out.push_str("\\*"),
            '_' => out.push_str("\\_"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            other => out.push(other),
        }
    }
    out
}

/// Parses a complete input string in one shot using default `IuiLimits`.
#[must_use]
pub fn parse_iui_oneshot(input: &str) -> IuiTree {
    parse_iui_oneshot_with_limits(input, IuiLimits::default())
}

/// Parses a complete input string in one shot using custom `IuiLimits`.
#[must_use]
pub fn parse_iui_oneshot_with_limits(input: &str, limits: IuiLimits) -> IuiTree {
    let mut parser = StreamingIuiParser::with_limits(limits);
    parser.push_str(input);
    parser.finish()
}

/// Stateful, chunk-boundary-invariant streaming parser for opt-in `:::ui` blocks.
#[derive(Debug, Clone)]
pub struct StreamingIuiParser {
    limits: IuiLimits,
    blocks: Vec<IuiBlock>,
    diagnostics: Vec<IuiDiagnostic>,
    total_nodes: usize,
    source_bytes: usize,
    ui_source_bytes: usize,
    source_limit_exceeded: bool,
    block_counter: usize,
    line: usize,
    col: usize,
    utf8_pending: [u8; 4],
    utf8_pending_len: usize,
    mode: OuterMode,
}

#[derive(Debug, Clone)]
enum OuterMode {
    Markdown(MarkdownState),
    Ui(Box<UiBlockState>),
    HtmlSandbox(HtmlSandboxState),
}

#[derive(Debug, Clone)]
struct MarkdownState {
    code_fence: Option<(char, usize)>,
    line_prefix: MdLinePrefix,
    directive_buf: Option<String>,
}

impl MarkdownState {
    fn new() -> Self {
        Self {
            code_fence: None,
            line_prefix: MdLinePrefix::Start { spaces: 0 },
            directive_buf: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MdLinePrefix {
    Start {
        spaces: usize,
    },
    FenceChars {
        ch: char,
        count: usize,
    },
    OpeningFenceInfo {
        ch: char,
        count: usize,
        invalid: bool,
    },
    ClosingFenceTail {
        only_ws: bool,
    },
    Body,
}

#[derive(Debug, Clone)]
struct HtmlSandboxState {
    id: String,
    title: Option<String>,
    html: String,
    at_line_start: bool,
    line_candidate: Option<String>,
    degraded: bool,
    degraded_reason: Option<String>,
    truncated: bool,
}

#[derive(Debug, Clone)]
struct UiBlockState {
    id: String,
    title: Option<String>,
    root_id: IuiNodeId,
    root_nodes: Vec<IuiNode>,
    root_kind_counts: BTreeMap<String, usize>,
    root_key_counts: BTreeMap<String, usize>,
    states: Vec<StateDecl>,
    derived: Vec<DerivedDecl>,
    handlers: Vec<HandlerDecl>,
    open_stack: Vec<OpenElement>,
    sub_mode: UiSubMode,
    at_line_start: bool,
    line_candidate: Option<String>,
    text_buf: String,
    markup_state: MarkupState,
    degraded: bool,
    degraded_tail: String,
    degraded_reason: Option<String>,
    degraded_truncated: bool,
}

#[derive(Debug, Clone)]
struct OpenElement {
    id: IuiNodeId,
    kind: PrimitiveKind,
    key: Option<String>,
    props: BTreeMap<String, IuiPropValue>,
    children: Vec<IuiNode>,
    kind_counts: BTreeMap<String, usize>,
    key_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone)]
enum UiSubMode {
    Markup,
    LogicFence(LogicFenceState),
    Degraded,
}

#[derive(Debug, Clone)]
struct LogicFenceState {
    buf: String,
    start_line: usize,
    at_line_start: bool,
    line_candidate: Option<String>,
}

#[derive(Debug, Clone)]
enum MarkupState {
    Text,
    PendingTag(TagScanState),
    PendingExpr(ExprScanState),
}

#[derive(Debug, Clone)]
struct TagScanState {
    buf: String,
    confirmed_tag: bool,
    quote: Option<char>,
    escaped: bool,
    brace_depth: usize,
    start_line: usize,
    start_col: usize,
}

#[derive(Debug, Clone)]
struct ExprScanState {
    buf: String,
    quote: Option<char>,
    escaped: bool,
    brace_depth: usize,
    start_line: usize,
    start_col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UiOpenDirective {
    is_html: bool,
    id: Option<String>,
    title: Option<String>,
}

impl Default for StreamingIuiParser {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingIuiParser {
    /// Creates a new streaming parser with default `IuiLimits`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(IuiLimits::default())
    }

    /// Creates a new streaming parser with explicit `IuiLimits`.
    #[must_use]
    pub fn with_limits(limits: IuiLimits) -> Self {
        Self {
            limits,
            blocks: Vec::new(),
            diagnostics: Vec::new(),
            total_nodes: 0,
            source_bytes: 0,
            ui_source_bytes: 0,
            source_limit_exceeded: false,
            block_counter: 0,
            line: 1,
            col: 1,
            utf8_pending: [0; 4],
            utf8_pending_len: 0,
            mode: OuterMode::Markdown(MarkdownState::new()),
        }
    }

    /// Pushes a UTF-8 string chunk into the streaming parser.
    pub fn push_str(&mut self, chunk: &str) {
        self.source_bytes = self.source_bytes.saturating_add(chunk.len());
        self.push_str_chars(chunk);
    }

    /// Pushes an arbitrary byte slice into the streaming parser.
    ///
    /// Multi-byte UTF-8 code points split across chunk boundaries are decoded
    /// identically to one-shot decoding. Invalid UTF-8 byte sequences are replaced
    /// fail-closed with `U+FFFD` and emit an `INVALID_UTF8` diagnostic.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        self.source_bytes = self.source_bytes.saturating_add(chunk.len());
        let mut rest = chunk;

        // First resolve any incomplete multi-byte UTF-8 sequence buffered from prior chunk.
        while self.utf8_pending_len > 0 && !rest.is_empty() {
            let take = (4 - self.utf8_pending_len).min(rest.len());
            let mut combined = [0_u8; 4];
            combined[..self.utf8_pending_len]
                .copy_from_slice(&self.utf8_pending[..self.utf8_pending_len]);
            combined[self.utf8_pending_len..self.utf8_pending_len + take]
                .copy_from_slice(&rest[..take]);
            let total_len = self.utf8_pending_len + take;

            match std::str::from_utf8(&combined[..total_len]) {
                Ok(valid) => {
                    let ch = valid.chars().next().expect("non-empty valid utf8");
                    let consumed_from_rest = ch.len_utf8() - self.utf8_pending_len;
                    self.utf8_pending_len = 0;
                    rest = &rest[consumed_from_rest..];
                    self.push_char(ch);
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // A complete valid code point formed starting at byte 0.
                        let valid = std::str::from_utf8(&combined[..valid_up_to])
                            .expect("valid_up_to prefix is valid utf8");
                        let ch = valid.chars().next().expect("non-empty valid prefix");
                        let consumed_from_rest = ch.len_utf8() - self.utf8_pending_len;
                        self.utf8_pending_len = 0;
                        rest = &rest[consumed_from_rest..];
                        self.push_char(ch);
                    } else if let Some(err_len) = err.error_len() {
                        // Maximal invalid subpart of length `err_len` starting at byte 0.
                        self.emit_invalid_utf8();
                        if err_len >= self.utf8_pending_len {
                            let consumed_from_rest = err_len - self.utf8_pending_len;
                            self.utf8_pending_len = 0;
                            rest = &rest[consumed_from_rest..];
                        } else {
                            // Shift remaining buffered bytes left.
                            let rem = self.utf8_pending_len - err_len;
                            self.utf8_pending
                                .copy_within(err_len..self.utf8_pending_len, 0);
                            self.utf8_pending_len = rem;
                        }
                        self.push_char('\u{FFFD}');
                    } else {
                        // Still an incomplete multi-byte prefix at end of this chunk.
                        self.utf8_pending[..total_len].copy_from_slice(&combined[..total_len]);
                        self.utf8_pending_len = total_len;
                        return;
                    }
                }
            }
        }

        // Fast path for the remaining slice.
        while !rest.is_empty() {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    self.push_str_chars(valid);
                    return;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&rest[..valid_up_to])
                            .expect("valid_up_to prefix is valid utf8");
                        self.push_str_chars(valid);
                    }
                    rest = &rest[valid_up_to..];
                    if let Some(err_len) = err.error_len() {
                        self.emit_invalid_utf8();
                        self.push_char('\u{FFFD}');
                        rest = &rest[err_len..];
                    } else {
                        let len = rest.len();
                        self.utf8_pending[..len].copy_from_slice(rest);
                        self.utf8_pending_len = len;
                        return;
                    }
                }
            }
        }
    }

    /// Produces a live auto-closed snapshot mid-stream without mutating parser state.
    ///
    /// Incomplete `<tag...`, `{expr...`, `---js...`, and start-of-line directive
    /// candidates remain withheld in anti-flicker pending buffers.
    #[must_use]
    pub fn snapshot(&self) -> IuiTree {
        let mut blocks = self.blocks.clone();
        let diagnostics = self.diagnostics.clone();
        let mut total_nodes = self.total_nodes;

        match &self.mode {
            OuterMode::Markdown(_) => {
                // Pending `:::ui` candidate is withheld for anti-flicker.
            }
            OuterMode::HtmlSandbox(html_state) => {
                if html_state.degraded {
                    let reason = html_state
                        .degraded_reason
                        .clone()
                        .unwrap_or_else(|| "MAX_SOURCE_IUI_BYTES_EXCEEDED".to_string());
                    let mut markdown = escape_markdown(&html_state.html);
                    if html_state.truncated {
                        markdown.push_str(" ... \\[truncated\\]");
                    }
                    blocks.push(IuiBlock::DegradedMarkdown { markdown, reason });
                } else {
                    blocks.push(IuiBlock::HtmlSandbox(HtmlSandboxBlock::new_static_default(
                        html_state.id.clone(),
                        html_state.title.clone(),
                        html_state.html.clone(),
                    )));
                }
            }
            OuterMode::Ui(ui) => {
                let mut ui_proj = ui.clone();
                // Project uncommitted text_buf if non-empty (without releasing pending <tag/{expr).
                if matches!(ui_proj.sub_mode, UiSubMode::Markup)
                    && !ui_proj.text_buf.is_empty()
                    && total_nodes < self.limits.max_nodes
                {
                    let next_is_expr = matches!(ui_proj.markup_state, MarkupState::PendingExpr(_));
                    let raw = std::mem::take(&mut ui_proj.text_buf);
                    if let Some(normalized) =
                        normalize_text_segment(&raw, ui_proj.prev_sibling_is_inline(), next_is_expr)
                    {
                        let id = ui_proj.next_node_id("#text", None);
                        ui_proj.push_node(IuiNode::Text {
                            id,
                            text: normalized,
                        });
                        total_nodes += 1;
                    }
                }
                let degraded_block = if ui_proj.degraded && !ui_proj.degraded_tail.is_empty() {
                    let reason = ui_proj
                        .degraded_reason
                        .clone()
                        .unwrap_or_else(|| "DEGRADED".to_string());
                    let mut md = escape_markdown(&ui_proj.degraded_tail);
                    if ui_proj.degraded_truncated {
                        md.push_str(" ... \\[truncated\\]");
                    }
                    Some(IuiBlock::DegradedMarkdown {
                        markdown: md,
                        reason,
                    })
                } else {
                    None
                };
                // Auto-close any open elements in projection.
                while let Some(elem) = ui_proj.open_stack.pop() {
                    let node = IuiNode::Element {
                        id: elem.id,
                        kind: elem.kind,
                        key: elem.key,
                        props: elem.props,
                        children: elem.children,
                        auto_closed: true,
                    };
                    ui_proj.push_node(node);
                }
                blocks.push(IuiBlock::Ui(IuiUiBlock {
                    id: ui_proj.id,
                    title: ui_proj.title,
                    states: ui_proj.states,
                    derived: ui_proj.derived,
                    handlers: ui_proj.handlers,
                    nodes: ui_proj.root_nodes,
                    closed: false,
                    degraded: ui_proj.degraded,
                }));
                if let Some(degraded_block) = degraded_block {
                    blocks.push(degraded_block);
                }
            }
        }

        IuiTree {
            blocks,
            diagnostics,
            sealed: false,
            total_nodes,
            source_bytes: self.source_bytes,
        }
    }

    /// Seals the stream at EOF, auto-closing any open blocks/tags and flushing
    /// pending buffers fail-closed.
    #[must_use]
    pub fn finish(mut self) -> IuiTree {
        if self.utf8_pending_len > 0 {
            self.utf8_pending_len = 0;
            self.emit_invalid_utf8();
            self.push_char('\u{FFFD}');
        }

        let mode = std::mem::replace(&mut self.mode, OuterMode::Markdown(MarkdownState::new()));
        match mode {
            OuterMode::Markdown(mut md) => {
                if let Some(buf) = md.directive_buf.take() {
                    if let Some(dir) = parse_ui_open_directive(&buf) {
                        // Opened a block right at EOF with no body.
                        if dir.is_html {
                            let id = dir.id.unwrap_or_else(|| self.next_block_id());
                            self.blocks.push(IuiBlock::HtmlSandbox(
                                HtmlSandboxBlock::new_static_default(id, dir.title, String::new()),
                            ));
                        } else {
                            let id = dir.id.unwrap_or_else(|| self.next_block_id());
                            self.push_diagnostic(
                                "UNCLOSED_UI_BLOCK",
                                "unclosed :::ui block sealed at EOF",
                                DiagnosticSeverity::Warning,
                                self.line,
                                self.col,
                            );
                            self.blocks.push(IuiBlock::Ui(IuiUiBlock {
                                id,
                                title: dir.title,
                                states: Vec::new(),
                                derived: Vec::new(),
                                handlers: Vec::new(),
                                nodes: Vec::new(),
                                closed: false,
                                degraded: false,
                            }));
                        }
                    } else {
                        self.append_markdown(&buf);
                    }
                }
            }
            OuterMode::HtmlSandbox(mut html_state) => {
                let mut closed = false;
                if let Some(cand) = html_state.line_candidate.take() {
                    if trim_line_ws(&cand) == ":::" {
                        closed = true;
                    } else {
                        self.append_html_text(&mut html_state, &cand);
                    }
                }
                if !closed {
                    self.push_diagnostic(
                        "UNCLOSED_HTML_BLOCK",
                        "unclosed :::ui html block sealed at EOF",
                        DiagnosticSeverity::Warning,
                        self.line,
                        self.col,
                    );
                }
                self.finalize_html_block(html_state);
            }
            OuterMode::Ui(mut ui) => {
                let closed = self.finish_ui_block_at_eof(&mut ui);
                self.finalize_ui_block(*ui, closed);
            }
        }

        IuiTree {
            blocks: self.blocks,
            diagnostics: self.diagnostics,
            sealed: true,
            total_nodes: self.total_nodes,
            source_bytes: self.source_bytes,
        }
    }

    fn push_str_chars(&mut self, s: &str) {
        for ch in s.chars() {
            self.push_char(ch);
        }
    }

    fn push_char(&mut self, ch: char) {
        let mode = std::mem::replace(&mut self.mode, OuterMode::Markdown(MarkdownState::new()));
        self.mode = match mode {
            OuterMode::Markdown(md) => self.step_markdown(md, ch),
            OuterMode::HtmlSandbox(html) => self.step_html_sandbox(html, ch),
            OuterMode::Ui(ui) => self.step_ui(*ui, ch),
        };

        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
    }

    fn next_block_id(&mut self) -> String {
        let id = format!("block_{}", self.block_counter);
        self.block_counter += 1;
        id
    }

    fn emit_invalid_utf8(&mut self) {
        self.push_diagnostic(
            "INVALID_UTF8",
            "invalid UTF-8 byte sequence replaced with U+FFFD",
            DiagnosticSeverity::Error,
            self.line,
            self.col,
        );
    }

    fn push_diagnostic(
        &mut self,
        code: &str,
        message: impl Into<String>,
        severity: DiagnosticSeverity,
        line: usize,
        col: usize,
    ) {
        if self.diagnostics.len() < self.limits.max_diagnostics {
            self.diagnostics.push(IuiDiagnostic {
                code: code.to_string(),
                message: message.into(),
                severity,
                line,
                col,
            });
        }
    }

    fn append_markdown(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(IuiBlock::Markdown(existing)) = self.blocks.last_mut() {
            existing.push_str(text);
        } else {
            self.blocks.push(IuiBlock::Markdown(text.to_string()));
        }
    }

    fn append_markdown_char(&mut self, ch: char) {
        if let Some(IuiBlock::Markdown(existing)) = self.blocks.last_mut() {
            existing.push(ch);
        } else {
            let mut s = String::new();
            s.push(ch);
            self.blocks.push(IuiBlock::Markdown(s));
        }
    }

    fn step_markdown(&mut self, mut md: MarkdownState, ch: char) -> OuterMode {
        // Handle active `:::ui...` start-of-line candidate buffer.
        if let Some(mut buf) = md.directive_buf.take() {
            if ch == '\n' {
                if let Some(dir) = parse_ui_open_directive(&buf) {
                    return self.open_directive_block(dir, buf.len() + 1);
                }
                self.append_markdown(&buf);
                self.append_markdown_char('\n');
                md.line_prefix = MdLinePrefix::Start { spaces: 0 };
                return OuterMode::Markdown(md);
            }

            buf.push(ch);
            if is_valid_md_directive_prefix(&buf, self.limits.max_pending_tag_bytes) {
                md.directive_buf = Some(buf);
                return OuterMode::Markdown(md);
            }

            // No longer matches `:::ui` — flush directly to Markdown.
            self.append_markdown(&buf);
            md.line_prefix = MdLinePrefix::Body;
            return OuterMode::Markdown(md);
        }

        // Start-of-line `:::ui` trigger (only outside fenced code blocks, at col 1).
        if md.code_fence.is_none()
            && matches!(md.line_prefix, MdLinePrefix::Start { spaces: 0 })
            && ch == ':'
        {
            md.directive_buf = Some(String::from(":"));
            return OuterMode::Markdown(md);
        }

        // Plain Markdown fast path: emit char immediately and update code fence tracker.
        self.append_markdown_char(ch);
        update_md_fence_state(&mut md, ch);
        OuterMode::Markdown(md)
    }

    fn open_directive_block(&mut self, dir: UiOpenDirective, header_bytes: usize) -> OuterMode {
        let id = dir.id.unwrap_or_else(|| self.next_block_id());
        self.ui_source_bytes = self.ui_source_bytes.saturating_add(header_bytes);
        let over_limit = self.check_ui_source_limit();

        if dir.is_html {
            let mut state = HtmlSandboxState {
                id,
                title: dir.title,
                html: String::new(),
                at_line_start: true,
                line_candidate: None,
                degraded: over_limit,
                degraded_reason: over_limit.then(|| "MAX_SOURCE_IUI_BYTES_EXCEEDED".to_string()),
                truncated: false,
            };
            if over_limit {
                state.degraded = true;
            }
            OuterMode::HtmlSandbox(state)
        } else {
            let root_id = IuiNodeId::from_fnv1a(&[b"block", id.as_bytes()]);
            let mut state = UiBlockState {
                id,
                title: dir.title,
                root_id,
                root_nodes: Vec::new(),
                root_kind_counts: BTreeMap::new(),
                root_key_counts: BTreeMap::new(),
                states: Vec::new(),
                derived: Vec::new(),
                handlers: Vec::new(),
                open_stack: Vec::new(),
                sub_mode: if over_limit {
                    UiSubMode::Degraded
                } else {
                    UiSubMode::Markup
                },
                at_line_start: true,
                line_candidate: None,
                text_buf: String::new(),
                markup_state: MarkupState::Text,
                degraded: over_limit,
                degraded_tail: String::new(),
                degraded_reason: over_limit.then(|| "MAX_SOURCE_IUI_BYTES_EXCEEDED".to_string()),
                degraded_truncated: false,
            };
            if over_limit {
                state.degraded = true;
            }
            OuterMode::Ui(Box::new(state))
        }
    }

    fn check_ui_source_limit(&mut self) -> bool {
        if self.ui_source_bytes > self.limits.max_source_bytes {
            if !self.source_limit_exceeded {
                self.source_limit_exceeded = true;
                self.push_diagnostic(
                    "MAX_SOURCE_IUI_BYTES_EXCEEDED",
                    format!(
                        "IUI source exceeded limit of {} bytes",
                        self.limits.max_source_bytes
                    ),
                    DiagnosticSeverity::Error,
                    self.line,
                    self.col,
                );
            }
            true
        } else {
            false
        }
    }

    fn append_html_text(&self, state: &mut HtmlSandboxState, text: &str) {
        if state.html.len() >= self.limits.max_source_bytes {
            state.truncated = true;
            return;
        }
        let remaining = self.limits.max_source_bytes - state.html.len();
        if text.len() <= remaining {
            state.html.push_str(text);
        } else {
            let mut end = remaining;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            state.html.push_str(&text[..end]);
            state.truncated = true;
        }
    }

    fn step_html_sandbox(&mut self, mut state: HtmlSandboxState, ch: char) -> OuterMode {
        self.ui_source_bytes = self.ui_source_bytes.saturating_add(ch.len_utf8());
        if self.check_ui_source_limit() && !state.degraded {
            state.degraded = true;
            state.degraded_reason = Some("MAX_SOURCE_IUI_BYTES_EXCEEDED".to_string());
        }

        if let Some(mut cand) = state.line_candidate.take() {
            if ch == '\n' {
                if trim_line_ws(&cand) == ":::" {
                    self.finalize_html_block(state);
                    return OuterMode::Markdown(MarkdownState::new());
                }
                self.append_html_text(&mut state, &cand);
                self.append_html_text(&mut state, "\n");
                state.at_line_start = true;
                return OuterMode::HtmlSandbox(state);
            }
            cand.push(ch);
            if is_closing_colon_candidate(&cand) {
                state.line_candidate = Some(cand);
                return OuterMode::HtmlSandbox(state);
            }
            self.append_html_text(&mut state, &cand);
            state.at_line_start = false;
            return OuterMode::HtmlSandbox(state);
        }

        if state.at_line_start && ch == ':' {
            state.line_candidate = Some(String::from(":"));
            return OuterMode::HtmlSandbox(state);
        }

        let mut buf = [0_u8; 4];
        self.append_html_text(&mut state, ch.encode_utf8(&mut buf));
        state.at_line_start = ch == '\n';
        OuterMode::HtmlSandbox(state)
    }

    fn finalize_html_block(&mut self, state: HtmlSandboxState) {
        if state.degraded {
            let reason = state
                .degraded_reason
                .unwrap_or_else(|| "MAX_SOURCE_IUI_BYTES_EXCEEDED".to_string());
            let mut markdown = escape_markdown(&state.html);
            if state.truncated {
                markdown.push_str(" ... \\[truncated\\]");
            }
            self.blocks
                .push(IuiBlock::DegradedMarkdown { markdown, reason });
        } else {
            self.blocks
                .push(IuiBlock::HtmlSandbox(HtmlSandboxBlock::new_static_default(
                    state.id,
                    state.title,
                    state.html,
                )));
        }
    }

    fn step_ui(&mut self, mut ui: UiBlockState, ch: char) -> OuterMode {
        self.ui_source_bytes = self.ui_source_bytes.saturating_add(ch.len_utf8());
        if self.check_ui_source_limit() && !matches!(ui.sub_mode, UiSubMode::Degraded) {
            self.enter_ui_degraded(&mut ui, "MAX_SOURCE_IUI_BYTES_EXCEEDED");
        }

        match ui.sub_mode {
            UiSubMode::Degraded => {
                if let Some(mut cand) = ui.line_candidate.take() {
                    if ch == '\n' {
                        if trim_line_ws(&cand) == ":::" {
                            self.finalize_ui_block(ui, true);
                            return OuterMode::Markdown(MarkdownState::new());
                        }
                        self.append_degraded_tail(&mut ui, &cand);
                        self.append_degraded_tail(&mut ui, "\n");
                        ui.at_line_start = true;
                        return OuterMode::Ui(Box::new(ui));
                    }
                    cand.push(ch);
                    if is_closing_colon_candidate(&cand) {
                        ui.line_candidate = Some(cand);
                        return OuterMode::Ui(Box::new(ui));
                    }
                    self.append_degraded_tail(&mut ui, &cand);
                    ui.at_line_start = false;
                    return OuterMode::Ui(Box::new(ui));
                }

                if ui.at_line_start && ch == ':' {
                    ui.line_candidate = Some(String::from(":"));
                    return OuterMode::Ui(Box::new(ui));
                }
                let mut buf = [0_u8; 4];
                self.append_degraded_tail(&mut ui, ch.encode_utf8(&mut buf));
                ui.at_line_start = ch == '\n';
                OuterMode::Ui(Box::new(ui))
            }
            UiSubMode::LogicFence(_) => self.step_ui_logic_fence(ui, ch),
            UiSubMode::Markup => self.step_ui_markup(ui, ch),
        }
    }

    fn step_ui_logic_fence(&mut self, mut ui: UiBlockState, ch: char) -> OuterMode {
        let UiSubMode::LogicFence(mut fence) =
            std::mem::replace(&mut ui.sub_mode, UiSubMode::Markup)
        else {
            unreachable!()
        };

        if let Some(mut cand) = fence.line_candidate.take() {
            if ch == '\n' {
                let trimmed = trim_line_ws(&cand);
                if trimmed == "---" {
                    self.parse_and_attach_logic(&mut ui, &fence.buf, fence.start_line);
                    ui.sub_mode = UiSubMode::Markup;
                    ui.at_line_start = true;
                    return OuterMode::Ui(Box::new(ui));
                }
                if trimmed == ":::" {
                    self.push_diagnostic(
                        "UNCLOSED_LOGIC_FENCE",
                        "---js logic fence closed implicitly by :::",
                        DiagnosticSeverity::Warning,
                        self.line,
                        self.col,
                    );
                    self.parse_and_attach_logic(&mut ui, &fence.buf, fence.start_line);
                    self.finalize_ui_block(ui, true);
                    return OuterMode::Markdown(MarkdownState::new());
                }
                fence.buf.push_str(&cand);
                fence.buf.push('\n');
                fence.at_line_start = true;
                ui.sub_mode = UiSubMode::LogicFence(fence);
                return OuterMode::Ui(Box::new(ui));
            }
            cand.push(ch);
            if is_logic_fence_line_candidate(&cand) {
                fence.line_candidate = Some(cand);
                ui.sub_mode = UiSubMode::LogicFence(fence);
                return OuterMode::Ui(Box::new(ui));
            }
            fence.buf.push_str(&cand);
            fence.at_line_start = false;
            ui.sub_mode = UiSubMode::LogicFence(fence);
            return OuterMode::Ui(Box::new(ui));
        }

        if fence.at_line_start && (ch == '-' || ch == ':') {
            fence.line_candidate = Some(ch.to_string());
            ui.sub_mode = UiSubMode::LogicFence(fence);
            return OuterMode::Ui(Box::new(ui));
        }

        fence.buf.push(ch);
        fence.at_line_start = ch == '\n';
        ui.sub_mode = UiSubMode::LogicFence(fence);
        OuterMode::Ui(Box::new(ui))
    }

    fn step_ui_markup(&mut self, mut ui: UiBlockState, ch: char) -> OuterMode {
        // Active start-of-line directive candidate (`:::`, `---js`, `---`).
        if let Some(mut cand) = ui.line_candidate.take() {
            if ch == '\n' {
                let trimmed = trim_line_ws(&cand);
                if trimmed == ":::" {
                    self.flush_ui_text(&mut ui, false);
                    self.finalize_ui_block(ui, true);
                    return OuterMode::Markdown(MarkdownState::new());
                }
                if trimmed == "---js" {
                    self.flush_ui_text(&mut ui, false);
                    ui.sub_mode = UiSubMode::LogicFence(LogicFenceState {
                        buf: String::new(),
                        start_line: self.line + 1,
                        at_line_start: true,
                        line_candidate: None,
                    });
                    ui.at_line_start = true;
                    return OuterMode::Ui(Box::new(ui));
                }
                if trimmed == "---" {
                    self.flush_ui_text(&mut ui, false);
                    self.emit_divider_node(&mut ui);
                    ui.at_line_start = true;
                    return OuterMode::Ui(Box::new(ui));
                }
                ui.at_line_start = false;
                for c in cand.chars() {
                    self.feed_ui_markup_char(&mut ui, c);
                    if matches!(ui.sub_mode, UiSubMode::Degraded) {
                        return OuterMode::Ui(Box::new(ui));
                    }
                }
                self.feed_ui_markup_char(&mut ui, '\n');
                ui.at_line_start = true;
                return OuterMode::Ui(Box::new(ui));
            }

            cand.push(ch);
            if is_ui_markup_line_candidate(&cand) {
                ui.line_candidate = Some(cand);
                return OuterMode::Ui(Box::new(ui));
            }

            // Candidate broken: replay through normal markup scanner.
            ui.at_line_start = false;
            for c in cand.chars() {
                self.feed_ui_markup_char(&mut ui, c);
                if matches!(ui.sub_mode, UiSubMode::Degraded) {
                    return OuterMode::Ui(Box::new(ui));
                }
            }
            return OuterMode::Ui(Box::new(ui));
        }

        // Start-of-line check (only in plain text state, not inside pending `<...` or `{...`).
        if ui.at_line_start
            && matches!(ui.markup_state, MarkupState::Text)
            && (ch == ':' || ch == '-')
        {
            ui.line_candidate = Some(ch.to_string());
            return OuterMode::Ui(Box::new(ui));
        }

        self.feed_ui_markup_char(&mut ui, ch);
        ui.at_line_start = ch == '\n';
        OuterMode::Ui(Box::new(ui))
    }

    fn feed_ui_markup_char(&mut self, ui: &mut UiBlockState, ch: char) {
        if matches!(ui.sub_mode, UiSubMode::Degraded) {
            let mut buf = [0_u8; 4];
            self.append_degraded_tail(ui, ch.encode_utf8(&mut buf));
            return;
        }

        let state = std::mem::replace(&mut ui.markup_state, MarkupState::Text);
        match state {
            MarkupState::Text => match ch {
                '<' => {
                    ui.markup_state = MarkupState::PendingTag(TagScanState {
                        buf: String::from("<"),
                        confirmed_tag: false,
                        quote: None,
                        escaped: false,
                        brace_depth: 0,
                        start_line: self.line,
                        start_col: self.col,
                    });
                }
                '{' => {
                    self.flush_ui_text(ui, true);
                    if matches!(ui.sub_mode, UiSubMode::Degraded) {
                        self.append_degraded_tail(ui, "{");
                        return;
                    }
                    ui.markup_state = MarkupState::PendingExpr(ExprScanState {
                        buf: String::from("{"),
                        quote: None,
                        escaped: false,
                        brace_depth: 1,
                        start_line: self.line,
                        start_col: self.col,
                    });
                }
                other => {
                    ui.text_buf.push(other);
                }
            },
            MarkupState::PendingTag(mut tag) => {
                if !tag.confirmed_tag {
                    if ch.is_ascii_alphabetic() || ch == '/' || ch == '!' {
                        // Confirmed tag opening: flush preceding text now.
                        self.flush_ui_text(ui, false);
                        if matches!(ui.sub_mode, UiSubMode::Degraded) {
                            self.append_degraded_tail(ui, "<");
                            let mut b = [0_u8; 4];
                            self.append_degraded_tail(ui, ch.encode_utf8(&mut b));
                            return;
                        }
                        tag.confirmed_tag = true;
                        tag.buf.push(ch);
                        ui.markup_state = MarkupState::PendingTag(tag);
                        return;
                    }
                    // Not a tag (e.g., `a < 5`): treat `<` and `ch` as literal text.
                    ui.text_buf.push('<');
                    if ch == '<' {
                        ui.markup_state = MarkupState::PendingTag(TagScanState {
                            buf: String::from("<"),
                            confirmed_tag: false,
                            quote: None,
                            escaped: false,
                            brace_depth: 0,
                            start_line: self.line,
                            start_col: self.col,
                        });
                    } else if ch == '{' {
                        self.flush_ui_text(ui, true);
                        if matches!(ui.sub_mode, UiSubMode::Degraded) {
                            self.append_degraded_tail(ui, "{");
                            return;
                        }
                        ui.markup_state = MarkupState::PendingExpr(ExprScanState {
                            buf: String::from("{"),
                            quote: None,
                            escaped: false,
                            brace_depth: 1,
                            start_line: self.line,
                            start_col: self.col,
                        });
                    } else {
                        ui.text_buf.push(ch);
                    }
                    return;
                }

                tag.buf.push(ch);
                if tag.buf.len() > self.limits.max_pending_tag_bytes {
                    self.push_diagnostic(
                        "PENDING_TAG_OVERFLOW",
                        format!(
                            "pending tag exceeded limit of {} bytes",
                            self.limits.max_pending_tag_bytes
                        ),
                        DiagnosticSeverity::Error,
                        tag.start_line,
                        tag.start_col,
                    );
                    self.emit_escaped_markdown_node(ui, &tag.buf, "PENDING_TAG_OVERFLOW");
                    return;
                }

                if let Some(q) = tag.quote {
                    if tag.escaped {
                        tag.escaped = false;
                    } else if ch == '\\' {
                        tag.escaped = true;
                    } else if ch == q {
                        tag.quote = None;
                    }
                    ui.markup_state = MarkupState::PendingTag(tag);
                    return;
                }

                match ch {
                    '"' | '\'' => {
                        tag.quote = Some(ch);
                        ui.markup_state = MarkupState::PendingTag(tag);
                    }
                    '`' if tag.brace_depth > 0 => {
                        tag.quote = Some('`');
                        ui.markup_state = MarkupState::PendingTag(tag);
                    }
                    '{' => {
                        tag.brace_depth += 1;
                        ui.markup_state = MarkupState::PendingTag(tag);
                    }
                    '}' => {
                        tag.brace_depth = tag.brace_depth.saturating_sub(1);
                        ui.markup_state = MarkupState::PendingTag(tag);
                    }
                    '>' if tag.brace_depth == 0 => {
                        self.process_completed_tag(ui, &tag.buf, tag.start_line, tag.start_col);
                    }
                    _ => {
                        ui.markup_state = MarkupState::PendingTag(tag);
                    }
                }
            }
            MarkupState::PendingExpr(mut expr) => {
                expr.buf.push(ch);
                if expr.buf.len() > self.limits.max_pending_tag_bytes {
                    self.push_diagnostic(
                        "PENDING_TAG_OVERFLOW",
                        format!(
                            "pending expression exceeded limit of {} bytes",
                            self.limits.max_pending_tag_bytes
                        ),
                        DiagnosticSeverity::Error,
                        expr.start_line,
                        expr.start_col,
                    );
                    self.emit_escaped_markdown_node(ui, &expr.buf, "PENDING_TAG_OVERFLOW");
                    return;
                }

                if let Some(q) = expr.quote {
                    if expr.escaped {
                        expr.escaped = false;
                    } else if ch == '\\' {
                        expr.escaped = true;
                    } else if ch == q {
                        expr.quote = None;
                    }
                    ui.markup_state = MarkupState::PendingExpr(expr);
                    return;
                }

                match ch {
                    '"' | '\'' | '`' => {
                        expr.quote = Some(ch);
                        ui.markup_state = MarkupState::PendingExpr(expr);
                    }
                    '{' => {
                        expr.brace_depth += 1;
                        ui.markup_state = MarkupState::PendingExpr(expr);
                    }
                    '}' => {
                        expr.brace_depth = expr.brace_depth.saturating_sub(1);
                        if expr.brace_depth == 0 {
                            let inner = expr.buf[1..expr.buf.len() - 1].trim();
                            // Ignore empty `{}` or JSX block comments `{/* ... */}`.
                            if !inner.is_empty()
                                && !(inner.starts_with("/*") && inner.ends_with("*/"))
                            {
                                self.emit_expr_text_node(ui, inner);
                            }
                        } else {
                            ui.markup_state = MarkupState::PendingExpr(expr);
                        }
                    }
                    _ => {
                        ui.markup_state = MarkupState::PendingExpr(expr);
                    }
                }
            }
        }
    }

    fn enter_ui_degraded(&mut self, ui: &mut UiBlockState, reason: &str) {
        ui.degraded = true;
        if ui.degraded_reason.is_none() {
            ui.degraded_reason = Some(reason.to_string());
        }
        // Preserve any uncommitted buffers in the degraded tail.
        if !ui.text_buf.is_empty() {
            let text = std::mem::take(&mut ui.text_buf);
            self.append_degraded_tail(ui, &text);
        }
        match std::mem::replace(&mut ui.markup_state, MarkupState::Text) {
            MarkupState::Text => {}
            MarkupState::PendingTag(tag) => self.append_degraded_tail(ui, &tag.buf),
            MarkupState::PendingExpr(expr) => self.append_degraded_tail(ui, &expr.buf),
        }
        ui.sub_mode = UiSubMode::Degraded;
    }

    fn append_degraded_tail(&self, ui: &mut UiBlockState, text: &str) {
        if ui.degraded_tail.len() >= self.limits.max_source_bytes {
            ui.degraded_truncated = true;
            return;
        }
        let remaining = self.limits.max_source_bytes - ui.degraded_tail.len();
        if text.len() <= remaining {
            ui.degraded_tail.push_str(text);
        } else {
            let mut end = remaining;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            ui.degraded_tail.push_str(&text[..end]);
            ui.degraded_truncated = true;
        }
    }

    fn ensure_node_budget(&mut self, ui: &mut UiBlockState, raw_on_overflow: &str) -> bool {
        if self.total_nodes < self.limits.max_nodes {
            return true;
        }
        self.push_diagnostic(
            "MAX_NODES_EXCEEDED",
            format!("node count exceeded limit of {}", self.limits.max_nodes),
            DiagnosticSeverity::Error,
            self.line,
            self.col,
        );
        self.enter_ui_degraded(ui, "MAX_NODES_EXCEEDED");
        self.append_degraded_tail(ui, raw_on_overflow);
        false
    }

    fn flush_ui_text(&mut self, ui: &mut UiBlockState, next_is_expr: bool) {
        if ui.text_buf.is_empty() {
            return;
        }
        let raw = std::mem::take(&mut ui.text_buf);
        let prev_inline = ui.prev_sibling_is_inline();
        let Some(normalized) = normalize_text_segment(&raw, prev_inline, next_is_expr) else {
            return;
        };
        if !self.ensure_node_budget(ui, &normalized) {
            return;
        }
        let id = ui.next_node_id("#text", None);
        ui.push_node(IuiNode::Text {
            id,
            text: normalized,
        });
        self.total_nodes += 1;
    }

    fn emit_expr_text_node(&mut self, ui: &mut UiBlockState, expr: &str) {
        if !self.ensure_node_budget(ui, &format!("{{{expr}}}")) {
            return;
        }
        let id = ui.next_node_id("#expr", None);
        ui.push_node(IuiNode::ExprText {
            id,
            expr: expr.to_string(),
        });
        self.total_nodes += 1;
    }

    fn emit_divider_node(&mut self, ui: &mut UiBlockState) {
        if !self.ensure_node_budget(ui, "---") {
            return;
        }
        if ui.open_stack.len() + 1 > self.limits.max_depth {
            self.push_diagnostic(
                "MAX_DEPTH_EXCEEDED",
                format!("element depth exceeded limit of {}", self.limits.max_depth),
                DiagnosticSeverity::Error,
                self.line,
                self.col,
            );
            self.emit_escaped_markdown_node(ui, "---", "MAX_DEPTH_EXCEEDED");
            return;
        }
        let id = ui.next_node_id(PrimitiveKind::Divider.as_tag_name(), None);
        ui.push_node(IuiNode::Element {
            id,
            kind: PrimitiveKind::Divider,
            key: None,
            props: BTreeMap::new(),
            children: Vec::new(),
            auto_closed: false,
        });
        self.total_nodes += 1;
    }

    fn emit_escaped_markdown_node(&mut self, ui: &mut UiBlockState, raw: &str, reason: &str) {
        if !self.ensure_node_budget(ui, raw) {
            return;
        }
        let id = ui.next_node_id("#escaped", None);
        ui.push_node(IuiNode::EscapedMarkdown {
            id,
            markdown: escape_markdown(raw),
            reason: reason.to_string(),
        });
        self.total_nodes += 1;
    }

    fn process_completed_tag(
        &mut self,
        ui: &mut UiBlockState,
        raw_tag: &str,
        start_line: usize,
        start_col: usize,
    ) {
        let inner = raw_tag[1..raw_tag.len() - 1].trim();
        if inner.is_empty() {
            self.push_diagnostic(
                "MALFORMED_TAG",
                "empty tag <>",
                DiagnosticSeverity::Error,
                start_line,
                start_col,
            );
            self.emit_escaped_markdown_node(ui, raw_tag, "MALFORMED_TAG");
            return;
        }

        // Closing tag: `</Name>`
        if let Some(rest) = inner.strip_prefix('/') {
            let name = rest.trim();
            if PrimitiveKind::from_tag_name(name).is_none() {
                self.push_diagnostic(
                    "UNKNOWN_OR_FORBIDDEN_TAG",
                    format!("unknown or forbidden closing tag </{name}>"),
                    DiagnosticSeverity::Error,
                    start_line,
                    start_col,
                );
                self.emit_escaped_markdown_node(ui, raw_tag, "UNKNOWN_OR_FORBIDDEN_TAG");
                return;
            }

            if let Some(match_idx) = ui
                .open_stack
                .iter()
                .rposition(|elem| elem.kind.as_tag_name() == name)
            {
                // Auto-close any unclosed inner elements before closing the matched ancestor.
                while ui.open_stack.len() - 1 > match_idx {
                    let unclosed = ui.open_stack.pop().expect("stack non-empty");
                    self.push_diagnostic(
                        "AUTO_CLOSED_TAG",
                        format!(
                            "auto-closed <{}> before </{name}>",
                            unclosed.kind.as_tag_name()
                        ),
                        DiagnosticSeverity::Warning,
                        start_line,
                        start_col,
                    );
                    let node = IuiNode::Element {
                        id: unclosed.id,
                        kind: unclosed.kind,
                        key: unclosed.key,
                        props: unclosed.props,
                        children: unclosed.children,
                        auto_closed: true,
                    };
                    ui.push_node(node);
                }
                let matched = ui.open_stack.pop().expect("matched element on stack");
                let node = IuiNode::Element {
                    id: matched.id,
                    kind: matched.kind,
                    key: matched.key,
                    props: matched.props,
                    children: matched.children,
                    auto_closed: false,
                };
                ui.push_node(node);
            } else {
                self.push_diagnostic(
                    "UNMATCHED_CLOSING_TAG",
                    format!("unmatched closing tag </{name}>"),
                    DiagnosticSeverity::Warning,
                    start_line,
                    start_col,
                );
                self.emit_escaped_markdown_node(ui, raw_tag, "UNMATCHED_CLOSING_TAG");
            }
            return;
        }

        // Opening or self-closing tag.
        let (body, self_closing) = if let Some(stripped) = inner.strip_suffix('/') {
            (stripped.trim_end(), true)
        } else {
            (inner, false)
        };

        let name_end = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':'))
            .unwrap_or(body.len());
        let tag_name = &body[..name_end];
        let attrs_src = &body[name_end..];

        let Some(kind) = PrimitiveKind::from_tag_name(tag_name) else {
            self.push_diagnostic(
                "UNKNOWN_OR_FORBIDDEN_TAG",
                format!("unknown or forbidden tag <{tag_name}>"),
                DiagnosticSeverity::Error,
                start_line,
                start_col,
            );
            self.emit_escaped_markdown_node(ui, raw_tag, "UNKNOWN_OR_FORBIDDEN_TAG");
            return;
        };

        let parsed = match parse_tag_props(attrs_src, self.limits.max_props_per_node) {
            Ok(parsed) => parsed,
            Err(PropParseError::ForbiddenProp(prop_name)) => {
                self.push_diagnostic(
                    "FORBIDDEN_PROP",
                    format!("forbidden property `{prop_name}` on <{tag_name}>"),
                    DiagnosticSeverity::Error,
                    start_line,
                    start_col,
                );
                self.emit_escaped_markdown_node(ui, raw_tag, "FORBIDDEN_PROP");
                return;
            }
            Err(PropParseError::MaxPropsExceeded) => {
                self.push_diagnostic(
                    "MAX_PROPS_EXCEEDED",
                    format!(
                        "<{tag_name}> exceeded limit of {} properties",
                        self.limits.max_props_per_node
                    ),
                    DiagnosticSeverity::Error,
                    start_line,
                    start_col,
                );
                self.emit_escaped_markdown_node(ui, raw_tag, "MAX_PROPS_EXCEEDED");
                return;
            }
            Err(PropParseError::Malformed(msg)) => {
                self.push_diagnostic(
                    "MALFORMED_TAG",
                    format!("malformed attributes on <{tag_name}>: {msg}"),
                    DiagnosticSeverity::Error,
                    start_line,
                    start_col,
                );
                self.emit_escaped_markdown_node(ui, raw_tag, "MALFORMED_TAG");
                return;
            }
        };

        if !self.ensure_node_budget(ui, raw_tag) {
            return;
        }

        if ui.open_stack.len() + 1 > self.limits.max_depth {
            self.push_diagnostic(
                "MAX_DEPTH_EXCEEDED",
                format!(
                    "<{tag_name}> exceeded maximum nesting depth of {}",
                    self.limits.max_depth
                ),
                DiagnosticSeverity::Error,
                start_line,
                start_col,
            );
            self.emit_escaped_markdown_node(ui, raw_tag, "MAX_DEPTH_EXCEEDED");
            return;
        }

        let id = ui.next_node_id(kind.as_tag_name(), parsed.key.as_deref());
        self.total_nodes += 1;

        if self_closing {
            ui.push_node(IuiNode::Element {
                id,
                kind,
                key: parsed.key,
                props: parsed.props,
                children: Vec::new(),
                auto_closed: false,
            });
        } else {
            ui.open_stack.push(OpenElement {
                id,
                kind,
                key: parsed.key,
                props: parsed.props,
                children: Vec::new(),
                kind_counts: BTreeMap::new(),
                key_counts: BTreeMap::new(),
            });
        }
    }

    fn finish_ui_block_at_eof(&mut self, ui: &mut UiBlockState) -> bool {
        match std::mem::replace(&mut ui.sub_mode, UiSubMode::Markup) {
            UiSubMode::Degraded => {
                if let Some(cand) = ui.line_candidate.take() {
                    if trim_line_ws(&cand) == ":::" {
                        return true;
                    }
                    self.append_degraded_tail(ui, &cand);
                }
                false
            }
            UiSubMode::LogicFence(mut fence) => {
                let mut closed = false;
                if let Some(cand) = fence.line_candidate.take() {
                    let trimmed = trim_line_ws(&cand);
                    if trimmed == "---" {
                        self.parse_and_attach_logic(ui, &fence.buf, fence.start_line);
                        self.push_diagnostic(
                            "UNCLOSED_UI_BLOCK",
                            "unclosed :::ui block sealed at EOF",
                            DiagnosticSeverity::Warning,
                            self.line,
                            self.col,
                        );
                        return false;
                    }
                    if trimmed == ":::" {
                        closed = true;
                    } else {
                        fence.buf.push_str(&cand);
                    }
                }
                self.push_diagnostic(
                    "UNCLOSED_LOGIC_FENCE",
                    "unclosed ---js logic fence sealed at EOF",
                    DiagnosticSeverity::Warning,
                    self.line,
                    self.col,
                );
                self.parse_and_attach_logic(ui, &fence.buf, fence.start_line);
                if !closed {
                    self.push_diagnostic(
                        "UNCLOSED_UI_BLOCK",
                        "unclosed :::ui block sealed at EOF",
                        DiagnosticSeverity::Warning,
                        self.line,
                        self.col,
                    );
                }
                closed
            }
            UiSubMode::Markup => {
                let mut closed = false;
                if let Some(cand) = ui.line_candidate.take() {
                    let trimmed = trim_line_ws(&cand);
                    if trimmed == ":::" {
                        closed = true;
                    } else if trimmed == "---" {
                        self.flush_ui_text(ui, false);
                        self.emit_divider_node(ui);
                    } else if trimmed == "---js" {
                        self.flush_ui_text(ui, false);
                        self.push_diagnostic(
                            "UNCLOSED_LOGIC_FENCE",
                            "unclosed ---js logic fence sealed at EOF",
                            DiagnosticSeverity::Warning,
                            self.line,
                            self.col,
                        );
                    } else {
                        for c in cand.chars() {
                            self.feed_ui_markup_char(ui, c);
                        }
                    }
                }

                // Flush any remaining pending tag/expr fail-closed.
                match std::mem::replace(&mut ui.markup_state, MarkupState::Text) {
                    MarkupState::Text => {
                        self.flush_ui_text(ui, false);
                    }
                    MarkupState::PendingTag(tag) => {
                        self.flush_ui_text(ui, false);
                        self.push_diagnostic(
                            "UNCLOSED_TAG_AT_EOF",
                            "unclosed tag degraded fail-closed at EOF",
                            DiagnosticSeverity::Warning,
                            tag.start_line,
                            tag.start_col,
                        );
                        self.emit_escaped_markdown_node(ui, &tag.buf, "UNCLOSED_TAG_AT_EOF");
                    }
                    MarkupState::PendingExpr(expr) => {
                        self.flush_ui_text(ui, false);
                        self.push_diagnostic(
                            "UNCLOSED_EXPR_AT_EOF",
                            "unclosed expression degraded fail-closed at EOF",
                            DiagnosticSeverity::Warning,
                            expr.start_line,
                            expr.start_col,
                        );
                        self.emit_escaped_markdown_node(ui, &expr.buf, "UNCLOSED_EXPR_AT_EOF");
                    }
                }

                if !closed {
                    self.push_diagnostic(
                        "UNCLOSED_UI_BLOCK",
                        "unclosed :::ui block sealed at EOF",
                        DiagnosticSeverity::Warning,
                        self.line,
                        self.col,
                    );
                }
                closed
            }
        }
    }

    fn finalize_ui_block(&mut self, mut ui: UiBlockState, closed: bool) {
        let degraded_block = if ui.degraded && !ui.degraded_tail.is_empty() {
            let reason = ui
                .degraded_reason
                .clone()
                .unwrap_or_else(|| "DEGRADED".to_string());
            let mut md = escape_markdown(&ui.degraded_tail);
            if ui.degraded_truncated {
                md.push_str(" ... \\[truncated\\]");
            }
            Some(IuiBlock::DegradedMarkdown {
                markdown: md,
                reason,
            })
        } else {
            None
        };

        while let Some(unclosed) = ui.open_stack.pop() {
            self.push_diagnostic(
                "AUTO_CLOSED_TAG",
                format!(
                    "auto-closed <{}> on block close",
                    unclosed.kind.as_tag_name()
                ),
                DiagnosticSeverity::Warning,
                self.line,
                self.col,
            );
            let node = IuiNode::Element {
                id: unclosed.id,
                kind: unclosed.kind,
                key: unclosed.key,
                props: unclosed.props,
                children: unclosed.children,
                auto_closed: true,
            };
            ui.push_node(node);
        }

        self.blocks.push(IuiBlock::Ui(IuiUiBlock {
            id: ui.id,
            title: ui.title,
            states: ui.states,
            derived: ui.derived,
            handlers: ui.handlers,
            nodes: ui.root_nodes,
            closed,
            degraded: ui.degraded,
        }));

        if let Some(degraded_block) = degraded_block {
            self.blocks.push(degraded_block);
        }
    }

    fn parse_and_attach_logic(&mut self, ui: &mut UiBlockState, source: &str, start_line: usize) {
        let statements = split_logic_statements(source, start_line);
        for (stmt_line, stmt) in statements {
            let trimmed = stmt.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(decl) = parse_use_state_stmt(trimmed, &ui.id) {
                ui.states.push(decl);
            } else if let Some(handler) = parse_function_handler_stmt(trimmed, &ui.id) {
                ui.handlers.push(handler);
            } else if let Some(parsed) = parse_binding_stmt(trimmed, &ui.id) {
                match parsed {
                    BindingStmt::Derived(d) => ui.derived.push(d),
                    BindingStmt::Handler(h) => ui.handlers.push(h),
                }
            } else {
                self.push_diagnostic(
                    "INVALID_LOGIC_STMT",
                    format!("unsupported or malformed statement in ---js fence: `{trimmed}`"),
                    DiagnosticSeverity::Warning,
                    stmt_line,
                    1,
                );
            }
        }
    }
}

impl UiBlockState {
    fn next_node_id(&mut self, tag_or_kind: &str, explicit_key: Option<&str>) -> IuiNodeId {
        let block_id = self.id.clone();
        let (parent_id, kind_counts, key_counts) = if let Some(top) = self.open_stack.last_mut() {
            (top.id, &mut top.kind_counts, &mut top.key_counts)
        } else {
            (
                self.root_id,
                &mut self.root_kind_counts,
                &mut self.root_key_counts,
            )
        };

        let discriminator = if let Some(key) = explicit_key {
            let count = key_counts.entry(key.to_string()).or_insert(0);
            let occ = *count;
            *count += 1;
            if occ == 0 {
                format!("k:{key}")
            } else {
                format!("k:{key}#{occ}")
            }
        } else {
            let count = kind_counts.entry(tag_or_kind.to_string()).or_insert(0);
            let occ = *count;
            *count += 1;
            format!("i:{occ}")
        };

        IuiNodeId::from_fnv1a(&[
            block_id.as_bytes(),
            &parent_id.0.to_le_bytes(),
            tag_or_kind.as_bytes(),
            discriminator.as_bytes(),
        ])
    }

    fn push_node(&mut self, node: IuiNode) {
        if let Some(top) = self.open_stack.last_mut() {
            top.children.push(node);
        } else {
            self.root_nodes.push(node);
        }
    }

    fn prev_sibling_is_inline(&self) -> bool {
        let siblings = self
            .open_stack
            .last()
            .map_or(self.root_nodes.as_slice(), |e| e.children.as_slice());
        matches!(
            siblings.last(),
            Some(IuiNode::Text { .. } | IuiNode::ExprText { .. })
        )
    }
}

fn trim_line_ws(s: &str) -> &str {
    s.trim_end_matches([' ', '\t', '\r'])
}

fn update_md_fence_state(md: &mut MarkdownState, ch: char) {
    if ch == '\n' {
        match md.line_prefix {
            MdLinePrefix::FenceChars { ch: fch, count } if count >= 3 => {
                if let Some((open_ch, open_len)) = md.code_fence {
                    if open_ch == fch && count >= open_len {
                        md.code_fence = None;
                    }
                } else {
                    md.code_fence = Some((fch, count));
                }
            }
            MdLinePrefix::OpeningFenceInfo {
                ch: fch,
                count,
                invalid: false,
            } => {
                md.code_fence = Some((fch, count));
            }
            MdLinePrefix::ClosingFenceTail { only_ws: true } => {
                md.code_fence = None;
            }
            _ => {}
        }
        md.line_prefix = MdLinePrefix::Start { spaces: 0 };
        return;
    }

    md.line_prefix = match md.line_prefix {
        MdLinePrefix::Start { spaces } => {
            if ch == ' ' && spaces < 3 {
                MdLinePrefix::Start { spaces: spaces + 1 }
            } else if ch == '`' || ch == '~' {
                MdLinePrefix::FenceChars { ch, count: 1 }
            } else {
                MdLinePrefix::Body
            }
        }
        MdLinePrefix::FenceChars { ch: fch, count } => {
            if ch == fch {
                MdLinePrefix::FenceChars {
                    ch: fch,
                    count: count + 1,
                }
            } else if count >= 3 {
                if let Some((open_ch, open_len)) = md.code_fence {
                    if open_ch == fch && count >= open_len {
                        MdLinePrefix::ClosingFenceTail {
                            only_ws: ch == ' ' || ch == '\t' || ch == '\r',
                        }
                    } else {
                        MdLinePrefix::Body
                    }
                } else {
                    MdLinePrefix::OpeningFenceInfo {
                        ch: fch,
                        count,
                        invalid: fch == '`' && ch == '`',
                    }
                }
            } else {
                MdLinePrefix::Body
            }
        }
        MdLinePrefix::OpeningFenceInfo {
            ch: fch,
            count,
            invalid,
        } => MdLinePrefix::OpeningFenceInfo {
            ch: fch,
            count,
            invalid: invalid || (fch == '`' && ch == '`'),
        },
        MdLinePrefix::ClosingFenceTail { only_ws } => MdLinePrefix::ClosingFenceTail {
            only_ws: only_ws && (ch == ' ' || ch == '\t' || ch == '\r'),
        },
        MdLinePrefix::Body => MdLinePrefix::Body,
    };
}

fn is_valid_md_directive_prefix(buf: &str, max_len: usize) -> bool {
    if buf.len() > max_len {
        return false;
    }
    const TARGET: &str = ":::ui";
    if buf.len() <= TARGET.len() {
        return TARGET.starts_with(buf);
    }
    if !buf.starts_with(TARGET) {
        return false;
    }
    let next = buf.as_bytes()[TARGET.len()];
    matches!(next, b' ' | b'\t' | b'\r')
}

fn is_closing_colon_candidate(buf: &str) -> bool {
    if buf.len() > 1024 {
        return false;
    }
    if buf.len() <= 3 {
        return ":::".starts_with(buf);
    }
    buf.starts_with(":::") && buf[3..].bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r'))
}

fn is_logic_fence_line_candidate(buf: &str) -> bool {
    if buf.len() > 1024 {
        return false;
    }
    if buf.starts_with(':') {
        return is_closing_colon_candidate(buf);
    }
    if buf.len() <= 3 {
        return "---".starts_with(buf);
    }
    buf.starts_with("---") && buf[3..].bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r'))
}

fn is_ui_markup_line_candidate(buf: &str) -> bool {
    if buf.len() > 1024 {
        return false;
    }
    if buf.starts_with(':') {
        return is_closing_colon_candidate(buf);
    }
    if buf.len() <= 3 {
        return "---".starts_with(buf);
    }
    if !buf.starts_with("---") {
        return false;
    }
    let rest = &buf[3..];
    if rest.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r')) {
        return true;
    }
    if rest == "j" {
        return true;
    }
    if let Some(after_js) = rest.strip_prefix("js") {
        return after_js.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r'));
    }
    false
}

fn parse_ui_open_directive(line: &str) -> Option<UiOpenDirective> {
    let trimmed = trim_line_ws(line);
    let after_prefix = trimmed.strip_prefix(":::ui")?;
    if !after_prefix.is_empty() && !after_prefix.starts_with([' ', '\t']) {
        return None;
    }
    let mut rest = after_prefix.trim_start_matches([' ', '\t']);
    let mut is_html = false;
    if let Some(after_html) = rest.strip_prefix("html")
        && (after_html.is_empty() || after_html.starts_with([' ', '\t']))
    {
        is_html = true;
        rest = after_html.trim_start_matches([' ', '\t']);
    }

    let mut id = None;
    let mut title = None;

    // Parse optional `title="..."` and `id="..."` pairs.
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
        {
            i += 1;
        }
        let key = &rest[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            // Skip unknown bare token cleanly.
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1; // '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i] as char;
            i += 1;
            let (parsed_str, next_idx) = parse_quoted_string(rest, i, quote)?;
            i = next_idx;
            parsed_str
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            rest[val_start..i].to_string()
        };

        match key {
            "id" => {
                if !val.trim().is_empty() {
                    id = Some(val);
                }
            }
            "title" => title = Some(val),
            _ => {}
        }
    }

    Some(UiOpenDirective { is_html, id, title })
}

fn parse_quoted_string(
    src: &str,
    start_after_quote: usize,
    quote: char,
) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut escaped = false;
    for (offset, ch) in src[start_after_quote..].char_indices() {
        if escaped {
            match ch {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some((out, start_after_quote + offset + ch.len_utf8()));
        } else {
            out.push(ch);
        }
    }
    None
}

fn normalize_text_segment(raw: &str, prev_is_inline: bool, next_is_expr: bool) -> Option<String> {
    if raw.trim().is_empty() {
        // Preserve a single inline space between adjacent inline expressions/text
        // (e.g. `{first} {second}`), but drop formatting whitespace/indentation.
        if !raw.contains('\n') && !raw.contains('\r') && prev_is_inline && next_is_expr {
            return Some(" ".to_string());
        }
        return None;
    }

    // Trim leading pure-whitespace lines (newline + indentation) while preserving
    // meaningful leading/trailing inline spaces such as `"Count: "` or `" items"`.
    let mut s = raw;
    while let Some(nl_pos) = s.find('\n') {
        if s[..nl_pos].trim().is_empty() {
            s = &s[nl_pos + 1..];
        } else {
            break;
        }
    }
    while let Some(nl_pos) = s.rfind('\n') {
        if s[nl_pos + 1..].trim().is_empty() {
            s = &s[..nl_pos];
            s = s.strip_suffix('\r').unwrap_or(s);
        } else {
            break;
        }
    }
    if s.starts_with([' ', '\t']) && raw.starts_with('\n') {
        s = s.trim_start_matches([' ', '\t']);
    }
    if s.trim().is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

struct ParsedTagProps {
    key: Option<String>,
    props: BTreeMap<String, IuiPropValue>,
}

enum PropParseError {
    ForbiddenProp(String),
    MaxPropsExceeded,
    Malformed(String),
}

fn is_forbidden_prop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "style"
            | "classname"
            | "dangerouslysetinnerhtml"
            | "innerhtml"
            | "outerhtml"
            | "onload"
            | "onerror"
            | "srcdoc"
    )
}

fn is_event_prop(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 3 && bytes[0] == b'o' && bytes[1] == b'n' && bytes[2].is_ascii_uppercase()
}

fn parse_tag_props(attrs_src: &str, max_props: usize) -> Result<ParsedTagProps, PropParseError> {
    let mut props = BTreeMap::new();
    let mut key: Option<String> = None;
    let mut authored_count = 0usize;

    let bytes = attrs_src.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let name_start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
        {
            i += 1;
        }
        if i == name_start {
            return Err(PropParseError::Malformed(format!(
                "unexpected token near `{}`",
                &attrs_src[i..]
            )));
        }
        let prop_name = &attrs_src[name_start..i];

        if is_forbidden_prop(prop_name) {
            return Err(PropParseError::ForbiddenProp(prop_name.to_string()));
        }

        authored_count += 1;
        if authored_count > max_props {
            return Err(PropParseError::MaxPropsExceeded);
        }

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(PropParseError::Malformed(format!(
                    "missing value after `{prop_name}=`"
                )));
            }
            match bytes[i] {
                b'"' | b'\'' => {
                    let quote = bytes[i] as char;
                    i += 1;
                    let Some((s, next_i)) = parse_quoted_string(attrs_src, i, quote) else {
                        return Err(PropParseError::Malformed(format!(
                            "unclosed string literal for `{prop_name}`"
                        )));
                    };
                    i = next_i;
                    if is_event_prop(prop_name) {
                        IuiPropValue::ActionExpr(s)
                    } else {
                        IuiPropValue::LiteralString(s)
                    }
                }
                b'{' => {
                    let Some((expr_inner, next_i)) = parse_braced_expr(attrs_src, i) else {
                        return Err(PropParseError::Malformed(format!(
                            "unclosed braced expression for `{prop_name}`"
                        )));
                    };
                    i = next_i;
                    classify_braced_prop_value(prop_name, expr_inner.trim())
                }
                _ => {
                    let val_start = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    let token = &attrs_src[val_start..i];
                    if is_event_prop(prop_name) {
                        IuiPropValue::ActionExpr(token.to_string())
                    } else {
                        classify_unquoted_token(token)
                    }
                }
            }
        } else {
            IuiPropValue::LiteralBool(true)
        };

        if prop_name == "key" {
            key = match &value {
                IuiPropValue::LiteralString(s) => Some(s.clone()),
                IuiPropValue::LiteralNumber(n) => Some(n.to_string()),
                IuiPropValue::LiteralBool(b) => Some(b.to_string()),
                IuiPropValue::Expr(e) => Some(e.clone()),
                _ => None,
            };
        } else {
            props.insert(prop_name.to_string(), value);
        }
    }

    Ok(ParsedTagProps { key, props })
}

fn parse_braced_expr(src: &str, open_brace_idx: usize) -> Option<(&str, usize)> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (offset, ch) in src[open_brace_idx..].char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let inner = &src[open_brace_idx + 1..open_brace_idx + offset];
                    return Some((inner, open_brace_idx + offset + 1));
                }
            }
            _ => {}
        }
    }
    None
}

fn classify_braced_prop_value(prop_name: &str, trimmed: &str) -> IuiPropValue {
    if is_event_prop(prop_name) {
        return IuiPropValue::ActionExpr(trimmed.to_string());
    }
    if trimmed == "null" {
        return IuiPropValue::LiteralNull;
    }
    if trimmed == "true" {
        return IuiPropValue::LiteralBool(true);
    }
    if trimmed == "false" {
        return IuiPropValue::LiteralBool(false);
    }
    if let Some(num) = parse_strict_finite_number(trimmed) {
        return IuiPropValue::LiteralNumber(num);
    }
    if let Some(unwrapped) = parse_single_string_literal(trimmed) {
        return IuiPropValue::LiteralString(unwrapped);
    }
    IuiPropValue::Expr(trimmed.to_string())
}

fn classify_unquoted_token(token: &str) -> IuiPropValue {
    match token {
        "null" => IuiPropValue::LiteralNull,
        "true" => IuiPropValue::LiteralBool(true),
        "false" => IuiPropValue::LiteralBool(false),
        other => {
            if let Some(num) = parse_strict_finite_number(other) {
                IuiPropValue::LiteralNumber(num)
            } else {
                IuiPropValue::LiteralString(other.to_string())
            }
        }
    }
}

fn parse_strict_finite_number(s: &str) -> Option<FiniteF64> {
    if s.is_empty() {
        return None;
    }
    // Reject non-numeric identifiers like `NaN`, `Infinity`, `inf`, or leading whitespace.
    let first = s.as_bytes()[0];
    if !(first.is_ascii_digit() || first == b'-' || first == b'.') {
        return None;
    }
    if s.bytes()
        .any(|b| !(b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')))
    {
        return None;
    }
    let parsed: f64 = s.parse().ok()?;
    FiniteF64::new(parsed)
}

fn parse_single_string_literal(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let q = bytes[0];
    if q != b'"' && q != b'\'' {
        return None;
    }
    let (val, end_idx) = parse_quoted_string(s, 1, q as char)?;
    if end_idx == s.len() { Some(val) } else { None }
}

fn split_logic_statements(source: &str, start_line: usize) -> Vec<(usize, String)> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut stmt_line = start_line;
    let mut cur_line = start_line;

    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    let chars: Vec<char> = source.chars().collect();
    let mut i = 0;
    let mut next_non_ws = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();

        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                cur_line += 1;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if ch == '\n' {
                cur_line += 1;
            }
            if ch == '*' && next == Some('/') {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        if let Some(q) = quote {
            current.push(ch);
            if ch == '\n' {
                cur_line += 1;
            }
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }

        if ch == '/' && next == Some('/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && next == Some('*') {
            in_block_comment = true;
            i += 2;
            continue;
        }

        // Skip leading whitespace before a statement so `current` never accumulates
        // leading spaces and `!current.is_empty()` / `starts_with(...)` are strictly O(1).
        if current.is_empty() {
            if ch.is_whitespace() {
                if ch == '\n' {
                    cur_line += 1;
                }
                i += 1;
                continue;
            }
            stmt_line = cur_line;
        }

        match ch {
            '"' | '\'' | '`' => {
                quote = Some(ch);
                current.push(ch);
            }
            '(' => {
                paren_depth += 1;
                current.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                current.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(ch);
            }
            '{' => {
                brace_depth += 1;
                current.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                current.push(ch);
                if paren_depth == 0
                    && bracket_depth == 0
                    && brace_depth == 0
                    && (current.starts_with("function ") || current.starts_with("function\t"))
                {
                    statements.push((stmt_line, std::mem::take(&mut current)));
                }
            }
            ';' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                if !current.is_empty() {
                    statements.push((stmt_line, std::mem::take(&mut current)));
                }
            }
            '\n' => {
                cur_line += 1;
                if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 && !current.is_empty()
                {
                    // O(1) amortized zero-allocation lookahead for next statement keyword.
                    if starts_with_keyword_after_ws(&chars, i + 1, &mut next_non_ws) {
                        statements.push((stmt_line, std::mem::take(&mut current)));
                    } else {
                        current.push('\n');
                    }
                } else {
                    current.push('\n');
                }
            }
            other => current.push(other),
        }

        i += 1;
    }

    if !current.is_empty() {
        statements.push((stmt_line, current));
    }

    statements
}

fn starts_with_keyword_after_ws(chars: &[char], start: usize, next_non_ws: &mut usize) -> bool {
    if *next_non_ws < start {
        let mut k = start;
        while k < chars.len() && chars[k].is_whitespace() {
            k += 1;
        }
        *next_non_ws = k;
    }
    let tail = &chars[*next_non_ws..];
    fn matches_kw(tail: &[char], kw: &[char]) -> bool {
        tail.len() > kw.len() && tail[..kw.len()] == *kw && matches!(tail[kw.len()], ' ' | '\t')
    }
    matches_kw(tail, &['c', 'o', 'n', 's', 't'])
        || matches_kw(tail, &['l', 'e', 't'])
        || matches_kw(tail, &['f', 'u', 'n', 'c', 't', 'i', 'o', 'n'])
}

fn is_valid_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn parse_use_state_stmt(stmt: &str, block_id: &str) -> Option<StateDecl> {
    let rest = stmt
        .strip_prefix("const ")
        .or_else(|| stmt.strip_prefix("let "))?
        .trim_start();
    let after_open_bracket = rest.strip_prefix('[')?;
    let close_bracket = after_open_bracket.find(']')?;
    let binding_part = &after_open_bracket[..close_bracket];
    let after_bracket = after_open_bracket[close_bracket + 1..].trim_start();
    let after_eq = after_bracket.strip_prefix('=')?.trim_start();
    let after_use_state = after_eq.strip_prefix("useState")?.trim_start();
    if !after_use_state.starts_with('(') {
        return None;
    }

    let (init_expr, end_idx) = extract_balanced_parens(after_use_state)?;
    if !after_use_state[end_idx..].trim().is_empty() {
        return None;
    }

    let parts: Vec<&str> = binding_part
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() || parts.len() > 2 {
        return None;
    }
    let state_name = parts[0];
    if !is_valid_js_ident(state_name) {
        return None;
    }
    let setter_name = if parts.len() == 2 {
        if !is_valid_js_ident(parts[1]) {
            return None;
        }
        Some(parts[1].to_string())
    } else {
        None
    };

    Some(StateDecl {
        slot: StateSlotKey::new(block_id, state_name),
        setter_name,
        initial_expr: init_expr.trim().to_string(),
    })
}

fn parse_function_handler_stmt(stmt: &str, block_id: &str) -> Option<HandlerDecl> {
    let rest = stmt.strip_prefix("function ")?.trim_start();
    let open_paren = rest.find('(')?;
    let name = rest[..open_paren].trim();
    if !is_valid_js_ident(name) {
        return None;
    }
    let (params_str, after_parens) = extract_balanced_parens(&rest[open_paren..])?;
    let param = parse_single_optional_param(params_str)?;
    let body_src = rest[open_paren + after_parens..].trim();
    let body_inner = body_src.strip_prefix('{')?.strip_suffix('}')?.trim();

    Some(HandlerDecl {
        block_id: block_id.to_string(),
        name: name.to_string(),
        param,
        body: body_inner.to_string(),
    })
}

enum BindingStmt {
    Derived(DerivedDecl),
    Handler(HandlerDecl),
}

fn parse_binding_stmt(stmt: &str, block_id: &str) -> Option<BindingStmt> {
    let rest = stmt
        .strip_prefix("const ")
        .or_else(|| stmt.strip_prefix("let "))?
        .trim_start();
    let eq_idx = rest.find('=')?;
    let name = rest[..eq_idx].trim();
    if !is_valid_js_ident(name) {
        return None;
    }
    let rhs = rest[eq_idx + 1..].trim();
    if rhs.is_empty() {
        return None;
    }

    if let Some((param, body)) = parse_arrow_function(rhs) {
        return Some(BindingStmt::Handler(HandlerDecl {
            block_id: block_id.to_string(),
            name: name.to_string(),
            param,
            body,
        }));
    }

    Some(BindingStmt::Derived(DerivedDecl {
        block_id: block_id.to_string(),
        name: name.to_string(),
        expr: rhs.to_string(),
    }))
}

fn parse_arrow_function(rhs: &str) -> Option<(Option<String>, String)> {
    let (param, after_arrow) = if rhs.starts_with('(') {
        let (params_str, end_idx) = extract_balanced_parens(rhs)?;
        let after_parens = rhs[end_idx..].trim_start();
        let after_arrow = after_parens.strip_prefix("=>")?.trim();
        let param = parse_single_optional_param(params_str)?;
        (param, after_arrow)
    } else {
        // Single unparenthesized identifier param: `v => ...`
        let arrow_idx = rhs.find("=>")?;
        let candidate_param = rhs[..arrow_idx].trim();
        if !is_valid_js_ident(candidate_param) {
            return None;
        }
        let after_arrow = rhs[arrow_idx + 2..].trim();
        (Some(candidate_param.to_string()), after_arrow)
    };

    let body = if after_arrow.starts_with('{') && after_arrow.ends_with('}') {
        after_arrow[1..after_arrow.len() - 1].trim().to_string()
    } else {
        after_arrow.to_string()
    };

    Some((param, body))
}

fn parse_single_optional_param(params_str: &str) -> Option<Option<String>> {
    let trimmed = params_str.trim();
    if trimmed.is_empty() {
        return Some(None);
    }
    if is_valid_js_ident(trimmed) {
        Some(Some(trimmed.to_string()))
    } else {
        None
    }
}

fn extract_balanced_parens(s: &str) -> Option<(&str, usize)> {
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((&s[1..idx], idx + 1));
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_byte_stream_equals_oneshot(input: &str) {
        let oneshot = parse_iui_oneshot(input);
        let oneshot_json = serde_json::to_string(&oneshot).expect("serialize oneshot");

        // 1-byte-at-a-time streaming via push_bytes.
        let mut byte_parser = StreamingIuiParser::new();
        for b in input.as_bytes() {
            byte_parser.push_bytes(&[*b]);
        }
        let byte_tree = byte_parser.finish();
        let byte_json = serde_json::to_string(&byte_tree).expect("serialize byte tree");
        assert_eq!(
            byte_json, oneshot_json,
            "byte-by-byte streaming differed from oneshot"
        );

        // 1-char-at-a-time streaming via push_str.
        let mut char_parser = StreamingIuiParser::new();
        for ch in input.chars() {
            let mut buf = [0_u8; 4];
            char_parser.push_str(ch.encode_utf8(&mut buf));
        }
        let char_tree = char_parser.finish();
        let char_json = serde_json::to_string(&char_tree).expect("serialize char tree");
        assert_eq!(
            char_json, oneshot_json,
            "char-by-char streaming differed from oneshot"
        );

        // Arbitrary irregular chunk sizes (2, 3, 5, 7, 11 bytes).
        let mut chunk_parser = StreamingIuiParser::new();
        let bytes = input.as_bytes();
        let sizes = [2usize, 3, 5, 7, 11, 1, 4];
        let mut pos = 0;
        let mut si = 0;
        while pos < bytes.len() {
            let len = sizes[si % sizes.len()].min(bytes.len() - pos);
            chunk_parser.push_bytes(&bytes[pos..pos + len]);
            pos += len;
            si += 1;
        }
        let chunk_tree = chunk_parser.finish();
        let chunk_json = serde_json::to_string(&chunk_tree).expect("serialize chunk tree");
        assert_eq!(
            chunk_json, oneshot_json,
            "irregular chunk streaming differed from oneshot"
        );
    }

    #[test]
    fn plain_markdown_rust_generics_and_code_fences_pass_through_untouched() {
        let input = "\
Here is Rust code: `Pin<Box<dyn Future<Output = Vec<Row>>>>` and Option<Text>.

```tsx
:::ui title=\"Not a real block\"
<Slider min={0} max={100} />
:::
```

~~~md
:::ui html
<script>alert(1)</script>
:::
~~~

Back to normal Markdown with <Box> generics in prose: Vec<Card>.
";
        let tree = parse_iui_oneshot(input);
        assert!(tree.sealed);
        assert!(tree.diagnostics.is_empty());
        assert_eq!(tree.total_nodes, 0);
        assert_eq!(tree.blocks, vec![IuiBlock::Markdown(input.to_string())]);
        assert_byte_stream_equals_oneshot(input);
    }

    #[test]
    fn parses_full_ui_block_logic_fence_divider_and_primitives() {
        let input = "\
Intro paragraph.

:::ui id=\"sim\" title=\"Latency Explorer\"
---js
const [temp, setTemp] = useState(42);
const doubled = temp * 2;
const filtered = items.filter((x) => x > 10);
function onReset() { setTemp(0); }
const onSlide = (v) => setTemp(v);
---
<Card title=\"Controls\">
  <Stack gap=\"sm\">
    <Text>Temperature: {temp} ({doubled}) €</Text>
---
    <Slider min={0} max={100} value={temp} onChange={onSlide} />
    <Button label=\"Reset\" disabled={false} onClick={onReset} />
  </Stack>
</Card>
:::

Outro paragraph.
";
        assert_byte_stream_equals_oneshot(input);

        let tree = parse_iui_oneshot(input);
        assert!(tree.sealed);
        assert!(
            tree.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            tree.diagnostics
        );
        assert_eq!(tree.blocks.len(), 3);
        assert_eq!(
            tree.blocks[0],
            IuiBlock::Markdown("Intro paragraph.\n\n".to_string())
        );
        assert_eq!(
            tree.blocks[2],
            IuiBlock::Markdown("\nOutro paragraph.\n".to_string())
        );

        let IuiBlock::Ui(ui) = &tree.blocks[1] else {
            panic!("expected Ui block");
        };
        assert_eq!(ui.id, "sim");
        assert_eq!(ui.title.as_deref(), Some("Latency Explorer"));
        assert!(ui.closed);
        assert!(!ui.degraded);

        assert_eq!(ui.states.len(), 1);
        assert_eq!(ui.states[0].slot, StateSlotKey::new("sim", "temp"));
        assert_eq!(ui.states[0].setter_name.as_deref(), Some("setTemp"));
        assert_eq!(ui.states[0].initial_expr, "42");

        assert_eq!(ui.derived.len(), 2);
        assert_eq!(ui.derived[0].name, "doubled");
        assert_eq!(ui.derived[0].expr, "temp * 2");
        assert_eq!(ui.derived[1].name, "filtered");
        assert_eq!(ui.derived[1].expr, "items.filter((x) => x > 10)");

        assert_eq!(ui.handlers.len(), 2);
        assert_eq!(ui.handlers[0].name, "onReset");
        assert_eq!(ui.handlers[0].param, None);
        assert_eq!(ui.handlers[0].body, "setTemp(0);");
        assert_eq!(ui.handlers[1].name, "onSlide");
        assert_eq!(ui.handlers[1].param.as_deref(), Some("v"));
        assert_eq!(ui.handlers[1].body, "setTemp(v)");

        // Inspect AST structure including bare `---` -> Divider.
        assert_eq!(ui.nodes.len(), 1);
        let IuiNode::Element {
            kind: PrimitiveKind::Card,
            children: card_children,
            auto_closed: false,
            ..
        } = &ui.nodes[0]
        else {
            panic!("expected Card");
        };
        let IuiNode::Element {
            kind: PrimitiveKind::Stack,
            children: stack_children,
            ..
        } = &card_children[0]
        else {
            panic!("expected Stack");
        };
        assert_eq!(stack_children.len(), 4);
        assert!(matches!(
            stack_children[1],
            IuiNode::Element {
                kind: PrimitiveKind::Divider,
                auto_closed: false,
                ..
            }
        ));
        let IuiNode::Element {
            kind: PrimitiveKind::Slider,
            props: slider_props,
            ..
        } = &stack_children[2]
        else {
            panic!("expected Slider");
        };
        assert_eq!(
            slider_props.get("min"),
            Some(&IuiPropValue::LiteralNumber(FiniteF64::new(0.0).unwrap()))
        );
        assert_eq!(
            slider_props.get("onChange"),
            Some(&IuiPropValue::ActionExpr("onSlide".to_string()))
        );
    }

    #[test]
    fn html_sandbox_enforces_strict_static_default() {
        let input = "\
:::ui html title=\"SVG Viz\"
<svg width=\"100\" height=\"100\"><circle cx=\"50\" cy=\"50\" r=\"40\" /></svg>
:::
";
        assert_byte_stream_equals_oneshot(input);
        let tree = parse_iui_oneshot(input);
        assert_eq!(tree.blocks.len(), 1);
        let IuiBlock::HtmlSandbox(block) = &tree.blocks[0] else {
            panic!("expected HtmlSandbox");
        };
        assert_eq!(block.id, "block_0");
        assert_eq!(block.title.as_deref(), Some("SVG Viz"));
        assert_eq!(block.sandbox_attr, "");
        assert_eq!(block.interactive_opt_in_label, "Run Interactive Sandbox");
        assert!(!block.interactive_enabled);
        assert!(block.html.contains("<svg"));
    }

    #[test]
    fn anti_flicker_mid_stream_snapshot_and_stable_node_ids() {
        let mut parser = StreamingIuiParser::new();
        parser.push_str("Hi\n:::u");
        let snap0 = parser.snapshot();
        assert!(!snap0.sealed);
        // `:::u` must NOT flicker into Markdown.
        assert_eq!(snap0.blocks, vec![IuiBlock::Markdown("Hi\n".to_string())]);

        parser.push_str("i\n<Stack>\n  <Button label=\"A\" />\n  <Slid");
        let snap1 = parser.snapshot();
        let IuiBlock::Ui(ui1) = &snap1.blocks[1] else {
            panic!("expected Ui block");
        };
        let IuiNode::Element {
            id: stack_id_1,
            kind: PrimitiveKind::Stack,
            children: children1,
            auto_closed: true,
            ..
        } = &ui1.nodes[0]
        else {
            panic!("expected auto-closed Stack");
        };
        // Incomplete `<Slid` is held in pending buffer, only `<Button>` is visible.
        assert_eq!(children1.len(), 1);
        let button_id_1 = children1[0].id();

        parser.push_str("er value={x} />\n  <Text>Count: {co");
        let snap2 = parser.snapshot();
        let IuiBlock::Ui(ui2) = &snap2.blocks[1] else {
            panic!("expected Ui block");
        };
        let IuiNode::Element {
            id: stack_id_2,
            children: children2,
            auto_closed: true,
            ..
        } = &ui2.nodes[0]
        else {
            panic!("expected Stack");
        };
        assert_eq!(stack_id_1, stack_id_2);
        assert_eq!(children2[0].id(), button_id_1);
        assert_eq!(children2.len(), 3);
        let slider_id_2 = children2[1].id();
        // Inside `<Text>`, `"Count: "` is visible while `{co` is withheld.
        let IuiNode::Element {
            kind: PrimitiveKind::Text,
            children: text_children,
            auto_closed: true,
            ..
        } = &children2[2]
        else {
            panic!("expected auto-closed Text");
        };
        assert_eq!(text_children.len(), 1);
        assert!(matches!(
            &text_children[0],
            IuiNode::Text { text, .. } if text == "Count: "
        ));

        parser.push_str("unt}</Text>\n</Stack>\n:::\n");
        let final_tree = parser.finish();
        assert!(final_tree.sealed);
        let IuiBlock::Ui(ui_final) = &final_tree.blocks[1] else {
            panic!("expected final Ui block");
        };
        let IuiNode::Element {
            id: stack_id_final,
            children: children_final,
            auto_closed: false,
            ..
        } = &ui_final.nodes[0]
        else {
            panic!("expected closed Stack");
        };
        // Appending siblings NEVER mutates earlier node IDs.
        assert_eq!(*stack_id_final, *stack_id_1);
        assert_eq!(children_final[0].id(), button_id_1);
        assert_eq!(children_final[1].id(), slider_id_2);
    }

    #[test]
    fn unknown_html_tags_and_forbidden_props_degrade_fail_closed() {
        let input = "\
:::ui
<script>alert(1)</script>
<div onclick=\"evil()\">bad</div>
<Box style=\"color:red\" />
<Text className=\"x\" />
<Card dangerouslySetInnerHTML={{__html: 'x'}} />
<Button label=\"Safe\" />
:::
";
        assert_byte_stream_equals_oneshot(input);
        let tree = parse_iui_oneshot(input);
        let IuiBlock::Ui(ui) = &tree.blocks[0] else {
            panic!("expected Ui block");
        };

        // Ensure zero raw `<` or `>` exist in any EscapedMarkdown node.
        let mut escaped_count = 0usize;
        let mut safe_button_seen = false;
        for node in &ui.nodes {
            match node {
                IuiNode::EscapedMarkdown { markdown, .. } => {
                    escaped_count += 1;
                    assert!(!markdown.contains('<'), "raw `<` leaked: {markdown}");
                    assert!(!markdown.contains('>'), "raw `>` leaked: {markdown}");
                }
                IuiNode::Element {
                    kind: PrimitiveKind::Button,
                    ..
                } => safe_button_seen = true,
                _ => {}
            }
        }
        assert!(escaped_count >= 5);
        assert!(safe_button_seen);
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == "UNKNOWN_OR_FORBIDDEN_TAG")
        );
        assert!(tree.diagnostics.iter().any(|d| d.code == "FORBIDDEN_PROP"));
    }

    #[test]
    fn caps_enforced_fail_closed_for_depth_nodes_props_pending_and_source_bytes() {
        // 1. Pending tag buffer overflow.
        let limits = IuiLimits {
            max_pending_tag_bytes: 32,
            ..Default::default()
        };
        let pending_overflow = format!(":::ui\n<Text label=\"{}\"\n:::\n", "a".repeat(64));
        let tree = parse_iui_oneshot_with_limits(&pending_overflow, limits);
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == "PENDING_TAG_OVERFLOW")
        );

        // 2. Depth cap.
        let depth_limits = IuiLimits {
            max_depth: 2,
            ..Default::default()
        };
        let deep = ":::ui\n<Box><Stack><Card><Text>deep</Text></Card></Stack></Box>\n:::\n";
        let tree = parse_iui_oneshot_with_limits(deep, depth_limits);
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == "MAX_DEPTH_EXCEEDED")
        );

        // 3. Props per node cap.
        let prop_limits = IuiLimits {
            max_props_per_node: 2,
            ..Default::default()
        };
        let many_props = ":::ui\n<Button a=\"1\" b=\"2\" c=\"3\" />\n:::\n";
        let tree = parse_iui_oneshot_with_limits(many_props, prop_limits);
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == "MAX_PROPS_EXCEEDED")
        );

        // 4. Node cap.
        let node_limits = IuiLimits {
            max_nodes: 3,
            ..Default::default()
        };
        let many_nodes =
            ":::ui\n<Divider />\n<Divider />\n<Divider />\n<Divider />\n<Divider />\n:::\n";
        let tree = parse_iui_oneshot_with_limits(many_nodes, node_limits);
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == "MAX_NODES_EXCEEDED")
        );
        let IuiBlock::Ui(ui) = &tree.blocks[0] else {
            panic!("expected Ui block");
        };
        assert!(ui.degraded);

        // 5. Source byte cap.
        let byte_limits = IuiLimits {
            max_source_bytes: 32,
            ..Default::default()
        };
        let big = format!(":::ui\n<Text>{}</Text>\n:::\n", "x".repeat(100));
        let tree = parse_iui_oneshot_with_limits(&big, byte_limits);
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == "MAX_SOURCE_IUI_BYTES_EXCEEDED")
        );
    }

    #[test]
    fn split_multibyte_utf8_and_invalid_utf8_are_chunk_invariant() {
        // Multi-byte UTF-8 (`€` = 3 bytes, `🚀` = 4 bytes) split 1 byte at a time.
        let valid = ":::ui\n<Text>Cost: €100 🚀</Text>\n:::\n";
        assert_byte_stream_equals_oneshot(valid);

        // Invalid UTF-8 bytes split 1 byte at a time vs oneshot.
        let mut raw = Vec::new();
        raw.extend_from_slice(b":::ui\n<Text>hi ");
        raw.extend_from_slice(&[0xE2, 0x82, b'A', 0xFF]);
        raw.extend_from_slice(b"</Text>\n:::\n");

        let mut p_one = StreamingIuiParser::new();
        p_one.push_bytes(&raw);
        let t_one = p_one.finish();

        let mut p_byte = StreamingIuiParser::new();
        for b in &raw {
            p_byte.push_bytes(&[*b]);
        }
        let t_byte = p_byte.finish();

        assert_eq!(
            serde_json::to_string(&t_one).unwrap(),
            serde_json::to_string(&t_byte).unwrap()
        );
        assert!(t_one.diagnostics.iter().any(|d| d.code == "INVALID_UTF8"));
    }

    #[test]
    fn escape_markdown_escapes_all_required_characters() {
        let escaped = escape_markdown("<script>& `*_[]\\</script>");
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert_eq!(
            escaped,
            "&lt;script&gt;&amp; \\`\\*\\_\\[\\]\\\\&lt;/script&gt;"
        );
    }

    #[test]
    fn complex_props_arrows_nested_braces_and_literal_lt_are_chunk_invariant() {
        let input = "\
:::ui title=\"Expressions\"
---js
// Line comment
/* Block comment */
const [count, setCount] = useState(1);
const onInc = (step) => {
  setCount(count + step);
}
function onDouble() {
  setCount(count * 2);
}
---
<Card>
  <Text>Condition: a < 5 && b > 2</Text>
  <Button
    disabled={count > 5}
    onClick={() => setCount(count + 1)}
    label=\"Increment\"
  />
  <Chart config={{ x: 1, y: 2 }} />
  <Text>{count} {count + 1}</Text>
</Card>
:::
";
        assert_byte_stream_equals_oneshot(input);
        let tree = parse_iui_oneshot(input);
        assert!(
            tree.diagnostics.is_empty(),
            "diagnostics: {:?}",
            tree.diagnostics
        );
        let IuiBlock::Ui(ui) = &tree.blocks[0] else {
            panic!("expected Ui block");
        };
        assert_eq!(ui.states.len(), 1);
        assert_eq!(ui.handlers.len(), 2);
        let IuiNode::Element { children, .. } = &ui.nodes[0] else {
            panic!("expected Card");
        };
        assert_eq!(children.len(), 4);
        // Verify literal `<` in `<Text>Condition: a < 5 && b > 2</Text>`.
        let IuiNode::Element {
            children: text_children,
            ..
        } = &children[0]
        else {
            panic!("expected Text");
        };
        assert!(matches!(
            &text_children[0],
            IuiNode::Text { text, .. } if text == "Condition: a < 5 && b > 2"
        ));
        // Verify `>` and `=>` inside props.
        let IuiNode::Element {
            kind: PrimitiveKind::Button,
            props: btn_props,
            ..
        } = &children[1]
        else {
            panic!("expected Button");
        };
        assert_eq!(
            btn_props.get("disabled"),
            Some(&IuiPropValue::Expr("count > 5".to_string()))
        );
        assert_eq!(
            btn_props.get("onClick"),
            Some(&IuiPropValue::ActionExpr(
                "() => setCount(count + 1)".to_string()
            ))
        );
        // Verify nested braces in `<Chart config={{ x: 1, y: 2 }} />`.
        let IuiNode::Element {
            kind: PrimitiveKind::Chart,
            props: chart_props,
            ..
        } = &children[2]
        else {
            panic!("expected Chart");
        };
        assert_eq!(
            chart_props.get("config"),
            Some(&IuiPropValue::Expr("{ x: 1, y: 2 }".to_string()))
        );
    }

    #[test]
    fn explicit_keys_preserve_node_id_across_reordering_and_disambiguate_duplicates() {
        let a = parse_iui_oneshot(
            ":::ui id=\"k\"\n<Button key=\"alpha\" />\n<Button key=\"beta\" />\n:::\n",
        );
        let b = parse_iui_oneshot(
            ":::ui id=\"k\"\n<Button key=\"beta\" />\n<Button key=\"alpha\" />\n:::\n",
        );

        let (IuiBlock::Ui(ua), IuiBlock::Ui(ub)) = (&a.blocks[0], &b.blocks[0]) else {
            panic!("expected Ui blocks");
        };
        assert_eq!(ua.nodes[0].id(), ub.nodes[1].id());
        assert_eq!(ua.nodes[1].id(), ub.nodes[0].id());

        let dup = parse_iui_oneshot(
            ":::ui id=\"k\"\n<Button key=\"same\" />\n<Button key=\"same\" />\n:::\n",
        );
        let IuiBlock::Ui(ud) = &dup.blocks[0] else {
            panic!("expected Ui block");
        };
        assert_ne!(ud.nodes[0].id(), ud.nodes[1].id());
    }

    #[test]
    fn truncated_eof_inputs_fail_closed_and_are_chunk_invariant() {
        let cases = [
            ":::ui\n<Stack><Slid",
            ":::ui\n<Text>Val: {count",
            ":::ui\n---js\nconst [x, setX] = useState(1)",
            ":::ui\n<Card><Text>open",
            ":::ui html\n<div>still streaming",
        ];
        for case in cases {
            assert_byte_stream_equals_oneshot(case);
            let tree = parse_iui_oneshot(case);
            assert!(tree.sealed);
            assert!(!tree.diagnostics.is_empty());
        }
    }

    #[test]
    fn max_nodes_strictly_bounds_total_nodes_and_degrades_tail() {
        let limits = IuiLimits {
            max_nodes: 3,
            ..Default::default()
        };
        let input =
            ":::ui\n<Divider />\n<Divider />\n<Divider />\n<Divider />\n<Divider />\n:::\nAfter.\n";
        let tree = parse_iui_oneshot_with_limits(input, limits);
        assert!(tree.total_nodes <= limits.max_nodes);
        assert!(
            tree.blocks
                .iter()
                .any(|b| matches!(b, IuiBlock::DegradedMarkdown { .. }))
        );
        assert_eq!(
            tree.blocks.last(),
            Some(&IuiBlock::Markdown("After.\n".to_string()))
        );
    }

    #[test]
    fn all_25_composable_primitives_parse_cleanly() {
        let mut input = String::from(":::ui id=\"all\"\n");
        for &kind in PrimitiveKind::COMPOSABLE_ALL {
            input.push_str(&format!("<{} />\n", kind.as_tag_name()));
        }
        input.push_str(":::\n");
        assert_byte_stream_equals_oneshot(&input);
        let tree = parse_iui_oneshot(&input);
        assert!(tree.diagnostics.is_empty());
        let IuiBlock::Ui(ui) = &tree.blocks[0] else {
            panic!("expected Ui block");
        };
        assert_eq!(ui.nodes.len(), 25);
        assert_eq!(tree.total_nodes, 25);
    }

    #[test]
    fn poc_4_newline_heavy_logic_fence_parses_in_linear_time_and_matches_streaming() {
        // 64 KiB :::ui block with 32,000 newline-separated lines inside ---js
        // (previously O(N^2) taking ~27s and ~1 GB allocation).
        let mut input = String::with_capacity(64_500);
        input.push_str(":::ui id=\"lin\"\n---js\n");
        for _ in 0..32_000 {
            input.push_str("x\n");
        }
        input.push_str("---\n<Text>ok</Text>\n:::\n");

        let oneshot = parse_iui_oneshot(&input);
        assert!(oneshot.sealed);

        // Verify chunk-split equivalence with 1024-byte chunks as well.
        let mut streamed = StreamingIuiParser::new();
        for chunk in input.as_bytes().chunks(1024) {
            streamed.push_bytes(chunk);
        }
        assert_eq!(streamed.finish(), oneshot);

        // Also check consecutive-newline worst-case ("x" + "\n".repeat(32_000)).
        let mut nl_heavy = String::with_capacity(33_000);
        nl_heavy.push_str(":::ui id=\"nl\"\n---js\nx");
        for _ in 0..32_000 {
            nl_heavy.push('\n');
        }
        nl_heavy.push_str("---\n<Text>ok</Text>\n:::\n");
        let nl_tree = parse_iui_oneshot(&nl_heavy);
        assert!(nl_tree.sealed);
    }

    #[test]
    fn empty_id_directive_uses_generated_id_and_truncated_html_snapshot_matches_finalize() {
        let tree = parse_iui_oneshot(":::ui id=\"\" title=\"T\"\n<Text>hi</Text>\n:::\n");
        let IuiBlock::Ui(ui) = &tree.blocks[0] else {
            panic!("expected Ui block");
        };
        assert_eq!(ui.id, "block_0");

        let tree_ws = parse_iui_oneshot(":::ui id=\"   \"\n<Text>hi</Text>\n:::\n");
        let IuiBlock::Ui(ui_ws) = &tree_ws.blocks[0] else {
            panic!("expected Ui block");
        };
        assert_eq!(ui_ws.id, "block_0");

        // Snapshot for degraded & truncated HtmlSandbox must include " ... \\[truncated\\]" just like finish().
        let limits = IuiLimits {
            max_source_bytes: 32,
            ..Default::default()
        };
        let mut parser = StreamingIuiParser::with_limits(limits);
        parser.push_str(":::ui html\n<div>");
        parser.push_str(&"a".repeat(200));
        let snap = parser.snapshot();
        parser.push_str("\n:::\n");
        let sealed = parser.finish();
        match (&snap.blocks[0], &sealed.blocks[0]) {
            (
                IuiBlock::DegradedMarkdown {
                    markdown: snap_md,
                    reason: snap_r,
                },
                IuiBlock::DegradedMarkdown {
                    markdown: seal_md,
                    reason: seal_r,
                },
            ) => {
                assert!(snap_md.ends_with(" ... \\[truncated\\]"));
                assert_eq!(snap_md, seal_md);
                assert_eq!(snap_r, seal_r);
            }
            other => panic!("expected DegradedMarkdown pair, got {other:?}"),
        }
    }
}
