//! Epsilon Interactive UI (IUI) adapter over the standalone [`iui`] crate (ADR 0026 + ADR 0011).
//!
//! Re-exports the pure AST and streaming parser from [`iui`], wraps [`runtime::IuiRuntime`]
//! with Epsilon's strict `epsilon://` URI validator and card limits, and wires [`host`]
//! validation and `CardKind::Interactive` construction to `epsilon-proto`.

#![forbid(unsafe_code)]

pub mod host;
pub mod runtime;
pub use iui::{ast, parser};

pub use ast::{
    DEFAULT_HTML_SANDBOX_ATTR, DEFAULT_HTML_SANDBOX_OPT_IN_LABEL, DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_DIAGNOSTICS, DEFAULT_MAX_NODES, DEFAULT_MAX_PROPS_PER_NODE, DerivedDecl,
    DiagnosticSeverity, FNV1A_OFFSET_BASIS, FNV1A_PRIME, FiniteF64, HandlerDecl, HtmlSandboxBlock,
    IuiBlock, IuiDiagnostic, IuiLimits, IuiNode, IuiNodeId, IuiPropValue, IuiTree, IuiUiBlock,
    MAX_PENDING_TAG_BYTES, MAX_SOURCE_IUI_BYTES, PrimitiveKind, StateDecl, StateSlotKey,
};
pub use host::{
    HostAction, HostBridgeError, HostBridgeValidator, HostCardLimits, MAX_CARD_ID_BYTES,
    MAX_CLIPBOARD_BYTES, MAX_PREFILL_PROMPT_BYTES, MAX_RESPOND_ACTION_BYTES,
    build_interactive_card, generate_fallback_markdown, generate_fallback_markdown_with_limit,
    infer_interactive_tier,
};
pub use parser::{
    StreamingIuiParser, escape_markdown, parse_iui_oneshot, parse_iui_oneshot_with_limits,
};
pub use runtime::{
    DEFAULT_MAX_ARRAY_LEN, DEFAULT_MAX_FUEL, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OBJECT_KEYS,
    DEFAULT_MAX_RECURSION_DEPTH, DEFAULT_MAX_RENDERED_NODES, DEFAULT_MAX_STRING_BYTES,
    FORBIDDEN_IDENTIFIERS, IuiRuntime, IuiValue, RenderedIuiBlock, RenderedIuiNode,
    RenderedIuiTree, RenderedPropValue, RenderedUiBlock, RuntimeError, RuntimeLimits, StateSlot,
    eval_expr, eval_expr_with_fuel, is_forbidden_identifier,
};
