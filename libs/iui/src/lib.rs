//! Pure Interactive UI (IUI) AST, streaming parser, Tier-1 deterministic
//! reactive runtime, and bounded Host Bridge.
//!
//! This crate enforces `#![forbid(unsafe_code)]`, compile-time determinism
//! lints (`BTreeMap`/`BTreeSet` only, zero wall-clock or thread RNG calls),
//! and zero I/O or platform UI dependencies so it compiles cleanly on both
//! native targets and `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]

pub mod ast;
pub mod host;
pub mod parser;
pub mod runtime;

pub use ast::{
    DEFAULT_HTML_SANDBOX_ATTR, DEFAULT_HTML_SANDBOX_OPT_IN_LABEL, DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_DIAGNOSTICS, DEFAULT_MAX_NODES, DEFAULT_MAX_PROPS_PER_NODE, DerivedDecl,
    DiagnosticSeverity, FNV1A_OFFSET_BASIS, FNV1A_PRIME, FiniteF64, HandlerDecl, HtmlSandboxBlock,
    IuiBlock, IuiDiagnostic, IuiLimits, IuiNode, IuiNodeId, IuiPropValue, IuiTree, IuiUiBlock,
    MAX_PENDING_TAG_BYTES, MAX_SOURCE_IUI_BYTES, PrimitiveKind, StateDecl, StateSlotKey,
};
pub use host::{
    DEFAULT_MAX_CARD_BODY_BYTES, DEFAULT_MAX_CARD_CHOICES, DEFAULT_MAX_CARD_DATA_JSON_BYTES,
    HostAction, HostBridgeError, HostBridgeValidator, HostCardLimits, MAX_CARD_ID_BYTES,
    MAX_CLIPBOARD_BYTES, MAX_PREFILL_PROMPT_BYTES, MAX_RESPOND_ACTION_BYTES,
    generate_fallback_markdown, generate_fallback_markdown_with_limit, infer_interactive_tier,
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
