//! Tier 1 Pure-Rust Deterministic Reactive Runtime for `epsilon-iui`
//! (ADR 0026 + ADR 0011 + `PR-01` + `PR-08`).
//!
//! Enforces strict determinism (`BTreeMap` only, `FiniteF64` with `-0.0`
//! normalized to `0.0`, architecture-independent memory accounting),
//! bounded fuel/depth/memory execution, `user_dirty` state preservation across
//! streaming tree updates, and fail-closed degradation on expression errors.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ast::{
    DerivedDecl, DiagnosticSeverity, FiniteF64, HandlerDecl, HtmlSandboxBlock, IuiBlock,
    IuiDiagnostic, IuiNode, IuiNodeId, IuiPropValue, IuiTree, PrimitiveKind, StateSlotKey,
};
use crate::host::{
    HostAction, HostBridgeError, HostBridgeValidator, HostCardLimits, reject_all_file_uris,
};
use crate::parser::escape_markdown;

/// Default per-evaluation / per-block fuel budget.
pub const DEFAULT_MAX_FUEL: u64 = 10_000;
/// Default maximum expression / AST recursion depth.
pub const DEFAULT_MAX_RECURSION_DEPTH: usize = 32;
/// Default maximum memory budget in deterministic logical bytes (256 KiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 256 * 1024;
/// Default maximum rendered nodes per tree.
pub const DEFAULT_MAX_RENDERED_NODES: usize = 512;
/// Default maximum array length permitted during evaluation.
pub const DEFAULT_MAX_ARRAY_LEN: usize = 1024;
/// Default maximum single string byte length (32 KiB).
pub const DEFAULT_MAX_STRING_BYTES: usize = 32 * 1024;
/// Default maximum keys permitted in a single object value.
pub const DEFAULT_MAX_OBJECT_KEYS: usize = 256;

/// Identifiers and member names strictly forbidden everywhere in IUI expressions.
pub const FORBIDDEN_IDENTIFIERS: &[&str] = &[
    "eval",
    "Function",
    "window",
    "document",
    "globalThis",
    "process",
    "require",
    "import",
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "exec",
    "bash",
    "shell",
    "spawn",
    "rpc",
    "approve",
    "sign_approval",
    "__proto__",
    "constructor",
    "prototype",
];

/// Returns `true` if `name` is a strictly forbidden identifier or property name.
#[must_use]
pub fn is_forbidden_identifier(name: &str) -> bool {
    FORBIDDEN_IDENTIFIERS.contains(&name)
}

fn is_forbidden_property_name(name: &str) -> bool {
    matches!(name, "__proto__" | "constructor" | "prototype")
}

/// Deterministic resource limits for [`IuiRuntime`] and [`eval_expr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLimits {
    pub max_fuel: u64,
    pub max_recursion_depth: usize,
    pub max_memory_bytes: usize,
    pub max_nodes: usize,
    pub max_array_len: usize,
    pub max_string_bytes: usize,
    pub max_object_keys: usize,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_fuel: DEFAULT_MAX_FUEL,
            max_recursion_depth: DEFAULT_MAX_RECURSION_DEPTH,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_nodes: DEFAULT_MAX_RENDERED_NODES,
            max_array_len: DEFAULT_MAX_ARRAY_LEN,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_object_keys: DEFAULT_MAX_OBJECT_KEYS,
        }
    }
}

/// Deterministic fail-closed error type for [`IuiRuntime`] and [`eval_expr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeError {
    FuelExhausted { limit: u64 },
    RecursionDepthExceeded { limit: usize },
    MemoryLimitExceeded { limit: usize },
    NodeLimitExceeded { limit: usize },
    NonFiniteNumber,
    DivisionByZero,
    ParseError { message: String },
    InvalidOperation { message: String },
    ForbiddenIdentifier { name: String },
    UnknownStateSlot { slot: StateSlotKey },
    HostBridge(HostBridgeError),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FuelExhausted { limit } => {
                write!(f, "IUI expression fuel exhausted (limit: {limit})")
            }
            Self::RecursionDepthExceeded { limit } => {
                write!(f, "IUI recursion depth exceeded (limit: {limit})")
            }
            Self::MemoryLimitExceeded { limit } => {
                write!(f, "IUI memory limit exceeded (limit: {limit} bytes)")
            }
            Self::NodeLimitExceeded { limit } => {
                write!(f, "IUI node limit exceeded (limit: {limit})")
            }
            Self::NonFiniteNumber => write!(f, "non-finite number (NaN/Infinity) is forbidden"),
            Self::DivisionByZero => write!(f, "division or modulo by zero"),
            Self::ParseError { message } => write!(f, "IUI expression parse error: {message}"),
            Self::InvalidOperation { message } => {
                write!(f, "invalid IUI runtime operation: {message}")
            }
            Self::ForbiddenIdentifier { name } => {
                write!(f, "forbidden identifier '{name}' is disallowed in IUI")
            }
            Self::UnknownStateSlot { slot } => {
                write!(f, "unknown state slot '{}:{}'", slot.block_id, slot.name)
            }
            Self::HostBridge(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<HostBridgeError> for RuntimeError {
    fn from(value: HostBridgeError) -> Self {
        Self::HostBridge(value)
    }
}

/// Deterministic runtime value with total `Eq` and `Ord`, finite numbers only,
/// and `BTreeMap`-ordered objects (`PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IuiValue {
    Null,
    Bool(bool),
    Number(FiniteF64),
    String(String),
    Array(Vec<IuiValue>),
    Object(BTreeMap<String, IuiValue>),
}

/// Architecture-independent logical memory estimate per value node (matches native & wasm32).
const VALUE_BASE_BYTES: usize = 16;
const COLLECTION_OVERHEAD_BYTES: usize = 16;
const OBJECT_ENTRY_OVERHEAD_BYTES: usize = 16;

/// Largest integer exactly representable in IEEE-754 f64 (`2^53 - 1`).
const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

impl IuiValue {
    /// Constructs a validated finite [`IuiValue::Number`].
    pub fn number(raw: f64) -> Result<Self, RuntimeError> {
        FiniteF64::new(raw)
            .map(Self::Number)
            .ok_or(RuntimeError::NonFiniteNumber)
    }

    /// Converts a `serde_json::Value` into [`IuiValue`] using default [`RuntimeLimits`].
    pub fn from_json(value: &serde_json::Value) -> Result<Self, RuntimeError> {
        Self::from_json_with_limits(value, &RuntimeLimits::default())
    }

    /// Converts a `serde_json::Value` into [`IuiValue`], rejecting non-finite numbers
    /// and enforcing recursion depth, collection size, and memory limits fail-closed.
    pub fn from_json_with_limits(
        value: &serde_json::Value,
        limits: &RuntimeLimits,
    ) -> Result<Self, RuntimeError> {
        let mut total_bytes = 0usize;
        Self::from_json_inner(value, limits, 0, &mut total_bytes)
    }

    fn from_json_inner(
        value: &serde_json::Value,
        limits: &RuntimeLimits,
        depth: usize,
        total_bytes: &mut usize,
    ) -> Result<Self, RuntimeError> {
        if depth > limits.max_recursion_depth {
            return Err(RuntimeError::RecursionDepthExceeded {
                limit: limits.max_recursion_depth,
            });
        }
        let add_bytes = |acc: &mut usize, delta: usize| -> Result<(), RuntimeError> {
            *acc = acc.saturating_add(delta);
            if *acc > limits.max_memory_bytes {
                return Err(RuntimeError::MemoryLimitExceeded {
                    limit: limits.max_memory_bytes,
                });
            }
            Ok(())
        };

        match value {
            serde_json::Value::Null => {
                add_bytes(total_bytes, VALUE_BASE_BYTES)?;
                Ok(Self::Null)
            }
            serde_json::Value::Bool(b) => {
                add_bytes(total_bytes, VALUE_BASE_BYTES)?;
                Ok(Self::Bool(*b))
            }
            serde_json::Value::Number(n) => {
                let f = n.as_f64().ok_or(RuntimeError::NonFiniteNumber)?;
                let finite = FiniteF64::new(f).ok_or(RuntimeError::NonFiniteNumber)?;
                add_bytes(total_bytes, VALUE_BASE_BYTES)?;
                Ok(Self::Number(finite))
            }
            serde_json::Value::String(s) => {
                if s.len() > limits.max_string_bytes {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_string_bytes,
                    });
                }
                add_bytes(total_bytes, VALUE_BASE_BYTES.saturating_add(s.len()))?;
                Ok(Self::String(s.clone()))
            }
            serde_json::Value::Array(items) => {
                if items.len() > limits.max_array_len {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_array_len,
                    });
                }
                add_bytes(total_bytes, VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES)?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_json_inner(item, limits, depth + 1, total_bytes)?);
                }
                Ok(Self::Array(out))
            }
            serde_json::Value::Object(map) => {
                if map.len() > limits.max_object_keys {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_object_keys,
                    });
                }
                add_bytes(total_bytes, VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES)?;
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    if is_forbidden_property_name(k) {
                        return Err(RuntimeError::ForbiddenIdentifier { name: k.clone() });
                    }
                    if k.len() > limits.max_string_bytes {
                        return Err(RuntimeError::MemoryLimitExceeded {
                            limit: limits.max_string_bytes,
                        });
                    }
                    add_bytes(
                        total_bytes,
                        OBJECT_ENTRY_OVERHEAD_BYTES.saturating_add(k.len()),
                    )?;
                    let val = Self::from_json_inner(v, limits, depth + 1, total_bytes)?;
                    out.insert(k.clone(), val);
                }
                Ok(Self::Object(out))
            }
        }
    }

    /// Converts this value into a canonical `serde_json::Value` (`BTreeMap`-ordered keys).
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Number(n) => {
                let raw = n.get();
                if raw.fract() == 0.0 && (-MAX_SAFE_INT_F64..=MAX_SAFE_INT_F64).contains(&raw) {
                    serde_json::Value::Number(serde_json::Number::from(raw as i64))
                } else {
                    serde_json::Number::from_f64(raw)
                        .map_or(serde_json::Value::Null, serde_json::Value::Number)
                }
            }
            Self::String(s) => serde_json::Value::String(s.clone()),
            Self::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_json).collect())
            }
            Self::Object(map) => {
                let mut obj = serde_json::Map::new();
                for (k, v) in map {
                    obj.insert(k.clone(), v.to_json());
                }
                serde_json::Value::Object(obj)
            }
        }
    }

    /// Formats the value deterministically for text display and string coercion.
    #[must_use]
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(b) => {
                if *b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            Self::Number(n) => format!("{}", n.get()),
            Self::String(s) => s.clone(),
            Self::Array(items) => items
                .iter()
                .map(Self::to_display_string)
                .collect::<Vec<_>>()
                .join(", "),
            Self::Object(_) => {
                serde_json::to_string(&self.to_json()).unwrap_or_else(|_| "{}".to_string())
            }
        }
    }

    /// JavaScript-compatible deterministic truthiness check.
    #[must_use]
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Number(n) => n.get() != 0.0,
            Self::String(s) => !s.is_empty(),
            Self::Array(_) | Self::Object(_) => true,
        }
    }

    /// Returns a deterministic, architecture-independent logical memory estimate in bytes.
    #[must_use]
    pub fn approx_mem_bytes(&self) -> usize {
        match self {
            Self::Null | Self::Bool(_) | Self::Number(_) => VALUE_BASE_BYTES,
            Self::String(s) => VALUE_BASE_BYTES.saturating_add(s.len()),
            Self::Array(items) => {
                let mut total = VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES;
                for item in items {
                    total = total.saturating_add(item.approx_mem_bytes());
                }
                total
            }
            Self::Object(map) => {
                let mut total = VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES;
                for (k, v) in map {
                    total = total
                        .saturating_add(OBJECT_ENTRY_OVERHEAD_BYTES)
                        .saturating_add(k.len())
                        .saturating_add(v.approx_mem_bytes());
                }
                total
            }
        }
    }

    /// Validates this value recursively against all [`RuntimeLimits`] caps.
    pub fn validate_limits(&self, limits: &RuntimeLimits) -> Result<usize, RuntimeError> {
        let mut total_bytes = 0usize;
        self.validate_limits_inner(limits, 0, &mut total_bytes)?;
        Ok(total_bytes)
    }

    fn validate_limits_inner(
        &self,
        limits: &RuntimeLimits,
        depth: usize,
        total_bytes: &mut usize,
    ) -> Result<(), RuntimeError> {
        if depth > limits.max_recursion_depth {
            return Err(RuntimeError::RecursionDepthExceeded {
                limit: limits.max_recursion_depth,
            });
        }
        let add = |acc: &mut usize, delta: usize| -> Result<(), RuntimeError> {
            *acc = acc.saturating_add(delta);
            if *acc > limits.max_memory_bytes {
                return Err(RuntimeError::MemoryLimitExceeded {
                    limit: limits.max_memory_bytes,
                });
            }
            Ok(())
        };

        match self {
            Self::Null | Self::Bool(_) | Self::Number(_) => add(total_bytes, VALUE_BASE_BYTES),
            Self::String(s) => {
                if s.len() > limits.max_string_bytes {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_string_bytes,
                    });
                }
                add(total_bytes, VALUE_BASE_BYTES.saturating_add(s.len()))
            }
            Self::Array(items) => {
                if items.len() > limits.max_array_len {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_array_len,
                    });
                }
                add(total_bytes, VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES)?;
                for item in items {
                    item.validate_limits_inner(limits, depth + 1, total_bytes)?;
                }
                Ok(())
            }
            Self::Object(map) => {
                if map.len() > limits.max_object_keys {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_object_keys,
                    });
                }
                add(total_bytes, VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES)?;
                for (k, v) in map {
                    if is_forbidden_property_name(k) {
                        return Err(RuntimeError::ForbiddenIdentifier { name: k.clone() });
                    }
                    if k.len() > limits.max_string_bytes {
                        return Err(RuntimeError::MemoryLimitExceeded {
                            limit: limits.max_string_bytes,
                        });
                    }
                    add(
                        total_bytes,
                        OBJECT_ENTRY_OVERHEAD_BYTES.saturating_add(k.len()),
                    )?;
                    v.validate_limits_inner(limits, depth + 1, total_bytes)?;
                }
                Ok(())
            }
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) | Self::Object(_) => "object",
        }
    }
}

/// Reactive state slot stored inside [`IuiRuntime`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSlot {
    pub value: IuiValue,
    pub initial_value: IuiValue,
    pub setter_name: Option<String>,
    pub user_dirty: bool,
    pub revision: u64,
}

// ---------------------------------------------------------------------------
// Rendered Output Types
// ---------------------------------------------------------------------------

/// Evaluated property value on a [`RenderedIuiNode::Element`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderedPropValue {
    Value(IuiValue),
    Action(String),
}

/// Evaluated node inside a [`RenderedUiBlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderedIuiNode {
    Element {
        id: IuiNodeId,
        kind: PrimitiveKind,
        key: Option<String>,
        props: BTreeMap<String, RenderedPropValue>,
        children: Vec<RenderedIuiNode>,
        auto_closed: bool,
    },
    Text {
        id: IuiNodeId,
        text: String,
    },
    EscapedMarkdown {
        id: IuiNodeId,
        markdown: String,
        reason: String,
    },
}

/// Evaluated `:::ui` block produced by [`IuiRuntime::render`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedUiBlock {
    pub id: String,
    pub title: Option<String>,
    pub derived_values: BTreeMap<String, IuiValue>,
    pub nodes: Vec<RenderedIuiNode>,
    pub closed: bool,
    pub degraded: bool,
}

/// Top-level evaluated block inside [`RenderedIuiTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderedIuiBlock {
    Markdown(String),
    Ui(RenderedUiBlock),
    HtmlSandbox(HtmlSandboxBlock),
    DegradedMarkdown { markdown: String, reason: String },
}

/// Deterministic output produced by [`IuiRuntime::render`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedIuiTree {
    pub blocks: Vec<RenderedIuiBlock>,
    pub diagnostics: Vec<IuiDiagnostic>,
    pub total_nodes: usize,
    pub fuel_consumed: u64,
}

// ---------------------------------------------------------------------------
// Pure Expression Lexer, AST, Parser, and Bounded Evaluator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Null,
    True,
    False,
    Typeof,
    Number(FiniteF64),
    String(String),
    Ident(String),
    // Punctuation
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Semicolon,
    Dot,
    Question,
    FatArrow,
    // Operators
    StrictEq,
    StrictNe,
    Eq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
    And,
    Or,
    Nullish,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    Assign,
    Eof,
}

fn push_token(
    tokens: &mut Vec<Token>,
    token_count: &mut usize,
    max_tokens: usize,
    max_fuel: u64,
    tok: Token,
) -> Result<(), RuntimeError> {
    if *token_count >= max_tokens {
        return Err(RuntimeError::FuelExhausted { limit: max_fuel });
    }
    *token_count += 1;
    tokens.push(tok);
    Ok(())
}

fn tokenize(input: &str, limits: &RuntimeLimits) -> Result<Vec<Token>, RuntimeError> {
    let max_tokens = (limits.max_fuel.min(65_536) as usize)
        .saturating_mul(2)
        .max(256);
    let mut token_count = 0usize;
    let mut tokens = tokenize_inner(input, limits, 0, &mut token_count, max_tokens)?;
    tokens.push(Token::Eof);
    Ok(tokens)
}

fn tokenize_inner(
    input: &str,
    limits: &RuntimeLimits,
    depth: usize,
    token_count: &mut usize,
    max_tokens: usize,
) -> Result<Vec<Token>, RuntimeError> {
    if depth > limits.max_recursion_depth {
        return Err(RuntimeError::RecursionDepthExceeded {
            limit: limits.max_recursion_depth,
        });
    }

    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if *token_count >= max_tokens {
            return Err(RuntimeError::FuelExhausted {
                limit: limits.max_fuel,
            });
        }

        // Single-line `//` comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Multi-line `/* ... */` comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(RuntimeError::ParseError {
                    message: "unterminated block comment".to_string(),
                });
            }
            continue;
        }

        // Quoted strings
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let mut out = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let ch = input[i..]
                    .chars()
                    .next()
                    .ok_or_else(|| RuntimeError::ParseError {
                        message: "unexpected end of string".to_string(),
                    })?;
                if ch as u32 == u32::from(quote) {
                    i += 1;
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(RuntimeError::ParseError {
                            message: "unterminated escape sequence in string".to_string(),
                        });
                    }
                    let esc =
                        input[i..]
                            .chars()
                            .next()
                            .ok_or_else(|| RuntimeError::ParseError {
                                message: "unterminated escape sequence".to_string(),
                            })?;
                    i += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\'' => out.push('\''),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        other => out.push(other),
                    }
                } else {
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if out.len() > limits.max_string_bytes {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_string_bytes,
                    });
                }
            }
            if !closed {
                return Err(RuntimeError::ParseError {
                    message: "unterminated string literal".to_string(),
                });
            }
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::String(out),
            )?;
            continue;
        }

        // Backtick template literal desugared into string concatenation tokens
        if b == b'`' {
            i += 1;
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::LParen,
            )?;
            let mut piece = String::new();
            let mut emitted_any = false;
            let mut closed = false;
            while i < bytes.len() {
                let ch = input[i..]
                    .chars()
                    .next()
                    .ok_or_else(|| RuntimeError::ParseError {
                        message: "unterminated template literal".to_string(),
                    })?;
                if ch == '`' {
                    i += 1;
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(RuntimeError::ParseError {
                            message: "unterminated escape in template literal".to_string(),
                        });
                    }
                    let esc =
                        input[i..]
                            .chars()
                            .next()
                            .ok_or_else(|| RuntimeError::ParseError {
                                message: "unterminated escape in template literal".to_string(),
                            })?;
                    i += esc.len_utf8();
                    match esc {
                        'n' => piece.push('\n'),
                        'r' => piece.push('\r'),
                        't' => piece.push('\t'),
                        '\\' => piece.push('\\'),
                        '`' => piece.push('`'),
                        '$' => piece.push('$'),
                        other => piece.push(other),
                    }
                    if piece.len() > limits.max_string_bytes {
                        return Err(RuntimeError::MemoryLimitExceeded {
                            limit: limits.max_string_bytes,
                        });
                    }
                    continue;
                }
                if ch == '$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    if emitted_any {
                        push_token(
                            &mut tokens,
                            token_count,
                            max_tokens,
                            limits.max_fuel,
                            Token::Plus,
                        )?;
                    }
                    push_token(
                        &mut tokens,
                        token_count,
                        max_tokens,
                        limits.max_fuel,
                        Token::String(std::mem::take(&mut piece)),
                    )?;
                    emitted_any = true;
                    i += 2;
                    let expr_start = i;
                    let mut brace_depth = 1usize;
                    let mut in_quote: Option<u8> = None;
                    while i < bytes.len() && brace_depth > 0 {
                        let cb = bytes[i];
                        if let Some(q) = in_quote {
                            if cb == b'\\' && i + 1 < bytes.len() {
                                i += 2;
                                continue;
                            }
                            if cb == q {
                                in_quote = None;
                            }
                            i += 1;
                        } else {
                            match cb {
                                b'"' | b'\'' => {
                                    in_quote = Some(cb);
                                    i += 1;
                                }
                                b'{' => {
                                    brace_depth += 1;
                                    i += 1;
                                }
                                b'}' => {
                                    brace_depth -= 1;
                                    if brace_depth == 0 {
                                        break;
                                    }
                                    i += 1;
                                }
                                _ => i += 1,
                            }
                        }
                    }
                    if brace_depth != 0 {
                        return Err(RuntimeError::ParseError {
                            message: "unterminated ${...} interpolation in template literal"
                                .to_string(),
                        });
                    }
                    let inner = &input[expr_start..i];
                    i += 1; // consume '}'
                    push_token(
                        &mut tokens,
                        token_count,
                        max_tokens,
                        limits.max_fuel,
                        Token::Plus,
                    )?;
                    push_token(
                        &mut tokens,
                        token_count,
                        max_tokens,
                        limits.max_fuel,
                        Token::Ident("String".to_string()),
                    )?;
                    push_token(
                        &mut tokens,
                        token_count,
                        max_tokens,
                        limits.max_fuel,
                        Token::LParen,
                    )?;
                    let inner_tokens =
                        tokenize_inner(inner, limits, depth + 1, token_count, max_tokens)?;
                    tokens.extend(inner_tokens);
                    push_token(
                        &mut tokens,
                        token_count,
                        max_tokens,
                        limits.max_fuel,
                        Token::RParen,
                    )?;
                    continue;
                }
                piece.push(ch);
                i += ch.len_utf8();
                if piece.len() > limits.max_string_bytes {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: limits.max_string_bytes,
                    });
                }
            }
            if !closed {
                return Err(RuntimeError::ParseError {
                    message: "unterminated template literal".to_string(),
                });
            }
            if !emitted_any || !piece.is_empty() {
                if emitted_any {
                    push_token(
                        &mut tokens,
                        token_count,
                        max_tokens,
                        limits.max_fuel,
                        Token::Plus,
                    )?;
                }
                push_token(
                    &mut tokens,
                    token_count,
                    max_tokens,
                    limits.max_fuel,
                    Token::String(piece),
                )?;
            }
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::RParen,
            )?;
            continue;
        }

        // Numbers (integer, decimal, optional exponent)
        if b.is_ascii_digit() || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                i += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                let exp_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i == exp_start {
                    return Err(RuntimeError::ParseError {
                        message: "invalid exponent in number literal".to_string(),
                    });
                }
            }
            let slice = &input[start..i];
            let parsed: f64 = slice.parse().map_err(|_| RuntimeError::ParseError {
                message: format!("invalid number literal '{slice}'"),
            })?;
            let finite = FiniteF64::new(parsed).ok_or(RuntimeError::NonFiniteNumber)?;
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Number(finite),
            )?;
            continue;
        }

        // Identifiers / keywords
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let word = &input[start..i];
            let tok = match word {
                "null" | "undefined" => Token::Null,
                "true" => Token::True,
                "false" => Token::False,
                "typeof" => Token::Typeof,
                "NaN" | "Infinity" => return Err(RuntimeError::NonFiniteNumber),
                _ => Token::Ident(word.to_string()),
            };
            push_token(&mut tokens, token_count, max_tokens, limits.max_fuel, tok)?;
            continue;
        }

        // Multi-char operators
        let rest = &input[i..];
        if rest.starts_with("===") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::StrictEq,
            )?;
            i += 3;
            continue;
        }
        if rest.starts_with("!==") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::StrictNe,
            )?;
            i += 3;
            continue;
        }
        if rest.starts_with("==") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Eq,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with("!=") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Ne,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with("<=") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Le,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with(">=") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Ge,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with("&&") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::And,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with("||") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Or,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with("??") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::Nullish,
            )?;
            i += 2;
            continue;
        }
        if rest.starts_with("=>") {
            push_token(
                &mut tokens,
                token_count,
                max_tokens,
                limits.max_fuel,
                Token::FatArrow,
            )?;
            i += 2;
            continue;
        }

        // Single-char tokens
        let tok = match b {
            b'(' => Token::LParen,
            b')' => Token::RParen,
            b'[' => Token::LBracket,
            b']' => Token::RBracket,
            b'{' => Token::LBrace,
            b'}' => Token::RBrace,
            b',' => Token::Comma,
            b':' => Token::Colon,
            b';' => Token::Semicolon,
            b'.' => Token::Dot,
            b'?' => Token::Question,
            b'<' => Token::Lt,
            b'>' => Token::Gt,
            b'+' => Token::Plus,
            b'-' => Token::Minus,
            b'*' => Token::Star,
            b'/' => Token::Slash,
            b'%' => Token::Percent,
            b'!' => Token::Bang,
            b'=' => Token::Assign,
            other => {
                return Err(RuntimeError::ParseError {
                    message: format!("unexpected character '{}'", other as char),
                });
            }
        };
        push_token(&mut tokens, token_count, max_tokens, limits.max_fuel, tok)?;
        i += 1;
    }

    Ok(tokens)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnaryOp {
    Not,
    Neg,
    Pos,
    Typeof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    StrictEq,
    StrictNe,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Nullish,
}

#[derive(Debug, Clone)]
enum Expr {
    Literal(IuiValue),
    Ident(String),
    Array(Vec<Expr>),
    Object(Vec<(String, Expr)>),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Member {
        object: Box<Expr>,
        property: String,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    Arrow {
        params: Vec<String>,
        body: Box<Expr>,
    },
}

impl Drop for Expr {
    fn drop(&mut self) {
        let mut stack: Vec<Expr> = Vec::new();
        let drain_children = |node: &mut Expr, stack: &mut Vec<Expr>| match node {
            Expr::Literal(_) | Expr::Ident(_) => {}
            Expr::Array(items) => stack.append(items),
            Expr::Object(entries) => {
                for (_, v) in entries.drain(..) {
                    stack.push(v);
                }
            }
            Expr::Unary { expr, .. }
            | Expr::Member { object: expr, .. }
            | Expr::Arrow { body: expr, .. } => {
                stack.push(std::mem::replace(
                    expr.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
            }
            Expr::Binary { left, right, .. } => {
                stack.push(std::mem::replace(
                    left.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
                stack.push(std::mem::replace(
                    right.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
            }
            Expr::Index { object, index } => {
                stack.push(std::mem::replace(
                    object.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
                stack.push(std::mem::replace(
                    index.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                stack.push(std::mem::replace(
                    cond.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
                stack.push(std::mem::replace(
                    then_expr.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
                stack.push(std::mem::replace(
                    else_expr.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
            }
            Expr::Call { callee, args } => {
                stack.push(std::mem::replace(
                    callee.as_mut(),
                    Expr::Literal(IuiValue::Null),
                ));
                stack.append(args);
            }
        };
        drain_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_children(&mut node, &mut stack);
        }
    }
}

struct ExprParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
    limits: RuntimeLimits,
}

impl<'a> ExprParser<'a> {
    fn new(tokens: &'a [Token], limits: RuntimeLimits) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
            limits,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<(), RuntimeError> {
        if self.peek() == expected {
            self.advance();
            Ok(())
        } else {
            Err(RuntimeError::ParseError {
                message: format!("expected {expected:?}, found {:?}", self.peek()),
            })
        }
    }

    fn enter_depth(&mut self) -> Result<(), RuntimeError> {
        self.depth += 1;
        if self.depth > self.limits.max_recursion_depth {
            return Err(RuntimeError::RecursionDepthExceeded {
                limit: self.limits.max_recursion_depth,
            });
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_full_expr(&mut self) -> Result<Expr, RuntimeError> {
        let expr = self.parse_expr()?;
        if *self.peek() != Token::Eof {
            return Err(RuntimeError::ParseError {
                message: format!("unexpected trailing token {:?}", self.peek()),
            });
        }
        Ok(expr)
    }

    fn parse_expr(&mut self) -> Result<Expr, RuntimeError> {
        self.enter_depth()?;
        let res = self.parse_arrow();
        self.exit_depth();
        res
    }

    fn lookahead_paren_arrow(&self) -> Option<(Vec<String>, usize)> {
        if *self.peek() != Token::LParen {
            return None;
        }
        let mut idx = 1usize;
        let mut params = Vec::new();
        if *self.peek_at(idx) == Token::RParen {
            idx += 1;
            if *self.peek_at(idx) == Token::FatArrow {
                return Some((params, idx + 1));
            }
            return None;
        }
        loop {
            match self.peek_at(idx) {
                Token::Ident(name) => {
                    params.push(name.clone());
                    idx += 1;
                }
                _ => return None,
            }
            match self.peek_at(idx) {
                Token::Comma => {
                    idx += 1;
                }
                Token::RParen => {
                    idx += 1;
                    break;
                }
                _ => return None,
            }
        }
        if *self.peek_at(idx) == Token::FatArrow {
            Some((params, idx + 1))
        } else {
            None
        }
    }

    fn parse_arrow(&mut self) -> Result<Expr, RuntimeError> {
        // Single-param arrow: `x => expr`
        if let Token::Ident(param) = self.peek().clone()
            && *self.peek_at(1) == Token::FatArrow
        {
            if is_forbidden_identifier(&param) {
                return Err(RuntimeError::ForbiddenIdentifier { name: param });
            }
            self.advance();
            self.advance();
            let body = self.parse_expr()?;
            return Ok(Expr::Arrow {
                params: vec![param],
                body: Box::new(body),
            });
        }

        // Parenthesized arrow: `() => expr`, `(x) => expr`, `(x, idx) => expr`
        if let Some((params, consumed)) = self.lookahead_paren_arrow() {
            for p in &params {
                if is_forbidden_identifier(p) {
                    return Err(RuntimeError::ForbiddenIdentifier { name: p.clone() });
                }
            }
            self.pos += consumed;
            let body = self.parse_expr()?;
            return Ok(Expr::Arrow {
                params,
                body: Box::new(body),
            });
        }

        self.parse_ternary()
    }

    fn parse_ternary(&mut self) -> Result<Expr, RuntimeError> {
        let cond = self.parse_nullish_or()?;
        if *self.peek() == Token::Question {
            self.advance();
            let then_expr = self.parse_expr()?;
            self.expect(&Token::Colon)?;
            let else_expr = self.parse_expr()?;
            return Ok(Expr::Ternary {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        Ok(cond)
    }

    fn parse_nullish_or(&mut self) -> Result<Expr, RuntimeError> {
        let mut left = self.parse_and()?;
        let mut entered = 0usize;
        loop {
            let op = match self.peek() {
                Token::Or => BinaryOp::Or,
                Token::Nullish => BinaryOp::Nullish,
                _ => break,
            };
            self.enter_depth()?;
            entered += 1;
            self.advance();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, RuntimeError> {
        let mut left = self.parse_equality()?;
        let mut entered = 0usize;
        while *self.peek() == Token::And {
            self.enter_depth()?;
            entered += 1;
            self.advance();
            let right = self.parse_equality()?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<Expr, RuntimeError> {
        let mut left = self.parse_relational()?;
        let mut entered = 0usize;
        loop {
            let op = match self.peek() {
                Token::StrictEq => BinaryOp::StrictEq,
                Token::StrictNe => BinaryOp::StrictNe,
                Token::Eq => BinaryOp::Eq,
                Token::Ne => BinaryOp::Ne,
                _ => break,
            };
            self.enter_depth()?;
            entered += 1;
            self.advance();
            let right = self.parse_relational()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(left)
    }

    fn parse_relational(&mut self) -> Result<Expr, RuntimeError> {
        let mut left = self.parse_additive()?;
        let mut entered = 0usize;
        loop {
            let op = match self.peek() {
                Token::Lt => BinaryOp::Lt,
                Token::Le => BinaryOp::Le,
                Token::Gt => BinaryOp::Gt,
                Token::Ge => BinaryOp::Ge,
                _ => break,
            };
            self.enter_depth()?;
            entered += 1;
            self.advance();
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, RuntimeError> {
        let mut left = self.parse_multiplicative()?;
        let mut entered = 0usize;
        loop {
            let op = match self.peek() {
                Token::Plus => BinaryOp::Add,
                Token::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.enter_depth()?;
            entered += 1;
            self.advance();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, RuntimeError> {
        let mut left = self.parse_unary()?;
        let mut entered = 0usize;
        loop {
            let op = match self.peek() {
                Token::Star => BinaryOp::Mul,
                Token::Slash => BinaryOp::Div,
                Token::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.enter_depth()?;
            entered += 1;
            self.advance();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, RuntimeError> {
        let op = match self.peek() {
            Token::Bang => Some(UnaryOp::Not),
            Token::Minus => Some(UnaryOp::Neg),
            Token::Plus => Some(UnaryOp::Pos),
            Token::Typeof => Some(UnaryOp::Typeof),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            self.enter_depth()?;
            let inner = self.parse_unary();
            self.exit_depth();
            return Ok(Expr::Unary {
                op,
                expr: Box::new(inner?),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, RuntimeError> {
        let mut expr = self.parse_primary()?;
        let mut entered = 0usize;
        loop {
            match self.peek() {
                Token::Dot => {
                    self.enter_depth()?;
                    entered += 1;
                    self.advance();
                    let prop = match self.advance() {
                        Token::Ident(name) => name,
                        Token::Null => "null".to_string(),
                        Token::True => "true".to_string(),
                        Token::False => "false".to_string(),
                        Token::Typeof => "typeof".to_string(),
                        other => {
                            return Err(RuntimeError::ParseError {
                                message: format!("expected property name after '.', got {other:?}"),
                            });
                        }
                    };
                    if is_forbidden_property_name(&prop) {
                        return Err(RuntimeError::ForbiddenIdentifier { name: prop });
                    }
                    expr = Expr::Member {
                        object: Box::new(expr),
                        property: prop,
                    };
                }
                Token::LBracket => {
                    self.enter_depth()?;
                    entered += 1;
                    self.advance();
                    let idx = self.parse_expr()?;
                    self.expect(&Token::RBracket)?;
                    expr = Expr::Index {
                        object: Box::new(expr),
                        index: Box::new(idx),
                    };
                }
                Token::LParen => {
                    self.enter_depth()?;
                    entered += 1;
                    self.advance();
                    let mut args = Vec::new();
                    if *self.peek() != Token::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if *self.peek() == Token::Comma {
                                self.advance();
                                if *self.peek() == Token::RParen {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Token::RParen)?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                    };
                }
                _ => break,
            }
        }
        self.depth = self.depth.saturating_sub(entered);
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, RuntimeError> {
        match self.advance() {
            Token::Null => Ok(Expr::Literal(IuiValue::Null)),
            Token::True => Ok(Expr::Literal(IuiValue::Bool(true))),
            Token::False => Ok(Expr::Literal(IuiValue::Bool(false))),
            Token::Number(n) => Ok(Expr::Literal(IuiValue::Number(n))),
            Token::String(s) => Ok(Expr::Literal(IuiValue::String(s))),
            Token::Ident(name) => {
                if is_forbidden_identifier(&name) {
                    return Err(RuntimeError::ForbiddenIdentifier { name });
                }
                Ok(Expr::Ident(name))
            }
            Token::LParen => {
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Token::LBracket => {
                let mut items = Vec::new();
                if *self.peek() != Token::RBracket {
                    loop {
                        if items.len() >= self.limits.max_array_len {
                            return Err(RuntimeError::MemoryLimitExceeded {
                                limit: self.limits.max_array_len,
                            });
                        }
                        items.push(self.parse_expr()?);
                        if *self.peek() == Token::Comma {
                            self.advance();
                            if *self.peek() == Token::RBracket {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(Expr::Array(items))
            }
            Token::LBrace => {
                let mut entries = Vec::new();
                if *self.peek() != Token::RBrace {
                    loop {
                        if entries.len() >= self.limits.max_object_keys {
                            return Err(RuntimeError::MemoryLimitExceeded {
                                limit: self.limits.max_object_keys,
                            });
                        }
                        let (key, shorthand) = match self.advance() {
                            Token::Ident(k) => {
                                if is_forbidden_property_name(&k) {
                                    return Err(RuntimeError::ForbiddenIdentifier { name: k });
                                }
                                (k, true)
                            }
                            Token::String(k) => {
                                if is_forbidden_property_name(&k) {
                                    return Err(RuntimeError::ForbiddenIdentifier { name: k });
                                }
                                (k, false)
                            }
                            other => {
                                return Err(RuntimeError::ParseError {
                                    message: format!("expected object key, found {other:?}"),
                                });
                            }
                        };
                        let val = if *self.peek() == Token::Colon {
                            self.advance();
                            self.parse_expr()?
                        } else if shorthand {
                            if is_forbidden_identifier(&key) {
                                return Err(RuntimeError::ForbiddenIdentifier { name: key });
                            }
                            Expr::Ident(key.clone())
                        } else {
                            return Err(RuntimeError::ParseError {
                                message: format!("expected ':' after object key '{key}'"),
                            });
                        };
                        entries.push((key, val));
                        if *self.peek() == Token::Comma {
                            self.advance();
                            if *self.peek() == Token::RBrace {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Expr::Object(entries))
            }
            other => Err(RuntimeError::ParseError {
                message: format!("unexpected token {other:?} in expression"),
            }),
        }
    }
}

struct EvalContext {
    limits: RuntimeLimits,
    fuel_remaining: u64,
    fuel_consumed: u64,
    depth: usize,
    allocated_bytes: usize,
}

impl EvalContext {
    fn new(limits: RuntimeLimits) -> Self {
        Self {
            limits,
            fuel_remaining: limits.max_fuel,
            fuel_consumed: 0,
            depth: 0,
            allocated_bytes: 0,
        }
    }

    fn consume_fuel(&mut self, cost: u64) -> Result<(), RuntimeError> {
        if self.fuel_remaining < cost {
            return Err(RuntimeError::FuelExhausted {
                limit: self.limits.max_fuel,
            });
        }
        self.fuel_remaining -= cost;
        self.fuel_consumed = self.fuel_consumed.saturating_add(cost);
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), RuntimeError> {
        self.depth += 1;
        if self.depth > self.limits.max_recursion_depth {
            return Err(RuntimeError::RecursionDepthExceeded {
                limit: self.limits.max_recursion_depth,
            });
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn account_bytes(&mut self, bytes: usize) -> Result<(), RuntimeError> {
        self.allocated_bytes = self.allocated_bytes.saturating_add(bytes);
        if self.allocated_bytes > self.limits.max_memory_bytes {
            return Err(RuntimeError::MemoryLimitExceeded {
                limit: self.limits.max_memory_bytes,
            });
        }
        Ok(())
    }

    fn check_string(&mut self, s: &str) -> Result<(), RuntimeError> {
        if s.len() > self.limits.max_string_bytes {
            return Err(RuntimeError::MemoryLimitExceeded {
                limit: self.limits.max_string_bytes,
            });
        }
        self.account_bytes(VALUE_BASE_BYTES.saturating_add(s.len()))
    }

    fn eval(
        &mut self,
        expr: &Expr,
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        self.consume_fuel(1)?;
        self.enter_depth()?;
        let res = self.eval_inner(expr, scope);
        self.exit_depth();
        res
    }

    fn eval_inner(
        &mut self,
        expr: &Expr,
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        match expr {
            Expr::Literal(val) => {
                let bytes = val.validate_limits(&self.limits)?;
                self.account_bytes(bytes)?;
                Ok(val.clone())
            }
            Expr::Ident(name) => {
                if is_forbidden_identifier(name) {
                    return Err(RuntimeError::ForbiddenIdentifier { name: name.clone() });
                }
                if let Some(val) = scope.get(name) {
                    self.account_bytes(val.approx_mem_bytes())?;
                    Ok(val.clone())
                } else {
                    self.account_bytes(VALUE_BASE_BYTES)?;
                    Ok(IuiValue::Null)
                }
            }
            Expr::Array(elems) => {
                if elems.len() > self.limits.max_array_len {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: self.limits.max_array_len,
                    });
                }
                let mut out = Vec::with_capacity(elems.len());
                self.account_bytes(VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES)?;
                for el in elems {
                    let v = self.eval(el, scope)?;
                    self.account_bytes(v.approx_mem_bytes())?;
                    out.push(v);
                }
                let result = IuiValue::Array(out);
                result.validate_limits(&self.limits)?;
                Ok(result)
            }
            Expr::Object(entries) => {
                if entries.len() > self.limits.max_object_keys {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: self.limits.max_object_keys,
                    });
                }
                let mut map = BTreeMap::new();
                self.account_bytes(VALUE_BASE_BYTES + COLLECTION_OVERHEAD_BYTES)?;
                for (k, v_expr) in entries {
                    if is_forbidden_property_name(k) {
                        return Err(RuntimeError::ForbiddenIdentifier { name: k.clone() });
                    }
                    if k.len() > self.limits.max_string_bytes {
                        return Err(RuntimeError::MemoryLimitExceeded {
                            limit: self.limits.max_string_bytes,
                        });
                    }
                    self.account_bytes(OBJECT_ENTRY_OVERHEAD_BYTES.saturating_add(k.len()))?;
                    let val = self.eval(v_expr, scope)?;
                    self.account_bytes(val.approx_mem_bytes())?;
                    map.insert(k.clone(), val);
                }
                let result = IuiValue::Object(map);
                result.validate_limits(&self.limits)?;
                Ok(result)
            }
            Expr::Unary { op, expr } => {
                let v = self.eval(expr, scope)?;
                match op {
                    UnaryOp::Not => Ok(IuiValue::Bool(!v.is_truthy())),
                    UnaryOp::Neg => {
                        let n = coerce_to_number(&v)?;
                        IuiValue::number(-n)
                    }
                    UnaryOp::Pos => {
                        let n = coerce_to_number(&v)?;
                        IuiValue::number(n)
                    }
                    UnaryOp::Typeof => Ok(IuiValue::String(v.type_name().to_string())),
                }
            }
            Expr::Binary { op, left, right } => {
                // Short-circuit logical operators MUST NOT evaluate `right` when short-circuited.
                match op {
                    BinaryOp::And => {
                        let l = self.eval(left, scope)?;
                        if !l.is_truthy() {
                            return Ok(l);
                        }
                        return self.eval(right, scope);
                    }
                    BinaryOp::Or => {
                        let l = self.eval(left, scope)?;
                        if l.is_truthy() {
                            return Ok(l);
                        }
                        return self.eval(right, scope);
                    }
                    BinaryOp::Nullish => {
                        let l = self.eval(left, scope)?;
                        if !matches!(l, IuiValue::Null) {
                            return Ok(l);
                        }
                        return self.eval(right, scope);
                    }
                    _ => {}
                }

                let l = self.eval(left, scope)?;
                let r = self.eval(right, scope)?;
                self.eval_binary(*op, &l, &r)
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.eval(cond, scope)?;
                if c.is_truthy() {
                    self.eval(then_expr, scope)
                } else {
                    self.eval(else_expr, scope)
                }
            }
            Expr::Member { object, property } => {
                if is_forbidden_property_name(property) {
                    return Err(RuntimeError::ForbiddenIdentifier {
                        name: property.clone(),
                    });
                }
                let obj = self.eval(object, scope)?;
                match obj {
                    IuiValue::Array(items) if property == "length" => {
                        IuiValue::number(items.len() as f64)
                    }
                    IuiValue::String(s) if property == "length" => {
                        IuiValue::number(s.chars().count() as f64)
                    }
                    IuiValue::Object(map) => {
                        Ok(map.get(property).cloned().unwrap_or(IuiValue::Null))
                    }
                    IuiValue::Null => Err(RuntimeError::InvalidOperation {
                        message: format!("cannot read property '{property}' of null"),
                    }),
                    other => Err(RuntimeError::InvalidOperation {
                        message: format!(
                            "property '{property}' is not accessible on {}",
                            other.type_name()
                        ),
                    }),
                }
            }
            Expr::Index { object, index } => {
                let obj = self.eval(object, scope)?;
                let idx = self.eval(index, scope)?;
                match (obj, idx) {
                    (IuiValue::Array(items), IuiValue::Number(n)) => {
                        let raw = n.get();
                        if raw < 0.0 || raw.fract() != 0.0 {
                            return Ok(IuiValue::Null);
                        }
                        let i = raw as usize;
                        Ok(items.get(i).cloned().unwrap_or(IuiValue::Null))
                    }
                    (IuiValue::String(s), IuiValue::Number(n)) => {
                        let raw = n.get();
                        if raw < 0.0 || raw.fract() != 0.0 {
                            return Ok(IuiValue::Null);
                        }
                        let i = raw as usize;
                        Ok(s.chars()
                            .nth(i)
                            .map_or(IuiValue::Null, |c| IuiValue::String(c.to_string())))
                    }
                    (IuiValue::Object(map), IuiValue::String(key)) => {
                        if is_forbidden_property_name(&key) {
                            return Err(RuntimeError::ForbiddenIdentifier { name: key });
                        }
                        Ok(map.get(&key).cloned().unwrap_or(IuiValue::Null))
                    }
                    (IuiValue::Object(map), IuiValue::Number(n)) => {
                        let key = format!("{}", n.get());
                        Ok(map.get(&key).cloned().unwrap_or(IuiValue::Null))
                    }
                    (IuiValue::Null, _) => Err(RuntimeError::InvalidOperation {
                        message: "cannot index into null".to_string(),
                    }),
                    (target, key) => Err(RuntimeError::InvalidOperation {
                        message: format!(
                            "cannot index {} with {}",
                            target.type_name(),
                            key.type_name()
                        ),
                    }),
                }
            }
            Expr::Call { callee, args } => self.eval_call(callee, args, scope),
            Expr::Arrow { .. } => Err(RuntimeError::InvalidOperation {
                message: "arrow function cannot be used as a standalone value".to_string(),
            }),
        }
    }

    fn eval_binary(
        &mut self,
        op: BinaryOp,
        l: &IuiValue,
        r: &IuiValue,
    ) -> Result<IuiValue, RuntimeError> {
        match op {
            BinaryOp::Add => match (l, r) {
                (IuiValue::String(_), _) | (_, IuiValue::String(_)) => {
                    let mut combined = l.to_display_string();
                    combined.push_str(&r.to_display_string());
                    self.check_string(&combined)?;
                    Ok(IuiValue::String(combined))
                }
                (IuiValue::Number(a), IuiValue::Number(b)) => IuiValue::number(a.get() + b.get()),
                _ => Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "cannot apply '+' to {} and {}",
                        l.type_name(),
                        r.type_name()
                    ),
                }),
            },
            BinaryOp::Sub => match (l, r) {
                (IuiValue::Number(a), IuiValue::Number(b)) => IuiValue::number(a.get() - b.get()),
                _ => Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "cannot apply '-' to {} and {}",
                        l.type_name(),
                        r.type_name()
                    ),
                }),
            },
            BinaryOp::Mul => match (l, r) {
                (IuiValue::Number(a), IuiValue::Number(b)) => IuiValue::number(a.get() * b.get()),
                _ => Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "cannot apply '*' to {} and {}",
                        l.type_name(),
                        r.type_name()
                    ),
                }),
            },
            BinaryOp::Div => match (l, r) {
                (IuiValue::Number(a), IuiValue::Number(b)) => {
                    if b.get() == 0.0 {
                        return Err(RuntimeError::DivisionByZero);
                    }
                    IuiValue::number(a.get() / b.get())
                }
                _ => Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "cannot apply '/' to {} and {}",
                        l.type_name(),
                        r.type_name()
                    ),
                }),
            },
            BinaryOp::Mod => match (l, r) {
                (IuiValue::Number(a), IuiValue::Number(b)) => {
                    if b.get() == 0.0 {
                        return Err(RuntimeError::DivisionByZero);
                    }
                    IuiValue::number(a.get() % b.get())
                }
                _ => Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "cannot apply '%' to {} and {}",
                        l.type_name(),
                        r.type_name()
                    ),
                }),
            },
            BinaryOp::StrictEq => Ok(IuiValue::Bool(l == r)),
            BinaryOp::StrictNe => Ok(IuiValue::Bool(l != r)),
            BinaryOp::Eq => Ok(IuiValue::Bool(loose_eq(l, r))),
            BinaryOp::Ne => Ok(IuiValue::Bool(!loose_eq(l, r))),
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                let ord = match (l, r) {
                    (IuiValue::Number(a), IuiValue::Number(b)) => a.cmp(b),
                    (IuiValue::String(a), IuiValue::String(b)) => a.cmp(b),
                    (IuiValue::Bool(a), IuiValue::Bool(b)) => a.cmp(b),
                    _ => {
                        return Err(RuntimeError::InvalidOperation {
                            message: format!(
                                "cannot order {} and {}",
                                l.type_name(),
                                r.type_name()
                            ),
                        });
                    }
                };
                let matched = match op {
                    BinaryOp::Lt => ord == Ordering::Less,
                    BinaryOp::Le => ord != Ordering::Greater,
                    BinaryOp::Gt => ord == Ordering::Greater,
                    BinaryOp::Ge => ord != Ordering::Less,
                    _ => unreachable!(),
                };
                Ok(IuiValue::Bool(matched))
            }
            BinaryOp::And | BinaryOp::Or | BinaryOp::Nullish => unreachable!(),
        }
    }

    fn eval_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        match callee {
            Expr::Ident(name) => {
                if is_forbidden_identifier(name) {
                    return Err(RuntimeError::ForbiddenIdentifier { name: name.clone() });
                }
                match name.as_str() {
                    "Number" => {
                        if args.is_empty() {
                            return IuiValue::number(0.0);
                        }
                        let v = self.eval(&args[0], scope)?;
                        let n = coerce_to_number(&v)?;
                        IuiValue::number(n)
                    }
                    "String" => {
                        if args.is_empty() {
                            return Ok(IuiValue::String(String::new()));
                        }
                        let v = self.eval(&args[0], scope)?;
                        let s = v.to_display_string();
                        self.check_string(&s)?;
                        Ok(IuiValue::String(s))
                    }
                    "Boolean" => {
                        if args.is_empty() {
                            return Ok(IuiValue::Bool(false));
                        }
                        let v = self.eval(&args[0], scope)?;
                        Ok(IuiValue::Bool(v.is_truthy()))
                    }
                    _ => Err(RuntimeError::InvalidOperation {
                        message: format!("function '{name}' is not a whitelisted pure helper"),
                    }),
                }
            }
            Expr::Member { object, property } => {
                if is_forbidden_property_name(property) {
                    return Err(RuntimeError::ForbiddenIdentifier {
                        name: property.clone(),
                    });
                }
                // Pure Math.* global helper namespace
                if let Expr::Ident(ns) = object.as_ref()
                    && ns == "Math"
                    && !scope.contains_key("Math")
                {
                    return self.eval_math_call(property, args, scope);
                }
                let receiver = self.eval(object, scope)?;
                match receiver {
                    IuiValue::Array(items) => self.eval_array_method(&items, property, args, scope),
                    IuiValue::String(s) => self.eval_string_method(&s, property, args, scope),
                    IuiValue::Number(n) => self.eval_number_method(n, property, args, scope),
                    other => Err(RuntimeError::InvalidOperation {
                        message: format!(
                            "method '.{property}()' is not supported on {}",
                            other.type_name()
                        ),
                    }),
                }
            }
            _ => Err(RuntimeError::InvalidOperation {
                message: "expression is not callable".to_string(),
            }),
        }
    }

    fn eval_math_call(
        &mut self,
        method: &str,
        args: &[Expr],
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        let mut nums = Vec::with_capacity(args.len());
        for arg in args {
            let v = self.eval(arg, scope)?;
            nums.push(coerce_to_number(&v)?);
        }
        match method {
            "min" => {
                if nums.is_empty() {
                    return Err(RuntimeError::InvalidOperation {
                        message: "Math.min requires at least 1 finite argument".to_string(),
                    });
                }
                let mut best = FiniteF64::new(nums[0]).ok_or(RuntimeError::NonFiniteNumber)?;
                for n in nums.into_iter().skip(1) {
                    let cand = FiniteF64::new(n).ok_or(RuntimeError::NonFiniteNumber)?;
                    if cand < best {
                        best = cand;
                    }
                }
                Ok(IuiValue::Number(best))
            }
            "max" => {
                if nums.is_empty() {
                    return Err(RuntimeError::InvalidOperation {
                        message: "Math.max requires at least 1 finite argument".to_string(),
                    });
                }
                let mut best = FiniteF64::new(nums[0]).ok_or(RuntimeError::NonFiniteNumber)?;
                for n in nums.into_iter().skip(1) {
                    let cand = FiniteF64::new(n).ok_or(RuntimeError::NonFiniteNumber)?;
                    if cand > best {
                        best = cand;
                    }
                }
                Ok(IuiValue::Number(best))
            }
            "abs" => {
                let x = expect_num_arg(&nums, 0, "Math.abs")?;
                IuiValue::number(x.abs())
            }
            "round" => {
                let x = expect_num_arg(&nums, 0, "Math.round")?;
                IuiValue::number(x.round())
            }
            "floor" => {
                let x = expect_num_arg(&nums, 0, "Math.floor")?;
                IuiValue::number(x.floor())
            }
            "ceil" => {
                let x = expect_num_arg(&nums, 0, "Math.ceil")?;
                IuiValue::number(x.ceil())
            }
            "clamp" => {
                if nums.len() != 3 {
                    return Err(RuntimeError::InvalidOperation {
                        message: "Math.clamp requires exactly 3 arguments (x, min, max)"
                            .to_string(),
                    });
                }
                let (x, lo, hi) = (nums[0], nums[1], nums[2]);
                if lo > hi {
                    return Err(RuntimeError::InvalidOperation {
                        message: "Math.clamp min must be <= max".to_string(),
                    });
                }
                IuiValue::number(x.clamp(lo, hi))
            }
            _ => Err(RuntimeError::InvalidOperation {
                message: format!("Math.{method} is not a whitelisted pure Math helper"),
            }),
        }
    }

    fn eval_arrow_with_args(
        &mut self,
        params: &[String],
        body: &Expr,
        call_args: &[IuiValue],
        outer_scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        let mut child_scope = outer_scope.clone();
        for (idx, param) in params.iter().enumerate() {
            let val = call_args.get(idx).cloned().unwrap_or(IuiValue::Null);
            child_scope.insert(param.clone(), val);
        }
        self.eval(body, &child_scope)
    }

    fn eval_array_method(
        &mut self,
        items: &[IuiValue],
        method: &str,
        args: &[Expr],
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        match method {
            "filter" => {
                let (params, body) = expect_arrow_arg(args, "filter")?;
                let mut out = Vec::new();
                for (idx, item) in items.iter().enumerate() {
                    self.consume_fuel(1)?;
                    let idx_val = IuiValue::number(idx as f64)?;
                    let keep =
                        self.eval_arrow_with_args(params, body, &[item.clone(), idx_val], scope)?;
                    if keep.is_truthy() {
                        if out.len() >= self.limits.max_array_len {
                            return Err(RuntimeError::MemoryLimitExceeded {
                                limit: self.limits.max_array_len,
                            });
                        }
                        self.account_bytes(item.approx_mem_bytes())?;
                        out.push(item.clone());
                    }
                }
                Ok(IuiValue::Array(out))
            }
            "map" => {
                let (params, body) = expect_arrow_arg(args, "map")?;
                if items.len() > self.limits.max_array_len {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: self.limits.max_array_len,
                    });
                }
                let mut out = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    self.consume_fuel(1)?;
                    let idx_val = IuiValue::number(idx as f64)?;
                    let mapped =
                        self.eval_arrow_with_args(params, body, &[item.clone(), idx_val], scope)?;
                    self.account_bytes(mapped.approx_mem_bytes())?;
                    out.push(mapped);
                }
                Ok(IuiValue::Array(out))
            }
            "find" => {
                let (params, body) = expect_arrow_arg(args, "find")?;
                for (idx, item) in items.iter().enumerate() {
                    self.consume_fuel(1)?;
                    let idx_val = IuiValue::number(idx as f64)?;
                    let matched =
                        self.eval_arrow_with_args(params, body, &[item.clone(), idx_val], scope)?;
                    if matched.is_truthy() {
                        return Ok(item.clone());
                    }
                }
                Ok(IuiValue::Null)
            }
            "some" => {
                let (params, body) = expect_arrow_arg(args, "some")?;
                for (idx, item) in items.iter().enumerate() {
                    self.consume_fuel(1)?;
                    let idx_val = IuiValue::number(idx as f64)?;
                    let matched =
                        self.eval_arrow_with_args(params, body, &[item.clone(), idx_val], scope)?;
                    if matched.is_truthy() {
                        return Ok(IuiValue::Bool(true));
                    }
                }
                Ok(IuiValue::Bool(false))
            }
            "every" => {
                let (params, body) = expect_arrow_arg(args, "every")?;
                for (idx, item) in items.iter().enumerate() {
                    self.consume_fuel(1)?;
                    let idx_val = IuiValue::number(idx as f64)?;
                    let matched =
                        self.eval_arrow_with_args(params, body, &[item.clone(), idx_val], scope)?;
                    if !matched.is_truthy() {
                        return Ok(IuiValue::Bool(false));
                    }
                }
                Ok(IuiValue::Bool(true))
            }
            "slice" => {
                let len = items.len();
                let start = match args.first() {
                    Some(e) => {
                        let v = self.eval(e, scope)?;
                        resolve_slice_index(coerce_to_number(&v)? as i64, len)
                    }
                    None => 0,
                };
                let end = match args.get(1) {
                    Some(e) => {
                        let v = self.eval(e, scope)?;
                        resolve_slice_index(coerce_to_number(&v)? as i64, len)
                    }
                    None => len,
                };
                let mut out = Vec::new();
                if start < end {
                    for item in &items[start..end] {
                        self.consume_fuel(1)?;
                        self.account_bytes(item.approx_mem_bytes())?;
                        out.push(item.clone());
                    }
                }
                Ok(IuiValue::Array(out))
            }
            "includes" => {
                let needle = match args.first() {
                    Some(e) => self.eval(e, scope)?,
                    None => IuiValue::Null,
                };
                for item in items {
                    self.consume_fuel(1)?;
                    if item == &needle {
                        return Ok(IuiValue::Bool(true));
                    }
                }
                Ok(IuiValue::Bool(false))
            }
            "join" => {
                let sep = match args.first() {
                    Some(e) => {
                        let v = self.eval(e, scope)?;
                        if matches!(v, IuiValue::Null) {
                            ",".to_string()
                        } else {
                            v.to_display_string()
                        }
                    }
                    None => ",".to_string(),
                };
                let mut out = String::new();
                for (idx, item) in items.iter().enumerate() {
                    self.consume_fuel(1)?;
                    if idx > 0 {
                        out.push_str(&sep);
                    }
                    if !matches!(item, IuiValue::Null) {
                        out.push_str(&item.to_display_string());
                    }
                    if out.len() > self.limits.max_string_bytes {
                        return Err(RuntimeError::MemoryLimitExceeded {
                            limit: self.limits.max_string_bytes,
                        });
                    }
                }
                self.check_string(&out)?;
                Ok(IuiValue::String(out))
            }
            "sort" => {
                let cloned = items.to_vec();
                self.account_bytes(
                    cloned
                        .iter()
                        .map(IuiValue::approx_mem_bytes)
                        .fold(VALUE_BASE_BYTES, usize::saturating_add),
                )?;
                if args.is_empty() {
                    let mut sorted = cloned;
                    let cost = (sorted.len() as u64).max(1);
                    self.consume_fuel(cost)?;
                    sorted.sort();
                    Ok(IuiValue::Array(sorted))
                } else {
                    let (params, body) = expect_arrow_arg(args, "sort")?;
                    let sorted = self.merge_sort_with_arrow(cloned, params, body, scope)?;
                    Ok(IuiValue::Array(sorted))
                }
            }
            "reverse" => {
                let mut out = Vec::with_capacity(items.len());
                for item in items.iter().rev() {
                    self.consume_fuel(1)?;
                    self.account_bytes(item.approx_mem_bytes())?;
                    out.push(item.clone());
                }
                Ok(IuiValue::Array(out))
            }
            "concat" => {
                let mut out = items.to_vec();
                for item in &out {
                    self.consume_fuel(1)?;
                    self.account_bytes(item.approx_mem_bytes())?;
                }
                for arg in args {
                    let val = self.eval(arg, scope)?;
                    match val {
                        IuiValue::Array(more) => {
                            for el in more {
                                self.consume_fuel(1)?;
                                if out.len() >= self.limits.max_array_len {
                                    return Err(RuntimeError::MemoryLimitExceeded {
                                        limit: self.limits.max_array_len,
                                    });
                                }
                                self.account_bytes(el.approx_mem_bytes())?;
                                out.push(el);
                            }
                        }
                        other => {
                            self.consume_fuel(1)?;
                            if out.len() >= self.limits.max_array_len {
                                return Err(RuntimeError::MemoryLimitExceeded {
                                    limit: self.limits.max_array_len,
                                });
                            }
                            self.account_bytes(other.approx_mem_bytes())?;
                            out.push(other);
                        }
                    }
                }
                Ok(IuiValue::Array(out))
            }
            _ => Err(RuntimeError::InvalidOperation {
                message: format!("array method '.{method}()' is not whitelisted"),
            }),
        }
    }

    /// Deterministic stable merge sort using an arrow comparator with strict fuel accounting.
    fn merge_sort_with_arrow(
        &mut self,
        items: Vec<IuiValue>,
        params: &[String],
        body: &Expr,
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<Vec<IuiValue>, RuntimeError> {
        if items.len() <= 1 {
            return Ok(items);
        }
        self.enter_depth()?;
        let mid = items.len() / 2;
        let left = self.merge_sort_with_arrow(items[..mid].to_vec(), params, body, scope);
        let right = match left {
            Ok(l) => match self.merge_sort_with_arrow(items[mid..].to_vec(), params, body, scope) {
                Ok(r) => Ok((l, r)),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        self.exit_depth();
        let (left, right) = right?;

        let mut merged = Vec::with_capacity(left.len() + right.len());
        let (mut i, mut j) = (0usize, 0usize);
        while i < left.len() && j < right.len() {
            self.consume_fuel(1)?;
            let cmp_val = self.eval_arrow_with_args(
                params,
                body,
                &[left[i].clone(), right[j].clone()],
                scope,
            )?;
            let cmp_num = coerce_to_number(&cmp_val)?;
            if cmp_num <= 0.0 {
                merged.push(left[i].clone());
                i += 1;
            } else {
                merged.push(right[j].clone());
                j += 1;
            }
        }
        merged.extend_from_slice(&left[i..]);
        merged.extend_from_slice(&right[j..]);
        Ok(merged)
    }

    fn eval_string_method(
        &mut self,
        s: &str,
        method: &str,
        args: &[Expr],
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        match method {
            "toLowerCase" => {
                let res = s.to_lowercase();
                self.check_string(&res)?;
                Ok(IuiValue::String(res))
            }
            "toUpperCase" => {
                let res = s.to_uppercase();
                self.check_string(&res)?;
                Ok(IuiValue::String(res))
            }
            "trim" => {
                let res = s.trim().to_string();
                self.check_string(&res)?;
                Ok(IuiValue::String(res))
            }
            "includes" => {
                let sub = eval_string_arg(self, args.first(), scope)?;
                Ok(IuiValue::Bool(s.contains(&sub)))
            }
            "startsWith" => {
                let prefix = eval_string_arg(self, args.first(), scope)?;
                Ok(IuiValue::Bool(s.starts_with(&prefix)))
            }
            "endsWith" => {
                let suffix = eval_string_arg(self, args.first(), scope)?;
                Ok(IuiValue::Bool(s.ends_with(&suffix)))
            }
            "slice" => {
                let chars: Vec<char> = s.chars().collect();
                let len = chars.len();
                let start = match args.first() {
                    Some(e) => {
                        let v = self.eval(e, scope)?;
                        resolve_slice_index(coerce_to_number(&v)? as i64, len)
                    }
                    None => 0,
                };
                let end = match args.get(1) {
                    Some(e) => {
                        let v = self.eval(e, scope)?;
                        resolve_slice_index(coerce_to_number(&v)? as i64, len)
                    }
                    None => len,
                };
                let res: String = if start < end {
                    chars[start..end].iter().collect()
                } else {
                    String::new()
                };
                self.check_string(&res)?;
                Ok(IuiValue::String(res))
            }
            "split" => {
                let sep = match args.first() {
                    Some(e) => Some(self.eval(e, scope)?.to_display_string()),
                    None => None,
                };
                let mut parts = Vec::new();
                match sep.as_deref() {
                    None => {
                        self.check_string(s)?;
                        parts.push(IuiValue::String(s.to_string()));
                    }
                    Some("") => {
                        for ch in s.chars() {
                            self.consume_fuel(1)?;
                            if parts.len() >= self.limits.max_array_len {
                                return Err(RuntimeError::MemoryLimitExceeded {
                                    limit: self.limits.max_array_len,
                                });
                            }
                            let piece = ch.to_string();
                            self.check_string(&piece)?;
                            parts.push(IuiValue::String(piece));
                        }
                    }
                    Some(delim) => {
                        for part in s.split(delim) {
                            self.consume_fuel(1)?;
                            if parts.len() >= self.limits.max_array_len {
                                return Err(RuntimeError::MemoryLimitExceeded {
                                    limit: self.limits.max_array_len,
                                });
                            }
                            self.check_string(part)?;
                            parts.push(IuiValue::String(part.to_string()));
                        }
                    }
                }
                Ok(IuiValue::Array(parts))
            }
            "replace" => {
                let from = eval_string_arg(self, args.first(), scope)?;
                let to = eval_string_arg(self, args.get(1), scope)?;
                let res = s.replacen(&from, &to, 1);
                self.check_string(&res)?;
                Ok(IuiValue::String(res))
            }
            _ => Err(RuntimeError::InvalidOperation {
                message: format!("string method '.{method}()' is not whitelisted"),
            }),
        }
    }

    fn eval_number_method(
        &mut self,
        n: FiniteF64,
        method: &str,
        args: &[Expr],
        scope: &BTreeMap<String, IuiValue>,
    ) -> Result<IuiValue, RuntimeError> {
        match method {
            "toFixed" => {
                let decimals = match args.first() {
                    Some(e) => {
                        let v = self.eval(e, scope)?;
                        let raw = coerce_to_number(&v)?;
                        raw.clamp(0.0, 12.0) as usize
                    }
                    None => 0,
                };
                let mut formatted = format!("{:.prec$}", n.get(), prec = decimals);
                // Normalize negative zero string (e.g. "-0.00" -> "0.00")
                if formatted.starts_with('-')
                    && formatted[1..].chars().all(|c| c == '0' || c == '.')
                {
                    formatted.remove(0);
                }
                self.check_string(&formatted)?;
                Ok(IuiValue::String(formatted))
            }
            _ => Err(RuntimeError::InvalidOperation {
                message: format!("number method '.{method}()' is not whitelisted"),
            }),
        }
    }
}

fn expect_arrow_arg<'a>(
    args: &'a [Expr],
    method: &str,
) -> Result<(&'a [String], &'a Expr), RuntimeError> {
    match args.first() {
        Some(Expr::Arrow { params, body }) => Ok((params.as_slice(), body.as_ref())),
        _ => Err(RuntimeError::InvalidOperation {
            message: format!(".{method}() requires an arrow function argument"),
        }),
    }
}

fn expect_num_arg(nums: &[f64], idx: usize, name: &str) -> Result<f64, RuntimeError> {
    nums.get(idx)
        .copied()
        .ok_or_else(|| RuntimeError::InvalidOperation {
            message: format!("{name} requires argument at index {idx}"),
        })
}

fn eval_string_arg(
    ctx: &mut EvalContext,
    arg: Option<&Expr>,
    scope: &BTreeMap<String, IuiValue>,
) -> Result<String, RuntimeError> {
    match arg {
        Some(e) => Ok(ctx.eval(e, scope)?.to_display_string()),
        None => Ok(String::new()),
    }
}

fn resolve_slice_index(raw: i64, len: usize) -> usize {
    let len_i64 = len as i64;
    if raw < 0 {
        (len_i64 + raw).max(0) as usize
    } else {
        raw.min(len_i64) as usize
    }
}

fn coerce_to_number(val: &IuiValue) -> Result<f64, RuntimeError> {
    match val {
        IuiValue::Number(n) => Ok(n.get()),
        IuiValue::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        IuiValue::Null => Ok(0.0),
        IuiValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(0.0);
            }
            let parsed: f64 = trimmed
                .parse()
                .map_err(|_| RuntimeError::InvalidOperation {
                    message: format!("cannot coerce string '{trimmed}' to finite number"),
                })?;
            FiniteF64::new(parsed)
                .map(FiniteF64::get)
                .ok_or(RuntimeError::NonFiniteNumber)
        }
        other => Err(RuntimeError::InvalidOperation {
            message: format!("cannot coerce {} to finite number", other.type_name()),
        }),
    }
}

fn loose_eq(l: &IuiValue, r: &IuiValue) -> bool {
    if l == r {
        return true;
    }
    match (l, r) {
        (IuiValue::Number(n), IuiValue::String(s)) | (IuiValue::String(s), IuiValue::Number(n)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return n.get() == 0.0;
            }
            trimmed
                .parse::<f64>()
                .ok()
                .and_then(FiniteF64::new)
                .is_some_and(|parsed| parsed == *n)
        }
        (IuiValue::Bool(b), IuiValue::Number(n)) | (IuiValue::Number(n), IuiValue::Bool(b)) => {
            let bn = if *b { 1.0 } else { 0.0 };
            n.get() == bn
        }
        _ => false,
    }
}

/// Evaluates a pure deterministic IUI expression under strict fuel, depth, and memory caps.
pub fn eval_expr(
    expr: &str,
    scope: &BTreeMap<String, IuiValue>,
    limits: &RuntimeLimits,
) -> Result<IuiValue, RuntimeError> {
    eval_expr_with_fuel(expr, scope, limits).map(|(val, _)| val)
}

/// Evaluates a pure deterministic IUI expression and returns `(value, fuel_consumed)`.
pub fn eval_expr_with_fuel(
    expr: &str,
    scope: &BTreeMap<String, IuiValue>,
    limits: &RuntimeLimits,
) -> Result<(IuiValue, u64), RuntimeError> {
    let tokens = tokenize(expr, limits)?;
    let mut parser = ExprParser::new(&tokens, *limits);
    let ast = parser.parse_full_expr()?;
    let mut ctx = EvalContext::new(*limits);
    let val = ctx.eval(&ast, scope)?;
    Ok((val, ctx.fuel_consumed))
}

// ---------------------------------------------------------------------------
// Action Statement Parsing & Execution for `dispatch_event`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ActionStmt {
    Let {
        name: String,
        expr: Expr,
    },
    Call {
        callee: String,
        args: Vec<Expr>,
    },
    If {
        cond: Expr,
        then_stmts: Vec<ActionStmt>,
        else_stmts: Vec<ActionStmt>,
    },
}

fn parse_action_entry(
    src: &str,
    limits: RuntimeLimits,
) -> Result<(Option<String>, Vec<ActionStmt>), RuntimeError> {
    let tokens = tokenize(src, &limits)?;
    let mut p = ExprParser::new(&tokens, limits);

    // Check optional arrow header: `() => ...`, `(v) => ...`, `v => ...`
    let param = if let Token::Ident(name) = p.peek().clone() {
        if *p.peek_at(1) == Token::FatArrow {
            if is_forbidden_identifier(&name) {
                return Err(RuntimeError::ForbiddenIdentifier { name });
            }
            p.advance();
            p.advance();
            Some(name)
        } else {
            None
        }
    } else if let Some((params, consumed)) = p.lookahead_paren_arrow() {
        if params.len() > 1 {
            return Err(RuntimeError::ParseError {
                message: "action handlers accept at most 1 event parameter".to_string(),
            });
        }
        for param_name in &params {
            if is_forbidden_identifier(param_name) {
                return Err(RuntimeError::ForbiddenIdentifier {
                    name: param_name.clone(),
                });
            }
        }
        p.pos += consumed;
        params.into_iter().next()
    } else {
        None
    };

    let stmts = if *p.peek() == Token::LBrace {
        parse_action_block(&mut p)?
    } else {
        parse_action_stmt_list(&mut p, &Token::Eof)?
    };
    if *p.peek() != Token::Eof {
        return Err(RuntimeError::ParseError {
            message: format!("unexpected trailing token {:?} in action", p.peek()),
        });
    }
    Ok((param, stmts))
}

fn parse_action_block(p: &mut ExprParser<'_>) -> Result<Vec<ActionStmt>, RuntimeError> {
    p.enter_depth()?;
    p.expect(&Token::LBrace)?;
    let stmts = parse_action_stmt_list(p, &Token::RBrace);
    p.exit_depth();
    let stmts = stmts?;
    p.expect(&Token::RBrace)?;
    Ok(stmts)
}

fn parse_action_stmt_list(
    p: &mut ExprParser<'_>,
    terminator: &Token,
) -> Result<Vec<ActionStmt>, RuntimeError> {
    let mut stmts = Vec::new();
    while p.peek() != terminator && *p.peek() != Token::Eof {
        while *p.peek() == Token::Semicolon {
            p.advance();
        }
        if p.peek() == terminator || *p.peek() == Token::Eof {
            break;
        }
        stmts.push(parse_single_action_stmt(p)?);
        while *p.peek() == Token::Semicolon {
            p.advance();
        }
    }
    Ok(stmts)
}

fn parse_single_action_stmt(p: &mut ExprParser<'_>) -> Result<ActionStmt, RuntimeError> {
    p.enter_depth()?;
    let res = parse_single_action_stmt_inner(p);
    p.exit_depth();
    res
}

fn parse_single_action_stmt_inner(p: &mut ExprParser<'_>) -> Result<ActionStmt, RuntimeError> {
    match p.peek().clone() {
        Token::Ident(kw) if kw == "const" || kw == "let" => {
            p.advance();
            let name = match p.advance() {
                Token::Ident(n) => n,
                other => {
                    return Err(RuntimeError::ParseError {
                        message: format!("expected variable name after '{kw}', got {other:?}"),
                    });
                }
            };
            if is_forbidden_identifier(&name) {
                return Err(RuntimeError::ForbiddenIdentifier { name });
            }
            p.expect(&Token::Assign)?;
            let expr = p.parse_expr()?;
            Ok(ActionStmt::Let { name, expr })
        }
        Token::Ident(kw) if kw == "if" => {
            p.advance();
            p.expect(&Token::LParen)?;
            let cond = p.parse_expr()?;
            p.expect(&Token::RParen)?;
            let then_stmts = if *p.peek() == Token::LBrace {
                parse_action_block(p)?
            } else {
                vec![parse_single_action_stmt(p)?]
            };
            let else_stmts = if matches!(p.peek(), Token::Ident(e) if e == "else") {
                p.advance();
                if *p.peek() == Token::LBrace {
                    parse_action_block(p)?
                } else {
                    vec![parse_single_action_stmt(p)?]
                }
            } else {
                Vec::new()
            };
            Ok(ActionStmt::If {
                cond,
                then_stmts,
                else_stmts,
            })
        }
        Token::Ident(callee) => {
            p.advance();
            if *p.peek() == Token::LParen {
                p.advance();
                let mut args = Vec::new();
                if *p.peek() != Token::RParen {
                    loop {
                        args.push(p.parse_expr()?);
                        if *p.peek() == Token::Comma {
                            p.advance();
                            if *p.peek() == Token::RParen {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                p.expect(&Token::RParen)?;
                Ok(ActionStmt::Call { callee, args })
            } else {
                Err(RuntimeError::ParseError {
                    message: format!("expected function call after '{callee}'"),
                })
            }
        }
        other => Err(RuntimeError::ParseError {
            message: format!("unexpected token {other:?} in action statement"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Tier 1 Deterministic Reactive Runtime (`IuiRuntime`)
// ---------------------------------------------------------------------------

/// Pure-Rust deterministic reactive state & rendering runtime for `epsilon-iui`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiRuntime {
    limits: RuntimeLimits,
    slots: BTreeMap<StateSlotKey, StateSlot>,
    setters: BTreeMap<(String, String), StateSlotKey>,
    handlers: BTreeMap<(String, String), HandlerDecl>,
    derived: BTreeMap<String, Vec<DerivedDecl>>,
}

impl Default for IuiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl IuiRuntime {
    /// Creates a new [`IuiRuntime`] using default [`RuntimeLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(RuntimeLimits::default())
    }

    /// Creates a new [`IuiRuntime`] with custom [`RuntimeLimits`].
    #[must_use]
    pub fn with_limits(limits: RuntimeLimits) -> Self {
        Self {
            limits,
            slots: BTreeMap::new(),
            setters: BTreeMap::new(),
            handlers: BTreeMap::new(),
            derived: BTreeMap::new(),
        }
    }

    /// Returns the active [`RuntimeLimits`].
    #[must_use]
    pub const fn limits(&self) -> &RuntimeLimits {
        &self.limits
    }

    /// Synchronizes state slot declarations, setters, derived bindings, and handlers from
    /// a streamed or sealed [`IuiTree`].
    ///
    /// **CRITICAL `user_dirty` PRESERVATION INVARIANT**:
    /// If a slot already exists and `slot.user_dirty == true`, its `slot.value` and
    /// `user_dirty = true` flag are strictly preserved across subsequent stream updates
    /// so active controls (sliders, toggles, inputs) never snap back while chunks stream in.
    pub fn sync_from_tree(&mut self, tree: &IuiTree) -> Vec<IuiDiagnostic> {
        let mut diagnostics = Vec::new();
        let mut total_slot_bytes = slots_total_mem_bytes(&self.slots);

        for block in &tree.blocks {
            let IuiBlock::Ui(ui) = block else {
                continue;
            };

            self.derived.insert(ui.id.clone(), ui.derived.clone());
            for handler in &ui.handlers {
                self.handlers
                    .insert((ui.id.clone(), handler.name.clone()), handler.clone());
            }

            let mut scope = BTreeMap::new();
            for state_decl in &ui.states {
                let evaluated_initial =
                    match eval_expr(&state_decl.initial_expr, &scope, &self.limits).and_then(
                        |val| {
                            val.validate_limits(&self.limits)?;
                            Ok(val)
                        },
                    ) {
                        Ok(val) => val,
                        Err(err) => {
                            diagnostics.push(IuiDiagnostic {
                                code: "IUI_STATE_INIT_ERR".to_string(),
                                message: format!(
                                    "failed to initialize state '{}:{}': {err}",
                                    state_decl.slot.block_id, state_decl.slot.name
                                ),
                                severity: DiagnosticSeverity::Error,
                                line: 1,
                                col: 1,
                            });
                            IuiValue::Null
                        }
                    };

                if let Some(setter) = &state_decl.setter_name {
                    self.setters.insert(
                        (state_decl.slot.block_id.clone(), setter.clone()),
                        state_decl.slot.clone(),
                    );
                }

                let new_entry_bytes = slot_entry_mem_bytes(&state_decl.slot, &evaluated_initial);
                let null_entry_bytes = slot_entry_mem_bytes(&state_decl.slot, &IuiValue::Null);

                if let Some(existing) = self.slots.get_mut(&state_decl.slot) {
                    existing.setter_name = state_decl.setter_name.clone();
                    if existing.user_dirty {
                        // Preserve user-mutated value strictly! Only refresh initial_value if within budget.
                        let existing_entry_bytes =
                            slot_entry_mem_bytes(&state_decl.slot, &existing.value);
                        let other_bytes = total_slot_bytes.saturating_sub(existing_entry_bytes);
                        if other_bytes.saturating_add(new_entry_bytes)
                            <= self.limits.max_memory_bytes
                        {
                            existing.initial_value = evaluated_initial;
                        } else {
                            diagnostics.push(IuiDiagnostic {
                                code: "IUI_STATE_INIT_ERR".to_string(),
                                message: format!(
                                    "state '{}:{}' initial value exceeds aggregate memory limit of {} bytes (preserved user_dirty value)",
                                    state_decl.slot.block_id,
                                    state_decl.slot.name,
                                    self.limits.max_memory_bytes
                                ),
                                severity: DiagnosticSeverity::Error,
                                line: 1,
                                col: 1,
                            });
                        }
                    } else if existing.initial_value != evaluated_initial {
                        let existing_entry_bytes =
                            slot_entry_mem_bytes(&state_decl.slot, &existing.value);
                        let other_bytes = total_slot_bytes.saturating_sub(existing_entry_bytes);
                        let projected = other_bytes.saturating_add(new_entry_bytes);
                        if projected <= self.limits.max_memory_bytes {
                            existing.value = evaluated_initial.clone();
                            existing.initial_value = evaluated_initial;
                            total_slot_bytes = projected;
                        } else {
                            diagnostics.push(IuiDiagnostic {
                                code: "IUI_STATE_INIT_ERR".to_string(),
                                message: format!(
                                    "state '{}:{}' exceeds aggregate memory limit of {} bytes",
                                    state_decl.slot.block_id,
                                    state_decl.slot.name,
                                    self.limits.max_memory_bytes
                                ),
                                severity: DiagnosticSeverity::Error,
                                line: 1,
                                col: 1,
                            });
                            existing.value = IuiValue::Null;
                            existing.initial_value = IuiValue::Null;
                            total_slot_bytes = other_bytes.saturating_add(null_entry_bytes);
                        }
                    }
                } else {
                    let projected = total_slot_bytes.saturating_add(new_entry_bytes);
                    if projected <= self.limits.max_memory_bytes {
                        self.slots.insert(
                            state_decl.slot.clone(),
                            StateSlot {
                                value: evaluated_initial.clone(),
                                initial_value: evaluated_initial,
                                setter_name: state_decl.setter_name.clone(),
                                user_dirty: false,
                                revision: 0,
                            },
                        );
                        total_slot_bytes = projected;
                    } else {
                        diagnostics.push(IuiDiagnostic {
                            code: "IUI_STATE_INIT_ERR".to_string(),
                            message: format!(
                                "state '{}:{}' exceeds aggregate memory limit of {} bytes",
                                state_decl.slot.block_id,
                                state_decl.slot.name,
                                self.limits.max_memory_bytes
                            ),
                            severity: DiagnosticSeverity::Error,
                            line: 1,
                            col: 1,
                        });
                        let null_projected = total_slot_bytes.saturating_add(null_entry_bytes);
                        if null_projected <= self.limits.max_memory_bytes {
                            self.slots.insert(
                                state_decl.slot.clone(),
                                StateSlot {
                                    value: IuiValue::Null,
                                    initial_value: IuiValue::Null,
                                    setter_name: state_decl.setter_name.clone(),
                                    user_dirty: false,
                                    revision: 0,
                                },
                            );
                            total_slot_bytes = null_projected;
                        }
                    }
                }

                if let Some(slot) = self.slots.get(&state_decl.slot) {
                    scope.insert(state_decl.slot.name.clone(), slot.value.clone());
                } else {
                    scope.insert(state_decl.slot.name.clone(), IuiValue::Null);
                }
            }
        }

        diagnostics
    }

    /// Directly mutates a state slot on behalf of user interaction, validating size/memory
    /// caps, setting `user_dirty = true`, and incrementing `revision`.
    pub fn set_user_state(
        &mut self,
        slot: StateSlotKey,
        value: IuiValue,
    ) -> Result<(), RuntimeError> {
        value.validate_limits(&self.limits)?;
        if !self.slots.contains_key(&slot) {
            return Err(RuntimeError::UnknownStateSlot { slot });
        }

        // Enforce aggregate state memory cap across all slots.
        let mut total_bytes = slot_entry_mem_bytes(&slot, &value);
        for (k, existing) in &self.slots {
            if k != &slot {
                total_bytes = total_bytes.saturating_add(slot_entry_mem_bytes(k, &existing.value));
            }
        }
        if total_bytes > self.limits.max_memory_bytes {
            return Err(RuntimeError::MemoryLimitExceeded {
                limit: self.limits.max_memory_bytes,
            });
        }

        let entry = self
            .slots
            .get_mut(&slot)
            .ok_or(RuntimeError::UnknownStateSlot { slot })?;
        entry.value = value;
        entry.user_dirty = true;
        entry.revision = entry.revision.saturating_add(1);
        Ok(())
    }

    /// Looks up a single reactive [`StateSlot`] by key.
    #[must_use]
    pub fn get_state(&self, slot: &StateSlotKey) -> Option<&StateSlot> {
        self.slots.get(slot)
    }

    /// Returns all reactive state slots in deterministic `BTreeMap` order.
    #[must_use]
    pub const fn slots(&self) -> &BTreeMap<StateSlotKey, StateSlot> {
        &self.slots
    }

    /// Dispatches a bounded event handler or inline action expression for `block_id`
    /// using [`HostCardLimits::default()`] and a fail-closed default URI validator
    /// that rejects all [`HostAction::OpenFileRef`] URIs.
    ///
    /// Host applications that permit file references must call [`Self::dispatch_event_with`]
    /// with their host card limits and strict URI validator.
    ///
    /// Executes atomically against a working copy of state slots so failed actions
    /// (e.g. forbidden shell/RPC/approval calls, rejected file URIs, or fuel exhaustion)
    /// never leave partial state mutations behind.
    pub fn dispatch_event(
        &mut self,
        block_id: &str,
        expr_or_handler: &str,
        event_value: Option<IuiValue>,
    ) -> Result<Vec<HostAction>, RuntimeError> {
        self.dispatch_event_with(
            block_id,
            expr_or_handler,
            event_value,
            &HostCardLimits::default(),
            reject_all_file_uris,
        )
    }

    /// Dispatches a bounded event handler or inline action expression for `block_id`,
    /// validating every emitted [`HostAction`] against `limits` and `uri_validator`
    /// before committing state mutations.
    ///
    /// Executes atomically against a working copy of state slots so failed actions
    /// (including rejected `OpenFileRef` URIs) roll back all prior state mutations.
    pub fn dispatch_event_with<F>(
        &mut self,
        block_id: &str,
        expr_or_handler: &str,
        event_value: Option<IuiValue>,
        limits: &HostCardLimits,
        uri_validator: F,
    ) -> Result<Vec<HostAction>, RuntimeError>
    where
        F: Fn(&str) -> Result<(), String>,
    {
        let trimmed = expr_or_handler.trim();
        if trimmed.is_empty() {
            return Err(RuntimeError::ParseError {
                message: "empty event handler expression".to_string(),
            });
        }

        if let Some(ev) = &event_value {
            ev.validate_limits(&self.limits)?;
        }

        // Work against a cloned copy of slots so failure is strictly atomic.
        let mut working_slots = self.slots.clone();
        let mut ctx = EvalContext::new(self.limits);
        let mut emitted = Vec::new();

        let mut scope = self.build_block_scope(block_id, &working_slots, &mut ctx);

        // Fast-path: bare identifier referencing a forbidden action, registered setter, or named handler.
        if is_bare_ident(trimmed) {
            HostBridgeValidator::validate_action_name(trimmed)?;
            if is_forbidden_identifier(trimmed) {
                return Err(RuntimeError::ForbiddenIdentifier {
                    name: trimmed.to_string(),
                });
            }
            if let Some(slot_key) = self
                .setters
                .get(&(block_id.to_string(), trimmed.to_string()))
                .cloned()
            {
                let new_val = event_value.unwrap_or(IuiValue::Null);
                apply_working_state(
                    &mut working_slots,
                    &self.limits,
                    slot_key.clone(),
                    new_val.clone(),
                )?;
                let action = HostAction::SetState {
                    slot: slot_key,
                    value: new_val,
                };
                HostBridgeValidator::validate_action_with(&action, limits, &uri_validator)?;
                emitted.push(action);
                self.slots = working_slots;
                return Ok(emitted);
            }
            if let Some(handler) = self
                .handlers
                .get(&(block_id.to_string(), trimmed.to_string()))
                .cloned()
            {
                if let Some(param) = &handler.param {
                    if is_forbidden_identifier(param) {
                        return Err(RuntimeError::ForbiddenIdentifier {
                            name: param.clone(),
                        });
                    }
                    scope.insert(param.clone(), event_value.clone().unwrap_or(IuiValue::Null));
                }
                let (_, stmts) = parse_action_entry(&handler.body, self.limits)?;
                let mut state = DispatchState {
                    working_slots: &mut working_slots,
                    ctx: &mut ctx,
                    emitted: &mut emitted,
                    host_limits: limits,
                    uri_validator: &uri_validator,
                };
                self.exec_action_stmts(block_id, &stmts, &mut scope, &mut state)?;
                self.slots = working_slots;
                return Ok(emitted);
            }
            return Err(RuntimeError::HostBridge(HostBridgeError::ForbiddenAction {
                name: trimmed.to_string(),
                reason: "unknown handler or disallowed host action".to_string(),
            }));
        }

        let (param, stmts) = parse_action_entry(trimmed, self.limits)?;
        if let Some(param_name) = param {
            scope.insert(param_name, event_value.unwrap_or(IuiValue::Null));
        } else if let Some(ev) = event_value {
            // Ergonomic implicit bindings for inline expressions like `setThreshold(v)`
            for alias in ["v", "value", "event"] {
                scope.entry(alias.to_string()).or_insert_with(|| ev.clone());
            }
        }

        let mut state = DispatchState {
            working_slots: &mut working_slots,
            ctx: &mut ctx,
            emitted: &mut emitted,
            host_limits: limits,
            uri_validator: &uri_validator,
        };
        self.exec_action_stmts(block_id, &stmts, &mut scope, &mut state)?;
        self.slots = working_slots;
        Ok(emitted)
    }

    fn build_block_scope(
        &self,
        block_id: &str,
        slots: &BTreeMap<StateSlotKey, StateSlot>,
        ctx: &mut EvalContext,
    ) -> BTreeMap<String, IuiValue> {
        let mut scope = BTreeMap::new();
        for (key, slot) in slots {
            if key.block_id == block_id {
                scope.insert(key.name.clone(), slot.value.clone());
            }
        }
        let mut current_scope_bytes = scope_mem_bytes(&scope);
        if let Some(derived_list) = self.derived.get(block_id) {
            for decl in derived_list {
                if let Ok(tokens) = tokenize(&decl.expr, &self.limits) {
                    let mut parser = ExprParser::new(&tokens, self.limits);
                    if let Ok(ast) = parser.parse_full_expr()
                        && let Ok(val) = ctx.eval(&ast, &scope)
                        && let Ok(val_bytes) = val.validate_limits(&self.limits)
                    {
                        let prev_bytes = scope.get(&decl.name).map_or(0, |old| {
                            decl.name.len().saturating_add(old.approx_mem_bytes())
                        });
                        let new_bytes = decl.name.len().saturating_add(val_bytes);
                        let projected = current_scope_bytes
                            .saturating_sub(prev_bytes)
                            .saturating_add(new_bytes);
                        if projected <= self.limits.max_memory_bytes {
                            current_scope_bytes = projected;
                            scope.insert(decl.name.clone(), val);
                        }
                    }
                }
            }
        }
        scope
    }

    fn exec_action_stmts(
        &self,
        block_id: &str,
        stmts: &[ActionStmt],
        scope: &mut BTreeMap<String, IuiValue>,
        state: &mut DispatchState<'_>,
    ) -> Result<(), RuntimeError> {
        state.ctx.enter_depth()?;
        let res = self.exec_action_stmts_inner(block_id, stmts, scope, state);
        state.ctx.exit_depth();
        res
    }

    fn exec_action_stmts_inner(
        &self,
        block_id: &str,
        stmts: &[ActionStmt],
        scope: &mut BTreeMap<String, IuiValue>,
        state: &mut DispatchState<'_>,
    ) -> Result<(), RuntimeError> {
        for stmt in stmts {
            state.ctx.consume_fuel(1)?;
            match stmt {
                ActionStmt::Let { name, expr } => {
                    let val = state.ctx.eval(expr, scope)?;
                    val.validate_limits(&self.limits)?;
                    if scope_mem_bytes_with_override(scope, name, &val)
                        > self.limits.max_memory_bytes
                    {
                        return Err(RuntimeError::MemoryLimitExceeded {
                            limit: self.limits.max_memory_bytes,
                        });
                    }
                    scope.insert(name.clone(), val);
                }
                ActionStmt::If {
                    cond,
                    then_stmts,
                    else_stmts,
                } => {
                    let c = state.ctx.eval(cond, scope)?;
                    if c.is_truthy() {
                        self.exec_action_stmts(block_id, then_stmts, scope, state)?;
                    } else if !else_stmts.is_empty() {
                        self.exec_action_stmts(block_id, else_stmts, scope, state)?;
                    }
                }
                ActionStmt::Call { callee, args } => {
                    HostBridgeValidator::validate_action_name(callee)?;
                    if is_forbidden_identifier(callee) {
                        return Err(RuntimeError::ForbiddenIdentifier {
                            name: callee.clone(),
                        });
                    }

                    // 1. Registered state setter for this block
                    if let Some(slot_key) = self
                        .setters
                        .get(&(block_id.to_string(), callee.clone()))
                        .cloned()
                    {
                        if args.len() != 1 {
                            return Err(RuntimeError::InvalidOperation {
                                message: format!("state setter '{callee}' requires 1 argument"),
                            });
                        }
                        let new_val = match &args[0] {
                            Expr::Arrow { params, body } => {
                                let prev = state
                                    .working_slots
                                    .get(&slot_key)
                                    .map_or(IuiValue::Null, |s| s.value.clone());
                                state
                                    .ctx
                                    .eval_arrow_with_args(params, body, &[prev], scope)?
                            }
                            other => state.ctx.eval(other, scope)?,
                        };
                        apply_working_state(
                            state.working_slots,
                            &self.limits,
                            slot_key.clone(),
                            new_val.clone(),
                        )?;
                        let action = HostAction::SetState {
                            slot: slot_key,
                            value: new_val,
                        };
                        HostBridgeValidator::validate_action_with(
                            &action,
                            state.host_limits,
                            state.uri_validator,
                        )?;
                        state.emitted.push(action);
                        continue;
                    }

                    // 2. Registered named handler for this block
                    if let Some(handler) = self
                        .handlers
                        .get(&(block_id.to_string(), callee.clone()))
                        .cloned()
                    {
                        let arg_val = match args.first() {
                            Some(e) => state.ctx.eval(e, scope)?,
                            None => IuiValue::Null,
                        };
                        let mut child_scope = scope.clone();
                        if let Some(param) = &handler.param {
                            if is_forbidden_identifier(param) {
                                return Err(RuntimeError::ForbiddenIdentifier {
                                    name: param.clone(),
                                });
                            }
                            child_scope.insert(param.clone(), arg_val);
                        }
                        let (_, body_stmts) = parse_action_entry(&handler.body, self.limits)?;
                        self.exec_action_stmts(block_id, &body_stmts, &mut child_scope, state)?;
                        // Sync any mutated slot values back into caller scope
                        for (k, s) in state.working_slots.iter() {
                            if k.block_id == block_id {
                                scope.insert(k.name.clone(), s.value.clone());
                            }
                        }
                        continue;
                    }

                    // 3. Strictly bounded Host Bridge actions (4 non-state variants)
                    match callee.as_str() {
                        "openFile" | "openFileRef" => {
                            if args.len() != 1 {
                                return Err(RuntimeError::InvalidOperation {
                                    message: "openFile requires exactly 1 URI string argument"
                                        .to_string(),
                                });
                            }
                            let uri = match state.ctx.eval(&args[0], scope)? {
                                IuiValue::String(s) => s,
                                other => {
                                    return Err(RuntimeError::InvalidOperation {
                                        message: format!(
                                            "openFile URI must be a string, got {}",
                                            other.type_name()
                                        ),
                                    });
                                }
                            };
                            let action = HostAction::OpenFileRef { uri };
                            HostBridgeValidator::validate_action_with(
                                &action,
                                state.host_limits,
                                state.uri_validator,
                            )?;
                            state.emitted.push(action);
                        }
                        "respondToCard" => {
                            let action = build_respond_to_card_action(args, scope, state.ctx)?;
                            HostBridgeValidator::validate_action_with(
                                &action,
                                state.host_limits,
                                state.uri_validator,
                            )?;
                            state.emitted.push(action);
                        }
                        "prefillPrompt" => {
                            if args.len() != 1 {
                                return Err(RuntimeError::InvalidOperation {
                                    message: "prefillPrompt requires exactly 1 string argument"
                                        .to_string(),
                                });
                            }
                            let text = match state.ctx.eval(&args[0], scope)? {
                                IuiValue::String(s) => s,
                                other => {
                                    return Err(RuntimeError::InvalidOperation {
                                        message: format!(
                                            "prefillPrompt text must be a string, got {}",
                                            other.type_name()
                                        ),
                                    });
                                }
                            };
                            let action = HostAction::PrefillPrompt { text };
                            HostBridgeValidator::validate_action_with(
                                &action,
                                state.host_limits,
                                state.uri_validator,
                            )?;
                            state.emitted.push(action);
                        }
                        "copyToClipboard" => {
                            if args.len() != 1 {
                                return Err(RuntimeError::InvalidOperation {
                                    message: "copyToClipboard requires exactly 1 string argument"
                                        .to_string(),
                                });
                            }
                            let text = match state.ctx.eval(&args[0], scope)? {
                                IuiValue::String(s) => s,
                                other => {
                                    return Err(RuntimeError::InvalidOperation {
                                        message: format!(
                                            "copyToClipboard text must be a string, got {}",
                                            other.type_name()
                                        ),
                                    });
                                }
                            };
                            let action = HostAction::CopyToClipboard { text };
                            HostBridgeValidator::validate_action_with(
                                &action,
                                state.host_limits,
                                state.uri_validator,
                            )?;
                            state.emitted.push(action);
                        }
                        _ => {
                            return Err(RuntimeError::HostBridge(
                                HostBridgeError::ForbiddenAction {
                                    name: callee.clone(),
                                    reason: "unknown or disallowed host action".to_string(),
                                },
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Evaluates all derived bindings, `{expr}` props, and `ExprText` nodes across `tree`
    /// with bounded per-block fuel, degrading any errored expression fail-closed (`PR-08`)
    /// to [`RenderedIuiNode::EscapedMarkdown`] + [`IuiDiagnostic`].
    #[must_use]
    pub fn render(&self, tree: &IuiTree) -> RenderedIuiTree {
        let mut blocks = Vec::with_capacity(tree.blocks.len());
        let mut diagnostics = tree.diagnostics.clone();
        let mut total_nodes = 0usize;
        let mut total_fuel = 0u64;

        for block in &tree.blocks {
            match block {
                IuiBlock::Markdown(md) => blocks.push(RenderedIuiBlock::Markdown(md.clone())),
                IuiBlock::HtmlSandbox(sb) => blocks.push(RenderedIuiBlock::HtmlSandbox(sb.clone())),
                IuiBlock::DegradedMarkdown { markdown, reason } => {
                    blocks.push(RenderedIuiBlock::DegradedMarkdown {
                        markdown: markdown.clone(),
                        reason: reason.clone(),
                    });
                }
                IuiBlock::Ui(ui) => {
                    let mut ctx = EvalContext::new(self.limits);
                    let mut scope = BTreeMap::new();
                    let mut scope_bytes = 0usize;

                    // Load existing runtime slots for this block
                    for (slot_key, slot) in &self.slots {
                        if slot_key.block_id == ui.id {
                            scope_bytes = scope_bytes.saturating_add(
                                slot_key
                                    .name
                                    .len()
                                    .saturating_add(slot.value.approx_mem_bytes()),
                            );
                            scope.insert(slot_key.name.clone(), slot.value.clone());
                        }
                    }
                    // Initialize any unsynced state decls read-only for pure render
                    for state_decl in &ui.states {
                        if !scope.contains_key(&state_decl.slot.name) {
                            match eval_in_ctx(&state_decl.initial_expr, &scope, &mut ctx).and_then(
                                |v| {
                                    let v_bytes = v.validate_limits(&self.limits)?;
                                    let entry_bytes =
                                        state_decl.slot.name.len().saturating_add(v_bytes);
                                    let projected = scope_bytes.saturating_add(entry_bytes);
                                    if projected > self.limits.max_memory_bytes {
                                        return Err(RuntimeError::MemoryLimitExceeded {
                                            limit: self.limits.max_memory_bytes,
                                        });
                                    }
                                    Ok((v, projected))
                                },
                            ) {
                                Ok((v, projected)) => {
                                    scope_bytes = projected;
                                    scope.insert(state_decl.slot.name.clone(), v);
                                }
                                Err(err) => {
                                    diagnostics.push(IuiDiagnostic {
                                        code: "IUI_STATE_INIT_ERR".to_string(),
                                        message: err.to_string(),
                                        severity: DiagnosticSeverity::Error,
                                        line: 1,
                                        col: 1,
                                    });
                                    let null_bytes =
                                        state_decl.slot.name.len().saturating_add(VALUE_BASE_BYTES);
                                    if scope_bytes.saturating_add(null_bytes)
                                        <= self.limits.max_memory_bytes
                                    {
                                        scope_bytes = scope_bytes.saturating_add(null_bytes);
                                        scope.insert(state_decl.slot.name.clone(), IuiValue::Null);
                                    }
                                }
                            }
                        }
                    }

                    // Evaluate DerivedDecl bindings sequentially under aggregate memory budget
                    let mut derived_values = BTreeMap::new();
                    for decl in &ui.derived {
                        let prev_bytes = scope.get(&decl.name).map_or(0, |old| {
                            decl.name.len().saturating_add(old.approx_mem_bytes())
                        });
                        match eval_in_ctx(&decl.expr, &scope, &mut ctx).and_then(|val| {
                            let val_bytes = val.validate_limits(&self.limits)?;
                            let entry_bytes = decl.name.len().saturating_add(val_bytes);
                            let projected = scope_bytes
                                .saturating_sub(prev_bytes)
                                .saturating_add(entry_bytes);
                            if projected > self.limits.max_memory_bytes {
                                return Err(RuntimeError::MemoryLimitExceeded {
                                    limit: self.limits.max_memory_bytes,
                                });
                            }
                            Ok((val, projected))
                        }) {
                            Ok((val, projected)) => {
                                scope_bytes = projected;
                                scope.insert(decl.name.clone(), val.clone());
                                derived_values.insert(decl.name.clone(), val);
                            }
                            Err(err) => {
                                diagnostics.push(IuiDiagnostic {
                                    code: "IUI_DERIVED_ERR".to_string(),
                                    message: format!("derived '{}' error: {err}", decl.name),
                                    severity: DiagnosticSeverity::Error,
                                    line: 1,
                                    col: 1,
                                });
                                let base = scope_bytes.saturating_sub(prev_bytes);
                                let null_bytes = decl.name.len().saturating_add(VALUE_BASE_BYTES);
                                if base.saturating_add(null_bytes) <= self.limits.max_memory_bytes {
                                    scope_bytes = base.saturating_add(null_bytes);
                                    scope.insert(decl.name.clone(), IuiValue::Null);
                                    derived_values.insert(decl.name.clone(), IuiValue::Null);
                                } else {
                                    scope_bytes = base;
                                    scope.remove(&decl.name);
                                }
                            }
                        }
                    }

                    // Render AST nodes
                    let mut rendered_nodes = Vec::with_capacity(ui.nodes.len());
                    for node in &ui.nodes {
                        if let Some(rn) = self.render_node(
                            node,
                            &scope,
                            &mut ctx,
                            &mut diagnostics,
                            &mut total_nodes,
                            0,
                        ) {
                            rendered_nodes.push(rn);
                        }
                    }

                    total_fuel = total_fuel.saturating_add(ctx.fuel_consumed);
                    blocks.push(RenderedIuiBlock::Ui(RenderedUiBlock {
                        id: ui.id.clone(),
                        title: ui.title.clone(),
                        derived_values,
                        nodes: rendered_nodes,
                        closed: ui.closed,
                        degraded: ui.degraded,
                    }));
                }
            }
        }

        RenderedIuiTree {
            blocks,
            diagnostics,
            total_nodes,
            fuel_consumed: total_fuel,
        }
    }

    fn render_node(
        &self,
        node: &IuiNode,
        scope: &BTreeMap<String, IuiValue>,
        ctx: &mut EvalContext,
        diagnostics: &mut Vec<IuiDiagnostic>,
        total_nodes: &mut usize,
        depth: usize,
    ) -> Option<RenderedIuiNode> {
        if *total_nodes >= self.limits.max_nodes {
            diagnostics.push(IuiDiagnostic {
                code: "IUI_NODE_LIMIT".to_string(),
                message: RuntimeError::NodeLimitExceeded {
                    limit: self.limits.max_nodes,
                }
                .to_string(),
                severity: DiagnosticSeverity::Error,
                line: 1,
                col: 1,
            });
            return None;
        }
        if depth > self.limits.max_recursion_depth {
            let reason = RuntimeError::RecursionDepthExceeded {
                limit: self.limits.max_recursion_depth,
            }
            .to_string();
            diagnostics.push(IuiDiagnostic {
                code: "IUI_DEPTH_LIMIT".to_string(),
                message: reason.clone(),
                severity: DiagnosticSeverity::Error,
                line: 1,
                col: 1,
            });
            *total_nodes += 1;
            return Some(RenderedIuiNode::EscapedMarkdown {
                id: node.id(),
                markdown: escape_markdown("[max render depth exceeded]"),
                reason,
            });
        }

        *total_nodes += 1;
        match node {
            IuiNode::Text { id, text } => Some(RenderedIuiNode::Text {
                id: *id,
                text: text.clone(),
            }),
            IuiNode::EscapedMarkdown {
                id,
                markdown,
                reason,
            } => Some(RenderedIuiNode::EscapedMarkdown {
                id: *id,
                markdown: markdown.clone(),
                reason: reason.clone(),
            }),
            IuiNode::ExprText { id, expr } => match eval_in_ctx(expr, scope, ctx) {
                Ok(val) => Some(RenderedIuiNode::Text {
                    id: *id,
                    text: val.to_display_string(),
                }),
                Err(err) => {
                    let reason = err.to_string();
                    diagnostics.push(IuiDiagnostic {
                        code: "IUI_EXPR_ERR".to_string(),
                        message: reason.clone(),
                        severity: DiagnosticSeverity::Error,
                        line: 1,
                        col: 1,
                    });
                    Some(RenderedIuiNode::EscapedMarkdown {
                        id: *id,
                        markdown: escape_markdown(&format!("{{{expr}}}")),
                        reason,
                    })
                }
            },
            IuiNode::Element {
                id,
                kind,
                key,
                children,
                auto_closed,
                ..
            } => {
                let effective = node.effective_props().unwrap_or_default();
                let mut rendered_props = BTreeMap::new();
                for (prop_name, prop_val) in effective {
                    match prop_val {
                        IuiPropValue::LiteralNull => {
                            rendered_props
                                .insert(prop_name, RenderedPropValue::Value(IuiValue::Null));
                        }
                        IuiPropValue::LiteralBool(b) => {
                            rendered_props
                                .insert(prop_name, RenderedPropValue::Value(IuiValue::Bool(b)));
                        }
                        IuiPropValue::LiteralNumber(n) => {
                            rendered_props
                                .insert(prop_name, RenderedPropValue::Value(IuiValue::Number(n)));
                        }
                        IuiPropValue::LiteralString(s) => {
                            rendered_props
                                .insert(prop_name, RenderedPropValue::Value(IuiValue::String(s)));
                        }
                        IuiPropValue::ActionExpr(a) => {
                            rendered_props.insert(prop_name, RenderedPropValue::Action(a));
                        }
                        IuiPropValue::Expr(expr) => match eval_in_ctx(&expr, scope, ctx) {
                            Ok(val) => {
                                rendered_props.insert(prop_name, RenderedPropValue::Value(val));
                            }
                            Err(err) => {
                                let reason = err.to_string();
                                diagnostics.push(IuiDiagnostic {
                                    code: "IUI_PROP_EXPR_ERR".to_string(),
                                    message: format!(
                                        "prop '{prop_name}' on <{}> failed: {reason}",
                                        kind.as_tag_name()
                                    ),
                                    severity: DiagnosticSeverity::Error,
                                    line: 1,
                                    col: 1,
                                });
                                let raw =
                                    format!("<{} {}={{{expr}}} />", kind.as_tag_name(), prop_name);
                                return Some(RenderedIuiNode::EscapedMarkdown {
                                    id: *id,
                                    markdown: escape_markdown(&raw),
                                    reason,
                                });
                            }
                        },
                    }
                }

                let mut rendered_children = Vec::with_capacity(children.len());
                for child in children {
                    if let Some(rc) =
                        self.render_node(child, scope, ctx, diagnostics, total_nodes, depth + 1)
                    {
                        rendered_children.push(rc);
                    }
                }

                Some(RenderedIuiNode::Element {
                    id: *id,
                    kind: *kind,
                    key: key.clone(),
                    props: rendered_props,
                    children: rendered_children,
                    auto_closed: *auto_closed,
                })
            }
        }
    }

    /// Exports all reactive state slots as a canonical `BTreeMap`-ordered JSON snapshot
    /// (`{ block_id: { slot_name: value } }`) suitable for `CardKind::Interactive::state_snapshot`.
    #[must_use]
    pub fn snapshot_state_json(&self) -> serde_json::Value {
        let mut grouped: BTreeMap<&str, BTreeMap<&str, serde_json::Value>> = BTreeMap::new();
        for (key, slot) in &self.slots {
            grouped
                .entry(key.block_id.as_str())
                .or_default()
                .insert(key.name.as_str(), slot.value.to_json());
        }

        let mut root = serde_json::Map::new();
        for (block_id, block_slots) in grouped {
            let mut inner = serde_json::Map::new();
            for (slot_name, val) in block_slots {
                inner.insert(slot_name.to_string(), val);
            }
            root.insert(block_id.to_string(), serde_json::Value::Object(inner));
        }
        serde_json::Value::Object(root)
    }

    /// Restores reactive state slots atomically from a canonical JSON snapshot
    /// (`{ block_id: { slot_name: value } }`), validating all limits and marking
    /// restored slots `user_dirty = true` so subsequent stream syncs preserve them.
    pub fn restore_state_json(&mut self, val: &serde_json::Value) -> Result<(), RuntimeError> {
        let root = val
            .as_object()
            .ok_or_else(|| RuntimeError::InvalidOperation {
                message: "state_snapshot root must be a JSON object".to_string(),
            })?;

        let mut working = self.slots.clone();
        let mut total_bytes = 0usize;

        for (block_id, slots_val) in root {
            if block_id.trim().is_empty() {
                return Err(RuntimeError::InvalidOperation {
                    message: "state_snapshot block_id must not be empty".to_string(),
                });
            }
            let block_map =
                slots_val
                    .as_object()
                    .ok_or_else(|| RuntimeError::InvalidOperation {
                        message: format!("state_snapshot block '{block_id}' must be a JSON object"),
                    })?;
            for (slot_name, slot_json) in block_map {
                if slot_name.trim().is_empty() {
                    return Err(RuntimeError::InvalidOperation {
                        message: "state_snapshot slot name must not be empty".to_string(),
                    });
                }
                if is_forbidden_identifier(slot_name) {
                    return Err(RuntimeError::ForbiddenIdentifier {
                        name: slot_name.clone(),
                    });
                }
                let parsed = IuiValue::from_json_with_limits(slot_json, &self.limits)?;
                total_bytes = total_bytes.saturating_add(parsed.approx_mem_bytes());
                if total_bytes > self.limits.max_memory_bytes {
                    return Err(RuntimeError::MemoryLimitExceeded {
                        limit: self.limits.max_memory_bytes,
                    });
                }

                let key = StateSlotKey::new(block_id.clone(), slot_name.clone());
                if let Some(existing) = working.get_mut(&key) {
                    existing.value = parsed;
                    existing.user_dirty = true;
                    existing.revision = existing.revision.saturating_add(1);
                } else {
                    working.insert(
                        key,
                        StateSlot {
                            value: parsed.clone(),
                            initial_value: parsed,
                            setter_name: None,
                            user_dirty: true,
                            revision: 1,
                        },
                    );
                }
            }
        }

        // Verify total aggregate memory across all slots in working set
        let aggregate = slots_total_mem_bytes(&working);
        if aggregate > self.limits.max_memory_bytes {
            return Err(RuntimeError::MemoryLimitExceeded {
                limit: self.limits.max_memory_bytes,
            });
        }

        self.slots = working;
        Ok(())
    }
}

struct DispatchState<'a> {
    working_slots: &'a mut BTreeMap<StateSlotKey, StateSlot>,
    ctx: &'a mut EvalContext,
    emitted: &'a mut Vec<HostAction>,
    host_limits: &'a HostCardLimits,
    uri_validator: &'a dyn Fn(&str) -> Result<(), String>,
}

fn slot_entry_mem_bytes(key: &StateSlotKey, value: &IuiValue) -> usize {
    key.block_id
        .len()
        .saturating_add(key.name.len())
        .saturating_add(value.approx_mem_bytes())
}

fn slots_total_mem_bytes(slots: &BTreeMap<StateSlotKey, StateSlot>) -> usize {
    slots
        .iter()
        .map(|(k, s)| slot_entry_mem_bytes(k, &s.value))
        .fold(0usize, usize::saturating_add)
}

fn scope_mem_bytes(scope: &BTreeMap<String, IuiValue>) -> usize {
    scope
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.approx_mem_bytes()))
        .fold(0usize, usize::saturating_add)
}

fn scope_mem_bytes_with_override(
    scope: &BTreeMap<String, IuiValue>,
    name: &str,
    val: &IuiValue,
) -> usize {
    let base = scope_mem_bytes(scope);
    let prev = scope
        .get(name)
        .map_or(0, |old| name.len().saturating_add(old.approx_mem_bytes()));
    let next = name.len().saturating_add(val.approx_mem_bytes());
    base.saturating_sub(prev).saturating_add(next)
}

fn eval_in_ctx(
    expr: &str,
    scope: &BTreeMap<String, IuiValue>,
    ctx: &mut EvalContext,
) -> Result<IuiValue, RuntimeError> {
    let tokens = tokenize(expr, &ctx.limits)?;
    let mut parser = ExprParser::new(&tokens, ctx.limits);
    let ast = parser.parse_full_expr()?;
    ctx.eval(&ast, scope)
}

fn is_bare_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn apply_working_state(
    working_slots: &mut BTreeMap<StateSlotKey, StateSlot>,
    limits: &RuntimeLimits,
    slot: StateSlotKey,
    value: IuiValue,
) -> Result<(), RuntimeError> {
    value.validate_limits(limits)?;
    if !working_slots.contains_key(&slot) {
        return Err(RuntimeError::UnknownStateSlot { slot });
    }
    let mut total_bytes = slot_entry_mem_bytes(&slot, &value);
    for (k, existing) in working_slots.iter() {
        if k != &slot {
            total_bytes = total_bytes.saturating_add(slot_entry_mem_bytes(k, &existing.value));
        }
    }
    if total_bytes > limits.max_memory_bytes {
        return Err(RuntimeError::MemoryLimitExceeded {
            limit: limits.max_memory_bytes,
        });
    }
    let entry = working_slots
        .get_mut(&slot)
        .ok_or(RuntimeError::UnknownStateSlot { slot })?;
    entry.value = value;
    entry.user_dirty = true;
    entry.revision = entry.revision.saturating_add(1);
    Ok(())
}

fn build_respond_to_card_action(
    args: &[Expr],
    scope: &BTreeMap<String, IuiValue>,
    ctx: &mut EvalContext,
) -> Result<HostAction, RuntimeError> {
    if args.is_empty() || args.len() > 4 {
        return Err(RuntimeError::InvalidOperation {
            message: "respondToCard accepts 1 to 4 arguments".to_string(),
        });
    }
    let card_id = match ctx.eval(&args[0], scope)? {
        IuiValue::String(s) => s,
        other => {
            return Err(RuntimeError::InvalidOperation {
                message: format!(
                    "respondToCard card_id must be a string, got {}",
                    other.type_name()
                ),
            });
        }
    };

    let mut action: Option<String> = None;
    let mut selected_choices: Vec<String> = Vec::new();
    let mut text: Option<String> = None;
    let mut data_json: Option<serde_json::Value> = None;

    if let Some(arg1) = args.get(1) {
        match ctx.eval(arg1, scope)? {
            IuiValue::Null => {}
            IuiValue::String(s) => action = Some(s),
            IuiValue::Array(items) => {
                for item in items {
                    match item {
                        IuiValue::String(s) => selected_choices.push(s),
                        other => {
                            return Err(RuntimeError::InvalidOperation {
                                message: format!(
                                    "respondToCard choices must be strings, got {}",
                                    other.type_name()
                                ),
                            });
                        }
                    }
                }
            }
            IuiValue::Object(map) => {
                if let Some(IuiValue::String(a)) = map.get("action") {
                    action = Some(a.clone());
                }
                let choices_val = map.get("selected_choices").or_else(|| map.get("choices"));
                if let Some(IuiValue::Array(arr)) = choices_val {
                    for item in arr {
                        if let IuiValue::String(s) = item {
                            selected_choices.push(s.clone());
                        }
                    }
                }
                if let Some(IuiValue::String(t)) = map.get("text") {
                    text = Some(t.clone());
                }
                let data_val = map.get("data_json").or_else(|| map.get("data"));
                if let Some(d) = data_val
                    && !matches!(d, IuiValue::Null)
                {
                    data_json = Some(d.to_json());
                }
            }
            other => {
                return Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "respondToCard second argument must be string, array, or object, got {}",
                        other.type_name()
                    ),
                });
            }
        }
    }

    if let Some(arg2) = args.get(2) {
        match ctx.eval(arg2, scope)? {
            IuiValue::Null => {}
            IuiValue::String(s) => text = Some(s),
            other => {
                return Err(RuntimeError::InvalidOperation {
                    message: format!(
                        "respondToCard text must be a string, got {}",
                        other.type_name()
                    ),
                });
            }
        }
    }

    if let Some(arg3) = args.get(3) {
        let v = ctx.eval(arg3, scope)?;
        if !matches!(v, IuiValue::Null) {
            data_json = Some(v.to_json());
        }
    }

    Ok(HostAction::RespondToCard {
        card_id,
        action,
        selected_choices,
        text,
        data_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{StreamingIuiParser, parse_iui_oneshot};

    #[test]
    fn use_state_user_dirty_preserves_slider_value_across_streamed_chunks() {
        let full_doc = r#":::ui title="Threshold Tuner"
---js
const [threshold, setThreshold] = useState(25);
const doubled = threshold * 2;
---
<Card title="Tuner">
  <Slider label="Threshold" value={threshold} min={0} max={100} onChange={(v) => setThreshold(v)} />
  <Metric label="Doubled" value={doubled} />
  <Text>More streamed text arriving later</Text>
</Card>
:::"#;

        // Stream first half containing the slider & state decl
        let split_at = full_doc.find("<Metric").expect("split point");
        let mut parser = StreamingIuiParser::new();
        parser.push_str(&full_doc[..split_at]);
        let snap1 = parser.snapshot();

        let mut rt = IuiRuntime::new();
        let diags1 = rt.sync_from_tree(&snap1);
        assert!(diags1.is_empty(), "unexpected diagnostics: {diags1:?}");

        let block_id = match &snap1.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            other => panic!("expected Ui block, got {other:?}"),
        };
        let slot_key = StateSlotKey::new(&block_id, "threshold");
        assert_eq!(
            rt.get_state(&slot_key).expect("slot").value,
            IuiValue::number(25.0).unwrap()
        );
        assert!(!rt.get_state(&slot_key).expect("slot").user_dirty);

        // User drags slider mid-stream to 80!
        let actions = rt
            .dispatch_event(
                &block_id,
                "(v) => setThreshold(v)",
                Some(IuiValue::number(80.0).unwrap()),
            )
            .expect("dispatch slider event");
        assert_eq!(
            actions,
            vec![HostAction::SetState {
                slot: slot_key.clone(),
                value: IuiValue::number(80.0).unwrap(),
            }]
        );
        let slot_after_drag = rt.get_state(&slot_key).expect("slot");
        assert_eq!(slot_after_drag.value, IuiValue::number(80.0).unwrap());
        assert!(slot_after_drag.user_dirty);
        assert_eq!(slot_after_drag.revision, 1);

        // Subsequent chunks arrive and finish the stream!
        parser.push_str(&full_doc[split_at..]);
        let final_tree = parser.finish();
        let diags2 = rt.sync_from_tree(&final_tree);
        assert!(diags2.is_empty());

        // CRITICAL INVARIANT: slider MUST NOT snap back to 25!
        let slot_final = rt.get_state(&slot_key).expect("slot");
        assert_eq!(slot_final.value, IuiValue::number(80.0).unwrap());
        assert!(slot_final.user_dirty);
        assert_eq!(slot_final.revision, 1);

        // Rendered derived value MUST reflect user's 80 (doubled == 160)!
        let rendered = rt.render(&final_tree);
        assert!(rendered.diagnostics.is_empty());
        match &rendered.blocks[0] {
            RenderedIuiBlock::Ui(ui) => {
                assert_eq!(
                    ui.derived_values.get("doubled"),
                    Some(&IuiValue::number(160.0).unwrap())
                );
            }
            other => panic!("expected rendered Ui block, got {other:?}"),
        }
    }

    #[test]
    fn expr_evaluator_supports_arithmetic_conditionals_arrays_strings_and_math() {
        let limits = RuntimeLimits::default();
        let mut scope = BTreeMap::new();
        scope.insert(
            "items".to_string(),
            IuiValue::Array(vec![
                IuiValue::number(5.0).unwrap(),
                IuiValue::number(1.0).unwrap(),
                IuiValue::number(4.0).unwrap(),
                IuiValue::number(2.0).unwrap(),
                IuiValue::number(3.0).unwrap(),
            ]),
        );
        scope.insert(
            "name".to_string(),
            IuiValue::String("  Epsilon Core  ".to_string()),
        );
        scope.insert("price".to_string(), IuiValue::number(19.995).unwrap());

        assert_eq!(
            eval_expr(
                "items.filter(x => x > 2).sort().map((x, i) => i + ':' + x).join(', ')",
                &scope,
                &limits
            )
            .unwrap(),
            IuiValue::String("0:3, 1:4, 2:5".to_string())
        );

        assert_eq!(
            eval_expr(
                "items.some(x => x === 4) && items.every(x => x > 0)",
                &scope,
                &limits
            )
            .unwrap(),
            IuiValue::Bool(true)
        );
        assert_eq!(
            eval_expr("items.find(x => x > 3)", &scope, &limits).unwrap(),
            IuiValue::number(5.0).unwrap()
        );
        assert_eq!(
            eval_expr("items.slice(1, 3).reverse().concat([9])", &scope, &limits).unwrap(),
            IuiValue::Array(vec![
                IuiValue::number(4.0).unwrap(),
                IuiValue::number(1.0).unwrap(),
                IuiValue::number(9.0).unwrap(),
            ])
        );
        assert_eq!(
            eval_expr("items.includes(4)", &scope, &limits).unwrap(),
            IuiValue::Bool(true)
        );

        // String methods
        assert_eq!(
            eval_expr(
                "name.trim().toLowerCase().replace('core', 'iui')",
                &scope,
                &limits
            )
            .unwrap(),
            IuiValue::String("epsilon iui".to_string())
        );
        assert_eq!(
            eval_expr("name.trim().startsWith('Eps') && name.trim().endsWith('Core') && name.includes('lon')", &scope, &limits).unwrap(),
            IuiValue::Bool(true)
        );
        assert_eq!(
            eval_expr("'a,b,c'.split(',').length", &scope, &limits).unwrap(),
            IuiValue::number(3.0).unwrap()
        );
        assert_eq!(
            eval_expr("'hello'.slice(1, -1).toUpperCase()", &scope, &limits).unwrap(),
            IuiValue::String("ELL".to_string())
        );

        // Number.toFixed & Math helpers & coercions
        assert_eq!(
            eval_expr("price.toFixed(2)", &scope, &limits).unwrap(),
            IuiValue::String("20.00".to_string())
        );
        assert_eq!(
            eval_expr("Math.clamp(Math.max(1, 15, 7), 0, 10) + Math.abs(-2) + Math.floor(1.9) + Math.ceil(1.1) + Math.round(2.6) + Math.min(3, 9)", &scope, &limits).unwrap(),
            IuiValue::number(10.0 + 2.0 + 1.0 + 2.0 + 3.0 + 3.0).unwrap()
        );
        assert_eq!(
            eval_expr(
                "Number('42') + (null ?? 8) + (false ? 1 : 0)",
                &scope,
                &limits
            )
            .unwrap(),
            IuiValue::number(50.0).unwrap()
        );
        assert_eq!(
            eval_expr(
                "typeof price === 'number' && Boolean('ok') && String(7) === '7'",
                &scope,
                &limits
            )
            .unwrap(),
            IuiValue::Bool(true)
        );

        // Short-circuit prevents division by zero on untaken branch!
        assert_eq!(
            eval_expr("false && (1 / 0)", &scope, &limits).unwrap(),
            IuiValue::Bool(false)
        );
        assert_eq!(
            eval_expr("true || (1 / 0)", &scope, &limits).unwrap(),
            IuiValue::Bool(true)
        );
        assert_eq!(
            eval_expr("true ? 1 : (1 / 0)", &scope, &limits).unwrap(),
            IuiValue::number(1.0).unwrap()
        );
    }

    #[test]
    fn runtime_enforces_fuel_depth_memory_div_zero_and_non_finite_deterministically() {
        let scope = BTreeMap::new();

        // 1. Fuel exhaustion
        let low_fuel = RuntimeLimits {
            max_fuel: 10,
            ..RuntimeLimits::default()
        };
        assert_eq!(
            eval_expr("[1,2,3,4,5,6,7,8,9,10].map(x => x * 2)", &scope, &low_fuel),
            Err(RuntimeError::FuelExhausted { limit: 10 })
        );

        // 2. Recursion depth exhaustion
        let shallow = RuntimeLimits {
            max_recursion_depth: 4,
            ..RuntimeLimits::default()
        };
        assert_eq!(
            eval_expr("((((((1))))))", &scope, &shallow),
            Err(RuntimeError::RecursionDepthExceeded { limit: 4 })
        );

        // 3. Memory limit exceeded
        let tiny_mem = RuntimeLimits {
            max_memory_bytes: 64,
            max_string_bytes: 64,
            ..RuntimeLimits::default()
        };
        let huge_expr = format!("'{}' + '{}'", "a".repeat(40), "b".repeat(40));
        assert!(matches!(
            eval_expr(&huge_expr, &scope, &tiny_mem),
            Err(RuntimeError::MemoryLimitExceeded { .. })
        ));

        // 4. Division and modulo by zero
        let default_limits = RuntimeLimits::default();
        assert_eq!(
            eval_expr("10 / 0", &scope, &default_limits),
            Err(RuntimeError::DivisionByZero)
        );
        assert_eq!(
            eval_expr("10 % 0", &scope, &default_limits),
            Err(RuntimeError::DivisionByZero)
        );

        // 5. NaN / Infinity rejection
        assert_eq!(
            eval_expr("NaN", &scope, &default_limits),
            Err(RuntimeError::NonFiniteNumber)
        );
        assert_eq!(
            eval_expr("Infinity", &scope, &default_limits),
            Err(RuntimeError::NonFiniteNumber)
        );
        assert_eq!(
            eval_expr("1e308 * 10", &scope, &default_limits),
            Err(RuntimeError::NonFiniteNumber)
        );
    }

    #[test]
    fn forbidden_identifiers_and_actions_fail_closed() {
        let limits = RuntimeLimits::default();
        let mut scope = BTreeMap::new();
        scope.insert("obj".to_string(), IuiValue::Object(BTreeMap::new()));

        for bad in [
            "eval('1+1')",
            "Function('return 1')",
            "window",
            "document",
            "globalThis",
            "process",
            "require('fs')",
            "import('x')",
            "fetch('https://example.com')",
            "XMLHttpRequest",
            "WebSocket",
            "exec('ls')",
            "bash('id')",
            "shell('id')",
            "spawn('sh')",
            "rpc('shutdown')",
            "approve('card-1')",
            "sign_approval('card-1')",
            "obj.__proto__",
            "obj['__proto__']",
            "obj.constructor",
            "obj.prototype",
        ] {
            let err =
                eval_expr(bad, &scope, &limits).expect_err("forbidden identifier must fail closed");
            assert!(
                matches!(err, RuntimeError::ForbiddenIdentifier { .. }),
                "expected ForbiddenIdentifier for '{bad}', got {err:?}"
            );
        }

        // Dispatch event also rejects forbidden actions atomically!
        let tree = parse_iui_oneshot(
            r#":::ui
---js
const [count, setCount] = useState(1);
---
<Button label="Go" onClick={() => setCount(count + 1)} />
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);
        let block_id = match &tree.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };

        // Combined mutation + forbidden action MUST roll back atomically!
        let err = rt
            .dispatch_event(&block_id, "setCount(99); bash('rm -rf /')", None)
            .expect_err("forbidden bash action must fail closed");
        assert!(matches!(
            err,
            RuntimeError::HostBridge(HostBridgeError::ForbiddenAction { .. })
        ));
        assert_eq!(
            rt.get_state(&StateSlotKey::new(&block_id, "count"))
                .unwrap()
                .value,
            IuiValue::number(1.0).unwrap(),
            "failed event dispatch must NOT leave partial state mutation"
        );
    }

    #[test]
    fn render_degrades_errored_expression_to_escaped_markdown_fail_closed() {
        let tree = parse_iui_oneshot(
            r#":::ui
---js
const [x, setX] = useState(0);
---
<Card title="Test">
  <Text>{10 / x}</Text>
  <Metric label="Safe" value={x + 5} />
</Card>
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);

        let rendered = rt.render(&tree);
        assert!(
            rendered
                .diagnostics
                .iter()
                .any(|d| d.code == "IUI_EXPR_ERR"),
            "expected IUI_EXPR_ERR diagnostic, got {:?}",
            rendered.diagnostics
        );

        let RenderedIuiBlock::Ui(ui) = &rendered.blocks[0] else {
            panic!("expected rendered Ui block");
        };
        let RenderedIuiNode::Element { children, .. } = &ui.nodes[0] else {
            panic!("expected Card element");
        };
        let RenderedIuiNode::Element {
            children: text_children,
            ..
        } = &children[0]
        else {
            panic!("expected Text element");
        };
        assert!(
            matches!(
                &text_children[0],
                RenderedIuiNode::EscapedMarkdown { reason, .. } if reason.contains("division")
            ),
            "expected degraded EscapedMarkdown node, got {:?}",
            text_children[0]
        );
    }

    #[test]
    fn dispatch_event_supports_named_handlers_and_all_bounded_host_actions() {
        let tree = parse_iui_oneshot(
            r#":::ui
---js
const [count, setCount] = useState(0);
const bump = (delta) => {
  setCount(count + delta);
  copyToClipboard("count=" + (count + delta));
};
---
<Button label="Bump" onClick={bump} />
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);
        let block_id = match &tree.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };

        let actions = rt
            .dispatch_event(&block_id, "bump", Some(IuiValue::number(3.0).unwrap()))
            .expect("named handler dispatch");
        assert_eq!(actions.len(), 2);
        assert_eq!(
            actions[0],
            HostAction::SetState {
                slot: StateSlotKey::new(&block_id, "count"),
                value: IuiValue::number(3.0).unwrap(),
            }
        );
        assert_eq!(
            actions[1],
            HostAction::CopyToClipboard {
                text: "count=3".to_string(),
            }
        );

        let host_actions = rt
            .dispatch_event_with(
                &block_id,
                r#"openFile("app://ws/README.md#L1-L5"); respondToCard("card-1", "opt-a"); prefillPrompt("Explain line 3")"#,
                None,
                &HostCardLimits::default(),
                |uri| {
                    if uri.starts_with("app://ws/") {
                        Ok(())
                    } else {
                        Err("unsupported URI scheme".to_string())
                    }
                },
            )
            .expect("valid host actions");
        assert_eq!(
            host_actions,
            vec![
                HostAction::OpenFileRef {
                    uri: "app://ws/README.md#L1-L5".to_string(),
                },
                HostAction::RespondToCard {
                    card_id: "card-1".to_string(),
                    action: Some("opt-a".to_string()),
                    selected_choices: vec![],
                    text: None,
                    data_json: None,
                },
                HostAction::PrefillPrompt {
                    text: "Explain line 3".to_string(),
                },
            ]
        );
    }

    #[test]
    fn dispatch_event_fails_closed_on_open_file_by_default_and_rolls_back_atomically() {
        let tree = parse_iui_oneshot(
            r#":::ui
---js
const [count, setCount] = useState(5);
---
<Metric label="Count" value={count} />
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);
        let block_id = match &tree.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };
        let slot_key = StateSlotKey::new(&block_id, "count");

        // 1. Default dispatch_event fails closed on OpenFileRef AND rolls back state atomically.
        let default_err = rt
            .dispatch_event(
                &block_id,
                r#"setCount(99); openFile("app://ws/README.md")"#,
                None,
            )
            .expect_err("default dispatch_event must reject OpenFileRef");
        assert_eq!(
            default_err,
            RuntimeError::HostBridge(HostBridgeError::InvalidFileUri {
                uri: "app://ws/README.md".to_string(),
                reason: "no host file URI validator configured".to_string(),
            })
        );
        assert_eq!(
            rt.get_state(&slot_key).map(|s| &s.value),
            Some(&IuiValue::number(5.0).unwrap()),
            "state mutation must roll back atomically on default OpenFileRef rejection"
        );

        let allow_app = |uri: &str| {
            if uri.starts_with("app://ws/") {
                Ok(())
            } else {
                Err("only app://ws/ URIs are allowed".to_string())
            }
        };

        // 2. dispatch_event_with rejects disallowed URI AND rolls back state atomically.
        let rejected = rt
            .dispatch_event_with(
                &block_id,
                r#"setCount(77); openFile("ssh://evil.example/x")"#,
                None,
                &HostCardLimits::default(),
                allow_app,
            )
            .expect_err("disallowed URI must fail closed");
        assert_eq!(
            rejected,
            RuntimeError::HostBridge(HostBridgeError::InvalidFileUri {
                uri: "ssh://evil.example/x".to_string(),
                reason: "only app://ws/ URIs are allowed".to_string(),
            })
        );
        assert_eq!(
            rt.get_state(&slot_key).map(|s| &s.value),
            Some(&IuiValue::number(5.0).unwrap()),
            "state mutation must roll back atomically when uri_validator rejects"
        );

        // 3. dispatch_event_with commits state and emits OpenFileRef when uri_validator accepts.
        let accepted = rt
            .dispatch_event_with(
                &block_id,
                r#"setCount(12); openFile("app://ws/README.md")"#,
                None,
                &HostCardLimits::default(),
                allow_app,
            )
            .expect("accepted URI must succeed");
        assert_eq!(
            accepted,
            vec![
                HostAction::SetState {
                    slot: slot_key.clone(),
                    value: IuiValue::number(12.0).unwrap(),
                },
                HostAction::OpenFileRef {
                    uri: "app://ws/README.md".to_string(),
                },
            ]
        );
        assert_eq!(
            rt.get_state(&slot_key).map(|s| &s.value),
            Some(&IuiValue::number(12.0).unwrap())
        );
    }

    #[test]
    fn snapshot_and_restore_state_json_roundtrip_and_preserve_dirty() {
        let tree = parse_iui_oneshot(
            r#":::ui
---js
const [replicas, setReplicas] = useState(2);
const [region, setRegion] = useState("us-east");
---
<Text>{replicas}</Text>
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);
        let block_id = match &tree.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };
        rt.set_user_state(
            StateSlotKey::new(&block_id, "replicas"),
            IuiValue::number(7.0).unwrap(),
        )
        .unwrap();

        let snap = rt.snapshot_state_json();

        // Restore into a brand-new runtime BEFORE sync_from_tree!
        let mut rt2 = IuiRuntime::new();
        rt2.restore_state_json(&snap).expect("restore snapshot");
        rt2.sync_from_tree(&tree);

        assert_eq!(
            rt2.get_state(&StateSlotKey::new(&block_id, "replicas"))
                .unwrap()
                .value,
            IuiValue::number(7.0).unwrap()
        );
        assert!(
            rt2.get_state(&StateSlotKey::new(&block_id, "replicas"))
                .unwrap()
                .user_dirty
        );
    }

    #[test]
    fn clean_slot_updates_when_streamed_initial_changes_while_dirty_slot_stays_pinned() {
        let snap1 = parse_iui_oneshot(
            r#":::ui
---js
const [a, setA] = useState(1);
const [b, setB] = useState(10);
---
<Text>{a + b}</Text>
:::"#,
        );
        let snap2 = parse_iui_oneshot(
            r#":::ui
---js
const [a, setA] = useState(12);
const [b, setB] = useState(100);
---
<Text>{a + b}</Text>
:::"#,
        );

        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&snap1);
        let block_id = match &snap1.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };
        // User mutates `a` only; `b` remains clean (user_dirty == false).
        rt.set_user_state(
            StateSlotKey::new(&block_id, "a"),
            IuiValue::number(99.0).unwrap(),
        )
        .unwrap();

        rt.sync_from_tree(&snap2);
        assert_eq!(
            rt.get_state(&StateSlotKey::new(&block_id, "a"))
                .unwrap()
                .value,
            IuiValue::number(99.0).unwrap()
        );
        assert!(
            rt.get_state(&StateSlotKey::new(&block_id, "a"))
                .unwrap()
                .user_dirty
        );
        assert_eq!(
            rt.get_state(&StateSlotKey::new(&block_id, "b"))
                .unwrap()
                .value,
            IuiValue::number(100.0).unwrap()
        );
        assert!(
            !rt.get_state(&StateSlotKey::new(&block_id, "b"))
                .unwrap()
                .user_dirty
        );
    }

    #[test]
    fn value_json_roundtrip_neg_zero_template_literal_object_and_custom_sort() {
        let limits = RuntimeLimits::default();
        let json_val = serde_json::json!({
            "z": [3, 1, 2],
            "a": { "negZero": -0.0, "ok": true, "empty": null }
        });
        let val = IuiValue::from_json(&json_val).expect("valid json");
        let back = val.to_json();
        assert_eq!(
            serde_json::to_string(&back).unwrap(),
            r#"{"a":{"empty":null,"negZero":0,"ok":true},"z":[3,1,2]}"#
        );

        // Rejects __proto__ key in JSON
        let bad_json = serde_json::json!({ "__proto__": { "admin": true } });
        assert!(matches!(
            IuiValue::from_json(&bad_json),
            Err(RuntimeError::ForbiddenIdentifier { .. })
        ));

        // Custom comparator sort + object literal + template literal
        let mut scope = BTreeMap::new();
        scope.insert("who".to_string(), IuiValue::String("epsilon".to_string()));
        assert_eq!(
            eval_expr("[1, 4, 2, 3].sort((a, b) => b - a)", &scope, &limits).unwrap(),
            IuiValue::Array(vec![
                IuiValue::number(4.0).unwrap(),
                IuiValue::number(3.0).unwrap(),
                IuiValue::number(2.0).unwrap(),
                IuiValue::number(1.0).unwrap(),
            ])
        );
        assert_eq!(
            eval_expr("`hello ${who}!`", &scope, &limits).unwrap(),
            IuiValue::String("hello epsilon!".to_string())
        );
        assert_eq!(
            eval_expr("({ who, count: 2 }).who", &scope, &limits).unwrap(),
            IuiValue::String("epsilon".to_string())
        );

        // Updater callback `setCount(c => c + 1)` chains cleanly
        let tree = parse_iui_oneshot(
            r#":::ui
---js
const [count, setCount] = useState(0);
---
<Button label="+2" onClick={() => setCount(c => c + 1)} />
:::"#,
        );
        let mut rt = IuiRuntime::new();
        rt.sync_from_tree(&tree);
        let block_id = match &tree.blocks[0] {
            IuiBlock::Ui(ui) => ui.id.clone(),
            _ => unreachable!(),
        };
        rt.dispatch_event(
            &block_id,
            "setCount(c => c + 1); setCount(c => c + 1)",
            None,
        )
        .expect("chained updater callbacks");
        assert_eq!(
            rt.get_state(&StateSlotKey::new(&block_id, "count"))
                .unwrap()
                .value,
            IuiValue::number(2.0).unwrap()
        );
    }

    #[test]
    fn render_prop_expr_failure_degrades_element_and_enforces_node_cap() {
        let tree = parse_iui_oneshot(
            r#":::ui
<Metric label="Bad" value={1 / 0} />
<Metric label="Good" value={42} />
:::"#,
        );
        let rt = IuiRuntime::new();
        let rendered = rt.render(&tree);
        assert!(
            rendered
                .diagnostics
                .iter()
                .any(|d| d.code == "IUI_PROP_EXPR_ERR")
        );
        let RenderedIuiBlock::Ui(ui) = &rendered.blocks[0] else {
            panic!("expected Ui block");
        };
        assert!(matches!(
            &ui.nodes[0],
            RenderedIuiNode::EscapedMarkdown { .. }
        ));
        assert!(matches!(
            &ui.nodes[1],
            RenderedIuiNode::Element {
                kind: PrimitiveKind::Metric,
                ..
            }
        ));

        // Node limit cap
        let tight = IuiRuntime::with_limits(RuntimeLimits {
            max_nodes: 1,
            ..RuntimeLimits::default()
        });
        let capped = tight.render(&tree);
        assert_eq!(capped.total_nodes, 1);
        assert!(
            capped
                .diagnostics
                .iter()
                .any(|d| d.code == "IUI_NODE_LIMIT")
        );
    }

    #[test]
    fn poc_1a_array_and_object_cloning_respects_max_memory_bytes() {
        let limits = RuntimeLimits::default();
        let mut scope = BTreeMap::new();
        scope.insert("s".to_string(), IuiValue::String("a".repeat(32_000)));

        // PoC 1A: `[s, s, ... (500x)]` must fail closed instead of allocating ~16 MB.
        let arr_expr = format!("[{}]", vec!["s"; 500].join(","));
        assert!(matches!(
            eval_expr(&arr_expr, &scope, &limits),
            Err(RuntimeError::MemoryLimitExceeded { limit }) if limit == limits.max_memory_bytes
        ));

        // Object cloning with repeated large values must also fail closed.
        let obj_entries: Vec<String> = (0..32).map(|i| format!("k{i}: s")).collect();
        let obj_expr = format!("{{{}}}", obj_entries.join(","));
        assert!(matches!(
            eval_expr(&obj_expr, &scope, &limits),
            Err(RuntimeError::MemoryLimitExceeded { limit }) if limit == limits.max_memory_bytes
        ));

        // validate_limits rejects forbidden property keys consistently with from_json_with_limits.
        for bad_key in ["__proto__", "constructor", "prototype"] {
            let mut map = BTreeMap::new();
            map.insert(bad_key.to_string(), IuiValue::Null);
            let obj = IuiValue::Object(map);
            assert_eq!(
                obj.validate_limits(&limits),
                Err(RuntimeError::ForbiddenIdentifier {
                    name: bad_key.to_string()
                })
            );
        }
    }

    #[test]
    fn poc_1b_chained_derived_bindings_and_action_let_respect_max_memory_bytes() {
        let seed = "a".repeat(1_000);
        let src = format!(
            concat!(
                ":::ui id=\"boom\"\n",
                "---js\n",
                "const [s, setS] = useState(\"{seed}\");\n",
                "const a = [s, s, s, s, s, s, s, s, s, s];\n",
                "const b = [a, a, a, a, a, a, a, a, a, a];\n",
                "const c = [b, b, b, b, b, b, b, b, b, b];\n",
                "const d = [c, c, c, c, c, c, c, c, c, c];\n",
                "---\n",
                "<Text>done</Text>\n",
                ":::\n"
            ),
            seed = seed
        );
        let tree = parse_iui_oneshot(&src);
        let mut rt = IuiRuntime::new();
        let sync_diags = rt.sync_from_tree(&tree);
        assert!(sync_diags.is_empty());

        let rendered = rt.render(&tree);
        assert!(
            rendered
                .diagnostics
                .iter()
                .any(|d| d.code == "IUI_DERIVED_ERR"),
            "chained derived OOM must emit IUI_DERIVED_ERR, got {:?}",
            rendered.diagnostics
        );
        let RenderedIuiBlock::Ui(ui) = &rendered.blocks[0] else {
            panic!("expected Ui block");
        };
        let derived_total: usize = ui
            .derived_values
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.approx_mem_bytes()))
            .fold(0usize, usize::saturating_add);
        assert!(
            derived_total <= rt.limits().max_memory_bytes,
            "derived_values exceeded max_memory_bytes: {derived_total} > {}",
            rt.limits().max_memory_bytes
        );

        // ActionStmt::Let must also enforce aggregate scope memory cap.
        let tiny_tree = parse_iui_oneshot(concat!(
            ":::ui id=\"letcap\"\n",
            "---js\n",
            "const [s, setS] = useState(\"aaaaaaaaaaaaaaaaaaaa\");\n",
            "---\n",
            "<Text>{s}</Text>\n",
            ":::\n"
        ));
        let mut tiny_rt = IuiRuntime::with_limits(RuntimeLimits {
            max_memory_bytes: 100,
            ..RuntimeLimits::default()
        });
        tiny_rt.sync_from_tree(&tiny_tree);
        let err =
            tiny_rt.dispatch_event("letcap", "let a = s; let b = s; let c = s; setS(a)", None);
        assert!(matches!(err, Err(RuntimeError::MemoryLimitExceeded { .. })));
    }

    #[test]
    fn poc_2_nested_template_literals_and_deep_chains_fail_closed_without_stack_overflow() {
        let limits = RuntimeLimits::default();
        let scope = BTreeMap::new();

        // PoC 2: 50 KiB deeply nested template literal (depth 10,000) must return RecursionDepthExceeded.
        let depth = 10_000usize;
        let mut nested = String::with_capacity(depth * 5 + 1);
        for _ in 0..depth {
            nested.push_str("`${");
        }
        nested.push('1');
        for _ in 0..depth {
            nested.push_str("}`");
        }
        assert_eq!(
            eval_expr(&nested, &scope, &limits),
            Err(RuntimeError::RecursionDepthExceeded {
                limit: limits.max_recursion_depth
            })
        );

        // Deep left-leaning binary and postfix chains must fail closed during parsing too.
        let long_add = vec!["1"; 200].join("+");
        assert_eq!(
            eval_expr(&long_add, &scope, &limits),
            Err(RuntimeError::RecursionDepthExceeded {
                limit: limits.max_recursion_depth
            })
        );
        let long_member = format!("a{}", ".b".repeat(200));
        assert_eq!(
            eval_expr(&long_member, &scope, &limits),
            Err(RuntimeError::RecursionDepthExceeded {
                limit: limits.max_recursion_depth
            })
        );
    }

    #[test]
    fn poc_3_template_literal_escapes_and_interpolation_token_cap() {
        let scope = BTreeMap::new();

        // Escaped characters in template literals must not bypass max_string_bytes.
        let tight_str = RuntimeLimits {
            max_string_bytes: 10,
            ..RuntimeLimits::default()
        };
        let escaped_tpl = format!("`{}`", "\\a".repeat(20));
        assert_eq!(
            eval_expr(&escaped_tpl, &scope, &tight_str),
            Err(RuntimeError::MemoryLimitExceeded { limit: 10 })
        );

        // Repeated `${1}` interpolations must respect shared max_tokens budget.
        let tight_fuel = RuntimeLimits {
            max_fuel: 200,
            ..RuntimeLimits::default()
        };
        let many_interps = format!("`{}`", "${1}".repeat(100));
        assert_eq!(
            eval_expr(&many_interps, &scope, &tight_fuel),
            Err(RuntimeError::FuelExhausted { limit: 200 })
        );
    }

    #[test]
    fn poc_5_sync_from_tree_enforces_aggregate_max_memory_bytes_and_preserves_user_dirty() {
        // First sync a single slot and mark it user_dirty.
        let initial_doc = concat!(
            ":::ui id=\"mem\"\n",
            "---js\n",
            "const [s0, setS0] = useState(\"init\");\n",
            "---\n",
            "<Text>{s0}</Text>\n",
            ":::\n"
        );
        let initial_tree = parse_iui_oneshot(initial_doc);
        let mut rt = IuiRuntime::with_limits(RuntimeLimits {
            max_memory_bytes: 512,
            ..RuntimeLimits::default()
        });
        assert!(rt.sync_from_tree(&initial_tree).is_empty());
        let dirty_key = StateSlotKey::new("mem", "s0");
        let dirty_val = IuiValue::String("user-pinned-value".to_string());
        rt.set_user_state(dirty_key.clone(), dirty_val.clone())
            .expect("dirty value fits");

        // Now stream 10 useState slots of 200 bytes each under max_memory_bytes = 512.
        let mut src = String::from(":::ui id=\"mem\"\n---js\n");
        let payload = "x".repeat(200);
        for i in 0..10 {
            src.push_str(&format!(
                "const [s{i}, setS{i}] = useState(\"{payload}\");\n"
            ));
        }
        src.push_str("---\n<Text>{s0}</Text>\n:::\n");
        let big_tree = parse_iui_oneshot(&src);
        let diags = rt.sync_from_tree(&big_tree);

        assert!(
            diags.iter().any(|d| d.code == "IUI_STATE_INIT_ERR"),
            "sync_from_tree must emit IUI_STATE_INIT_ERR on aggregate memory overflow"
        );
        let total_mem = slots_total_mem_bytes(rt.slots());
        assert!(
            total_mem <= 512,
            "aggregate slots memory {total_mem} exceeded max_memory_bytes 512"
        );
        let preserved = rt.get_state(&dirty_key).expect("dirty slot preserved");
        assert!(preserved.user_dirty);
        assert_eq!(preserved.value, dirty_val);
    }
}
