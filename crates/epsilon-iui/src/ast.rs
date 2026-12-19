//! Pure deterministic AST types for `epsilon-iui` (ADR 0026 + ADR 0011).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum total bytes permitted for IUI source content (`CardKind::Interactive` cap).
pub const MAX_SOURCE_IUI_BYTES: usize = 64 * 1024;
/// Maximum bytes held in an anti-flicker pending `<tag...` or `{expr...` buffer.
pub const MAX_PENDING_TAG_BYTES: usize = 16 * 1024;
/// Default maximum number of AST nodes permitted in a single `IuiTree`.
pub const DEFAULT_MAX_NODES: usize = 512;
/// Default maximum element nesting depth permitted inside `:::ui`.
pub const DEFAULT_MAX_DEPTH: usize = 16;
/// Default maximum authored properties permitted on a single element node.
pub const DEFAULT_MAX_PROPS_PER_NODE: usize = 32;
/// Default maximum diagnostics retained per `IuiTree`.
pub const DEFAULT_MAX_DIAGNOSTICS: usize = 64;

/// 64-bit FNV-1a offset basis.
pub const FNV1A_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
/// 64-bit FNV-1a prime.
pub const FNV1A_PRIME: u64 = 0x100000001b3;

/// Strict static-default iframe `sandbox` attribute for Tier 3 `:::ui html` blocks.
pub const DEFAULT_HTML_SANDBOX_ATTR: &str = "";
/// Default 1-click opt-in label for Tier 3 `:::ui html` interactive execution.
pub const DEFAULT_HTML_SANDBOX_OPT_IN_LABEL: &str = "Run Interactive Sandbox";

/// Deterministic parser resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiLimits {
    pub max_source_bytes: usize,
    pub max_pending_tag_bytes: usize,
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_props_per_node: usize,
    pub max_diagnostics: usize,
}

impl Default for IuiLimits {
    fn default() -> Self {
        Self {
            max_source_bytes: MAX_SOURCE_IUI_BYTES,
            max_pending_tag_bytes: MAX_PENDING_TAG_BYTES,
            max_nodes: DEFAULT_MAX_NODES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_props_per_node: DEFAULT_MAX_PROPS_PER_NODE,
            max_diagnostics: DEFAULT_MAX_DIAGNOSTICS,
        }
    }
}

/// Deterministic 64-bit FNV-1a node identifier, serialized as `"iui_<16 hex>"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IuiNodeId(pub u64);

impl IuiNodeId {
    /// Computes a deterministic 64-bit FNV-1a node ID over byte parts.
    ///
    /// A unit-separator byte (`0x1f`) is mixed between distinct parts so
    /// `&[b"ab", b"c"]` and `&[b"a", b"bc"]` never collide, while a single
    /// part `&[bytes]` matches standard 64-bit FNV-1a of `bytes`.
    #[must_use]
    pub fn from_fnv1a(parts: &[&[u8]]) -> Self {
        let mut hash = FNV1A_OFFSET_BASIS;
        for (idx, part) in parts.iter().enumerate() {
            if idx > 0 {
                hash ^= 0x1f_u64;
                hash = hash.wrapping_mul(FNV1A_PRIME);
            }
            for &byte in *part {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(FNV1A_PRIME);
            }
        }
        Self(hash)
    }

    /// Formats the ID as `"iui_<16 lowercase hex chars>"`.
    #[must_use]
    pub fn to_hex(&self) -> String {
        format!("iui_{:016x}", self.0)
    }

    /// Parses `"iui_<16 hex chars>"` into an `IuiNodeId`.
    #[must_use]
    pub fn from_hex(input: &str) -> Option<Self> {
        let hex = input.strip_prefix("iui_")?;
        if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok().map(Self)
    }
}

impl fmt::Display for IuiNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "iui_{:016x}", self.0)
    }
}

impl Serialize for IuiNodeId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for IuiNodeId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct NodeIdVisitor;

        impl Visitor<'_> for NodeIdVisitor {
            type Value = IuiNodeId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string formatted as \"iui_<16 hex digits>\"")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                IuiNodeId::from_hex(value).ok_or_else(|| {
                    E::custom(format!(
                        "invalid IuiNodeId {value:?}, expected iui_<16 hex>"
                    ))
                })
            }
        }

        deserializer.deserialize_str(NodeIdVisitor)
    }
}

/// Deterministic state slot key for `useState(...)` preservation across stream updates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StateSlotKey {
    pub block_id: String,
    pub name: String,
}

impl StateSlotKey {
    #[must_use]
    pub fn new(block_id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            block_id: block_id.into(),
            name: name.into(),
        }
    }
}

/// Canonical finite floating-point number for deterministic AST and runtime evaluation.
///
/// Rejects `NaN` and `±Infinity`, and normalizes `-0.0` to `+0.0` so equality,
/// ordering, hashing, and JSON serialization are strictly total and deterministic.
#[derive(Debug, Clone, Copy)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Wraps a finite `f64`, normalizing `-0.0` to `0.0`.
    #[must_use]
    pub fn new(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        if value == 0.0 {
            Some(Self(0.0))
        } else {
            Some(Self(value))
        }
    }

    /// Returns the underlying finite `f64`.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for FiniteF64 {}

impl PartialOrd for FiniteF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FiniteF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl Hash for FiniteF64 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl fmt::Display for FiniteF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for FiniteF64 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for FiniteF64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = f64::deserialize(deserializer)?;
        Self::new(raw).ok_or_else(|| de::Error::custom("non-finite float is forbidden in IUI"))
    }
}

/// Phase-1 composable UI primitives plus Tier 2/Tier 3 representations (ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrimitiveKind {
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
    // Tier 2 & Tier 3 representations
    Tier2Placeholder,
    HtmlSandbox,
}

impl PrimitiveKind {
    /// All Phase-1 composable primitives accepted as JSX tags inside `:::ui`.
    pub const COMPOSABLE_ALL: &'static [Self] = &[
        Self::Box,
        Self::Stack,
        Self::Row,
        Self::Grid,
        Self::Card,
        Self::Divider,
        Self::Tabs,
        Self::Collapsible,
        Self::Text,
        Self::Metric,
        Self::Badge,
        Self::Table,
        Self::Diff,
        Self::Code,
        Self::Tree,
        Self::Chart,
        Self::Timeline,
        Self::FileChip,
        Self::Image,
        Self::Button,
        Self::Toggle,
        Self::Checkbox,
        Self::Slider,
        Self::Select,
        Self::Input,
    ];

    /// Resolves an exact PascalCase Phase-1 composable primitive tag name.
    ///
    /// Returns `None` for raw HTML tags, unknown tags, and Tier 2/3 internal
    /// representations (`HtmlSandbox` must be opened via `:::ui html`).
    #[must_use]
    pub fn from_tag_name(tag: &str) -> Option<Self> {
        match tag {
            "Box" => Some(Self::Box),
            "Stack" => Some(Self::Stack),
            "Row" => Some(Self::Row),
            "Grid" => Some(Self::Grid),
            "Card" => Some(Self::Card),
            "Divider" => Some(Self::Divider),
            "Tabs" => Some(Self::Tabs),
            "Collapsible" => Some(Self::Collapsible),
            "Text" => Some(Self::Text),
            "Metric" => Some(Self::Metric),
            "Badge" => Some(Self::Badge),
            "Table" => Some(Self::Table),
            "Diff" => Some(Self::Diff),
            "Code" => Some(Self::Code),
            "Tree" => Some(Self::Tree),
            "Chart" => Some(Self::Chart),
            "Timeline" => Some(Self::Timeline),
            "FileChip" => Some(Self::FileChip),
            "Image" => Some(Self::Image),
            "Button" => Some(Self::Button),
            "Toggle" => Some(Self::Toggle),
            "Checkbox" => Some(Self::Checkbox),
            "Slider" => Some(Self::Slider),
            "Select" => Some(Self::Select),
            "Input" => Some(Self::Input),
            _ => None,
        }
    }

    /// Returns the canonical PascalCase tag name for this primitive.
    #[must_use]
    pub const fn as_tag_name(&self) -> &'static str {
        match self {
            Self::Box => "Box",
            Self::Stack => "Stack",
            Self::Row => "Row",
            Self::Grid => "Grid",
            Self::Card => "Card",
            Self::Divider => "Divider",
            Self::Tabs => "Tabs",
            Self::Collapsible => "Collapsible",
            Self::Text => "Text",
            Self::Metric => "Metric",
            Self::Badge => "Badge",
            Self::Table => "Table",
            Self::Diff => "Diff",
            Self::Code => "Code",
            Self::Tree => "Tree",
            Self::Chart => "Chart",
            Self::Timeline => "Timeline",
            Self::FileChip => "FileChip",
            Self::Image => "Image",
            Self::Button => "Button",
            Self::Toggle => "Toggle",
            Self::Checkbox => "Checkbox",
            Self::Slider => "Slider",
            Self::Select => "Select",
            Self::Input => "Input",
            Self::Tier2Placeholder => "Tier2Placeholder",
            Self::HtmlSandbox => "HtmlSandbox",
        }
    }

    /// Returns `true` if this primitive is an interactive user-input control.
    #[must_use]
    pub const fn is_interactive_control(&self) -> bool {
        matches!(
            self,
            Self::Button
                | Self::Toggle
                | Self::Checkbox
                | Self::Slider
                | Self::Select
                | Self::Input
        )
    }

    /// Returns strong semantic default props for this primitive (zero inline CSS).
    #[must_use]
    pub fn default_props(&self) -> BTreeMap<String, IuiPropValue> {
        let mut props = BTreeMap::new();
        let num = |v: f64| {
            IuiPropValue::LiteralNumber(
                FiniteF64::new(v).expect("compile-time constant default prop must be finite"),
            )
        };
        let s = |v: &str| IuiPropValue::LiteralString(v.to_string());
        let b = IuiPropValue::LiteralBool;

        match self {
            Self::Box => {
                props.insert("padding".to_string(), s("none"));
            }
            Self::Stack => {
                props.insert("direction".to_string(), s("vertical"));
                props.insert("gap".to_string(), s("md"));
            }
            Self::Row => {
                props.insert("align".to_string(), s("center"));
                props.insert("gap".to_string(), s("md"));
                props.insert("wrap".to_string(), b(false));
            }
            Self::Grid => {
                props.insert("columns".to_string(), num(2.0));
                props.insert("gap".to_string(), s("md"));
            }
            Self::Card => {
                props.insert("padding".to_string(), s("md"));
                props.insert("variant".to_string(), s("default"));
            }
            Self::Divider => {
                props.insert("orientation".to_string(), s("horizontal"));
            }
            Self::Tabs => {
                props.insert("variant".to_string(), s("underline"));
            }
            Self::Collapsible => {
                props.insert("defaultOpen".to_string(), b(false));
            }
            Self::Text => {
                props.insert("variant".to_string(), s("body"));
            }
            Self::Metric => {
                props.insert("trend".to_string(), s("neutral"));
            }
            Self::Badge => {
                props.insert("variant".to_string(), s("neutral"));
            }
            Self::Table => {
                props.insert("compact".to_string(), b(false));
            }
            Self::Diff => {
                props.insert("mode".to_string(), s("unified"));
            }
            Self::Code => {
                props.insert("language".to_string(), s("text"));
                props.insert("showLineNumbers".to_string(), b(false));
            }
            Self::Tree => {
                props.insert("defaultExpanded".to_string(), b(false));
            }
            Self::Chart => {
                props.insert("type".to_string(), s("line"));
            }
            Self::Timeline => {
                props.insert("orientation".to_string(), s("vertical"));
            }
            Self::FileChip => {
                props.insert("interactive".to_string(), b(true));
            }
            Self::Image => {
                props.insert("fit".to_string(), s("contain"));
            }
            Self::Button => {
                props.insert("disabled".to_string(), b(false));
                props.insert("variant".to_string(), s("secondary"));
            }
            Self::Toggle => {
                props.insert("checked".to_string(), b(false));
                props.insert("disabled".to_string(), b(false));
            }
            Self::Checkbox => {
                props.insert("checked".to_string(), b(false));
                props.insert("disabled".to_string(), b(false));
            }
            Self::Slider => {
                props.insert("disabled".to_string(), b(false));
                props.insert("max".to_string(), num(100.0));
                props.insert("min".to_string(), num(0.0));
                props.insert("step".to_string(), num(1.0));
            }
            Self::Select => {
                props.insert("disabled".to_string(), b(false));
            }
            Self::Input => {
                props.insert("disabled".to_string(), b(false));
                props.insert("type".to_string(), s("text"));
            }
            Self::Tier2Placeholder => {
                props.insert("actionLabel".to_string(), s("[o] Open in Web/Desktop"));
            }
            Self::HtmlSandbox => {
                props.insert("interactiveEnabled".to_string(), b(false));
                props.insert(
                    "interactiveOptInLabel".to_string(),
                    s(DEFAULT_HTML_SANDBOX_OPT_IN_LABEL),
                );
                props.insert("sandbox".to_string(), s(DEFAULT_HTML_SANDBOX_ATTR));
            }
        }
        props
    }
}

/// Typed property value parsed on an `IuiNode::Element`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IuiPropValue {
    LiteralNull,
    LiteralBool(bool),
    LiteralNumber(FiniteF64),
    LiteralString(String),
    Expr(String),
    ActionExpr(String),
}

/// `useState(...)` reactive state slot declaration parsed from `---js ... ---`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDecl {
    pub slot: StateSlotKey,
    pub setter_name: Option<String>,
    pub initial_expr: String,
}

/// Pure derived expression binding (`const foo = expr;`) parsed from `---js ... ---`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedDecl {
    pub block_id: String,
    pub name: String,
    pub expr: String,
}

/// Bounded action handler declaration parsed from `---js ... ---`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandlerDecl {
    pub block_id: String,
    pub name: String,
    pub param: Option<String>,
    pub body: String,
}

/// A single node inside an `IuiUiBlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IuiNode {
    Element {
        id: IuiNodeId,
        kind: PrimitiveKind,
        key: Option<String>,
        props: BTreeMap<String, IuiPropValue>,
        children: Vec<IuiNode>,
        auto_closed: bool,
    },
    Text {
        id: IuiNodeId,
        text: String,
    },
    ExprText {
        id: IuiNodeId,
        expr: String,
    },
    EscapedMarkdown {
        id: IuiNodeId,
        markdown: String,
        reason: String,
    },
}

impl IuiNode {
    /// Returns the stable deterministic `IuiNodeId` of this node.
    #[must_use]
    pub const fn id(&self) -> IuiNodeId {
        match self {
            Self::Element { id, .. }
            | Self::Text { id, .. }
            | Self::ExprText { id, .. }
            | Self::EscapedMarkdown { id, .. } => *id,
        }
    }

    /// Merges `kind.default_props()` with this element's authored props (authored wins).
    /// Returns `None` for non-element nodes.
    #[must_use]
    pub fn effective_props(&self) -> Option<BTreeMap<String, IuiPropValue>> {
        match self {
            Self::Element { kind, props, .. } => {
                let mut merged = kind.default_props();
                for (k, v) in props {
                    merged.insert(k.clone(), v.clone());
                }
                Some(merged)
            }
            _ => None,
        }
    }
}

/// Tier 3 static-default HTML sandbox escape hatch (`:::ui html ... :::`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlSandboxBlock {
    pub id: String,
    pub title: Option<String>,
    pub html: String,
    pub sandbox_attr: String,
    pub interactive_opt_in_label: String,
    pub interactive_enabled: bool,
}

impl HtmlSandboxBlock {
    /// Constructs a new Tier 3 `HtmlSandboxBlock` enforcing static-default `sandbox=""`
    /// and disabled interactive execution until explicit user opt-in.
    #[must_use]
    pub fn new_static_default(id: String, title: Option<String>, html: String) -> Self {
        Self {
            id,
            title,
            html,
            sandbox_attr: DEFAULT_HTML_SANDBOX_ATTR.to_string(),
            interactive_opt_in_label: DEFAULT_HTML_SANDBOX_OPT_IN_LABEL.to_string(),
            interactive_enabled: false,
        }
    }
}

/// A parsed `:::ui ... :::` block with optional `---js ... ---` logic declarations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiUiBlock {
    pub id: String,
    pub title: Option<String>,
    pub states: Vec<StateDecl>,
    pub derived: Vec<DerivedDecl>,
    pub handlers: Vec<HandlerDecl>,
    pub nodes: Vec<IuiNode>,
    pub closed: bool,
    pub degraded: bool,
}

/// Top-level block emitted in an `IuiTree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IuiBlock {
    Markdown(String),
    Ui(IuiUiBlock),
    HtmlSandbox(HtmlSandboxBlock),
    DegradedMarkdown { markdown: String, reason: String },
}

/// Severity level for parser diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

/// Structured parser diagnostic with 1-based line and column coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiDiagnostic {
    pub code: String,
    pub message: String,
    pub severity: DiagnosticSeverity,
    pub line: usize,
    pub col: usize,
}

/// Complete or mid-stream snapshot tree produced by `StreamingIuiParser`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IuiTree {
    pub blocks: Vec<IuiBlock>,
    pub diagnostics: Vec<IuiDiagnostic>,
    pub sealed: bool,
    pub total_nodes: usize,
    pub source_bytes: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_node_id_is_deterministic_and_serde_hex_roundtrips() {
        let id = IuiNodeId::from_fnv1a(&[b"hello"]);
        // Textbook 64-bit FNV-1a("hello") = 0xa430d84680aabd0b
        assert_eq!(id.0, 0xa430_d846_80aa_bd0b);
        assert_eq!(id.to_hex(), "iui_a430d84680aabd0b");
        assert_eq!(format!("{id}"), "iui_a430d84680aabd0b");

        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, "\"iui_a430d84680aabd0b\"");
        let parsed: IuiNodeId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, id);

        // Part separation avoids concatenation collisions.
        assert_ne!(
            IuiNodeId::from_fnv1a(&[b"ab", b"c"]),
            IuiNodeId::from_fnv1a(&[b"a", b"bc"])
        );

        // Invalid hex fails closed.
        assert!(serde_json::from_str::<IuiNodeId>("\"bad\"").is_err());
        assert!(serde_json::from_str::<IuiNodeId>("\"iui_1234\"").is_err());
        assert!(serde_json::from_str::<IuiNodeId>("\"iui_zzzzzzzzzzzzzzzz\"").is_err());
    }

    #[test]
    fn finite_f64_normalizes_neg_zero_and_rejects_non_finite() {
        assert!(FiniteF64::new(f64::NAN).is_none());
        assert!(FiniteF64::new(f64::INFINITY).is_none());
        assert!(FiniteF64::new(f64::NEG_INFINITY).is_none());

        let pos = FiniteF64::new(0.0).expect("0.0");
        let neg = FiniteF64::new(-0.0).expect("-0.0");
        assert_eq!(pos, neg);
        assert_eq!(pos.get().to_bits(), 0.0_f64.to_bits());
        assert_eq!(neg.get().to_bits(), 0.0_f64.to_bits());

        let a = FiniteF64::new(-1.5).expect("-1.5");
        let b = FiniteF64::new(2.25).expect("2.25");
        assert!(a < b);

        let json = serde_json::to_string(&b).expect("serialize");
        let back: FiniteF64 = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, b);
    }

    #[test]
    fn all_phase_1_primitives_roundtrip_and_have_defaults() {
        assert_eq!(PrimitiveKind::COMPOSABLE_ALL.len(), 25);
        for &kind in PrimitiveKind::COMPOSABLE_ALL {
            let name = kind.as_tag_name();
            assert_eq!(PrimitiveKind::from_tag_name(name), Some(kind));
            assert!(!kind.default_props().is_empty());
        }

        // Interactive controls check.
        let interactive_count = PrimitiveKind::COMPOSABLE_ALL
            .iter()
            .filter(|k| k.is_interactive_control())
            .count();
        assert_eq!(interactive_count, 6);

        // Tier 2/3 internal primitives are not directly authored as JSX tags.
        assert_eq!(PrimitiveKind::from_tag_name("HtmlSandbox"), None);
        assert_eq!(PrimitiveKind::from_tag_name("Tier2Placeholder"), None);
        assert_eq!(PrimitiveKind::from_tag_name("div"), None);
        assert_eq!(PrimitiveKind::from_tag_name("script"), None);
        assert_eq!(PrimitiveKind::HtmlSandbox.as_tag_name(), "HtmlSandbox");
        assert_eq!(
            PrimitiveKind::Tier2Placeholder.as_tag_name(),
            "Tier2Placeholder"
        );
    }
}
