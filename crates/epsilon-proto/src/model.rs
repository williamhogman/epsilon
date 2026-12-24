use serde::{Deserialize, Serialize};

/// Submission mode for a user prompt sent to a session (ADR 0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum PromptMode {
    /// Normal prompt submission.
    #[default]
    Normal,
    /// Urgent mid-turn steering: waits for current tool, skips remaining batch tools, injects immediately.
    Steer,
    /// Queued until the current turn finishes and returns to Idle.
    FollowUp,
}

/// Configurable model thinking/reasoning level per session or swarm worker (ADR 0009, `[D37]`, `[D48]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ThinkingLevel {
    Off,
    Minimal,
    Low,
    Medium,
    #[default]
    High,
    #[serde(rename = "xhigh")]
    XHigh,
    Max,
}

/// Native model provider selected for a `ModelRequest` (`ADR 0013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelProvider {
    Gemini,
    OpenAi,
}

impl ModelProvider {
    /// Canonical lowercase label for diagnostics and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::OpenAi => "openai",
        }
    }
}

/// Route a model identifier to its native provider (`[D46]`, `[D51]`, ADR 0013).
///
/// OpenAI models:
/// - Explicit `openai/*` prefix (ASCII case-insensitive)
/// - `gpt-*` (e.g., `gpt-6.3-astra`, `gpt-5`, `gpt-4o`)
/// - `o1`, `o1-*`, `o3`, `o3-*`, `o4`, `o4-*`
/// - `chatgpt-*`
///
/// All other models (e.g. `gemini-4-neon`, `gemini-*`, `models/gemini-*`,
/// `publishers/google/models/...`) route to Gemini.
pub fn provider_for_model(model: &str) -> ModelProvider {
    let lower = model.trim().to_ascii_lowercase();
    if lower.starts_with("openai/")
        || lower.starts_with("gpt-")
        || lower == "o1"
        || lower.starts_with("o1-")
        || lower == "o3"
        || lower.starts_with("o3-")
        || lower == "o4"
        || lower.starts_with("o4-")
        || lower.starts_with("chatgpt-")
    {
        ModelProvider::OpenAi
    } else {
        ModelProvider::Gemini
    }
}

/// Native Gemini model configuration (ADR 0009).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelConfig {
    pub model: String,
    #[serde(default)]
    pub thinking_level: ThinkingLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_budget: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_content: Option<String>,
    #[serde(default)]
    pub google_search: bool,
    #[serde(default)]
    pub url_context: bool,
    #[serde(default)]
    pub code_execution: bool,
    /// Enable OpenAI Persistent / background Responses API mode (`[D48]`).
    #[serde(default)]
    pub persistent_mode: bool,
    /// Opt out of Gemini 4 implicit prefix cache writes (`cacheControl: {"mode": "off"}`)
    /// for one-shot sessions such as reflectors to avoid the 1.25x cache-write surcharge.
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_implicit_cache: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl ModelConfig {
    /// Construct a default configuration for the given model identifier.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            thinking_level: ThinkingLevel::default(),
            thinking_budget: None,
            temperature: None,
            max_output_tokens: None,
            cached_content: None,
            google_search: false,
            url_context: false,
            code_execution: false,
            persistent_mode: false,
            disable_implicit_cache: false,
        }
    }

    /// Resolve the native provider for this model configuration (`ADR 0013`).
    pub fn provider(&self) -> ModelProvider {
        provider_for_model(&self.model)
    }
}

/// Exact per-turn token accounting reported by Gemini (ADR 0009).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub thought_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

impl TokenUsage {
    /// Accumulate token usage with saturating addition.
    pub fn saturating_add(self, other: Self) -> Self {
        Self {
            prompt_tokens: self.prompt_tokens.saturating_add(other.prompt_tokens),
            cached_tokens: self.cached_tokens.saturating_add(other.cached_tokens),
            thought_tokens: self.thought_tokens.saturating_add(other.thought_tokens),
            output_tokens: self.output_tokens.saturating_add(other.output_tokens),
            total_tokens: self.total_tokens.saturating_add(other.total_tokens),
        }
    }
}

/// Explicit 9-phase model stream lifecycle tracked by the adaptive stream watchdog
/// (Proposed ADR 0026, `PR-02` additive).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StreamWatchdogPhase {
    #[default]
    Idle,
    Connecting,
    AwaitingFirstByte,
    ServerToolInProgress,
    StreamingThinking,
    StreamingContent,
    StreamingToolCallArgs,
    AwaitingDone,
    PersistentPolling,
}

impl StreamWatchdogPhase {
    /// Canonical lowercase phase label for telemetry and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connecting => "connecting",
            Self::AwaitingFirstByte => "awaiting_first_byte",
            Self::ServerToolInProgress => "server_tool_in_progress",
            Self::StreamingThinking => "streaming_thinking",
            Self::StreamingContent => "streaming_content",
            Self::StreamingToolCallArgs => "streaming_tool_call_args",
            Self::AwaitingDone => "awaiting_done",
            Self::PersistentPolling => "persistent_polling",
        }
    }
}

/// Structured provider fault metadata attached to model errors for deterministic retry
/// classification, telemetry, and forensic diagnostics (Proposed ADR 0025 / ADR 0026, `PR-02`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderErrorMeta {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_phase: Option<StreamWatchdogPhase>,
    #[serde(default)]
    pub wire_bytes_received: u64,
    #[serde(default)]
    pub partial_output_emitted: bool,
    /// Set when the error originates from a corrupted/expired `cached_content` handle (`F2-H4`).
    /// Excluded from tripping shared provider circuit breakers.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_cached_content_error: bool,
    /// Set when the error originates from a per-request oversized prompt / input-token limit
    /// (400/413/429, `F2-H4`). Excluded from tripping shared provider circuit breakers.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_payload_size_limit: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thinking_level_defaults_to_high_and_serializes_xhigh() {
        assert_eq!(ThinkingLevel::default(), ThinkingLevel::High);
        assert_eq!(
            ModelConfig::new("gemini-4-neon").thinking_level,
            ThinkingLevel::High
        );

        let serialized = serde_json::to_string(&ThinkingLevel::XHigh).expect("serialize xhigh");
        assert_eq!(serialized, "\"xhigh\"");

        let parsed: ThinkingLevel = serde_json::from_str("\"xhigh\"").expect("deserialize xhigh");
        assert_eq!(parsed, ThinkingLevel::XHigh);

        for (level, expected) in [
            (ThinkingLevel::Off, "\"off\""),
            (ThinkingLevel::Minimal, "\"minimal\""),
            (ThinkingLevel::Low, "\"low\""),
            (ThinkingLevel::Medium, "\"medium\""),
            (ThinkingLevel::High, "\"high\""),
            (ThinkingLevel::XHigh, "\"xhigh\""),
            (ThinkingLevel::Max, "\"max\""),
        ] {
            let json = serde_json::to_string(&level).expect("serialize level");
            assert_eq!(json, expected);
            let roundtrip: ThinkingLevel = serde_json::from_str(&json).expect("deserialize level");
            assert_eq!(roundtrip, level);
        }
    }

    #[test]
    fn model_config_persistent_mode_defaults_false_for_backwards_compat() {
        let cfg = ModelConfig::new("gpt-6.3-astra");
        assert!(!cfg.persistent_mode);

        let legacy_json = r#"{"model":"gemini-4-neon","thinking_level":"high"}"#;
        let parsed: ModelConfig =
            serde_json::from_str(legacy_json).expect("deserialize legacy ModelConfig");
        assert!(!parsed.persistent_mode);

        let persistent_json =
            r#"{"model":"gpt-6.3-astra","thinking_level":"max","persistent_mode":true}"#;
        let parsed_persistent: ModelConfig =
            serde_json::from_str(persistent_json).expect("deserialize persistent ModelConfig");
        assert_eq!(parsed_persistent.thinking_level, ThinkingLevel::Max);
        assert!(parsed_persistent.persistent_mode);
    }

    #[test]
    fn model_config_disable_implicit_cache_is_backwards_compatible_and_omitted_when_false() {
        let cfg = ModelConfig::new("gemini-4-neon");
        assert!(!cfg.disable_implicit_cache);

        // PR-02: false default is omitted on the wire so legacy readers remain unaffected.
        let serialized = serde_json::to_string(&cfg).expect("serialize default ModelConfig");
        assert!(!serialized.contains("disable_implicit_cache"));

        let legacy_json = r#"{"model":"gemini-4-neon","thinking_level":"high"}"#;
        let parsed: ModelConfig =
            serde_json::from_str(legacy_json).expect("deserialize legacy ModelConfig");
        assert!(!parsed.disable_implicit_cache);

        let mut disabled = ModelConfig::new("gemini-4-neon");
        disabled.disable_implicit_cache = true;
        let disabled_json = serde_json::to_string(&disabled).expect("serialize disabled cache");
        assert!(disabled_json.contains("\"disable_implicit_cache\":true"));
        let roundtrip: ModelConfig =
            serde_json::from_str(&disabled_json).expect("roundtrip disabled cache");
        assert!(roundtrip.disable_implicit_cache);
    }

    #[test]
    fn stream_watchdog_phase_roundtrips_all_nine_phases() {
        assert_eq!(StreamWatchdogPhase::default(), StreamWatchdogPhase::Idle);
        let cases = [
            (StreamWatchdogPhase::Idle, "idle"),
            (StreamWatchdogPhase::Connecting, "connecting"),
            (
                StreamWatchdogPhase::AwaitingFirstByte,
                "awaiting_first_byte",
            ),
            (
                StreamWatchdogPhase::ServerToolInProgress,
                "server_tool_in_progress",
            ),
            (StreamWatchdogPhase::StreamingThinking, "streaming_thinking"),
            (StreamWatchdogPhase::StreamingContent, "streaming_content"),
            (
                StreamWatchdogPhase::StreamingToolCallArgs,
                "streaming_tool_call_args",
            ),
            (StreamWatchdogPhase::AwaitingDone, "awaiting_done"),
            (StreamWatchdogPhase::PersistentPolling, "persistent_polling"),
        ];
        assert_eq!(cases.len(), 9);
        for (phase, expected) in cases {
            assert_eq!(phase.as_str(), expected);
            let json = serde_json::to_string(&phase).expect("serialize phase");
            assert_eq!(json, format!("\"{expected}\""));
            let parsed: StreamWatchdogPhase =
                serde_json::from_str(&json).expect("deserialize phase");
            assert_eq!(parsed, phase);
        }
    }

    #[test]
    fn provider_error_meta_is_additive_and_roundtrips() {
        let minimal: ProviderErrorMeta =
            serde_json::from_str(r#"{"provider":"gemini"}"#).expect("minimal deserialize");
        assert_eq!(minimal.provider, "gemini");
        assert_eq!(minimal.http_status, None);
        assert_eq!(minimal.retry_after_ms, None);
        assert_eq!(minimal.provider_code, None);
        assert_eq!(minimal.request_id, None);
        assert_eq!(minimal.stream_phase, None);
        assert_eq!(minimal.wire_bytes_received, 0);
        assert!(!minimal.partial_output_emitted);

        let full = ProviderErrorMeta {
            provider: "openai".to_owned(),
            http_status: Some(429),
            retry_after_ms: Some(15_000),
            provider_code: Some("rate_limit_exceeded".to_owned()),
            request_id: Some("req_abc123".to_owned()),
            stream_phase: Some(StreamWatchdogPhase::StreamingToolCallArgs),
            wire_bytes_received: 52_428,
            partial_output_emitted: true,
            is_cached_content_error: false,
            is_payload_size_limit: false,
        };
        let encoded = serde_json::to_string(&full).expect("serialize ProviderErrorMeta");
        let decoded: ProviderErrorMeta =
            serde_json::from_str(&encoded).expect("deserialize ProviderErrorMeta");
        assert_eq!(decoded, full);
    }
}
