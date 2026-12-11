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

/// Configurable Gemini thinking level per session or swarm worker (ADR 0009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ThinkingLevel {
    Off,
    Minimal,
    Low,
    #[default]
    Medium,
    High,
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
}

impl ModelConfig {
    /// Construct a default configuration for the given Gemini model identifier.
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
        }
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
