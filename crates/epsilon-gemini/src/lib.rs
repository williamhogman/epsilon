//! Native direct Gemini REST/SSE client implementing `epsilon_core::ModelClient` (ADR 0009, PR-07).

pub mod auth;
pub mod client;
pub mod sse;
pub mod wire;

pub use auth::{
    API_KEY_HEADER, DEFAULT_AI_STUDIO_BASE_URL, ENV_GEMINI_API_BASE_URL, ENV_GEMINI_API_KEY,
    ENV_GOOGLE_API_KEY, ENV_GOOGLE_CLOUD_LOCATION, ENV_GOOGLE_CLOUD_PROJECT,
    ENV_GOOGLE_OAUTH_ACCESS_TOKEN, GcloudAdcTokenProvider, GeminiAuth, StaticTokenProvider,
    TokenProvider,
};
pub use client::{GeminiClient, RetryPolicy, is_retryable_status, parse_retry_after};
pub use sse::{SseFrame, SseParser};
pub use wire::{
    EmptyObject, GenerateContentRequest, GenerateContentResponse, GenerationConfig,
    SYNTHETIC_CALL_ID_PREFIX, StreamChunkConverter, ThinkingConfig, WireApiError,
    WireApiErrorEnvelope, WireBlob, WireCandidate, WireContent, WireFileData, WireFunctionCall,
    WireFunctionDeclaration, WireFunctionResponse, WirePart, WirePromptFeedback, WireThinkingLevel,
    WireTool, WireUsageMetadata, collect_request_call_ids, parse_sse_json_chunk,
};
