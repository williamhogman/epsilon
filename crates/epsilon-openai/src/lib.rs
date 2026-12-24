//! Native direct OpenAI Responses API (`/v1/responses`) client implementing
//! `epsilon_core::ModelClient` with SSE streaming and Persistent mode background
//! polling/resume (`[D46]`, `[D48]`, `[D51]`).

pub mod auth;
pub mod client;
pub mod sse;
pub mod wire;

pub use auth::{
    DEFAULT_OPENAI_BASE_URL, ENV_OPENAI_API_KEY, ENV_OPENAI_BASE_URL, OpenAiAuth,
    validate_response_id,
};
pub use client::{
    BackgroundResponseHandle, BackgroundResponseObserver, DEFAULT_MAX_POLLS, DEFAULT_POLL_INTERVAL,
    FileBackgroundResponseStore, HttpTransportConfig, OpenAiClient, OpenAiModelInfo,
    PendingBackgroundResponse, RetryPolicy, is_retryable_status, parse_retry_after,
};
pub use sse::{MAX_SSE_EVENT_BYTES, SseFrame, SseParser};
pub use wire::{
    MAX_PROMPT_CACHE_KEY_LEN, OpenAiResponseObject, PROMPT_CACHE_KEY_PREFIX, PromptCacheRetention,
    RequestMode, ResponseStatus, ResponsesRequest, ResponsesStreamConverter,
    SYNTHETIC_CALL_ID_PREFIX, WireAnnotation, WireApiError, WireApiErrorEnvelope,
    WireIncompleteDetails, WireInputContentPart, WireInputItem, WireMessageContentPart,
    WireOutputItem, WireReasoningConfig, WireReasoningEffort, WireReasoningSummaryPart,
    WireResponseError, WireResponseUsage, WireTool, WireUsageInputDetails, WireUsageOutputDetails,
    collect_request_call_ids, derive_prompt_cache_key, response_object_to_events,
    response_object_to_stream_items,
};
