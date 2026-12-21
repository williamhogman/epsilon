//! Native direct Gemini REST/SSE client implementing `epsilon_core::ModelClient` (ADR 0009, PR-07).

pub mod auth;
pub mod cache;
pub mod client;
pub mod files;
pub mod models;
pub mod sse;
pub mod wire;

pub use auth::{
    API_KEY_HEADER, AdcAuthorizedUserCredentials, AdcAuthorizedUserTokenProvider,
    DEFAULT_AI_STUDIO_BASE_URL, DEFAULT_OAUTH2_TOKEN_URL, DEFAULT_VERTEX_LOCATION,
    ENV_CLOUDSDK_CONFIG, ENV_GEMINI_API_BASE_URL, ENV_GEMINI_API_KEY, ENV_GOOGLE_API_KEY,
    ENV_GOOGLE_APPLICATION_CREDENTIALS, ENV_GOOGLE_CLOUD_LOCATION, ENV_GOOGLE_CLOUD_PROJECT,
    ENV_GOOGLE_OAUTH_ACCESS_TOKEN, GcloudAdcTokenProvider, GeminiAuth, QUOTA_PROJECT_HEADER,
    StaticTokenProvider, TokenProvider,
};
pub use cache::{
    CachedContent, CachedContentUsageMetadata, CreateCachedContentRequest,
    ListCachedContentsResponse, UpdateCachedContentRequest,
};
pub use client::{
    GeminiClient, HttpTransportConfig, RetryPolicy, is_retryable_status, parse_retry_after,
};
pub use files::{
    GeminiFile, GeminiFileState, ListFilesResponse, UploadFileMetadata, UploadFileRequest,
};
pub use models::{GeminiModelInfo, ListModelsResponse, MAX_MODEL_LIST_PAGES};
pub use sse::{MAX_SSE_EVENT_BYTES, SseFrame, SseParser};
pub use wire::{
    EmptyObject, GenerateContentRequest, GenerateContentResponse, GenerationConfig,
    SYNTHETIC_CALL_ID_PREFIX, StreamChunkConverter, ThinkingConfig, WireApiError,
    WireApiErrorEnvelope, WireBlob, WireCandidate, WireCodeExecutionResult, WireContent,
    WireExecutableCode, WireFileData, WireFunctionCall, WireFunctionDeclaration,
    WireFunctionResponse, WireFunctionResponsePart, WireGroundingChunk, WireGroundingMetadata,
    WireGroundingWebChunk, WirePart, WirePromptFeedback, WireSearchEntryPoint, WireThinkingLevel,
    WireTool, WireUsageMetadata, collect_request_call_ids, parse_sse_json_chunk,
};
