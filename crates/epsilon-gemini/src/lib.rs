//! Native Gemini REST/SSE client implementing `epsilon_core::ModelClient` (ADR 0009).

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest};

/// Authentication mode for the native Gemini client (ADR 0009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeminiAuth {
    ApiKey(String),
    VertexAdc { project: String, location: String },
}

/// Native Gemini REST/SSE client stub (full implementation lands in Phase C).
#[derive(Debug, Clone)]
pub struct GeminiClient {
    pub auth: GeminiAuth,
    pub base_url: String,
}

impl GeminiClient {
    pub fn new(auth: GeminiAuth, base_url: impl Into<String>) -> Self {
        Self {
            auth,
            base_url: base_url.into(),
        }
    }
}

#[async_trait]
impl ModelClient for GeminiClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Err(CoreError::Model(
            "epsilon-gemini client streaming is not yet implemented".to_owned(),
        ))
    }
}
