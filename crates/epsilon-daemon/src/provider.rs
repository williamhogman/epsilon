//! Multi-provider `ModelClient` routing across native Gemini (`epsilon-gemini`) and native
//! OpenAI Responses API (`epsilon-openai`) clients (`[D46]`, `[D48]`, `[D51]`, ADR 0013).
//!
//! Routing rules:
//! - OpenAI model identifiers (`gpt-*`, `o1`, `o1-*`, `o3`, `o3-*`, `o4`, `o4-*`, `chatgpt-*`,
//!   or explicit `openai/*` prefix) route to `OpenAiClient`, stripping an optional leading
//!   `openai/` prefix (ASCII case-insensitive) before sending to OpenAI `/v1/responses`.
//! - All other model identifiers (including the global default `gemini-4-neon`, `gemini-*`,
//!   `models/gemini-*`, and Vertex AI `publishers/google/models/...`) route to `GeminiClient`.
//! - Missing credentials for the selected provider fail closed with a clear, actionable
//!   `CoreError::Model` naming the required environment variables (`PR-08`).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest};
use epsilon_gemini::{GeminiAuth, GeminiClient, RetryPolicy as GeminiRetryPolicy};
use epsilon_openai::{
    ENV_OPENAI_API_KEY, OpenAiAuth, OpenAiClient, RetryPolicy as OpenAiRetryPolicy,
};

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

/// Normalize an OpenAI model identifier before sending to `OpenAiClient`.
///
/// Trims surrounding whitespace and strips an optional leading `openai/` prefix
/// (ASCII case-insensitive), preserving the remaining model ID's original casing.
/// Fails closed if the normalized model identifier is empty (`PR-08`).
pub fn normalize_openai_model_id(model: &str) -> CoreResult<String> {
    let trimmed = model.trim();
    let stripped = if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"openai/"))
    {
        trimmed[7..].trim()
    } else {
        trimmed
    };
    if stripped.is_empty() {
        return Err(CoreError::Model(
            "configuration error: OpenAI model identifier must not be empty".to_owned(),
        ));
    }
    Ok(stripped.to_owned())
}

/// Result of initializing native Gemini and OpenAI clients from the daemon environment (`ADR 0013`).
pub struct MultiProviderEnvInit {
    pub router: MultiProviderModelClient,
    pub gemini_client: Option<Arc<GeminiClient>>,
    pub openai_client: Option<Arc<OpenAiClient>>,
    pub gemini_error: Option<String>,
    pub openai_error: Option<String>,
}

impl MultiProviderEnvInit {
    /// Returns `true` when at least one provider client was configured successfully.
    pub fn any_configured(&self) -> bool {
        self.router.any_provider_configured()
    }

    /// Combined auth error when neither provider is configured; `None` if at least one is ready.
    pub fn combined_auth_error(&self) -> Option<String> {
        if self.any_configured() {
            return None;
        }
        let gemini_detail = self
            .gemini_error
            .as_deref()
            .unwrap_or("set GEMINI_API_KEY or GOOGLE_API_KEY, or configure gcloud ADC");
        let openai_detail = self.openai_error.as_deref().unwrap_or("set OPENAI_API_KEY");
        Some(format!(
            "no model providers configured (Gemini: {gemini_detail}; OpenAI: {openai_detail})"
        ))
    }
}

/// Fail-closed multi-provider `ModelClient` dispatching requests to native `GeminiClient`
/// or `OpenAiClient` by model identifier (`[D46]`, `[D48]`, `[D51]`, ADR 0013).
#[derive(Clone)]
pub struct MultiProviderModelClient {
    gemini: Option<Arc<dyn ModelClient>>,
    openai: Option<Arc<dyn ModelClient>>,
    gemini_error: Option<String>,
    openai_error: Option<String>,
}

impl fmt::Debug for MultiProviderModelClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiProviderModelClient")
            .field("gemini_configured", &self.gemini.is_some())
            .field("openai_configured", &self.openai.is_some())
            .finish()
    }
}

impl MultiProviderModelClient {
    /// Construct a multi-provider router from optional Gemini and OpenAI `ModelClient` backends.
    pub fn new(gemini: Option<Arc<dyn ModelClient>>, openai: Option<Arc<dyn ModelClient>>) -> Self {
        Self::with_errors(gemini, None, openai, None)
    }

    /// Construct a multi-provider router with optional diagnostic auth errors for unconfigured providers.
    pub fn with_errors(
        gemini: Option<Arc<dyn ModelClient>>,
        gemini_error: Option<String>,
        openai: Option<Arc<dyn ModelClient>>,
        openai_error: Option<String>,
    ) -> Self {
        Self {
            gemini,
            openai,
            gemini_error,
            openai_error,
        }
    }

    /// Initialize both native `GeminiClient` (API key or Vertex gcloud ADC) and `OpenAiClient`
    /// (`OPENAI_API_KEY` + optional `OPENAI_BASE_URL`) from the daemon host environment.
    pub fn from_env() -> MultiProviderEnvInit {
        Self::from_env_inner(None)
    }

    /// Initialize both native provider clients from the daemon host environment, wiring durable
    /// `0600`+`fsync` persistence for OpenAI `background: true` `response_id`s under `home_dir`.
    pub fn from_env_with_home_dir(home_dir: &Path) -> MultiProviderEnvInit {
        Self::from_env_inner(Some(home_dir.join("openai_background_responses.json")))
    }

    /// Initialize daemon-managed Gemini and OpenAI clients from resolved auth values with
    /// provider-level `RetryPolicy::no_retries()` so retries happen strictly at ONE layer
    /// (eliminating the 4x4 = 16x retry storm, Proposed ADR 0025 / ADR 0026).
    pub fn from_auth_for_daemon(
        gemini_auth: CoreResult<GeminiAuth>,
        openai_auth: CoreResult<OpenAiAuth>,
        pending_responses_path: Option<PathBuf>,
    ) -> MultiProviderEnvInit {
        let (gemini_client, gemini_error) = match gemini_auth.and_then(GeminiClient::new) {
            Ok(client) => (
                Some(Arc::new(
                    client.with_retry_policy(GeminiRetryPolicy::no_retries()),
                )),
                None,
            ),
            Err(err) => (None, Some(err.to_string())),
        };

        let (openai_client, openai_error) = match openai_auth.and_then(OpenAiClient::new) {
            Ok(client) => {
                let client = client.with_retry_policy(OpenAiRetryPolicy::no_retries());
                let client = match pending_responses_path {
                    Some(path) => client.with_pending_responses_path(path),
                    None => client,
                };
                (Some(Arc::new(client)), None)
            }
            Err(err) => (None, Some(err.to_string())),
        };

        let gemini_dyn = gemini_client
            .as_ref()
            .map(|c| Arc::clone(c) as Arc<dyn ModelClient>);
        let openai_dyn = openai_client
            .as_ref()
            .map(|c| Arc::clone(c) as Arc<dyn ModelClient>);

        let router = Self::with_errors(
            gemini_dyn,
            gemini_error.clone(),
            openai_dyn,
            openai_error.clone(),
        );

        MultiProviderEnvInit {
            router,
            gemini_client,
            openai_client,
            gemini_error,
            openai_error,
        }
    }

    fn from_env_inner(pending_responses_path: Option<PathBuf>) -> MultiProviderEnvInit {
        Self::from_auth_for_daemon(
            GeminiAuth::from_env(),
            OpenAiAuth::from_env(),
            pending_responses_path,
        )
    }

    /// Returns `true` if the given provider backend is configured.
    pub fn is_provider_configured(&self, provider: ModelProvider) -> bool {
        match provider {
            ModelProvider::Gemini => self.gemini.is_some(),
            ModelProvider::OpenAi => self.openai.is_some(),
        }
    }

    /// Returns `true` if at least one provider backend is configured.
    pub fn any_provider_configured(&self) -> bool {
        self.gemini.is_some() || self.openai.is_some()
    }

    /// Diagnostic initialization error recorded for Gemini, if any.
    pub fn gemini_error(&self) -> Option<&str> {
        self.gemini_error.as_deref()
    }

    /// Diagnostic initialization error recorded for OpenAI, if any.
    pub fn openai_error(&self) -> Option<&str> {
        self.openai_error.as_deref()
    }
}

#[async_trait]
impl ModelClient for MultiProviderModelClient {
    async fn stream_turn(&self, mut req: ModelRequest) -> CoreResult<ModelEventStream> {
        let trimmed = req.model.model.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Model(
                "configuration error: model identifier must not be empty".to_owned(),
            ));
        }

        match provider_for_model(trimmed) {
            ModelProvider::OpenAi => {
                let normalized = normalize_openai_model_id(trimmed)?;
                let Some(client) = self.openai.as_ref() else {
                    let detail = self
                        .openai_error
                        .as_deref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default();
                    return Err(CoreError::Model(format!(
                        "OpenAI model client is not configured for model '{normalized}': set {ENV_OPENAI_API_KEY}{detail}"
                    )));
                };
                req.model.model = normalized;
                client.stream_turn(req).await
            }
            ModelProvider::Gemini => {
                let Some(client) = self.gemini.as_ref() else {
                    let detail = self
                        .gemini_error
                        .as_deref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default();
                    return Err(CoreError::Model(format!(
                        "Gemini model client is not configured for model '{trimmed}': set GEMINI_API_KEY or GOOGLE_API_KEY, or configure gcloud ADC{detail}"
                    )));
                };
                client.stream_turn(req).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use epsilon_core::ModelStreamEvent;
    use epsilon_proto::{ModelConfig, TokenUsage};
    use futures::{StreamExt, stream};

    use super::*;

    struct RecordingModelClient {
        label: &'static str,
        seen_models: Mutex<Vec<String>>,
    }

    impl RecordingModelClient {
        fn new(label: &'static str) -> Arc<Self> {
            Arc::new(Self {
                label,
                seen_models: Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<String> {
            self.seen_models.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ModelClient for RecordingModelClient {
        async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
            self.seen_models.lock().unwrap().push(req.model.model);
            let label = self.label.to_owned();
            let events = vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: label,
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: Some(TokenUsage::default()),
                    finish_reason: Some("stop".to_owned()),
                }),
            ];
            Ok(Box::pin(stream::iter(events)))
        }
    }

    fn sample_request(model: &str) -> ModelRequest {
        ModelRequest {
            model: ModelConfig::new(model),
            system_instruction: None,
            contents: Vec::new(),
            tools: Vec::new(),
        }
    }

    #[test]
    fn provider_for_model_routes_openai_and_gemini_ids_deterministically() {
        for openai_id in [
            "gpt-6.3-astra",
            "gpt-5",
            "gpt-4o-mini",
            "GPT-6.3-Astra",
            "  gpt-6.3-astra  ",
            "o1",
            "o1-mini",
            "o1-pro",
            "o3",
            "o3-mini",
            "o4",
            "o4-mini",
            "chatgpt-4o-latest",
            "openai/gpt-6.3-astra",
            "OpenAI/custom-model",
            "openai/o3-pro",
        ] {
            assert_eq!(
                provider_for_model(openai_id),
                ModelProvider::OpenAi,
                "expected '{openai_id}' to route to OpenAI"
            );
        }

        for gemini_id in [
            "gemini-4-neon",
            "gemini-2.5-pro",
            "gemini-2.5-flash",
            "models/gemini-4-neon",
            "publishers/google/models/gemini-4-neon",
            "projects/12345/locations/us-central1/publishers/google/models/gemini-4-neon",
            "o10-custom",
            "o300",
        ] {
            assert_eq!(
                provider_for_model(gemini_id),
                ModelProvider::Gemini,
                "expected '{gemini_id}' to route to Gemini"
            );
        }
    }

    #[test]
    fn normalize_openai_model_id_strips_prefix_and_rejects_empty() {
        assert_eq!(
            normalize_openai_model_id("gpt-6.3-astra").unwrap(),
            "gpt-6.3-astra"
        );
        assert_eq!(
            normalize_openai_model_id("openai/gpt-6.3-astra").unwrap(),
            "gpt-6.3-astra"
        );
        assert_eq!(
            normalize_openai_model_id("  OpenAI/GPT-6.3-Astra  ").unwrap(),
            "GPT-6.3-Astra"
        );
        assert!(normalize_openai_model_id("").is_err());
        assert!(normalize_openai_model_id("   ").is_err());
        assert!(normalize_openai_model_id("openai/").is_err());
        assert!(normalize_openai_model_id("openai/   ").is_err());
    }

    #[test]
    fn normalize_openai_model_id_handles_multibyte_utf8_across_byte_7_without_panicking() {
        for (input, expected) in [
            ("gpt-4oé", "gpt-4oé"),
            ("gpt-🎉", "gpt-🎉"),
            ("o3-a🔥", "o3-a🔥"),
            ("éééé", "éééé"),
            ("OPENAI/gpt-6.3-astra", "gpt-6.3-astra"),
            ("OPENAI/gpt-4oé", "gpt-4oé"),
            ("  openai/  gpt-🎉  ", "gpt-🎉"),
        ] {
            assert_eq!(
                normalize_openai_model_id(input).unwrap(),
                expected,
                "unexpected normalization for {input:?}"
            );
        }
    }

    #[tokio::test]
    async fn multi_provider_dispatches_and_strips_openai_prefix() {
        let gemini = RecordingModelClient::new("gemini-backend");
        let openai = RecordingModelClient::new("openai-backend");
        let router = MultiProviderModelClient::new(
            Some(Arc::clone(&gemini) as Arc<dyn ModelClient>),
            Some(Arc::clone(&openai) as Arc<dyn ModelClient>),
        );
        assert!(router.is_provider_configured(ModelProvider::Gemini));
        assert!(router.is_provider_configured(ModelProvider::OpenAi));
        assert!(router.any_provider_configured());

        let mut g_stream = router
            .stream_turn(sample_request("gemini-4-neon"))
            .await
            .expect("gemini turn");
        assert_eq!(
            g_stream.next().await.unwrap().unwrap(),
            ModelStreamEvent::TextDelta {
                text: "gemini-backend".to_owned(),
                thought_signature: None
            }
        );

        let mut o_stream = router
            .stream_turn(sample_request("openai/gpt-6.3-astra"))
            .await
            .expect("openai turn");
        assert_eq!(
            o_stream.next().await.unwrap().unwrap(),
            ModelStreamEvent::TextDelta {
                text: "openai-backend".to_owned(),
                thought_signature: None
            }
        );

        assert_eq!(gemini.seen(), vec!["gemini-4-neon".to_owned()]);
        assert_eq!(openai.seen(), vec!["gpt-6.3-astra".to_owned()]);
    }

    #[tokio::test]
    async fn multi_provider_fails_closed_with_actionable_env_var_errors() {
        let router = MultiProviderModelClient::new(None, None);
        assert!(!router.is_provider_configured(ModelProvider::Gemini));
        assert!(!router.is_provider_configured(ModelProvider::OpenAi));
        assert!(!router.any_provider_configured());

        let openai_err = router
            .stream_turn(sample_request("gpt-6.3-astra"))
            .await
            .err()
            .expect("missing openai must fail closed")
            .to_string();
        assert!(openai_err.contains("not configured"));
        assert!(openai_err.contains("OPENAI_API_KEY"));

        let gemini_err = router
            .stream_turn(sample_request("gemini-4-neon"))
            .await
            .err()
            .expect("missing gemini must fail closed")
            .to_string();
        assert!(gemini_err.contains("not configured"));
        assert!(gemini_err.contains("GEMINI_API_KEY"));
        assert!(gemini_err.contains("GOOGLE_API_KEY"));
        assert!(gemini_err.contains("gcloud ADC"));

        let empty_err = router
            .stream_turn(sample_request("   "))
            .await
            .err()
            .expect("empty model must fail closed")
            .to_string();
        assert!(empty_err.contains("must not be empty"));
    }

    #[tokio::test]
    async fn daemon_provider_clients_disable_provider_retries_killing_16x_storm() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let hits_bg = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = r#"{"error":{"message":"transient overload","code":503}}"#;
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let base_url = format!("http://{addr}");
        let init = MultiProviderModelClient::from_auth_for_daemon(
            Ok(GeminiAuth::api_key_with_base_url(
                "test-gemini-key",
                &base_url,
            )),
            OpenAiAuth::with_base_url("test-openai-key", &base_url),
            None,
        );

        let g_client = init.gemini_client.as_ref().expect("gemini configured");
        let o_client = init.openai_client.as_ref().expect("openai configured");
        assert_eq!(g_client.retry_policy().max_retries, 0);
        assert_eq!(o_client.retry_policy().max_retries, 0);

        // One stream_turn per provider on HTTP 503 must hit the backend strictly ONCE each
        // (0 provider-layer retries -> single-layer retry ownership in core/daemon).
        assert!(
            init.router
                .stream_turn(sample_request("gemini-4-neon"))
                .await
                .is_err()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        assert!(
            init.router
                .stream_turn(sample_request("gpt-6.3-astra"))
                .await
                .is_err()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        server.await.expect("server join");
    }
}
