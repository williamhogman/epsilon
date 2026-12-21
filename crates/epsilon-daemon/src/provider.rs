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

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, StreamWatchdog,
    StreamWatchdogConfig, StreamWatchdogDecision, WatchdogEnforcement, estimate_prompt_tokens,
};
use epsilon_gemini::{GeminiAuth, GeminiClient, RetryPolicy as GeminiRetryPolicy};
use epsilon_openai::{
    ENV_OPENAI_API_KEY, OpenAiAuth, OpenAiClient, RetryPolicy as OpenAiRetryPolicy,
};
use epsilon_proto::{ModelConfig, StreamWatchdogPhase};
use futures::{StreamExt, stream};
use tokio::time::Instant;

use crate::state::DEFAULT_MODEL_NAME;

/// Default OpenAI model automatically selected when OpenAI is the ONLY configured provider and
/// the user did not pin an explicit `--model` or `EPSILON_MODEL` / `EPSILON_DEFAULT_MODEL`.
pub const DEFAULT_OPENAI_FALLBACK_MODEL: &str = "gpt-5";

/// Primary environment variable for setting the daemon default model.
pub const ENV_EPSILON_MODEL: &str = "EPSILON_MODEL";

/// Secondary environment variable alias for setting the daemon default model.
pub const ENV_EPSILON_DEFAULT_MODEL: &str = "EPSILON_DEFAULT_MODEL";

/// Pure environment lookup overlay merging process environment variables with `<home_dir>/daemon.env`
/// without mutating process-global state (zero `unsafe std::env::set_var`).
#[derive(Debug, Clone, Copy)]
pub struct EnvOverlay<'a> {
    file_env: &'a BTreeMap<String, String>,
    prefer_file: bool,
}

impl<'a> EnvOverlay<'a> {
    /// Construct an overlay over `file_env`.
    ///
    /// When `prefer_file` is `false` (default), explicit non-empty process environment variables
    /// win over `daemon.env` entries while `daemon.env` fills all unset keys. When `prefer_file`
    /// is `true`, non-empty `daemon.env` entries win over process environment variables.
    pub const fn new(file_env: &'a BTreeMap<String, String>, prefer_file: bool) -> Self {
        Self {
            file_env,
            prefer_file,
        }
    }

    /// Look up `key` against the live process environment and `daemon.env` overlay.
    pub fn lookup(&self, key: &str) -> Option<String> {
        self.lookup_with(key, |k| std::env::var(k).ok())
    }

    /// Deterministic lookup accepting an injectable process-env closure (ideal for hermetic tests).
    pub fn lookup_with<F>(&self, key: &str, process_lookup: F) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        if self.prefer_file {
            non_empty(self.file_env.get(key).cloned()).or_else(|| non_empty(process_lookup(key)))
        } else {
            non_empty(process_lookup(key)).or_else(|| non_empty(self.file_env.get(key).cloned()))
        }
    }

    /// Resolve optional `EPSILON_MODEL` / `EPSILON_DEFAULT_MODEL` override from the overlay.
    pub fn model_override(&self) -> Option<String> {
        self.model_override_with(|k| std::env::var(k).ok())
    }

    /// Deterministic `EPSILON_MODEL` / `EPSILON_DEFAULT_MODEL` resolution for hermetic tests.
    pub fn model_override_with<F>(&self, process_lookup: F) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.lookup_with(ENV_EPSILON_MODEL, &process_lookup)
            .or_else(|| self.lookup_with(ENV_EPSILON_DEFAULT_MODEL, &process_lookup))
            .map(|m| m.trim().to_owned())
            .filter(|m| !m.is_empty())
    }
}

/// Resolved default model and provider readiness derived from configured backends and pins.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderReadiness {
    pub default_model: ModelConfig,
    pub default_provider: ModelProvider,
    pub model_configured: bool,
    pub model_auth_error: Option<String>,
}

/// Resolve the effective `default_model` and exact readiness status for `default_model`'s provider.
///
/// Rules:
/// 1. When `default_model_explicit` is `true`, preserve `base_default_model` verbatim.
/// 2. Otherwise, if `env_model_override` (`EPSILON_MODEL` / `EPSILON_DEFAULT_MODEL`) is non-empty,
///    select `ModelConfig::new(env_model_override)`.
/// 3. Otherwise, if Gemini is NOT configured and OpenAI IS configured, select
///    `ModelConfig::new(DEFAULT_OPENAI_FALLBACK_MODEL)` so OpenAI-only setups work on Turn 1.
/// 4. Otherwise, keep `base_default_model`.
/// 5. `model_configured` is `true` strictly when `default_model`'s actual provider is configured!
pub fn resolve_provider_readiness(
    base_default_model: &ModelConfig,
    default_model_explicit: bool,
    env_model_override: Option<&str>,
    gemini_configured: bool,
    gemini_error: Option<&str>,
    openai_configured: bool,
    openai_error: Option<&str>,
) -> ProviderReadiness {
    let default_model = if default_model_explicit {
        base_default_model.clone()
    } else if let Some(override_name) = env_model_override.map(str::trim).filter(|s| !s.is_empty())
    {
        ModelConfig::new(override_name)
    } else if !gemini_configured && openai_configured {
        ModelConfig::new(DEFAULT_OPENAI_FALLBACK_MODEL)
    } else {
        base_default_model.clone()
    };

    let default_provider = provider_for_model(&default_model.model);
    let (model_configured, model_auth_error) = match default_provider {
        ModelProvider::Gemini => {
            if gemini_configured {
                (true, None)
            } else if openai_configured {
                let detail = gemini_error
                    .unwrap_or("set GEMINI_API_KEY or GOOGLE_API_KEY, or configure gcloud ADC");
                (
                    false,
                    Some(format!(
                        "default model '{}' requires Gemini credentials ({detail}); OpenAI is configured — restart with `--model {}` or set {ENV_EPSILON_MODEL}={}",
                        default_model.model,
                        DEFAULT_OPENAI_FALLBACK_MODEL,
                        DEFAULT_OPENAI_FALLBACK_MODEL
                    )),
                )
            } else {
                (
                    false,
                    Some(format_no_providers_error(gemini_error, openai_error)),
                )
            }
        }
        ModelProvider::OpenAi => {
            if openai_configured {
                (true, None)
            } else if gemini_configured {
                let detail = openai_error.unwrap_or("set OPENAI_API_KEY");
                (
                    false,
                    Some(format!(
                        "default model '{}' requires OpenAI credentials ({detail}); Gemini is configured — restart with `--model {}` or set {ENV_EPSILON_MODEL}={}",
                        default_model.model, DEFAULT_MODEL_NAME, DEFAULT_MODEL_NAME
                    )),
                )
            } else {
                (
                    false,
                    Some(format_no_providers_error(gemini_error, openai_error)),
                )
            }
        }
    };

    ProviderReadiness {
        default_model,
        default_provider,
        model_configured,
        model_auth_error,
    }
}

fn format_no_providers_error(gemini_error: Option<&str>, openai_error: Option<&str>) -> String {
    let gemini_detail =
        gemini_error.unwrap_or("set GEMINI_API_KEY or GOOGLE_API_KEY, or configure gcloud ADC");
    let openai_detail = openai_error.unwrap_or("set OPENAI_API_KEY");
    format!(
        "no model providers configured (Gemini: {gemini_detail}; OpenAI: {openai_detail}); run `epsilon setup` or set GEMINI_API_KEY / GOOGLE_API_KEY / OPENAI_API_KEY"
    )
}

/// Hot-swappable provider & default-model runtime snapshot held inside `DaemonState`.
#[derive(Clone)]
pub struct ProviderRuntimeState {
    pub model: Arc<dyn ModelClient>,
    pub gemini_client: Option<Arc<GeminiClient>>,
    pub openai_client: Option<Arc<OpenAiClient>>,
    pub gemini_configured: bool,
    pub openai_configured: bool,
    pub gemini_error: Option<String>,
    pub openai_error: Option<String>,
    pub default_model: ModelConfig,
    pub model_auth_error: Option<String>,
    pub env_file_loaded: bool,
}

impl fmt::Debug for ProviderRuntimeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderRuntimeState")
            .field("gemini_configured", &self.gemini_configured)
            .field("openai_configured", &self.openai_configured)
            .field("default_model", &self.default_model)
            .field("model_configured", &self.model_auth_error.is_none())
            .field("env_file_loaded", &self.env_file_loaded)
            .finish()
    }
}

/// Delegating [`ModelClient`] that snapshots the active backend from a shared `RwLock` on every
/// turn so `daemon.reload_config` updates BOTH existing and new sessions with zero daemon restart
/// and without ever holding the lock across an `.await`.
#[derive(Clone)]
pub struct ReloadableModelClient {
    runtime: Arc<StdRwLock<ProviderRuntimeState>>,
}

impl ReloadableModelClient {
    /// Wrap a shared [`ProviderRuntimeState`] lock.
    pub fn new(runtime: Arc<StdRwLock<ProviderRuntimeState>>) -> Self {
        Self { runtime }
    }
}

#[async_trait]
impl ModelClient for ReloadableModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let active: Arc<dyn ModelClient> = {
            let guard = self
                .runtime
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(&guard.model)
        };
        active.stream_turn(req).await
    }
}

/// Daemon-level [`ModelClient`] decorator enforcing [`StreamWatchdog`] budgets across EVERY
/// provider backend (real Gemini/OpenAI clients, reloaded providers, and custom/test clients)
/// for both turns and compaction.
///
/// Uses `tokio::time::Instant` monotonic timestamps so tests using `tokio::time::pause()` replay
/// deterministically with zero wall-clock sleeps.
#[derive(Clone)]
pub struct WatchdogModelClient {
    inner: Arc<dyn ModelClient>,
    config: StreamWatchdogConfig,
}

impl fmt::Debug for WatchdogModelClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchdogModelClient")
            .field("config", &self.config)
            .finish()
    }
}

impl WatchdogModelClient {
    /// Wrap `inner` with an active [`StreamWatchdogConfig`].
    pub fn new(inner: Arc<dyn ModelClient>, config: StreamWatchdogConfig) -> Self {
        Self { inner, config }
    }

    /// Access the active [`StreamWatchdogConfig`].
    pub fn config(&self) -> &StreamWatchdogConfig {
        &self.config
    }
}

fn format_watchdog_stall_error(
    watchdog: &StreamWatchdog,
    phase: StreamWatchdogPhase,
    idle_ms: u64,
    comment_only_ms: u64,
) -> CoreError {
    let budget_ms = watchdog.phase_budget_ms(phase).unwrap_or(0);
    let effective_comment_cap = watchdog.config().comment_only_cap_ms.max(budget_ms);
    if comment_only_ms >= effective_comment_cap {
        CoreError::Model(format!(
            "provider stream stalled in {phase:?} (comment-only keepalive cap {effective_comment_cap}ms exceeded after {comment_only_ms}ms)"
        ))
    } else {
        CoreError::Model(format!(
            "provider stream stalled in {phase:?} after {idle_ms}ms wire silence (budget {budget_ms}ms)"
        ))
    }
}

struct WatchdogStreamState {
    inner: ModelEventStream,
    watchdog: StreamWatchdog,
    stream_start: Instant,
    finished: bool,
}

impl WatchdogStreamState {
    fn now_ms(&self) -> u64 {
        self.stream_start.elapsed().as_millis() as u64
    }

    fn check_abort(&mut self, now_ms: u64) -> Option<CoreError> {
        if let StreamWatchdogDecision::StallDetected {
            phase,
            idle_ms,
            comment_only_ms,
            would_abort: true,
        } = self.watchdog.evaluate(now_ms)
        {
            return Some(format_watchdog_stall_error(
                &self.watchdog,
                phase,
                idle_ms,
                comment_only_ms,
            ));
        }
        None
    }
}

#[async_trait]
impl ModelClient for WatchdogModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let est_prompt_tokens = estimate_prompt_tokens(&req);
        let thinking_level = req.model.thinking_level;
        let stream_start = Instant::now();
        let mut watchdog =
            StreamWatchdog::new(self.config.clone(), est_prompt_tokens, thinking_level, 0);
        watchdog.enter_phase(StreamWatchdogPhase::AwaitingFirstByte, 0);

        let inner_stream = if self.config.enforcement == WatchdogEnforcement::Enforce {
            let ttft_budget_ms = watchdog.ttft_budget_ms();
            match tokio::time::timeout(
                Duration::from_millis(ttft_budget_ms),
                self.inner.stream_turn(req),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => {
                    return Err(CoreError::Model(format!(
                        "provider stream stalled in AwaitingFirstByte (timeout waiting for response headers after {ttft_budget_ms}ms)"
                    )));
                }
            }
        } else {
            self.inner.stream_turn(req).await?
        };

        let now_ms = stream_start.elapsed().as_millis() as u64;
        watchdog.on_headers_received(now_ms);

        let state = WatchdogStreamState {
            inner: inner_stream,
            watchdog,
            stream_start,
            finished: false,
        };

        Ok(Box::pin(stream::unfold(state, |mut state| async move {
            loop {
                if state.finished {
                    return None;
                }

                let next_item = if state.watchdog.config().enforcement
                    == WatchdogEnforcement::Enforce
                    && let Some(deadline_ms) = state.watchdog.next_deadline_ms()
                {
                    let deadline = state.stream_start + Duration::from_millis(deadline_ms);
                    tokio::select! {
                        biased;
                        item = state.inner.next() => item,
                        () = tokio::time::sleep_until(deadline) => {
                            let eval_now = state.now_ms().max(deadline_ms);
                            if let Some(err) = state.check_abort(eval_now) {
                                state.finished = true;
                                return Some((Err(err), state));
                            }
                            continue;
                        }
                    }
                } else {
                    state.inner.next().await
                };

                match next_item {
                    Some(Ok(ev)) => {
                        let now_ms = state.now_ms();
                        state.watchdog.on_stream_event(&ev, now_ms);
                        if let Some(err) = state.check_abort(now_ms) {
                            state.finished = true;
                            return Some((Err(err), state));
                        }
                        return Some((Ok(ev), state));
                    }
                    Some(Err(err)) => {
                        state.finished = true;
                        return Some((Err(err), state));
                    }
                    None => return None,
                }
            }
        })))
    }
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

    /// Initialize both native provider clients using an [`EnvOverlay`] merging process env vars
    /// with `file_env` (loaded from `<home_dir>/daemon.env`) without mutating process env vars.
    pub fn from_env_with_overlay(
        file_env: &BTreeMap<String, String>,
        prefer_file: bool,
        home_dir: Option<&Path>,
        watchdog_config: StreamWatchdogConfig,
    ) -> MultiProviderEnvInit {
        let overlay = EnvOverlay::new(file_env, prefer_file);
        let default_gcloud_dir = overlay
            .lookup("HOME")
            .map(|home| PathBuf::from(home).join(".config").join("gcloud"));
        let pending_responses_path =
            home_dir.map(|dir| dir.join("openai_background_responses.json"));
        Self::from_auth_for_daemon(
            GeminiAuth::from_env_with_paths(|k| overlay.lookup(k), default_gcloud_dir.as_deref()),
            OpenAiAuth::from_env_lookup(|k| overlay.lookup(k)),
            pending_responses_path,
            watchdog_config,
        )
    }

    /// Deterministic lookup-based initialization for hermetic tests (ignores host process env
    /// unless delegated by `lookup` and takes an explicit optional `default_gcloud_dir`).
    pub fn from_lookup_for_daemon<F>(
        lookup: F,
        default_gcloud_dir: Option<&Path>,
        pending_responses_path: Option<PathBuf>,
        watchdog_config: StreamWatchdogConfig,
    ) -> MultiProviderEnvInit
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_auth_for_daemon(
            GeminiAuth::from_env_with_paths(&lookup, default_gcloud_dir),
            OpenAiAuth::from_env_lookup(&lookup),
            pending_responses_path,
            watchdog_config,
        )
    }

    /// Initialize daemon-managed Gemini and OpenAI clients from resolved auth values with
    /// provider-level `RetryPolicy::no_retries()` so retries happen strictly at ONE layer
    /// (eliminating the 4x4 = 16x retry storm, Proposed ADR 0025 / ADR 0026) and aligned
    /// [`StreamWatchdogConfig`] budgets.
    pub fn from_auth_for_daemon(
        gemini_auth: CoreResult<GeminiAuth>,
        openai_auth: CoreResult<OpenAiAuth>,
        pending_responses_path: Option<PathBuf>,
        watchdog_config: StreamWatchdogConfig,
    ) -> MultiProviderEnvInit {
        let (gemini_client, gemini_error) = match gemini_auth.and_then(GeminiClient::new) {
            Ok(client) => (
                Some(Arc::new(
                    client
                        .with_retry_policy(GeminiRetryPolicy::no_retries())
                        .with_stream_watchdog_config(watchdog_config.clone()),
                )),
                None,
            ),
            Err(err) => (None, Some(err.to_string())),
        };

        let (openai_client, openai_error) = match openai_auth.and_then(OpenAiClient::new) {
            Ok(client) => {
                let client = client
                    .with_retry_policy(OpenAiRetryPolicy::no_retries())
                    .with_stream_watchdog_config(watchdog_config);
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
            StreamWatchdogConfig::from_env_lookup(|k| std::env::var(k).ok()),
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
            StreamWatchdogConfig::enforced_default(),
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

    #[test]
    fn env_overlay_precedence_and_model_override_resolution() {
        let mut file_env = BTreeMap::new();
        file_env.insert("OPENAI_API_KEY".to_owned(), "sk-from-file".to_owned());
        file_env.insert("GEMINI_API_KEY".to_owned(), "gem-from-file".to_owned());
        file_env.insert("EPSILON_DEFAULT_MODEL".to_owned(), "gpt-5-mini".to_owned());

        let mut proc_env = BTreeMap::new();
        proc_env.insert("OPENAI_API_KEY".to_owned(), "sk-from-proc".to_owned());
        proc_env.insert("GEMINI_API_KEY".to_owned(), "   ".to_owned());
        let proc_lookup = |k: &str| proc_env.get(k).cloned();

        // prefer_file = false: non-empty process env wins; empty process env falls back to file.
        let startup = EnvOverlay::new(&file_env, false);
        assert_eq!(
            startup
                .lookup_with("OPENAI_API_KEY", proc_lookup)
                .as_deref(),
            Some("sk-from-proc")
        );
        assert_eq!(
            startup
                .lookup_with("GEMINI_API_KEY", proc_lookup)
                .as_deref(),
            Some("gem-from-file")
        );
        assert_eq!(
            startup.model_override_with(proc_lookup).as_deref(),
            Some("gpt-5-mini")
        );

        // prefer_file = true: non-empty file env wins.
        let prefer = EnvOverlay::new(&file_env, true);
        assert_eq!(
            prefer.lookup_with("OPENAI_API_KEY", proc_lookup).as_deref(),
            Some("sk-from-file")
        );

        // EPSILON_MODEL takes precedence over EPSILON_DEFAULT_MODEL.
        file_env.insert("EPSILON_MODEL".to_owned(), "gpt-5".to_owned());
        let with_primary = EnvOverlay::new(&file_env, false);
        assert_eq!(
            with_primary.model_override_with(proc_lookup).as_deref(),
            Some("gpt-5")
        );
    }

    #[test]
    fn resolve_provider_readiness_handles_openai_only_and_explicit_mismatch() {
        let base = ModelConfig::new(DEFAULT_MODEL_NAME);

        // 1. Neither configured -> gemini-4-neon, not ready, mentions both providers + epsilon setup.
        let none = resolve_provider_readiness(&base, false, None, false, None, false, None);
        assert_eq!(none.default_model.model, DEFAULT_MODEL_NAME);
        assert_eq!(none.default_provider, ModelProvider::Gemini);
        assert!(!none.model_configured);
        let none_err = none.model_auth_error.expect("error");
        assert!(none_err.contains("GEMINI_API_KEY"));
        assert!(none_err.contains("GOOGLE_API_KEY"));
        assert!(none_err.contains("OPENAI_API_KEY"));
        assert!(none_err.contains("epsilon setup"));

        // 2. OpenAI-only without explicit pin -> automatically selects DEFAULT_OPENAI_FALLBACK_MODEL!
        let openai_auto = resolve_provider_readiness(&base, false, None, false, None, true, None);
        assert_eq!(
            openai_auto.default_model.model,
            DEFAULT_OPENAI_FALLBACK_MODEL
        );
        assert_eq!(openai_auto.default_provider, ModelProvider::OpenAi);
        assert!(openai_auto.model_configured);
        assert!(openai_auto.model_auth_error.is_none());

        // 3. OpenAI-only WITH explicit Gemini pin -> NOT configured, actionable mismatch error!
        let openai_pinned_gemini =
            resolve_provider_readiness(&base, true, None, false, Some("missing adc"), true, None);
        assert_eq!(openai_pinned_gemini.default_model.model, DEFAULT_MODEL_NAME);
        assert_eq!(openai_pinned_gemini.default_provider, ModelProvider::Gemini);
        assert!(!openai_pinned_gemini.model_configured);
        let mismatch = openai_pinned_gemini
            .model_auth_error
            .expect("mismatch error");
        assert!(mismatch.contains(DEFAULT_MODEL_NAME));
        assert!(mismatch.contains("Gemini"));
        assert!(mismatch.contains("OpenAI is configured"));
        assert!(mismatch.contains(DEFAULT_OPENAI_FALLBACK_MODEL));

        // 4. Gemini-only WITH explicit OpenAI pin -> NOT configured, actionable mismatch error!
        let pinned_gpt = ModelConfig::new("gpt-5");
        let gemini_pinned_openai =
            resolve_provider_readiness(&pinned_gpt, true, None, true, None, false, None);
        assert_eq!(gemini_pinned_openai.default_model.model, "gpt-5");
        assert_eq!(gemini_pinned_openai.default_provider, ModelProvider::OpenAi);
        assert!(!gemini_pinned_openai.model_configured);
        let mismatch2 = gemini_pinned_openai
            .model_auth_error
            .expect("mismatch error");
        assert!(mismatch2.contains("gpt-5"));
        assert!(mismatch2.contains("OpenAI"));
        assert!(mismatch2.contains("Gemini is configured"));

        // 5. Env override selects OpenAI model when not explicitly pinned.
        let env_gpt =
            resolve_provider_readiness(&base, false, Some("gpt-5-mini"), true, None, true, None);
        assert_eq!(env_gpt.default_model.model, "gpt-5-mini");
        assert_eq!(env_gpt.default_provider, ModelProvider::OpenAi);
        assert!(env_gpt.model_configured);
    }

    #[tokio::test]
    async fn reloadable_model_client_picks_up_swapped_backend_for_existing_handles() {
        let initial_backend = RecordingModelClient::new("v1");
        let runtime = Arc::new(StdRwLock::new(ProviderRuntimeState {
            model: Arc::clone(&initial_backend) as Arc<dyn ModelClient>,
            gemini_client: None,
            openai_client: None,
            gemini_configured: true,
            openai_configured: false,
            gemini_error: None,
            openai_error: Some("missing OPENAI_API_KEY".to_owned()),
            default_model: ModelConfig::new(DEFAULT_MODEL_NAME),
            model_auth_error: None,
            env_file_loaded: false,
        }));
        let reloadable = ReloadableModelClient::new(Arc::clone(&runtime));

        let mut s1 = reloadable
            .stream_turn(sample_request(DEFAULT_MODEL_NAME))
            .await
            .expect("v1 turn");
        assert_eq!(
            s1.next().await.unwrap().unwrap(),
            ModelStreamEvent::TextDelta {
                text: "v1".to_owned(),
                thought_signature: None
            }
        );

        let updated_backend = RecordingModelClient::new("v2-reloaded");
        {
            let mut guard = runtime.write().unwrap();
            guard.model = Arc::clone(&updated_backend) as Arc<dyn ModelClient>;
        }

        let mut s2 = reloadable
            .stream_turn(sample_request("gpt-5"))
            .await
            .expect("v2 turn");
        assert_eq!(
            s2.next().await.unwrap().unwrap(),
            ModelStreamEvent::TextDelta {
                text: "v2-reloaded".to_owned(),
                thought_signature: None
            }
        );
    }
}
