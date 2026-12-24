//! Native OpenAI Responses API (`/v1/responses`) client implementing `epsilon_core::ModelClient`,
//! SSE streaming, Persistent mode background polling/resume, retry/backoff, and strict secret
//! redaction (`[D46]`, `[D48]`, `[D51]`, `PR-08`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    StreamWatchdog, StreamWatchdogConfig, StreamWatchdogDecision, WatchdogEnforcement,
    estimate_prompt_tokens,
};
use epsilon_proto::{StreamWatchdogPhase, ThinkingLevel};
use futures::{Stream, StreamExt, stream};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{debug, warn};
use url::Url;

use crate::auth::{OpenAiAuth, redact_secret, sanitize_url_for_log, validate_response_id};
use crate::sse::{SseFrame, SseParser};
use crate::wire::{
    OpenAiResponseObject, PromptCacheRetention, RequestMode, ResponseStatus, ResponsesRequest,
    ResponsesStreamConverter, WireApiErrorEnvelope, collect_request_call_ids,
    response_object_to_stream_items,
};

/// Maximum number of bytes read from an HTTP error body for diagnostic reporting.
const MAX_ERROR_BODY_BYTES: usize = 4096;

/// Maximum number of bytes read from a single OpenAI REST JSON response body (16 MiB).
const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default poll interval for Persistent / background mode responses (proposed operational default).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default maximum poll attempts for Persistent / background mode responses (proposed operational default).
pub const DEFAULT_MAX_POLLS: usize = 1800;

/// Model metadata entry returned by OpenAI `GET /v1/models`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiModelInfo {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owned_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct OpenAiListModelsResponse {
    #[serde(default)]
    data: Vec<OpenAiModelInfo>,
}

/// Handle returned by [`OpenAiClient::create_background_response`] for persisted polling and resume (`[D48]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundResponseHandle {
    pub response_id: String,
    pub status: ResponseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Persisted metadata for an in-flight OpenAI Persistent / `background: true` response recorded
/// strictly BEFORE entering the polling loop so crashes, cancellations, or restarts never lose
/// the server-side `response_id` (`[D48]`, `PR-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBackgroundResponse {
    pub response_id: String,
    pub status: ResponseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Lifecycle observer invoked for OpenAI `background: true` responses so callers can persist
/// `response_id` before polling begins and clear it once a terminal state is confirmed.
pub trait BackgroundResponseObserver: Send + Sync {
    /// Called right after `POST /v1/responses` returns a validated `response_id` and strictly
    /// BEFORE entering the polling loop.
    fn on_created(&self, pending: &PendingBackgroundResponse);

    /// Called once the background response reaches a confirmed terminal status
    /// (`completed`, `failed`, `cancelled`, or `incomplete`).
    fn on_finished(&self, response_id: &str, terminal_status: ResponseStatus);
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingBackgroundResponsesFile {
    version: u32,
    pending: Vec<PendingBackgroundResponse>,
}

const PENDING_BACKGROUND_FILE_VERSION: u32 = 1;

/// Atomic `0600` + `fsync` file-backed [`BackgroundResponseObserver`] persisting in-flight OpenAI
/// `background: true` `response_id`s across crashes, cancellations, and restarts (`[D48]`, `PR-02`).
pub struct FileBackgroundResponseStore {
    path: PathBuf,
    entries: StdMutex<BTreeMap<String, PendingBackgroundResponse>>,
    temp_seq: AtomicU64,
}

impl FileBackgroundResponseStore {
    /// Create a file-backed store at `path`, preloading any existing valid persisted entries.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut entries = BTreeMap::new();
        if let Ok(existing) = read_pending_responses_file(&path) {
            for item in existing {
                entries.insert(item.response_id.clone(), item);
            }
        }
        Self {
            path,
            entries: StdMutex::new(entries),
            temp_seq: AtomicU64::new(0),
        }
    }

    /// Path of the persisted pending-responses JSON file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load all currently persisted pending background responses from disk.
    pub fn load_pending(&self) -> CoreResult<Vec<PendingBackgroundResponse>> {
        read_pending_responses_file(&self.path)
    }

    fn flush_locked(
        &self,
        entries: &BTreeMap<String, PendingBackgroundResponse>,
    ) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let manifest = PendingBackgroundResponsesFile {
            version: PENDING_BACKGROUND_FILE_VERSION,
            pending: entries.values().cloned().collect(),
        };
        let payload = serde_json::to_vec_pretty(&manifest).map_err(|err| {
            std::io::Error::other(format!("serialize pending background responses: {err}"))
        })?;

        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("openai_background_responses.json");
        let tmp_path = self
            .path
            .with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_res = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)?;
                std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
                f
            };
            #[cfg(not(unix))]
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;

            file.write_all(&payload)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();

        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_res
    }
}

impl BackgroundResponseObserver for FileBackgroundResponseStore {
    fn on_created(&self, pending: &PendingBackgroundResponse) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(pending.response_id.clone(), pending.clone());
        if let Err(err) = self.flush_locked(&guard) {
            warn!(
                path = %self.path.display(),
                response_id = %pending.response_id,
                error = %err,
                "failed to persist OpenAI background response_id before polling"
            );
        }
    }

    fn on_finished(&self, response_id: &str, _terminal_status: ResponseStatus) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.remove(response_id).is_some()
            && let Err(err) = self.flush_locked(&guard)
        {
            warn!(
                path = %self.path.display(),
                response_id,
                error = %err,
                "failed to update persisted OpenAI background responses after completion"
            );
        }
    }
}

fn read_pending_responses_file(path: &Path) -> CoreResult<Vec<PendingBackgroundResponse>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(CoreError::Io(format!(
                "read pending OpenAI background responses '{}': {err}",
                path.display()
            )));
        }
    };
    let parsed: PendingBackgroundResponsesFile = serde_json::from_str(&raw).map_err(|err| {
        CoreError::Io(format!(
            "parse pending OpenAI background responses '{}': {err}",
            path.display()
        ))
    })?;
    if parsed.version != PENDING_BACKGROUND_FILE_VERSION {
        return Err(CoreError::Io(format!(
            "unsupported pending OpenAI background responses version {} in '{}'",
            parsed.version,
            path.display()
        )));
    }
    Ok(parsed.pending)
}

/// Configurable retry policy for transient OpenAI HTTP and transport errors (proposed operational defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum number of retry attempts after the initial attempt (0 disables retries).
    pub max_retries: usize,
    /// Delay before the first retry attempt (doubled on each subsequent attempt).
    pub initial_backoff: Duration,
    /// Upper bound on computed backoff (and `Retry-After` sleep duration).
    pub max_backoff: Duration,
    /// Whether to honor numeric `Retry-After` response headers when present.
    pub respect_retry_after: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(16),
            respect_retry_after: true,
        }
    }
}

impl RetryPolicy {
    /// Zero-delay retry policy for fast deterministic unit tests.
    pub fn no_delay(max_retries: usize) -> Self {
        Self {
            max_retries,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            respect_retry_after: false,
        }
    }

    /// Disable all retries (fail immediately on the first error).
    pub fn no_retries() -> Self {
        Self::no_delay(0)
    }

    /// Compute the sleep duration before retry `attempt` (0-indexed: 0 = first retry).
    pub fn delay_for_attempt(&self, attempt: usize, retry_after: Option<Duration>) -> Duration {
        if self.respect_retry_after
            && let Some(server_delay) = retry_after
        {
            return if self.max_backoff.is_zero() {
                Duration::ZERO
            } else {
                server_delay.min(self.max_backoff)
            };
        }
        let shift = u32::try_from(attempt).unwrap_or(31).min(31);
        let multiplier = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let exponential = self.initial_backoff.saturating_mul(multiplier);
        if self.max_backoff.is_zero() {
            Duration::ZERO
        } else {
            exponential.min(self.max_backoff)
        }
    }
}

/// Returns `true` for retryable HTTP status codes (`429`, `500`, `502`, `503`, `504`).
pub fn is_retryable_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504)
}

/// Parse an integer-seconds `Retry-After` header value cleanly.
pub fn parse_retry_after(header_value: &str) -> Option<Duration> {
    header_value
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// Typed HTTP/TLS transport keepalive and connection-establishment settings for [`OpenAiClient`]
/// (Proposed ADR 0026 §2.3).
///
/// All durations are `"TBD, measure first"` proposed operational defaults pending Observe-mode
/// calibration. Intentionally omits any global total-request `.timeout()` (`AP-2`) so deep
/// reasoning turns are never aborted by a fixed wall-clock ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTransportConfig {
    /// DNS + TCP + TLS handshake timeout (`"TBD, measure first"`).
    pub connect_timeout: Duration,
    /// HTTP/2 PING keepalive cadence (`"TBD, measure first"`).
    pub http2_keep_alive_interval: Duration,
    /// HTTP/2 PING ACK deadline (`"TBD, measure first"`).
    pub http2_keep_alive_timeout: Duration,
    /// Continue sending HTTP/2 PINGs while connection has no outbound frames.
    pub http2_keep_alive_while_idle: bool,
    /// TCP `SO_KEEPALIVE` idle time before first probe (`"TBD, measure first"`).
    pub tcp_keepalive: Duration,
    /// TCP `SO_KEEPALIVE` probe interval (`"TBD, measure first"`).
    pub tcp_keepalive_interval: Duration,
    /// TCP `SO_KEEPALIVE` unacknowledged probe retries before dropping dead peer.
    pub tcp_keepalive_retries: u32,
    /// Idle HTTP connection pool eviction ceiling (`"TBD, measure first"`).
    pub pool_idle_timeout: Duration,
    /// Throttle interval for repeated same-phase `StreamProgress` emissions (`"TBD, measure first"`).
    pub progress_emit_interval: Duration,
    /// Bounded read timeout when draining an HTTP error response body (e.g., hung 502).
    pub error_body_read_timeout: Duration,
    /// Bounded read timeout for non-streaming REST JSON response bodies.
    pub rest_read_timeout: Duration,
}

impl Default for HttpTransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(15),
            http2_keep_alive_interval: Duration::from_secs(20),
            http2_keep_alive_timeout: Duration::from_secs(10),
            http2_keep_alive_while_idle: true,
            tcp_keepalive: Duration::from_secs(30),
            tcp_keepalive_interval: Duration::from_secs(10),
            tcp_keepalive_retries: 3,
            pool_idle_timeout: Duration::from_secs(45),
            progress_emit_interval: Duration::from_millis(250),
            error_body_read_timeout: Duration::from_secs(15),
            rest_read_timeout: Duration::from_secs(60),
        }
    }
}

/// Construct a `reqwest::Client` configured with transport dead-peer keepalives (HTTP/2 PING +
/// TCP `SO_KEEPALIVE` + connect/pool bounds) and **NEVER** a global `.timeout()` (`AP-2`).
pub fn build_http_client(config: &HttpTransportConfig) -> CoreResult<reqwest::Client> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.connect_timeout)
        .http2_keep_alive_interval(Some(config.http2_keep_alive_interval))
        .http2_keep_alive_timeout(config.http2_keep_alive_timeout)
        .http2_keep_alive_while_idle(config.http2_keep_alive_while_idle)
        .tcp_keepalive(Some(config.tcp_keepalive))
        .tcp_keepalive_interval(Some(config.tcp_keepalive_interval))
        .tcp_keepalive_retries(Some(config.tcp_keepalive_retries))
        .pool_idle_timeout(Some(config.pool_idle_timeout))
        .build()
        .map_err(|err| CoreError::Model(format!("failed to initialize HTTP client: {err}")))
}

/// Native direct OpenAI Responses API client implementing `epsilon_core::ModelClient` (`[D46]`, `[D48]`, `[D51]`).
#[derive(Clone)]
pub struct OpenAiClient {
    auth: OpenAiAuth,
    http: reqwest::Client,
    retry_policy: RetryPolicy,
    transport_config: HttpTransportConfig,
    stream_watchdog_config: StreamWatchdogConfig,
    base_url_override: Option<String>,
    poll_interval: Duration,
    max_polls: usize,
    background_observer: Option<Arc<dyn BackgroundResponseObserver>>,
    in_flight_background: Arc<StdMutex<BTreeMap<String, PendingBackgroundResponse>>>,
    cancel_background_on_drop: bool,
    prompt_cache_retention: Option<PromptCacheRetention>,
    prompt_cache_key_salt: Option<String>,
}

impl fmt::Debug for OpenAiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiClient")
            .field("auth", &self.auth)
            .field("retry_policy", &self.retry_policy)
            .field("transport_config", &self.transport_config)
            .field("stream_watchdog_config", &self.stream_watchdog_config)
            .field("base_url_override", &self.base_url_override)
            .field("poll_interval", &self.poll_interval)
            .field("max_polls", &self.max_polls)
            .field(
                "has_background_observer",
                &self.background_observer.is_some(),
            )
            .field("cancel_background_on_drop", &self.cancel_background_on_drop)
            .field("prompt_cache_retention", &self.prompt_cache_retention)
            .field("prompt_cache_key_salt", &self.prompt_cache_key_salt)
            .finish()
    }
}

impl OpenAiClient {
    /// Construct a new `OpenAiClient` using `reqwest` with `rustls` TLS, redirects disabled,
    /// HTTP/2 PING keepalives, TCP keepalive, and NO global total-request timeout (`AP-2`).
    pub fn new(auth: OpenAiAuth) -> CoreResult<Self> {
        Self::with_transport_config(auth, HttpTransportConfig::default())
    }

    /// Construct a new `OpenAiClient` with explicit [`HttpTransportConfig`] settings.
    pub fn with_transport_config(
        auth: OpenAiAuth,
        transport_config: HttpTransportConfig,
    ) -> CoreResult<Self> {
        let http = build_http_client(&transport_config)?;
        Ok(Self {
            auth,
            http,
            retry_policy: RetryPolicy::default(),
            transport_config,
            stream_watchdog_config: StreamWatchdogConfig::from_env_lookup(|k| {
                std::env::var(k).ok()
            }),
            base_url_override: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_polls: DEFAULT_MAX_POLLS,
            background_observer: None,
            in_flight_background: Arc::new(StdMutex::new(BTreeMap::new())),
            cancel_background_on_drop: true,
            prompt_cache_retention: None,
            prompt_cache_key_salt: None,
        })
    }

    /// Construct an `OpenAiClient` from environment variables (`OPENAI_API_KEY` + optional `OPENAI_BASE_URL`).
    pub fn from_env() -> CoreResult<Self> {
        Self::new(OpenAiAuth::from_env()?)
    }

    /// Construct an `OpenAiClient` with an explicit preconfigured `reqwest::Client`.
    pub fn with_http_client(auth: OpenAiAuth, http: reqwest::Client) -> Self {
        Self {
            auth,
            http,
            retry_policy: RetryPolicy::default(),
            transport_config: HttpTransportConfig::default(),
            stream_watchdog_config: StreamWatchdogConfig::from_env_lookup(|k| {
                std::env::var(k).ok()
            }),
            base_url_override: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_polls: DEFAULT_MAX_POLLS,
            background_observer: None,
            in_flight_background: Arc::new(StdMutex::new(BTreeMap::new())),
            cancel_background_on_drop: true,
            prompt_cache_retention: None,
            prompt_cache_key_salt: None,
        }
    }

    /// Override the retry/backoff policy.
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Override the `StreamProgress` throttle interval for SSE progress updates.
    pub fn with_progress_emit_interval(mut self, interval: Duration) -> Self {
        self.transport_config.progress_emit_interval = interval;
        self
    }

    /// Override the per-phase adaptive stream stall watchdog configuration.
    pub fn with_stream_watchdog_config(mut self, config: StreamWatchdogConfig) -> Self {
        self.stream_watchdog_config = config;
        self
    }

    /// Access the configured HTTP/TLS transport settings.
    pub fn transport_config(&self) -> &HttpTransportConfig {
        &self.transport_config
    }

    /// Access the configured stream stall watchdog settings.
    pub fn stream_watchdog_config(&self) -> &StreamWatchdogConfig {
        &self.stream_watchdog_config
    }

    /// Override the base URL for all requests (e.g. local loopback mock servers).
    pub fn with_base_url_override(mut self, base_url: impl Into<String>) -> Self {
        self.base_url_override = Some(base_url.into());
        self
    }

    /// Override the Persistent mode polling interval and maximum poll count used by `stream_turn`.
    pub fn with_poll_config(mut self, poll_interval: Duration, max_polls: usize) -> Self {
        self.poll_interval = poll_interval;
        self.max_polls = max_polls;
        self
    }

    /// Attach a [`BackgroundResponseObserver`] invoked immediately after `POST /v1/responses`
    /// creates a `background: true` response and strictly BEFORE polling begins (`[D48]`, `PR-02`).
    pub fn with_background_observer(
        mut self,
        observer: Arc<dyn BackgroundResponseObserver>,
    ) -> Self {
        self.background_observer = Some(observer);
        self
    }

    /// Persist in-flight `background: true` `response_id`s atomically (`0600` + `fsync`) to `path`
    /// before entering the polling loop.
    pub fn with_pending_responses_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.background_observer = Some(Arc::new(FileBackgroundResponseStore::new(path)));
        self
    }

    /// Configure whether dropping an unfinished Persistent mode stream spawns a best-effort
    /// `POST /v1/responses/{id}/cancel` request (enabled by default).
    pub fn with_cancel_background_on_drop(mut self, enabled: bool) -> Self {
        self.cancel_background_on_drop = enabled;
        self
    }

    /// Opt in to an explicit OpenAI `prompt_cache_retention` policy (`"in_memory"` or `"24h"`).
    ///
    /// Defaults to `None` (omitted on the wire) so models that do not accept `"24h"` continue to
    /// work cleanly. Strictly ignored when `ModelConfig::disable_implicit_cache` is `true`.
    pub fn with_prompt_cache_retention(mut self, retention: Option<PromptCacheRetention>) -> Self {
        self.prompt_cache_retention = retention;
        self
    }

    /// Mix an optional scope or session salt into deterministic `prompt_cache_key` derivation.
    ///
    /// Leading/trailing whitespace is trimmed; an empty or whitespace-only salt clears the salt.
    pub fn with_prompt_cache_key_salt(mut self, salt: impl Into<String>) -> Self {
        let raw = salt.into();
        let trimmed = raw.trim();
        self.prompt_cache_key_salt = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        };
        self
    }

    /// Access the configured OpenAI `prompt_cache_retention` policy.
    pub fn prompt_cache_retention(&self) -> Option<PromptCacheRetention> {
        self.prompt_cache_retention
    }

    /// Access the configured optional `prompt_cache_key` scope/session salt.
    pub fn prompt_cache_key_salt(&self) -> Option<&str> {
        self.prompt_cache_key_salt.as_deref()
    }

    /// Return a deterministic snapshot of all currently tracked in-flight `background: true`
    /// responses created through this client (and its clones).
    pub fn in_flight_background_responses(&self) -> Vec<PendingBackgroundResponse> {
        self.in_flight_background
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Access the configured authentication settings (API key redacted in `Debug`).
    pub fn auth(&self) -> &OpenAiAuth {
        &self.auth
    }

    /// Access the configured retry policy.
    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.retry_policy
    }

    /// Access the configured Persistent mode polling interval.
    pub fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    /// Access the configured Persistent mode maximum poll attempts.
    pub fn max_polls(&self) -> usize {
        self.max_polls
    }

    fn record_background_created(&self, obj: &OpenAiResponseObject) {
        let pending = PendingBackgroundResponse {
            response_id: obj.id.clone(),
            status: obj.status,
            model: obj.model.clone(),
        };
        {
            let mut guard = self
                .in_flight_background
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(pending.response_id.clone(), pending.clone());
        }
        if let Some(obs) = &self.background_observer {
            obs.on_created(&pending);
        }
    }

    fn record_background_finished(&self, response_id: &str, terminal_status: ResponseStatus) {
        {
            let mut guard = self
                .in_flight_background
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(response_id);
        }
        if let Some(obs) = &self.background_observer {
            obs.on_finished(response_id, terminal_status);
        }
    }

    /// Create a Persistent / background OpenAI response (`POST /v1/responses` with `background: true`,
    /// `store: true`, and `reasoning.effort` strictly omitted, `[D48]`).
    ///
    /// Persists/surfaces the created `response_id` immediately before returning and does NOT
    /// blindly retry non-idempotent POST creation on transient errors.
    pub async fn create_background_response(
        &self,
        req: &ModelRequest,
    ) -> CoreResult<BackgroundResponseHandle> {
        let obj = self.create_background_response_object(req).await?;
        self.record_background_created(&obj);
        if obj.status.is_terminal() {
            self.record_background_finished(&obj.id, obj.status);
        }
        Ok(BackgroundResponseHandle {
            response_id: obj.id,
            status: obj.status,
            model: obj.model,
        })
    }

    /// Resume polling an already-persisted OpenAI `background: true` `response_id` as a canonical
    /// [`ModelEventStream`] without creating a duplicate remote `POST /v1/responses` call (`[D48]`).
    pub fn resume_background_stream(
        &self,
        response_id: &str,
        used_call_ids: BTreeSet<String>,
    ) -> CoreResult<ModelEventStream> {
        let validated_id = validate_response_id(response_id)?.to_owned();
        if self.max_polls == 0 {
            return Err(CoreError::Model(
                "configuration error: OpenAiClient max_polls must be greater than 0 for persistent_mode"
                    .to_owned(),
            ));
        }
        let initial = OpenAiResponseObject {
            id: validated_id,
            status: ResponseStatus::InProgress,
            model: None,
            output: Vec::new(),
            usage: None,
            error: None,
            incomplete_details: None,
            background: Some(true),
            created_at: None,
        };
        Ok(build_persistent_event_stream(
            self.clone(),
            initial,
            used_call_ids,
            self.poll_interval,
            self.max_polls,
        ))
    }

    async fn create_background_response_object(
        &self,
        req: &ModelRequest,
    ) -> CoreResult<OpenAiResponseObject> {
        let wire_request = ResponsesRequest::from_model_request_with_cache(
            req,
            RequestMode::Background,
            self.prompt_cache_retention,
            self.prompt_cache_key_salt.as_deref(),
        )?;
        let url = self.auth.responses_url(self.base_url_override.as_deref())?;
        let payload = serde_json::to_vec(&wire_request).map_err(|err| {
            CoreError::Model(format!("failed to serialize OpenAI request body: {err}"))
        })?;

        let response = self
            .execute_request(
                Method::POST,
                url,
                "application/json",
                Some(Bytes::from(payload)),
                false, // Non-idempotent background creation: never blindly retry POST.
                Some(self.transport_config.rest_read_timeout),
                false,
            )
            .await?;

        let obj: OpenAiResponseObject = read_json_response(
            response,
            self.auth.secret(),
            "OpenAI background response",
            self.transport_config.rest_read_timeout,
        )
        .await?;
        obj.validated_id()?;
        Ok(obj)
    }

    /// List available models exposed by the configured OpenAI endpoint (`GET /v1/models`).
    pub async fn list_models(&self) -> CoreResult<Vec<OpenAiModelInfo>> {
        let url = self.auth.models_url(self.base_url_override.as_deref())?;
        let response = self
            .execute_request(
                Method::GET,
                url,
                "application/json",
                None,
                true, // Safe idempotent GET read.
                Some(self.transport_config.rest_read_timeout),
                false,
            )
            .await?;
        let list: OpenAiListModelsResponse = read_json_response(
            response,
            self.auth.secret(),
            "OpenAI list models",
            self.transport_config.rest_read_timeout,
        )
        .await?;
        Ok(list.data)
    }

    /// Fetch an existing OpenAI response by `response_id` (`GET /v1/responses/{id}`, `[D48]`).
    ///
    /// Validates `response_id` fail-closed and retries transient 429/5xx or connect/timeout errors
    /// per [`RetryPolicy`].
    pub async fn get_response(&self, response_id: &str) -> CoreResult<OpenAiResponseObject> {
        let url = self
            .auth
            .response_url(response_id, self.base_url_override.as_deref())?;
        let response = self
            .execute_request(
                Method::GET,
                url,
                "application/json",
                None,
                true, // Safe idempotent GET read.
                Some(self.transport_config.rest_read_timeout),
                false,
            )
            .await?;
        let obj: OpenAiResponseObject = read_json_response(
            response,
            self.auth.secret(),
            "OpenAI get response",
            self.transport_config.rest_read_timeout,
        )
        .await?;
        obj.validated_id()?;
        Ok(obj)
    }

    /// Cancel an in-flight OpenAI background response (`POST /v1/responses/{id}/cancel`, `[D48]`).
    ///
    /// Validates `response_id` fail-closed.
    pub async fn cancel_response(&self, response_id: &str) -> CoreResult<OpenAiResponseObject> {
        let url = self
            .auth
            .cancel_response_url(response_id, self.base_url_override.as_deref())?;
        let response = self
            .execute_request(
                Method::POST,
                url,
                "application/json",
                None,
                false,
                Some(self.transport_config.rest_read_timeout),
                false,
            )
            .await?;
        let obj: OpenAiResponseObject = read_json_response(
            response,
            self.auth.secret(),
            "OpenAI cancel response",
            self.transport_config.rest_read_timeout,
        )
        .await?;
        obj.validated_id()?;
        if obj.status.is_terminal() {
            self.record_background_finished(&obj.id, obj.status);
        }
        Ok(obj)
    }

    /// Bounded poll loop on `GET /v1/responses/{id}` returning cleanly on terminal states
    /// (`completed`, `failed`, `cancelled`, `incomplete`) and failing closed if `max_polls`
    /// is zero or exceeded (`[D48]`, `PR-08`).
    pub async fn poll_background_response(
        &self,
        response_id: &str,
        poll_interval: Duration,
        max_polls: usize,
    ) -> CoreResult<OpenAiResponseObject> {
        let validated_id = validate_response_id(response_id)?;
        if max_polls == 0 {
            return Err(CoreError::Model(
                "configuration error: poll_background_response max_polls must be greater than 0"
                    .to_owned(),
            ));
        }

        let mut last_status = ResponseStatus::Queued;
        for poll in 0..max_polls {
            let response = self.get_response(validated_id).await?;
            last_status = response.status;
            if response.status.is_terminal() {
                self.record_background_finished(&response.id, response.status);
                return Ok(response);
            }
            if poll + 1 < max_polls && !poll_interval.is_zero() {
                tokio::time::sleep(poll_interval).await;
            }
        }

        Err(CoreError::Model(format!(
            "OpenAI background response '{validated_id}' did not reach a terminal state after {max_polls} polls (last status: {})",
            last_status.as_str()
        )))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_request(
        &self,
        method: Method,
        url: Url,
        accept: &'static str,
        body: Option<Bytes>,
        allow_transient_retries: bool,
        header_timeout: Option<Duration>,
        is_sse_stream: bool,
    ) -> CoreResult<reqwest::Response> {
        let secret = self.auth.secret();
        let auth_value = self.auth.authorization_header_value();
        let log_url = sanitize_url_for_log(&url);
        let mut attempt = 0usize;

        loop {
            debug!(
                attempt,
                method = %method,
                url = %log_url,
                "sending OpenAI Responses API request"
            );

            let mut builder = self
                .http
                .request(method.clone(), url.clone())
                .header(ACCEPT, accept)
                .header(AUTHORIZATION, &auth_value);
            if let Some(ref bytes) = body {
                builder = builder
                    .header(CONTENT_TYPE, "application/json")
                    .body(bytes.clone());
            }

            let send_fut = builder.send();
            let send_result = if let Some(timeout) = header_timeout {
                match tokio::time::timeout(timeout, send_fut).await {
                    Ok(res) => res,
                    Err(_) => {
                        let timeout_ms = timeout.as_millis() as u64;
                        if is_sse_stream {
                            return Err(CoreError::Model(format!(
                                "OpenAI provider stream stalled in AwaitingFirstByte (timeout waiting for response headers after {timeout_ms}ms)"
                            )));
                        }
                        if allow_transient_retries && attempt < self.retry_policy.max_retries {
                            let delay = self.retry_policy.delay_for_attempt(attempt, None);
                            warn!(
                                attempt,
                                method = %method,
                                delay_ms = delay.as_millis() as u64,
                                timeout_ms,
                                "retryable OpenAI REST header timeout"
                            );
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            attempt += 1;
                            continue;
                        }
                        return Err(CoreError::Model(format!(
                            "OpenAI transport timeout waiting for REST response headers after {timeout_ms}ms"
                        )));
                    }
                }
            } else {
                send_fut.await
            };

            let response = match send_result {
                Ok(resp) => resp,
                Err(err) => {
                    let retryable =
                        allow_transient_retries && (err.is_connect() || err.is_timeout());
                    let safe_err = redact_secret(&err.without_url().to_string(), secret);
                    if retryable && attempt < self.retry_policy.max_retries {
                        let delay = self.retry_policy.delay_for_attempt(attempt, None);
                        warn!(
                            attempt,
                            method = %method,
                            delay_ms = delay.as_millis() as u64,
                            error = %safe_err,
                            "retryable OpenAI transport error"
                        );
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(CoreError::Model(format!(
                        "OpenAI transport error: {safe_err}"
                    )));
                }
            };

            let status = response.status();
            if status.is_success() {
                return Ok(response);
            }

            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let error_summary = read_sanitized_error_body(
                response,
                secret,
                self.transport_config.error_body_read_timeout,
            )
            .await;

            if allow_transient_retries
                && is_retryable_status(status)
                && attempt < self.retry_policy.max_retries
            {
                let delay = self.retry_policy.delay_for_attempt(attempt, retry_after);
                warn!(
                    attempt,
                    method = %method,
                    status = status.as_u16(),
                    delay_ms = delay.as_millis() as u64,
                    "retryable OpenAI HTTP error"
                );
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                attempt += 1;
                continue;
            }

            return Err(CoreError::Model(classify_http_error(
                status,
                &error_summary,
            )));
        }
    }
}

#[async_trait]
impl ModelClient for OpenAiClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let used_call_ids = collect_request_call_ids(&req);

        if req.model.persistent_mode {
            if self.max_polls == 0 {
                return Err(CoreError::Model(
                    "configuration error: OpenAiClient max_polls must be greater than 0 for persistent_mode"
                        .to_owned(),
                ));
            }
            let initial = self.create_background_response_object(&req).await?;
            // Persist/surface the created `response_id` strictly BEFORE entering the polling loop
            // so a crash, cancellation, or daemon restart can never lose the server-side job.
            self.record_background_created(&initial);
            let client = self.clone();
            let poll_interval = self.poll_interval;
            let max_polls = self.max_polls;
            return Ok(build_persistent_event_stream(
                client,
                initial,
                used_call_ids,
                poll_interval,
                max_polls,
            ));
        }

        let est_prompt_tokens = estimate_prompt_tokens(&req);
        let thinking_level = req.model.thinking_level;
        let wire_request = ResponsesRequest::from_model_request_with_cache(
            &req,
            RequestMode::Streaming,
            self.prompt_cache_retention,
            self.prompt_cache_key_salt.as_deref(),
        )?;
        let url = self.auth.responses_url(self.base_url_override.as_deref())?;
        let payload = serde_json::to_vec(&wire_request).map_err(|err| {
            CoreError::Model(format!("failed to serialize OpenAI request body: {err}"))
        })?;

        let stream_start = Instant::now();
        let mut watchdog = StreamWatchdog::new(
            self.stream_watchdog_config.clone(),
            est_prompt_tokens,
            thinking_level,
            0,
        );
        watchdog.enter_phase(StreamWatchdogPhase::AwaitingFirstByte, 0);
        let header_timeout =
            if self.stream_watchdog_config.enforcement == WatchdogEnforcement::Enforce {
                Some(Duration::from_millis(watchdog.ttft_budget_ms()))
            } else {
                None
            };

        let response = self
            .execute_request(
                Method::POST,
                url,
                "text/event-stream",
                Some(Bytes::from(payload)),
                true, // Safe transient retry before any SSE stream events are emitted.
                header_timeout,
                true,
            )
            .await?;

        let now_ms = stream_start.elapsed().as_millis() as u64;
        watchdog.on_headers_received(now_ms);
        Ok(build_sse_event_stream(
            response,
            self.auth.secret().to_owned(),
            used_call_ids,
            self.transport_config.progress_emit_interval,
            watchdog,
            stream_start,
        ))
    }
}

/// RAII guard for an in-flight OpenAI `background: true` polling stream.
///
/// If the stream is dropped before the server reaches a confirmed terminal state (e.g. on
/// explicit cancellation via `select_biased!`), spawns a best-effort
/// `POST /v1/responses/{id}/cancel` so the remote background job does not leak uncancelled.
/// If polling failed with a non-terminal error (e.g. network drop or `max_polls`), leaves the
/// persisted `response_id` intact for resume or explicit operator cancellation.
struct PersistentResponseGuard {
    client: OpenAiClient,
    response_id: String,
    finished: bool,
    poll_failed: bool,
}

impl PersistentResponseGuard {
    fn mark_finished(&mut self) {
        self.finished = true;
    }

    fn mark_poll_failed(&mut self) {
        self.poll_failed = true;
    }
}

impl Drop for PersistentResponseGuard {
    fn drop(&mut self) {
        if self.finished || self.poll_failed || !self.client.cancel_background_on_drop {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let client = self.client.clone();
            let response_id = self.response_id.clone();
            handle.spawn(async move {
                if let Err(err) = client.cancel_response(&response_id).await {
                    warn!(
                        response_id = %response_id,
                        error = %err,
                        "best-effort cancel of dropped OpenAI background response failed; response_id remains persisted"
                    );
                }
            });
        }
    }
}

struct PersistentPollState {
    client: OpenAiClient,
    response_id: String,
    initial_terminal: Option<OpenAiResponseObject>,
    used_call_ids: BTreeSet<String>,
    poll_interval: Duration,
    max_polls: usize,
    polls_done: usize,
    last_status: ResponseStatus,
    guard: PersistentResponseGuard,
    watchdog: StreamWatchdog,
    stream_start: Instant,
}

enum PersistentStreamPhase {
    NeedPoll(Box<PersistentPollState>),
    Emitting(VecDeque<CoreResult<ModelStreamEvent>>),
    Done,
}

fn build_persistent_event_stream(
    client: OpenAiClient,
    initial: OpenAiResponseObject,
    used_call_ids: BTreeSet<String>,
    poll_interval: Duration,
    max_polls: usize,
) -> ModelEventStream {
    let response_id = initial.id.clone();
    let last_status = initial.status;
    let initial_terminal = if initial.status.is_terminal() {
        Some(initial)
    } else {
        None
    };
    let guard = PersistentResponseGuard {
        client: client.clone(),
        response_id: response_id.clone(),
        finished: false,
        poll_failed: false,
    };
    let stream_start = Instant::now();
    let mut watchdog = StreamWatchdog::new(
        client.stream_watchdog_config.clone(),
        0,
        ThinkingLevel::Off,
        0,
    );
    watchdog.enter_phase(StreamWatchdogPhase::PersistentPolling, 0);
    let phase = PersistentStreamPhase::NeedPoll(Box::new(PersistentPollState {
        client,
        response_id,
        initial_terminal,
        used_call_ids,
        poll_interval,
        max_polls,
        polls_done: 0,
        last_status,
        guard,
        watchdog,
        stream_start,
    }));

    Box::pin(stream::unfold(phase, |phase| async move {
        match phase {
            PersistentStreamPhase::Done => None,
            PersistentStreamPhase::Emitting(mut queue) => {
                let next = queue.pop_front()?;
                let next_phase = if queue.is_empty() || next.is_err() {
                    PersistentStreamPhase::Done
                } else {
                    PersistentStreamPhase::Emitting(queue)
                };
                Some((next, next_phase))
            }
            PersistentStreamPhase::NeedPoll(mut state) => {
                if let Some(resp) = state.initial_terminal.take() {
                    state
                        .client
                        .record_background_finished(&resp.id, resp.status);
                    state.guard.mark_finished();
                    let mut queue: VecDeque<CoreResult<ModelStreamEvent>> =
                        response_object_to_stream_items(
                            &resp,
                            &state.used_call_ids,
                            state.client.auth.secret(),
                        )
                        .into();
                    let first = queue.pop_front()?;
                    let next_phase = if queue.is_empty() || first.is_err() {
                        PersistentStreamPhase::Done
                    } else {
                        PersistentStreamPhase::Emitting(queue)
                    };
                    return Some((first, next_phase));
                }

                if state.polls_done >= state.max_polls {
                    state.guard.mark_poll_failed();
                    return Some((
                        Err(CoreError::Model(format!(
                            "OpenAI background response '{}' did not reach a terminal state after {} polls (last status: {})",
                            state.response_id,
                            state.max_polls,
                            state.last_status.as_str()
                        ))),
                        PersistentStreamPhase::Done,
                    ));
                }

                if !state.poll_interval.is_zero() {
                    tokio::time::sleep(state.poll_interval).await;
                }

                let poll_res = state.client.get_response(&state.response_id).await;
                match poll_res {
                    Ok(resp) => {
                        state.polls_done += 1;
                        let status_changed = resp.status != state.last_status;
                        state.last_status = resp.status;
                        if resp.status.is_terminal() {
                            state
                                .client
                                .record_background_finished(&resp.id, resp.status);
                            state.guard.mark_finished();
                            let mut queue: VecDeque<CoreResult<ModelStreamEvent>> =
                                response_object_to_stream_items(
                                    &resp,
                                    &state.used_call_ids,
                                    state.client.auth.secret(),
                                )
                                .into();
                            let first = queue.pop_front()?;
                            let next_phase = if queue.is_empty() || first.is_err() {
                                PersistentStreamPhase::Done
                            } else {
                                PersistentStreamPhase::Emitting(queue)
                            };
                            Some((first, next_phase))
                        } else if state.polls_done >= state.max_polls {
                            state.guard.mark_poll_failed();
                            Some((
                                Err(CoreError::Model(format!(
                                    "OpenAI background response '{}' did not reach a terminal state after {} polls (last status: {})",
                                    state.response_id,
                                    state.max_polls,
                                    state.last_status.as_str()
                                ))),
                                PersistentStreamPhase::Done,
                            ))
                        } else {
                            let now_ms = state.stream_start.elapsed().as_millis() as u64;
                            state.watchdog.on_persistent_poll(now_ms, status_changed);
                            if let StreamWatchdogDecision::StallDetected {
                                phase,
                                idle_ms,
                                comment_only_ms,
                                would_abort: true,
                            } = state.watchdog.evaluate(now_ms)
                            {
                                state.guard.mark_poll_failed();
                                let err = format_openai_stall_error(
                                    &state.watchdog,
                                    phase,
                                    idle_ms,
                                    comment_only_ms,
                                );
                                return Some((Err(err), PersistentStreamPhase::Done));
                            }
                            let progress = ModelStreamEvent::StreamProgress {
                                phase: StreamWatchdogPhase::PersistentPolling,
                                wire_bytes_received: state.polls_done as u64,
                                is_comment_only: false,
                            };
                            Some((Ok(progress), PersistentStreamPhase::NeedPoll(state)))
                        }
                    }
                    Err(err) => {
                        state.guard.mark_poll_failed();
                        Some((Err(err), PersistentStreamPhase::Done))
                    }
                }
            }
        }
    }))
}

fn implied_event_phase(events: &[ModelStreamEvent]) -> Option<StreamWatchdogPhase> {
    events.iter().rev().find_map(|ev| match ev {
        ModelStreamEvent::ThoughtDelta { .. } => Some(StreamWatchdogPhase::StreamingThinking),
        ModelStreamEvent::TextDelta { .. } => Some(StreamWatchdogPhase::StreamingContent),
        ModelStreamEvent::ToolCall(_) => Some(StreamWatchdogPhase::StreamingToolCallArgs),
        ModelStreamEvent::ExecutableCode { .. } | ModelStreamEvent::CodeExecutionResult { .. } => {
            Some(StreamWatchdogPhase::ServerToolInProgress)
        }
        ModelStreamEvent::Done { .. } => Some(StreamWatchdogPhase::Idle),
        ModelStreamEvent::Usage(_) | ModelStreamEvent::StreamProgress { .. } => None,
    })
}

fn format_openai_stall_error(
    watchdog: &StreamWatchdog,
    phase: StreamWatchdogPhase,
    idle_ms: u64,
    comment_only_ms: u64,
) -> CoreError {
    let budget_ms = watchdog.phase_budget_ms(phase).unwrap_or(0);
    let effective_comment_cap = watchdog.config().comment_only_cap_ms.max(budget_ms);
    if comment_only_ms >= effective_comment_cap {
        CoreError::Model(format!(
            "OpenAI provider stream stalled in {phase:?} (comment-only keepalive cap {effective_comment_cap}ms exceeded after {comment_only_ms}ms)"
        ))
    } else {
        CoreError::Model(format!(
            "OpenAI provider stream stalled in {phase:?} after {idle_ms}ms wire silence (budget {budget_ms}ms)"
        ))
    }
}

struct SseStreamState {
    bytes_stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    parser: SseParser,
    converter: ResponsesStreamConverter,
    pending: VecDeque<CoreResult<ModelStreamEvent>>,
    finished: bool,
    secret_to_redact: String,
    wire_bytes_received: u64,
    progress_emit_interval: Duration,
    last_progress_emit: Option<Instant>,
    last_progress_phase: Option<StreamWatchdogPhase>,
    last_progress_was_comment: bool,
    watchdog: StreamWatchdog,
    stream_start: Instant,
}

impl SseStreamState {
    fn now_ms(&self) -> u64 {
        self.stream_start.elapsed().as_millis() as u64
    }

    fn emit_progress_now(&mut self, phase: StreamWatchdogPhase, is_comment_only: bool) {
        self.last_progress_emit = Some(Instant::now());
        self.last_progress_phase = Some(phase);
        self.last_progress_was_comment = is_comment_only;
        self.pending.push_back(Ok(ModelStreamEvent::StreamProgress {
            phase,
            wire_bytes_received: self.wire_bytes_received,
            is_comment_only,
        }));
    }

    fn maybe_emit_progress(&mut self, phase: StreamWatchdogPhase, is_comment_only: bool) {
        let now = Instant::now();
        let should_emit = match self.last_progress_emit {
            None => true,
            Some(last) => {
                self.last_progress_phase != Some(phase)
                    || self.last_progress_was_comment != is_comment_only
                    || now.saturating_duration_since(last) >= self.progress_emit_interval
            }
        };
        if should_emit {
            self.emit_progress_now(phase, is_comment_only);
        }
    }

    fn check_watchdog_abort(&mut self, now_ms: u64) -> Option<CoreError> {
        let decision = self.watchdog.evaluate(now_ms);
        if let StreamWatchdogDecision::StallDetected {
            phase,
            idle_ms,
            comment_only_ms,
            would_abort: true,
        } = decision
        {
            return Some(format_openai_stall_error(
                &self.watchdog,
                phase,
                idle_ms,
                comment_only_ms,
            ));
        }
        None
    }

    fn ingest_frames(&mut self, frames: Vec<SseFrame>) {
        for frame in frames {
            match frame {
                SseFrame::Done => {
                    let now_ms = self.now_ms();
                    match self.converter.finish_on_done() {
                        Ok(Some(done_event)) => {
                            self.watchdog.on_stream_event(&done_event, now_ms);
                            self.pending.push_back(Ok(done_event));
                        }
                        Ok(None) => {}
                        Err(err) => self.pending.push_back(Err(err)),
                    }
                    self.finished = true;
                    break;
                }
                SseFrame::Comment(_) => {
                    let phase = self.converter.current_phase();
                    let now_ms = self.now_ms();
                    self.watchdog
                        .on_wire_comment(self.wire_bytes_received, now_ms);
                    if let Some(err) = self.check_watchdog_abort(now_ms) {
                        self.pending.push_back(Err(err));
                        self.finished = true;
                        break;
                    }
                    self.maybe_emit_progress(phase, true);
                }
                SseFrame::Event { event, data } => {
                    match self.converter.push_sse_event(
                        event.as_deref(),
                        &data,
                        &self.secret_to_redact,
                    ) {
                        Ok(events) => {
                            let converter_phase = self.converter.current_phase();
                            let now_ms = self.now_ms();
                            let terminal_err = self.converter.take_terminal_error();
                            if events.is_empty() {
                                if terminal_err.is_none() {
                                    self.watchdog.on_stream_event(
                                        &ModelStreamEvent::StreamProgress {
                                            phase: converter_phase,
                                            wire_bytes_received: self.wire_bytes_received,
                                            is_comment_only: false,
                                        },
                                        now_ms,
                                    );
                                    self.maybe_emit_progress(converter_phase, false);
                                }
                            } else {
                                // Feed semantic events to the watchdog in exact wire frame order
                                // BEFORE any subsequent frame (e.g. a trailing `SseFrame::Comment`
                                // in the same TCP chunk) is evaluated.
                                for ev in &events {
                                    self.watchdog.on_stream_event(ev, now_ms);
                                }
                                let implied = implied_event_phase(&events);
                                self.pending.extend(events.into_iter().map(Ok));
                                if terminal_err.is_none() {
                                    let phase_diverged = match implied {
                                        Some(implied_phase) => implied_phase != converter_phase,
                                        None => self.last_progress_phase != Some(converter_phase),
                                    };
                                    if phase_diverged {
                                        self.watchdog.on_stream_event(
                                            &ModelStreamEvent::StreamProgress {
                                                phase: converter_phase,
                                                wire_bytes_received: self.wire_bytes_received,
                                                is_comment_only: false,
                                            },
                                            now_ms,
                                        );
                                        self.emit_progress_now(converter_phase, false);
                                    } else {
                                        self.last_progress_was_comment = false;
                                        self.last_progress_phase = Some(converter_phase);
                                    }
                                }
                            }
                            if let Some(err) = terminal_err {
                                self.pending.push_back(Err(err));
                                self.finished = true;
                                break;
                            }
                            if self.converter.is_done() {
                                self.finished = true;
                                break;
                            }
                        }
                        Err(err) => {
                            self.pending.push_back(Err(err));
                            self.finished = true;
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn build_sse_event_stream(
    response: reqwest::Response,
    secret_to_redact: String,
    used_call_ids: BTreeSet<String>,
    progress_emit_interval: Duration,
    watchdog: StreamWatchdog,
    stream_start: Instant,
) -> ModelEventStream {
    let state = SseStreamState {
        bytes_stream: Box::pin(response.bytes_stream()),
        parser: SseParser::new(),
        converter: ResponsesStreamConverter::with_used_call_ids(used_call_ids),
        pending: VecDeque::new(),
        finished: false,
        secret_to_redact,
        wire_bytes_received: 0,
        progress_emit_interval,
        last_progress_emit: None,
        last_progress_phase: None,
        last_progress_was_comment: false,
        watchdog,
        stream_start,
    };

    Box::pin(stream::unfold(state, |mut state| async move {
        loop {
            if let Some(item) = state.pending.pop_front() {
                match item {
                    Ok(ev) => return Some((Ok(ev), state)),
                    Err(err) => {
                        state.finished = true;
                        return Some((Err(err), state));
                    }
                }
            }
            if state.finished {
                return None;
            }

            let next_chunk = if state.watchdog.config().enforcement == WatchdogEnforcement::Enforce
                && let Some(deadline_ms) = state.watchdog.next_deadline_ms()
            {
                let deadline = state.stream_start + Duration::from_millis(deadline_ms);
                tokio::select! {
                    biased;
                    chunk = state.bytes_stream.next() => chunk,
                    () = tokio::time::sleep_until(deadline) => {
                        let eval_now = state.now_ms().max(deadline_ms);
                        if let Some(err) = state.check_watchdog_abort(eval_now) {
                            state.finished = true;
                            return Some((Err(err), state));
                        }
                        continue;
                    }
                }
            } else {
                state.bytes_stream.next().await
            };

            match next_chunk {
                Some(Ok(chunk)) => {
                    state.wire_bytes_received =
                        state.wire_bytes_received.saturating_add(chunk.len() as u64);
                    match state.parser.push_bytes(&chunk) {
                        Ok(frames) => {
                            if frames.is_empty() && !chunk.is_empty() {
                                let phase = state.converter.current_phase();
                                let now_ms = state.now_ms();
                                if state.parser.has_pending_event_data() {
                                    // Partial multi-chunk SSE event still accumulating: record
                                    // genuine wire progress so large payloads never false-abort.
                                    state.watchdog.on_stream_event(
                                        &ModelStreamEvent::StreamProgress {
                                            phase,
                                            wire_bytes_received: state.wire_bytes_received,
                                            is_comment_only: false,
                                        },
                                        now_ms,
                                    );
                                    state.maybe_emit_progress(phase, false);
                                } else {
                                    // Blank-line keepalive (`\n` / `\r\n`), split `:` comment
                                    // chunk, or incomplete BOM: count strictly as comment-only
                                    // liveness so `comment_only_cap_ms` cannot be defeated.
                                    state
                                        .watchdog
                                        .on_wire_comment(state.wire_bytes_received, now_ms);
                                    if let Some(err) = state.check_watchdog_abort(now_ms) {
                                        state.pending.push_back(Err(err));
                                        state.finished = true;
                                    } else {
                                        state.maybe_emit_progress(phase, true);
                                    }
                                }
                            } else {
                                state.ingest_frames(frames);
                            }
                        }
                        Err(err) => {
                            state.finished = true;
                            return Some((Err(err), state));
                        }
                    }
                }
                Some(Err(err)) => {
                    state.finished = true;
                    let safe =
                        redact_secret(&err.without_url().to_string(), &state.secret_to_redact);
                    return Some((
                        Err(CoreError::Model(format!("OpenAI SSE stream error: {safe}"))),
                        state,
                    ));
                }
                None => {
                    match state.parser.finish() {
                        Ok(frames) => state.ingest_frames(frames),
                        Err(err) => {
                            state.finished = true;
                            return Some((Err(err), state));
                        }
                    }
                    if !state.finished {
                        let now_ms = state.now_ms();
                        match state.converter.finish_on_eof() {
                            Ok(Some(done_event)) => {
                                state.watchdog.on_stream_event(&done_event, now_ms);
                                state.pending.push_back(Ok(done_event));
                            }
                            Ok(None) => {}
                            Err(err) => state.pending.push_back(Err(err)),
                        }
                        state.finished = true;
                    }
                }
            }
        }
    }))
}

async fn read_bounded_bytes(
    response: reqwest::Response,
    max_bytes: usize,
    secret: &str,
    context: &str,
    timeout: Duration,
) -> CoreResult<Vec<u8>> {
    let read_fut = async {
        let mut collected = Vec::new();
        let mut body = response.bytes_stream();
        while let Some(chunk_res) = body.next().await {
            let chunk = chunk_res.map_err(|err| {
                let safe = redact_secret(&err.without_url().to_string(), secret);
                CoreError::Model(format!("failed reading {context} response body: {safe}"))
            })?;
            if collected.len().saturating_add(chunk.len()) > max_bytes {
                return Err(CoreError::Model(format!(
                    "{context} response exceeded maximum allowed size ({max_bytes} bytes)"
                )));
            }
            collected.extend_from_slice(&chunk);
        }
        Ok(collected)
    };
    tokio::time::timeout(timeout, read_fut).await.map_err(|_| {
        CoreError::Model(format!(
            "timed out reading {context} response body after {}ms",
            timeout.as_millis() as u64
        ))
    })?
}

async fn read_json_response<T: DeserializeOwned>(
    response: reqwest::Response,
    secret: &str,
    context: &str,
    timeout: Duration,
) -> CoreResult<T> {
    let bytes =
        read_bounded_bytes(response, MAX_JSON_RESPONSE_BYTES, secret, context, timeout).await?;
    serde_json::from_slice(&bytes).map_err(|err| {
        let safe = redact_secret(&err.to_string(), secret);
        CoreError::Model(format!("failed to parse {context} JSON response: {safe}"))
    })
}

async fn read_sanitized_error_body(
    response: reqwest::Response,
    secret: &str,
    timeout: Duration,
) -> String {
    let mut collected = Vec::new();
    let mut timed_out = false;
    let read_fut = async {
        let mut body = response.bytes_stream();
        while let Some(chunk_res) = body.next().await {
            match chunk_res {
                Ok(chunk) => {
                    let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(collected.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    collected.extend_from_slice(&chunk[..take]);
                }
                Err(_) => break,
            }
        }
    };
    if tokio::time::timeout(timeout, read_fut).await.is_err() {
        timed_out = true;
    }

    let raw = String::from_utf8_lossy(&collected);
    let summary = serde_json::from_str::<WireApiErrorEnvelope>(&raw)
        .map(|env| env.error.format_summary())
        .unwrap_or_else(|_| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                if timed_out {
                    format!(
                        "timed out reading error response body after {}ms",
                        timeout.as_millis() as u64
                    )
                } else {
                    "empty response body".to_owned()
                }
            } else {
                trimmed.to_owned()
            }
        });
    redact_secret(&summary, secret)
}

fn classify_http_error(status: StatusCode, summary: &str) -> String {
    let kind = match status.as_u16() {
        400 => "bad request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not found",
        429 => "rate limited",
        500..=599 => "server error",
        _ => "HTTP error",
    };
    format!("OpenAI API {kind} (HTTP {}): {summary}", status.as_u16())
}
