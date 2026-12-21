//! Streaming Gemini `ModelClient` implementation with retry/backoff and error classification (ADR 0009, PR-07, PR-08).

use std::collections::{BTreeSet, VecDeque};
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    StreamWatchdog, StreamWatchdogConfig, StreamWatchdogDecision, WatchdogEnforcement,
    estimate_prompt_tokens,
};
use epsilon_proto::StreamWatchdogPhase;
use futures::{Stream, StreamExt, stream};
use reqwest::header::{ACCEPT, CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use tracing::{debug, warn};
use url::Url;

use crate::auth::{GeminiAuth, QUOTA_PROJECT_HEADER, redact_secret, redact_secrets};
use crate::sse::{SseFrame, SseParser};
use crate::wire::{
    GenerateContentRequest, StreamChunkConverter, WireApiErrorEnvelope, collect_request_call_ids,
    parse_sse_json_chunk,
};

/// Maximum number of bytes read from an HTTP error body for diagnostic reporting.
const MAX_ERROR_BODY_BYTES: usize = 4096;

/// Maximum number of bytes read from a single Gemini REST JSON response body (16 MiB).
const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default bounded read timeout for non-streaming Gemini REST JSON response bodies.
const DEFAULT_REST_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Configurable retry policy for transient Gemini HTTP and transport errors (proposed operational defaults).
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

/// Typed HTTP/TLS transport keepalive and connection-establishment settings for [`GeminiClient`]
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
            rest_read_timeout: DEFAULT_REST_READ_TIMEOUT,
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

/// Native direct Gemini REST/SSE client implementing `epsilon_core::ModelClient` (ADR 0009).
#[derive(Debug, Clone)]
pub struct GeminiClient {
    auth: GeminiAuth,
    http: reqwest::Client,
    retry_policy: RetryPolicy,
    transport_config: HttpTransportConfig,
    stream_watchdog_config: StreamWatchdogConfig,
    base_url_override: Option<String>,
}

impl GeminiClient {
    /// Construct a new `GeminiClient` using `reqwest` with `rustls` TLS, redirects disabled,
    /// HTTP/2 PING keepalives, TCP keepalive, and NO global total-request timeout (`AP-2`).
    pub fn new(auth: GeminiAuth) -> CoreResult<Self> {
        Self::with_transport_config(auth, HttpTransportConfig::default())
    }

    /// Construct a new `GeminiClient` with explicit [`HttpTransportConfig`] settings.
    pub fn with_transport_config(
        auth: GeminiAuth,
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
        })
    }

    /// Construct a `GeminiClient` from environment variables (`GEMINI_API_KEY` or Vertex AI env vars).
    pub fn from_env() -> CoreResult<Self> {
        Self::new(GeminiAuth::from_env()?)
    }

    /// Construct a `GeminiClient` with an explicit preconfigured `reqwest::Client`.
    pub fn with_http_client(auth: GeminiAuth, http: reqwest::Client) -> Self {
        Self {
            auth,
            http,
            retry_policy: RetryPolicy::default(),
            transport_config: HttpTransportConfig::default(),
            stream_watchdog_config: StreamWatchdogConfig::from_env_lookup(|k| {
                std::env::var(k).ok()
            }),
            base_url_override: None,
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

    /// Override the base URL for all requests (including Vertex AI against local mock servers).
    pub fn with_base_url_override(mut self, base_url: impl Into<String>) -> Self {
        self.base_url_override = Some(base_url.into());
        self
    }

    /// Access the configured authentication mode (secrets redacted in `Debug`).
    pub fn auth(&self) -> &GeminiAuth {
        &self.auth
    }

    /// Access the configured retry policy.
    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.retry_policy
    }

    /// Access the configured HTTP/TLS transport settings.
    pub fn transport_config(&self) -> &HttpTransportConfig {
        &self.transport_config
    }

    /// Access the configured stream stall watchdog settings.
    pub fn stream_watchdog_config(&self) -> &StreamWatchdogConfig {
        &self.stream_watchdog_config
    }

    pub(crate) fn base_url_override(&self) -> Option<&str> {
        self.base_url_override.as_deref()
    }

    /// Execute a Gemini REST HTTP request with auth headers, optional `x-goog-user-project`,
    /// single 401 ADC token refresh retry, optional transient retry policy (`GET` reads only),
    /// and secret redaction on all errors.
    pub(crate) async fn execute_rest_request(
        &self,
        method: Method,
        url: Url,
        extra_headers: &[(&str, String)],
        body: Option<Bytes>,
        allow_transient_retries: bool,
    ) -> CoreResult<(reqwest::Response, String)> {
        self.execute_rest_request_with_redactions(
            method,
            url,
            extra_headers,
            body,
            allow_transient_retries,
            &[],
        )
        .await
    }

    /// Execute a Gemini REST HTTP request while also redacting caller-supplied `extra_secrets`
    /// (such as query tokens carried by resumable upload URLs) from all error messages and logs.
    pub(crate) async fn execute_rest_request_with_redactions(
        &self,
        method: Method,
        url: Url,
        extra_headers: &[(&str, String)],
        body: Option<Bytes>,
        allow_transient_retries: bool,
        extra_secrets: &[String],
    ) -> CoreResult<(reqwest::Response, String)> {
        let mut attempt = 0usize;
        let mut auth_refreshed = false;
        let log_url = sanitize_url_for_log(&url);

        loop {
            let auth_header = self.auth.resolve_header().await?;
            debug!(
                attempt,
                auth_refreshed,
                method = %method,
                url = %log_url,
                "sending Gemini REST request"
            );

            let mut request_builder = self
                .http
                .request(method.clone(), url.clone())
                .header(auth_header.header_name, &auth_header.header_value);
            if let Some(ref quota_project) = auth_header.quota_project {
                request_builder = request_builder.header(QUOTA_PROJECT_HEADER, quota_project);
            }
            for (name, value) in extra_headers {
                request_builder = request_builder.header(*name, value);
            }
            if let Some(ref bytes) = body {
                request_builder = request_builder.body(bytes.clone());
            }

            let rest_timeout = self.transport_config.rest_read_timeout;
            let response = match tokio::time::timeout(rest_timeout, request_builder.send()).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) => {
                    let retryable =
                        allow_transient_retries && (err.is_connect() || err.is_timeout());
                    let safe_err = redact_secrets(
                        &err.without_url().to_string(),
                        &auth_header.secret_to_redact,
                        extra_secrets,
                    );
                    if retryable && attempt < self.retry_policy.max_retries {
                        let delay = self.retry_policy.delay_for_attempt(attempt, None);
                        warn!(
                            attempt,
                            method = %method,
                            delay_ms = delay.as_millis() as u64,
                            error = %safe_err,
                            "retryable Gemini REST transport error"
                        );
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(CoreError::Model(format!(
                        "Gemini transport error: {safe_err}"
                    )));
                }
                Err(_) => {
                    let timeout_ms = rest_timeout.as_millis() as u64;
                    if allow_transient_retries && attempt < self.retry_policy.max_retries {
                        let delay = self.retry_policy.delay_for_attempt(attempt, None);
                        warn!(
                            attempt,
                            method = %method,
                            delay_ms = delay.as_millis() as u64,
                            timeout_ms,
                            "retryable Gemini REST header timeout"
                        );
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(CoreError::Model(format!(
                        "Gemini transport timeout waiting for REST response headers after {timeout_ms}ms"
                    )));
                }
            };

            let status = response.status();
            if status.is_success() {
                return Ok((response, auth_header.secret_to_redact));
            }

            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let error_summary = read_sanitized_error_body(
                response,
                &auth_header.secret_to_redact,
                extra_secrets,
                self.transport_config.error_body_read_timeout,
            )
            .await;

            if status == StatusCode::UNAUTHORIZED
                && !auth_refreshed
                && self
                    .auth
                    .invalidate_on_unauthorized(&auth_header.secret_to_redact)
                    .await
            {
                auth_refreshed = true;
                warn!(
                    attempt,
                    method = %method,
                    "Gemini REST API returned 401 Unauthorized; invalidated cached bearer token and retrying once"
                );
                continue;
            }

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
                    "retryable Gemini REST HTTP error"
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

/// Return a URL string with query parameters and fragments stripped so query tokens never hit logs.
fn sanitize_url_for_log(url: &Url) -> String {
    let mut safe = url.clone();
    safe.set_query(None);
    safe.set_fragment(None);
    safe.to_string()
}

pub(crate) async fn read_bounded_bytes_with_redactions(
    response: reqwest::Response,
    max_bytes: usize,
    secret: &str,
    extra_secrets: &[String],
    context: &str,
    timeout: Duration,
) -> CoreResult<Vec<u8>> {
    read_bounded_bytes_with_timeout(response, max_bytes, secret, extra_secrets, context, timeout)
        .await
}

pub(crate) async fn read_bounded_bytes_with_timeout(
    response: reqwest::Response,
    max_bytes: usize,
    secret: &str,
    extra_secrets: &[String],
    context: &str,
    timeout: Duration,
) -> CoreResult<Vec<u8>> {
    let read_fut = async {
        let mut collected = Vec::new();
        let mut body = response.bytes_stream();
        while let Some(chunk_res) = body.next().await {
            let chunk = chunk_res.map_err(|err| {
                let safe = redact_secrets(&err.without_url().to_string(), secret, extra_secrets);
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

impl GeminiClient {
    pub(crate) async fn read_json_response<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
        secret: &str,
        context: &str,
    ) -> CoreResult<T> {
        self.read_json_response_with_redactions(response, secret, &[], context)
            .await
    }

    pub(crate) async fn read_json_response_with_redactions<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
        secret: &str,
        extra_secrets: &[String],
        context: &str,
    ) -> CoreResult<T> {
        let bytes = read_bounded_bytes_with_redactions(
            response,
            MAX_JSON_RESPONSE_BYTES,
            secret,
            extra_secrets,
            context,
            self.transport_config.rest_read_timeout,
        )
        .await?;
        serde_json::from_slice(&bytes).map_err(|err| {
            let safe = redact_secrets(&err.to_string(), secret, extra_secrets);
            CoreError::Model(format!("failed to parse {context} JSON response: {safe}"))
        })
    }
}

pub(crate) fn append_pagination_query(
    url: &mut Url,
    page_size: Option<u32>,
    page_token: Option<&str>,
) -> CoreResult<()> {
    if let Some(size) = page_size {
        if size == 0 {
            return Err(CoreError::Model(
                "invalid pagination parameter: page_size must be greater than 0".to_owned(),
            ));
        }
        url.query_pairs_mut()
            .append_pair("pageSize", &size.to_string());
    }
    if let Some(token) = page_token {
        if token.trim().is_empty() {
            return Err(CoreError::Model(
                "invalid pagination parameter: page_token must not be empty".to_owned(),
            ));
        }
        url.query_pairs_mut().append_pair("pageToken", token);
    }
    Ok(())
}

#[async_trait]
impl ModelClient for GeminiClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let wire_request = GenerateContentRequest::from_model_request(&req)?;
        let used_call_ids = collect_request_call_ids(&req);
        let est_prompt_tokens = estimate_prompt_tokens(&req);
        let thinking_level = req.model.thinking_level;
        let endpoint = self
            .auth
            .stream_endpoint_url(&req.model.model, self.base_url_override.as_deref())?;
        let payload = serde_json::to_vec(&wire_request).map_err(|err| {
            CoreError::Model(format!("failed to serialize Gemini request body: {err}"))
        })?;

        let mut attempt = 0usize;
        let mut auth_refreshed = false;
        let log_endpoint = sanitize_url_for_log(&endpoint);
        loop {
            let auth_header = self.auth.resolve_header().await?;
            debug!(
                attempt,
                auth_refreshed,
                model = %req.model.model,
                endpoint = %log_endpoint,
                "sending Gemini streamGenerateContent request"
            );

            let mut request_builder = self
                .http
                .post(endpoint.clone())
                .header(ACCEPT, "text/event-stream")
                .header(CONTENT_TYPE, "application/json")
                .header(auth_header.header_name, &auth_header.header_value);
            if let Some(ref quota_project) = auth_header.quota_project {
                request_builder = request_builder.header(QUOTA_PROJECT_HEADER, quota_project);
            }

            let stream_start = Instant::now();
            let mut watchdog = StreamWatchdog::new(
                self.stream_watchdog_config.clone(),
                est_prompt_tokens,
                thinking_level,
                0,
            );
            watchdog.enter_phase(StreamWatchdogPhase::AwaitingFirstByte, 0);

            let send_fut = request_builder.body(payload.clone()).send();
            let send_result = if self.stream_watchdog_config.enforcement
                == WatchdogEnforcement::Enforce
            {
                let ttft_budget_ms = watchdog.ttft_budget_ms();
                match tokio::time::timeout(Duration::from_millis(ttft_budget_ms), send_fut).await {
                    Ok(res) => res,
                    Err(_) => {
                        return Err(CoreError::Model(format!(
                            "Gemini provider stream stalled in AwaitingFirstByte (timeout waiting for response headers after {ttft_budget_ms}ms)"
                        )));
                    }
                }
            } else {
                send_fut.await
            };

            let response = match send_result {
                Ok(resp) => resp,
                Err(err) => {
                    let retryable = err.is_connect() || err.is_timeout();
                    let safe_err = redact_secret(
                        &err.without_url().to_string(),
                        &auth_header.secret_to_redact,
                    );
                    if retryable && attempt < self.retry_policy.max_retries {
                        let delay = self.retry_policy.delay_for_attempt(attempt, None);
                        warn!(
                            attempt,
                            delay_ms = delay.as_millis() as u64,
                            error = %safe_err,
                            "retryable Gemini transport error"
                        );
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(CoreError::Model(format!(
                        "Gemini transport error: {safe_err}"
                    )));
                }
            };

            let status = response.status();
            if status.is_success() {
                let now_ms = stream_start.elapsed().as_millis() as u64;
                watchdog.on_headers_received(now_ms);
                return Ok(build_event_stream(
                    response,
                    auth_header.secret_to_redact,
                    used_call_ids,
                    self.transport_config.progress_emit_interval,
                    watchdog,
                    stream_start,
                ));
            }

            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            let error_summary = read_sanitized_error_body(
                response,
                &auth_header.secret_to_redact,
                &[],
                self.transport_config.error_body_read_timeout,
            )
            .await;

            if status == StatusCode::UNAUTHORIZED
                && !auth_refreshed
                && self
                    .auth
                    .invalidate_on_unauthorized(&auth_header.secret_to_redact)
                    .await
            {
                auth_refreshed = true;
                warn!(
                    attempt,
                    "Gemini API returned 401 Unauthorized; invalidated cached bearer token and retrying once"
                );
                continue;
            }

            let retryable = is_retryable_status(status);
            if retryable && attempt < self.retry_policy.max_retries {
                let delay = self.retry_policy.delay_for_attempt(attempt, retry_after);
                warn!(
                    attempt,
                    status = status.as_u16(),
                    delay_ms = delay.as_millis() as u64,
                    "retryable Gemini HTTP error"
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

async fn read_sanitized_error_body(
    response: reqwest::Response,
    secret: &str,
    extra_secrets: &[String],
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
    redact_secrets(&summary, secret, extra_secrets)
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
    format!("Gemini API {kind} (HTTP {}): {summary}", status.as_u16())
}

struct SseStreamState {
    bytes_stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    parser: SseParser,
    converter: StreamChunkConverter,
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

fn implied_event_phase(events: &[ModelStreamEvent]) -> Option<StreamWatchdogPhase> {
    events.iter().rev().find_map(|ev| match ev {
        ModelStreamEvent::ThoughtDelta { .. } => Some(StreamWatchdogPhase::StreamingThinking),
        ModelStreamEvent::TextDelta { .. } => Some(StreamWatchdogPhase::StreamingContent),
        ModelStreamEvent::ToolCall(_) => Some(StreamWatchdogPhase::StreamingToolCallArgs),
        ModelStreamEvent::Done { .. } => Some(StreamWatchdogPhase::Idle),
        ModelStreamEvent::Usage(_) | ModelStreamEvent::StreamProgress { .. } => None,
    })
}

fn format_gemini_stall_error(
    watchdog: &StreamWatchdog,
    phase: StreamWatchdogPhase,
    idle_ms: u64,
    comment_only_ms: u64,
) -> CoreError {
    let budget_ms = watchdog.phase_budget_ms(phase).unwrap_or(0);
    let effective_comment_cap = watchdog.config().comment_only_cap_ms.max(budget_ms);
    if comment_only_ms >= effective_comment_cap {
        CoreError::Model(format!(
            "Gemini provider stream stalled in {phase:?} (comment-only keepalive cap {effective_comment_cap}ms exceeded after {comment_only_ms}ms)"
        ))
    } else {
        CoreError::Model(format!(
            "Gemini provider stream stalled in {phase:?} after {idle_ms}ms wire silence (budget {budget_ms}ms)"
        ))
    }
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
            return Some(format_gemini_stall_error(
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
                    let finished = self.converter.finish();
                    if let Ok(ref ev) = finished {
                        self.watchdog.on_stream_event(ev, now_ms);
                    }
                    self.pending.push_back(finished);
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
                SseFrame::Event { data, .. } => {
                    match parse_sse_json_chunk(&data, &self.secret_to_redact)
                        .and_then(|chunk| self.converter.push_chunk(chunk))
                    {
                        Ok(events) => {
                            let converter_phase = self.converter.current_phase();
                            let now_ms = self.now_ms();
                            if events.is_empty() {
                                self.watchdog.on_stream_event(
                                    &ModelStreamEvent::StreamProgress {
                                        phase: converter_phase,
                                        wire_bytes_received: self.wire_bytes_received,
                                        is_comment_only: false,
                                    },
                                    now_ms,
                                );
                                self.maybe_emit_progress(converter_phase, false);
                            } else {
                                // Feed semantic events to the watchdog in exact wire frame order
                                // BEFORE any subsequent frame (e.g. a trailing `SseFrame::Comment`
                                // in the same TCP chunk) is evaluated.
                                for ev in &events {
                                    self.watchdog.on_stream_event(ev, now_ms);
                                }
                                let implied = implied_event_phase(&events);
                                self.pending.extend(events.into_iter().map(Ok));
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

fn build_event_stream(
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
        converter: StreamChunkConverter::with_used_call_ids(used_call_ids),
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
                        Err(CoreError::Model(format!("Gemini SSE stream error: {safe}"))),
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
                        let finished = state.converter.finish();
                        if let Ok(ref ev) = finished {
                            state.watchdog.on_stream_event(ev, now_ms);
                        }
                        state.pending.push_back(finished);
                        state.finished = true;
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_url_for_log_strips_query_and_fragment() {
        let url = Url::parse(
            "https://generativelanguage.googleapis.com/upload/v1beta/files?upload_id=SECRET_UPLOAD_TOKEN&key=SECRET#frag",
        )
        .expect("parse url");
        let safe = sanitize_url_for_log(&url);
        assert_eq!(
            safe,
            "https://generativelanguage.googleapis.com/upload/v1beta/files"
        );
        assert!(!safe.contains("SECRET_UPLOAD_TOKEN"));
        assert!(!safe.contains("frag"));
    }
}
