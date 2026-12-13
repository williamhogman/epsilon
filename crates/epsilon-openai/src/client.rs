//! Native OpenAI Responses API (`/v1/responses`) client implementing `epsilon_core::ModelClient`,
//! SSE streaming, Persistent mode background polling/resume, retry/backoff, and strict secret
//! redaction (`[D46]`, `[D48]`, `[D51]`, `PR-08`).

use std::collections::{BTreeSet, VecDeque};
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use epsilon_core::{
    CoreError, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
};
use futures::{Stream, StreamExt, stream};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use url::Url;

use crate::auth::{OpenAiAuth, redact_secret, sanitize_url_for_log, validate_response_id};
use crate::sse::{SseFrame, SseParser};
use crate::wire::{
    OpenAiResponseObject, RequestMode, ResponseStatus, ResponsesRequest, ResponsesStreamConverter,
    WireApiErrorEnvelope, collect_request_call_ids, response_object_to_events,
};

/// Maximum number of bytes read from an HTTP error body for diagnostic reporting.
const MAX_ERROR_BODY_BYTES: usize = 4096;

/// Maximum number of bytes read from a single OpenAI REST JSON response body (16 MiB).
const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default poll interval for Persistent / background mode responses (proposed operational default).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default maximum poll attempts for Persistent / background mode responses (proposed operational default).
pub const DEFAULT_MAX_POLLS: usize = 1800;

/// Handle returned by [`OpenAiClient::create_background_response`] for persisted polling and resume (`[D48]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundResponseHandle {
    pub response_id: String,
    pub status: ResponseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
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

/// Native direct OpenAI Responses API client implementing `epsilon_core::ModelClient` (`[D46]`, `[D48]`, `[D51]`).
#[derive(Debug, Clone)]
pub struct OpenAiClient {
    auth: OpenAiAuth,
    http: reqwest::Client,
    retry_policy: RetryPolicy,
    base_url_override: Option<String>,
    poll_interval: Duration,
    max_polls: usize,
}

impl OpenAiClient {
    /// Construct a new `OpenAiClient` using `reqwest` with `rustls` TLS and redirects disabled.
    pub fn new(auth: OpenAiAuth) -> CoreResult<Self> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| CoreError::Model(format!("failed to initialize HTTP client: {err}")))?;
        Ok(Self {
            auth,
            http,
            retry_policy: RetryPolicy::default(),
            base_url_override: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_polls: DEFAULT_MAX_POLLS,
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
            base_url_override: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_polls: DEFAULT_MAX_POLLS,
        }
    }

    /// Override the retry/backoff policy.
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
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

    /// Create a Persistent / background OpenAI response (`POST /v1/responses` with `background: true`,
    /// `store: true`, and `reasoning.effort` strictly omitted, `[D48]`).
    ///
    /// Does NOT blindly retry non-idempotent POST creation on transient errors.
    pub async fn create_background_response(
        &self,
        req: &ModelRequest,
    ) -> CoreResult<BackgroundResponseHandle> {
        let obj = self.create_background_response_object(req).await?;
        Ok(BackgroundResponseHandle {
            response_id: obj.id,
            status: obj.status,
            model: obj.model,
        })
    }

    async fn create_background_response_object(
        &self,
        req: &ModelRequest,
    ) -> CoreResult<OpenAiResponseObject> {
        let wire_request = ResponsesRequest::for_background(req)?;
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
            )
            .await?;

        let obj: OpenAiResponseObject =
            read_json_response(response, self.auth.secret(), "OpenAI background response").await?;
        obj.validated_id()?;
        Ok(obj)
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
            )
            .await?;
        let obj: OpenAiResponseObject =
            read_json_response(response, self.auth.secret(), "OpenAI get response").await?;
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
            .execute_request(Method::POST, url, "application/json", None, false)
            .await?;
        let obj: OpenAiResponseObject =
            read_json_response(response, self.auth.secret(), "OpenAI cancel response").await?;
        obj.validated_id()?;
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

    async fn execute_request(
        &self,
        method: Method,
        url: Url,
        accept: &'static str,
        body: Option<Bytes>,
        allow_transient_retries: bool,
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

            let response = match builder.send().await {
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
            let error_summary = read_sanitized_error_body(response, secret).await;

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

        let wire_request =
            ResponsesRequest::from_model_request_with_mode(&req, RequestMode::Streaming)?;
        let url = self.auth.responses_url(self.base_url_override.as_deref())?;
        let payload = serde_json::to_vec(&wire_request).map_err(|err| {
            CoreError::Model(format!("failed to serialize OpenAI request body: {err}"))
        })?;

        let response = self
            .execute_request(
                Method::POST,
                url,
                "text/event-stream",
                Some(Bytes::from(payload)),
                true, // Safe transient retry before any SSE stream events are emitted.
            )
            .await?;

        Ok(build_sse_event_stream(
            response,
            self.auth.secret().to_owned(),
            used_call_ids,
        ))
    }
}

struct PersistentPollState {
    client: OpenAiClient,
    initial: OpenAiResponseObject,
    used_call_ids: BTreeSet<String>,
    poll_interval: Duration,
    max_polls: usize,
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
    let phase = PersistentStreamPhase::NeedPoll(Box::new(PersistentPollState {
        client,
        initial,
        used_call_ids,
        poll_interval,
        max_polls,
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
            PersistentStreamPhase::NeedPoll(state) => {
                let PersistentPollState {
                    client,
                    initial,
                    used_call_ids,
                    poll_interval,
                    max_polls,
                } = *state;
                let terminal = if initial.status.is_terminal() {
                    Ok(initial)
                } else {
                    if !poll_interval.is_zero() {
                        tokio::time::sleep(poll_interval).await;
                    }
                    client
                        .poll_background_response(&initial.id, poll_interval, max_polls)
                        .await
                };

                let events_res = terminal.and_then(|resp| {
                    response_object_to_events(&resp, &used_call_ids, client.auth.secret())
                });

                match events_res {
                    Ok(events) => {
                        let mut queue: VecDeque<CoreResult<ModelStreamEvent>> =
                            events.into_iter().map(Ok).collect();
                        let first = queue.pop_front()?;
                        let next_phase = if queue.is_empty() {
                            PersistentStreamPhase::Done
                        } else {
                            PersistentStreamPhase::Emitting(queue)
                        };
                        Some((first, next_phase))
                    }
                    Err(err) => Some((Err(err), PersistentStreamPhase::Done)),
                }
            }
        }
    }))
}

struct SseStreamState {
    bytes_stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    parser: SseParser,
    converter: ResponsesStreamConverter,
    pending: VecDeque<CoreResult<ModelStreamEvent>>,
    finished: bool,
    secret_to_redact: String,
}

impl SseStreamState {
    fn ingest_frames(&mut self, frames: Vec<SseFrame>) {
        for frame in frames {
            match frame {
                SseFrame::Done => {
                    match self.converter.finish_on_done() {
                        Ok(Some(done_event)) => self.pending.push_back(Ok(done_event)),
                        Ok(None) => {}
                        Err(err) => self.pending.push_back(Err(err)),
                    }
                    self.finished = true;
                    break;
                }
                SseFrame::Event { event, data } => {
                    match self.converter.push_sse_event(
                        event.as_deref(),
                        &data,
                        &self.secret_to_redact,
                    ) {
                        Ok(events) => {
                            self.pending.extend(events.into_iter().map(Ok));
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
) -> ModelEventStream {
    let state = SseStreamState {
        bytes_stream: Box::pin(response.bytes_stream()),
        parser: SseParser::new(),
        converter: ResponsesStreamConverter::with_used_call_ids(used_call_ids),
        pending: VecDeque::new(),
        finished: false,
        secret_to_redact,
    };

    Box::pin(stream::unfold(state, |mut state| async move {
        loop {
            if let Some(item) = state.pending.pop_front() {
                if item.is_err() {
                    state.finished = true;
                }
                return Some((item, state));
            }
            if state.finished {
                return None;
            }

            match state.bytes_stream.next().await {
                Some(Ok(chunk)) => match state.parser.push_bytes(&chunk) {
                    Ok(frames) => state.ingest_frames(frames),
                    Err(err) => {
                        state.finished = true;
                        return Some((Err(err), state));
                    }
                },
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
                        match state.converter.finish_on_eof() {
                            Ok(Some(done_event)) => state.pending.push_back(Ok(done_event)),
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
) -> CoreResult<Vec<u8>> {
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
}

async fn read_json_response<T: DeserializeOwned>(
    response: reqwest::Response,
    secret: &str,
    context: &str,
) -> CoreResult<T> {
    let bytes = read_bounded_bytes(response, MAX_JSON_RESPONSE_BYTES, secret, context).await?;
    serde_json::from_slice(&bytes).map_err(|err| {
        let safe = redact_secret(&err.to_string(), secret);
        CoreError::Model(format!("failed to parse {context} JSON response: {safe}"))
    })
}

async fn read_sanitized_error_body(response: reqwest::Response, secret: &str) -> String {
    let mut collected = Vec::new();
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

    let raw = String::from_utf8_lossy(&collected);
    let summary = serde_json::from_str::<WireApiErrorEnvelope>(&raw)
        .map(|env| env.error.format_summary())
        .unwrap_or_else(|_| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                "empty response body".to_owned()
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
