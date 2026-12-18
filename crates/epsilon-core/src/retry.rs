//! Single-layer deterministic jittered retry engine with 4-phase side-effect commit-boundary
//! safety rules (Proposed ADR 0025 §2.1 & §3.1, Proposed ADR 0026 §2.3–2.4, `PR-01`, `PR-07`).
//!
//! Performs zero wall-clock calls and zero ambient OS randomness; equal-jitter backoff uses
//! [`crate::seams::RngSource`] so seeded `epsilon-sim` replays produce byte-identical retry
//! delay schedules.

use epsilon_proto::ProviderErrorMeta;
use serde::{Deserialize, Serialize};

use crate::seams::RngSource;

/// Typed provider fault classification replacing brittle substring checks (`tree-fault-ax #7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryFaultClass {
    /// HTTP 429 burst rate limit (RPM/TPM) — transient, retryable.
    RateLimited,
    /// HTTP 500/502/503/504/529 or upstream unavailable/overloaded — transient, retryable.
    TransientServer,
    /// Connect/handshake/HTTP 408 timeout — transient, retryable.
    TransportTimeout,
    /// Adaptive stream watchdog detected sustained wire silence or comment-only proxy loop.
    StreamStalled,
    /// Mid-stream TCP/TLS reset, HTTP/2 RST_STREAM, or SSE transport drop.
    StreamDropped,
    /// Clean EOF before terminal `finishReason` / `response.completed` (`PR-07`, `PR-08`).
    TruncatedEof,
    /// HTTP 401/403 authentication or permission failure — non-retryable.
    AuthFailed,
    /// Hard billing/daily quota exhaustion — non-retryable.
    QuotaExhausted,
    /// HTTP 400/422 malformed request — non-retryable.
    BadRequest,
    /// HTTP 404 unknown model — non-retryable.
    ModelNotFound,
    /// HTTP 413 or 400 context-window overflow — requires compaction, not blind retry.
    ContextLengthExceeded,
    /// Provider safety filter or refusal — non-retryable.
    ContentBlocked,
    /// Explicit cancellation control flow — non-retryable.
    Cancelled,
    /// Unrecognized error — fail closed (`PR-08`), non-retryable.
    UnknownNonRetryable,
}

impl RetryFaultClass {
    /// Returns `true` when this fault class is eligible for single-layer transient retry.
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited
                | Self::TransientServer
                | Self::TransportTimeout
                | Self::StreamStalled
                | Self::StreamDropped
                | Self::TruncatedEof
        )
    }

    /// Returns `true` for systemic provider faults (used by upstream circuit-breaker policies).
    pub const fn is_systemic(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::TransientServer | Self::QuotaExhausted | Self::AuthFailed
        )
    }

    /// Canonical lowercase label for telemetry and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::TransientServer => "transient_server",
            Self::TransportTimeout => "transport_timeout",
            Self::StreamStalled => "stream_stalled",
            Self::StreamDropped => "stream_dropped",
            Self::TruncatedEof => "truncated_eof",
            Self::AuthFailed => "auth_failed",
            Self::QuotaExhausted => "quota_exhausted",
            Self::BadRequest => "bad_request",
            Self::ModelNotFound => "model_not_found",
            Self::ContextLengthExceeded => "context_length_exceeded",
            Self::ContentBlocked => "content_blocked",
            Self::Cancelled => "cancelled",
            Self::UnknownNonRetryable => "unknown_non_retryable",
        }
    }
}

/// 4-phase side-effect commit-boundary safety classification (Proposed ADR 0025 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectCommitPhase {
    /// Phase A1/A2: No `AssistantTurn` committed and 0 tools executed in this turn.
    /// Safe to retry cleanly (clearing any partial streaming draft on UI surfaces).
    PurePreTool,
    /// Phase B: Iteration `k >= 2` where iteration `1..k-1` `AssistantTurn`s and `ToolResult`s
    /// are ALREADY durably committed in JSONL, and iteration `k` failed before committing or
    /// starting any new tool. Safe to retry ONLY model call `k` with 0 duplicate tool execution.
    CommittedPrevToolOnly,
    /// Phase C (partial/mid-tool batch): Stream died mid-tool-batch or partial tool calls were
    /// interrupted without clean terminal commit. NEVER execute partial tool calls (`PR-07`);
    /// fail/abort cleanly without committing a half-finished `AssistantTurn`.
    MidToolBatch,
    /// Phase C2/D: A mutating tool already started or crashed mid-execution with unknown side
    /// effects. NEVER blindly auto-retry (`[D4]`, `[D35]`).
    PostMutatingTool,
}

impl SideEffectCommitPhase {
    /// Returns `true` only when retrying the model turn cannot cause duplicate or partial tool
    /// side effects.
    pub const fn is_safe_to_retry_model_turn(self) -> bool {
        matches!(self, Self::PurePreTool | Self::CommittedPrevToolOnly)
    }
}

/// Typed operational parameters for [`RetryEngine`].
///
/// Every duration and retry count is `"TBD, measure first"` pending live telemetry calibration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryConfig {
    /// Maximum retry attempts after the initial attempt (`"TBD, measure first"`).
    pub max_retries: usize,
    /// Base exponential backoff delay in ms (`"TBD, measure first"`).
    pub base_backoff_ms: u64,
    /// Maximum backoff (and `Retry-After` clamp ceiling) in ms (`"TBD, measure first"`).
    pub max_backoff_ms: u64,
    /// Maximum backoff delay kept inline inside the active turn before deferring to a durable
    /// cooldown state (`"TBD, measure first"`).
    pub inline_retry_max_ms: u64,
    /// Cumulative retry wait wall-clock cap per turn in ms (`"TBD, measure first"`).
    pub total_retry_wall_cap_ms: u64,
    /// Honor server-supplied `Retry-After` (clamped by `max_backoff_ms`) when present.
    pub respect_retry_after: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_backoff_ms: 1_000,
            max_backoff_ms: 60_000,
            inline_retry_max_ms: 10_000,
            total_retry_wall_cap_ms: 180_000,
            respect_retry_after: true,
        }
    }
}

/// Structured retry decision returned by [`RetryEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RetryDecision {
    /// Retry inline after waiting `delay_ms` on retry `attempt` (1-indexed).
    /// When `clear_partial_draft` is `true`, surfaces MUST discard ephemeral partial output
    /// streamed before the failure so no ghost draft leaks into the retry attempt.
    RetryInline {
        delay_ms: u64,
        attempt: usize,
        clear_partial_draft: bool,
    },
    /// Delay exceeds `inline_retry_max_ms`; park the session in durable cooldown and retry
    /// after `delay_ms` on retry `attempt` (1-indexed).
    RetryDeferred { delay_ms: u64, attempt: usize },
    /// Transient fault exhausted `max_retries` or `total_retry_wall_cap_ms`.
    Exhausted { reason: String },
    /// Fault or commit-boundary phase is unsafe or futile to retry; fail closed immediately.
    NonRetryable { reason: String },
}

/// Classify a provider error deterministically from structured [`ProviderErrorMeta`] and error
/// message text (`PR-08` fail-closed on unrecognized errors).
pub fn classify_provider_error(meta: &ProviderErrorMeta, message: &str) -> RetryFaultClass {
    let code_lower = meta
        .provider_code
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let msg_lower = message.trim().to_ascii_lowercase();

    // 1. Explicit HTTP status classification takes precedence.
    if let Some(status) = meta.http_status {
        return match status {
            429 => {
                if is_hard_quota_signal(&code_lower, &msg_lower) {
                    RetryFaultClass::QuotaExhausted
                } else {
                    RetryFaultClass::RateLimited
                }
            }
            408 => RetryFaultClass::TransportTimeout,
            401 | 403 => RetryFaultClass::AuthFailed,
            404 => RetryFaultClass::ModelNotFound,
            413 => RetryFaultClass::ContextLengthExceeded,
            400 | 422 => {
                if is_context_length_signal(&code_lower, &msg_lower) {
                    RetryFaultClass::ContextLengthExceeded
                } else if is_content_blocked_signal(&code_lower, &msg_lower) {
                    RetryFaultClass::ContentBlocked
                } else {
                    RetryFaultClass::BadRequest
                }
            }
            500 | 502 | 503 | 504 | 529 => RetryFaultClass::TransientServer,
            400..=499 => RetryFaultClass::BadRequest,
            500..=599 => RetryFaultClass::TransientServer,
            _ => RetryFaultClass::UnknownNonRetryable,
        };
    }

    // 2. Structured provider/watchdog error code classification.
    if !code_lower.is_empty() {
        match code_lower.as_str() {
            "cancelled" | "canceled" | "runtime_cancelled" => return RetryFaultClass::Cancelled,
            "provider_stream_stalled" | "stream_stalled" | "idle_timeout" => {
                return RetryFaultClass::StreamStalled;
            }
            "truncated_eof" | "incomplete_stream" | "premature_eof" => {
                return RetryFaultClass::TruncatedEof;
            }
            "provider_stream_dropped" | "stream_dropped" | "connection_reset" => {
                return RetryFaultClass::StreamDropped;
            }
            "timeout" | "transport_timeout" | "connect_timeout" => {
                return RetryFaultClass::TransportTimeout;
            }
            "insufficient_quota" | "quota_exhausted" | "billing_hard_limit" => {
                return RetryFaultClass::QuotaExhausted;
            }
            "rate_limit_exceeded" | "rate_limited" | "resource_exhausted" => {
                if is_hard_quota_signal(&code_lower, &msg_lower) {
                    return RetryFaultClass::QuotaExhausted;
                }
                return RetryFaultClass::RateLimited;
            }
            "context_length_exceeded" | "max_tokens_exceeded" => {
                return RetryFaultClass::ContextLengthExceeded;
            }
            "invalid_api_key" | "unauthorized" | "permission_denied" | "auth_failed" => {
                return RetryFaultClass::AuthFailed;
            }
            "model_not_found" | "not_found" => return RetryFaultClass::ModelNotFound,
            "content_blocked" | "content_filter" | "refusal" | "safety" => {
                return RetryFaultClass::ContentBlocked;
            }
            "invalid_request_error" | "invalid_argument" | "bad_request" => {
                if is_context_length_signal(&code_lower, &msg_lower) {
                    return RetryFaultClass::ContextLengthExceeded;
                }
                return RetryFaultClass::BadRequest;
            }
            "server_error" | "internal" | "unavailable" | "overloaded" | "service_unavailable" => {
                return RetryFaultClass::TransientServer;
            }
            _ => {}
        }
    }

    // 3. Message classification fallback when status/code are absent.
    if msg_lower.contains("cancelled") || msg_lower.contains("canceled") {
        return RetryFaultClass::Cancelled;
    }
    if msg_lower.contains("without a finishreason")
        || msg_lower.contains("before response.completed")
        || msg_lower.contains("truncated stream")
        || msg_lower.contains("premature eof")
        || msg_lower.contains("unexpected eof")
        || msg_lower.contains("incomplete function call")
        || msg_lower.contains("before terminal response event")
    {
        return RetryFaultClass::TruncatedEof;
    }
    if msg_lower.contains("stream stalled")
        || msg_lower.contains("watchdog stall")
        || msg_lower.contains("comment-only")
        || msg_lower.contains("wire silence")
    {
        return RetryFaultClass::StreamStalled;
    }
    if msg_lower.contains("sse stream error")
        || msg_lower.contains("stream dropped")
        || msg_lower.contains("connection reset")
        || msg_lower.contains("broken pipe")
        || msg_lower.contains("incomplete message")
        || msg_lower.contains("channel closed")
        || msg_lower.contains("unexpectedly closed")
    {
        return RetryFaultClass::StreamDropped;
    }
    if msg_lower.contains("timed out")
        || msg_lower.contains("timeout")
        || msg_lower.contains("deadline elapsed")
    {
        return RetryFaultClass::TransportTimeout;
    }
    if is_context_length_signal(&code_lower, &msg_lower) {
        return RetryFaultClass::ContextLengthExceeded;
    }
    if is_hard_quota_signal(&code_lower, &msg_lower) {
        return RetryFaultClass::QuotaExhausted;
    }
    if msg_lower.contains("rate limit")
        || msg_lower.contains("too many requests")
        || msg_lower.contains("http 429")
        || msg_lower.contains("resource_exhausted")
    {
        return RetryFaultClass::RateLimited;
    }
    if msg_lower.contains("http 500")
        || msg_lower.contains("http 502")
        || msg_lower.contains("http 503")
        || msg_lower.contains("http 504")
        || msg_lower.contains("service unavailable")
        || msg_lower.contains("bad gateway")
        || msg_lower.contains("overloaded")
        || msg_lower.contains("server error")
    {
        return RetryFaultClass::TransientServer;
    }
    if msg_lower.contains("http 401")
        || msg_lower.contains("http 403")
        || msg_lower.contains("unauthorized")
        || msg_lower.contains("forbidden")
        || msg_lower.contains("invalid api key")
        || msg_lower.contains("authentication")
    {
        return RetryFaultClass::AuthFailed;
    }
    if msg_lower.contains("http 404") || msg_lower.contains("not found") {
        return RetryFaultClass::ModelNotFound;
    }
    if is_content_blocked_signal(&code_lower, &msg_lower) {
        return RetryFaultClass::ContentBlocked;
    }
    if msg_lower.contains("http 400")
        || msg_lower.contains("http 422")
        || msg_lower.contains("bad request")
        || msg_lower.contains("invalid argument")
    {
        return RetryFaultClass::BadRequest;
    }

    RetryFaultClass::UnknownNonRetryable
}

fn is_hard_quota_signal(code_lower: &str, msg_lower: &str) -> bool {
    code_lower.contains("insufficient_quota")
        || code_lower.contains("billing_hard_limit")
        || code_lower.contains("quota_exhausted")
        || msg_lower.contains("insufficient_quota")
        || msg_lower.contains("billing hard limit")
        || msg_lower.contains("quota exhausted")
        || msg_lower.contains("exceeded your current quota")
        || msg_lower.contains("account deactivated")
}

fn is_context_length_signal(code_lower: &str, msg_lower: &str) -> bool {
    code_lower.contains("context_length_exceeded")
        || msg_lower.contains("context_length_exceeded")
        || msg_lower.contains("maximum context length")
        || msg_lower.contains("token count exceeds")
        || msg_lower.contains("too many tokens")
        || msg_lower.contains("input is too long")
        || msg_lower.contains("request too large")
}

fn is_content_blocked_signal(code_lower: &str, msg_lower: &str) -> bool {
    code_lower.contains("content_filter")
        || code_lower.contains("refusal")
        || msg_lower.contains("blocked prompt")
        || msg_lower.contains("model refusal")
        || msg_lower.contains("content_filter")
        || msg_lower.contains("safety")
}

/// Compute deterministic equal-jitter exponential backoff in milliseconds using [`RngSource`]
/// (`PR-01`).
///
/// Formula for 0-indexed retry `attempt`:
/// `cap = min(max_backoff_ms, base_backoff_ms * 2^attempt)`
/// `delay = cap / 2 + uniform(0, cap - cap / 2)`
///
/// When `respect_retry_after` is `true` and `retry_after_ms` is `Some(ra)`, returns
/// `min(ra, max_backoff_ms)`.
pub fn compute_equal_jitter_delay_ms(
    config: &RetryConfig,
    attempt_zero_indexed: usize,
    retry_after_ms: Option<u64>,
    rng: &dyn RngSource,
) -> u64 {
    if config.respect_retry_after
        && let Some(server_delay_ms) = retry_after_ms
    {
        return server_delay_ms.min(config.max_backoff_ms);
    }

    let shift = u32::try_from(attempt_zero_indexed).unwrap_or(31).min(31);
    let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let exp = config.base_backoff_ms.saturating_mul(multiplier);
    let cap = exp.min(config.max_backoff_ms);
    if cap == 0 {
        return 0;
    }

    let half = cap / 2;
    let spread = cap.saturating_sub(half);
    let jitter = if spread == 0 {
        0
    } else {
        rng.next_u64() % spread.saturating_add(1)
    };
    half.saturating_add(jitter)
}

/// Stateful single-layer retry engine enforcing retry budgets, equal-jitter backoff, and the
/// 4-phase side-effect commit-boundary safety rule (`PR-01`, `PR-07`).
#[derive(Debug, Clone)]
pub struct RetryEngine {
    config: RetryConfig,
    attempts_used: usize,
    elapsed_retry_wall_ms: u64,
}

impl RetryEngine {
    /// Construct a fresh retry engine for a single logical turn or model iteration.
    pub fn new(config: RetryConfig) -> Self {
        Self {
            config,
            attempts_used: 0,
            elapsed_retry_wall_ms: 0,
        }
    }

    /// Access the configured retry parameters.
    pub fn config(&self) -> &RetryConfig {
        &self.config
    }

    /// Number of retries already scheduled in this engine instance.
    pub const fn attempts_used(&self) -> usize {
        self.attempts_used
    }

    /// Total scheduled retry delay wall-time accumulated so far in ms.
    pub const fn elapsed_retry_wall_ms(&self) -> u64 {
        self.elapsed_retry_wall_ms
    }

    /// Reset attempt counters (for example, after a model iteration completes and commits
    /// cleanly so the next iteration starts with a fresh transient retry budget).
    pub fn reset(&mut self) {
        self.attempts_used = 0;
        self.elapsed_retry_wall_ms = 0;
    }

    /// Evaluate a provider failure, updating internal retry counters when a retry is scheduled.
    pub fn evaluate(
        &mut self,
        meta: &ProviderErrorMeta,
        message: &str,
        commit_phase: SideEffectCommitPhase,
        rng: &dyn RngSource,
    ) -> RetryDecision {
        let decision = Self::decide(
            &self.config,
            self.attempts_used,
            self.elapsed_retry_wall_ms,
            meta,
            message,
            commit_phase,
            rng,
        );
        match &decision {
            RetryDecision::RetryInline { delay_ms, .. }
            | RetryDecision::RetryDeferred { delay_ms, .. } => {
                self.attempts_used = self.attempts_used.saturating_add(1);
                self.elapsed_retry_wall_ms = self.elapsed_retry_wall_ms.saturating_add(*delay_ms);
            }
            RetryDecision::Exhausted { .. } | RetryDecision::NonRetryable { .. } => {}
        }
        decision
    }

    /// Pure stateless retry decision function.
    pub fn decide(
        config: &RetryConfig,
        attempts_used: usize,
        elapsed_retry_wall_ms: u64,
        meta: &ProviderErrorMeta,
        message: &str,
        commit_phase: SideEffectCommitPhase,
        rng: &dyn RngSource,
    ) -> RetryDecision {
        // 1. Enforce strict 4-phase side-effect commit-boundary safety rule first.
        match commit_phase {
            SideEffectCommitPhase::MidToolBatch => {
                return RetryDecision::NonRetryable {
                    reason: "cannot auto-retry mid-tool batch: discard partial tool calls without executing them (PR-07)".to_owned(),
                };
            }
            SideEffectCommitPhase::PostMutatingTool => {
                return RetryDecision::NonRetryable {
                    reason: "cannot auto-retry after mutating tool execution with unknown side effects (D4/D35)".to_owned(),
                };
            }
            SideEffectCommitPhase::PurePreTool | SideEffectCommitPhase::CommittedPrevToolOnly => {}
        }

        // 2. Classify error and reject non-retryable fault classes fail-closed.
        let fault_class = classify_provider_error(meta, message);
        if !fault_class.is_retryable() {
            return RetryDecision::NonRetryable {
                reason: format!("non-retryable provider fault ({})", fault_class.as_str()),
            };
        }

        // 3. Enforce max_retries budget.
        if attempts_used >= config.max_retries {
            return RetryDecision::Exhausted {
                reason: format!(
                    "retry budget exhausted after {} retries for fault {}",
                    attempts_used,
                    fault_class.as_str()
                ),
            };
        }

        // 4. Compute deterministic equal-jitter backoff (or clamped Retry-After).
        let delay_ms =
            compute_equal_jitter_delay_ms(config, attempts_used, meta.retry_after_ms, rng);

        // 5. Enforce total retry wall-clock cap.
        if elapsed_retry_wall_ms.saturating_add(delay_ms) > config.total_retry_wall_cap_ms {
            return RetryDecision::Exhausted {
                reason: format!(
                    "total retry wall cap ({}ms) would be exceeded (used {}ms + next {}ms) for fault {}",
                    config.total_retry_wall_cap_ms,
                    elapsed_retry_wall_ms,
                    delay_ms,
                    fault_class.as_str()
                ),
            };
        }

        let next_attempt = attempts_used.saturating_add(1);
        if delay_ms <= config.inline_retry_max_ms {
            RetryDecision::RetryInline {
                delay_ms,
                attempt: next_attempt,
                clear_partial_draft: meta.partial_output_emitted,
            }
        } else {
            RetryDecision::RetryDeferred {
                delay_ms,
                attempt: next_attempt,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use epsilon_proto::StreamWatchdogPhase;

    use super::*;

    struct DeterministicSeqRng(AtomicU64);

    impl DeterministicSeqRng {
        fn new(seed: u64) -> Self {
            Self(AtomicU64::new(seed))
        }
    }

    impl RngSource for DeterministicSeqRng {
        fn next_u64(&self) -> u64 {
            // Simple deterministic LCG for unit tests (epsilon-sim uses ChaCha8Rng).
            let mut prev = self.0.load(Ordering::SeqCst);
            loop {
                let next = prev
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                match self
                    .0
                    .compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst)
                {
                    Ok(_) => return next,
                    Err(actual) => prev = actual,
                }
            }
        }
    }

    fn meta_with_status(status: u16) -> ProviderErrorMeta {
        ProviderErrorMeta {
            provider: "gemini".to_owned(),
            http_status: Some(status),
            ..ProviderErrorMeta::default()
        }
    }

    #[test]
    fn classify_provider_error_handles_http_stream_and_non_retryable_classes() {
        assert_eq!(
            classify_provider_error(&meta_with_status(429), "rate limited"),
            RetryFaultClass::RateLimited
        );
        assert_eq!(
            classify_provider_error(
                &meta_with_status(429),
                "insufficient_quota billing hard limit"
            ),
            RetryFaultClass::QuotaExhausted
        );
        assert_eq!(
            classify_provider_error(&meta_with_status(503), "service unavailable"),
            RetryFaultClass::TransientServer
        );
        assert_eq!(
            classify_provider_error(&meta_with_status(401), "unauthorized"),
            RetryFaultClass::AuthFailed
        );
        assert_eq!(
            classify_provider_error(&meta_with_status(400), "maximum context length exceeded"),
            RetryFaultClass::ContextLengthExceeded
        );
        assert_eq!(
            classify_provider_error(&meta_with_status(413), "payload too large"),
            RetryFaultClass::ContextLengthExceeded
        );
        assert_eq!(
            classify_provider_error(&meta_with_status(400), "invalid schema"),
            RetryFaultClass::BadRequest
        );
        assert_eq!(
            classify_provider_error(
                &ProviderErrorMeta {
                    provider: "gemini".to_owned(),
                    stream_phase: Some(StreamWatchdogPhase::StreamingContent),
                    ..ProviderErrorMeta::default()
                },
                "Gemini SSE stream ended prematurely without a finishReason (truncated stream)"
            ),
            RetryFaultClass::TruncatedEof
        );
        assert_eq!(
            classify_provider_error(
                &ProviderErrorMeta {
                    provider: "openai".to_owned(),
                    provider_code: Some("provider_stream_stalled".to_owned()),
                    ..ProviderErrorMeta::default()
                },
                "stream stalled"
            ),
            RetryFaultClass::StreamStalled
        );
    }

    #[test]
    fn side_effect_commit_boundary_blocks_mid_tool_batch_and_post_mutating_tool() {
        let cfg = RetryConfig::default();
        let rng = DeterministicSeqRng::new(42);
        let meta = ProviderErrorMeta {
            provider: "openai".to_owned(),
            http_status: Some(503),
            partial_output_emitted: true,
            ..ProviderErrorMeta::default()
        };

        let mut engine = RetryEngine::new(cfg.clone());
        let d_pre = engine.evaluate(&meta, "503", SideEffectCommitPhase::PurePreTool, &rng);
        assert!(matches!(
            d_pre,
            RetryDecision::RetryInline {
                attempt: 1,
                clear_partial_draft: true,
                ..
            }
        ));

        let d_prev = engine.evaluate(
            &meta,
            "503",
            SideEffectCommitPhase::CommittedPrevToolOnly,
            &rng,
        );
        assert!(matches!(
            d_prev,
            RetryDecision::RetryInline {
                attempt: 2,
                clear_partial_draft: true,
                ..
            }
        ));

        let d_mid = engine.evaluate(&meta, "503", SideEffectCommitPhase::MidToolBatch, &rng);
        assert!(matches!(d_mid, RetryDecision::NonRetryable { .. }));

        let d_post = engine.evaluate(&meta, "503", SideEffectCommitPhase::PostMutatingTool, &rng);
        assert!(matches!(d_post, RetryDecision::NonRetryable { .. }));
    }

    #[test]
    fn retry_after_is_respected_clamped_and_deferred_when_above_inline_cap() {
        let cfg = RetryConfig {
            max_retries: 3,
            base_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
            inline_retry_max_ms: 10_000,
            total_retry_wall_cap_ms: 120_000,
            respect_retry_after: true,
        };
        let rng = DeterministicSeqRng::new(7);
        let mut engine = RetryEngine::new(cfg);

        // Retry-After 90s -> clamped to max_backoff_ms (30s) -> deferred (> 10s inline cap).
        let meta = ProviderErrorMeta {
            provider: "gemini".to_owned(),
            http_status: Some(429),
            retry_after_ms: Some(90_000),
            ..ProviderErrorMeta::default()
        };
        assert_eq!(
            engine.evaluate(
                &meta,
                "rate limited",
                SideEffectCommitPhase::PurePreTool,
                &rng
            ),
            RetryDecision::RetryDeferred {
                delay_ms: 30_000,
                attempt: 1,
            }
        );

        // Retry-After 4s -> respected verbatim (4s) -> inline (<= 10s inline cap).
        let meta_short = ProviderErrorMeta {
            provider: "gemini".to_owned(),
            http_status: Some(429),
            retry_after_ms: Some(4_000),
            partial_output_emitted: false,
            ..ProviderErrorMeta::default()
        };
        assert_eq!(
            engine.evaluate(
                &meta_short,
                "rate limited",
                SideEffectCommitPhase::PurePreTool,
                &rng
            ),
            RetryDecision::RetryInline {
                delay_ms: 4_000,
                attempt: 2,
                clear_partial_draft: false,
            }
        );
    }
}
