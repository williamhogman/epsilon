//! Scoped `ProviderCircuitBreaker` with bad-cache/oversized-429 exclusion and round-robin
//! smallest-prompt `HalfOpen` probing (`#7 §3.3`, `F2-H4`, `PR-01`, `[D4]`).
//!
//! Strictly pure deterministic Rust: `BTreeMap`/`BTreeSet` only, zero wall-clock or OS I/O.

use std::collections::BTreeMap;

use epsilon_proto::{ProviderErrorMeta, SessionId};
use serde::{Deserialize, Serialize};

use crate::bus::sha256_hex;
use crate::retry::{RetryFaultClass, classify_provider_error};

/// Default consecutive systemic failures to open a scoped breaker (TBD, measure first).
pub const DEFAULT_BREAKER_FAILURE_THRESHOLD: u32 = 3;
/// Default cooldown before transitioning `Open -> HalfOpen` in ms (TBD, measure first).
pub const DEFAULT_BREAKER_COOLDOWN_MS: u64 = 30_000;

/// Scoped breaker key isolating distinct credentials and models (`#7 §3.3`, `F2-H4`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProviderBreakerKey {
    /// Canonical provider name (e.g. `"gemini"`, `"openai"`).
    pub provider: String,
    /// First 16 lowercase hex chars of `SHA-256(auth_kind || account/project/key_id)`.
    pub credential_fingerprint: String,
    /// Canonical normalized model name.
    pub model_key: String,
}

impl ProviderBreakerKey {
    pub fn new(
        provider: impl Into<String>,
        credential_fingerprint: impl Into<String>,
        model_key: impl Into<String>,
    ) -> Self {
        Self {
            provider: provider.into().trim().to_ascii_lowercase(),
            credential_fingerprint: credential_fingerprint.into(),
            model_key: model_key.into().trim().to_ascii_lowercase(),
        }
    }

    /// Compute canonical 16-hex-char credential fingerprint from `(auth_kind, account_or_key_id)`
    /// (`#7 §3.3`).
    pub fn credential_fingerprint_from_parts(auth_kind: &str, account_or_key_id: &str) -> String {
        let mut buf = Vec::with_capacity(auth_kind.len() + account_or_key_id.len() + 32);
        buf.extend_from_slice(b"epsilon.breaker.cred.v1\0");
        buf.extend_from_slice(auth_kind.as_bytes());
        buf.push(0);
        buf.extend_from_slice(account_or_key_id.as_bytes());
        sha256_hex(&buf)[..16].to_owned()
    }
}

/// Candidate session parked behind an `Open`/`HalfOpen` scoped breaker (`#7 §3.3`, `F2-H4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedProbeCandidate {
    /// Canonical swarm identifier or `format!("solo:{session_id}")`.
    pub swarm_key: String,
    pub session_id: SessionId,
    pub estimated_prompt_tokens: u64,
    pub queued_at_ms: u64,
}

/// Returns `true` ONLY for systemic provider faults eligible to trip a shared scoped breaker
/// (`#7 §3.3`, `F2-H4`).
///
/// Explicitly returns `false` (NEVER trips shared breaker!) for:
/// 1. `meta.is_cached_content_error == true` (corrupted/expired `cached_content` handle).
/// 2. `meta.is_payload_size_limit == true` (per-request oversized prompt / input-token-limit
///    429/413/400).
/// 3. Any non-systemic 4xx validation error (`BadRequest`, `ModelNotFound`,
///    `ContextLengthExceeded`, `ContentBlocked`, `Cancelled`, `UnknownNonRetryable`).
pub fn is_breaker_trip_eligible(meta: &ProviderErrorMeta, message: &str) -> bool {
    if meta.is_cached_content_error || meta.is_payload_size_limit {
        return false;
    }
    let lower_code = meta
        .provider_code
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let lower_msg = message.to_ascii_lowercase();

    // Defensive check on structured codes/messages for cached_content & oversized per-request limits.
    if lower_code.contains("cached_content")
        || lower_msg.contains("cachedcontent")
        || lower_msg.contains("cached_content")
    {
        return false;
    }
    if lower_code.contains("request_too_large")
        || lower_code.contains("payload_too_large")
        || lower_code.contains("context_length_exceeded")
        || lower_msg.contains("input token count exceeds")
        || lower_msg.contains("prompt is too long")
        || lower_msg.contains("tokens per request")
    {
        return false;
    }

    matches!(
        classify_provider_error(meta, message),
        RetryFaultClass::RateLimited
            | RetryFaultClass::QuotaExhausted
            | RetryFaultClass::TransientServer
            | RetryFaultClass::AuthFailed
    )
}

/// Lifecycle state of one scoped provider breaker (`F2-H4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BreakerState {
    Closed {
        consecutive_failures: u32,
    },
    Open {
        opened_at_ms: u64,
        reopen_at_ms: u64,
    },
    HalfOpen {
        probe_in_flight: Option<SessionId>,
    },
}

impl Default for BreakerState {
    fn default() -> Self {
        Self::Closed {
            consecutive_failures: 0,
        }
    }
}

/// Tuning knobs for [`ProviderCircuitBreaker`] (all unmeasured knobs marked TBD, measure first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderBreakerConfig {
    /// Consecutive eligible systemic failures required to open a scoped breaker (TBD, measure first).
    pub failure_threshold: u32,
    /// Open cooldown window in ms before entering `HalfOpen` (TBD, measure first).
    pub cooldown_ms: u64,
}

impl Default for ProviderBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_BREAKER_FAILURE_THRESHOLD,
            cooldown_ms: DEFAULT_BREAKER_COOLDOWN_MS,
        }
    }
}

/// Per-key state tracked inside [`ProviderCircuitBreaker`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderBreakerEntry {
    pub state: BreakerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probed_swarm_key: Option<String>,
}

/// Multi-key scoped provider circuit breaker with round-robin smallest-prompt `HalfOpen` probing
/// (`#7 §3.3`, `F2-H4`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCircuitBreaker {
    pub config: ProviderBreakerConfig,
    #[serde(default)]
    pub entries: BTreeMap<ProviderBreakerKey, ProviderBreakerEntry>,
}

impl ProviderCircuitBreaker {
    pub fn new(config: ProviderBreakerConfig) -> Self {
        Self {
            config,
            entries: BTreeMap::new(),
        }
    }

    /// Inspect effective breaker state at `now_ms` without mutating.
    pub fn effective_state(&self, key: &ProviderBreakerKey, now_ms: u64) -> BreakerState {
        match self.entries.get(key).map(|e| &e.state) {
            Some(BreakerState::Open { reopen_at_ms, .. }) if now_ms >= *reopen_at_ms => {
                BreakerState::HalfOpen {
                    probe_in_flight: None,
                }
            }
            Some(s) => s.clone(),
            None => BreakerState::Closed {
                consecutive_failures: 0,
            },
        }
    }

    /// Record a provider error for `key`. Non-eligible per-request errors (`is_cached_content_error`,
    /// `is_payload_size_limit`, non-systemic 4xx) NEVER trip or re-open the breaker, and if a
    /// `HalfOpen` probe hit an ineligible per-request error, its `probe_in_flight` slot is
    /// released immediately (preserving `last_probed_swarm_key`) so the breaker never deadlocks
    /// in `HalfOpen` (`F2-H4`, MF-1).
    pub fn record_error(
        &mut self,
        key: ProviderBreakerKey,
        meta: &ProviderErrorMeta,
        message: &str,
        now_ms: u64,
    ) -> BreakerState {
        if !is_breaker_trip_eligible(meta, message) {
            if let Some(entry) = self.entries.get_mut(&key)
                && matches!(
                    entry.state,
                    BreakerState::HalfOpen {
                        probe_in_flight: Some(_)
                    }
                )
            {
                entry.state = BreakerState::HalfOpen {
                    probe_in_flight: None,
                };
            }
            return self.effective_state(&key, now_ms);
        }

        let cooldown_ms = meta
            .retry_after_ms
            .map(|ra| ra.max(self.config.cooldown_ms))
            .unwrap_or(self.config.cooldown_ms);
        let threshold = self.config.failure_threshold.max(1);
        let entry = self.entries.entry(key).or_default();

        match entry.state {
            BreakerState::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= threshold {
                    entry.state = BreakerState::Open {
                        opened_at_ms: now_ms,
                        reopen_at_ms: now_ms.saturating_add(cooldown_ms),
                    };
                } else {
                    entry.state = BreakerState::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            BreakerState::Open { reopen_at_ms, .. } => {
                entry.state = BreakerState::Open {
                    opened_at_ms: now_ms,
                    reopen_at_ms: reopen_at_ms.max(now_ms.saturating_add(cooldown_ms)),
                };
            }
            BreakerState::HalfOpen { .. } => {
                // Probe failed -> re-open with fresh cooldown while preserving
                // `last_probed_swarm_key` so the NEXT HalfOpen rotates to the next swarm!
                entry.state = BreakerState::Open {
                    opened_at_ms: now_ms,
                    reopen_at_ms: now_ms.saturating_add(cooldown_ms),
                };
            }
        }
        entry.state.clone()
    }

    /// Record a successful provider response for `key`, closing the breaker.
    pub fn record_success(&mut self, key: &ProviderBreakerKey) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.state = BreakerState::Closed {
                consecutive_failures: 0,
            };
        }
    }

    /// Release an in-flight `HalfOpen` probe slot for `session_id` (e.g., when the probing turn
    /// is cancelled or aborted before receiving a provider response), preserving
    /// `last_probed_swarm_key` so rotation advances cleanly (`F2-H4`, MF-1).
    pub fn release_half_open_probe(
        &mut self,
        key: &ProviderBreakerKey,
        session_id: &SessionId,
    ) -> bool {
        if let Some(entry) = self.entries.get_mut(key)
            && matches!(
                &entry.state,
                BreakerState::HalfOpen {
                    probe_in_flight: Some(in_flight)
                } if in_flight == session_id
            )
        {
            entry.state = BreakerState::HalfOpen {
                probe_in_flight: None,
            };
            return true;
        }
        false
    }

    /// Select the next `HalfOpen` probe candidate using strict round-robin across sorted
    /// `swarm_key`s and minimum `(estimated_prompt_tokens, queued_at_ms, session_id)` within the
    /// selected swarm (`#7 §3.3`, `F2-H4`, `PROP-F2-05`).
    ///
    /// Returns `None` if `candidates` is empty, breaker is still `Open` (`now_ms < reopen_at_ms`),
    /// or a probe is already in flight.
    pub fn select_half_open_probe(
        &mut self,
        key: &ProviderBreakerKey,
        candidates: &[ParkedProbeCandidate],
        now_ms: u64,
    ) -> Option<ParkedProbeCandidate> {
        if candidates.is_empty() {
            return None;
        }
        let entry = self.entries.entry(key.clone()).or_default();
        match &entry.state {
            BreakerState::Closed { .. } => return None,
            BreakerState::Open { reopen_at_ms, .. } if now_ms < *reopen_at_ms => return None,
            BreakerState::HalfOpen {
                probe_in_flight: Some(_),
            } => return None,
            BreakerState::Open { .. }
            | BreakerState::HalfOpen {
                probe_in_flight: None,
            } => {}
        }

        let mut by_swarm: BTreeMap<&str, Vec<&ParkedProbeCandidate>> = BTreeMap::new();
        for cand in candidates {
            by_swarm
                .entry(cand.swarm_key.as_str())
                .or_default()
                .push(cand);
        }

        // First `swarm_key` strictly greater than `last_probed_swarm_key`, wrapping to smallest.
        let chosen_swarm_key: &str = match entry.last_probed_swarm_key.as_deref() {
            Some(prev) => by_swarm
                .keys()
                .copied()
                .find(|&k| k > prev)
                .or_else(|| by_swarm.keys().copied().next())?,
            None => by_swarm.keys().copied().next()?,
        };

        let chosen = by_swarm
            .get(chosen_swarm_key)?
            .iter()
            .copied()
            .min_by(|a, b| {
                (
                    a.estimated_prompt_tokens,
                    a.queued_at_ms,
                    a.session_id.as_str(),
                )
                    .cmp(&(
                        b.estimated_prompt_tokens,
                        b.queued_at_ms,
                        b.session_id.as_str(),
                    ))
            })?
            .clone();

        entry.last_probed_swarm_key = Some(chosen.swarm_key.clone());
        entry.state = BreakerState::HalfOpen {
            probe_in_flight: Some(chosen.session_id.clone()),
        };
        Some(chosen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    struct Lcg(u64);
    impl Lcg {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }
    }

    /// `PROP-F2-05` (`HalfOpen` Round-Robin Fairness):
    /// Across arbitrary sets of swarms with varying prompt sizes, every distinct swarm receives a
    /// probe within `<= |swarms|` `HalfOpen` transitions and always picks the minimum
    /// `estimated_prompt_tokens` candidate within each swarm.
    #[test]
    fn prop_f2_05_half_open_round_robin_fairness() {
        let mut rng = Lcg(0xF205_BEEF_1234_5678);
        let key = ProviderBreakerKey::new("gemini", "0123456789abcdef", "gemini-4-neon");
        let meta_429 = ProviderErrorMeta {
            provider: "gemini".to_owned(),
            http_status: Some(429),
            ..ProviderErrorMeta::default()
        };

        for trial in 0..200u64 {
            let swarm_count = 1 + ((rng.next_u64() % 7) as usize);
            let mut candidates = Vec::new();
            let mut min_tokens_per_swarm: BTreeMap<String, u64> = BTreeMap::new();

            for s in 0..swarm_count {
                let swarm_key = format!("swarm-{s:02}");
                let worker_count = 1 + ((rng.next_u64() % 5) as usize);
                for w in 0..worker_count {
                    let tokens = 1_000 + (rng.next_u64() % 500_000);
                    min_tokens_per_swarm
                        .entry(swarm_key.clone())
                        .and_modify(|m| *m = (*m).min(tokens))
                        .or_insert(tokens);
                    candidates.push(ParkedProbeCandidate {
                        swarm_key: swarm_key.clone(),
                        session_id: SessionId::from(format!("sess-t{trial}-s{s}-w{w}")),
                        estimated_prompt_tokens: tokens,
                        queued_at_ms: 100 + (rng.next_u64() % 1000),
                    });
                }
            }

            let mut breaker = ProviderCircuitBreaker::new(ProviderBreakerConfig {
                failure_threshold: 1,
                cooldown_ms: 100,
            });
            let mut now_ms = 1_000u64;
            breaker.record_error(key.clone(), &meta_429, "rate limit exceeded", now_ms);

            let mut visited_swarms = BTreeSet::new();
            for step in 0..swarm_count {
                now_ms += 200;
                let probe = breaker
                    .select_half_open_probe(&key, &candidates, now_ms)
                    .expect("expected half-open probe");
                let expected_min = min_tokens_per_swarm[&probe.swarm_key];
                assert_eq!(
                    probe.estimated_prompt_tokens, expected_min,
                    "trial {trial} step {step}: must pick smallest prompt in swarm '{}'",
                    probe.swarm_key
                );
                visited_swarms.insert(probe.swarm_key.clone());
                // Simulate failed probe so next cycle rotates to the next swarm.
                breaker.record_error(key.clone(), &meta_429, "still 429", now_ms);
            }
            assert_eq!(
                visited_swarms.len(),
                swarm_count,
                "trial {trial}: every distinct swarm must receive a probe within <= |swarms| HalfOpen transitions"
            );
        }
    }

    #[test]
    fn mf1_ineligible_error_and_cancelled_probe_never_deadlock_half_open() {
        let mut breaker = ProviderCircuitBreaker::new(ProviderBreakerConfig {
            failure_threshold: 1,
            cooldown_ms: 100,
        });
        let key = ProviderBreakerKey::new("gemini", "cred-1", "gemini-4-neon");
        let meta_503 = ProviderErrorMeta {
            http_status: Some(503),
            ..ProviderErrorMeta::default()
        };
        breaker.record_error(key.clone(), &meta_503, "503 unavailable", 1_000);

        let candidates = vec![
            ParkedProbeCandidate {
                swarm_key: "swarm-a".to_owned(),
                session_id: SessionId::from("s-a"),
                estimated_prompt_tokens: 100,
                queued_at_ms: 1,
            },
            ParkedProbeCandidate {
                swarm_key: "swarm-b".to_owned(),
                session_id: SessionId::from("s-b"),
                estimated_prompt_tokens: 100,
                queued_at_ms: 2,
            },
        ];

        // First HalfOpen probe selects swarm-a.
        let p1 = breaker
            .select_half_open_probe(&key, &candidates, 1_200)
            .expect("must select first HalfOpen probe");
        assert_eq!(p1.swarm_key, "swarm-a");
        assert!(
            breaker
                .select_half_open_probe(&key, &candidates, 1_205)
                .is_none(),
            "second probe must block while first probe is in flight"
        );

        // Ineligible cached-content error clears probe_in_flight while preserving rotation!
        let bad_cache = ProviderErrorMeta {
            http_status: Some(400),
            is_cached_content_error: true,
            ..ProviderErrorMeta::default()
        };
        let state = breaker.record_error(key.clone(), &bad_cache, "CachedContent not found", 1_210);
        assert_eq!(
            state,
            BreakerState::HalfOpen {
                probe_in_flight: None
            }
        );

        // Next HalfOpen probe MUST immediately succeed and rotate to swarm-b!
        let p2 = breaker
            .select_half_open_probe(&key, &candidates, 1_220)
            .expect("must not deadlock HalfOpen after ineligible error");
        assert_eq!(p2.swarm_key, "swarm-b");

        // Mismatched session release returns false; matching session clears probe_in_flight!
        assert!(!breaker.release_half_open_probe(&key, &SessionId::from("s-a")));
        assert!(breaker.release_half_open_probe(&key, &SessionId::from("s-b")));
        let p3 = breaker
            .select_half_open_probe(&key, &candidates, 1_230)
            .expect("released probe slot must allow next probe");
        assert_eq!(p3.swarm_key, "swarm-a");
    }
}
