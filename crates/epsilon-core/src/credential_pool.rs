//! Pure injected-`Clock` multi-key [`CredentialPool`] with `[D59]` secret redaction,
//! exponential backoff, clamped `Retry-After` honoring, and auth-rejection quarantine.
//!
//! Strictly pure deterministic Rust (`PR-01`): `BTreeMap`/`BTreeSet` only, zero ambient
//! wall-clock calls, zero OS I/O, and zero secret leakage in `Debug`/`Display`/errors/snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use epsilon_crypto::{Zeroizing, constant_time_eq, sha256_hex};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::retry::RetryFaultClass;
use crate::seams::Clock;

/// Default base cooldown after a first transient/rate-limit failure in ms (`"TBD, measure first"`).
pub const DEFAULT_CREDENTIAL_BASE_COOLDOWN_MS: u64 = 1_000;
/// Default exponential backoff cap in ms (`"TBD, measure first"`).
pub const DEFAULT_CREDENTIAL_MAX_COOLDOWN_MS: u64 = 300_000;
/// Default upper bound applied to server-supplied `Retry-After` values in ms (`"TBD, measure first"`).
pub const DEFAULT_CREDENTIAL_MAX_RETRY_AFTER_MS: u64 = 300_000;

/// Redaction placeholder emitted in place of secret material (`[D59]`).
pub const REDACTED_SECRET_PLACEHOLDER: &str = "[REDACTED]";

/// Failure classification reported back to [`CredentialPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialFailureKind {
    /// HTTP 429 rate-limit response.
    RateLimited,
    /// HTTP 5xx upstream server error.
    ServerError,
    /// Transient transport/network/stall fault.
    Transient,
    /// HTTP 401/403 authentication or permission rejection — quarantines key until restored.
    AuthRejected,
}

impl CredentialFailureKind {
    /// Map an HTTP status code to a credential failure kind, if applicable.
    pub const fn from_http_status(status: u16) -> Option<Self> {
        match status {
            401 | 403 => Some(Self::AuthRejected),
            429 => Some(Self::RateLimited),
            500..=599 => Some(Self::ServerError),
            408 => Some(Self::Transient),
            _ => None,
        }
    }

    /// Map a [`RetryFaultClass`] to a credential failure kind, if applicable.
    pub const fn from_retry_fault_class(fault: RetryFaultClass) -> Option<Self> {
        match fault {
            RetryFaultClass::RateLimited => Some(Self::RateLimited),
            RetryFaultClass::TransientServer => Some(Self::ServerError),
            RetryFaultClass::TransportTimeout
            | RetryFaultClass::StreamStalled
            | RetryFaultClass::StreamDropped
            | RetryFaultClass::TruncatedEof => Some(Self::Transient),
            RetryFaultClass::AuthFailed => Some(Self::AuthRejected),
            RetryFaultClass::QuotaExhausted
            | RetryFaultClass::BadRequest
            | RetryFaultClass::ModelNotFound
            | RetryFaultClass::ContextLengthExceeded
            | RetryFaultClass::ContentBlocked
            | RetryFaultClass::Cancelled
            | RetryFaultClass::UnknownNonRetryable => None,
        }
    }
}

/// Configuration for [`CredentialPool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPoolConfig {
    /// Base cooldown duration in milliseconds for the first failure (`2^0 * base_cooldown_ms`).
    pub base_cooldown_ms: u64,
    /// Maximum exponential backoff duration in milliseconds.
    pub max_cooldown_ms: u64,
    /// Maximum server-supplied `Retry-After` duration honored in milliseconds.
    pub max_retry_after_ms: u64,
}

impl Default for CredentialPoolConfig {
    fn default() -> Self {
        Self {
            base_cooldown_ms: DEFAULT_CREDENTIAL_BASE_COOLDOWN_MS,
            max_cooldown_ms: DEFAULT_CREDENTIAL_MAX_COOLDOWN_MS,
            max_retry_after_ms: DEFAULT_CREDENTIAL_MAX_RETRY_AFTER_MS,
        }
    }
}

impl CredentialPoolConfig {
    /// Fail-closed validation of pool timing parameters.
    pub fn validate(&self) -> Result<(), CredentialPoolError> {
        if self.base_cooldown_ms == 0 {
            return Err(CredentialPoolError::InvalidConfig(
                "base_cooldown_ms must be greater than 0".to_owned(),
            ));
        }
        if self.max_cooldown_ms < self.base_cooldown_ms {
            return Err(CredentialPoolError::InvalidConfig(
                "max_cooldown_ms must be greater than or equal to base_cooldown_ms".to_owned(),
            ));
        }
        if self.max_retry_after_ms == 0 {
            return Err(CredentialPoolError::InvalidConfig(
                "max_retry_after_ms must be greater than 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed errors returned by [`CredentialPool`] operations.
///
/// Never embeds secret API key material (`[D59]`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialPoolError {
    #[error("invalid credential pool config: {0}")]
    InvalidConfig(String),
    #[error("credential pool must contain at least one credential")]
    EmptyPool,
    #[error("credential at index {index} has an empty or whitespace-only secret")]
    EmptySecret { index: usize },
    #[error("credential at index {index} has an empty or whitespace-only key_id")]
    EmptyKeyId { index: usize },
    #[error("duplicate credential key_id '{key_id}'")]
    DuplicateKeyId { key_id: String },
    #[error("unknown credential key_id '{key_id}'")]
    UnknownKey { key_id: String },
}

/// Input credential specification used to construct a [`CredentialPool`].
///
/// Stores the secret in [`Zeroizing<String>`] and strictly redacts it in `Debug` (`[D59]`).
#[derive(Clone)]
pub struct CredentialInput {
    /// Optional non-secret identifier. When `None`, a deterministic SHA-256 fingerprint
    /// prefix is derived from the secret.
    pub key_id: Option<String>,
    secret: Zeroizing<String>,
}

impl CredentialInput {
    /// Construct a credential with an automatically derived deterministic non-secret `key_id`.
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            key_id: None,
            secret: Zeroizing::new(secret.into()),
        }
    }

    /// Construct a credential with an explicit non-secret `key_id`.
    pub fn with_id(key_id: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            key_id: Some(key_id.into()),
            secret: Zeroizing::new(secret.into()),
        }
    }
}

impl fmt::Debug for CredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInput")
            .field("key_id", &self.key_id)
            .field("secret", &REDACTED_SECRET_PLACEHOLDER)
            .finish()
    }
}

/// Derive a deterministic non-secret key identifier prefix from secret bytes (`[D59]`).
///
/// Uses domain-separated SHA-256 so the output cannot be inverted to recover the key.
pub fn derive_credential_key_id(secret: &str) -> String {
    let mut buf = Zeroizing::new(Vec::with_capacity(secret.len() + 36));
    buf.extend_from_slice(b"epsilon.credential_pool.key_id.v1\0");
    buf.extend_from_slice(secret.as_bytes());
    format!("key-{}", &sha256_hex(&buf)[..16])
}

/// Leased credential returned by [`CredentialPool::acquire`].
///
/// Wraps key material in [`Zeroizing<String>`] and strictly redacts it from `Debug` and `Display`
/// (`[D59]`).
#[derive(Clone)]
pub struct CredentialLease {
    key_id: String,
    secret: Zeroizing<String>,
}

impl CredentialLease {
    /// Non-secret key identifier safe for logs, telemetry, and status snapshots.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Raw secret material for outbound request authorization headers only (`[D59]`).
    pub fn secret(&self) -> &str {
        self.secret.as_str()
    }
}

impl PartialEq for CredentialLease {
    fn eq(&self, other: &Self) -> bool {
        self.key_id == other.key_id
            && constant_time_eq(self.secret.as_bytes(), other.secret.as_bytes())
    }
}

impl Eq for CredentialLease {}

impl fmt::Debug for CredentialLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialLease")
            .field("key_id", &self.key_id)
            .field("secret", &REDACTED_SECRET_PLACEHOLDER)
            .finish()
    }
}

impl fmt::Display for CredentialLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CredentialLease(key_id={}, secret={REDACTED_SECRET_PLACEHOLDER})",
            self.key_id
        )
    }
}

/// Result of attempting to acquire an API key from [`CredentialPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialAcquire {
    /// A healthy credential was selected via deterministic round-robin.
    Selected(CredentialLease),
    /// Every non-quarantined credential is currently in cooldown.
    AllCoolingDown {
        /// Earliest timestamp (ms) at which any credential becomes ready again.
        earliest_ready_at_ms: u64,
        /// Milliseconds remaining until `earliest_ready_at_ms`.
        wait_ms: u64,
    },
    /// Every credential in the pool has been quarantined (`AuthInvalid`).
    AllExhausted,
}

/// Outcome returned by [`CredentialPool::report_failure`] / [`CredentialPool::report_failure_at`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialFailureOutcome {
    /// Credential entered or extended cooldown with exponential backoff / clamped `Retry-After`.
    CoolingDown {
        key_id: String,
        cooldown_ms: u64,
        ready_at_ms: u64,
        consecutive_failures: u32,
    },
    /// Credential was quarantined due to `AuthRejected` (HTTP 401/403).
    Quarantined { key_id: String },
}

/// Health state of a single credential in a non-secret status snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialHealthState {
    /// Eligible for immediate selection.
    Healthy,
    /// Temporarily excluded until `ready_at_ms`.
    CoolingDown { ready_at_ms: u64, wait_ms: u64 },
    /// Quarantined after `AuthRejected` until explicitly restored via `restore_key`.
    AuthInvalid,
}

/// Non-secret status view of a single credential (`[D59]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialKeyStatus {
    pub key_id: String,
    pub state: CredentialHealthState,
    pub consecutive_failures: u32,
    pub total_successes: u64,
    pub total_failures: u64,
    pub last_success_at_ms: Option<u64>,
    pub last_failure_at_ms: Option<u64>,
}

/// Non-secret status snapshot of the entire [`CredentialPool`] (`[D59]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPoolSnapshot {
    pub as_of_ms: u64,
    pub healthy_count: usize,
    pub cooling_down_count: usize,
    pub quarantined_count: usize,
    pub keys: Vec<CredentialKeyStatus>,
}

struct CredentialEntry {
    key_id: String,
    secret: Zeroizing<String>,
    consecutive_failures: u32,
    cooldown_until_ms: Option<u64>,
    quarantined: bool,
    total_successes: u64,
    total_failures: u64,
    last_success_at_ms: Option<u64>,
    last_failure_at_ms: Option<u64>,
}

impl fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("key_id", &self.key_id)
            .field("secret", &REDACTED_SECRET_PLACEHOLDER)
            .field("consecutive_failures", &self.consecutive_failures)
            .field("cooldown_until_ms", &self.cooldown_until_ms)
            .field("quarantined", &self.quarantined)
            .field("total_successes", &self.total_successes)
            .field("total_failures", &self.total_failures)
            .finish()
    }
}

/// Pure deterministic multi-key credential rotation pool with injected `Clock` time source.
pub struct CredentialPool {
    config: CredentialPoolConfig,
    entries: Vec<CredentialEntry>,
    index_by_id: BTreeMap<String, usize>,
    next_index: usize,
}

impl fmt::Debug for CredentialPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialPool")
            .field("config", &self.config)
            .field("entries", &self.entries)
            .field("next_index", &self.next_index)
            .finish()
    }
}

impl CredentialPool {
    /// Construct a validated [`CredentialPool`]. Fails closed on invalid config, empty pool,
    /// empty/whitespace secrets or key IDs, or duplicate key IDs.
    pub fn new(
        credentials: Vec<CredentialInput>,
        config: CredentialPoolConfig,
    ) -> Result<Self, CredentialPoolError> {
        config.validate()?;
        if credentials.is_empty() {
            return Err(CredentialPoolError::EmptyPool);
        }

        let mut seen_ids = BTreeSet::new();
        let mut entries = Vec::with_capacity(credentials.len());
        let mut index_by_id = BTreeMap::new();

        for (index, input) in credentials.into_iter().enumerate() {
            if input.secret.trim().is_empty() {
                return Err(CredentialPoolError::EmptySecret { index });
            }

            let key_id = match input.key_id {
                Some(explicit) => {
                    if explicit.trim().is_empty() {
                        return Err(CredentialPoolError::EmptyKeyId { index });
                    }
                    explicit
                }
                None => derive_credential_key_id(input.secret.as_str()),
            };

            if !seen_ids.insert(key_id.clone()) {
                return Err(CredentialPoolError::DuplicateKeyId { key_id });
            }

            index_by_id.insert(key_id.clone(), index);
            entries.push(CredentialEntry {
                key_id,
                secret: input.secret,
                consecutive_failures: 0,
                cooldown_until_ms: None,
                quarantined: false,
                total_successes: 0,
                total_failures: 0,
                last_success_at_ms: None,
                last_failure_at_ms: None,
            });
        }

        Ok(Self {
            config,
            entries,
            index_by_id,
            next_index: 0,
        })
    }

    /// Number of credentials configured in this pool.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Always returns `false` because empty pools fail closed at construction.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Active pool configuration.
    pub fn config(&self) -> &CredentialPoolConfig {
        &self.config
    }

    /// Acquire the next healthy credential using the injected [`Clock`].
    pub fn acquire(&mut self, clock: &dyn Clock) -> CredentialAcquire {
        self.acquire_at(clock.now_ms())
    }

    /// Acquire the next healthy credential at explicit timestamp `now_ms`.
    pub fn acquire_at(&mut self, now_ms: u64) -> CredentialAcquire {
        let len = self.entries.len();
        let mut earliest_ready: Option<u64> = None;

        for offset in 0..len {
            let idx = (self.next_index + offset) % len;
            let entry = &self.entries[idx];
            if entry.quarantined {
                continue;
            }
            if let Some(until) = entry.cooldown_until_ms
                && now_ms < until
            {
                earliest_ready = Some(match earliest_ready {
                    Some(prev) => prev.min(until),
                    None => until,
                });
                continue;
            }

            self.next_index = (idx + 1) % len;
            return CredentialAcquire::Selected(CredentialLease {
                key_id: entry.key_id.clone(),
                secret: entry.secret.clone(),
            });
        }

        match earliest_ready {
            Some(earliest_ready_at_ms) => CredentialAcquire::AllCoolingDown {
                earliest_ready_at_ms,
                wait_ms: earliest_ready_at_ms.saturating_sub(now_ms),
            },
            None => CredentialAcquire::AllExhausted,
        }
    }

    /// Record a successful request for `key_id` using the injected [`Clock`].
    pub fn report_success(
        &mut self,
        key_id: &str,
        clock: &dyn Clock,
    ) -> Result<(), CredentialPoolError> {
        self.report_success_at(key_id, clock.now_ms())
    }

    /// Record a successful request for `key_id` at explicit timestamp `now_ms`.
    ///
    /// Resets `consecutive_failures` and clears any transient cooldown. Does not
    /// silently lift an `AuthInvalid` quarantine (explicit [`Self::restore_key`] is required).
    pub fn report_success_at(
        &mut self,
        key_id: &str,
        now_ms: u64,
    ) -> Result<(), CredentialPoolError> {
        let idx = self.lookup_index(key_id)?;
        let entry = &mut self.entries[idx];
        entry.consecutive_failures = 0;
        entry.cooldown_until_ms = None;
        entry.total_successes = entry.total_successes.saturating_add(1);
        entry.last_success_at_ms = Some(now_ms);
        Ok(())
    }

    /// Record a failed request for `key_id` using the injected [`Clock`].
    pub fn report_failure(
        &mut self,
        key_id: &str,
        kind: CredentialFailureKind,
        retry_after_ms: Option<u64>,
        clock: &dyn Clock,
    ) -> Result<CredentialFailureOutcome, CredentialPoolError> {
        self.report_failure_at(key_id, kind, retry_after_ms, clock.now_ms())
    }

    /// Record a failed request for `key_id` at explicit timestamp `now_ms`.
    pub fn report_failure_at(
        &mut self,
        key_id: &str,
        kind: CredentialFailureKind,
        retry_after_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<CredentialFailureOutcome, CredentialPoolError> {
        let idx = self.lookup_index(key_id)?;
        let entry = &mut self.entries[idx];
        entry.total_failures = entry.total_failures.saturating_add(1);
        entry.last_failure_at_ms = Some(now_ms);

        if kind == CredentialFailureKind::AuthRejected || entry.quarantined {
            entry.quarantined = true;
            entry.cooldown_until_ms = None;
            return Ok(CredentialFailureOutcome::Quarantined {
                key_id: entry.key_id.clone(),
            });
        }

        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let shift = entry.consecutive_failures.saturating_sub(1).min(63);
        let multiplier = 1u64 << shift;
        let computed_backoff = self
            .config
            .base_cooldown_ms
            .saturating_mul(multiplier)
            .min(self.config.max_cooldown_ms);

        let cooldown_ms = match retry_after_ms {
            Some(ra) => computed_backoff.max(ra.min(self.config.max_retry_after_ms)),
            None => computed_backoff,
        };

        let candidate_ready_at = now_ms.saturating_add(cooldown_ms);
        let ready_at_ms = match entry.cooldown_until_ms {
            Some(existing) if existing > candidate_ready_at => existing,
            _ => candidate_ready_at,
        };
        entry.cooldown_until_ms = Some(ready_at_ms);

        Ok(CredentialFailureOutcome::CoolingDown {
            key_id: entry.key_id.clone(),
            cooldown_ms: ready_at_ms.saturating_sub(now_ms),
            ready_at_ms,
            consecutive_failures: entry.consecutive_failures,
        })
    }

    /// Explicitly restore a quarantined (or cooling-down) key back to healthy state.
    pub fn restore_key(&mut self, key_id: &str) -> Result<(), CredentialPoolError> {
        let idx = self.lookup_index(key_id)?;
        let entry = &mut self.entries[idx];
        entry.quarantined = false;
        entry.consecutive_failures = 0;
        entry.cooldown_until_ms = None;
        Ok(())
    }

    /// Produce a non-secret status snapshot using the injected [`Clock`] (`[D59]`).
    pub fn snapshot(&self, clock: &dyn Clock) -> CredentialPoolSnapshot {
        self.snapshot_at(clock.now_ms())
    }

    /// Produce a non-secret status snapshot at explicit timestamp `now_ms` (`[D59]`).
    pub fn snapshot_at(&self, now_ms: u64) -> CredentialPoolSnapshot {
        let mut healthy_count = 0usize;
        let mut cooling_down_count = 0usize;
        let mut quarantined_count = 0usize;
        let mut keys = Vec::with_capacity(self.entries.len());

        for entry in &self.entries {
            let state = if entry.quarantined {
                quarantined_count += 1;
                CredentialHealthState::AuthInvalid
            } else if let Some(ready_at_ms) = entry.cooldown_until_ms
                && now_ms < ready_at_ms
            {
                cooling_down_count += 1;
                CredentialHealthState::CoolingDown {
                    ready_at_ms,
                    wait_ms: ready_at_ms.saturating_sub(now_ms),
                }
            } else {
                healthy_count += 1;
                CredentialHealthState::Healthy
            };

            keys.push(CredentialKeyStatus {
                key_id: entry.key_id.clone(),
                state,
                consecutive_failures: entry.consecutive_failures,
                total_successes: entry.total_successes,
                total_failures: entry.total_failures,
                last_success_at_ms: entry.last_success_at_ms,
                last_failure_at_ms: entry.last_failure_at_ms,
            });
        }

        CredentialPoolSnapshot {
            as_of_ms: now_ms,
            healthy_count,
            cooling_down_count,
            quarantined_count,
            keys,
        }
    }

    fn lookup_index(&self, key_id: &str) -> Result<usize, CredentialPoolError> {
        self.index_by_id
            .get(key_id)
            .copied()
            .ok_or_else(|| CredentialPoolError::UnknownKey {
                key_id: key_id.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TestClock(AtomicU64);

    impl TestClock {
        fn new(start_ms: u64) -> Self {
            Self(AtomicU64::new(start_ms))
        }

        fn advance(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::SeqCst);
        }

        fn set(&self, ms: u64) {
            self.0.store(ms, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn fail_closed_validation_rejects_empty_invalid_and_duplicate_inputs() {
        // Empty pool
        assert_eq!(
            CredentialPool::new(vec![], CredentialPoolConfig::default()).unwrap_err(),
            CredentialPoolError::EmptyPool
        );

        // Empty / whitespace secret
        assert_eq!(
            CredentialPool::new(
                vec![CredentialInput::with_id("k1", "   \t\n")],
                CredentialPoolConfig::default()
            )
            .unwrap_err(),
            CredentialPoolError::EmptySecret { index: 0 }
        );

        // Empty / whitespace explicit key_id
        assert_eq!(
            CredentialPool::new(
                vec![CredentialInput::with_id("  ", "sk-secret-1")],
                CredentialPoolConfig::default()
            )
            .unwrap_err(),
            CredentialPoolError::EmptyKeyId { index: 0 }
        );

        // Duplicate explicit key_id
        assert_eq!(
            CredentialPool::new(
                vec![
                    CredentialInput::with_id("dup", "sk-secret-1"),
                    CredentialInput::with_id("dup", "sk-secret-2"),
                ],
                CredentialPoolConfig::default()
            )
            .unwrap_err(),
            CredentialPoolError::DuplicateKeyId {
                key_id: "dup".to_owned()
            }
        );

        // Duplicate derived key_id when same secret added twice without explicit ID
        let err = CredentialPool::new(
            vec![
                CredentialInput::new("sk-identical-secret"),
                CredentialInput::new("sk-identical-secret"),
            ],
            CredentialPoolConfig::default(),
        )
        .unwrap_err();
        assert!(matches!(err, CredentialPoolError::DuplicateKeyId { .. }));

        // Invalid config bounds
        assert!(matches!(
            CredentialPool::new(
                vec![CredentialInput::new("sk-1")],
                CredentialPoolConfig {
                    base_cooldown_ms: 0,
                    ..Default::default()
                }
            ),
            Err(CredentialPoolError::InvalidConfig(_))
        ));
        assert!(matches!(
            CredentialPool::new(
                vec![CredentialInput::new("sk-1")],
                CredentialPoolConfig {
                    base_cooldown_ms: 5_000,
                    max_cooldown_ms: 4_999,
                    max_retry_after_ms: 10_000,
                }
            ),
            Err(CredentialPoolError::InvalidConfig(_))
        ));
        assert!(matches!(
            CredentialPool::new(
                vec![CredentialInput::new("sk-1")],
                CredentialPoolConfig {
                    base_cooldown_ms: 1_000,
                    max_cooldown_ms: 10_000,
                    max_retry_after_ms: 0,
                }
            ),
            Err(CredentialPoolError::InvalidConfig(_))
        ));
    }

    #[test]
    fn single_and_multi_key_round_robin_selection() {
        let clock = TestClock::new(10_000);

        // Single-key pool repeatedly selects the single key.
        let mut single = CredentialPool::new(
            vec![CredentialInput::with_id("solo", "sk-solo-secret")],
            CredentialPoolConfig::default(),
        )
        .unwrap();
        for _ in 0..3 {
            match single.acquire(&clock) {
                CredentialAcquire::Selected(lease) => {
                    assert_eq!(lease.key_id(), "solo");
                    assert_eq!(lease.secret(), "sk-solo-secret");
                }
                other => panic!("expected Selected, got {other:?}"),
            }
        }

        // Multi-key pool rotates deterministically k1 -> k2 -> k3 -> k1.
        let mut multi = CredentialPool::new(
            vec![
                CredentialInput::with_id("k1", "sk-one"),
                CredentialInput::with_id("k2", "sk-two"),
                CredentialInput::with_id("k3", "sk-three"),
            ],
            CredentialPoolConfig::default(),
        )
        .unwrap();
        let acquired: Vec<String> = (0..6)
            .map(|_| match multi.acquire(&clock) {
                CredentialAcquire::Selected(lease) => lease.key_id().to_owned(),
                other => panic!("expected Selected, got {other:?}"),
            })
            .collect();
        assert_eq!(acquired, vec!["k1", "k2", "k3", "k1", "k2", "k3"]);
    }

    #[test]
    fn retry_after_clamping_and_exponential_backoff_with_cap_and_success_reset() {
        let clock = TestClock::new(1_000);
        let cfg = CredentialPoolConfig {
            base_cooldown_ms: 1_000,
            max_cooldown_ms: 8_000,
            max_retry_after_ms: 15_000,
        };
        let mut pool = CredentialPool::new(
            vec![
                CredentialInput::with_id("k1", "sk-1"),
                CredentialInput::with_id("k2", "sk-2"),
            ],
            cfg,
        )
        .unwrap();

        // Failure 1 on k1 (5xx): backoff = 1000 * 2^0 = 1000ms.
        let out1 = pool
            .report_failure("k1", CredentialFailureKind::ServerError, None, &clock)
            .unwrap();
        assert_eq!(
            out1,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k1".to_owned(),
                cooldown_ms: 1_000,
                ready_at_ms: 2_000,
                consecutive_failures: 1,
            }
        );

        // Next acquire skips cooling k1 and picks k2.
        match pool.acquire(&clock) {
            CredentialAcquire::Selected(lease) => assert_eq!(lease.key_id(), "k2"),
            other => panic!("expected k2, got {other:?}"),
        }

        // Advance clock to 2000ms -> k1 is ready again; fail again (5xx): 2000ms -> 4000ms -> 8000ms -> capped 8000ms.
        clock.set(2_000);
        let out2 = pool
            .report_failure("k1", CredentialFailureKind::ServerError, None, &clock)
            .unwrap();
        assert_eq!(
            out2,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k1".to_owned(),
                cooldown_ms: 2_000,
                ready_at_ms: 4_000,
                consecutive_failures: 2,
            }
        );

        clock.set(4_000);
        let out3 = pool
            .report_failure("k1", CredentialFailureKind::Transient, None, &clock)
            .unwrap();
        assert_eq!(
            out3,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k1".to_owned(),
                cooldown_ms: 4_000,
                ready_at_ms: 8_000,
                consecutive_failures: 3,
            }
        );

        clock.set(8_000);
        let out4 = pool
            .report_failure("k1", CredentialFailureKind::ServerError, None, &clock)
            .unwrap();
        assert_eq!(
            out4,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k1".to_owned(),
                cooldown_ms: 8_000,
                ready_at_ms: 16_000,
                consecutive_failures: 4,
            }
        );

        // 5th consecutive failure stays capped at max_cooldown_ms (8_000).
        clock.set(16_000);
        let out5 = pool
            .report_failure("k1", CredentialFailureKind::ServerError, None, &clock)
            .unwrap();
        assert_eq!(
            out5,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k1".to_owned(),
                cooldown_ms: 8_000,
                ready_at_ms: 24_000,
                consecutive_failures: 5,
            }
        );

        // Success resets consecutive failures and cooldown immediately.
        clock.set(24_000);
        pool.report_success("k1", &clock).unwrap();
        let snap = pool.snapshot(&clock);
        assert_eq!(snap.keys[0].consecutive_failures, 0);
        assert_eq!(snap.keys[0].state, CredentialHealthState::Healthy);

        // 429 with huge Retry-After (999_999ms) is clamped to max_retry_after_ms (15_000ms).
        let out_ra = pool
            .report_failure(
                "k1",
                CredentialFailureKind::RateLimited,
                Some(999_999),
                &clock,
            )
            .unwrap();
        assert_eq!(
            out_ra,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k1".to_owned(),
                cooldown_ms: 15_000,
                ready_at_ms: 39_000,
                consecutive_failures: 1,
            }
        );

        // 429 with small Retry-After (200ms) respects max(computed_backoff=1000, 200) = 1000ms on k2.
        let out_ra_small = pool
            .report_failure("k2", CredentialFailureKind::RateLimited, Some(200), &clock)
            .unwrap();
        assert_eq!(
            out_ra_small,
            CredentialFailureOutcome::CoolingDown {
                key_id: "k2".to_owned(),
                cooldown_ms: 1_000,
                ready_at_ms: 25_000,
                consecutive_failures: 1,
            }
        );

        // Both cooling down: earliest ready is k2 at 25_000 (wait 1_000ms).
        assert_eq!(
            pool.acquire(&clock),
            CredentialAcquire::AllCoolingDown {
                earliest_ready_at_ms: 25_000,
                wait_ms: 1_000,
            }
        );

        // Advance clock by 1_000ms -> k2 recovers!
        clock.advance(1_000);
        match pool.acquire(&clock) {
            CredentialAcquire::Selected(lease) => assert_eq!(lease.key_id(), "k2"),
            other => panic!("expected k2 recovery, got {other:?}"),
        }
    }

    #[test]
    fn auth_quarantine_exhaustion_and_explicit_restore() {
        let clock = TestClock::new(5_000);
        let mut pool = CredentialPool::new(
            vec![
                CredentialInput::with_id("k1", "sk-1"),
                CredentialInput::with_id("k2", "sk-2"),
            ],
            CredentialPoolConfig::default(),
        )
        .unwrap();

        // Quarantine k1 on 401/403.
        assert_eq!(
            pool.report_failure("k1", CredentialFailureKind::AuthRejected, None, &clock)
                .unwrap(),
            CredentialFailureOutcome::Quarantined {
                key_id: "k1".to_owned()
            }
        );

        // Even a late report_success does not silently lift AuthInvalid quarantine.
        pool.report_success("k1", &clock).unwrap();
        let snap = pool.snapshot(&clock);
        assert_eq!(snap.keys[0].state, CredentialHealthState::AuthInvalid);
        assert_eq!(snap.quarantined_count, 1);

        // Only k2 is selectable now.
        match pool.acquire(&clock) {
            CredentialAcquire::Selected(lease) => assert_eq!(lease.key_id(), "k2"),
            other => panic!("expected k2, got {other:?}"),
        }

        // Quarantine k2 -> AllExhausted.
        pool.report_failure("k2", CredentialFailureKind::AuthRejected, None, &clock)
            .unwrap();
        assert_eq!(pool.acquire(&clock), CredentialAcquire::AllExhausted);

        // Restore k1 explicitly -> k1 is selectable again.
        pool.restore_key("k1").unwrap();
        match pool.acquire(&clock) {
            CredentialAcquire::Selected(lease) => assert_eq!(lease.key_id(), "k1"),
            other => panic!("expected restored k1, got {other:?}"),
        }

        // Unknown key fails closed.
        assert_eq!(
            pool.restore_key("no-such-key").unwrap_err(),
            CredentialPoolError::UnknownKey {
                key_id: "no-such-key".to_owned()
            }
        );
    }

    #[test]
    fn non_auth_failures_on_quarantined_key_preserve_quarantined_outcome_and_state() {
        let clock = TestClock::new(10_000);
        let mut pool = CredentialPool::new(
            vec![CredentialInput::with_id("k1", "sk-quarantined")],
            CredentialPoolConfig::default(),
        )
        .unwrap();

        // Initial auth rejection quarantines the key.
        assert_eq!(
            pool.report_failure("k1", CredentialFailureKind::AuthRejected, None, &clock)
                .unwrap(),
            CredentialFailureOutcome::Quarantined {
                key_id: "k1".to_owned(),
            }
        );
        assert_eq!(pool.entries[0].cooldown_until_ms, None);

        // Subsequent non-auth failures (e.g., from concurrent in-flight requests) must stay Quarantined
        // and never set a misleading cooldown_until_ms or return CoolingDown.
        for (kind, retry_after) in [
            (CredentialFailureKind::RateLimited, Some(30_000)),
            (CredentialFailureKind::ServerError, None),
            (CredentialFailureKind::Transient, Some(5_000)),
        ] {
            let outcome = pool
                .report_failure("k1", kind, retry_after, &clock)
                .unwrap();
            assert_eq!(
                outcome,
                CredentialFailureOutcome::Quarantined {
                    key_id: "k1".to_owned(),
                }
            );
            assert_eq!(pool.entries[0].cooldown_until_ms, None);
            assert_eq!(pool.acquire(&clock), CredentialAcquire::AllExhausted);

            let snap = pool.snapshot(&clock);
            assert_eq!(snap.quarantined_count, 1);
            assert_eq!(snap.cooling_down_count, 0);
            assert_eq!(snap.healthy_count, 0);
            assert_eq!(snap.keys[0].state, CredentialHealthState::AuthInvalid);
            assert_eq!(snap.keys[0].consecutive_failures, 0);
        }

        // Advancing time far beyond any Retry-After still keeps the key unavailable.
        clock.advance(3_600_000);
        assert_eq!(pool.acquire(&clock), CredentialAcquire::AllExhausted);

        // Explicit restore_key returns the key to healthy and selectable state.
        pool.restore_key("k1").unwrap();
        assert_eq!(pool.entries[0].cooldown_until_ms, None);
        match pool.acquire(&clock) {
            CredentialAcquire::Selected(lease) => assert_eq!(lease.key_id(), "k1"),
            other => panic!("expected restored k1, got {other:?}"),
        }
    }

    #[test]
    fn overflow_safety_near_u64_max_and_high_failure_counts() {
        let clock = TestClock::new(u64::MAX - 500);
        let cfg = CredentialPoolConfig {
            base_cooldown_ms: u64::MAX / 2,
            max_cooldown_ms: u64::MAX,
            max_retry_after_ms: u64::MAX,
        };
        let mut pool =
            CredentialPool::new(vec![CredentialInput::with_id("k1", "sk-overflow")], cfg).unwrap();

        // Repeated failures saturate safely with zero panics/wraparound.
        for _ in 0..80 {
            let outcome = pool
                .report_failure(
                    "k1",
                    CredentialFailureKind::RateLimited,
                    Some(u64::MAX),
                    &clock,
                )
                .unwrap();
            match outcome {
                CredentialFailureOutcome::CoolingDown { ready_at_ms, .. } => {
                    assert_eq!(ready_at_ms, u64::MAX);
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }

        assert_eq!(
            pool.acquire(&clock),
            CredentialAcquire::AllCoolingDown {
                earliest_ready_at_ms: u64::MAX,
                wait_ms: 500,
            }
        );

        // At u64::MAX, now_ms < ready_at_ms is false so key is selectable again (no permanent deadlock).
        clock.set(u64::MAX);
        assert!(matches!(
            pool.acquire(&clock),
            CredentialAcquire::Selected(_)
        ));
    }

    #[test]
    fn d59_secret_redaction_in_debug_display_errors_and_snapshots() {
        let secret = "sk-live-ULTRA-SENSITIVE-9876543210-CANARY";
        let input = CredentialInput::new(secret);
        let input_dbg = format!("{input:?}");
        assert!(
            !input_dbg.contains(secret),
            "CredentialInput Debug leaked secret: {input_dbg}"
        );
        assert!(input_dbg.contains(REDACTED_SECRET_PLACEHOLDER));

        let clock = TestClock::new(100);
        let mut pool = CredentialPool::new(vec![input], CredentialPoolConfig::default()).unwrap();

        let pool_dbg = format!("{pool:?}");
        assert!(
            !pool_dbg.contains(secret),
            "CredentialPool Debug leaked secret: {pool_dbg}"
        );
        assert!(pool_dbg.contains(REDACTED_SECRET_PLACEHOLDER));

        let lease = match pool.acquire(&clock) {
            CredentialAcquire::Selected(l) => l,
            other => panic!("expected Selected, got {other:?}"),
        };
        assert_eq!(lease.secret(), secret);
        assert!(!lease.key_id().contains(secret));
        assert!(lease.key_id().starts_with("key-"));

        let lease_dbg = format!("{lease:?}");
        let lease_disp = format!("{lease}");
        assert!(!lease_dbg.contains(secret), "lease Debug leaked secret");
        assert!(!lease_disp.contains(secret), "lease Display leaked secret");
        assert!(lease_dbg.contains(REDACTED_SECRET_PLACEHOLDER));
        assert!(lease_disp.contains(REDACTED_SECRET_PLACEHOLDER));

        let snap = pool.snapshot(&clock);
        let snap_json = serde_json::to_string(&snap).unwrap();
        assert!(
            !snap_json.contains(secret),
            "snapshot JSON leaked secret: {snap_json}"
        );

        let err_dup = CredentialPool::new(
            vec![CredentialInput::new(secret), CredentialInput::new(secret)],
            CredentialPoolConfig::default(),
        )
        .unwrap_err();
        let err_str = format!("{err_dup} / {err_dup:?}");
        assert!(
            !err_str.contains(secret),
            "error leaked secret material: {err_str}"
        );
    }
}
