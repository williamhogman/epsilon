//! Typed error surface for `epsilon-crypto` (`PR-08`, ADR 0021).

use thiserror::Error;

/// Fail-closed error type returned by `epsilon-crypto` primitives, certificate
/// authorizers, and optional L1 transport seams.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("invalid entry: {0}")]
    InvalidEntry(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("invalid state: {0}")]
    InvalidState(String),

    #[error("limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("io error: {0}")]
    Io(String),

    #[error("transport error: {0}")]
    Transport(String),
}

/// Result alias for `epsilon-crypto` operations.
pub type CryptoResult<T> = Result<T, CryptoError>;

// Static compile-time guarantee that `CryptoError` is `Send + Sync + 'static`.
const _: fn() = || {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<CryptoError>();
};
