//! Fail-closed error taxonomy for `epsilon-coord` (ADR 0027).

use epsilon_crypto::CryptoError;
use thiserror::Error;

/// Result alias for coordinator operations.
pub type CoordResult<T> = Result<T, CoordError>;

/// Fail-closed error variants covering directory, PAKE pairing, blinded mailbox,
/// hosting auth/PoW, multi-coordinator failover, and multiplayer policy enforcement.
#[derive(Debug, Error)]
pub enum CoordError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("invalid Ed25519 signature: {0}")]
    InvalidSignature(String),

    #[error("identity mismatch: expected '{expected}', got '{actual}'")]
    IdentityMismatch { expected: String, actual: String },

    #[error("record expired at {expires_at_ms} ms (now: {now_ms} ms)")]
    Expired { expires_at_ms: u64, now_ms: u64 },

    #[error(
        "directory epoch rollback for peer '{peer_id}': last_seen={last_seen}, received={received}"
    )]
    EpochRollback {
        peer_id: String,
        last_seen: u64,
        received: u64,
    },

    #[error("invalid Ristretto255 PAKE point (malformed or identity element)")]
    InvalidPakePoint,

    #[error("invalid pairing PIN: {0}")]
    InvalidPin(String),

    #[error("PAKE key confirmation failed (wrong PIN or active MITM)")]
    KeyConfirmationFailed,

    #[error("pairing slot not found")]
    SlotNotFound,

    #[error("pairing slot permanently burned after failed attempts")]
    SlotBurned,

    #[error("pairing slot already completed")]
    SlotCompleted,

    #[error("pairing slot expired")]
    SlotExpired,

    #[error("rate limit exceeded")]
    RateLimited,

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("invalid proof of work: {0}")]
    InvalidPow(String),

    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),

    #[error("payload exceeds maximum allowed byte size")]
    PayloadTooLarge,

    #[error("not found")]
    NotFound,

    #[error(
        "mailbox equivocation detected for sender '{sender_node_id}' at causal_seq {causal_seq}: existing={existing_head_hash}, conflicting={conflicting_head_hash}"
    )]
    EquivocationDetected {
        sender_node_id: String,
        causal_seq: u64,
        existing_head_hash: String,
        conflicting_head_hash: String,
    },

    #[error("causal head hash chain broken: {0}")]
    CausalChainBroken(String),

    #[error("swarm membership log error: {0}")]
    MembershipError(String),

    #[error("multiplayer access policy denied: {0}")]
    PolicyDenied(String),

    #[error("failed to unwrap X25519 epoch swarm key")]
    KeyUnwrapFailed,

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("coordinator HTTP error {status}: {message}")]
    HttpStatus { status: u16, message: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("all coordinators failed: {0:?}")]
    AllCoordinatorsFailed(Vec<String>),
}
