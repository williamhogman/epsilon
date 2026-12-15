//! Fail-closed Layer 1 bus error types (`ADR 0020`, `ADR 0021`, `OPP-02`).

use std::fmt;

/// Unified error type for `epsilon-bus` transport, cryptography, authorization, and rendezvous I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusError {
    Crypto(String),
    InvalidInput(String),
    InvalidEntry(String),
    Unauthorized(String),
    InvalidState(String),
    LimitExceeded(String),
    NotFound(String),
    Io(String),
    Transport(String),
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "crypto error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::InvalidEntry(msg) => write!(f, "invalid entry: {msg}"),
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid state: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "limit exceeded: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

impl std::error::Error for BusError {}

/// Convenience result alias for `epsilon-bus`.
pub type BusResult<T> = Result<T, BusError>;
