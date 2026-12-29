//! Blind E2EE WebSocket Stream Relay (`/v1/relay/daemon/{slot}/ws` and `/v1/relay/client/ws`).
//!
//! Hard Trustless Invariant (ADR 0027):
//! - The relay forwards opaque E2EE ciphertext bytes strictly by blinded `{slot}` identifier
//!   (`mesh_crypto::validate_slot_id`), NEVER raw `PeerId`, and NEVER inspects stream payloads.
//! - Daemon slot registration requires a non-empty opaque `slot_claim_token` (supplied via
//!   `X-Epsilon-Relay-Claim` header or first-frame `RelayOp::Auth`), whose SHA-256 hash is pinned
//!   to `{slot}` in constant time so an attacker knowing `{slot}` can NEVER hijack or evict an
//!   active daemon while the legitimate daemon can seamlessly reconnect with the matching token.
//! - Supports both native HTTP upgrade auth headers AND mandatory first-frame `RelayOp::Auth`
//!   (for browser WebSockets that cannot attach custom HTTP upgrade headers) under both
//!   `HostingMode::Private` and `HostingMode::Open`.
//! - Enforces strict memory, slot, stream, frame-size, clamped per-stream directional credit
//!   bounds, and fail-closed overflow teardown (zero silent frame drops or leaked stream entries).

use std::collections::BTreeMap;
#[cfg(feature = "server")]
use std::collections::{BTreeSet, VecDeque};
#[cfg(feature = "server")]
use std::sync::Arc;
use std::sync::Mutex;
#[cfg(feature = "server")]
use std::time::Duration;

#[cfg(feature = "server")]
use futures::{SinkExt, StreamExt};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, header};
#[cfg(feature = "server")]
use hyper_util::rt::TokioIo;
#[cfg(feature = "server")]
use mesh_crypto::{Clock, constant_time_eq};
use mesh_crypto::{sha256, validate_slot_id};
use serde::{Deserialize, Serialize};
#[cfg(feature = "server")]
use tokio::sync::{broadcast, mpsc};
#[cfg(feature = "server")]
use tokio_tungstenite::WebSocketStream;
#[cfg(feature = "server")]
use tokio_tungstenite::tungstenite::Message;
#[cfg(feature = "server")]
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
#[cfg(feature = "server")]
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
#[cfg(feature = "server")]
use tracing::{debug, warn};

#[cfg(feature = "server")]
use crate::auth::{
    CertVerifier, SpentPowCache, verify_pow_header_and_spend_with_brand,
    verify_pow_header_with_brand, verify_private_auth_with,
};
use crate::auth::{CoordAuth, build_auth_headers_with_brand};
use crate::brand::CoordBrandConfig;
#[cfg(feature = "server")]
use crate::config::HostingMode;
use crate::config::RelayStreamLimits;
use crate::error::{CoordError, CoordResult};

/// Fixed 5-byte binary relay frame header: `[stream_id: u32 BE || relay_op: u8]`.
pub const RELAY_HEADER_LEN: usize = 5;

/// Default native HTTP upgrade header carrying the daemon's opaque blind-relay slot ownership
/// claim token (`16..=256` non-whitespace ASCII bytes; hashed with SHA-256 on the relay).
pub const HEADER_RELAY_CLAIM: &str = CoordBrandConfig::EPSILON_DEFAULT.header_relay_claim;

const MIN_CLAIM_TOKEN_LEN: usize = 16;
const MAX_CLAIM_TOKEN_LEN: usize = 256;

/// Binary relay framing opcodes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayOp {
    /// Client -> Relay: `[slot_len: u16 BE || slot_utf8 || initial_payload...]`.
    /// Relay -> Daemon: `[initial_payload...]` on the assigned `daemon_stream_id`.
    Open = 0x01,
    /// Bidirectional opaque E2EE ciphertext bytes.
    Data = 0x02,
    /// Stream close / teardown.
    Close = 0x03,
    /// Per-stream directional flow-control credit grant: `[credits: u32 BE]`.
    Credit = 0x04,
    /// Relay -> Peer error frame: `[code: u8 || message_utf8]`.
    Error = 0x05,
    /// First-frame UTF-8 JSON authentication payload (on `stream_id == 0`).
    Auth = 0x06,
    /// Client -> Relay (`stream_id == 0`): watch up to `max_watched_slots_per_client` slots
    /// (`[count: u8 || (slot_len: u16 BE || slot_utf8)...]`) (ADR 0029).
    WatchSlot = 0x07,
    /// Relay -> Client (`stream_id == 0`): slot liveness notification
    /// (`[slot_len: u16 BE || slot_utf8 || status: u8 || ts_ms: u64 BE]`) (ADR 0029).
    SlotStatus = 0x08,
    /// Daemon -> Relay (`stream_id == 0`): graceful transition signal (`[reason: u8]`) (ADR 0029).
    Goodbye = 0x09,
}

impl RelayOp {
    pub fn from_u8(byte: u8) -> CoordResult<Self> {
        match byte {
            0x01 => Ok(Self::Open),
            0x02 => Ok(Self::Data),
            0x03 => Ok(Self::Close),
            0x04 => Ok(Self::Credit),
            0x05 => Ok(Self::Error),
            0x06 => Ok(Self::Auth),
            0x07 => Ok(Self::WatchSlot),
            0x08 => Ok(Self::SlotStatus),
            0x09 => Ok(Self::Goodbye),
            other => Err(CoordError::InvalidInput(format!(
                "unknown relay opcode 0x{other:02x}"
            ))),
        }
    }
}

/// Slot liveness states carried by [`RelayOp::SlotStatus`] (ADR 0029).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySlotState {
    Offline = 0x00,
    Online = 0x01,
    GracefulSleep = 0x02,
    Upgrading = 0x03,
}

impl RelaySlotState {
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Offline),
            0x01 => Some(Self::Online),
            0x02 => Some(Self::GracefulSleep),
            0x03 => Some(Self::Upgrading),
            _ => None,
        }
    }
}

/// Graceful daemon transition reason carried by [`RelayOp::Goodbye`] (ADR 0029).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayGoodbyeReason {
    Sleeping = 0x01,
    Upgrading = 0x02,
    Shutdown = 0x03,
}

impl RelayGoodbyeReason {
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Sleeping),
            0x02 => Some(Self::Upgrading),
            0x03 => Some(Self::Shutdown),
            _ => None,
        }
    }

    pub const fn to_slot_state(self) -> RelaySlotState {
        match self {
            Self::Sleeping => RelaySlotState::GracefulSleep,
            Self::Upgrading => RelaySlotState::Upgrading,
            Self::Shutdown => RelaySlotState::Offline,
        }
    }
}

/// Machine-readable error codes carried in [`RelayOp::Error`] frames.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayErrorCode {
    SlotOffline = 0x01,
    StreamLimitExceeded = 0x02,
    ProtocolError = 0x03,
    FlowControlExceeded = 0x04,
    StreamNotFound = 0x05,
    Unauthorized = 0x06,
}

impl RelayErrorCode {
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::SlotOffline),
            0x02 => Some(Self::StreamLimitExceeded),
            0x03 => Some(Self::ProtocolError),
            0x04 => Some(Self::FlowControlExceeded),
            0x05 => Some(Self::StreamNotFound),
            0x06 => Some(Self::Unauthorized),
            _ => None,
        }
    }
}

/// First-frame JSON payload carried inside [`RelayOp::Auth`] (`stream_id == 0`) so browser
/// WebSockets (which cannot set custom HTTP upgrade headers) authenticate identically to native
/// HTTP callers under [`HostingMode::Private`] or [`HostingMode::Open`], and daemons supply their
/// opaque `slot_claim_token` for blind slot ownership verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAuthFrame {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_cert_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow: Option<String>,
    /// Daemon-only opaque slot ownership proof (`16..=256` bytes, SHA-256 hashed on the relay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_claim_token: Option<String>,
}

impl RelayAuthFrame {
    /// Construct a first-frame auth payload carrying a Private-mode bearer token.
    pub fn with_token(token: impl Into<String>) -> Self {
        Self {
            token: Some(token.into()),
            ..Self::default()
        }
    }

    /// Construct a first-frame auth payload carrying a daemon slot ownership `slot_claim_token`.
    pub fn with_slot_claim(claim_token: impl Into<String>) -> Self {
        Self {
            slot_claim_token: Some(claim_token.into()),
            ..Self::default()
        }
    }

    /// Attach a daemon `slot_claim_token` to an existing [`RelayAuthFrame`].
    pub fn with_slot_claim_token(mut self, claim_token: impl Into<String>) -> Self {
        self.slot_claim_token = Some(claim_token.into());
        self
    }

    /// Build a [`RelayAuthFrame`] from any [`CoordAuth`] strategy for a `GET <path>` upgrade
    /// using [`CoordBrandConfig::EPSILON_DEFAULT`].
    pub fn from_coord_auth<Scope: Serialize>(
        auth: &CoordAuth<Scope>,
        path: &str,
        now_ms: u64,
    ) -> CoordResult<Self> {
        Self::from_coord_auth_with_brand(auth, &CoordBrandConfig::EPSILON_DEFAULT, path, now_ms)
    }

    /// Build a [`RelayAuthFrame`] from any [`CoordAuth`] strategy for a `GET <path>` upgrade
    /// using an explicit [`CoordBrandConfig`].
    pub fn from_coord_auth_with_brand<Scope: Serialize>(
        auth: &CoordAuth<Scope>,
        brand: &CoordBrandConfig,
        path: &str,
        now_ms: u64,
    ) -> CoordResult<Self> {
        let headers = build_auth_headers_with_brand(auth, brand, "GET", path, &[], now_ms)?;
        let mut frame = Self::default();
        for (name, value) in headers {
            if name == "authorization" {
                if let Some(tok) = value.strip_prefix("Bearer ") {
                    frame.token = Some(tok.to_owned());
                }
            } else if name == brand.header_node_id {
                frame.node_id = Some(value);
            } else if name == brand.header_pubkey_hex {
                frame.pubkey_hex = Some(value);
            } else if name == brand.header_timestamp_ms {
                frame.timestamp_ms = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| CoordError::InvalidInput("invalid timestamp".to_owned()))?,
                );
            } else if name == brand.header_signature {
                frame.signature = Some(value);
            } else if name == brand.header_node_cert {
                frame.node_cert_b64 = Some(value);
            } else if name == brand.header_pow {
                frame.pow = Some(value);
            }
        }
        Ok(frame)
    }

    /// Convert this auth frame into a synthetic HTTP [`HeaderMap`] verified by `auth.rs` using
    /// [`CoordBrandConfig::EPSILON_DEFAULT`].
    pub fn to_header_map(&self) -> CoordResult<HeaderMap> {
        self.to_header_map_with_brand(&CoordBrandConfig::EPSILON_DEFAULT)
    }

    /// Convert this auth frame into a synthetic HTTP [`HeaderMap`] verified by `auth.rs` using
    /// an explicit [`CoordBrandConfig`].
    pub fn to_header_map_with_brand(&self, brand: &CoordBrandConfig) -> CoordResult<HeaderMap> {
        let mut map = HeaderMap::new();
        if let Some(ref token) = self.token {
            let val = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| CoordError::Unauthorized("invalid bearer token header".to_owned()))?;
            map.insert(header::AUTHORIZATION, val);
        }
        let insert_custom = |map: &mut HeaderMap, key: &str, val: &str| -> CoordResult<()> {
            let hname = HeaderName::from_bytes(key.as_bytes())
                .map_err(|_| CoordError::Unauthorized(format!("invalid auth header {key}")))?;
            let hval = HeaderValue::from_str(val)
                .map_err(|_| CoordError::Unauthorized(format!("invalid auth field {key}")))?;
            map.insert(hname, hval);
            Ok(())
        };
        if let Some(ref v) = self.node_id {
            insert_custom(&mut map, brand.header_node_id, v)?;
        }
        if let Some(ref v) = self.pubkey_hex {
            insert_custom(&mut map, brand.header_pubkey_hex, v)?;
        }
        if let Some(ts) = self.timestamp_ms {
            insert_custom(&mut map, brand.header_timestamp_ms, &ts.to_string())?;
        }
        if let Some(ref v) = self.signature {
            insert_custom(&mut map, brand.header_signature, v)?;
        }
        if let Some(ref v) = self.node_cert_b64 {
            insert_custom(&mut map, brand.header_node_cert, v)?;
        }
        if let Some(ref v) = self.pow {
            insert_custom(&mut map, brand.header_pow, v)?;
        }
        Ok(map)
    }
}

/// Validate a non-empty daemon `slot_claim_token` (`16..=256` printable non-whitespace ASCII bytes)
/// and return its SHA-256 digest for constant-time comparison on the blind relay.
pub fn hash_slot_claim_token(token: &str) -> CoordResult<[u8; 32]> {
    if !(MIN_CLAIM_TOKEN_LEN..=MAX_CLAIM_TOKEN_LEN).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(CoordError::InvalidInput(format!(
            "slot_claim_token must be {MIN_CLAIM_TOKEN_LEN}..={MAX_CLAIM_TOKEN_LEN} non-whitespace ASCII characters"
        )));
    }
    Ok(sha256(token.as_bytes()))
}

/// Extract and hash an optional claim-token HTTP header by name fail-closed.
#[cfg(feature = "server")]
pub(crate) fn parse_named_claim_token_header(
    headers: &HeaderMap,
    header_name: &str,
) -> CoordResult<Option<[u8; 32]>> {
    let mut vals = headers.get_all(header_name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(CoordError::InvalidInput(format!(
            "duplicate {header_name} header"
        )));
    }
    let raw = first
        .to_str()
        .map_err(|_| CoordError::InvalidInput(format!("invalid {header_name} header")))?;
    hash_slot_claim_token(raw).map(Some)
}

/// Extract and hash an optional daemon relay-claim HTTP upgrade header fail-closed.
#[cfg(feature = "server")]
pub(crate) fn parse_claim_token_header(
    headers: &HeaderMap,
    brand: &CoordBrandConfig,
) -> CoordResult<Option<[u8; 32]>> {
    parse_named_claim_token_header(headers, brand.header_relay_claim)
}

/// Decoded 5-byte binary relay frame: `[stream_id: u32 BE || op: u8 || payload...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFrame {
    pub stream_id: u32,
    pub op: RelayOp,
    pub payload: Vec<u8>,
}

impl RelayFrame {
    pub fn encode(&self, max_payload_bytes: usize) -> CoordResult<Vec<u8>> {
        if self.payload.len() > max_payload_bytes {
            return Err(CoordError::PayloadTooLarge);
        }
        let mut out = Vec::with_capacity(RELAY_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.push(self.op as u8);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8], max_payload_bytes: usize) -> CoordResult<Self> {
        if bytes.len() < RELAY_HEADER_LEN {
            return Err(CoordError::InvalidInput(format!(
                "truncated relay frame ({} < {RELAY_HEADER_LEN} bytes)",
                bytes.len()
            )));
        }
        let payload_len = bytes.len() - RELAY_HEADER_LEN;
        if payload_len > max_payload_bytes {
            return Err(CoordError::PayloadTooLarge);
        }
        let stream_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let op = RelayOp::from_u8(bytes[4])?;
        Ok(Self {
            stream_id,
            op,
            payload: bytes[RELAY_HEADER_LEN..].to_vec(),
        })
    }

    /// Build a client -> relay `Open` frame: `[slot_len: u16 BE || slot_utf8 || initial_payload...]`.
    pub fn open_client(stream_id: u32, slot_id: &str, initial_payload: &[u8]) -> CoordResult<Self> {
        validate_slot_id(slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        let slot_bytes = slot_id.as_bytes();
        let slot_len = u16::try_from(slot_bytes.len())
            .map_err(|_| CoordError::InvalidInput("slot_id length overflow".to_owned()))?;
        let mut payload = Vec::with_capacity(2 + slot_bytes.len() + initial_payload.len());
        payload.extend_from_slice(&slot_len.to_be_bytes());
        payload.extend_from_slice(slot_bytes);
        payload.extend_from_slice(initial_payload);
        Ok(Self {
            stream_id,
            op: RelayOp::Open,
            payload,
        })
    }

    /// Parse a client -> relay `Open` payload into `(slot_id, initial_payload)`.
    pub fn parse_client_open(payload: &[u8]) -> CoordResult<(String, Vec<u8>)> {
        if payload.len() < 2 {
            return Err(CoordError::InvalidInput(
                "truncated Open payload (missing slot_len)".to_owned(),
            ));
        }
        let slot_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if payload.len() < 2 + slot_len {
            return Err(CoordError::InvalidInput(
                "truncated Open payload (slot exceeds frame)".to_owned(),
            ));
        }
        let slot_str = std::str::from_utf8(&payload[2..2 + slot_len])
            .map_err(|_| CoordError::InvalidInput("Open slot_id is not valid UTF-8".to_owned()))?;
        validate_slot_id(slot_str).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        Ok((slot_str.to_owned(), payload[2 + slot_len..].to_vec()))
    }

    /// Build a relay -> daemon `Open` frame carrying the opaque `initial_payload`.
    pub fn open_daemon(stream_id: u32, initial_payload: Vec<u8>) -> Self {
        Self {
            stream_id,
            op: RelayOp::Open,
            payload: initial_payload,
        }
    }

    pub fn data(stream_id: u32, payload: Vec<u8>) -> Self {
        Self {
            stream_id,
            op: RelayOp::Data,
            payload,
        }
    }

    pub fn close(stream_id: u32) -> Self {
        Self {
            stream_id,
            op: RelayOp::Close,
            payload: Vec::new(),
        }
    }

    pub fn credit(stream_id: u32, credits: u32) -> Self {
        Self {
            stream_id,
            op: RelayOp::Credit,
            payload: credits.to_be_bytes().to_vec(),
        }
    }

    pub fn parse_credit(payload: &[u8]) -> CoordResult<u32> {
        if payload.len() != 4 {
            return Err(CoordError::InvalidInput(format!(
                "Credit frame payload must be 4 bytes, got {}",
                payload.len()
            )));
        }
        let credits = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if credits == 0 {
            return Err(CoordError::InvalidInput(
                "Credit grant must be >= 1".to_owned(),
            ));
        }
        Ok(credits)
    }

    pub fn error(stream_id: u32, code: RelayErrorCode, message: &str) -> Self {
        let mut payload = Vec::with_capacity(1 + message.len());
        payload.push(code as u8);
        payload.extend_from_slice(message.as_bytes());
        Self {
            stream_id,
            op: RelayOp::Error,
            payload,
        }
    }

    pub fn parse_error(payload: &[u8]) -> CoordResult<(RelayErrorCode, String)> {
        if payload.is_empty() {
            return Err(CoordError::InvalidInput(
                "empty Error frame payload".to_owned(),
            ));
        }
        let code = RelayErrorCode::from_u8(payload[0]).ok_or_else(|| {
            CoordError::InvalidInput(format!("unknown relay error code 0x{:02x}", payload[0]))
        })?;
        let msg = String::from_utf8_lossy(&payload[1..]).into_owned();
        Ok((code, msg))
    }

    pub fn auth(auth: &RelayAuthFrame) -> CoordResult<Self> {
        let payload =
            serde_json::to_vec(auth).map_err(|e| CoordError::Serialization(e.to_string()))?;
        Ok(Self {
            stream_id: 0,
            op: RelayOp::Auth,
            payload,
        })
    }

    pub fn parse_auth(payload: &[u8]) -> CoordResult<RelayAuthFrame> {
        serde_json::from_slice(payload).map_err(|e| CoordError::Serialization(e.to_string()))
    }

    /// Build a client -> relay `WatchSlot` frame (`stream_id == 0`):
    /// `[count: u8 || (slot_len: u16 BE || slot_utf8)...]`.
    pub fn watch_slots(slots: &[&str]) -> CoordResult<Self> {
        let count = u8::try_from(slots.len())
            .map_err(|_| CoordError::InvalidInput("too many watched slots".to_owned()))?;
        let mut payload = Vec::with_capacity(1 + slots.len() * 34);
        payload.push(count);
        for slot in slots {
            validate_slot_id(slot).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
            let bytes = slot.as_bytes();
            let len = u16::try_from(bytes.len())
                .map_err(|_| CoordError::InvalidInput("slot_id length overflow".to_owned()))?;
            payload.extend_from_slice(&len.to_be_bytes());
            payload.extend_from_slice(bytes);
        }
        Ok(Self {
            stream_id: 0,
            op: RelayOp::WatchSlot,
            payload,
        })
    }

    /// Parse a client -> relay `WatchSlot` payload enforcing `max_slots` fail-closed.
    pub fn parse_watch_slots(payload: &[u8], max_slots: usize) -> CoordResult<Vec<String>> {
        if payload.is_empty() {
            return Err(CoordError::InvalidInput(
                "empty WatchSlot payload".to_owned(),
            ));
        }
        let count = usize::from(payload[0]);
        if count > max_slots {
            return Err(CoordError::InvalidInput(format!(
                "WatchSlot count {count} exceeds max_watched_slots_per_client ({max_slots})"
            )));
        }
        let mut offset = 1usize;
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            if offset + 2 > payload.len() {
                return Err(CoordError::InvalidInput(
                    "truncated WatchSlot entry length".to_owned(),
                ));
            }
            let slot_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
            offset += 2;
            if offset + slot_len > payload.len() {
                return Err(CoordError::InvalidInput(
                    "truncated WatchSlot slot_id".to_owned(),
                ));
            }
            let slot = std::str::from_utf8(&payload[offset..offset + slot_len]).map_err(|_| {
                CoordError::InvalidInput("WatchSlot slot_id is not valid UTF-8".to_owned())
            })?;
            validate_slot_id(slot).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
            slots.push(slot.to_owned());
            offset += slot_len;
        }
        if offset != payload.len() {
            return Err(CoordError::InvalidInput(
                "trailing bytes in WatchSlot payload".to_owned(),
            ));
        }
        Ok(slots)
    }

    /// Build a relay -> client `SlotStatus` frame (`stream_id == 0`):
    /// `[slot_len: u16 BE || slot_utf8 || status: u8 || ts_ms: u64 BE]`.
    pub fn slot_status(slot_id: &str, state: RelaySlotState, ts_ms: u64) -> CoordResult<Self> {
        validate_slot_id(slot_id).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        let bytes = slot_id.as_bytes();
        let len = u16::try_from(bytes.len())
            .map_err(|_| CoordError::InvalidInput("slot_id length overflow".to_owned()))?;
        let mut payload = Vec::with_capacity(2 + bytes.len() + 1 + 8);
        payload.extend_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(bytes);
        payload.push(state as u8);
        payload.extend_from_slice(&ts_ms.to_be_bytes());
        Ok(Self {
            stream_id: 0,
            op: RelayOp::SlotStatus,
            payload,
        })
    }

    /// Parse a relay -> client `SlotStatus` payload into `(slot_id, state, ts_ms)`.
    pub fn parse_slot_status(payload: &[u8]) -> CoordResult<(String, RelaySlotState, u64)> {
        if payload.len() < 2 + 1 + 8 {
            return Err(CoordError::InvalidInput(
                "truncated SlotStatus payload".to_owned(),
            ));
        }
        let slot_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if payload.len() != 2 + slot_len + 1 + 8 {
            return Err(CoordError::InvalidInput(
                "malformed SlotStatus payload length".to_owned(),
            ));
        }
        let slot = std::str::from_utf8(&payload[2..2 + slot_len]).map_err(|_| {
            CoordError::InvalidInput("SlotStatus slot_id is not valid UTF-8".to_owned())
        })?;
        validate_slot_id(slot).map_err(|e| CoordError::InvalidInput(e.to_string()))?;
        let state = RelaySlotState::from_u8(payload[2 + slot_len]).ok_or_else(|| {
            CoordError::InvalidInput(format!(
                "unknown SlotStatus state 0x{:02x}",
                payload[2 + slot_len]
            ))
        })?;
        let ts_off = 2 + slot_len + 1;
        let ts_ms = u64::from_be_bytes([
            payload[ts_off],
            payload[ts_off + 1],
            payload[ts_off + 2],
            payload[ts_off + 3],
            payload[ts_off + 4],
            payload[ts_off + 5],
            payload[ts_off + 6],
            payload[ts_off + 7],
        ]);
        Ok((slot.to_owned(), state, ts_ms))
    }

    /// Build a daemon -> relay `Goodbye` frame (`stream_id == 0`): `[reason: u8]`.
    pub fn goodbye(reason: RelayGoodbyeReason) -> Self {
        Self {
            stream_id: 0,
            op: RelayOp::Goodbye,
            payload: vec![reason as u8],
        }
    }

    /// Parse a daemon -> relay `Goodbye` payload into [`RelayGoodbyeReason`].
    pub fn parse_goodbye(payload: &[u8]) -> CoordResult<RelayGoodbyeReason> {
        if payload.len() != 1 {
            return Err(CoordError::InvalidInput(format!(
                "Goodbye payload must be 1 byte, got {}",
                payload.len()
            )));
        }
        RelayGoodbyeReason::from_u8(payload[0]).ok_or_else(|| {
            CoordError::InvalidInput(format!("unknown Goodbye reason 0x{:02x}", payload[0]))
        })
    }
}

/// Evaluate upgrade HTTP headers for `/v1/relay/*` and `/v1/mailbox/*/ws`.
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_relay_upgrade_headers(
    mode: &HostingMode,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
    spent_pow: Option<&Mutex<SpentPowCache>>,
    headers: &HeaderMap,
    path: &str,
    now_ms: u64,
) -> CoordResult<bool> {
    match mode {
        HostingMode::Private(priv_cfg) => {
            let has_upgrade_auth = headers.contains_key(header::AUTHORIZATION)
                || headers.contains_key(brand.header_node_id);
            if !has_upgrade_auth {
                return Ok(false);
            }
            verify_private_auth_with(
                priv_cfg,
                brand,
                cert_verifier,
                headers,
                "GET",
                path,
                &[],
                now_ms,
            )?;
            Ok(true)
        }
        HostingMode::Open(open_cfg) => {
            if open_cfg.pow_difficulty_bits == 0 {
                return Ok(true);
            }
            let Some(pow_raw) = headers.get(brand.header_pow).and_then(|v| v.to_str().ok()) else {
                return Ok(false);
            };
            if let Some(cache_mutex) = spent_pow {
                let mut cache = cache_mutex
                    .lock()
                    .map_err(|_| CoordError::Transport("spent PoW lock poisoned".to_owned()))?;
                verify_pow_header_and_spend_with_brand(
                    pow_raw,
                    brand,
                    "GET",
                    path,
                    &[],
                    now_ms,
                    open_cfg,
                    &mut cache,
                )?;
            } else {
                verify_pow_header_with_brand(pow_raw, brand, "GET", path, &[], now_ms, open_cfg)?;
            }
            Ok(true)
        }
    }
}

/// Verify a first-frame [`RelayAuthFrame`] against the server's [`HostingMode`].
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_relay_auth_frame(
    mode: &HostingMode,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
    spent_pow: Option<&Mutex<SpentPowCache>>,
    auth: &RelayAuthFrame,
    path: &str,
    now_ms: u64,
) -> CoordResult<()> {
    match mode {
        HostingMode::Private(priv_cfg) => {
            let headers = auth.to_header_map_with_brand(brand)?;
            verify_private_auth_with(
                priv_cfg,
                brand,
                cert_verifier,
                &headers,
                "GET",
                path,
                &[],
                now_ms,
            )
        }
        HostingMode::Open(open_cfg) => {
            if open_cfg.pow_difficulty_bits == 0 {
                return Ok(());
            }
            let pow = auth.pow.as_deref().ok_or_else(|| {
                CoordError::InvalidPow("missing PoW solution in relay Auth frame".to_owned())
            })?;
            if let Some(cache_mutex) = spent_pow {
                let mut cache = cache_mutex
                    .lock()
                    .map_err(|_| CoordError::Transport("spent PoW lock poisoned".to_owned()))?;
                verify_pow_header_and_spend_with_brand(
                    pow,
                    brand,
                    "GET",
                    path,
                    &[],
                    now_ms,
                    open_cfg,
                    &mut cache,
                )
            } else {
                verify_pow_header_with_brand(pow, brand, "GET", path, &[], now_ms, open_cfg)
            }
        }
    }
}

// ============================================================================
// Blind Relay Hub State
// ============================================================================

#[cfg(feature = "server")]
struct DaemonEndpoint {
    daemon_id: u64,
    tx: mpsc::Sender<RelayFrame>,
    next_stream_id: u32,
    streams: BTreeSet<u32>,
    goodbye_state: Option<RelaySlotState>,
}

#[cfg(feature = "server")]
struct ClientEndpoint {
    tx: mpsc::Sender<RelayFrame>,
    streams: BTreeSet<u32>,
    watched_slots: BTreeSet<String>,
}

#[allow(dead_code)]
struct StreamRoute {
    slot_id: String,
    daemon_id: u64,
    daemon_stream_id: u32,
    c2d_credits: u32,
    d2c_credits: u32,
}

#[cfg(feature = "server")]
struct SlotOwnerRecord {
    claim_token_hash: [u8; 32],
    last_touch_seq: u64,
}

struct RelayHubInner {
    limits: RelayStreamLimits,
    #[cfg(feature = "server")]
    next_conn_id: u64,
    #[cfg(feature = "server")]
    next_slot_seq: u64,
    /// Remembered SHA-256 claim token hashes per slot (prevents unauthorized takeover/eviction
    /// both while active and across brief daemon reconnects; bounded by `max_relay_slots`).
    #[cfg(feature = "server")]
    slot_owners: BTreeMap<String, SlotOwnerRecord>,
    #[cfg(feature = "server")]
    daemons_by_slot: BTreeMap<String, DaemonEndpoint>,
    /// Last known `(RelaySlotState, ts_ms)` per slot for `WatchSlot` / `SlotStatus` notifications.
    #[cfg(feature = "server")]
    slot_states: BTreeMap<String, (RelaySlotState, u64)>,
    /// Reverse index `slot_id -> set of client_id` watching liveness transitions.
    #[cfg(feature = "server")]
    slot_watchers: BTreeMap<String, BTreeSet<u64>>,
    #[cfg(feature = "server")]
    clients: BTreeMap<u64, ClientEndpoint>,
    /// `(client_id, client_stream_id) -> StreamRoute`
    client_streams: BTreeMap<(u64, u32), StreamRoute>,
    /// `(daemon_id, daemon_stream_id) -> (client_id, client_stream_id)`
    daemon_streams: BTreeMap<(u64, u32), (u64, u32)>,
}

#[cfg(feature = "server")]
enum OutboundTarget {
    Client {
        client_id: u64,
        tx: mpsc::Sender<RelayFrame>,
    },
    Daemon {
        slot_id: String,
        daemon_id: u64,
        tx: mpsc::Sender<RelayFrame>,
    },
}

#[cfg(feature = "server")]
type OutboundAction = (OutboundTarget, RelayFrame);

/// Thread-safe, strictly bounded blind relay stream router shared across server tasks.
pub struct RelayHub {
    inner: Mutex<RelayHubInner>,
}

impl RelayHub {
    pub fn new(limits: RelayStreamLimits) -> Self {
        Self {
            inner: Mutex::new(RelayHubInner {
                limits,
                #[cfg(feature = "server")]
                next_conn_id: 1,
                #[cfg(feature = "server")]
                next_slot_seq: 1,
                #[cfg(feature = "server")]
                slot_owners: BTreeMap::new(),
                #[cfg(feature = "server")]
                daemons_by_slot: BTreeMap::new(),
                #[cfg(feature = "server")]
                slot_states: BTreeMap::new(),
                #[cfg(feature = "server")]
                slot_watchers: BTreeMap::new(),
                #[cfg(feature = "server")]
                clients: BTreeMap::new(),
                client_streams: BTreeMap::new(),
                daemon_streams: BTreeMap::new(),
            }),
        }
    }

    pub fn limits(&self) -> RelayStreamLimits {
        self.inner
            .lock()
            .expect("relay hub lock poisoned")
            .limits
            .clone()
    }

    /// Return the current count of live multiplexed streams (for diagnostics and leak assertions).
    pub fn active_stream_count(&self) -> usize {
        let inner = self.inner.lock().expect("relay hub lock poisoned");
        inner.client_streams.len().max(inner.daemon_streams.len())
    }
}

#[cfg(feature = "server")]
impl RelayHub {
    fn channel_capacity(limits: &RelayStreamLimits) -> usize {
        limits.per_stream_queue_frames.clamp(1, 1024)
    }

    /// Register a daemon outbound socket for `slot_id` authenticated by `claim_token_hash`.
    ///
    /// Security invariant:
    /// - If `slot_id` already has an owner hash (active or remembered), REFUSES with
    ///   `CoordError::Unauthorized` unless `constant_time_eq(&existing, &claim_token_hash)` holds,
    ///   leaving any active daemon and its streams completely untouched!
    /// - If `claim_token_hash` matches the slot owner, cleanly replaces any stale connection from
    ///   that same owner and notifies affected clients with `RelayOp::Close`.
    fn notify_slot_watchers(
        inner: &RelayHubInner,
        slot_id: &str,
        state: RelaySlotState,
        ts_ms: u64,
    ) -> Vec<OutboundAction> {
        let Some(watcher_ids) = inner.slot_watchers.get(slot_id) else {
            return Vec::new();
        };
        let Ok(frame) = RelayFrame::slot_status(slot_id, state, ts_ms) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(watcher_ids.len());
        for &cid in watcher_ids {
            if let Some(client) = inner.clients.get(&cid) {
                out.push((
                    OutboundTarget::Client {
                        client_id: cid,
                        tx: client.tx.clone(),
                    },
                    frame.clone(),
                ));
            }
        }
        out
    }

    fn register_daemon(
        &self,
        slot_id: &str,
        claim_token_hash: [u8; 32],
        now_ms: u64,
    ) -> CoordResult<(u64, mpsc::Receiver<RelayFrame>, Vec<OutboundAction>)> {
        let mut inner = self.inner.lock().expect("relay hub lock poisoned");

        if let Some(owner) = inner.slot_owners.get(slot_id)
            && !constant_time_eq(&owner.claim_token_hash, &claim_token_hash)
        {
            return Err(CoordError::Unauthorized(
                "blind relay slot_claim_token mismatch; takeover refused".to_owned(),
            ));
        }

        let is_active_replacement = inner.daemons_by_slot.contains_key(slot_id);
        if !is_active_replacement && inner.daemons_by_slot.len() >= inner.limits.max_relay_slots {
            return Err(CoordError::QuotaExceeded(format!(
                "max_relay_slots ({}) reached",
                inner.limits.max_relay_slots
            )));
        }

        // Keep `slot_owners` bounded by `max_relay_slots` by evicting the stalest INACTIVE owner
        // record when admitting a brand-new slot.
        if !inner.slot_owners.contains_key(slot_id)
            && inner.slot_owners.len() >= inner.limits.max_relay_slots
        {
            let evict_slot = inner
                .slot_owners
                .iter()
                .filter(|(s, _)| !inner.daemons_by_slot.contains_key(*s))
                .min_by_key(|(_, rec)| rec.last_touch_seq)
                .map(|(s, _)| s.clone());
            if let Some(old_slot) = evict_slot {
                inner.slot_owners.remove(&old_slot);
                inner.slot_states.remove(&old_slot);
            } else {
                return Err(CoordError::QuotaExceeded(format!(
                    "max_relay_slots ({}) reached",
                    inner.limits.max_relay_slots
                )));
            }
        }

        let seq = inner.next_slot_seq;
        inner.next_slot_seq = inner.next_slot_seq.saturating_add(1);
        inner.slot_owners.insert(
            slot_id.to_owned(),
            SlotOwnerRecord {
                claim_token_hash,
                last_touch_seq: seq,
            },
        );

        let mut close_notifications = Vec::new();
        if let Some(old_daemon) = inner.daemons_by_slot.remove(slot_id) {
            close_notifications =
                Self::teardown_daemon_streams(&mut inner, old_daemon.daemon_id, old_daemon.streams);
        }

        let daemon_id = inner.next_conn_id;
        inner.next_conn_id = inner.next_conn_id.saturating_add(1);
        let (tx, rx) = mpsc::channel(Self::channel_capacity(&inner.limits));
        inner.daemons_by_slot.insert(
            slot_id.to_owned(),
            DaemonEndpoint {
                daemon_id,
                tx,
                next_stream_id: 1,
                streams: BTreeSet::new(),
                goodbye_state: None,
            },
        );
        inner
            .slot_states
            .insert(slot_id.to_owned(), (RelaySlotState::Online, now_ms));
        close_notifications.extend(Self::notify_slot_watchers(
            &inner,
            slot_id,
            RelaySlotState::Online,
            now_ms,
        ));
        Ok((daemon_id, rx, close_notifications))
    }

    fn unregister_daemon(&self, slot_id: &str, daemon_id: u64, now_ms: u64) -> Vec<OutboundAction> {
        let mut inner = self.inner.lock().expect("relay hub lock poisoned");
        let matches = inner
            .daemons_by_slot
            .get(slot_id)
            .is_some_and(|d| d.daemon_id == daemon_id);
        if !matches {
            return Vec::new();
        }
        let Some(removed) = inner.daemons_by_slot.remove(slot_id) else {
            return Vec::new();
        };
        let mut actions =
            Self::teardown_daemon_streams(&mut inner, removed.daemon_id, removed.streams);
        // Preserve `GracefulSleep` or `Upgrading` already signalled via `RelayOp::Goodbye`;
        // otherwise transition slot to `Offline` and notify watchers immediately.
        if !matches!(
            removed.goodbye_state,
            Some(RelaySlotState::GracefulSleep | RelaySlotState::Upgrading)
        ) {
            let already_offline = inner
                .slot_states
                .get(slot_id)
                .is_some_and(|(s, _)| *s == RelaySlotState::Offline);
            inner
                .slot_states
                .insert(slot_id.to_owned(), (RelaySlotState::Offline, now_ms));
            if !already_offline {
                actions.extend(Self::notify_slot_watchers(
                    &inner,
                    slot_id,
                    RelaySlotState::Offline,
                    now_ms,
                ));
            }
        }
        actions
    }

    fn teardown_daemon_streams(
        inner: &mut RelayHubInner,
        daemon_id: u64,
        daemon_stream_ids: BTreeSet<u32>,
    ) -> Vec<OutboundAction> {
        let mut out = Vec::new();
        for dsid in daemon_stream_ids {
            if let Some((client_id, client_stream_id)) =
                inner.daemon_streams.remove(&(daemon_id, dsid))
            {
                inner.client_streams.remove(&(client_id, client_stream_id));
                if let Some(client) = inner.clients.get_mut(&client_id) {
                    client.streams.remove(&client_stream_id);
                    out.push((
                        OutboundTarget::Client {
                            client_id,
                            tx: client.tx.clone(),
                        },
                        RelayFrame::close(client_stream_id),
                    ));
                }
            }
        }
        out
    }

    fn register_client(&self) -> (u64, mpsc::Receiver<RelayFrame>) {
        let mut inner = self.inner.lock().expect("relay hub lock poisoned");
        let client_id = inner.next_conn_id;
        inner.next_conn_id = inner.next_conn_id.saturating_add(1);
        let (tx, rx) = mpsc::channel(Self::channel_capacity(&inner.limits));
        inner.clients.insert(
            client_id,
            ClientEndpoint {
                tx,
                streams: BTreeSet::new(),
                watched_slots: BTreeSet::new(),
            },
        );
        (client_id, rx)
    }

    fn unregister_client(&self, client_id: u64) -> Vec<OutboundAction> {
        let mut inner = self.inner.lock().expect("relay hub lock poisoned");
        let Some(client) = inner.clients.remove(&client_id) else {
            return Vec::new();
        };
        for slot in client.watched_slots {
            if let Some(watchers) = inner.slot_watchers.get_mut(&slot) {
                watchers.remove(&client_id);
                if watchers.is_empty() {
                    inner.slot_watchers.remove(&slot);
                }
            }
        }
        let mut out = Vec::new();
        for csid in client.streams {
            if let Some(route) = inner.client_streams.remove(&(client_id, csid)) {
                inner
                    .daemon_streams
                    .remove(&(route.daemon_id, route.daemon_stream_id));
                if let Some(daemon) = inner.daemons_by_slot.get_mut(&route.slot_id)
                    && daemon.daemon_id == route.daemon_id
                {
                    daemon.streams.remove(&route.daemon_stream_id);
                    out.push((
                        OutboundTarget::Daemon {
                            slot_id: route.slot_id,
                            daemon_id: route.daemon_id,
                            tx: daemon.tx.clone(),
                        },
                        RelayFrame::close(route.daemon_stream_id),
                    ));
                }
            }
        }
        out
    }

    /// Dispatch outbound frames WITHOUT EVER silently discarding a frame on bounded queue overflow.
    ///
    /// If any target connection's bounded outbound queue is full or closed, that slow/dead
    /// connection is immediately torn down (`unregister_client` / `unregister_daemon`, dropping its
    /// `mpsc::Sender` so its WS loop closes immediately, cleaning up all its stream map entries,
    /// and propagating `RelayOp::Close` to every healthy peer).
    fn dispatch_actions(&self, initial: Vec<OutboundAction>, now_ms: u64) {
        let mut queue = VecDeque::from(initial);
        while let Some((target, frame)) = queue.pop_front() {
            match target {
                OutboundTarget::Client { client_id, tx } => {
                    if let Err(err) = tx.try_send(frame) {
                        debug!(
                            client_id,
                            error = %err,
                            "relay client outbound queue full/closed; tearing down client fail-closed"
                        );
                        let follow_up = self.unregister_client(client_id);
                        queue.extend(follow_up);
                    }
                }
                OutboundTarget::Daemon {
                    slot_id,
                    daemon_id,
                    tx,
                } => {
                    if let Err(err) = tx.try_send(frame) {
                        debug!(
                            slot = %slot_id,
                            daemon_id,
                            error = %err,
                            "relay daemon outbound queue full/closed; tearing down daemon fail-closed"
                        );
                        let follow_up = self.unregister_daemon(&slot_id, daemon_id, now_ms);
                        queue.extend(follow_up);
                    }
                }
            }
        }
    }

    fn handle_client_frame(
        &self,
        client_id: u64,
        frame: RelayFrame,
        now_ms: u64,
    ) -> Vec<OutboundAction> {
        let mut inner = self.inner.lock().expect("relay hub lock poisoned");
        let Some(client_tx) = inner.clients.get(&client_id).map(|c| c.tx.clone()) else {
            return Vec::new();
        };
        let client_target = || OutboundTarget::Client {
            client_id,
            tx: client_tx.clone(),
        };

        if frame.stream_id == 0 {
            if frame.op == RelayOp::WatchSlot {
                let max_watched = inner.limits.max_watched_slots_per_client;
                let slots = match RelayFrame::parse_watch_slots(&frame.payload, max_watched) {
                    Ok(s) => s,
                    Err(err) => {
                        return vec![(
                            client_target(),
                            RelayFrame::error(0, RelayErrorCode::ProtocolError, &err.to_string()),
                        )];
                    }
                };
                // Replace client's watched set cleanly and maintain reverse index without leaks.
                let old_watched = inner
                    .clients
                    .get_mut(&client_id)
                    .map(|c| std::mem::take(&mut c.watched_slots))
                    .unwrap_or_default();
                for old_slot in old_watched {
                    if let Some(watchers) = inner.slot_watchers.get_mut(&old_slot) {
                        watchers.remove(&client_id);
                        if watchers.is_empty() {
                            inner.slot_watchers.remove(&old_slot);
                        }
                    }
                }
                let mut new_set = BTreeSet::new();
                for s in &slots {
                    new_set.insert(s.clone());
                }
                if new_set.len() > max_watched {
                    return vec![(
                        client_target(),
                        RelayFrame::error(
                            0,
                            RelayErrorCode::ProtocolError,
                            "max_watched_slots_per_client exceeded",
                        ),
                    )];
                }
                for s in &new_set {
                    inner
                        .slot_watchers
                        .entry(s.clone())
                        .or_default()
                        .insert(client_id);
                }
                if let Some(client) = inner.clients.get_mut(&client_id) {
                    client.watched_slots = new_set;
                }
                // Immediately emit current SlotStatus for every requested slot in order.
                let mut out = Vec::with_capacity(slots.len());
                for s in slots {
                    let (st, ts) = inner
                        .slot_states
                        .get(&s)
                        .copied()
                        .unwrap_or((RelaySlotState::Offline, now_ms));
                    if let Ok(status_frame) = RelayFrame::slot_status(&s, st, ts) {
                        out.push((client_target(), status_frame));
                    }
                }
                return out;
            }
            return vec![(
                client_target(),
                RelayFrame::error(0, RelayErrorCode::ProtocolError, "stream_id 0 is reserved"),
            )];
        }

        match frame.op {
            RelayOp::Open => {
                let (slot_id, initial_payload) = match RelayFrame::parse_client_open(&frame.payload)
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        return vec![(
                            client_target(),
                            RelayFrame::error(
                                frame.stream_id,
                                RelayErrorCode::ProtocolError,
                                &err.to_string(),
                            ),
                        )];
                    }
                };

                if inner
                    .client_streams
                    .contains_key(&(client_id, frame.stream_id))
                {
                    return vec![(
                        client_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::ProtocolError,
                            "duplicate client stream_id",
                        ),
                    )];
                }

                let client_stream_count = inner
                    .clients
                    .get(&client_id)
                    .map(|c| c.streams.len())
                    .unwrap_or(0);
                if client_stream_count >= inner.limits.max_streams_per_client {
                    return vec![(
                        client_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::StreamLimitExceeded,
                            "max_streams_per_client reached",
                        ),
                    )];
                }

                let max_streams_per_daemon = inner.limits.max_streams_per_daemon;
                let initial_credits = inner.limits.initial_stream_credits;
                let Some(daemon) = inner.daemons_by_slot.get_mut(&slot_id) else {
                    return vec![(
                        client_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::SlotOffline,
                            "target daemon slot is offline",
                        ),
                    )];
                };
                if daemon.streams.len() >= max_streams_per_daemon {
                    return vec![(
                        client_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::StreamLimitExceeded,
                            "max_streams_per_daemon reached",
                        ),
                    )];
                }

                // Allocate a non-zero daemon_stream_id unused on this daemon socket.
                let mut dsid = daemon.next_stream_id;
                if dsid == 0 {
                    dsid = 1;
                }
                while daemon.streams.contains(&dsid) || dsid == 0 {
                    dsid = dsid.wrapping_add(1);
                }
                daemon.next_stream_id = dsid.wrapping_add(1).max(1);
                let daemon_id = daemon.daemon_id;
                let daemon_tx = daemon.tx.clone();
                daemon.streams.insert(dsid);

                if let Some(client) = inner.clients.get_mut(&client_id) {
                    client.streams.insert(frame.stream_id);
                }
                inner.client_streams.insert(
                    (client_id, frame.stream_id),
                    StreamRoute {
                        slot_id: slot_id.clone(),
                        daemon_id,
                        daemon_stream_id: dsid,
                        c2d_credits: initial_credits,
                        d2c_credits: initial_credits,
                    },
                );
                inner
                    .daemon_streams
                    .insert((daemon_id, dsid), (client_id, frame.stream_id));

                vec![(
                    OutboundTarget::Daemon {
                        slot_id,
                        daemon_id,
                        tx: daemon_tx,
                    },
                    RelayFrame::open_daemon(dsid, initial_payload),
                )]
            }
            RelayOp::Data => {
                let Some(route) = inner.client_streams.get_mut(&(client_id, frame.stream_id))
                else {
                    return vec![(
                        client_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::StreamNotFound,
                            "unknown stream_id",
                        ),
                    )];
                };
                if route.c2d_credits == 0 {
                    let route = inner
                        .client_streams
                        .remove(&(client_id, frame.stream_id))
                        .expect("route just checked");
                    inner
                        .daemon_streams
                        .remove(&(route.daemon_id, route.daemon_stream_id));
                    if let Some(client) = inner.clients.get_mut(&client_id) {
                        client.streams.remove(&frame.stream_id);
                    }
                    let mut out = vec![(
                        client_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::FlowControlExceeded,
                            "client->daemon credit window exhausted",
                        ),
                    )];
                    if let Some(daemon) = inner.daemons_by_slot.get_mut(&route.slot_id)
                        && daemon.daemon_id == route.daemon_id
                    {
                        daemon.streams.remove(&route.daemon_stream_id);
                        out.push((
                            OutboundTarget::Daemon {
                                slot_id: route.slot_id,
                                daemon_id: route.daemon_id,
                                tx: daemon.tx.clone(),
                            },
                            RelayFrame::close(route.daemon_stream_id),
                        ));
                    }
                    return out;
                }
                route.c2d_credits -= 1;
                let slot_id = route.slot_id.clone();
                let daemon_id = route.daemon_id;
                let dsid = route.daemon_stream_id;

                let Some(daemon) = inner
                    .daemons_by_slot
                    .get(&slot_id)
                    .filter(|d| d.daemon_id == daemon_id)
                else {
                    return vec![(client_target(), RelayFrame::close(frame.stream_id))];
                };
                vec![(
                    OutboundTarget::Daemon {
                        slot_id,
                        daemon_id,
                        tx: daemon.tx.clone(),
                    },
                    RelayFrame::data(dsid, frame.payload),
                )]
            }
            RelayOp::Credit => {
                let credits = match RelayFrame::parse_credit(&frame.payload) {
                    Ok(c) => c,
                    Err(err) => {
                        return vec![(
                            client_target(),
                            RelayFrame::error(
                                frame.stream_id,
                                RelayErrorCode::ProtocolError,
                                &err.to_string(),
                            ),
                        )];
                    }
                };
                let max_credits = inner.limits.max_stream_credits;
                let Some(route) = inner.client_streams.get_mut(&(client_id, frame.stream_id))
                else {
                    return Vec::new();
                };
                let prev = route.d2c_credits;
                let next = prev.saturating_add(credits).min(max_credits);
                let effective = next.saturating_sub(prev);
                route.d2c_credits = next;
                if effective == 0 {
                    return Vec::new();
                }
                let slot_id = route.slot_id.clone();
                let daemon_id = route.daemon_id;
                let dsid = route.daemon_stream_id;
                let Some(daemon) = inner
                    .daemons_by_slot
                    .get(&slot_id)
                    .filter(|d| d.daemon_id == daemon_id)
                else {
                    return Vec::new();
                };
                vec![(
                    OutboundTarget::Daemon {
                        slot_id,
                        daemon_id,
                        tx: daemon.tx.clone(),
                    },
                    RelayFrame::credit(dsid, effective),
                )]
            }
            RelayOp::Close => {
                let Some(route) = inner.client_streams.remove(&(client_id, frame.stream_id)) else {
                    return Vec::new();
                };
                if let Some(client) = inner.clients.get_mut(&client_id) {
                    client.streams.remove(&frame.stream_id);
                }
                inner
                    .daemon_streams
                    .remove(&(route.daemon_id, route.daemon_stream_id));
                if let Some(daemon) = inner.daemons_by_slot.get_mut(&route.slot_id)
                    && daemon.daemon_id == route.daemon_id
                {
                    daemon.streams.remove(&route.daemon_stream_id);
                    return vec![(
                        OutboundTarget::Daemon {
                            slot_id: route.slot_id,
                            daemon_id: route.daemon_id,
                            tx: daemon.tx.clone(),
                        },
                        RelayFrame::close(route.daemon_stream_id),
                    )];
                }
                Vec::new()
            }
            RelayOp::Error
            | RelayOp::Auth
            | RelayOp::WatchSlot
            | RelayOp::SlotStatus
            | RelayOp::Goodbye => vec![(
                client_target(),
                RelayFrame::error(
                    frame.stream_id,
                    RelayErrorCode::ProtocolError,
                    "unexpected opcode from client",
                ),
            )],
        }
    }

    fn handle_daemon_frame(
        &self,
        slot_id: &str,
        daemon_id: u64,
        frame: RelayFrame,
        now_ms: u64,
    ) -> Vec<OutboundAction> {
        let mut inner = self.inner.lock().expect("relay hub lock poisoned");
        let Some(daemon_tx) = inner
            .daemons_by_slot
            .get(slot_id)
            .filter(|d| d.daemon_id == daemon_id)
            .map(|d| d.tx.clone())
        else {
            return Vec::new();
        };
        let daemon_target = || OutboundTarget::Daemon {
            slot_id: slot_id.to_owned(),
            daemon_id,
            tx: daemon_tx.clone(),
        };

        if frame.stream_id == 0 {
            if frame.op == RelayOp::Goodbye {
                let reason = match RelayFrame::parse_goodbye(&frame.payload) {
                    Ok(r) => r,
                    Err(err) => {
                        return vec![(
                            daemon_target(),
                            RelayFrame::error(0, RelayErrorCode::ProtocolError, &err.to_string()),
                        )];
                    }
                };
                let target_state = reason.to_slot_state();
                if let Some(daemon) = inner
                    .daemons_by_slot
                    .get_mut(slot_id)
                    .filter(|d| d.daemon_id == daemon_id)
                {
                    daemon.goodbye_state = Some(target_state);
                }
                inner
                    .slot_states
                    .insert(slot_id.to_owned(), (target_state, now_ms));
                return Self::notify_slot_watchers(&inner, slot_id, target_state, now_ms);
            }
            return vec![(
                daemon_target(),
                RelayFrame::error(0, RelayErrorCode::ProtocolError, "stream_id 0 is reserved"),
            )];
        }

        let Some(&(client_id, client_stream_id)) =
            inner.daemon_streams.get(&(daemon_id, frame.stream_id))
        else {
            return Vec::new();
        };

        match frame.op {
            RelayOp::Data => {
                let Some(route) = inner.client_streams.get_mut(&(client_id, client_stream_id))
                else {
                    return Vec::new();
                };
                if route.d2c_credits == 0 {
                    inner.client_streams.remove(&(client_id, client_stream_id));
                    inner.daemon_streams.remove(&(daemon_id, frame.stream_id));
                    if let Some(daemon) = inner.daemons_by_slot.get_mut(slot_id)
                        && daemon.daemon_id == daemon_id
                    {
                        daemon.streams.remove(&frame.stream_id);
                    }
                    let mut out = vec![(
                        daemon_target(),
                        RelayFrame::error(
                            frame.stream_id,
                            RelayErrorCode::FlowControlExceeded,
                            "daemon->client credit window exhausted",
                        ),
                    )];
                    if let Some(client) = inner.clients.get_mut(&client_id) {
                        client.streams.remove(&client_stream_id);
                        out.push((
                            OutboundTarget::Client {
                                client_id,
                                tx: client.tx.clone(),
                            },
                            RelayFrame::close(client_stream_id),
                        ));
                    }
                    return out;
                }
                route.d2c_credits -= 1;
                let Some(client) = inner.clients.get(&client_id) else {
                    return Vec::new();
                };
                vec![(
                    OutboundTarget::Client {
                        client_id,
                        tx: client.tx.clone(),
                    },
                    RelayFrame::data(client_stream_id, frame.payload),
                )]
            }
            RelayOp::Credit => {
                let credits = match RelayFrame::parse_credit(&frame.payload) {
                    Ok(c) => c,
                    Err(err) => {
                        return vec![(
                            daemon_target(),
                            RelayFrame::error(
                                frame.stream_id,
                                RelayErrorCode::ProtocolError,
                                &err.to_string(),
                            ),
                        )];
                    }
                };
                let max_credits = inner.limits.max_stream_credits;
                let Some(route) = inner.client_streams.get_mut(&(client_id, client_stream_id))
                else {
                    return Vec::new();
                };
                let prev = route.c2d_credits;
                let next = prev.saturating_add(credits).min(max_credits);
                let effective = next.saturating_sub(prev);
                route.c2d_credits = next;
                if effective == 0 {
                    return Vec::new();
                }
                let Some(client) = inner.clients.get(&client_id) else {
                    return Vec::new();
                };
                vec![(
                    OutboundTarget::Client {
                        client_id,
                        tx: client.tx.clone(),
                    },
                    RelayFrame::credit(client_stream_id, effective),
                )]
            }
            RelayOp::Close => {
                inner.daemon_streams.remove(&(daemon_id, frame.stream_id));
                inner.client_streams.remove(&(client_id, client_stream_id));
                if let Some(daemon) = inner.daemons_by_slot.get_mut(slot_id)
                    && daemon.daemon_id == daemon_id
                {
                    daemon.streams.remove(&frame.stream_id);
                }
                if let Some(client) = inner.clients.get_mut(&client_id) {
                    client.streams.remove(&client_stream_id);
                    return vec![(
                        OutboundTarget::Client {
                            client_id,
                            tx: client.tx.clone(),
                        },
                        RelayFrame::close(client_stream_id),
                    )];
                }
                Vec::new()
            }
            RelayOp::Error => {
                inner.daemon_streams.remove(&(daemon_id, frame.stream_id));
                inner.client_streams.remove(&(client_id, client_stream_id));
                if let Some(daemon) = inner.daemons_by_slot.get_mut(slot_id)
                    && daemon.daemon_id == daemon_id
                {
                    daemon.streams.remove(&frame.stream_id);
                }
                if let Some(client) = inner.clients.get_mut(&client_id) {
                    client.streams.remove(&client_stream_id);
                    return vec![(
                        OutboundTarget::Client {
                            client_id,
                            tx: client.tx.clone(),
                        },
                        RelayFrame {
                            stream_id: client_stream_id,
                            op: RelayOp::Error,
                            payload: frame.payload,
                        },
                    )];
                }
                Vec::new()
            }
            RelayOp::Open
            | RelayOp::Auth
            | RelayOp::WatchSlot
            | RelayOp::SlotStatus
            | RelayOp::Goodbye => vec![(
                daemon_target(),
                RelayFrame::error(
                    frame.stream_id,
                    RelayErrorCode::ProtocolError,
                    "unexpected opcode from daemon",
                ),
            )],
        }
    }
}

#[cfg(feature = "server")]
fn relay_ws_config(limits: &RelayStreamLimits) -> WebSocketConfig {
    let max_wire = limits
        .max_relay_frame_bytes
        .saturating_add(RELAY_HEADER_LEN);
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(max_wire);
    cfg.max_frame_size = Some(max_wire);
    cfg
}

#[cfg(feature = "server")]
async fn close_ws_policy(ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>) {
    let _ = ws
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: "".into(),
        })))
        .await;
    let _ = ws.close(None).await;
}

#[cfg(feature = "server")]
async fn read_first_auth_frame(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    limits: &RelayStreamLimits,
) -> Result<RelayAuthFrame, ()> {
    let deadline = Duration::from_millis(limits.auth_timeout_ms);
    let first_msg = match tokio::time::timeout(deadline, ws.next()).await {
        Ok(Some(Ok(msg))) => msg,
        _ => {
            close_ws_policy(ws).await;
            return Err(());
        }
    };
    let raw = match first_msg {
        Message::Binary(bytes) => bytes,
        _ => {
            close_ws_policy(ws).await;
            return Err(());
        }
    };
    let frame = match RelayFrame::decode(&raw, limits.max_relay_frame_bytes) {
        Ok(f) => f,
        Err(_) => {
            close_ws_policy(ws).await;
            return Err(());
        }
    };
    if frame.stream_id != 0 || frame.op != RelayOp::Auth {
        close_ws_policy(ws).await;
        return Err(());
    }
    match RelayFrame::parse_auth(&frame.payload) {
        Ok(a) => Ok(a),
        Err(_) => {
            close_ws_policy(ws).await;
            Err(())
        }
    }
}

/// Complete mandatory first-frame `RelayOp::Auth` for client sockets if upgrade headers did not
/// already authenticate.
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
async fn ensure_client_ws_authenticated(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    hosting_mode: &HostingMode,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
    spent_pow: &Mutex<SpentPowCache>,
    clock: &Arc<dyn Clock>,
    path: &str,
    limits: &RelayStreamLimits,
    already_authenticated: bool,
) -> Result<(), ()> {
    if already_authenticated {
        return Ok(());
    }
    let auth_frame = read_first_auth_frame(ws, limits).await?;
    let now_ms = clock.now_ms();
    if let Err(err) = verify_relay_auth_frame(
        hosting_mode,
        brand,
        cert_verifier,
        Some(spent_pow),
        &auth_frame,
        path,
        now_ms,
    ) {
        debug!(path = %path, error = %err, "relay client first-frame auth rejected");
        close_ws_policy(ws).await;
        return Err(());
    }
    Ok(())
}

/// Authenticate a daemon socket AND require a valid non-empty `slot_claim_token` (from
/// the relay-claim upgrade header OR first-frame `RelayOp::Auth`).
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
async fn ensure_daemon_ws_authenticated_and_claimed(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    hosting_mode: &HostingMode,
    brand: &CoordBrandConfig,
    cert_verifier: &dyn CertVerifier,
    spent_pow: &Mutex<SpentPowCache>,
    clock: &Arc<dyn Clock>,
    path: &str,
    limits: &RelayStreamLimits,
    already_authenticated: bool,
    header_claim_hash: Option<[u8; 32]>,
) -> Result<[u8; 32], ()> {
    if already_authenticated && let Some(claim_hash) = header_claim_hash {
        return Ok(claim_hash);
    }

    let auth_frame = read_first_auth_frame(ws, limits).await?;
    if !already_authenticated {
        let now_ms = clock.now_ms();
        if let Err(err) = verify_relay_auth_frame(
            hosting_mode,
            brand,
            cert_verifier,
            Some(spent_pow),
            &auth_frame,
            path,
            now_ms,
        ) {
            debug!(path = %path, error = %err, "relay daemon first-frame auth rejected");
            close_ws_policy(ws).await;
            return Err(());
        }
    }

    let frame_claim_hash = match auth_frame.slot_claim_token.as_deref() {
        Some(tok) => match hash_slot_claim_token(tok) {
            Ok(h) => Some(h),
            Err(_) => {
                close_ws_policy(ws).await;
                return Err(());
            }
        },
        None => None,
    };

    match (header_claim_hash, frame_claim_hash) {
        (Some(hh), Some(fh)) => {
            if !constant_time_eq(&hh, &fh) {
                close_ws_policy(ws).await;
                return Err(());
            }
            Ok(hh)
        }
        (Some(h), None) | (None, Some(h)) => Ok(h),
        (None, None) => {
            debug!(path = %path, "relay daemon missing mandatory slot_claim_token");
            close_ws_policy(ws).await;
            Err(())
        }
    }
}

/// Serve a daemon outbound registration WebSocket (`GET /v1/relay/daemon/{slot}/ws`).
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_relay_daemon_ws(
    upgraded: hyper::upgrade::Upgraded,
    hub: Arc<RelayHub>,
    hosting_mode: HostingMode,
    brand: CoordBrandConfig,
    cert_verifier: Arc<dyn CertVerifier>,
    spent_pow: Arc<Mutex<SpentPowCache>>,
    clock: Arc<dyn Clock>,
    slot_id: String,
    path: String,
    already_authenticated: bool,
    header_claim_hash: Option<[u8; 32]>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    let limits = hub.limits();
    let mut ws = WebSocketStream::from_raw_socket(
        TokioIo::new(upgraded),
        Role::Server,
        Some(relay_ws_config(&limits)),
    )
    .await;

    let Ok(claim_hash) = ensure_daemon_ws_authenticated_and_claimed(
        &mut ws,
        &hosting_mode,
        &brand,
        cert_verifier.as_ref(),
        spent_pow.as_ref(),
        &clock,
        &path,
        &limits,
        already_authenticated,
        header_claim_hash,
    )
    .await
    else {
        return;
    };

    let now_ms = clock.now_ms();
    let (daemon_id, mut out_rx, displaced_closes) =
        match hub.register_daemon(&slot_id, claim_hash, now_ms) {
            Ok(triple) => triple,
            Err(err) => {
                warn!(slot = %slot_id, error = %err, "failed to register relay daemon slot");
                close_ws_policy(&mut ws).await;
                return;
            }
        };
    hub.dispatch_actions(displaced_closes, now_ms);

    let max_payload = limits.max_relay_frame_bytes;
    let mut saw_non_auth_frame = false;

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                let _ = ws.close(None).await;
                break;
            }
            outbound = out_rx.recv() => {
                let Some(frame) = outbound else {
                    let _ = ws.close(None).await;
                    break;
                };
                match frame.encode(max_payload) {
                    Ok(bytes) => {
                        if ws.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "oversized relay outbound daemon frame; closing daemon");
                        close_ws_policy(&mut ws).await;
                        break;
                    }
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = match RelayFrame::decode(&bytes, max_payload) {
                            Ok(f) => f,
                            Err(_) => {
                                close_ws_policy(&mut ws).await;
                                break;
                            }
                        };
                        if !saw_non_auth_frame && frame.stream_id == 0 && frame.op == RelayOp::Auth {
                            continue;
                        }
                        saw_non_auth_frame = true;
                        let frame_now_ms = clock.now_ms();
                        let actions =
                            hub.handle_daemon_frame(&slot_id, daemon_id, frame, frame_now_ms);
                        hub.dispatch_actions(actions, frame_now_ms);
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if ws.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Text(_))) => {
                        close_ws_policy(&mut ws).await;
                        break;
                    }
                    Some(Ok(Message::Close(_))) => {
                        let _ = ws.close(None).await;
                        break;
                    }
                    Some(Err(_)) | None => break,
                    Some(Ok(Message::Frame(_))) => {}
                }
            }
        }
    }

    let close_now_ms = clock.now_ms();
    let close_actions = hub.unregister_daemon(&slot_id, daemon_id, close_now_ms);
    hub.dispatch_actions(close_actions, close_now_ms);
}

/// Serve a client multiplexed stream WebSocket (`GET /v1/relay/client/ws`).
#[cfg(feature = "server")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_relay_client_ws(
    upgraded: hyper::upgrade::Upgraded,
    hub: Arc<RelayHub>,
    hosting_mode: HostingMode,
    brand: CoordBrandConfig,
    cert_verifier: Arc<dyn CertVerifier>,
    spent_pow: Arc<Mutex<SpentPowCache>>,
    clock: Arc<dyn Clock>,
    path: String,
    already_authenticated: bool,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    let limits = hub.limits();
    let mut ws = WebSocketStream::from_raw_socket(
        TokioIo::new(upgraded),
        Role::Server,
        Some(relay_ws_config(&limits)),
    )
    .await;

    if ensure_client_ws_authenticated(
        &mut ws,
        &hosting_mode,
        &brand,
        cert_verifier.as_ref(),
        spent_pow.as_ref(),
        &clock,
        &path,
        &limits,
        already_authenticated,
    )
    .await
    .is_err()
    {
        return;
    }

    let (client_id, mut out_rx) = hub.register_client();
    let max_payload = limits.max_relay_frame_bytes;
    let mut saw_non_auth_frame = false;

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                let _ = ws.close(None).await;
                break;
            }
            outbound = out_rx.recv() => {
                let Some(frame) = outbound else {
                    let _ = ws.close(None).await;
                    break;
                };
                match frame.encode(max_payload) {
                    Ok(bytes) => {
                        if ws.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "oversized relay outbound client frame; closing client");
                        close_ws_policy(&mut ws).await;
                        break;
                    }
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = match RelayFrame::decode(&bytes, max_payload) {
                            Ok(f) => f,
                            Err(_) => {
                                close_ws_policy(&mut ws).await;
                                break;
                            }
                        };
                        if !saw_non_auth_frame && frame.stream_id == 0 && frame.op == RelayOp::Auth {
                            continue;
                        }
                        saw_non_auth_frame = true;
                        let frame_now_ms = clock.now_ms();
                        let actions = hub.handle_client_frame(client_id, frame, frame_now_ms);
                        hub.dispatch_actions(actions, frame_now_ms);
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if ws.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Text(_))) => {
                        close_ws_policy(&mut ws).await;
                        break;
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(Message::Frame(_))) => {}
                }
            }
        }
    }

    let close_now_ms = clock.now_ms();
    let close_actions = hub.unregister_client(client_id);
    hub.dispatch_actions(close_actions, close_now_ms);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_frame_round_trip_and_bounds() {
        let slot = "0123456789abcdef0123456789abcdef";
        let open = RelayFrame::open_client(7, slot, b"\x01hello").expect("open_client");
        let wire = open.encode(1024).expect("encode");
        assert_eq!(&wire[..4], &7u32.to_be_bytes());
        assert_eq!(wire[4], RelayOp::Open as u8);
        let decoded = RelayFrame::decode(&wire, 1024).expect("decode");
        assert_eq!(decoded, open);
        let (parsed_slot, init) = RelayFrame::parse_client_open(&decoded.payload).expect("parse");
        assert_eq!(parsed_slot, slot);
        assert_eq!(init, b"\x01hello");

        // Reject invalid slot_id (non-hex / raw label / too short).
        assert!(RelayFrame::open_client(1, "peer-raw-not-hex", b"").is_err());
        assert!(RelayFrame::open_client(1, "deadbeef", b"").is_err());

        // Reject truncated / oversized / unknown opcodes.
        assert!(RelayFrame::decode(&[0, 0, 0, 1], 1024).is_err());
        assert!(RelayFrame::decode(&[0, 0, 0, 1, 0x99], 1024).is_err());
        assert!(RelayFrame::data(1, vec![0u8; 200]).encode(128).is_err());

        // Credit frame round-trip and zero rejection.
        let credit = RelayFrame::credit(3, 16);
        assert_eq!(RelayFrame::parse_credit(&credit.payload).unwrap(), 16);
        assert!(RelayFrame::parse_credit(&0u32.to_be_bytes()).is_err());
        assert!(RelayFrame::parse_credit(&[1, 2]).is_err());

        // Error frame round-trip.
        let err = RelayFrame::error(9, RelayErrorCode::SlotOffline, "offline");
        let (code, msg) = RelayFrame::parse_error(&err.payload).expect("parse_error");
        assert_eq!(code, RelayErrorCode::SlotOffline);
        assert_eq!(msg, "offline");

        // Claim token validation.
        assert!(hash_slot_claim_token("short").is_err());
        assert!(hash_slot_claim_token("has space inside token").is_err());
        assert!(hash_slot_claim_token("0123456789abcdef0123456789abcdef").is_ok());
    }
}
