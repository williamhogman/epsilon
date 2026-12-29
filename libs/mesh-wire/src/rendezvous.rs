//! Zero-knowledge Rendezvous `/v2` wire primitives: signed [`ContactCard`] beacons,
//! AEAD-sealed [`SealedContactCard`] slots, generic [`OfflineNote`] store-and-forward
//! envelopes, and pure deterministic validation/encoding helpers (including strict
//! RFC 4648 base64 decoding and FIPS 180-4 SHA-256).
//!
//! Every wire/crypto struct enforces `#[serde(deny_unknown_fields)]` fail-closed.

use std::net::{Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::identity::PeerId;

/// Current wire schema version for Rendezvous `/v2` `ContactCard` and `OfflineNote`.
pub const RENDEZVOUS_V2_VERSION: u32 = 1;

/// Maximum number of direct socket addresses permitted inside a [`ContactCard`].
pub const MAX_CONTACT_DIRECT_ADDRS: usize = 16;

/// Maximum validity window / TTL for a [`ContactCard`] or [`SealedContactCard`] (24 hours).
pub const MAX_CONTACT_CARD_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Maximum decoded ciphertext byte length for a [`SealedContactCard`] (4 KiB).
pub const MAX_CONTACT_CIPHERTEXT_BYTES: usize = 4 * 1024;

/// Maximum HTTP request body byte length for `PUT /v2/contacts/{slot_id}` (8 KiB).
pub const MAX_CONTACT_BODY_BYTES: usize = 8 * 1024;

/// Maximum permitted forward clock skew when verifying a [`ContactCard`] (60 seconds).
pub const MAX_CONTACT_CLOCK_SKEW_MS: u64 = 60_000;

/// Maximum validity window / TTL for an [`OfflineNote`] or [`SealedOfflineNote`] (7 days).
pub const MAX_OFFLINE_NOTE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Maximum serialized JSON plaintext byte length for an [`OfflineNote`] (16 KiB).
pub const MAX_OFFLINE_NOTE_PLAINTEXT_BYTES: usize = 16 * 1024;

/// Maximum decoded ciphertext byte length for a [`SealedOfflineNote`] (18 KiB).
pub const MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES: usize = 18 * 1024;

/// Maximum HTTP request body byte length for `POST /v2/notes/{mailbox_id}` (32 KiB).
pub const MAX_OFFLINE_NOTE_BODY_BYTES: usize = 32 * 1024;

/// Maximum FIFO capacity per recipient mailbox on the Rendezvous server.
pub const MAX_OFFLINE_NOTES_PER_MAILBOX: usize = 128;

/// Maximum JSON response byte budget for `GET /v2/notes/{mailbox_id}` (256 KiB).
pub const MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES: usize = 256 * 1024;

/// Default domain separation prefix for [`ContactCard::canonical_bytes`].
pub const DEFAULT_CONTACT_CARD_DOMAIN: &[u8] = b"epsilon.rendezvous.contact_card.v1\0";

/// Default domain separation prefix for [`SealedContactCard::write_signing_bytes`].
pub const DEFAULT_CONTACT_WRITE_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.contact_write\0";

/// Default domain separation prefix for [`OfflineNote::canonical_bytes`].
pub const DEFAULT_OFFLINE_NOTE_DOMAIN: &[u8] = b"epsilon.rendezvous.offline_note.v1\0";

const MAX_CONTACT_RELAY_URL_BYTES: usize = 256;
const MAX_CONTACT_DIRECT_ADDR_BYTES: usize = 256;
const MAX_NOTE_ID_LEN: usize = 128;
const AEAD_NONCE_BYTES: usize = 12;
const AEAD_TAG_BYTES: usize = 16;

/// Signed inner peer contact beacon sealed inside a [`SealedContactCard`].
///
/// Carried end-to-end encrypted through Rendezvous `/v2` so the server never learns
/// `peer_id`, `direct_addrs`, or `relay_url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCard {
    pub version: u32,
    pub peer_id: PeerId,
    pub direct_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub ts_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl ContactCard {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex`, using [`DEFAULT_CONTACT_CARD_DOMAIN`].
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_bytes_with_domain(DEFAULT_CONTACT_CARD_DOMAIN)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex`, with an explicit caller-supplied domain separator.
    pub fn canonical_bytes_with_domain(&self, domain: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&self.version.to_be_bytes());
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        buf.extend_from_slice(&(self.direct_addrs.len() as u64).to_be_bytes());
        for addr in &self.direct_addrs {
            write_len_prefixed_str(&mut buf, addr);
        }
        write_opt_str(&mut buf, self.relay_url.as_deref());
        buf.extend_from_slice(&self.ts_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf
    }

    /// Validate structural invariants fail-closed (excluding clock and Ed25519 signature).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.version != RENDEZVOUS_V2_VERSION {
            return Err(format!(
                "unsupported ContactCard version {} (expected {RENDEZVOUS_V2_VERSION})",
                self.version
            ));
        }
        if !is_strict_64_lower_hex(self.peer_id.as_str()) {
            return Err(
                "invalid ContactCard peer_id: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.direct_addrs.len() > MAX_CONTACT_DIRECT_ADDRS {
            return Err(format!(
                "too many ContactCard direct_addrs: got {}, maximum allowed is {MAX_CONTACT_DIRECT_ADDRS}",
                self.direct_addrs.len()
            ));
        }
        for addr in &self.direct_addrs {
            validate_direct_socket_addr(addr)?;
        }
        if let Some(relay_url) = &self.relay_url {
            validate_contact_relay_url(relay_url)?;
        }
        if self.ts_ms == 0 {
            return Err("invalid ContactCard ts_ms: must be greater than 0".to_owned());
        }
        if self.ts_ms >= self.expires_at_ms {
            return Err(format!(
                "invalid ContactCard validity window: ts_ms ({}) must be strictly less than expires_at_ms ({})",
                self.ts_ms, self.expires_at_ms
            ));
        }
        let ttl_ms = self.expires_at_ms - self.ts_ms;
        if ttl_ms > MAX_CONTACT_CARD_TTL_MS {
            return Err(format!(
                "ContactCard TTL {ttl_ms}ms exceeds maximum {MAX_CONTACT_CARD_TTL_MS}ms"
            ));
        }
        Ok(())
    }
}

/// Zero-knowledge AEAD-sealed [`ContactCard`] stored at opaque `PUT /v2/contacts/{slot_id}`.
///
/// Authenticated to the Rendezvous server solely by an unlinkable Ed25519 slot-writer key
/// (`writer_pubkey_hex` + `write_sig_hex`) so the server enforces anti-vandalism (`403`)
/// and anti-rollback (`409`) without ever learning the peer's mesh identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedContactCard {
    pub slot_id: String,
    pub writer_pubkey_hex: String,
    pub updated_at_ms: u64,
    pub ttl_ms: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub write_sig_hex: String,
}

impl SealedContactCard {
    /// Deterministic, domain-separated signing payload for `write_sig_hex` using
    /// [`DEFAULT_CONTACT_WRITE_DOMAIN`]:
    /// `domain || len(slot_id) || slot_id || updated_at_ms || ttl_ms || sha256(nonce_raw || ct_raw)`.
    pub fn write_signing_bytes(&self) -> Result<Vec<u8>, String> {
        self.write_signing_bytes_with_domain(DEFAULT_CONTACT_WRITE_DOMAIN)
    }

    /// Deterministic, domain-separated signing payload for `write_sig_hex` with an explicit
    /// caller-supplied domain separator.
    pub fn write_signing_bytes_with_domain(&self, domain: &[u8]) -> Result<Vec<u8>, String> {
        let (nonce_raw, ct_raw) = decode_sealed_aead_parts(
            &self.nonce_b64,
            &self.ciphertext_b64,
            MAX_CONTACT_CIPHERTEXT_BYTES,
        )?;
        let mut digest_input = Vec::with_capacity(nonce_raw.len() + ct_raw.len());
        digest_input.extend_from_slice(&nonce_raw);
        digest_input.extend_from_slice(&ct_raw);
        let digest = sha256_bytes(&digest_input);

        let mut buf = Vec::with_capacity(domain.len() + 96 + self.slot_id.len());
        buf.extend_from_slice(domain);
        write_len_prefixed_str(&mut buf, &self.slot_id);
        buf.extend_from_slice(&self.updated_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.ttl_ms.to_be_bytes());
        buf.extend_from_slice(&digest);
        Ok(buf)
    }

    /// Validate structural invariants fail-closed (excluding signature verification).
    pub fn validate_structure(&self) -> Result<(), String> {
        if !is_strict_64_lower_hex(&self.slot_id) {
            return Err(
                "invalid SealedContactCard slot_id: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if !is_strict_64_lower_hex(&self.writer_pubkey_hex) {
            return Err(
                "invalid SealedContactCard writer_pubkey_hex: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.updated_at_ms == 0 {
            return Err(
                "invalid SealedContactCard updated_at_ms: must be greater than 0".to_owned(),
            );
        }
        if self.ttl_ms == 0 || self.ttl_ms > MAX_CONTACT_CARD_TTL_MS {
            return Err(format!(
                "invalid SealedContactCard ttl_ms {}: must be 1..={MAX_CONTACT_CARD_TTL_MS}",
                self.ttl_ms
            ));
        }
        let _ = decode_sealed_aead_parts(
            &self.nonce_b64,
            &self.ciphertext_b64,
            MAX_CONTACT_CIPHERTEXT_BYTES,
        )?;
        if !is_strict_128_lower_hex(&self.write_sig_hex) {
            return Err(
                "invalid SealedContactCard write_sig_hex: expected 128 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// Application-defined payload carried inside an [`OfflineNote`].
pub trait OfflineNoteBody {
    /// Append canonical deterministic signing bytes for this payload into `buf`.
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>);

    /// Validate structural invariants of this payload fail-closed.
    fn validate_structure(&self) -> Result<(), String>;
}

/// Generic opaque byte-slice payload for standalone [`OfflineNote`] usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OpaqueNotePayload(pub Vec<u8>);

impl OfflineNoteBody for OpaqueNotePayload {
    fn write_canonical_bytes(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.0.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.0);
    }

    fn validate_structure(&self) -> Result<(), String> {
        if self.0.len() > MAX_OFFLINE_NOTE_PLAINTEXT_BYTES {
            return Err(format!(
                "OpaqueNotePayload length {} exceeds maximum {MAX_OFFLINE_NOTE_PLAINTEXT_BYTES} bytes",
                self.0.len()
            ));
        }
        Ok(())
    }
}

/// Signed inner store-and-forward offline note sealed inside a [`SealedOfflineNote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineNote<P = OpaqueNotePayload> {
    pub version: u32,
    pub note_id: String,
    pub sender_peer: PeerId,
    pub recipient_peer: PeerId,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub payload: P,
    pub signature_hex: String,
}

impl<P: OfflineNoteBody> OfflineNote<P> {
    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex`, using [`DEFAULT_OFFLINE_NOTE_DOMAIN`].
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_bytes_with_domain(DEFAULT_OFFLINE_NOTE_DOMAIN)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload covering
    /// every field except `signature_hex`, with an explicit caller-supplied domain separator.
    pub fn canonical_bytes_with_domain(&self, domain: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(384);
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&self.version.to_be_bytes());
        write_len_prefixed_str(&mut buf, &self.note_id);
        write_len_prefixed_str(&mut buf, self.sender_peer.as_str());
        write_len_prefixed_str(&mut buf, self.recipient_peer.as_str());
        buf.extend_from_slice(&self.created_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        self.payload.write_canonical_bytes(&mut buf);
        buf
    }

    /// Validate structural invariants fail-closed (excluding clock and outer Ed25519 signature).
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.version != RENDEZVOUS_V2_VERSION {
            return Err(format!(
                "unsupported OfflineNote version {} (expected {RENDEZVOUS_V2_VERSION})",
                self.version
            ));
        }
        validate_no_ws_token("note_id", &self.note_id, MAX_NOTE_ID_LEN)?;
        if !is_strict_64_lower_hex(self.sender_peer.as_str()) {
            return Err(
                "invalid OfflineNote sender_peer: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if !is_strict_64_lower_hex(self.recipient_peer.as_str()) {
            return Err(
                "invalid OfflineNote recipient_peer: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.created_at_ms == 0 {
            return Err("invalid OfflineNote created_at_ms: must be greater than 0".to_owned());
        }
        if self.created_at_ms >= self.expires_at_ms {
            return Err(format!(
                "invalid OfflineNote validity window: created_at_ms ({}) must be strictly less than expires_at_ms ({})",
                self.created_at_ms, self.expires_at_ms
            ));
        }
        let ttl_ms = self.expires_at_ms - self.created_at_ms;
        if ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
            return Err(format!(
                "OfflineNote TTL {ttl_ms}ms exceeds maximum {MAX_OFFLINE_NOTE_TTL_MS}ms"
            ));
        }
        self.payload.validate_structure()
    }
}

/// Zero-knowledge AEAD-sealed [`OfflineNote`] posted to opaque `POST /v2/notes/{mailbox_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedOfflineNote {
    pub mailbox_id: String,
    pub ttl_ms: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl SealedOfflineNote {
    /// Validate structural invariants fail-closed.
    pub fn validate_structure(&self) -> Result<(), String> {
        if !is_strict_64_lower_hex(&self.mailbox_id) {
            return Err(
                "invalid SealedOfflineNote mailbox_id: expected 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
        if self.ttl_ms == 0 || self.ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
            return Err(format!(
                "invalid SealedOfflineNote ttl_ms {}: must be 1..={MAX_OFFLINE_NOTE_TTL_MS}",
                self.ttl_ms
            ));
        }
        let _ = decode_sealed_aead_parts(
            &self.nonce_b64,
            &self.ciphertext_b64,
            MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES,
        )?;
        Ok(())
    }
}

/// Monotonically sequenced zero-knowledge [`SealedOfflineNote`] returned by
/// `GET /v2/notes/{mailbox_id}?after_seq=<N>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedOfflineNote {
    pub seq: u64,
    pub envelope: SealedOfflineNote,
}

/// Validate a direct `IP:port` socket address string without DNS resolution.
pub fn validate_direct_socket_addr(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_CONTACT_DIRECT_ADDR_BYTES {
        return Err(format!(
            "invalid direct_addr: must be 1..={MAX_CONTACT_DIRECT_ADDR_BYTES} bytes"
        ));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(
            "invalid direct_addr: must not contain whitespace or control characters".to_owned(),
        );
    }
    let parsed: SocketAddr = raw
        .parse()
        .map_err(|err| format!("invalid direct_addr '{raw}': expected IP:port ({err})"))?;
    if parsed.port() == 0 {
        return Err(format!(
            "invalid direct_addr '{raw}': port must be non-zero"
        ));
    }
    Ok(())
}

/// Validate a contact relay URL string (`http://` or `https://`, no fragments/credentials/whitespace).
pub fn validate_contact_relay_url(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_CONTACT_RELAY_URL_BYTES {
        return Err(format!(
            "invalid relay_url: must be 1..={MAX_CONTACT_RELAY_URL_BYTES} bytes"
        ));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(
            "invalid relay_url: must not contain whitespace or control characters".to_owned(),
        );
    }
    if raw.contains('#') {
        return Err("invalid relay_url: URL fragments are forbidden".to_owned());
    }
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| "invalid relay_url: scheme must be http:// or https://".to_owned())?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("invalid relay_url: missing host".to_owned());
    }
    if authority.contains('@') {
        return Err("invalid relay_url: embedded credentials are forbidden".to_owned());
    }
    if authority.contains('\\') {
        return Err("invalid relay_url: invalid backslash in authority".to_owned());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return Err("invalid relay_url: malformed IPv6 host".to_owned());
        };
        ipv6.parse::<Ipv6Addr>()
            .map_err(|_| "invalid relay_url: malformed IPv6 address".to_owned())?;
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return Err("invalid relay_url: malformed port suffix".to_owned());
            };
            validate_url_port(port)?;
        }
        ipv6
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("invalid relay_url: unbracketed IPv6 or duplicate ':' in host".to_owned());
        }
        validate_url_port(port)?;
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err("invalid relay_url: empty host".to_owned());
    }
    if !authority.starts_with('[') && !is_valid_url_hostname(host) {
        return Err(format!("invalid relay_url host '{host}'"));
    }
    Ok(())
}

fn validate_url_port(port: &str) -> Result<(), String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid relay_url port".to_owned());
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| "invalid relay_url port".to_owned())?;
    if parsed == 0 {
        return Err("invalid relay_url port '0'".to_owned());
    }
    Ok(())
}

fn is_valid_url_hostname(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Validate a non-empty bounded identifier with no NUL or control characters.
pub fn validate_id(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("invalid {label}: must be 1..={max_len} bytes"));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "invalid {label}: must not contain NUL or control characters"
        ));
    }
    Ok(())
}

/// Validate a non-empty bounded token with no whitespace, NUL, or control characters.
pub fn validate_no_ws_token(label: &str, value: &str, max_len: usize) -> Result<(), String> {
    validate_id(label, value, max_len)?;
    if value.chars().any(char::is_whitespace) {
        return Err(format!("invalid {label}: must not contain whitespace"));
    }
    Ok(())
}

/// Validate a non-empty bounded UTF-8 text string.
pub fn validate_bounded_text(
    label: &str,
    value: &str,
    max_len: usize,
    allow_newlines: bool,
) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("invalid {label}: must be 1..={max_len} bytes"));
    }
    if allow_newlines {
        if value.contains('\0') {
            return Err(format!("invalid {label}: must not contain NUL bytes"));
        }
    } else if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!(
            "invalid {label}: must not contain NUL or control characters"
        ));
    }
    Ok(())
}

/// Return `true` iff `raw` is strictly 64 lowercase hexadecimal ASCII characters.
pub fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Return `true` iff `raw` is strictly 128 lowercase hexadecimal ASCII characters.
pub fn is_strict_128_lower_hex(raw: &str) -> bool {
    raw.len() == 128 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Append a big-endian `u64` length-prefixed UTF-8 string into `buf`.
pub fn write_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

/// Append a tagged optional length-prefixed UTF-8 string (`0` or `1 || len || bytes`) into `buf`.
pub fn write_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => buf.push(0),
        Some(s) => {
            buf.push(1);
            write_len_prefixed_str(buf, s);
        }
    }
}

/// Append a tagged optional big-endian `u64` (`0` or `1 || value_be`) into `buf`.
pub fn write_opt_u64(buf: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => buf.push(0),
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
    }
}

/// Strictly decode and size-check base64-encoded AEAD nonce (12 bytes) and ciphertext.
pub fn decode_sealed_aead_parts(
    nonce_b64: &str,
    ciphertext_b64: &str,
    max_ciphertext_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let expected_nonce_b64_len = AEAD_NONCE_BYTES.div_ceil(3) * 4;
    if nonce_b64.len() != expected_nonce_b64_len {
        return Err(format!(
            "invalid nonce_b64 length: expected {expected_nonce_b64_len} base64 chars for {AEAD_NONCE_BYTES}-byte nonce"
        ));
    }
    let nonce_raw =
        decode_strict_base64(nonce_b64).map_err(|err| format!("invalid nonce_b64: {err}"))?;
    if nonce_raw.len() != AEAD_NONCE_BYTES {
        return Err(format!(
            "invalid nonce length: expected {AEAD_NONCE_BYTES} bytes, got {}",
            nonce_raw.len()
        ));
    }

    let max_ct_b64_len = max_ciphertext_bytes.div_ceil(3).saturating_mul(4);
    if ciphertext_b64.is_empty() || ciphertext_b64.len() > max_ct_b64_len {
        return Err(format!(
            "invalid ciphertext_b64 length: must decode to {AEAD_TAG_BYTES}..={max_ciphertext_bytes} bytes"
        ));
    }
    let ct_raw = decode_strict_base64(ciphertext_b64)
        .map_err(|err| format!("invalid ciphertext_b64: {err}"))?;
    if ct_raw.len() < AEAD_TAG_BYTES || ct_raw.len() > max_ciphertext_bytes {
        return Err(format!(
            "invalid ciphertext length: expected {AEAD_TAG_BYTES}..={max_ciphertext_bytes} bytes, got {}",
            ct_raw.len()
        ));
    }
    Ok((nonce_raw, ct_raw))
}

/// Strict RFC 4648 standard base64 decoder rejecting whitespace, invalid alphabet bytes,
/// misplaced padding, and non-canonical trailing bits.
pub fn decode_strict_base64(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length: must be a multiple of 4".to_owned());
    }

    let (quads, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(quads.len() * 3);
    let num_chunks = quads.len();
    for (idx, &[c0, c1, c2, c3]) in quads.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        if c0 == b'=' || c1 == b'=' {
            return Err("invalid base64 padding position".to_owned());
        }
        let v0 = decode_b64_char(c0)?;
        let v1 = decode_b64_char(c1)?;

        if c2 == b'=' {
            if !is_last || c3 != b'=' {
                return Err("invalid base64 padding".to_owned());
            }
            if (v1 & 0x0f) != 0 {
                return Err("non-canonical trailing base64 bits".to_owned());
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return Err("invalid base64 padding in non-final quad".to_owned());
            }
            let v2 = decode_b64_char(c2)?;
            if (v2 & 0x03) != 0 {
                return Err("non-canonical trailing base64 bits".to_owned());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        } else {
            let v2 = decode_b64_char(c2)?;
            let v3 = decode_b64_char(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }
    Ok(out)
}

fn decode_b64_char(c: u8) -> Result<u8, String> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte 0x{c:02x}")),
    }
}

/// Pure, deterministic FIPS 180-4 SHA-256 implementation (zero external crypto deps).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (slot, &word) in w.iter_mut().take(16).zip(words.iter()) {
            *slot = u32::from_be_bytes(word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;

    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let first_block: &[u8; 64] = pad[..64].try_into().expect("first pad block");
    compress(&mut state, first_block);
    if total_pad_len == 128 {
        let second_block: &[u8; 64] = pad[64..128].try_into().expect("second pad block");
        compress(&mut state, second_block);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn hex128(byte: u8) -> String {
        format!("{byte:02x}").repeat(64)
    }

    fn sample_contact_card() -> ContactCard {
        ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: PeerId::from(hex64(0xaa)),
            direct_addrs: vec![
                "192.0.2.10:4433".to_owned(),
                "[2001:db8::1]:4433".to_owned(),
            ],
            relay_url: Some("https://relay.example.invalid:443/".to_owned()),
            ts_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_060_000,
            signature_hex: hex128(0x11),
        }
    }

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        fn to_hex(bytes: [u8; 32]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        assert_eq!(
            to_hex(sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn strict_base64_decoder_matches_rfc4648_and_rejects_malformed() {
        assert_eq!(decode_strict_base64("").expect("empty"), b"");
        assert_eq!(decode_strict_base64("Zg==").expect("f"), b"f");
        assert_eq!(decode_strict_base64("Zm8=").expect("fo"), b"fo");
        assert_eq!(decode_strict_base64("Zm9v").expect("foo"), b"foo");
        assert_eq!(decode_strict_base64("Zm9vYmFy").expect("foobar"), b"foobar");

        for bad in [
            "Zm9",
            "Zm9v ",
            " Zm9v",
            "Zm9=",
            "AB==",
            "====",
            "AA=A",
            "AA==AAAA",
            "Zm9!",
            "Zm9vYmFy==",
        ] {
            assert!(
                decode_strict_base64(bad).is_err(),
                "expected malformed base64 '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn contact_card_canonical_bytes_are_injective_and_exclude_signature() {
        let base = sample_contact_card();
        base.validate_structure().expect("valid contact card");

        let mut diff_sig = base.clone();
        diff_sig.signature_hex = hex128(0xff);
        assert_eq!(base.canonical_bytes(), diff_sig.canonical_bytes());

        let mut diff_ver = base.clone();
        diff_ver.version = 2;
        assert_ne!(base.canonical_bytes(), diff_ver.canonical_bytes());

        let mut diff_peer = base.clone();
        diff_peer.peer_id = PeerId::from(hex64(0xab));
        assert_ne!(base.canonical_bytes(), diff_peer.canonical_bytes());

        let mut diff_addrs = base.clone();
        diff_addrs.direct_addrs.reverse();
        assert_ne!(base.canonical_bytes(), diff_addrs.canonical_bytes());

        let mut diff_relay = base.clone();
        diff_relay.relay_url = None;
        assert_ne!(base.canonical_bytes(), diff_relay.canonical_bytes());

        let mut diff_ts = base.clone();
        diff_ts.ts_ms += 1;
        assert_ne!(base.canonical_bytes(), diff_ts.canonical_bytes());

        let mut diff_exp = base.clone();
        diff_exp.expires_at_ms += 1;
        assert_ne!(base.canonical_bytes(), diff_exp.canonical_bytes());

        assert_ne!(
            base.canonical_bytes(),
            base.canonical_bytes_with_domain(b"custom.contact_card.v1\0")
        );
    }

    #[test]
    fn contact_card_validate_structure_fails_closed() {
        let base = sample_contact_card();

        let mut bad_ver = base.clone();
        bad_ver.version = 2;
        assert!(bad_ver.validate_structure().is_err());

        let mut bad_peer = base.clone();
        bad_peer.peer_id = PeerId::from("AA".repeat(32));
        assert!(bad_peer.validate_structure().is_err());

        let mut too_many = base.clone();
        too_many.direct_addrs = (1..=17)
            .map(|i| format!("192.0.2.1:{}", 4000 + i))
            .collect();
        assert!(too_many.validate_structure().is_err());

        let mut zero_port = base.clone();
        zero_port.direct_addrs = vec!["192.0.2.1:0".to_owned()];
        assert!(zero_port.validate_structure().is_err());

        for bad_relay in [
            "ftp://relay.example.invalid",
            "https://user:pass@relay.example.invalid",
            "https://relay.example.invalid#frag",
            "https://",
            "https://relay.example.invalid:0",
            &format!("https://{}.invalid", "a".repeat(250)),
        ] {
            let mut bad = base.clone();
            bad.relay_url = Some(bad_relay.to_owned());
            assert!(
                bad.validate_structure().is_err(),
                "expected bad relay_url '{bad_relay}' to fail"
            );
        }

        let mut zero_ts = base.clone();
        zero_ts.ts_ms = 0;
        assert!(zero_ts.validate_structure().is_err());

        let mut inv_window = base.clone();
        inv_window.expires_at_ms = inv_window.ts_ms;
        assert!(inv_window.validate_structure().is_err());

        let mut huge_ttl = base.clone();
        huge_ttl.expires_at_ms = huge_ttl.ts_ms + MAX_CONTACT_CARD_TTL_MS + 1;
        assert!(huge_ttl.validate_structure().is_err());
    }

    #[test]
    fn contact_card_rejects_unknown_fields_on_deserialization() {
        let mut val = serde_json::to_value(sample_contact_card()).expect("to_value");
        val.as_object_mut()
            .expect("object")
            .insert("extra".to_owned(), serde_json::json!(1));
        assert!(serde_json::from_value::<ContactCard>(val).is_err());
    }

    #[test]
    fn sealed_contact_card_and_opaque_offline_note_validate_and_domain_separate() {
        let sealed = SealedContactCard {
            slot_id: hex64(0x12),
            writer_pubkey_hex: hex64(0x34),
            updated_at_ms: 1_700_000_000_000,
            ttl_ms: 60_000,
            nonce_b64: "AAAAAAAAAAAAAAAA".to_owned(), // 12 zero bytes
            ciphertext_b64: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(), // 16 zero bytes
            write_sig_hex: hex128(0x56),
        };
        sealed.validate_structure().expect("valid sealed card");
        let default_sig = sealed.write_signing_bytes().expect("signing bytes");
        assert!(default_sig.starts_with(DEFAULT_CONTACT_WRITE_DOMAIN));
        let custom_sig = sealed
            .write_signing_bytes_with_domain(b"custom.contact_write\0")
            .expect("custom signing bytes");
        assert_ne!(default_sig, custom_sig);

        let note: OfflineNote = OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-opaque-1".to_owned(),
            sender_peer: PeerId::from(hex64(0xaa)),
            recipient_peer: PeerId::from(hex64(0xbb)),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_060_000,
            payload: OpaqueNotePayload(b"hello-mesh".to_vec()),
            signature_hex: hex128(0x77),
        };
        note.validate_structure().expect("valid opaque note");
        assert!(
            note.canonical_bytes()
                .starts_with(DEFAULT_OFFLINE_NOTE_DOMAIN)
        );
        assert_ne!(
            note.canonical_bytes(),
            note.canonical_bytes_with_domain(b"custom.offline_note\0")
        );

        let too_large = OfflineNote {
            payload: OpaqueNotePayload(vec![0u8; MAX_OFFLINE_NOTE_PLAINTEXT_BYTES + 1]),
            ..note
        };
        assert!(too_large.validate_structure().is_err());
    }
}
