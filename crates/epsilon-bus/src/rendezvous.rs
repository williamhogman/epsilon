//! Generic open-source zero-knowledge hosted rendezvous server and client
//! (`[D40]`, `[D49]`, `[D52]`, `[D59]`, `PR-08`, ADR 0016).
//!
//! The rendezvous service serves two strictly zero-knowledge functions:
//! 1. **Signed peer discovery (`PeerAnnouncement`)**: helps `iroh` peers discover each other's
//!    relay URLs and direct socket addresses for NAT hole-punching while internal swarm traffic
//!    flows direct P2P over `iroh` QUIC (`[D49]`). Every announcement is Ed25519-signed by the
//!    announcing peer and re-verified client-side (`verify_strict`) so the server is untrusted.
//! 2. **Zero-knowledge encrypted envelope catch-up (`RendezvousEnvelope`)**: stores and relays
//!    strictly end-to-end encrypted ChaCha20-Poly1305 envelopes indexed ONLY by opaque 64-char
//!    SHA-256 `swarm_id_hash` and per-swarm monotonic `seq: u64` (`[D52]`). The server holds
//!    zero decryption keys and observes zero plaintext.

#[cfg(feature = "server")]
use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "server")]
use std::convert::Infallible;
#[cfg(feature = "server")]
use std::fmt;
#[cfg(feature = "server")]
use std::future::Future;
#[cfg(feature = "server")]
use std::io;
#[cfg(feature = "server")]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "server")]
use std::pin::Pin;
#[cfg(feature = "server")]
use std::sync::{Arc, RwLock as StdRwLock};
#[cfg(feature = "server")]
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(feature = "server")]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    BusError, BusResult, EnvelopeCipher, MAX_DIRECT_ADDRS, SignatureSigner, SignatureVerifier,
    constant_time_eq, decode_base64, encode_base64, hash_swarm_id, open_rendezvous_envelope,
    rendezvous_aad, seal_rendezvous_envelope, sha256_hex, validate_http_relay_url,
};
#[cfg(feature = "server")]
use crate::{Clock, verify_sealed_contact_write_signature};
#[cfg(feature = "server")]
use bytes::Bytes;
use epsilon_proto::{
    MAX_CONTACT_BODY_BYTES, MAX_OFFLINE_NOTE_BODY_BYTES, PeerId, RendezvousEnvelope,
    SealedContactCard, SealedOfflineNote, SequencedOfflineNote, SignedPeerEndpointRecord, SwarmId,
};
#[cfg(feature = "server")]
use epsilon_proto::{MAX_OFFLINE_NOTES_PER_MAILBOX, MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES};
use http::StatusCode;
use http::header::CONTENT_TYPE;
#[cfg(feature = "server")]
use http::header::{CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, X_CONTENT_TYPE_OPTIONS};
#[cfg(feature = "server")]
use http::{HeaderValue, Method, Request, Response};
#[cfg(feature = "server")]
use http_body_util::{BodyExt, Full};
#[cfg(feature = "server")]
use hyper::body::{Body, Incoming};
#[cfg(feature = "server")]
use hyper::server::conn::http1;
#[cfg(feature = "server")]
use hyper::service::service_fn;
#[cfg(feature = "server")]
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
#[cfg(feature = "server")]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(feature = "server")]
use tokio::net::TcpListener;
#[cfg(feature = "server")]
use tokio::sync::{Semaphore, watch};
#[cfg(feature = "server")]
use tokio::task::{JoinHandle, JoinSet};
#[cfg(feature = "server")]
use tracing::{debug, warn};
use url::{Host, Url};

use crate::crypto::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier, SwarmKey,
};

/// Strict upper bound on any HTTP request body accepted by [`RendezvousServer`] (256 KiB, `PR-08`).
pub const MAX_RENDEZVOUS_BODY_BYTES: usize = 256 * 1024;

/// Maximum allowed validity window for a signed [`PeerAnnouncement`] (24 hours).
pub const MAX_PEER_ANNOUNCEMENT_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Maximum number of direct socket address hints carried in a [`PeerAnnouncement`].
pub const MAX_PEER_DIRECT_ADDRS: usize = 16;

/// Maximum string byte length for a `relay_url` or single direct address entry.
pub const MAX_PEER_ADDR_LEN: usize = 256;

/// Maximum byte length for `OfflineNote::PendingIntent::summary` (`PR-08`, ADR 0024).
pub const MAX_OFFLINE_NOTE_SUMMARY_BYTES: usize = 4 * 1024;

/// Maximum serialized JSON byte length for `OfflineNote::SignedApprovalDecision::approval_json`
/// (`PR-08`, ADR 0024).
pub const MAX_OFFLINE_NOTE_APPROVAL_JSON_BYTES: usize = 16 * 1024;

/// Maximum byte length for `OfflineNote` identifier fields (`swarm_id`, `intent_id`,
/// `target_project`, `PR-08`, ADR 0024).
pub const MAX_OFFLINE_NOTE_ID_BYTES: usize = 128;

/// Opaque zero-knowledge envelope sender tag used for `ContactCard` and `OfflineNote` envelopes
/// so ZERO real peer IDs ever appear in plaintext inside [`RendezvousServer`] storage (`[D52]`).
const ZK_ANON_SENDER_PEER: &str = "zk-anon";

/// Compute the opaque 64-char SHA-256 mesh ContactCard bucket hash (`[D52]`, ADR 0024):
/// `sha256("epsilon-mesh-contact-v1:" || ca_pubkey_hex)`.
pub fn mesh_contact_bucket_hash(ca_pubkey_hex: &str) -> String {
    let mut input = Vec::with_capacity(24 + ca_pubkey_hex.len());
    input.extend_from_slice(b"epsilon-mesh-contact-v1:");
    input.extend_from_slice(ca_pubkey_hex.as_bytes());
    sha256_hex(&input)
}

/// Compute the opaque 64-char SHA-256 per-peer offline inbox bucket hash (`[D52]`, ADR 0024).
pub fn mesh_offline_inbox_bucket_hash(ca_pubkey_hex: &str, target_peer: &PeerId) -> String {
    let mut input = Vec::with_capacity(48 + ca_pubkey_hex.len() + target_peer.as_str().len());
    input.extend_from_slice(b"epsilon-mesh-offline-inbox-v1:");
    input.extend_from_slice(&(ca_pubkey_hex.len() as u64).to_be_bytes());
    input.extend_from_slice(ca_pubkey_hex.as_bytes());
    input.extend_from_slice(&(target_peer.as_str().len() as u64).to_be_bytes());
    input.extend_from_slice(target_peer.as_str().as_bytes());
    sha256_hex(&input)
}

/// Sign a [`SignedPeerEndpointRecord`] ContactCard with `signer` (`[D52]`, `PR-08`, ADR 0024).
pub fn sign_contact_card_v1(
    signer: &Ed25519KeyPair,
    endpoint_epoch_ms: u64,
    direct_addrs: Vec<String>,
    relay_url: Option<String>,
) -> BusResult<SignedPeerEndpointRecord> {
    let mut record = SignedPeerEndpointRecord {
        peer_id: signer.peer_id(),
        endpoint_epoch_ms,
        direct_addrs,
        relay_url,
        signature_hex: String::new(),
    };
    validate_contact_card_fields(&record)?;
    record.signature_hex = signer.sign(&record.canonical_bytes());
    Ok(record)
}

fn validate_contact_card_fields(record: &SignedPeerEndpointRecord) -> BusResult<()> {
    PeerId::parse(record.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
    if record.direct_addrs.len() > MAX_DIRECT_ADDRS {
        return Err(BusError::InvalidEntry(format!(
            "contact card direct_addrs count {} exceeds limit {MAX_DIRECT_ADDRS}",
            record.direct_addrs.len()
        )));
    }
    for raw in &record.direct_addrs {
        let sock: SocketAddr = raw.parse().map_err(|err| {
            BusError::InvalidEntry(format!("invalid contact card direct_addr '{raw}': {err}"))
        })?;
        if sock.ip().is_unspecified() || sock.port() == 0 {
            return Err(BusError::InvalidEntry(format!(
                "invalid contact card direct_addr '{raw}': must have non-unspecified IP and non-zero port"
            )));
        }
    }
    if let Some(ref relay) = record.relay_url {
        validate_http_relay_url(relay)?;
    }
    Ok(())
}

fn verify_contact_card_signature(record: &SignedPeerEndpointRecord) -> BusResult<()> {
    validate_contact_card_fields(record)?;
    if !Ed25519Verifier.verify(
        record.peer_id.as_str(),
        &record.canonical_bytes(),
        &record.signature_hex,
    ) {
        return Err(BusError::Unauthorized(format!(
            "contact card signature verification failed for peer '{}'",
            record.peer_id
        )));
    }
    Ok(())
}

fn seal_opaque_bucket_envelope(
    bucket_hash: &str,
    created_at_ms: u64,
    plaintext: &[u8],
    key: &SwarmKey,
    nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
) -> BusResult<RendezvousEnvelope> {
    validate_swarm_id_hash(bucket_hash)?;
    let sender_peer = PeerId::from(ZK_ANON_SENDER_PEER);
    let aad = rendezvous_aad(bucket_hash, &sender_peer, created_at_ms);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(key.as_bytes(), nonce, &aad, plaintext)?;
    let env = RendezvousEnvelope {
        swarm_id_hash: bucket_hash.to_owned(),
        sender_peer,
        nonce_b64: encode_base64(nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        created_at_ms,
    };
    env.validate().map_err(BusError::InvalidEntry)?;
    Ok(env)
}

fn open_opaque_bucket_envelope(
    expected_bucket_hash: &str,
    env: &RendezvousEnvelope,
    key: &SwarmKey,
) -> BusResult<Vec<u8>> {
    validate_swarm_id_hash(expected_bucket_hash)?;
    env.validate().map_err(BusError::InvalidEntry)?;
    if !constant_time_eq(
        env.swarm_id_hash.as_bytes(),
        expected_bucket_hash.as_bytes(),
    ) {
        return Err(BusError::InvalidState(
            "rendezvous envelope bucket hash does not match expected mesh bucket".to_owned(),
        ));
    }
    let nonce = decode_base64(&env.nonce_b64)?;
    let ciphertext = decode_base64(&env.ciphertext_b64)?;
    let aad = rendezvous_aad(&env.swarm_id_hash, &env.sender_peer, env.created_at_ms);
    ChaCha20Poly1305Cipher.decrypt(key.as_bytes(), &nonce, &aad, &ciphertext)
}

/// Seal a verified [`SignedPeerEndpointRecord`] ContactCard into a zero-knowledge AEAD-encrypted
/// [`RendezvousEnvelope`] addressed to the opaque mesh contact bucket (`[D52]`, ADR 0024).
///
/// The rendezvous server sees ZERO plaintext peer IDs, IPs, relay URLs, or CA keys.
pub fn seal_contact_card_v1(
    key: &SwarmKey,
    ca_pubkey_hex: &str,
    record: &SignedPeerEndpointRecord,
    nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
) -> BusResult<RendezvousEnvelope> {
    if ca_pubkey_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "ca_pubkey_hex must not be empty".to_owned(),
        ));
    }
    verify_contact_card_signature(record)?;
    let bucket_hash = mesh_contact_bucket_hash(ca_pubkey_hex);
    let plaintext = serde_json::to_vec(record).map_err(|err| {
        BusError::InvalidEntry(format!("failed to serialize contact card: {err}"))
    })?;
    seal_opaque_bucket_envelope(
        &bucket_hash,
        record.endpoint_epoch_ms,
        &plaintext,
        key,
        nonce,
    )
}

/// Decrypt a zero-knowledge ContactCard [`RendezvousEnvelope`] and strictly verify the inner
/// [`SignedPeerEndpointRecord`] Ed25519 signature and address bounds fail-closed (`[D52]`, ADR 0024).
pub fn open_contact_card_v1(
    key: &SwarmKey,
    expected_ca_pubkey_hex: &str,
    env: &RendezvousEnvelope,
) -> BusResult<SignedPeerEndpointRecord> {
    if expected_ca_pubkey_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "expected_ca_pubkey_hex must not be empty".to_owned(),
        ));
    }
    let expected_bucket = mesh_contact_bucket_hash(expected_ca_pubkey_hex);
    let plaintext = open_opaque_bucket_envelope(&expected_bucket, env, key)?;
    let record: SignedPeerEndpointRecord = serde_json::from_slice(&plaintext).map_err(|err| {
        BusError::InvalidEntry(format!("invalid decrypted contact card JSON: {err}"))
    })?;
    verify_contact_card_signature(&record)?;
    Ok(record)
}

/// Small store-and-forward offline notes dropped in a sleeping peer's opaque zero-knowledge
/// rendezvous inbox bucket and drained on wake before resuming direct iroh QUIC (`[D52]`, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OfflineNote {
    SyncWakeup {
        swarm_id: String,
        from_peer: PeerId,
        ts_ms: u64,
    },
    SignedApprovalDecision {
        approval_json: serde_json::Value,
        from_peer: PeerId,
        ts_ms: u64,
    },
    PendingIntent {
        intent_id: String,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_project: Option<String>,
        from_peer: PeerId,
        ts_ms: u64,
    },
}

impl OfflineNote {
    pub fn from_peer(&self) -> &PeerId {
        match self {
            Self::SyncWakeup { from_peer, .. }
            | Self::SignedApprovalDecision { from_peer, .. }
            | Self::PendingIntent { from_peer, .. } => from_peer,
        }
    }

    pub fn ts_ms(&self) -> u64 {
        match self {
            Self::SyncWakeup { ts_ms, .. }
            | Self::SignedApprovalDecision { ts_ms, .. }
            | Self::PendingIntent { ts_ms, .. } => *ts_ms,
        }
    }

    pub fn validate(&self) -> BusResult<()> {
        PeerId::parse(self.from_peer().as_str()).map_err(BusError::InvalidEntry)?;
        match self {
            Self::SyncWakeup { swarm_id, .. } => {
                validate_offline_note_id("swarm_id", swarm_id)?;
            }
            Self::SignedApprovalDecision { approval_json, .. } => {
                let mut canonical = Vec::new();
                write_canonical_json(&mut canonical, approval_json)?;
                if canonical.len() > MAX_OFFLINE_NOTE_APPROVAL_JSON_BYTES {
                    return Err(BusError::InvalidEntry(format!(
                        "approval_json size {} exceeds limit {MAX_OFFLINE_NOTE_APPROVAL_JSON_BYTES}",
                        canonical.len()
                    )));
                }
            }
            Self::PendingIntent {
                intent_id,
                summary,
                target_project,
                ..
            } => {
                validate_offline_note_id("intent_id", intent_id)?;
                if summary.is_empty() || summary.len() > MAX_OFFLINE_NOTE_SUMMARY_BYTES {
                    return Err(BusError::InvalidEntry(format!(
                        "pending intent summary length {} out of bounds (1..={MAX_OFFLINE_NOTE_SUMMARY_BYTES})",
                        summary.len()
                    )));
                }
                if let Some(proj) = target_project {
                    validate_offline_note_id("target_project", proj)?;
                }
            }
        }
        Ok(())
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload (`PR-08`).
    pub fn canonical_bytes(&self) -> BusResult<Vec<u8>> {
        self.validate()?;
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon-offline-note-v1\0");
        match self {
            Self::SyncWakeup {
                swarm_id,
                from_peer,
                ts_ms,
            } => {
                buf.push(1);
                write_len_prefixed(&mut buf, swarm_id.as_bytes());
                write_len_prefixed(&mut buf, from_peer.as_str().as_bytes());
                buf.extend_from_slice(&ts_ms.to_be_bytes());
            }
            Self::SignedApprovalDecision {
                approval_json,
                from_peer,
                ts_ms,
            } => {
                buf.push(2);
                let mut json_bytes = Vec::new();
                write_canonical_json(&mut json_bytes, approval_json)?;
                write_len_prefixed(&mut buf, &json_bytes);
                write_len_prefixed(&mut buf, from_peer.as_str().as_bytes());
                buf.extend_from_slice(&ts_ms.to_be_bytes());
            }
            Self::PendingIntent {
                intent_id,
                summary,
                target_project,
                from_peer,
                ts_ms,
            } => {
                buf.push(3);
                write_len_prefixed(&mut buf, intent_id.as_bytes());
                write_len_prefixed(&mut buf, summary.as_bytes());
                match target_project {
                    None => buf.push(0),
                    Some(proj) => {
                        buf.push(1);
                        write_len_prefixed(&mut buf, proj.as_bytes());
                    }
                }
                write_len_prefixed(&mut buf, from_peer.as_str().as_bytes());
                buf.extend_from_slice(&ts_ms.to_be_bytes());
            }
        }
        Ok(buf)
    }
}

/// Ed25519-signed [`OfflineNote`] ready for AEAD sealing into a peer's offline inbox bucket
/// (`[D52]`, `PR-08`, ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedOfflineNote {
    pub note: OfflineNote,
    pub signature_hex: String,
}

impl SignedOfflineNote {
    /// Sign `note` with `signer`, enforcing `signer.peer_id() == *note.from_peer()`.
    pub fn sign(note: OfflineNote, signer: &Ed25519KeyPair) -> BusResult<Self> {
        if signer.peer_id() != *note.from_peer() {
            return Err(BusError::Unauthorized(format!(
                "offline note signer '{}' does not match note from_peer '{}'",
                signer.peer_id(),
                note.from_peer()
            )));
        }
        let payload = note.canonical_bytes()?;
        let signature_hex = signer.sign(&payload);
        Ok(Self {
            note,
            signature_hex,
        })
    }

    /// Strictly validate structure and verify the Ed25519 signature against `note.from_peer()`.
    pub fn verify(&self) -> BusResult<()> {
        let payload = self.note.canonical_bytes()?;
        if !Ed25519Verifier.verify(
            self.note.from_peer().as_str(),
            &payload,
            &self.signature_hex,
        ) {
            return Err(BusError::Unauthorized(format!(
                "offline note signature verification failed for peer '{}'",
                self.note.from_peer()
            )));
        }
        Ok(())
    }
}

/// Seal a verified [`SignedOfflineNote`] into a zero-knowledge AEAD-encrypted [`RendezvousEnvelope`]
/// addressed to `target_peer`'s opaque offline inbox bucket (`[D52]`, ADR 0024).
pub fn seal_offline_note_v1(
    key: &SwarmKey,
    ca_pubkey_hex: &str,
    target_peer: &PeerId,
    signed_note: &SignedOfflineNote,
    nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
) -> BusResult<RendezvousEnvelope> {
    if ca_pubkey_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "ca_pubkey_hex must not be empty".to_owned(),
        ));
    }
    PeerId::parse(target_peer.as_str()).map_err(BusError::InvalidEntry)?;
    signed_note.verify()?;
    let bucket_hash = mesh_offline_inbox_bucket_hash(ca_pubkey_hex, target_peer);
    let plaintext = serde_json::to_vec(signed_note).map_err(|err| {
        BusError::InvalidEntry(format!("failed to serialize signed offline note: {err}"))
    })?;
    seal_opaque_bucket_envelope(
        &bucket_hash,
        signed_note.note.ts_ms(),
        &plaintext,
        key,
        nonce,
    )
}

/// Decrypt a zero-knowledge [`SignedOfflineNote`] [`RendezvousEnvelope`] and strictly verify the
/// inner Ed25519 signature fail-closed (`[D52]`, ADR 0024).
pub fn open_offline_note_v1(
    key: &SwarmKey,
    expected_ca_pubkey_hex: &str,
    expected_target_peer: &PeerId,
    env: &RendezvousEnvelope,
) -> BusResult<SignedOfflineNote> {
    if expected_ca_pubkey_hex.is_empty() {
        return Err(BusError::InvalidEntry(
            "expected_ca_pubkey_hex must not be empty".to_owned(),
        ));
    }
    PeerId::parse(expected_target_peer.as_str()).map_err(BusError::InvalidEntry)?;
    let expected_bucket =
        mesh_offline_inbox_bucket_hash(expected_ca_pubkey_hex, expected_target_peer);
    let plaintext = open_opaque_bucket_envelope(&expected_bucket, env, key)?;
    let signed_note: SignedOfflineNote = serde_json::from_slice(&plaintext).map_err(|err| {
        BusError::InvalidEntry(format!("invalid decrypted offline note JSON: {err}"))
    })?;
    signed_note.verify()?;
    Ok(signed_note)
}

fn write_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn validate_offline_note_id(label: &str, value: &str) -> BusResult<()> {
    if value.is_empty() || value.len() > MAX_OFFLINE_NOTE_ID_BYTES {
        return Err(BusError::InvalidEntry(format!(
            "invalid offline note {label}: length {} out of bounds (1..={MAX_OFFLINE_NOTE_ID_BYTES})",
            value.len()
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(BusError::InvalidEntry(format!(
            "invalid offline note {label}: contains control characters"
        )));
    }
    Ok(())
}

fn write_canonical_json(out: &mut Vec<u8>, value: &serde_json::Value) -> BusResult<()> {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&str, &serde_json::Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let encoded_key = serde_json::to_vec(k).map_err(|err| {
                    BusError::InvalidEntry(format!("canonical JSON key encode failed: {err}"))
                })?;
                out.extend_from_slice(&encoded_key);
                out.push(b':');
                write_canonical_json(out, v)?;
            }
            out.push(b'}');
            Ok(())
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(out, item)?;
            }
            out.push(b']');
            Ok(())
        }
        primitive => {
            let encoded = serde_json::to_vec(primitive).map_err(|err| {
                BusError::InvalidEntry(format!("canonical JSON value encode failed: {err}"))
            })?;
            out.extend_from_slice(&encoded);
            Ok(())
        }
    }
}

/// Maximum decoded ciphertext byte length stored in a single [`RendezvousEnvelope`] (192 KiB).
pub const MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 192 * 1024;

/// Default maximum number of distinct swarm buckets tracked by [`RendezvousServer`].
pub const DEFAULT_MAX_SWARMS: usize = 1024;

/// Default maximum number of `/v2` contact slots tracked simultaneously by [`RendezvousServer`].
pub const DEFAULT_MAX_CONTACT_SLOTS: usize = 4096;

/// Default maximum number of `/v2` offline-note mailboxes tracked simultaneously by [`RendezvousServer`].
pub const DEFAULT_MAX_NOTE_MAILBOXES: usize = 4096;

/// Default maximum number of active peer announcements retained per swarm.
pub const DEFAULT_MAX_PEERS_PER_SWARM: usize = 256;

/// Default maximum number of sequenced encrypted envelopes retained in each swarm's FIFO ring.
pub const DEFAULT_MAX_ENVELOPES_PER_SWARM: usize = 1024;

/// Default maximum JSON response byte budget for `GET /v1/envelopes/{swarm_id_hash}` on
/// [`RendezvousServer`] (2 MiB, strictly below [`DEFAULT_CLIENT_MAX_RESPONSE_BYTES`], `PR-08`).
pub const DEFAULT_MAX_POLL_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum concurrent TCP connections served simultaneously by [`RendezvousServer`].
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Default per-request header/body read and response write-progress timeout on [`RendezvousServer`].
pub const DEFAULT_SERVER_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Default TCP/TLS connect timeout on [`RendezvousClient`].
pub const DEFAULT_CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default total HTTP request timeout on [`RendezvousClient`].
pub const DEFAULT_CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Default bounded HTTP response body cap on [`RendezvousClient`] (4 MiB, `PR-08`).
pub const DEFAULT_CLIENT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const MAX_SWARM_ID_LEN: usize = 128;
#[cfg(feature = "server")]
const SHUTDOWN_CONN_GRACE: Duration = Duration::from_secs(2);
#[cfg(feature = "server")]
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Validate that `swarm_id_hash` is strictly 64 lowercase hexadecimal characters (SHA-256 hex).
pub fn validate_swarm_id_hash(swarm_id_hash: &str) -> BusResult<()> {
    if !is_strict_64_lower_hex(swarm_id_hash) {
        return Err(BusError::InvalidEntry(
            "invalid swarm_id_hash: must be exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate that a `/v2` contact `slot_id` is strictly 64 lowercase hexadecimal characters.
pub fn validate_contact_slot_id(slot_id: &str) -> BusResult<()> {
    if !is_strict_64_lower_hex(slot_id) {
        return Err(BusError::InvalidEntry(
            "invalid slot_id: must be exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate that a `/v2` offline-note `mailbox_id` is strictly 64 lowercase hexadecimal characters.
pub fn validate_note_mailbox_id(mailbox_id: &str) -> BusResult<()> {
    if !is_strict_64_lower_hex(mailbox_id) {
        return Err(BusError::InvalidEntry(
            "invalid mailbox_id: must be exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

fn is_strict_64_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_swarm_id(swarm_id: &SwarmId) -> BusResult<()> {
    let raw = swarm_id.as_str();
    if raw.is_empty() || raw.len() > MAX_SWARM_ID_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid swarm_id: must be 1..={MAX_SWARM_ID_LEN} bytes"
        )));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(BusError::InvalidEntry(
            "invalid swarm_id: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_relay_url(raw: &str) -> BusResult<()> {
    if raw.is_empty() || raw.len() > MAX_PEER_ADDR_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid relay_url: must be 1..={MAX_PEER_ADDR_LEN} bytes"
        )));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BusError::InvalidEntry(
            "invalid relay_url: contains whitespace or control characters".to_owned(),
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|err| BusError::InvalidEntry(format!("invalid relay_url '{raw}': {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BusError::InvalidEntry(format!(
            "invalid relay_url scheme '{}': expected http or https",
            parsed.scheme()
        )));
    }
    if parsed.host().is_none() {
        return Err(BusError::InvalidEntry(
            "invalid relay_url: missing host".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BusError::InvalidEntry(
            "invalid relay_url: embedded credentials are forbidden".to_owned(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(BusError::InvalidEntry(
            "invalid relay_url: URL fragments are forbidden".to_owned(),
        ));
    }
    Ok(())
}

fn validate_direct_addr(raw: &str) -> BusResult<()> {
    if raw.is_empty() || raw.len() > MAX_PEER_ADDR_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid direct_addr: must be 1..={MAX_PEER_ADDR_LEN} bytes"
        )));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BusError::InvalidEntry(
            "invalid direct_addr: contains whitespace or control characters".to_owned(),
        ));
    }
    let parsed: SocketAddr = raw.parse().map_err(|err| {
        BusError::InvalidEntry(format!(
            "invalid direct_addr '{raw}': expected valid IP:port socket address ({err})"
        ))
    })?;
    if parsed.port() == 0 {
        return Err(BusError::InvalidEntry(format!(
            "invalid direct_addr '{raw}': port must be non-zero"
        )));
    }
    Ok(())
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

/// Signed peer discovery announcement published to a rendezvous server (`[D49]`, ADR 0016).
///
/// Bound cryptographically with Ed25519 (`Ed25519KeyPair` / `Ed25519Verifier::verify_strict`)
/// over all metadata fields via [`PeerAnnouncement::canonical_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    pub swarm_id_hash: String,
    pub peer_id: PeerId,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl PeerAnnouncement {
    /// Construct and sign a [`PeerAnnouncement`] with `keypair`, validating all fields before
    /// signing so malformed announcements cannot be minted.
    pub fn sign(
        swarm_id_hash: impl Into<String>,
        keypair: &Ed25519KeyPair,
        relay_url: Option<String>,
        direct_addrs: Vec<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> BusResult<Self> {
        let mut announcement = Self {
            swarm_id_hash: swarm_id_hash.into(),
            peer_id: keypair.peer_id(),
            relay_url,
            direct_addrs,
            issued_at_ms,
            expires_at_ms,
            signature_hex: String::new(),
        };
        announcement.validate_structure()?;
        let payload = announcement.canonical_bytes();
        announcement.signature_hex = keypair.sign(&payload);
        Ok(announcement)
    }

    /// Deterministic, domain-separated, length-prefixed canonical signing payload binding
    /// ALL fields (`swarm_id_hash`, `peer_id`, `relay_url`, `direct_addrs`, `issued_at_ms`,
    /// `expires_at_ms`). Excludes `signature_hex`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"epsilon.bus.rendezvous.peer_announcement.v1\0");
        write_len_prefixed_str(&mut buf, &self.swarm_id_hash);
        write_len_prefixed_str(&mut buf, self.peer_id.as_str());
        match &self.relay_url {
            None => buf.push(0),
            Some(url) => {
                buf.push(1);
                write_len_prefixed_str(&mut buf, url);
            }
        }
        buf.extend_from_slice(&(self.direct_addrs.len() as u64).to_be_bytes());
        for addr in &self.direct_addrs {
            write_len_prefixed_str(&mut buf, addr);
        }
        buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        buf
    }

    /// Validate structural invariants fail-closed (without checking clock or signature).
    pub fn validate_structure(&self) -> BusResult<()> {
        validate_swarm_id_hash(&self.swarm_id_hash)?;
        PeerId::parse(self.peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        if !is_strict_64_lower_hex(self.peer_id.as_str()) {
            return Err(BusError::InvalidEntry(
                "invalid peer_id: expected 64-character lowercase hex Ed25519 public key"
                    .to_owned(),
            ));
        }
        if let Some(ref relay_url) = self.relay_url {
            validate_relay_url(relay_url)?;
        }
        if self.direct_addrs.len() > MAX_PEER_DIRECT_ADDRS {
            return Err(BusError::InvalidEntry(format!(
                "too many direct_addrs: got {}, maximum allowed is {MAX_PEER_DIRECT_ADDRS}",
                self.direct_addrs.len()
            )));
        }
        for addr in &self.direct_addrs {
            validate_direct_addr(addr)?;
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(BusError::InvalidEntry(format!(
                "invalid peer announcement validity window: expires_at_ms ({}) must be greater than issued_at_ms ({})",
                self.expires_at_ms, self.issued_at_ms
            )));
        }
        let ttl_ms = self.expires_at_ms - self.issued_at_ms;
        if ttl_ms > MAX_PEER_ANNOUNCEMENT_TTL_MS {
            return Err(BusError::InvalidEntry(format!(
                "peer announcement TTL {ttl_ms}ms exceeds maximum {MAX_PEER_ANNOUNCEMENT_TTL_MS}ms"
            )));
        }
        Ok(())
    }

    /// Strictly verify structure, validity window (`issued_at_ms <= now_ms < expires_at_ms`),
    /// and Ed25519 signature (`verify_strict`) against `self.peer_id`.
    pub fn verify(&self, now_ms: u64) -> BusResult<()> {
        self.validate_structure()?;
        if now_ms < self.issued_at_ms {
            return Err(BusError::InvalidEntry(format!(
                "peer announcement for '{}' is not yet valid at {}ms (issued_at_ms={}ms)",
                self.peer_id, now_ms, self.issued_at_ms
            )));
        }
        if now_ms >= self.expires_at_ms {
            return Err(BusError::InvalidEntry(format!(
                "peer announcement for '{}' expired at {}ms (now={}ms)",
                self.peer_id, self.expires_at_ms, now_ms
            )));
        }
        let payload = self.canonical_bytes();
        if !Ed25519Verifier.verify(self.peer_id.as_str(), &payload, &self.signature_hex) {
            return Err(BusError::InvalidState(format!(
                "peer announcement for '{}' failed strict Ed25519 signature verification",
                self.peer_id
            )));
        }
        Ok(())
    }
}

/// Monotonically sequenced zero-knowledge [`RendezvousEnvelope`] returned by
/// `GET /v1/envelopes/{swarm_id_hash}?after_seq=<N>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencedRendezvousEnvelope {
    pub seq: u64,
    pub envelope: RendezvousEnvelope,
}

/// Response body for `GET /v1/health` and `POST /v1/peers/announce`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
}

/// Response body for `GET /v1/peers/{swarm_id_hash}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDirectoryResponse {
    pub peers: Vec<PeerAnnouncement>,
}

/// Response body for `POST /v1/envelopes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostEnvelopeResponse {
    pub seq: u64,
}

/// Response body for `GET /v1/envelopes/{swarm_id_hash}?after_seq=<N>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopePollResponse {
    pub envelopes: Vec<SequencedRendezvousEnvelope>,
}

/// Response body for `GET /v2/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthV2Response {
    pub ok: bool,
    pub version: u32,
}

/// Response body for `GET /v2/contacts/{slot_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCardGetResponse {
    pub card: SealedContactCard,
}

/// Response body for `POST /v2/notes/{mailbox_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostOfflineNoteResponse {
    pub seq: u64,
}

/// Response body for `GET /v2/notes/{mailbox_id}?after_seq=<N>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineNotesPollResponse {
    pub notes: Vec<SequencedOfflineNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorResponse {
    error: String,
}

/// Configuration for [`RendezvousServer`].
#[cfg(feature = "server")]
#[derive(Clone)]
pub struct RendezvousServerConfig {
    pub bind_addr: SocketAddr,
    pub max_body_bytes: usize,
    pub max_envelope_ciphertext_bytes: usize,
    pub max_poll_response_bytes: usize,
    pub max_swarms: usize,
    pub max_peers_per_swarm: usize,
    pub max_envelopes_per_swarm: usize,
    pub max_contact_slots: usize,
    pub max_note_mailboxes: usize,
    pub max_notes_per_mailbox: usize,
    pub max_notes_poll_response_bytes: usize,
    pub max_concurrent_connections: usize,
    pub request_timeout: Duration,
    pub clock: Option<Arc<dyn Clock>>,
}

#[cfg(feature = "server")]
impl fmt::Debug for RendezvousServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("max_body_bytes", &self.max_body_bytes)
            .field(
                "max_envelope_ciphertext_bytes",
                &self.max_envelope_ciphertext_bytes,
            )
            .field("max_poll_response_bytes", &self.max_poll_response_bytes)
            .field("max_swarms", &self.max_swarms)
            .field("max_peers_per_swarm", &self.max_peers_per_swarm)
            .field("max_envelopes_per_swarm", &self.max_envelopes_per_swarm)
            .field("max_contact_slots", &self.max_contact_slots)
            .field("max_note_mailboxes", &self.max_note_mailboxes)
            .field("max_notes_per_mailbox", &self.max_notes_per_mailbox)
            .field(
                "max_notes_poll_response_bytes",
                &self.max_notes_poll_response_bytes,
            )
            .field(
                "max_concurrent_connections",
                &self.max_concurrent_connections,
            )
            .field("request_timeout", &self.request_timeout)
            .field("has_custom_clock", &self.clock.is_some())
            .finish()
    }
}

#[cfg(feature = "server")]
impl Default for RendezvousServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            max_body_bytes: MAX_RENDEZVOUS_BODY_BYTES,
            max_envelope_ciphertext_bytes: MAX_ENVELOPE_CIPHERTEXT_BYTES,
            max_poll_response_bytes: DEFAULT_MAX_POLL_RESPONSE_BYTES,
            max_swarms: DEFAULT_MAX_SWARMS,
            max_peers_per_swarm: DEFAULT_MAX_PEERS_PER_SWARM,
            max_envelopes_per_swarm: DEFAULT_MAX_ENVELOPES_PER_SWARM,
            max_contact_slots: DEFAULT_MAX_CONTACT_SLOTS,
            max_note_mailboxes: DEFAULT_MAX_NOTE_MAILBOXES,
            max_notes_per_mailbox: MAX_OFFLINE_NOTES_PER_MAILBOX,
            max_notes_poll_response_bytes: MAX_OFFLINE_NOTES_POLL_RESPONSE_BYTES,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            request_timeout: DEFAULT_SERVER_REQUEST_TIMEOUT,
            clock: None,
        }
    }
}

#[cfg(feature = "server")]
impl RendezvousServerConfig {
    /// Validate server configuration fail-closed before binding.
    pub fn validate(&self) -> BusResult<()> {
        if self.max_body_bytes == 0 || self.max_body_bytes > MAX_RENDEZVOUS_BODY_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "invalid max_body_bytes {}: must be 1..={MAX_RENDEZVOUS_BODY_BYTES}",
                self.max_body_bytes
            )));
        }
        if self.max_envelope_ciphertext_bytes == 0
            || self.max_envelope_ciphertext_bytes > MAX_ENVELOPE_CIPHERTEXT_BYTES
        {
            return Err(BusError::InvalidEntry(format!(
                "invalid max_envelope_ciphertext_bytes {}: must be 1..={MAX_ENVELOPE_CIPHERTEXT_BYTES}",
                self.max_envelope_ciphertext_bytes
            )));
        }
        if self.max_poll_response_bytes == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_poll_response_bytes: must be at least 1".to_owned(),
            ));
        }
        if self.max_swarms == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_swarms: must be at least 1".to_owned(),
            ));
        }
        if self.max_peers_per_swarm == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_peers_per_swarm: must be at least 1".to_owned(),
            ));
        }
        if self.max_envelopes_per_swarm == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_envelopes_per_swarm: must be at least 1".to_owned(),
            ));
        }
        if self.max_contact_slots == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_contact_slots: must be at least 1".to_owned(),
            ));
        }
        if self.max_note_mailboxes == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_note_mailboxes: must be at least 1".to_owned(),
            ));
        }
        if self.max_notes_per_mailbox == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_notes_per_mailbox: must be at least 1".to_owned(),
            ));
        }
        if self.max_notes_poll_response_bytes == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_notes_poll_response_bytes: must be at least 1".to_owned(),
            ));
        }
        if self.max_concurrent_connections == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_concurrent_connections: must be at least 1".to_owned(),
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(BusError::InvalidEntry(
                "invalid request_timeout: must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "server")]
#[derive(Debug, Default, Serialize)]
struct SwarmBucket {
    peers: BTreeMap<PeerId, PeerAnnouncement>,
    next_seq: u64,
    envelopes: VecDeque<SequencedRendezvousEnvelope>,
}

#[cfg(feature = "server")]
#[derive(Debug, Clone, Serialize)]
struct StoredContactSlot {
    card: SealedContactCard,
    expires_at_ms: u64,
}

#[cfg(feature = "server")]
#[derive(Debug, Clone, Serialize)]
struct StoredOfflineNote {
    note: SequencedOfflineNote,
    expires_at_ms: u64,
}

#[cfg(feature = "server")]
#[derive(Debug, Default, Serialize)]
struct OfflineNoteMailbox {
    next_seq: u64,
    notes: VecDeque<StoredOfflineNote>,
}

#[cfg(feature = "server")]
#[derive(Debug, Default, Serialize)]
struct RendezvousStore {
    swarms: BTreeMap<String, SwarmBucket>,
    contact_slots: BTreeMap<String, StoredContactSlot>,
    note_mailboxes: BTreeMap<String, OfflineNoteMailbox>,
}

#[cfg(feature = "server")]
impl RendezvousStore {
    fn prune_expired_peers_for_swarm(&mut self, swarm_id_hash: &str, now_ms: u64) {
        let should_remove = if let Some(bucket) = self.swarms.get_mut(swarm_id_hash) {
            bucket.peers.retain(|_, ann| now_ms < ann.expires_at_ms);
            bucket.peers.is_empty() && bucket.envelopes.is_empty() && bucket.next_seq == 0
        } else {
            false
        };
        if should_remove {
            self.swarms.remove(swarm_id_hash);
        }
    }

    fn prune_all_expired_peers(&mut self, now_ms: u64) {
        self.swarms.retain(|_, bucket| {
            bucket.peers.retain(|_, ann| now_ms < ann.expires_at_ms);
            !(bucket.peers.is_empty() && bucket.envelopes.is_empty() && bucket.next_seq == 0)
        });
    }

    fn prune_expired_contact_slot(&mut self, slot_id: &str, now_ms: u64) {
        if let Some(existing) = self.contact_slots.get(slot_id)
            && now_ms >= existing.expires_at_ms
        {
            self.contact_slots.remove(slot_id);
        }
    }

    fn prune_all_expired_contact_slots(&mut self, now_ms: u64) {
        self.contact_slots
            .retain(|_, slot| now_ms < slot.expires_at_ms);
    }

    fn prune_expired_notes_for_mailbox(&mut self, mailbox_id: &str, now_ms: u64) {
        let should_remove = if let Some(mb) = self.note_mailboxes.get_mut(mailbox_id) {
            mb.notes.retain(|entry| now_ms < entry.expires_at_ms);
            mb.notes.is_empty() && mb.next_seq == 0
        } else {
            false
        };
        if should_remove {
            self.note_mailboxes.remove(mailbox_id);
        }
    }

    fn prune_all_expired_note_mailboxes(&mut self, now_ms: u64) {
        self.note_mailboxes.retain(|_, mb| {
            mb.notes.retain(|entry| now_ms < entry.expires_at_ms);
            !(mb.notes.is_empty() && mb.next_seq == 0)
        });
    }
}

#[cfg(feature = "server")]
struct ServerSharedState {
    config: RendezvousServerConfig,
    store: StdRwLock<RendezvousStore>,
}

#[cfg(feature = "server")]
impl ServerSharedState {
    fn now_ms(&self) -> u64 {
        if let Some(ref clock) = self.config.clock {
            return clock.now_ms();
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}

/// Lightweight zero-knowledge async HTTP/1.1 JSON rendezvous server (`[D49]`, `[D52]`, ADR 0016).
#[cfg(feature = "server")]
pub struct RendezvousServer {
    bound_addr: SocketAddr,
    shared: Arc<ServerSharedState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

#[cfg(feature = "server")]
impl fmt::Debug for RendezvousServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousServer")
            .field("bound_addr", &self.bound_addr)
            .finish()
    }
}

#[cfg(feature = "server")]
impl RendezvousServer {
    /// Validate `config`, bind the TCP listener, and start serving rendezvous requests.
    pub async fn bind(config: RendezvousServerConfig) -> BusResult<Self> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind_addr).await.map_err(|err| {
            BusError::Io(format!(
                "failed to bind rendezvous server on '{}': {err}",
                config.bind_addr
            ))
        })?;
        let bound_addr = listener.local_addr().map_err(|err| {
            BusError::Io(format!(
                "failed to read bound rendezvous socket address: {err}"
            ))
        })?;

        let request_timeout = config.request_timeout;
        let max_conns = config.max_concurrent_connections;
        let shared = Arc::new(ServerSharedState {
            config,
            store: StdRwLock::new(RendezvousStore::default()),
        });
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let conn_shutdown_tx = shutdown_tx.clone();
        let conn_semaphore = Arc::new(Semaphore::new(max_conns));
        let loop_shared = Arc::clone(&shared);

        let accept_task = tokio::spawn(async move {
            let mut connections: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _remote)) => {
                                let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                                    warn!("rendezvous server reached max_concurrent_connections; dropping connection");
                                    drop(stream);
                                    continue;
                                };
                                let conn_shared = Arc::clone(&loop_shared);
                                let mut conn_shutdown = conn_shutdown_tx.subscribe();
                                connections.spawn(async move {
                                    let _permit = permit;
                                    let io = TokioIo::new(WriteTimeoutStream::new(stream, request_timeout));
                                    let service = service_fn(move |req| {
                                        let req_shared = Arc::clone(&conn_shared);
                                        async move {
                                            Ok::<_, Infallible>(
                                                handle_http_request(req, req_shared).await,
                                            )
                                        }
                                    });
                                    let conn = http1::Builder::new()
                                        .timer(TokioTimer::new())
                                        .header_read_timeout(request_timeout)
                                        .serve_connection(io, service);
                                    tokio::pin!(conn);
                                    tokio::select! {
                                        res = conn.as_mut() => {
                                            if let Err(err) = res {
                                                debug!(error = %err, "rendezvous HTTP connection closed");
                                            }
                                        }
                                        _ = wait_for_shutdown(&mut conn_shutdown) => {
                                            conn.as_mut().graceful_shutdown();
                                            let _ = tokio::time::timeout(
                                                SHUTDOWN_CONN_GRACE,
                                                conn.as_mut(),
                                            ).await;
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "rendezvous TCP accept error");
                                tokio::select! {
                                    biased;
                                    changed = shutdown_rx.changed() => {
                                        if changed.is_err() || *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                            }
                        }
                    }
                }
            }

            // Release the listening socket immediately before draining active connections.
            drop(listener);
            let drained = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
                while connections.join_next().await.is_some() {}
            })
            .await;
            if drained.is_err() {
                connections.abort_all();
                while connections.join_next().await.is_some() {}
            }
        });

        Ok(Self {
            bound_addr,
            shared,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Convenience helper binding a loopback rendezvous server on `127.0.0.1:0` with default limits.
    pub async fn bind_loopback() -> BusResult<Self> {
        Self::bind(RendezvousServerConfig::default()).await
    }

    /// Bound socket address (with OS-assigned port when configured with port `0`).
    pub fn addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Base HTTP URL targeting this server (e.g. `http://127.0.0.1:<port>`).
    pub fn base_url(&self) -> String {
        format!("http://{}", self.bound_addr)
    }

    /// Snapshot every byte held in server storage (JSON-serialized store plus raw decoded
    /// envelope nonces and ciphertexts) so tests can mechanically verify ZERO plaintext
    /// ever appears anywhere in rendezvous server memory (`[D52]`).
    pub fn inspect_raw_storage_bytes(&self) -> Vec<u8> {
        let store = self
            .shared
            .store
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut raw = serde_json::to_vec(&*store).unwrap_or_default();
        for bucket in store.swarms.values() {
            for seq_env in &bucket.envelopes {
                if let Ok(nonce) = decode_base64(&seq_env.envelope.nonce_b64) {
                    raw.extend_from_slice(&nonce);
                }
                if let Ok(ct) = decode_base64(&seq_env.envelope.ciphertext_b64) {
                    raw.extend_from_slice(&ct);
                }
            }
        }
        for slot in store.contact_slots.values() {
            if let Ok(nonce) = decode_base64(&slot.card.nonce_b64) {
                raw.extend_from_slice(&nonce);
            }
            if let Ok(ct) = decode_base64(&slot.card.ciphertext_b64) {
                raw.extend_from_slice(&ct);
            }
        }
        for mailbox in store.note_mailboxes.values() {
            for stored in &mailbox.notes {
                if let Ok(nonce) = decode_base64(&stored.note.envelope.nonce_b64) {
                    raw.extend_from_slice(&nonce);
                }
                if let Ok(ct) = decode_base64(&stored.note.envelope.ciphertext_b64) {
                    raw.extend_from_slice(&ct);
                }
            }
        }
        raw
    }

    /// Gracefully stop accepting new connections, drain/abort active connection tasks, and join
    /// the accept loop so zero background tasks remain leaked.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

#[cfg(feature = "server")]
impl Drop for RendezvousServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

/// Stream wrapper enforcing a bounded write-progress timeout on every `AsyncWrite` operation
/// (`poll_write`, `poll_write_vectored`, `poll_flush`, `poll_shutdown`) while passing reads
/// straight through, preventing slow-reader peers from pinning connection permits indefinitely.
#[cfg(feature = "server")]
struct WriteTimeoutStream<S> {
    inner: S,
    timeout: Duration,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

#[cfg(feature = "server")]
impl<S> WriteTimeoutStream<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            write_sleep: None,
        }
    }

    fn poll_write_with_timeout<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll_res: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match poll_res {
            Poll::Ready(res) => {
                self.write_sleep = None;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let sleep = self
                    .write_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    self.write_sleep = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "response write timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

#[cfg(feature = "server")]
impl<S: AsyncRead + Unpin> AsyncRead for WriteTimeoutStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

#[cfg(feature = "server")]
impl<S: AsyncWrite + Unpin> AsyncWrite for WriteTimeoutStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll_res = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.poll_write_with_timeout(cx, poll_res)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll_res = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.poll_write_with_timeout(cx, poll_res)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll_res = Pin::new(&mut this.inner).poll_flush(cx);
        this.poll_write_with_timeout(cx, poll_res)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll_res = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.poll_write_with_timeout(cx, poll_res)
    }
}

#[cfg(feature = "server")]
async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|shutting_down| *shutting_down).await;
}

#[cfg(feature = "server")]
struct HttpApiError {
    status: StatusCode,
    message: String,
}

#[cfg(feature = "server")]
impl HttpApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    fn payload_too_large(max_bytes: usize) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: format!("request body exceeds maximum allowed size ({max_bytes} bytes)"),
        }
    }

    fn request_timeout() -> Self {
        Self {
            status: StatusCode::REQUEST_TIMEOUT,
            message: "request body read timed out".to_owned(),
        }
    }

    fn too_many_requests(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
        }
    }

    fn service_unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: message.into(),
        }
    }
}

#[cfg(feature = "server")]
async fn handle_http_request(
    req: Request<Incoming>,
    shared: Arc<ServerSharedState>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    if path == "/v2/health" {
        if method != Method::GET {
            return error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return json_response(
            StatusCode::OK,
            &HealthV2Response {
                ok: true,
                version: 2,
            },
        );
    }

    if let Some(slot_id) = path.strip_prefix("/v2/contacts/") {
        return match method {
            Method::PUT => match handle_put_contact_card(slot_id, req, &shared).await {
                Ok(()) => json_response(StatusCode::OK, &HealthResponse { ok: true }),
                Err(err) => error_json_response(err.status, &err.message),
            },
            Method::GET => match handle_get_contact_card(slot_id, &shared) {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => error_json_response(err.status, &err.message),
            },
            _ => error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }

    if let Some(mailbox_id) = path.strip_prefix("/v2/notes/") {
        return match method {
            Method::POST => match handle_post_offline_note(mailbox_id, req, &shared).await {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => error_json_response(err.status, &err.message),
            },
            Method::GET => match handle_get_offline_notes(mailbox_id, query.as_deref(), &shared) {
                Ok(encoded) => raw_json_response(StatusCode::OK, encoded),
                Err(err) => error_json_response(err.status, &err.message),
            },
            _ => error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }

    if path == "/v1/health" {
        if method != Method::GET {
            return error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return json_response(StatusCode::OK, &HealthResponse { ok: true });
    }

    if path == "/v1/peers/announce" {
        if method != Method::POST {
            return error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return match handle_post_peer_announce(req, &shared).await {
            Ok(()) => json_response(StatusCode::OK, &HealthResponse { ok: true }),
            Err(err) => error_json_response(err.status, &err.message),
        };
    }

    if let Some(swarm_id_hash) = path.strip_prefix("/v1/peers/") {
        if method != Method::GET {
            return error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return match handle_get_peers(swarm_id_hash, &shared) {
            Ok(resp) => json_response(StatusCode::OK, &resp),
            Err(err) => error_json_response(err.status, &err.message),
        };
    }

    if path == "/v1/envelopes" {
        if method != Method::POST {
            return error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return match handle_post_envelope(req, &shared).await {
            Ok(resp) => json_response(StatusCode::OK, &resp),
            Err(err) => error_json_response(err.status, &err.message),
        };
    }

    if let Some(swarm_id_hash) = path.strip_prefix("/v1/envelopes/") {
        if method != Method::GET {
            return error_json_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return match handle_get_envelopes(swarm_id_hash, query.as_deref(), &shared) {
            Ok(encoded) => raw_json_response(StatusCode::OK, encoded),
            Err(err) => error_json_response(err.status, &err.message),
        };
    }

    error_json_response(StatusCode::NOT_FOUND, "not found")
}

#[cfg(feature = "server")]
async fn read_bounded_request_body(
    req: Request<Incoming>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, HttpApiError> {
    for raw_len in req.headers().get_all(CONTENT_LENGTH) {
        let len_str = raw_len
            .to_str()
            .map_err(|_| HttpApiError::bad_request("invalid Content-Length header"))?;
        let parsed = len_str
            .trim()
            .parse::<u64>()
            .map_err(|_| HttpApiError::bad_request("invalid Content-Length header"))?;
        if parsed > max_bytes as u64 {
            return Err(HttpApiError::payload_too_large(max_bytes));
        }
    }

    let mut body = req.into_body();
    if body.size_hint().lower() > max_bytes as u64 {
        return Err(HttpApiError::payload_too_large(max_bytes));
    }

    let initial_cap = body
        .size_hint()
        .exact()
        .map(|n| (n as usize).min(max_bytes).min(16 * 1024))
        .unwrap_or(1024);
    let mut buf = Vec::with_capacity(initial_cap);

    let read_fut = async {
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.map_err(|err| {
                HttpApiError::bad_request(format!("failed to read request body: {err}"))
            })?;
            if let Some(data) = frame.data_ref() {
                let next_len = buf.len().saturating_add(data.len());
                if next_len > max_bytes {
                    return Err(HttpApiError::payload_too_large(max_bytes));
                }
                buf.extend_from_slice(data);
            }
        }
        Ok(buf)
    };

    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| HttpApiError::request_timeout())?
}

#[cfg(feature = "server")]
async fn handle_post_peer_announce(
    req: Request<Incoming>,
    shared: &ServerSharedState,
) -> Result<(), HttpApiError> {
    let raw = read_bounded_request_body(
        req,
        shared.config.max_body_bytes,
        shared.config.request_timeout,
    )
    .await?;
    let announcement: PeerAnnouncement = serde_json::from_slice(&raw).map_err(|err| {
        HttpApiError::bad_request(format!("invalid PeerAnnouncement JSON: {err}"))
    })?;

    let now_ms = shared.now_ms();
    match announcement.verify(now_ms) {
        Ok(()) => {}
        Err(BusError::InvalidState(msg)) => return Err(HttpApiError::unauthorized(msg)),
        Err(err) => return Err(HttpApiError::bad_request(err.to_string())),
    }

    // Acquire write lock strictly for the synchronous in-memory update (never across `.await`).
    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !store.swarms.contains_key(&announcement.swarm_id_hash)
        && store.swarms.len() >= shared.config.max_swarms
    {
        store.prune_all_expired_peers(now_ms);
        if store.swarms.len() >= shared.config.max_swarms {
            return Err(HttpApiError::too_many_requests(
                "rendezvous server reached maximum swarm capacity",
            ));
        }
    }

    let bucket = store
        .swarms
        .entry(announcement.swarm_id_hash.clone())
        .or_default();
    bucket
        .peers
        .retain(|_, existing| now_ms < existing.expires_at_ms);

    if let Some(existing) = bucket.peers.get(&announcement.peer_id) {
        if announcement.issued_at_ms < existing.issued_at_ms {
            return Err(HttpApiError::conflict(
                "stale peer announcement: issued_at_ms is older than current record",
            ));
        }
    } else if bucket.peers.len() >= shared.config.max_peers_per_swarm {
        return Err(HttpApiError::too_many_requests(
            "swarm reached maximum peer directory capacity",
        ));
    }

    bucket
        .peers
        .insert(announcement.peer_id.clone(), announcement);
    Ok(())
}

#[cfg(feature = "server")]
fn handle_get_peers(
    swarm_id_hash: &str,
    shared: &ServerSharedState,
) -> Result<PeerDirectoryResponse, HttpApiError> {
    validate_swarm_id_hash(swarm_id_hash)
        .map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    let now_ms = shared.now_ms();
    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    store.prune_expired_peers_for_swarm(swarm_id_hash, now_ms);
    let peers = store
        .swarms
        .get(swarm_id_hash)
        .map(|bucket| bucket.peers.values().cloned().collect())
        .unwrap_or_default();
    Ok(PeerDirectoryResponse { peers })
}

#[cfg(feature = "server")]
fn validate_server_envelope(
    envelope: &RendezvousEnvelope,
    max_ciphertext_bytes: usize,
) -> Result<(), HttpApiError> {
    validate_swarm_id_hash(&envelope.swarm_id_hash)
        .map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    PeerId::parse(envelope.sender_peer.as_str())
        .map_err(|err| HttpApiError::bad_request(format!("invalid sender_peer: {err}")))?;

    let nonce = decode_base64(&envelope.nonce_b64)
        .map_err(|err| HttpApiError::bad_request(format!("invalid nonce_b64: {err}")))?;
    if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
        return Err(HttpApiError::bad_request(format!(
            "invalid nonce length: expected {CHACHA20_POLY1305_NONCE_LEN} bytes, got {}",
            nonce.len()
        )));
    }

    let max_b64_len = max_ciphertext_bytes.div_ceil(3).saturating_mul(4);
    if envelope.ciphertext_b64.is_empty() || envelope.ciphertext_b64.len() > max_b64_len {
        return Err(HttpApiError::bad_request(format!(
            "invalid ciphertext_b64 length: must decode to 1..={max_ciphertext_bytes} bytes"
        )));
    }
    let ciphertext = decode_base64(&envelope.ciphertext_b64)
        .map_err(|err| HttpApiError::bad_request(format!("invalid ciphertext_b64: {err}")))?;
    if ciphertext.is_empty() || ciphertext.len() > max_ciphertext_bytes {
        return Err(HttpApiError::bad_request(format!(
            "invalid ciphertext length: expected 1..={max_ciphertext_bytes} bytes, got {}",
            ciphertext.len()
        )));
    }
    Ok(())
}

#[cfg(feature = "server")]
async fn handle_post_envelope(
    req: Request<Incoming>,
    shared: &ServerSharedState,
) -> Result<PostEnvelopeResponse, HttpApiError> {
    let raw = read_bounded_request_body(
        req,
        shared.config.max_body_bytes,
        shared.config.request_timeout,
    )
    .await?;
    let envelope: RendezvousEnvelope = serde_json::from_slice(&raw).map_err(|err| {
        HttpApiError::bad_request(format!("invalid RendezvousEnvelope JSON: {err}"))
    })?;
    validate_server_envelope(&envelope, shared.config.max_envelope_ciphertext_bytes)?;

    let now_ms = shared.now_ms();
    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !store.swarms.contains_key(&envelope.swarm_id_hash)
        && store.swarms.len() >= shared.config.max_swarms
    {
        store.prune_all_expired_peers(now_ms);
        if store.swarms.len() >= shared.config.max_swarms {
            return Err(HttpApiError::too_many_requests(
                "rendezvous server reached maximum swarm capacity",
            ));
        }
    }

    let bucket = store
        .swarms
        .entry(envelope.swarm_id_hash.clone())
        .or_default();
    let next_seq = bucket.next_seq.checked_add(1).ok_or_else(|| {
        HttpApiError::service_unavailable("swarm envelope sequence counter exhausted")
    })?;
    bucket.next_seq = next_seq;
    if bucket.envelopes.len() >= shared.config.max_envelopes_per_swarm {
        bucket.envelopes.pop_front();
    }
    bucket.envelopes.push_back(SequencedRendezvousEnvelope {
        seq: next_seq,
        envelope,
    });

    Ok(PostEnvelopeResponse { seq: next_seq })
}

#[cfg(feature = "server")]
fn parse_after_seq_query(query: Option<&str>) -> Result<u64, HttpApiError> {
    let Some(q) = query else {
        return Ok(0);
    };
    if q.is_empty() {
        return Ok(0);
    }
    let mut seen: Option<u64> = None;
    for pair in q.split('&') {
        if pair.is_empty() {
            return Err(HttpApiError::bad_request("malformed query string"));
        }
        let Some((key, value)) = pair.split_once('=') else {
            return Err(HttpApiError::bad_request("malformed query parameter"));
        };
        if key != "after_seq" {
            return Err(HttpApiError::bad_request(format!(
                "unsupported query parameter '{key}'"
            )));
        }
        if seen.is_some() {
            return Err(HttpApiError::bad_request(
                "duplicate after_seq query parameter",
            ));
        }
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpApiError::bad_request(
                "invalid after_seq: expected unsigned base-10 integer",
            ));
        }
        let parsed = value.parse::<u64>().map_err(|_| {
            HttpApiError::bad_request("invalid after_seq: integer out of u64 range")
        })?;
        seen = Some(parsed);
    }
    Ok(seen.unwrap_or(0))
}

#[cfg(feature = "server")]
fn handle_get_envelopes(
    swarm_id_hash: &str,
    query: Option<&str>,
    shared: &ServerSharedState,
) -> Result<Vec<u8>, HttpApiError> {
    validate_swarm_id_hash(swarm_id_hash)
        .map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    let after_seq = parse_after_seq_query(query)?;
    let max_bytes = shared.config.max_poll_response_bytes;

    let store = shared
        .store
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    const PREFIX: &[u8] = br#"{"envelopes":["#;
    const SUFFIX: &[u8] = b"]}";

    let mut out = Vec::with_capacity(PREFIX.len() + SUFFIX.len());
    out.extend_from_slice(PREFIX);

    if let Some(bucket) = store.swarms.get(swarm_id_hash) {
        let mut scratch = Vec::new();
        for (included, item) in bucket
            .envelopes
            .iter()
            .filter(|item| item.seq > after_seq)
            .enumerate()
        {
            scratch.clear();
            serde_json::to_writer(&mut scratch, item).map_err(|err| HttpApiError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!("failed to serialize envelope response: {err}"),
            })?;
            // Always include at least one matching envelope to guarantee forward progress,
            // then stop before exceeding `max_poll_response_bytes` for subsequent envelopes.
            if included > 0 {
                let projected_len = out
                    .len()
                    .saturating_add(1)
                    .saturating_add(scratch.len())
                    .saturating_add(SUFFIX.len());
                if projected_len > max_bytes {
                    break;
                }
                out.push(b',');
            }
            out.extend_from_slice(&scratch);
        }
    }

    out.extend_from_slice(SUFFIX);
    Ok(out)
}

#[cfg(feature = "server")]
async fn handle_put_contact_card(
    slot_id: &str,
    req: Request<Incoming>,
    shared: &ServerSharedState,
) -> Result<(), HttpApiError> {
    validate_contact_slot_id(slot_id).map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    let max_body = shared.config.max_body_bytes.min(MAX_CONTACT_BODY_BYTES);
    let raw = read_bounded_request_body(req, max_body, shared.config.request_timeout).await?;
    let card: SealedContactCard = serde_json::from_slice(&raw).map_err(|err| {
        HttpApiError::bad_request(format!("invalid SealedContactCard JSON: {err}"))
    })?;
    if !constant_time_eq(card.slot_id.as_bytes(), slot_id.as_bytes()) {
        return Err(HttpApiError::bad_request(
            "SealedContactCard slot_id does not match URL path slot_id",
        ));
    }
    card.validate_structure()
        .map_err(HttpApiError::bad_request)?;
    verify_sealed_contact_write_signature(&card, &Ed25519Verifier)
        .map_err(|err| HttpApiError::unauthorized(err.to_string()))?;

    let server_now_ms = shared.now_ms();
    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    store.prune_expired_contact_slot(slot_id, server_now_ms);

    if let Some(existing) = store.contact_slots.get(slot_id) {
        if !constant_time_eq(
            existing.card.writer_pubkey_hex.as_bytes(),
            card.writer_pubkey_hex.as_bytes(),
        ) {
            return Err(HttpApiError::forbidden(
                "contact slot is owned by a different writer_pubkey_hex",
            ));
        }
        if card.updated_at_ms <= existing.card.updated_at_ms {
            return Err(HttpApiError::conflict(
                "stale contact card: updated_at_ms must strictly advance",
            ));
        }
    } else if store.contact_slots.len() >= shared.config.max_contact_slots {
        store.prune_all_expired_contact_slots(server_now_ms);
        if store.contact_slots.len() >= shared.config.max_contact_slots {
            return Err(HttpApiError::too_many_requests(
                "rendezvous server reached maximum contact slot capacity",
            ));
        }
    }

    let expires_at_ms = server_now_ms.saturating_add(card.ttl_ms);
    store.contact_slots.insert(
        slot_id.to_owned(),
        StoredContactSlot {
            card,
            expires_at_ms,
        },
    );
    Ok(())
}

#[cfg(feature = "server")]
fn handle_get_contact_card(
    slot_id: &str,
    shared: &ServerSharedState,
) -> Result<ContactCardGetResponse, HttpApiError> {
    validate_contact_slot_id(slot_id).map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    let server_now_ms = shared.now_ms();
    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    store.prune_expired_contact_slot(slot_id, server_now_ms);
    let Some(existing) = store.contact_slots.get(slot_id) else {
        return Err(HttpApiError::not_found("contact card not found"));
    };
    Ok(ContactCardGetResponse {
        card: existing.card.clone(),
    })
}

#[cfg(feature = "server")]
async fn handle_post_offline_note(
    mailbox_id: &str,
    req: Request<Incoming>,
    shared: &ServerSharedState,
) -> Result<PostOfflineNoteResponse, HttpApiError> {
    validate_note_mailbox_id(mailbox_id)
        .map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    let max_body = shared
        .config
        .max_body_bytes
        .min(MAX_OFFLINE_NOTE_BODY_BYTES);
    let raw = read_bounded_request_body(req, max_body, shared.config.request_timeout).await?;
    let envelope: SealedOfflineNote = serde_json::from_slice(&raw).map_err(|err| {
        HttpApiError::bad_request(format!("invalid SealedOfflineNote JSON: {err}"))
    })?;
    if !constant_time_eq(envelope.mailbox_id.as_bytes(), mailbox_id.as_bytes()) {
        return Err(HttpApiError::bad_request(
            "SealedOfflineNote mailbox_id does not match URL path mailbox_id",
        ));
    }
    envelope
        .validate_structure()
        .map_err(HttpApiError::bad_request)?;

    let server_now_ms = shared.now_ms();
    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !store.note_mailboxes.contains_key(mailbox_id)
        && store.note_mailboxes.len() >= shared.config.max_note_mailboxes
    {
        store.prune_all_expired_note_mailboxes(server_now_ms);
        if store.note_mailboxes.len() >= shared.config.max_note_mailboxes {
            return Err(HttpApiError::too_many_requests(
                "rendezvous server reached maximum offline note mailbox capacity",
            ));
        }
    }

    let mailbox = store
        .note_mailboxes
        .entry(mailbox_id.to_owned())
        .or_default();
    mailbox
        .notes
        .retain(|entry| server_now_ms < entry.expires_at_ms);

    let next_seq = mailbox.next_seq.checked_add(1).ok_or_else(|| {
        HttpApiError::service_unavailable("mailbox offline note sequence counter exhausted")
    })?;
    mailbox.next_seq = next_seq;
    while mailbox.notes.len() >= shared.config.max_notes_per_mailbox {
        mailbox.notes.pop_front();
    }
    let expires_at_ms = server_now_ms.saturating_add(envelope.ttl_ms);
    mailbox.notes.push_back(StoredOfflineNote {
        note: SequencedOfflineNote {
            seq: next_seq,
            envelope,
        },
        expires_at_ms,
    });
    Ok(PostOfflineNoteResponse { seq: next_seq })
}

#[cfg(feature = "server")]
fn handle_get_offline_notes(
    mailbox_id: &str,
    query: Option<&str>,
    shared: &ServerSharedState,
) -> Result<Vec<u8>, HttpApiError> {
    validate_note_mailbox_id(mailbox_id)
        .map_err(|err| HttpApiError::bad_request(err.to_string()))?;
    let after_seq = parse_after_seq_query(query)?;
    let max_bytes = shared.config.max_notes_poll_response_bytes;
    let server_now_ms = shared.now_ms();

    let mut store = shared
        .store
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    store.prune_expired_notes_for_mailbox(mailbox_id, server_now_ms);

    const PREFIX: &[u8] = br#"{"notes":["#;
    const SUFFIX: &[u8] = b"]}";

    let mut out = Vec::with_capacity(PREFIX.len() + SUFFIX.len());
    out.extend_from_slice(PREFIX);

    if let Some(mailbox) = store.note_mailboxes.get(mailbox_id) {
        let mut scratch = Vec::new();
        for (included, stored) in mailbox
            .notes
            .iter()
            .filter(|entry| entry.note.seq > after_seq && server_now_ms < entry.expires_at_ms)
            .enumerate()
        {
            scratch.clear();
            serde_json::to_writer(&mut scratch, &stored.note).map_err(|err| HttpApiError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!("failed to serialize offline notes response: {err}"),
            })?;
            // Always include at least one matching note for forward progress, then stop before
            // exceeding `max_notes_poll_response_bytes`.
            if included > 0 {
                let projected_len = out
                    .len()
                    .saturating_add(1)
                    .saturating_add(scratch.len())
                    .saturating_add(SUFFIX.len());
                if projected_len > max_bytes {
                    break;
                }
                out.push(b',');
            }
            out.extend_from_slice(&scratch);
        }
    }

    out.extend_from_slice(SUFFIX);
    Ok(out)
}

#[cfg(feature = "server")]
fn raw_json_response(status: StatusCode, encoded: Vec<u8>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(encoded)));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(feature = "server")]
fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let encoded = serde_json::to_vec(body)
        .unwrap_or_else(|_| br#"{"error":"internal serialization error"}"#.to_vec());
    raw_json_response(status, encoded)
}

#[cfg(feature = "server")]
fn error_json_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    let mut resp = json_response(
        status,
        &ErrorResponse {
            error: message.to_owned(),
        },
    );
    if matches!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE | StatusCode::REQUEST_TIMEOUT
    ) {
        resp.headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

/// Configuration for [`RendezvousClient`].
#[derive(Debug, Clone)]
pub struct RendezvousClientConfig {
    pub base_url: String,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    /// Allow plaintext `http://` to non-loopback hosts. Defaults to `false` (loopback
    /// `http://127.0.0.1`, `http://[::1]`, and `http://localhost` are always permitted).
    pub allow_insecure_http: bool,
}

impl RendezvousClientConfig {
    /// Create a default client config pointing at `base_url`.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            connect_timeout: DEFAULT_CLIENT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_CLIENT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_CLIENT_MAX_RESPONSE_BYTES,
            allow_insecure_http: false,
        }
    }
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        None => false,
    }
}

fn validate_and_normalize_base_url(
    raw: &str,
    allow_insecure_http: bool,
) -> BusResult<(String, bool)> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BusError::InvalidEntry(
            "invalid rendezvous base_url: must be non-empty without whitespace or control characters"
                .to_owned(),
        ));
    }
    let parsed = Url::parse(raw).map_err(|err| {
        BusError::InvalidEntry(format!("invalid rendezvous base_url '{raw}': {err}"))
    })?;
    let is_loopback = is_loopback_url(&parsed);
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback || allow_insecure_http => {}
        "http" => {
            return Err(BusError::InvalidEntry(
                "refusing plaintext http:// rendezvous URL for non-loopback host; use https://"
                    .to_owned(),
            ));
        }
        other => {
            return Err(BusError::InvalidEntry(format!(
                "invalid rendezvous base_url scheme '{other}': expected https (or loopback http)"
            )));
        }
    }
    if parsed.host().is_none() {
        return Err(BusError::InvalidEntry(
            "invalid rendezvous base_url: missing host".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BusError::InvalidEntry(
            "invalid rendezvous base_url: embedded credentials are forbidden".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(BusError::InvalidEntry(
            "invalid rendezvous base_url: query strings and fragments are forbidden".to_owned(),
        ));
    }
    let normalized = parsed.as_str().trim_end_matches('/').to_owned();
    Ok((normalized, is_loopback))
}

/// Zero-knowledge HTTP client for [`RendezvousServer`] (`[D49]`, `[D52]`, `PR-08`, ADR 0016).
///
/// Treats the rendezvous server as strictly untrusted:
/// - Re-verifies every discovered [`PeerAnnouncement`] Ed25519 signature, swarm tag, and validity
///   window locally (`verify_strict`).
/// - Seals every outbound envelope with [`seal_rendezvous_envelope`] + [`ChaCha20Poly1305Cipher`]
///   before transmission.
/// - Opens every inbound envelope locally with [`open_rendezvous_envelope`] +
///   [`ChaCha20Poly1305Cipher`], verifying AAD, `swarm_id_hash`, and strictly ascending `seq`.
#[derive(Debug, Clone)]
pub struct RendezvousClient {
    base_url: String,
    http: reqwest::Client,
    max_response_bytes: usize,
}

impl RendezvousClient {
    /// Create a [`RendezvousClient`] for `base_url` with fail-closed default timeouts,
    /// `rustls` TLS, redirects disabled, and bounded response reads.
    pub fn new(base_url: &str) -> BusResult<Self> {
        Self::with_config(RendezvousClientConfig::new(base_url))
    }

    /// Create a [`RendezvousClient`] from an explicit [`RendezvousClientConfig`].
    pub fn with_config(config: RendezvousClientConfig) -> BusResult<Self> {
        if config.connect_timeout.is_zero() {
            return Err(BusError::InvalidEntry(
                "invalid connect_timeout: must be non-zero".to_owned(),
            ));
        }
        if config.request_timeout.is_zero() {
            return Err(BusError::InvalidEntry(
                "invalid request_timeout: must be non-zero".to_owned(),
            ));
        }
        if config.max_response_bytes == 0 {
            return Err(BusError::InvalidEntry(
                "invalid max_response_bytes: must be at least 1".to_owned(),
            ));
        }
        let (base_url, is_loopback) =
            validate_and_normalize_base_url(&config.base_url, config.allow_insecure_http)?;

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);
        if is_loopback {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| {
            BusError::Io(format!("failed to build rendezvous HTTP client: {err}"))
        })?;

        Ok(Self {
            base_url,
            http,
            max_response_bytes: config.max_response_bytes,
        })
    }

    /// Normalized base URL configured on this client.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Query `GET /v1/health` on the rendezvous server.
    pub async fn health(&self) -> BusResult<bool> {
        let url = format!("{}/v1/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| BusError::Io(format!("rendezvous health request failed: {err}")))?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "health")?;
        let parsed: HealthResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid rendezvous health JSON: {err}"))
        })?;
        Ok(parsed.ok)
    }

    /// Publish a signed [`PeerAnnouncement`] to `POST /v1/peers/announce`.
    pub async fn announce_peer(&self, announcement: &PeerAnnouncement) -> BusResult<()> {
        announcement.validate_structure()?;
        let body = serde_json::to_vec(announcement).map_err(|err| {
            BusError::InvalidEntry(format!("failed to serialize PeerAnnouncement: {err}"))
        })?;
        if body.len() > MAX_RENDEZVOUS_BODY_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "serialized PeerAnnouncement ({} bytes) exceeds maximum {MAX_RENDEZVOUS_BODY_BYTES} bytes",
                body.len()
            )));
        }
        let url = format!("{}/v1/peers/announce", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| {
                BusError::Io(format!("rendezvous announce_peer request failed: {err}"))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "announce_peer")?;
        let parsed: HealthResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid announce_peer response JSON: {err}"))
        })?;
        if !parsed.ok {
            return Err(BusError::InvalidState(
                "rendezvous server returned ok=false for announce_peer".to_owned(),
            ));
        }
        Ok(())
    }

    /// Fetch peers from `GET /v1/peers/{swarm_id_hash}` and strictly re-verify every
    /// returned announcement's `swarm_id_hash`, validity window (`now_ms`), and Ed25519
    /// signature (`verify_strict`) locally. Fails closed if any peer record is invalid.
    pub async fn discover_peers(
        &self,
        swarm_id_hash: &str,
        now_ms: u64,
    ) -> BusResult<Vec<PeerAnnouncement>> {
        validate_swarm_id_hash(swarm_id_hash)?;
        let url = format!("{}/v1/peers/{swarm_id_hash}", self.base_url);
        let resp = self.http.get(&url).send().await.map_err(|err| {
            BusError::Io(format!("rendezvous discover_peers request failed: {err}"))
        })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "discover_peers")?;
        let parsed: PeerDirectoryResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid discover_peers response JSON: {err}"))
        })?;

        let mut seen_peers = BTreeSet::new();
        for ann in &parsed.peers {
            if !constant_time_eq(ann.swarm_id_hash.as_bytes(), swarm_id_hash.as_bytes()) {
                return Err(BusError::InvalidState(
                    "rendezvous server returned PeerAnnouncement for mismatched swarm_id_hash"
                        .to_owned(),
                ));
            }
            ann.verify(now_ms)?;
            if !seen_peers.insert(ann.peer_id.clone()) {
                return Err(BusError::InvalidState(format!(
                    "rendezvous server returned duplicate peer announcement for '{}'",
                    ann.peer_id
                )));
            }
        }
        Ok(parsed.peers)
    }

    /// Seal `plaintext` locally with ChaCha20-Poly1305 AEAD (`seal_rendezvous_envelope`) and
    /// upload the zero-knowledge [`RendezvousEnvelope`] to `POST /v1/envelopes`.
    ///
    /// Returns the monotonic per-swarm sequence number assigned by the server (`>= 1`).
    pub async fn post_encrypted(
        &self,
        swarm_id: &SwarmId,
        sender_peer: &PeerId,
        swarm_key: &SwarmKey,
        nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
        plaintext: &[u8],
        now_ms: u64,
    ) -> BusResult<u64> {
        let envelope = seal_rendezvous_envelope(
            swarm_id,
            sender_peer.clone(),
            nonce,
            now_ms,
            plaintext,
            swarm_key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )?;
        let body = serde_json::to_vec(&envelope).map_err(|err| {
            BusError::InvalidEntry(format!("failed to serialize RendezvousEnvelope: {err}"))
        })?;
        if body.len() > MAX_RENDEZVOUS_BODY_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "serialized RendezvousEnvelope ({} bytes) exceeds maximum {MAX_RENDEZVOUS_BODY_BYTES} bytes",
                body.len()
            )));
        }

        let url = format!("{}/v1/envelopes", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| {
                BusError::Io(format!("rendezvous post_encrypted request failed: {err}"))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "post_encrypted")?;
        let parsed: PostEnvelopeResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid post_encrypted response JSON: {err}"))
        })?;
        if parsed.seq == 0 {
            return Err(BusError::InvalidState(
                "rendezvous server returned invalid sequence number 0".to_owned(),
            ));
        }
        Ok(parsed.seq)
    }

    /// Poll `GET /v1/envelopes/{swarm_id_hash}?after_seq={after_seq}` and return the raw
    /// sequenced envelopes after strictly verifying `seq > after_seq` and strictly ascending `seq`.
    ///
    /// Callers that need per-envelope fail-closed isolation (so one poisoned or wrong-key
    /// envelope cannot block subsequent valid envelopes) can decrypt each item individually
    /// via [`open_rendezvous_envelope`].
    pub async fn poll_envelopes(
        &self,
        swarm_id: &SwarmId,
        after_seq: u64,
    ) -> BusResult<Vec<SequencedRendezvousEnvelope>> {
        validate_swarm_id(swarm_id)?;
        let swarm_id_hash = hash_swarm_id(swarm_id);
        let url = format!(
            "{}/v1/envelopes/{swarm_id_hash}?after_seq={after_seq}",
            self.base_url
        );
        let resp = self.http.get(&url).send().await.map_err(|err| {
            BusError::Io(format!("rendezvous poll_envelopes request failed: {err}"))
        })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "poll_envelopes")?;
        let parsed: EnvelopePollResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid poll_envelopes response JSON: {err}"))
        })?;

        let mut prev_seq = after_seq;
        for item in &parsed.envelopes {
            if item.seq <= prev_seq {
                return Err(BusError::InvalidState(format!(
                    "rendezvous server returned non-ascending envelope seq {} (previous={prev_seq})",
                    item.seq
                )));
            }
            prev_seq = item.seq;
        }
        Ok(parsed.envelopes)
    }

    /// Poll `GET /v1/envelopes/{swarm_id_hash}?after_seq={after_seq}` and decrypt every envelope
    /// locally via [`open_rendezvous_envelope`] + [`ChaCha20Poly1305Cipher`], strictly verifying
    /// `seq > after_seq`, strictly ascending `seq`, `swarm_id_hash`, and AEAD AAD authentication.
    pub async fn poll_decrypted(
        &self,
        swarm_id: &SwarmId,
        swarm_key: &SwarmKey,
        after_seq: u64,
    ) -> BusResult<Vec<(u64, PeerId, Vec<u8>)>> {
        let envelopes = self.poll_envelopes(swarm_id, after_seq).await?;
        let mut out = Vec::with_capacity(envelopes.len());
        for item in envelopes {
            let plaintext = open_rendezvous_envelope(
                &item.envelope,
                swarm_id,
                swarm_key.as_bytes(),
                &ChaCha20Poly1305Cipher,
            )?;
            out.push((item.seq, item.envelope.sender_peer, plaintext));
        }
        Ok(out)
    }

    async fn post_raw_envelope(&self, envelope: &RendezvousEnvelope) -> BusResult<u64> {
        envelope.validate().map_err(BusError::InvalidEntry)?;
        validate_swarm_id_hash(&envelope.swarm_id_hash)?;
        let body = serde_json::to_vec(envelope).map_err(|err| {
            BusError::InvalidEntry(format!("failed to serialize RendezvousEnvelope: {err}"))
        })?;
        if body.len() > MAX_RENDEZVOUS_BODY_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "serialized RendezvousEnvelope ({} bytes) exceeds maximum {MAX_RENDEZVOUS_BODY_BYTES} bytes",
                body.len()
            )));
        }
        let url = format!("{}/v1/envelopes", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| {
                BusError::Io(format!("rendezvous post envelope request failed: {err}"))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "post_envelope")?;
        let parsed: PostEnvelopeResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid post_envelope response JSON: {err}"))
        })?;
        if parsed.seq == 0 {
            return Err(BusError::InvalidState(
                "rendezvous server returned invalid sequence number 0".to_owned(),
            ));
        }
        Ok(parsed.seq)
    }

    /// Return the base URL for `/v2/...` requests, stripping any redundant trailing `/v2`
    /// segment so URLs configured as `https://host/v2` never produce `/v2/v2/...`.
    fn v2_base_url(&self) -> &str {
        self.base_url.strip_suffix("/v2").unwrap_or(&self.base_url)
    }

    /// Query `GET /v2/health` on the rendezvous server and return the advertised protocol version.
    pub async fn health_v2(&self) -> BusResult<u32> {
        let url = format!("{}/v2/health", self.v2_base_url());
        let resp =
            self.http.get(&url).send().await.map_err(|err| {
                BusError::Io(format!("rendezvous v2 health request failed: {err}"))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "health_v2")?;
        let parsed: HealthV2Response = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid rendezvous v2 health JSON: {err}"))
        })?;
        if !parsed.ok {
            return Err(BusError::InvalidState(
                "rendezvous server returned ok=false for health_v2".to_owned(),
            ));
        }
        Ok(parsed.version)
    }

    /// Publish a signed, AEAD-sealed [`SealedContactCard`] to `PUT /v2/contacts/{slot_id}`.
    pub async fn publish_contact_card(&self, sealed: &SealedContactCard) -> BusResult<()> {
        sealed
            .validate_structure()
            .map_err(BusError::InvalidEntry)?;
        let body = serde_json::to_vec(sealed).map_err(|err| {
            BusError::InvalidEntry(format!("failed to serialize SealedContactCard: {err}"))
        })?;
        if body.len() > MAX_CONTACT_BODY_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "serialized SealedContactCard ({} bytes) exceeds maximum {MAX_CONTACT_BODY_BYTES} bytes",
                body.len()
            )));
        }
        let url = format!("{}/v2/contacts/{}", self.v2_base_url(), sealed.slot_id);
        let resp = self
            .http
            .put(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| {
                BusError::Io(format!(
                    "rendezvous publish_contact_card request failed: {err}"
                ))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "publish_contact_card")?;
        let parsed: HealthResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid publish_contact_card response JSON: {err}"))
        })?;
        if !parsed.ok {
            return Err(BusError::InvalidState(
                "rendezvous server returned ok=false for publish_contact_card".to_owned(),
            ));
        }
        Ok(())
    }

    /// Fetch an opaque [`SealedContactCard`] from `GET /v2/contacts/{slot_id}`.
    ///
    /// Returns `Ok(None)` on `404 Not Found`. Fails closed if the returned envelope is
    /// structurally invalid or targets a different `slot_id`.
    pub async fn fetch_contact_card(&self, slot_id: &str) -> BusResult<Option<SealedContactCard>> {
        validate_contact_slot_id(slot_id)?;
        let url = format!("{}/v2/contacts/{slot_id}", self.v2_base_url());
        let resp = self.http.get(&url).send().await.map_err(|err| {
            BusError::Io(format!(
                "rendezvous fetch_contact_card request failed: {err}"
            ))
        })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &bytes, "fetch_contact_card")?;
        let parsed: ContactCardGetResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid fetch_contact_card response JSON: {err}"))
        })?;
        parsed
            .card
            .validate_structure()
            .map_err(BusError::InvalidState)?;
        if !constant_time_eq(parsed.card.slot_id.as_bytes(), slot_id.as_bytes()) {
            return Err(BusError::InvalidState(
                "rendezvous server returned SealedContactCard for mismatched slot_id".to_owned(),
            ));
        }
        Ok(Some(parsed.card))
    }

    /// Post an AEAD-sealed [`SealedOfflineNote`] to `POST /v2/notes/{mailbox_id}`.
    ///
    /// Returns the monotonic per-mailbox sequence number assigned by the server (`>= 1`).
    pub async fn leave_offline_note(&self, sealed: &SealedOfflineNote) -> BusResult<u64> {
        sealed
            .validate_structure()
            .map_err(BusError::InvalidEntry)?;
        let body = serde_json::to_vec(sealed).map_err(|err| {
            BusError::InvalidEntry(format!("failed to serialize SealedOfflineNote: {err}"))
        })?;
        if body.len() > MAX_OFFLINE_NOTE_BODY_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "serialized SealedOfflineNote ({} bytes) exceeds maximum {MAX_OFFLINE_NOTE_BODY_BYTES} bytes",
                body.len()
            )));
        }
        let url = format!("{}/v2/notes/{}", self.v2_base_url(), sealed.mailbox_id);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|err| {
                BusError::Io(format!(
                    "rendezvous leave_offline_note request failed: {err}"
                ))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "leave_offline_note")?;
        let parsed: PostOfflineNoteResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid leave_offline_note response JSON: {err}"))
        })?;
        if parsed.seq == 0 {
            return Err(BusError::InvalidState(
                "rendezvous server returned invalid offline note sequence number 0".to_owned(),
            ));
        }
        Ok(parsed.seq)
    }

    async fn poll_bucket_envelopes(
        &self,
        bucket_hash: &str,
        after_seq: u64,
    ) -> BusResult<Vec<SequencedRendezvousEnvelope>> {
        validate_swarm_id_hash(bucket_hash)?;
        let url = format!(
            "{}/v1/envelopes/{bucket_hash}?after_seq={after_seq}",
            self.base_url
        );
        let resp =
            self.http.get(&url).send().await.map_err(|err| {
                BusError::Io(format!("rendezvous poll_bucket request failed: {err}"))
            })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "poll_bucket")?;
        let parsed: EnvelopePollResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid poll_bucket response JSON: {err}"))
        })?;
        let mut prev_seq = after_seq;
        for item in &parsed.envelopes {
            if item.seq <= prev_seq {
                return Err(BusError::InvalidState(format!(
                    "rendezvous server returned non-ascending envelope seq {} (previous={prev_seq})",
                    item.seq
                )));
            }
            prev_seq = item.seq;
        }
        Ok(parsed.envelopes)
    }

    /// Seal and publish a signed ContactCard beacon into the opaque mesh contact bucket
    /// (`[D52]`, ADR 0024).
    pub async fn publish_contact_card_v1(
        &self,
        ca_pubkey_hex: &str,
        key: &SwarmKey,
        record: &SignedPeerEndpointRecord,
        nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
    ) -> BusResult<u64> {
        let env = seal_contact_card_v1(key, ca_pubkey_hex, record, nonce)?;
        self.post_raw_envelope(&env).await
    }

    /// Fetch, AEAD-open, and Ed25519-verify ContactCard beacons from the opaque mesh contact
    /// bucket (`[D52]`, ADR 0024).
    pub async fn fetch_contact_cards_v1(
        &self,
        ca_pubkey_hex: &str,
        key: &SwarmKey,
        after_seq: u64,
    ) -> BusResult<Vec<(u64, SignedPeerEndpointRecord)>> {
        if ca_pubkey_hex.is_empty() {
            return Err(BusError::InvalidEntry(
                "ca_pubkey_hex must not be empty".to_owned(),
            ));
        }
        let bucket_hash = mesh_contact_bucket_hash(ca_pubkey_hex);
        let envelopes = self.poll_bucket_envelopes(&bucket_hash, after_seq).await?;
        let mut out = Vec::with_capacity(envelopes.len());
        for item in envelopes {
            let record = open_contact_card_v1(key, ca_pubkey_hex, &item.envelope)?;
            out.push((item.seq, record));
        }
        Ok(out)
    }

    /// Seal and drop a signed [`SignedOfflineNote`] into `target_peer`'s opaque offline inbox
    /// bucket (`[D52]`, ADR 0024).
    pub async fn drop_offline_note_v1(
        &self,
        ca_pubkey_hex: &str,
        target_peer: &PeerId,
        key: &SwarmKey,
        signed_note: &SignedOfflineNote,
        nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
    ) -> BusResult<u64> {
        let env = seal_offline_note_v1(key, ca_pubkey_hex, target_peer, signed_note, nonce)?;
        self.post_raw_envelope(&env).await
    }

    /// Drain, AEAD-open, and Ed25519-verify [`SignedOfflineNote`]s from `target_peer`'s opaque
    /// offline inbox bucket (`[D52]`, ADR 0024).
    pub async fn drain_offline_notes_v1(
        &self,
        ca_pubkey_hex: &str,
        target_peer: &PeerId,
        key: &SwarmKey,
        after_seq: u64,
    ) -> BusResult<Vec<(u64, SignedOfflineNote)>> {
        if ca_pubkey_hex.is_empty() {
            return Err(BusError::InvalidEntry(
                "ca_pubkey_hex must not be empty".to_owned(),
            ));
        }
        PeerId::parse(target_peer.as_str()).map_err(BusError::InvalidEntry)?;
        let bucket_hash = mesh_offline_inbox_bucket_hash(ca_pubkey_hex, target_peer);
        let envelopes = self.poll_bucket_envelopes(&bucket_hash, after_seq).await?;
        let mut out = Vec::with_capacity(envelopes.len());
        for item in envelopes {
            let note = open_offline_note_v1(key, ca_pubkey_hex, target_peer, &item.envelope)?;
            out.push((item.seq, note));
        }
        Ok(out)
    }

    /// Poll `GET /v2/notes/{mailbox_id}?after_seq={after_seq}` and return sequenced opaque
    /// [`SequencedOfflineNote`]s after strictly verifying `seq > after_seq`, strictly ascending
    /// `seq`, matching `mailbox_id`, and structural envelope validity.
    pub async fn drain_offline_notes(
        &self,
        mailbox_id: &str,
        after_seq: u64,
    ) -> BusResult<Vec<SequencedOfflineNote>> {
        validate_note_mailbox_id(mailbox_id)?;
        let url = format!(
            "{}/v2/notes/{mailbox_id}?after_seq={after_seq}",
            self.v2_base_url()
        );
        let resp = self.http.get(&url).send().await.map_err(|err| {
            BusError::Io(format!(
                "rendezvous drain_offline_notes request failed: {err}"
            ))
        })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, self.max_response_bytes).await?;
        ensure_success_status(status, &bytes, "drain_offline_notes")?;
        let parsed: OfflineNotesPollResponse = serde_json::from_slice(&bytes).map_err(|err| {
            BusError::InvalidState(format!("invalid drain_offline_notes response JSON: {err}"))
        })?;

        let mut prev_seq = after_seq;
        for item in &parsed.notes {
            if item.seq <= prev_seq {
                return Err(BusError::InvalidState(format!(
                    "rendezvous server returned non-ascending offline note seq {} (previous={prev_seq})",
                    item.seq
                )));
            }
            if !constant_time_eq(item.envelope.mailbox_id.as_bytes(), mailbox_id.as_bytes()) {
                return Err(BusError::InvalidState(
                    "rendezvous server returned SealedOfflineNote for mismatched mailbox_id"
                        .to_owned(),
                ));
            }
            item.envelope
                .validate_structure()
                .map_err(BusError::InvalidState)?;
            prev_seq = item.seq;
        }
        Ok(parsed.notes)
    }
}

async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> BusResult<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(BusError::InvalidState(format!(
            "rendezvous response content-length {len} exceeds maximum {max_bytes} bytes"
        )));
    }
    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(16 * 1024))
        .unwrap_or(1024);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| BusError::Io(format!("failed to read rendezvous response body: {err}")))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(BusError::InvalidState(format!(
                "rendezvous response body exceeded maximum {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn ensure_success_status(status: StatusCode, body: &[u8], op: &str) -> BusResult<()> {
    if status.is_success() {
        return Ok(());
    }
    let detail = serde_json::from_slice::<ErrorResponse>(body)
        .map(|e| e.error)
        .unwrap_or_else(|_| String::from_utf8_lossy(body).into_owned());
    Err(BusError::InvalidState(format!(
        "rendezvous {op} rejected with HTTP {}: {detail}",
        status.as_u16()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_announcement_canonical_bytes_are_injective_and_bind_all_fields() {
        let kp = Ed25519KeyPair::generate();
        let hash = hash_swarm_id(&SwarmId::from("swarm-alpha"));
        let base = PeerAnnouncement::sign(
            hash.clone(),
            &kp,
            Some("https://relay.example.invalid".to_owned()),
            vec!["192.0.2.10:4433".to_owned()],
            1_000,
            61_000,
        )
        .expect("valid announcement");

        // Changing signature_hex does not change canonical_bytes.
        let mut diff_sig = base.clone();
        diff_sig.signature_hex = "00".repeat(64);
        assert_eq!(base.canonical_bytes(), diff_sig.canonical_bytes());

        // Changing any signed field changes canonical_bytes and invalidates signature.
        let mut diff_hash = base.clone();
        diff_hash.swarm_id_hash = hash_swarm_id(&SwarmId::from("swarm-beta"));
        assert_ne!(base.canonical_bytes(), diff_hash.canonical_bytes());
        assert!(diff_hash.verify(2_000).is_err());

        let mut diff_relay = base.clone();
        diff_relay.relay_url = None;
        assert_ne!(base.canonical_bytes(), diff_relay.canonical_bytes());
        assert!(diff_relay.verify(2_000).is_err());

        let mut diff_addrs = base.clone();
        diff_addrs.direct_addrs.push("192.0.2.11:4433".to_owned());
        assert_ne!(base.canonical_bytes(), diff_addrs.canonical_bytes());
        assert!(diff_addrs.verify(2_000).is_err());

        let mut diff_issued = base.clone();
        diff_issued.issued_at_ms = 1_001;
        assert_ne!(base.canonical_bytes(), diff_issued.canonical_bytes());
        assert!(diff_issued.verify(2_000).is_err());

        let mut diff_expires = base.clone();
        diff_expires.expires_at_ms = 61_001;
        assert_ne!(base.canonical_bytes(), diff_expires.canonical_bytes());
        assert!(diff_expires.verify(2_000).is_err());

        // Valid within [issued_at_ms, expires_at_ms).
        assert!(base.verify(1_000).is_ok());
        assert!(base.verify(60_999).is_ok());
        assert!(base.verify(999).is_err());
        assert!(base.verify(61_000).is_err());
    }

    #[test]
    fn peer_announcement_rejects_invalid_hash_ttl_and_direct_addr_bounds() {
        let kp = Ed25519KeyPair::generate();
        let hash = hash_swarm_id(&SwarmId::from("swarm-bounds"));

        // Invalid swarm_id_hash (uppercase, short, non-hex)
        assert!(PeerAnnouncement::sign("A".repeat(64), &kp, None, vec![], 100, 200).is_err());
        assert!(PeerAnnouncement::sign("a".repeat(63), &kp, None, vec![], 100, 200).is_err());
        assert!(PeerAnnouncement::sign("z".repeat(64), &kp, None, vec![], 100, 200).is_err());

        // Inverted or zero TTL
        assert!(PeerAnnouncement::sign(hash.clone(), &kp, None, vec![], 100, 100).is_err());
        assert!(PeerAnnouncement::sign(hash.clone(), &kp, None, vec![], 200, 100).is_err());

        // TTL > 24h
        assert!(
            PeerAnnouncement::sign(
                hash.clone(),
                &kp,
                None,
                vec![],
                100,
                100 + MAX_PEER_ANNOUNCEMENT_TTL_MS + 1
            )
            .is_err()
        );
        assert!(
            PeerAnnouncement::sign(
                hash.clone(),
                &kp,
                None,
                vec![],
                100,
                100 + MAX_PEER_ANNOUNCEMENT_TTL_MS
            )
            .is_ok()
        );

        // direct_addrs > 16
        let too_many: Vec<String> = (1..=17).map(|i| format!("192.0.2.{i}:4433")).collect();
        assert!(PeerAnnouncement::sign(hash.clone(), &kp, None, too_many, 100, 200).is_err());

        // Port 0 and malformed direct_addr rejected
        assert!(
            PeerAnnouncement::sign(
                hash.clone(),
                &kp,
                None,
                vec!["192.0.2.1:0".to_owned()],
                100,
                200
            )
            .is_err()
        );
        assert!(
            PeerAnnouncement::sign(
                hash.clone(),
                &kp,
                None,
                vec!["not-a-socket".to_owned()],
                100,
                200
            )
            .is_err()
        );

        // Relay URL with embedded credentials or invalid scheme rejected
        assert!(
            PeerAnnouncement::sign(
                hash.clone(),
                &kp,
                Some("https://user:pass@relay.example.invalid".to_owned()),
                vec![],
                100,
                200
            )
            .is_err()
        );
        assert!(
            PeerAnnouncement::sign(
                hash,
                &kp,
                Some("ftp://relay.example.invalid".to_owned()),
                vec![],
                100,
                200
            )
            .is_err()
        );
    }

    #[test]
    fn client_base_url_validation_enforces_tls_on_non_loopback_and_rejects_bad_urls() {
        assert!(RendezvousClient::new("http://127.0.0.1:8080").is_ok());
        assert!(RendezvousClient::new("http://[::1]:8080/").is_ok());
        assert!(RendezvousClient::new("http://localhost:8080").is_ok());
        assert!(RendezvousClient::new("https://rendezvous.example.invalid/api/").is_ok());

        // Plaintext HTTP on non-loopback fails closed by default.
        assert!(RendezvousClient::new("http://rendezvous.example.invalid").is_err());
        // Embedded credentials, query, fragment, non-http scheme fail closed.
        assert!(RendezvousClient::new("https://user:pass@rendezvous.example.invalid").is_err());
        assert!(RendezvousClient::new("https://rendezvous.example.invalid?foo=bar").is_err());
        assert!(RendezvousClient::new("https://rendezvous.example.invalid#frag").is_err());
        assert!(RendezvousClient::new("ws://127.0.0.1:8080").is_err());
        assert!(RendezvousClient::new("").is_err());
    }

    #[cfg(feature = "server")]
    #[test]
    fn after_seq_query_parser_is_strict() {
        assert_eq!(parse_after_seq_query(None).ok(), Some(0));
        assert_eq!(parse_after_seq_query(Some("")).ok(), Some(0));
        assert_eq!(parse_after_seq_query(Some("after_seq=0")).ok(), Some(0));
        assert_eq!(parse_after_seq_query(Some("after_seq=42")).ok(), Some(42));

        for bad in [
            "after_seq=",
            "after_seq=-1",
            "after_seq=+5",
            "after_seq=abc",
            "after_seq=1&after_seq=2",
            "other=1",
            "after_seq",
            "after_seq=99999999999999999999999999",
        ] {
            assert!(
                parse_after_seq_query(Some(bad)).is_err(),
                "expected query '{bad}' to fail closed"
            );
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn default_poll_response_budget_is_strictly_below_client_limit_and_validates_nonzero() {
        const { assert!(DEFAULT_MAX_POLL_RESPONSE_BYTES < DEFAULT_CLIENT_MAX_RESPONSE_BYTES) };
        let mut cfg = RendezvousServerConfig::default();
        assert_eq!(cfg.max_poll_response_bytes, DEFAULT_MAX_POLL_RESPONSE_BYTES);
        assert!(cfg.validate().is_ok());

        cfg.max_poll_response_bytes = 0;
        assert!(cfg.validate().is_err());
    }

    #[cfg(feature = "server")]
    struct AlwaysPendingWriter;

    #[cfg(feature = "server")]
    impl AsyncWrite for AlwaysPendingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[cfg(feature = "server")]
    struct StepStallWriter {
        step_delay: Duration,
        pending_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        written: Vec<u8>,
    }

    #[cfg(feature = "server")]
    impl StepStallWriter {
        fn new(step_delay: Duration) -> Self {
            Self {
                step_delay,
                pending_sleep: None,
                written: Vec::new(),
            }
        }
    }

    #[cfg(feature = "server")]
    impl AsyncWrite for StepStallWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let sleep = this
                .pending_sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.step_delay)));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.pending_sleep = None;
            let n = buf.len().min(4);
            this.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn write_timeout_stream_times_out_stalled_ops_and_resets_timer_on_progress() {
        use tokio::io::AsyncWriteExt;

        let timeout = Duration::from_millis(50);

        // poll_write stalls -> TimedOut
        let mut s = WriteTimeoutStream::new(AlwaysPendingWriter, timeout);
        let err = s.write(b"hello").await.expect_err("write must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "response write timed out");

        // poll_write_vectored stalls -> TimedOut
        let mut s = WriteTimeoutStream::new(AlwaysPendingWriter, timeout);
        let bufs = [io::IoSlice::new(b"he"), io::IoSlice::new(b"llo")];
        let err = s
            .write_vectored(&bufs)
            .await
            .expect_err("vectored write must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // poll_flush stalls -> TimedOut
        let mut s = WriteTimeoutStream::new(AlwaysPendingWriter, timeout);
        let err = s.flush().await.expect_err("flush must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // poll_shutdown stalls -> TimedOut
        let mut s = WriteTimeoutStream::new(AlwaysPendingWriter, timeout);
        let err = s.shutdown().await.expect_err("shutdown must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Progress resets the timer: 3 chunks x 40ms = 120ms total > 90ms per-write timeout,
        // yet all chunks complete without timing out.
        let mut s = WriteTimeoutStream::new(
            StepStallWriter::new(Duration::from_millis(40)),
            Duration::from_millis(90),
        );
        s.write_all(b"abcdefghijkl")
            .await
            .expect("progress must reset write timeout");
        s.flush().await.expect("flush");
        assert_eq!(s.inner.written, b"abcdefghijkl");
    }

    #[cfg(feature = "server")]
    struct ManualClock(std::sync::atomic::AtomicU64);

    #[cfg(feature = "server")]
    impl ManualClock {
        fn new(initial_ms: u64) -> Self {
            Self(std::sync::atomic::AtomicU64::new(initial_ms))
        }

        fn set(&self, ms: u64) {
            self.0.store(ms, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(feature = "server")]
    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[cfg(feature = "server")]
    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn v2_roundtrip_contact_card_and_offline_notes_zero_knowledge_storage_audit() {
        use epsilon_proto::{
            ApprovalWakeupHint, ContactCard, OfflineNote, OfflineNotePayload, PendingIntentKind,
            PendingIntentNote, ProjectSlug, RENDEZVOUS_V2_VERSION, SyncWakeupNote,
            SyncWakeupReason,
        };

        use crate::{
            MeshRendezvousKey, derive_contact_slot_id, derive_contact_slot_writer_seed,
            derive_note_mailbox_id, open_and_verify_contact_card, open_and_verify_offline_note,
            seal_contact_card, seal_offline_note, sign_contact_card, sign_offline_note,
        };

        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(ManualClock::new(now_ms));
        let server = RendezvousServer::bind(RendezvousServerConfig {
            clock: Some(clock),
            ..RendezvousServerConfig::default()
        })
        .await
        .expect("bind v2 server");
        let client = RendezvousClient::new(&server.base_url()).expect("client");

        // GET /v2/health
        assert_eq!(client.health_v2().await.expect("health_v2"), 2);
        // Legacy /v1/health remains intact.
        assert!(client.health().await.expect("health_v1"));

        let mesh_key = MeshRendezvousKey::from_bytes([0x42; 32]);
        let ca_kp = Ed25519KeyPair::from_secret_bytes(&[1u8; 32]);
        let ca_hex = ca_kp.public_key_hex();
        let node_kp = Ed25519KeyPair::from_secret_bytes(&[2u8; 32]);
        let phone_kp = Ed25519KeyPair::from_secret_bytes(&[3u8; 32]);
        let writer_kp = Ed25519KeyPair::from_secret_bytes(&derive_contact_slot_writer_seed(
            &node_kp.secret_bytes(),
        ));

        let direct_addr = "198.51.100.77:51820";
        let relay_url = "https://secret-relay.example.invalid";
        let card = sign_contact_card(
            ContactCard {
                version: RENDEZVOUS_V2_VERSION,
                peer_id: node_kp.peer_id(),
                direct_addrs: vec![direct_addr.to_owned()],
                relay_url: Some(relay_url.to_owned()),
                ts_ms: now_ms,
                expires_at_ms: now_ms + 300_000,
                signature_hex: String::new(),
            },
            &node_kp,
        )
        .expect("sign contact card");
        let sealed_card = seal_contact_card(
            &mesh_key,
            &ca_hex,
            &card,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms,
            300_000,
            [11u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal contact card");

        let slot_id =
            derive_contact_slot_id(&mesh_key, &ca_hex, &node_kp.peer_id()).expect("slot_id");
        assert_eq!(
            client.fetch_contact_card(&slot_id).await.expect("404"),
            None
        );

        client
            .publish_contact_card(&sealed_card)
            .await
            .expect("publish contact card");
        let fetched_card = client
            .fetch_contact_card(&slot_id)
            .await
            .expect("fetch")
            .expect("present");
        let opened_card = open_and_verify_contact_card(
            &mesh_key,
            &ca_hex,
            &node_kp.peer_id(),
            &fetched_card,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("open contact card");
        assert_eq!(opened_card, card);

        // Leave two OfflineNotes (SyncWakeup with ApprovalWakeupHint + PendingIntent prompt).
        let note_id_1 = "note-secret-wakeup-001";
        let approval_id = "appr-secret-99911";
        let swarm_secret = "swarm-secret-delta";
        let note_1 = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: note_id_1.to_owned(),
                sender_peer: node_kp.peer_id(),
                recipient_peer: phone_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 600_000,
                payload: OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                    reason: SyncWakeupReason::ApprovalPending,
                    swarm_id: Some(SwarmId::from(swarm_secret)),
                    project: Some(ProjectSlug::from("epsilon")),
                    cursor_hint: Some(12),
                    approval_hint: Some(ApprovalWakeupHint {
                        approval_id: approval_id.to_owned(),
                        dispatch_id: "disp-secret-42".to_owned(),
                        payload_sha256_hex: "aa".repeat(32),
                        target_peer_id: node_kp.peer_id(),
                        requester_label: "orcrist-host".to_owned(),
                        op_summary: "run release check".to_owned(),
                        expires_at_ms: now_ms + 600_000,
                    }),
                }),
                signature_hex: String::new(),
            },
            &node_kp,
        )
        .expect("sign wakeup");

        let note_id_2 = "note-secret-intent-002";
        let prompt_secret = "TOP_SECRET_OFFLINE_PROMPT_TOKEN_8842";
        let note_2 = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: note_id_2.to_owned(),
                sender_peer: phone_kp.peer_id(),
                recipient_peer: node_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 600_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-secret-77".to_owned(),
                    project: Some(ProjectSlug::from("epsilon")),
                    action: PendingIntentKind::UserAgentPrompt {
                        prompt: prompt_secret.to_owned(),
                    },
                }),
                signature_hex: String::new(),
            },
            &phone_kp,
        )
        .expect("sign intent");

        let sealed_1 = seal_offline_note(
            &mesh_key,
            &ca_hex,
            &note_1,
            600_000,
            [12u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal 1");
        let sealed_2 = seal_offline_note(
            &mesh_key,
            &ca_hex,
            &note_2,
            600_000,
            [13u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal 2");

        let seq1 = client
            .leave_offline_note(&sealed_1)
            .await
            .expect("leave note 1");
        let seq2 = client
            .leave_offline_note(&sealed_2)
            .await
            .expect("leave note 2");
        assert_eq!(seq1, 1);
        assert_eq!(seq2, 1);

        // Zero-knowledge storage audit: ZERO plaintext identifiers/contents anywhere in server RAM!
        let raw_storage = server.inspect_raw_storage_bytes();
        for forbidden in [
            node_kp.peer_id().as_str().as_bytes(),
            phone_kp.peer_id().as_str().as_bytes(),
            direct_addr.as_bytes(),
            relay_url.as_bytes(),
            note_id_1.as_bytes(),
            note_id_2.as_bytes(),
            approval_id.as_bytes(),
            prompt_secret.as_bytes(),
            swarm_secret.as_bytes(),
        ] {
            assert!(
                !contains_subslice(&raw_storage, forbidden),
                "server raw storage leaked plaintext: {}",
                String::from_utf8_lossy(forbidden)
            );
        }

        // Drain and verify both mailboxes.
        let phone_mbox =
            derive_note_mailbox_id(&mesh_key, &ca_hex, &phone_kp.peer_id()).expect("phone mbox");
        let phone_notes = client
            .drain_offline_notes(&phone_mbox, 0)
            .await
            .expect("drain phone");
        assert_eq!(phone_notes.len(), 1);
        assert_eq!(phone_notes[0].seq, 1);
        let opened_1 = open_and_verify_offline_note(
            &mesh_key,
            &ca_hex,
            &phone_kp.peer_id(),
            &phone_notes[0].envelope,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("open 1");
        assert_eq!(opened_1, note_1);

        let node_mbox =
            derive_note_mailbox_id(&mesh_key, &ca_hex, &node_kp.peer_id()).expect("node mbox");
        let node_notes = client
            .drain_offline_notes(&node_mbox, 0)
            .await
            .expect("drain node");
        assert_eq!(node_notes.len(), 1);
        let opened_2 = open_and_verify_offline_note(
            &mesh_key,
            &ca_hex,
            &node_kp.peer_id(),
            &node_notes[0].envelope,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("open 2");
        assert_eq!(opened_2, note_2);

        server.shutdown().await;
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn v2_contact_card_enforces_403_vandalism_409_rollback_and_ttl_expiry() {
        use epsilon_proto::{ContactCard, RENDEZVOUS_V2_VERSION};

        use crate::{
            MeshRendezvousKey, derive_contact_slot_id, derive_contact_slot_writer_seed,
            seal_contact_card, sign_contact_card,
        };

        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(ManualClock::new(now_ms));
        let server = RendezvousServer::bind(RendezvousServerConfig {
            clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
            ..RendezvousServerConfig::default()
        })
        .await
        .expect("bind");
        let client = RendezvousClient::new(&server.base_url()).expect("client");

        let mesh_key = MeshRendezvousKey::from_bytes([0x99; 32]);
        let ca_hex = Ed25519KeyPair::from_secret_bytes(&[1u8; 32]).public_key_hex();
        let owner_kp = Ed25519KeyPair::from_secret_bytes(&[2u8; 32]);
        let writer_kp = Ed25519KeyPair::from_secret_bytes(&derive_contact_slot_writer_seed(
            &owner_kp.secret_bytes(),
        ));
        let vandal_writer_kp = Ed25519KeyPair::from_secret_bytes(&[99u8; 32]);

        let make_card = |ts_ms: u64, port: u16| {
            sign_contact_card(
                ContactCard {
                    version: RENDEZVOUS_V2_VERSION,
                    peer_id: owner_kp.peer_id(),
                    direct_addrs: vec![format!("192.0.2.10:{port}")],
                    relay_url: None,
                    ts_ms,
                    expires_at_ms: ts_ms + 10_000,
                    signature_hex: String::new(),
                },
                &owner_kp,
            )
            .expect("sign")
        };

        let c1 = make_card(now_ms, 4001);
        let s1 = seal_contact_card(
            &mesh_key,
            &ca_hex,
            &c1,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms,
            10_000,
            [1u8; 12],
        )
        .expect("seal 1");
        client.publish_contact_card(&s1).await.expect("initial put");

        // Different writer_pubkey_hex on unexpired slot -> 403 Forbidden (anti-vandalism).
        let vandal_sealed = seal_contact_card(
            &mesh_key,
            &ca_hex,
            &c1,
            &vandal_writer_kp.public_key_hex(),
            &vandal_writer_kp,
            now_ms + 500,
            10_000,
            [2u8; 12],
        )
        .expect("seal vandal");
        let err_403 = client
            .publish_contact_card(&vandal_sealed)
            .await
            .expect_err("vandalism must fail");
        assert!(
            err_403.to_string().contains("HTTP 403"),
            "expected HTTP 403, got: {err_403}"
        );

        // Same writer with equal or older updated_at_ms -> 409 Conflict (anti-rollback).
        let err_409_eq = client
            .publish_contact_card(&s1)
            .await
            .expect_err("replay must fail");
        assert!(
            err_409_eq.to_string().contains("HTTP 409"),
            "expected HTTP 409 on equal updated_at_ms, got: {err_409_eq}"
        );
        let older = seal_contact_card(
            &mesh_key,
            &ca_hex,
            &c1,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms - 1,
            10_000,
            [3u8; 12],
        )
        .expect("seal older");
        let err_409_old = client
            .publish_contact_card(&older)
            .await
            .expect_err("rollback must fail");
        assert!(
            err_409_old.to_string().contains("HTTP 409"),
            "expected HTTP 409 on older updated_at_ms, got: {err_409_old}"
        );

        // Invalid write_sig_hex -> 401 Unauthorized.
        let mut bad_sig = s1.clone();
        bad_sig.updated_at_ms = now_ms + 100;
        bad_sig.write_sig_hex = "00".repeat(64);
        let err_401 = client
            .publish_contact_card(&bad_sig)
            .await
            .expect_err("bad write_sig must fail");
        assert!(
            err_401.to_string().contains("HTTP 401"),
            "expected HTTP 401, got: {err_401}"
        );

        // Strictly newer updated_at_ms from same writer succeeds.
        let c2 = make_card(now_ms + 1_000, 4002);
        let s2 = seal_contact_card(
            &mesh_key,
            &ca_hex,
            &c2,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms + 1_000,
            10_000,
            [4u8; 12],
        )
        .expect("seal 2");
        client
            .publish_contact_card(&s2)
            .await
            .expect("valid update succeeds");

        // Advance server clock past server-assigned TTL expiry -> GET returns None (404).
        let slot_id =
            derive_contact_slot_id(&mesh_key, &ca_hex, &owner_kp.peer_id()).expect("slot_id");
        clock.set(now_ms + 10_000);
        assert_eq!(
            client
                .fetch_contact_card(&slot_id)
                .await
                .expect("fetch expired"),
            None
        );

        // After expiry, slot can be freshly written again.
        client
            .publish_contact_card(&vandal_sealed)
            .await
            .expect("slot reclaimed after expiry");

        server.shutdown().await;
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn v2_offline_notes_enforce_fifo_bound_ttl_expiry_and_cursor_pagination() {
        use epsilon_proto::{
            MAX_OFFLINE_NOTES_PER_MAILBOX, OfflineNote, OfflineNotePayload, RENDEZVOUS_V2_VERSION,
            SyncWakeupNote, SyncWakeupReason,
        };

        use crate::{
            MeshRendezvousKey, derive_note_mailbox_id, seal_offline_note, sign_offline_note,
        };

        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(ManualClock::new(now_ms));
        let server = RendezvousServer::bind(RendezvousServerConfig {
            clock: Some(Arc::clone(&clock) as Arc<dyn Clock>),
            ..RendezvousServerConfig::default()
        })
        .await
        .expect("bind");
        let client = RendezvousClient::new(&server.base_url()).expect("client");

        let mesh_key = MeshRendezvousKey::from_bytes([0xab; 32]);
        let ca_hex = Ed25519KeyPair::from_secret_bytes(&[1u8; 32]).public_key_hex();
        let sender_kp = Ed25519KeyPair::from_secret_bytes(&[2u8; 32]);
        let recipient_kp = Ed25519KeyPair::from_secret_bytes(&[3u8; 32]);
        let mailbox_id =
            derive_note_mailbox_id(&mesh_key, &ca_hex, &recipient_kp.peer_id()).expect("mbox");

        // Post 135 notes (> MAX_OFFLINE_NOTES_PER_MAILBOX = 128) and verify FIFO cap.
        let total = MAX_OFFLINE_NOTES_PER_MAILBOX + 7;
        for idx in 1..=total {
            let note = sign_offline_note(
                OfflineNote {
                    version: RENDEZVOUS_V2_VERSION,
                    note_id: format!("n-{idx}"),
                    sender_peer: sender_kp.peer_id(),
                    recipient_peer: recipient_kp.peer_id(),
                    created_at_ms: now_ms,
                    expires_at_ms: now_ms + 30_000,
                    payload: OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                        reason: SyncWakeupReason::BoardSync,
                        swarm_id: None,
                        project: None,
                        cursor_hint: Some(idx as u64),
                        approval_hint: None,
                    }),
                    signature_hex: String::new(),
                },
                &sender_kp,
            )
            .expect("sign");
            let mut nonce = [0u8; 12];
            nonce[..8].copy_from_slice(&(idx as u64).to_be_bytes());
            let sealed = seal_offline_note(&mesh_key, &ca_hex, &note, 30_000, nonce).expect("seal");
            let seq = client.leave_offline_note(&sealed).await.expect("post");
            assert_eq!(seq, idx as u64);
        }

        // Drain all available notes: must retain strictly the newest 128 (seq 8..=135).
        let drained = client
            .drain_offline_notes(&mailbox_id, 0)
            .await
            .expect("drain all");
        assert_eq!(drained.len(), MAX_OFFLINE_NOTES_PER_MAILBOX);
        assert_eq!(drained.first().expect("first").seq, 8);
        assert_eq!(drained.last().expect("last").seq, total as u64);

        // Cursor pagination via after_seq.
        let tail = client
            .drain_offline_notes(&mailbox_id, (total - 3) as u64)
            .await
            .expect("drain tail");
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[0].seq, (total - 2) as u64);
        assert_eq!(tail[2].seq, total as u64);

        // Advance server clock past TTL -> mailbox drains empty.
        clock.set(now_ms + 30_000);
        let expired = client
            .drain_offline_notes(&mailbox_id, 0)
            .await
            .expect("drain expired");
        assert!(expired.is_empty());

        server.shutdown().await;

        // Verify poll response byte budget bounds returned page size and advances cursor cleanly.
        let budget_server = RendezvousServer::bind(RendezvousServerConfig {
            clock: Some(Arc::new(ManualClock::new(now_ms))),
            max_notes_poll_response_bytes: 900,
            ..RendezvousServerConfig::default()
        })
        .await
        .expect("bind budget server");
        let budget_client = RendezvousClient::new(&budget_server.base_url()).expect("client");
        for idx in 1..=5u64 {
            let note = sign_offline_note(
                OfflineNote {
                    version: RENDEZVOUS_V2_VERSION,
                    note_id: format!("p-{idx}"),
                    sender_peer: sender_kp.peer_id(),
                    recipient_peer: recipient_kp.peer_id(),
                    created_at_ms: now_ms,
                    expires_at_ms: now_ms + 30_000,
                    payload: OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                        reason: SyncWakeupReason::PeerOnline,
                        swarm_id: None,
                        project: None,
                        cursor_hint: Some(idx),
                        approval_hint: None,
                    }),
                    signature_hex: String::new(),
                },
                &sender_kp,
            )
            .expect("sign");
            let mut nonce = [0u8; 12];
            nonce[..8].copy_from_slice(&idx.to_be_bytes());
            let sealed = seal_offline_note(&mesh_key, &ca_hex, &note, 30_000, nonce).expect("seal");
            budget_client
                .leave_offline_note(&sealed)
                .await
                .expect("post");
        }
        let mut cursor = 0u64;
        let mut collected = Vec::new();
        let mut pages = 0usize;
        loop {
            let page = budget_client
                .drain_offline_notes(&mailbox_id, cursor)
                .await
                .expect("drain page");
            if page.is_empty() {
                break;
            }
            pages += 1;
            cursor = page.last().expect("non-empty").seq;
            collected.extend(page.into_iter().map(|n| n.seq));
        }
        assert!(pages >= 2, "expected multiple bounded pages, got {pages}");
        assert_eq!(collected, vec![1, 2, 3, 4, 5]);
        budget_server.shutdown().await;
    }

    #[tokio::test]
    async fn rendezvous_client_v2_strips_redundant_trailing_v2_path() {
        let server = RendezvousServer::bind_loopback()
            .await
            .expect("bind loopback server");
        let base_with_v2 = format!("{}/v2", server.base_url());
        let client = RendezvousClient::new(&base_with_v2).expect("client with trailing /v2");
        let version = client
            .health_v2()
            .await
            .expect("health_v2 must normalize trailing /v2 instead of requesting /v2/v2/health");
        assert_eq!(version, 2);

        let base_with_v2_slash = format!("{}/v2/", server.base_url());
        let client_slash =
            RendezvousClient::new(&base_with_v2_slash).expect("client with trailing /v2/");
        assert_eq!(client_slash.health_v2().await.expect("health_v2 slash"), 2);
        server.shutdown().await;
    }
}
