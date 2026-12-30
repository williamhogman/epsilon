//! Zero-knowledge blinded encrypted mailbox with bounded ring-buffer storage, optional
//! pure-Rust atomic snapshot persistence, live WebSocket/long-poll wakeups, and
//! client-side anti-equivocation signed head-hash chain verification (ADR 0027).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mesh_crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, constant_time_eq, decode_base64, encode_base64, sha256_hex,
};
use mesh_wire::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast};

use crate::brand::CoordBrandConfig;
use crate::config::MailboxLimits;
use crate::error::{CoordError, CoordResult};

const MAILBOX_ID_DOMAIN: &[u8] = b"eps-mbox-id-v1";
const MAILBOX_AAD_DOMAIN: &[u8] = b"eps-mbox-v1";
const MAILBOX_V2_AAD_DOMAIN: &[u8] = b"eps-mbox-v2";
const MAILBOX_V2_SENDER_TAG_DOMAIN: &[u8] = b"eps-mbox-v2-sender-tag";
const MAILBOX_PAYLOAD_SIG_DOMAIN: &[u8] = b"eps-mbox-payload-v1";
const MAILBOX_HEAD_HASH_DOMAIN: &[u8] = b"eps-mbox-head-v1";
const MAILBOX_HEAD_SIG_DOMAIN: &[u8] = b"eps-mbox-head-sig-v1";
const MAILBOX_AEAD_TAG_LEN: usize = 16;

/// Default optional HTTP header carrying a mailbox write-claim token (SHA-256 pinned on creation).
pub const HEADER_WRITE_CLAIM: &str = CoordBrandConfig::EPSILON_DEFAULT.header_write_claim;

/// Fixed wire ciphertext size buckets (`512 B / 2 KiB / 8 KiB / 32 KiB / 64 KiB`) for
/// Mailbox Envelope v2 padded AEAD traffic-analysis resistance (ADR 0029).
pub const MAILBOX_V2_CIPHERTEXT_BUCKETS: [usize; 5] = [512, 2048, 8192, 32768, 65536];

/// Derive a 64-hex blinded mailbox identifier from a shared symmetric key and logical scope label.
pub fn derive_blinded_mailbox_id(shared_key: &[u8; 32], scope_label: &str) -> String {
    let mut preimage = Vec::with_capacity(MAILBOX_ID_DOMAIN.len() + 34 + scope_label.len());
    preimage.extend_from_slice(MAILBOX_ID_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(shared_key);
    preimage.push(0x00);
    preimage.extend_from_slice(scope_label.as_bytes());
    sha256_hex(&preimage)
}

/// Validate a blinded mailbox identifier (`16..=128` lowercase hex or URL-safe `[A-Za-z0-9_-]`).
pub fn validate_mailbox_id(mailbox_id: &str) -> CoordResult<()> {
    if !(16..=128).contains(&mailbox_id.len())
        || !mailbox_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoordError::InvalidInput(
            "mailbox_id must be 16..=128 ASCII alphanumeric, '-', or '_' characters".to_owned(),
        ));
    }
    Ok(())
}

/// Semantic kind of an encrypted mailbox payload (never visible to the coordinator).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxPayloadKind {
    ScopeSyncDelta,
    SyncWakeup,
    SwarmPrompt,
    SwarmCard,
    SwarmMembershipUpdate,
    Custom(String),
}

impl MailboxPayloadKind {
    fn canonical_tag(&self) -> String {
        match self {
            Self::ScopeSyncDelta => "scope_sync_delta".to_owned(),
            Self::SyncWakeup => "sync_wakeup".to_owned(),
            Self::SwarmPrompt => "swarm_prompt".to_owned(),
            Self::SwarmCard => "swarm_card".to_owned(),
            Self::SwarmMembershipUpdate => "swarm_membership_update".to_owned(),
            Self::Custom(s) => format!("custom:{s}"),
        }
    }
}

/// Inner plaintext payload signed by the sender before AEAD sealing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxEnvelopePayload {
    pub sender_node_id: PeerId,
    pub sender_pubkey_hex: String,
    pub mailbox_id: String,
    pub causal_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_head_hash_hex: Option<String>,
    pub kind: MailboxPayloadKind,
    pub body_b64: String,
    pub created_at_ms: u64,
    pub sig_ed25519: String,
}

/// Sender-signed causal head metadata attached to each sealed envelope and served by `/head`.
///
/// Enables clients to verify causal continuity and detect equivocation across polls or
/// multiple coordinators `[coordA, coordB]` without trusting the coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMailboxHead {
    pub sender_node_id: PeerId,
    pub sender_pubkey_hex: String,
    pub mailbox_id: String,
    pub causal_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_head_hash_hex: Option<String>,
    pub head_hash_hex: String,
    pub created_at_ms: u64,
    pub sig_ed25519: String,
}

/// Wire AEAD-sealed mailbox envelope stored blindly by the coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedMailboxEnvelope {
    pub mailbox_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at_ms: u64,
    pub signed_head: SignedMailboxHead,
}

/// Blinded outer causal head for Mailbox Envelope v2 (ADR 0029).
///
/// Moves `sender_node_id`, `sender_pubkey_hex`, and `created_at_ms` strictly *inside* AEAD
/// ciphertext, exposing only an unlinkable keyed `sender_tag` + causal hash chain for
/// lightweight `/head` anti-equivocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindedMailboxHead {
    pub mailbox_id: String,
    pub sender_tag: String,
    pub causal_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_head_hash_hex: Option<String>,
    pub head_hash_hex: String,
}

/// Wire AEAD-sealed Mailbox Envelope v2 with fixed-bucket padding and [`BlindedMailboxHead`]
/// (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedMailboxEnvelopeV2 {
    pub version: u8,
    pub mailbox_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub expires_at_ms: u64,
    pub blinded_head: BlindedMailboxHead,
}

/// Server-sequenced wrapper around a [`SealedMailboxEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredMailboxEnvelope {
    pub server_seq: u64,
    pub received_at_ms: u64,
    pub envelope: SealedMailboxEnvelope,
}

/// Server-sequenced wrapper around a [`SealedMailboxEnvelopeV2`] (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredMailboxEnvelopeV2 {
    pub server_seq: u64,
    pub received_at_ms: u64,
    pub envelope_v2: SealedMailboxEnvelopeV2,
}

/// Wire union of v1 and v2 stored mailbox envelopes streamed over `/v1/mailbox/{id}/ws`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StoredMailboxItem {
    V1(StoredMailboxEnvelope),
    V2(StoredMailboxEnvelopeV2),
}

impl StoredMailboxItem {
    pub fn server_seq(&self) -> u64 {
        match self {
            Self::V1(s) => s.server_seq,
            Self::V2(s) => s.server_seq,
        }
    }

    pub fn expires_at_ms(&self) -> u64 {
        match self {
            Self::V1(s) => s.envelope.expires_at_ms,
            Self::V2(s) => s.envelope_v2.expires_at_ms,
        }
    }

    pub fn byte_size(&self) -> usize {
        match self {
            Self::V1(s) => envelope_byte_size(&s.envelope),
            Self::V2(s) => envelope_v2_byte_size(&s.envelope_v2),
        }
    }
}

/// Wire input union accepted by `POST /v1/mailbox/{mailbox_id}` (both v1 and v2 envelopes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MailboxEnvelopeInput {
    V2(SealedMailboxEnvelopeV2),
    V1(SealedMailboxEnvelope),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxPushResponse {
    pub mailbox_id: String,
    pub server_seq: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxPollResponse {
    pub mailbox_id: String,
    pub latest_server_seq: u64,
    pub envelopes: Vec<StoredMailboxEnvelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envelopes_v2: Vec<StoredMailboxEnvelopeV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxHeadsResponse {
    pub mailbox_id: String,
    pub latest_server_seq: u64,
    pub heads: Vec<SignedMailboxHead>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blinded_heads: Vec<BlindedMailboxHead>,
}

fn push_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[allow(clippy::too_many_arguments)]
fn canonical_payload_sig_bytes(
    sender_node_id: &PeerId,
    sender_pubkey_hex: &str,
    mailbox_id: &str,
    causal_seq: u64,
    prev_head_hash_hex: Option<&str>,
    kind: &MailboxPayloadKind,
    body_b64: &str,
    created_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body_b64.len());
    push_len(&mut out, MAILBOX_PAYLOAD_SIG_DOMAIN);
    push_len(&mut out, sender_node_id.as_str().as_bytes());
    push_len(&mut out, sender_pubkey_hex.as_bytes());
    push_len(&mut out, mailbox_id.as_bytes());
    out.extend_from_slice(&causal_seq.to_be_bytes());
    push_len(&mut out, prev_head_hash_hex.unwrap_or("").as_bytes());
    let tag = kind.canonical_tag();
    push_len(&mut out, tag.as_bytes());
    push_len(&mut out, body_b64.as_bytes());
    out.extend_from_slice(&created_at_ms.to_be_bytes());
    out
}

fn compute_head_hash_hex(
    mailbox_id: &str,
    sender_node_id: &PeerId,
    sender_pubkey_hex: &str,
    causal_seq: u64,
    prev_head_hash_hex: Option<&str>,
    payload_bytes: &[u8],
    created_at_ms: u64,
) -> String {
    let payload_digest = sha256_hex(payload_bytes);
    let mut preimage = Vec::with_capacity(256);
    push_len(&mut preimage, MAILBOX_HEAD_HASH_DOMAIN);
    push_len(&mut preimage, mailbox_id.as_bytes());
    push_len(&mut preimage, sender_node_id.as_str().as_bytes());
    push_len(&mut preimage, sender_pubkey_hex.as_bytes());
    preimage.extend_from_slice(&causal_seq.to_be_bytes());
    push_len(&mut preimage, prev_head_hash_hex.unwrap_or("").as_bytes());
    push_len(&mut preimage, payload_digest.as_bytes());
    preimage.extend_from_slice(&created_at_ms.to_be_bytes());
    sha256_hex(&preimage)
}

fn canonical_head_sig_bytes(head: &SignedMailboxHead) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_len(&mut out, MAILBOX_HEAD_SIG_DOMAIN);
    push_len(&mut out, head.mailbox_id.as_bytes());
    push_len(&mut out, head.sender_node_id.as_str().as_bytes());
    push_len(&mut out, head.sender_pubkey_hex.as_bytes());
    out.extend_from_slice(&head.causal_seq.to_be_bytes());
    push_len(
        &mut out,
        head.prev_head_hash_hex.as_deref().unwrap_or("").as_bytes(),
    );
    push_len(&mut out, head.head_hash_hex.as_bytes());
    out.extend_from_slice(&head.created_at_ms.to_be_bytes());
    out
}

fn mailbox_aad(mailbox_id: &str, expires_at_ms: u64, head_hash_hex: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128 + mailbox_id.len());
    aad.extend_from_slice(MAILBOX_AAD_DOMAIN);
    aad.push(0x00);
    aad.extend_from_slice(mailbox_id.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(&expires_at_ms.to_be_bytes());
    aad.push(0x00);
    aad.extend_from_slice(head_hash_hex.as_bytes());
    aad
}

fn is_64_lowercase_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl SignedMailboxHead {
    /// Verify this signed head's Ed25519 signature, 64-hex `PeerId` <-> `pubkey_hex` binding,
    /// and optional pinned sender public key.
    pub fn verify(&self, expected_sender_pubkey_hex: Option<&str>) -> CoordResult<()> {
        validate_mailbox_id(&self.mailbox_id)?;
        if self.causal_seq == 0 {
            return Err(CoordError::CausalChainBroken(
                "causal_seq must be >= 1".to_owned(),
            ));
        }
        if is_64_lowercase_hex(self.sender_node_id.as_str())
            && self.sender_node_id.as_str() != self.sender_pubkey_hex
        {
            return Err(CoordError::IdentityMismatch {
                expected: self.sender_node_id.as_str().to_owned(),
                actual: self.sender_pubkey_hex.clone(),
            });
        }
        if let Some(expected_pk) = expected_sender_pubkey_hex
            && self.sender_pubkey_hex != expected_pk
        {
            return Err(CoordError::IdentityMismatch {
                expected: expected_pk.to_owned(),
                actual: self.sender_pubkey_hex.clone(),
            });
        }
        let canonical = canonical_head_sig_bytes(self);
        if !Ed25519Verifier::verify_strict_hex(
            &self.sender_pubkey_hex,
            &canonical,
            &self.sig_ed25519,
        ) {
            return Err(CoordError::InvalidSignature(
                "SignedMailboxHead Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Sign and AEAD-seal a mailbox envelope for blind storage on untrusted coordinators.
#[allow(clippy::too_many_arguments)]
pub fn seal_mailbox_envelope(
    mailbox_id: &str,
    sender_node_id: PeerId,
    sender_keypair: &Ed25519KeyPair,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    causal_seq: u64,
    prev_head_hash_hex: Option<String>,
    kind: MailboxPayloadKind,
    body_bytes: &[u8],
    created_at_ms: u64,
    expires_at_ms: u64,
    rng: &mut impl RngCore,
) -> CoordResult<SealedMailboxEnvelope> {
    validate_mailbox_id(mailbox_id)?;
    if causal_seq == 0 {
        return Err(CoordError::InvalidInput(
            "causal_seq must be >= 1".to_owned(),
        ));
    }
    if causal_seq == 1 && prev_head_hash_hex.is_some() {
        return Err(CoordError::InvalidInput(
            "causal_seq == 1 must have prev_head_hash_hex == None".to_owned(),
        ));
    }
    if causal_seq > 1 && prev_head_hash_hex.is_none() {
        return Err(CoordError::InvalidInput(
            "causal_seq > 1 must link prev_head_hash_hex".to_owned(),
        ));
    }
    if expires_at_ms <= created_at_ms {
        return Err(CoordError::InvalidInput(
            "expires_at_ms must be > created_at_ms".to_owned(),
        ));
    }

    let sender_pubkey_hex = sender_keypair.public_key_hex();
    let body_b64 = encode_base64(body_bytes);
    let payload_sig_bytes = canonical_payload_sig_bytes(
        &sender_node_id,
        &sender_pubkey_hex,
        mailbox_id,
        causal_seq,
        prev_head_hash_hex.as_deref(),
        &kind,
        &body_b64,
        created_at_ms,
    );
    let payload_sig = sender_keypair.sign_bytes(&payload_sig_bytes);

    let payload = MailboxEnvelopePayload {
        sender_node_id: sender_node_id.clone(),
        sender_pubkey_hex: sender_pubkey_hex.clone(),
        mailbox_id: mailbox_id.to_owned(),
        causal_seq,
        prev_head_hash_hex: prev_head_hash_hex.clone(),
        kind,
        body_b64,
        created_at_ms,
        sig_ed25519: payload_sig,
    };
    let payload_json =
        serde_json::to_vec(&payload).map_err(|e| CoordError::Serialization(e.to_string()))?;

    let head_hash_hex = compute_head_hash_hex(
        mailbox_id,
        &sender_node_id,
        &sender_pubkey_hex,
        causal_seq,
        prev_head_hash_hex.as_deref(),
        &payload_json,
        created_at_ms,
    );

    let mut signed_head = SignedMailboxHead {
        sender_node_id,
        sender_pubkey_hex,
        mailbox_id: mailbox_id.to_owned(),
        causal_seq,
        prev_head_hash_hex,
        head_hash_hex: head_hash_hex.clone(),
        created_at_ms,
        sig_ed25519: String::new(),
    };
    let head_sig_bytes = canonical_head_sig_bytes(&signed_head);
    signed_head.sig_ed25519 = sender_keypair.sign_bytes(&head_sig_bytes);

    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = mailbox_aad(mailbox_id, expires_at_ms, &head_hash_hex);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(encryption_key, &nonce, &aad, &payload_json)?;

    Ok(SealedMailboxEnvelope {
        mailbox_id: mailbox_id.to_owned(),
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        expires_at_ms,
        signed_head,
    })
}

/// Decrypt and strictly verify a [`SealedMailboxEnvelope`] fail-closed.
///
/// Rejects mailbox mismatch, expired envelopes, invalid outer head signature, AEAD tag/AAD
/// tampering, inner Ed25519 signature tampering, or outer-head vs inner-payload mismatch.
pub fn open_mailbox_envelope(
    env: &SealedMailboxEnvelope,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    expected_mailbox_id: &str,
    expected_sender_pubkey_hex: Option<&str>,
    now_ms: u64,
) -> CoordResult<MailboxEnvelopePayload> {
    if env.mailbox_id != expected_mailbox_id || env.signed_head.mailbox_id != expected_mailbox_id {
        return Err(CoordError::IdentityMismatch {
            expected: expected_mailbox_id.to_owned(),
            actual: env.mailbox_id.clone(),
        });
    }
    if env.expires_at_ms <= now_ms {
        return Err(CoordError::Expired {
            expires_at_ms: env.expires_at_ms,
            now_ms,
        });
    }
    env.signed_head.verify(expected_sender_pubkey_hex)?;

    let nonce = decode_base64(&env.nonce_b64)
        .map_err(|e| CoordError::InvalidInput(format!("invalid nonce base64: {e}")))?;
    let ciphertext = decode_base64(&env.ciphertext_b64)
        .map_err(|e| CoordError::InvalidInput(format!("invalid ciphertext base64: {e}")))?;
    let aad = mailbox_aad(
        &env.mailbox_id,
        env.expires_at_ms,
        &env.signed_head.head_hash_hex,
    );
    let plaintext = ChaCha20Poly1305Cipher.decrypt(encryption_key, &nonce, &aad, &ciphertext)?;

    let payload: MailboxEnvelopePayload = serde_json::from_slice(&plaintext)
        .map_err(|e| CoordError::Serialization(format!("invalid decrypted payload JSON: {e}")))?;

    // Verify inner payload Ed25519 signature.
    let sig_bytes = canonical_payload_sig_bytes(
        &payload.sender_node_id,
        &payload.sender_pubkey_hex,
        &payload.mailbox_id,
        payload.causal_seq,
        payload.prev_head_hash_hex.as_deref(),
        &payload.kind,
        &payload.body_b64,
        payload.created_at_ms,
    );
    if !Ed25519Verifier::verify_strict_hex(
        &payload.sender_pubkey_hex,
        &sig_bytes,
        &payload.sig_ed25519,
    ) {
        return Err(CoordError::InvalidSignature(
            "MailboxEnvelopePayload inner Ed25519 signature invalid".to_owned(),
        ));
    }

    // Bind decrypted payload strictly to outer SignedMailboxHead.
    let recomputed_head = compute_head_hash_hex(
        &payload.mailbox_id,
        &payload.sender_node_id,
        &payload.sender_pubkey_hex,
        payload.causal_seq,
        payload.prev_head_hash_hex.as_deref(),
        &plaintext,
        payload.created_at_ms,
    );
    if payload.sender_node_id != env.signed_head.sender_node_id
        || payload.sender_pubkey_hex != env.signed_head.sender_pubkey_hex
        || payload.mailbox_id != env.signed_head.mailbox_id
        || payload.causal_seq != env.signed_head.causal_seq
        || payload.prev_head_hash_hex != env.signed_head.prev_head_hash_hex
        || payload.created_at_ms != env.signed_head.created_at_ms
        || recomputed_head != env.signed_head.head_hash_hex
    {
        return Err(CoordError::EquivocationDetected {
            sender_node_id: env.signed_head.sender_node_id.as_str().to_owned(),
            causal_seq: env.signed_head.causal_seq,
            existing_head_hash: env.signed_head.head_hash_hex.clone(),
            conflicting_head_hash: recomputed_head,
        });
    }

    Ok(payload)
}

// ============================================================================
// Mailbox Envelope v2: Padded AEAD + Blinded Outer Head (ADR 0029)
// ============================================================================

/// Derive an unlinkable keyed 64-hex `sender_tag` for Mailbox Envelope v2 outer heads so
/// coordinators can track per-sender causal chains without ever learning `PeerId` or
/// `sender_pubkey_hex`.
pub fn derive_blinded_sender_tag(
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    mailbox_id: &str,
    sender_pubkey_hex: &str,
) -> String {
    let mut preimage = Vec::with_capacity(
        MAILBOX_V2_SENDER_TAG_DOMAIN.len() + 35 + mailbox_id.len() + sender_pubkey_hex.len(),
    );
    push_len(&mut preimage, MAILBOX_V2_SENDER_TAG_DOMAIN);
    push_len(&mut preimage, encryption_key);
    push_len(&mut preimage, mailbox_id.as_bytes());
    push_len(&mut preimage, sender_pubkey_hex.as_bytes());
    sha256_hex(&preimage)
}

fn pad_mailbox_v2_plaintext(plaintext: &[u8]) -> CoordResult<Vec<u8>> {
    let needed = 4usize.saturating_add(plaintext.len());
    let target_pt_len = MAILBOX_V2_CIPHERTEXT_BUCKETS
        .iter()
        .map(|&ct_bucket| ct_bucket - MAILBOX_AEAD_TAG_LEN)
        .find(|&pt_bucket| pt_bucket >= needed)
        .ok_or(CoordError::PayloadTooLarge)?;
    let mut padded = vec![0u8; target_pt_len];
    padded[..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    padded[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(padded)
}

fn unpad_mailbox_v2_plaintext(padded: &[u8]) -> CoordResult<Vec<u8>> {
    let valid_bucket = MAILBOX_V2_CIPHERTEXT_BUCKETS
        .iter()
        .any(|&ct_bucket| ct_bucket - MAILBOX_AEAD_TAG_LEN == padded.len());
    if !valid_bucket || padded.len() < 4 {
        return Err(CoordError::InvalidInput(
            "decrypted mailbox v2 plaintext has invalid padding bucket size".to_owned(),
        ));
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4usize.saturating_add(len) > padded.len() {
        return Err(CoordError::InvalidInput(
            "decrypted mailbox v2 plaintext length prefix out of bounds".to_owned(),
        ));
    }
    if padded[4 + len..].iter().any(|&b| b != 0) {
        return Err(CoordError::InvalidInput(
            "decrypted mailbox v2 plaintext has non-zero padding bytes".to_owned(),
        ));
    }
    Ok(padded[4..4 + len].to_vec())
}

fn mailbox_v2_aad(
    mailbox_id: &str,
    expires_at_ms: u64,
    blinded_head: &BlindedMailboxHead,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(256 + mailbox_id.len());
    push_len(&mut aad, MAILBOX_V2_AAD_DOMAIN);
    push_len(&mut aad, mailbox_id.as_bytes());
    aad.extend_from_slice(&expires_at_ms.to_be_bytes());
    push_len(&mut aad, blinded_head.sender_tag.as_bytes());
    aad.extend_from_slice(&blinded_head.causal_seq.to_be_bytes());
    push_len(
        &mut aad,
        blinded_head
            .prev_head_hash_hex
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    push_len(&mut aad, blinded_head.head_hash_hex.as_bytes());
    aad
}

/// Sign and AEAD-seal a padded Mailbox Envelope v2 whose outer [`BlindedMailboxHead`] hides
/// `sender_node_id`, `sender_pubkey_hex`, and `created_at_ms` strictly inside AEAD ciphertext
/// and pads ciphertext to exact fixed size buckets (`512 B / 2 KiB / 8 KiB / 32 KiB / 64 KiB`).
#[allow(clippy::too_many_arguments)]
pub fn seal_mailbox_envelope_v2(
    mailbox_id: &str,
    sender_node_id: PeerId,
    sender_keypair: &Ed25519KeyPair,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    causal_seq: u64,
    prev_head_hash_hex: Option<String>,
    kind: MailboxPayloadKind,
    body_bytes: &[u8],
    created_at_ms: u64,
    expires_at_ms: u64,
    rng: &mut impl RngCore,
) -> CoordResult<SealedMailboxEnvelopeV2> {
    validate_mailbox_id(mailbox_id)?;
    if causal_seq == 0 {
        return Err(CoordError::InvalidInput(
            "causal_seq must be >= 1".to_owned(),
        ));
    }
    if causal_seq == 1 && prev_head_hash_hex.is_some() {
        return Err(CoordError::InvalidInput(
            "causal_seq == 1 must have prev_head_hash_hex == None".to_owned(),
        ));
    }
    if causal_seq > 1 && prev_head_hash_hex.is_none() {
        return Err(CoordError::InvalidInput(
            "causal_seq > 1 must link prev_head_hash_hex".to_owned(),
        ));
    }
    if expires_at_ms <= created_at_ms {
        return Err(CoordError::InvalidInput(
            "expires_at_ms must be > created_at_ms".to_owned(),
        ));
    }

    let sender_pubkey_hex = sender_keypair.public_key_hex();
    let body_b64 = encode_base64(body_bytes);
    let payload_sig_bytes = canonical_payload_sig_bytes(
        &sender_node_id,
        &sender_pubkey_hex,
        mailbox_id,
        causal_seq,
        prev_head_hash_hex.as_deref(),
        &kind,
        &body_b64,
        created_at_ms,
    );
    let payload_sig = sender_keypair.sign_bytes(&payload_sig_bytes);

    let payload = MailboxEnvelopePayload {
        sender_node_id: sender_node_id.clone(),
        sender_pubkey_hex: sender_pubkey_hex.clone(),
        mailbox_id: mailbox_id.to_owned(),
        causal_seq,
        prev_head_hash_hex: prev_head_hash_hex.clone(),
        kind,
        body_b64,
        created_at_ms,
        sig_ed25519: payload_sig,
    };
    let payload_json =
        serde_json::to_vec(&payload).map_err(|e| CoordError::Serialization(e.to_string()))?;

    let head_hash_hex = compute_head_hash_hex(
        mailbox_id,
        &sender_node_id,
        &sender_pubkey_hex,
        causal_seq,
        prev_head_hash_hex.as_deref(),
        &payload_json,
        created_at_ms,
    );
    let sender_tag = derive_blinded_sender_tag(encryption_key, mailbox_id, &sender_pubkey_hex);
    let blinded_head = BlindedMailboxHead {
        mailbox_id: mailbox_id.to_owned(),
        sender_tag,
        causal_seq,
        prev_head_hash_hex,
        head_hash_hex,
    };

    let padded = pad_mailbox_v2_plaintext(&payload_json)?;
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let aad = mailbox_v2_aad(mailbox_id, expires_at_ms, &blinded_head);
    let ciphertext = ChaCha20Poly1305Cipher.encrypt(encryption_key, &nonce, &aad, &padded)?;

    Ok(SealedMailboxEnvelopeV2 {
        version: 2,
        mailbox_id: mailbox_id.to_owned(),
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        expires_at_ms,
        blinded_head,
    })
}

/// Decrypt, unpad, and strictly verify a [`SealedMailboxEnvelopeV2`] fail-closed.
pub fn open_mailbox_envelope_v2(
    env: &SealedMailboxEnvelopeV2,
    encryption_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    expected_mailbox_id: &str,
    expected_sender_pubkey_hex: Option<&str>,
    now_ms: u64,
) -> CoordResult<MailboxEnvelopePayload> {
    if env.version != 2 {
        return Err(CoordError::InvalidInput(format!(
            "unsupported mailbox envelope version {}",
            env.version
        )));
    }
    if env.mailbox_id != expected_mailbox_id || env.blinded_head.mailbox_id != expected_mailbox_id {
        return Err(CoordError::IdentityMismatch {
            expected: expected_mailbox_id.to_owned(),
            actual: env.mailbox_id.clone(),
        });
    }
    if env.expires_at_ms <= now_ms {
        return Err(CoordError::Expired {
            expires_at_ms: env.expires_at_ms,
            now_ms,
        });
    }
    if env.blinded_head.causal_seq == 0 {
        return Err(CoordError::CausalChainBroken(
            "causal_seq must be >= 1".to_owned(),
        ));
    }

    let nonce = decode_base64(&env.nonce_b64)
        .map_err(|e| CoordError::InvalidInput(format!("invalid nonce base64: {e}")))?;
    let ciphertext = decode_base64(&env.ciphertext_b64)
        .map_err(|e| CoordError::InvalidInput(format!("invalid ciphertext base64: {e}")))?;
    let aad = mailbox_v2_aad(&env.mailbox_id, env.expires_at_ms, &env.blinded_head);
    let padded = ChaCha20Poly1305Cipher.decrypt(encryption_key, &nonce, &aad, &ciphertext)?;
    let plaintext = unpad_mailbox_v2_plaintext(&padded)?;

    let payload: MailboxEnvelopePayload = serde_json::from_slice(&plaintext)
        .map_err(|e| CoordError::Serialization(format!("invalid decrypted payload JSON: {e}")))?;

    if is_64_lowercase_hex(payload.sender_node_id.as_str())
        && payload.sender_node_id.as_str() != payload.sender_pubkey_hex
    {
        return Err(CoordError::IdentityMismatch {
            expected: payload.sender_node_id.as_str().to_owned(),
            actual: payload.sender_pubkey_hex.clone(),
        });
    }
    if let Some(expected_pk) = expected_sender_pubkey_hex
        && !constant_time_eq(payload.sender_pubkey_hex.as_bytes(), expected_pk.as_bytes())
    {
        return Err(CoordError::IdentityMismatch {
            expected: expected_pk.to_owned(),
            actual: payload.sender_pubkey_hex.clone(),
        });
    }

    let sig_bytes = canonical_payload_sig_bytes(
        &payload.sender_node_id,
        &payload.sender_pubkey_hex,
        &payload.mailbox_id,
        payload.causal_seq,
        payload.prev_head_hash_hex.as_deref(),
        &payload.kind,
        &payload.body_b64,
        payload.created_at_ms,
    );
    if !Ed25519Verifier::verify_strict_hex(
        &payload.sender_pubkey_hex,
        &sig_bytes,
        &payload.sig_ed25519,
    ) {
        return Err(CoordError::InvalidSignature(
            "MailboxEnvelopePayload v2 inner Ed25519 signature invalid".to_owned(),
        ));
    }

    let recomputed_tag = derive_blinded_sender_tag(
        encryption_key,
        &payload.mailbox_id,
        &payload.sender_pubkey_hex,
    );
    let recomputed_head = compute_head_hash_hex(
        &payload.mailbox_id,
        &payload.sender_node_id,
        &payload.sender_pubkey_hex,
        payload.causal_seq,
        payload.prev_head_hash_hex.as_deref(),
        &plaintext,
        payload.created_at_ms,
    );
    if payload.mailbox_id != env.blinded_head.mailbox_id
        || payload.causal_seq != env.blinded_head.causal_seq
        || payload.prev_head_hash_hex != env.blinded_head.prev_head_hash_hex
        || !constant_time_eq(
            recomputed_tag.as_bytes(),
            env.blinded_head.sender_tag.as_bytes(),
        )
        || recomputed_head != env.blinded_head.head_hash_hex
    {
        return Err(CoordError::EquivocationDetected {
            sender_node_id: env.blinded_head.sender_tag.clone(),
            causal_seq: env.blinded_head.causal_seq,
            existing_head_hash: env.blinded_head.head_hash_hex.clone(),
            conflicting_head_hash: recomputed_head,
        });
    }

    Ok(payload)
}

/// Anti-equivocation verifier for [`BlindedMailboxHead`] chains keyed by `(mailbox_id, sender_tag)`.
#[derive(Debug, Default, Clone)]
pub struct BlindedHeadChainVerifier {
    seen: BTreeMap<(String, String), BTreeMap<u64, String>>,
    prev_links: BTreeMap<(String, String), BTreeMap<u64, Option<String>>>,
}

impl BlindedHeadChainVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_and_record(&mut self, head: &BlindedMailboxHead) -> CoordResult<()> {
        validate_mailbox_id(&head.mailbox_id)?;
        if !is_64_lowercase_hex(&head.sender_tag) || !is_64_lowercase_hex(&head.head_hash_hex) {
            return Err(CoordError::InvalidInput(
                "blinded head sender_tag and head_hash_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        if head.causal_seq == 0 {
            return Err(CoordError::CausalChainBroken(
                "causal_seq must be >= 1".to_owned(),
            ));
        }
        if head.causal_seq == 1 && head.prev_head_hash_hex.is_some() {
            return Err(CoordError::CausalChainBroken(
                "causal_seq 1 must not specify prev_head_hash_hex".to_owned(),
            ));
        }
        if head.causal_seq > 1 && head.prev_head_hash_hex.is_none() {
            return Err(CoordError::CausalChainBroken(format!(
                "causal_seq {} missing prev_head_hash_hex",
                head.causal_seq
            )));
        }

        let key = (head.mailbox_id.clone(), head.sender_tag.clone());
        let hashes = self.seen.entry(key.clone()).or_default();
        let prevs = self.prev_links.entry(key).or_default();

        if let Some(existing) = hashes.get(&head.causal_seq) {
            if existing != &head.head_hash_hex {
                return Err(CoordError::EquivocationDetected {
                    sender_node_id: head.sender_tag.clone(),
                    causal_seq: head.causal_seq,
                    existing_head_hash: existing.clone(),
                    conflicting_head_hash: head.head_hash_hex.clone(),
                });
            }
            return Ok(());
        }
        if head.causal_seq > 1
            && let Some(prev_known) = hashes.get(&(head.causal_seq - 1))
            && head.prev_head_hash_hex.as_deref() != Some(prev_known.as_str())
        {
            return Err(CoordError::EquivocationDetected {
                sender_node_id: head.sender_tag.clone(),
                causal_seq: head.causal_seq - 1,
                existing_head_hash: prev_known.clone(),
                conflicting_head_hash: head.prev_head_hash_hex.clone().unwrap_or_default(),
            });
        }
        if let Some(Some(next_expected_prev)) = prevs.get(&(head.causal_seq + 1))
            && next_expected_prev != &head.head_hash_hex
        {
            return Err(CoordError::EquivocationDetected {
                sender_node_id: head.sender_tag.clone(),
                causal_seq: head.causal_seq,
                existing_head_hash: next_expected_prev.clone(),
                conflicting_head_hash: head.head_hash_hex.clone(),
            });
        }

        hashes.insert(head.causal_seq, head.head_hash_hex.clone());
        prevs.insert(head.causal_seq, head.prev_head_hash_hex.clone());
        Ok(())
    }
}

// ============================================================================
// Anti-Equivocation Signed Head-Hash Chain Verifier
// ============================================================================

/// Client-side anti-equivocation verifier tracking signed causal head hashes per
/// `(mailbox_id, sender_node_id, sender_pubkey_hex)` across polls and across multiple coordinators.
#[derive(Debug, Default, Clone)]
pub struct HeadChainVerifier {
    /// Keyed by `(mailbox_id, sender_node_id, sender_pubkey_hex)` -> `(causal_seq -> head_hash_hex)`.
    seen: BTreeMap<(String, String, String), BTreeMap<u64, String>>,
    /// Also tracks observed `prev_head_hash_hex` links `(causal_seq -> prev_hash)`.
    prev_links: BTreeMap<(String, String, String), BTreeMap<u64, Option<String>>>,
}

impl HeadChainVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify a [`SignedMailboxHead`] signature, causal hash-chain continuity, and
    /// equivocation freedom. Fails closed with [`CoordError::EquivocationDetected`] on conflict.
    pub fn verify_and_record(
        &mut self,
        head: &SignedMailboxHead,
        expected_sender_pubkey_hex: Option<&str>,
    ) -> CoordResult<()> {
        head.verify(expected_sender_pubkey_hex)?;

        if head.causal_seq == 1 && head.prev_head_hash_hex.is_some() {
            return Err(CoordError::CausalChainBroken(
                "causal_seq 1 must not specify prev_head_hash_hex".to_owned(),
            ));
        }
        if head.causal_seq > 1 && head.prev_head_hash_hex.is_none() {
            return Err(CoordError::CausalChainBroken(format!(
                "causal_seq {} missing prev_head_hash_hex",
                head.causal_seq
            )));
        }

        let key = (
            head.mailbox_id.clone(),
            head.sender_node_id.as_str().to_owned(),
            head.sender_pubkey_hex.clone(),
        );
        let hashes = self.seen.entry(key.clone()).or_default();
        let prevs = self.prev_links.entry(key).or_default();

        // 1. Direct same-seq equivocation check.
        if let Some(existing) = hashes.get(&head.causal_seq) {
            if existing != &head.head_hash_hex {
                return Err(CoordError::EquivocationDetected {
                    sender_node_id: head.sender_node_id.as_str().to_owned(),
                    causal_seq: head.causal_seq,
                    existing_head_hash: existing.clone(),
                    conflicting_head_hash: head.head_hash_hex.clone(),
                });
            }
            return Ok(());
        }

        // 2. Check backward link against known `causal_seq - 1`.
        if head.causal_seq > 1
            && let Some(prev_known) = hashes.get(&(head.causal_seq - 1))
            && head.prev_head_hash_hex.as_deref() != Some(prev_known.as_str())
        {
            return Err(CoordError::EquivocationDetected {
                sender_node_id: head.sender_node_id.as_str().to_owned(),
                causal_seq: head.causal_seq - 1,
                existing_head_hash: prev_known.clone(),
                conflicting_head_hash: head.prev_head_hash_hex.clone().unwrap_or_default(),
            });
        }

        // 3. Check forward link against already-known `causal_seq + 1` (if out-of-order).
        if let Some(Some(next_expected_prev)) = prevs.get(&(head.causal_seq + 1))
            && next_expected_prev != &head.head_hash_hex
        {
            return Err(CoordError::EquivocationDetected {
                sender_node_id: head.sender_node_id.as_str().to_owned(),
                causal_seq: head.causal_seq,
                existing_head_hash: next_expected_prev.clone(),
                conflicting_head_hash: head.head_hash_hex.clone(),
            });
        }

        hashes.insert(head.causal_seq, head.head_hash_hex.clone());
        prevs.insert(head.causal_seq, head.prev_head_hash_hex.clone());
        Ok(())
    }

    /// Return the latest verified `(causal_seq, head_hash_hex)` for `(mailbox_id, sender_node_id)`.
    pub fn latest_head(&self, mailbox_id: &str, sender_node_id: &PeerId) -> Option<(u64, &str)> {
        self.seen
            .iter()
            .filter(|((m, id, _), _)| m == mailbox_id && id == sender_node_id.as_str())
            .filter_map(|(_, seqs)| {
                seqs.iter()
                    .next_back()
                    .map(|(seq, hash)| (*seq, hash.as_str()))
            })
            .max_by_key(|(seq, _)| *seq)
    }

    /// Return the latest verified `(causal_seq, head_hash_hex)` for a specific pinned public key.
    pub fn latest_head_for_pubkey(
        &self,
        mailbox_id: &str,
        sender_node_id: &PeerId,
        sender_pubkey_hex: &str,
    ) -> Option<(u64, &str)> {
        self.seen
            .get(&(
                mailbox_id.to_owned(),
                sender_node_id.as_str().to_owned(),
                sender_pubkey_hex.to_owned(),
            ))?
            .iter()
            .next_back()
            .map(|(seq, hash)| (*seq, hash.as_str()))
    }
}

// ============================================================================
// Bounded Server-Side Mailbox Store + Pure-Rust Atomic File Persistence
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedMailboxSnapshot {
    version: u32,
    mailboxes: BTreeMap<String, PersistedMailboxBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedMailboxBucket {
    next_server_seq: u64,
    envelopes: Vec<StoredMailboxEnvelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    envelopes_v2: Vec<StoredMailboxEnvelopeV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    write_claim_hash_hex: Option<String>,
}

struct TrackedMailboxEnvelope {
    stored: StoredMailboxItem,
    sender_client_key: Option<String>,
}

struct MailboxBucket {
    next_server_seq: u64,
    envelopes: VecDeque<TrackedMailboxEnvelope>,
    total_bytes: usize,
    owner_client_key: Option<String>,
    write_claim_hash: Option<[u8; 32]>,
    notify: Arc<Notify>,
    broadcast: broadcast::Sender<StoredMailboxItem>,
    broadcast_v1: broadcast::Sender<StoredMailboxEnvelope>,
}

impl MailboxBucket {
    fn new(broadcast_capacity: usize) -> Self {
        let cap = broadcast_capacity.clamp(16, 64);
        let (broadcast, _) = broadcast::channel(cap);
        let (broadcast_v1, _) = broadcast::channel(cap);
        Self {
            next_server_seq: 1,
            envelopes: VecDeque::new(),
            total_bytes: 0,
            owner_client_key: None,
            write_claim_hash: None,
            notify: Arc::new(Notify::new()),
            broadcast,
            broadcast_v1,
        }
    }

    fn latest_server_seq(&self) -> u64 {
        self.next_server_seq.saturating_sub(1)
    }

    fn has_active_subscribers(&self) -> bool {
        self.broadcast.receiver_count() > 0 || self.broadcast_v1.receiver_count() > 0
    }
}

fn envelope_byte_size(env: &SealedMailboxEnvelope) -> usize {
    serde_json::to_vec(env)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

fn envelope_v2_byte_size(env: &SealedMailboxEnvelopeV2) -> usize {
    serde_json::to_vec(env)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

/// Bounded ring-buffer zero-knowledge mailbox store with optional pure-Rust atomic snapshot
/// persistence and instant WebSocket / HTTP long-poll notifications.
pub struct MailboxStore {
    limits: MailboxLimits,
    storage_path: Option<PathBuf>,
    mailboxes: BTreeMap<String, MailboxBucket>,
    total_bytes: usize,
}

impl MailboxStore {
    /// Create a new [`MailboxStore`], loading any existing durable snapshot at `storage_path`.
    pub fn open(
        limits: MailboxLimits,
        storage_path: Option<PathBuf>,
        now_ms: u64,
    ) -> CoordResult<Self> {
        let mut store = Self {
            limits,
            storage_path,
            mailboxes: BTreeMap::new(),
            total_bytes: 0,
        };
        if let Some(path) = store.storage_path.clone()
            && path.exists()
        {
            store.load_snapshot(&path, now_ms)?;
        }
        Ok(store)
    }

    fn load_snapshot(&mut self, path: &Path, now_ms: u64) -> CoordResult<()> {
        let bytes = fs::read(path)?;
        let snapshot: PersistedMailboxSnapshot = serde_json::from_slice(&bytes)
            .map_err(|e| CoordError::Serialization(format!("corrupt mailbox snapshot: {e}")))?;
        if snapshot.version != 1 {
            return Err(CoordError::Serialization(format!(
                "unsupported mailbox snapshot version {}",
                snapshot.version
            )));
        }
        let cap = self.broadcast_capacity();
        for (mailbox_id, persisted) in snapshot.mailboxes {
            let mut bucket = MailboxBucket::new(cap);
            bucket.next_server_seq = persisted.next_server_seq.max(1);
            if let Some(claim_hex) = persisted.write_claim_hash_hex
                && let Ok(bytes) = hex::decode(&claim_hex)
                && bytes.len() == 32
            {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                bucket.write_claim_hash = Some(arr);
            }
            let mut restored: Vec<StoredMailboxItem> = Vec::new();
            for stored in persisted.envelopes {
                if stored.envelope.expires_at_ms > now_ms {
                    restored.push(StoredMailboxItem::V1(stored));
                }
            }
            for stored in persisted.envelopes_v2 {
                if stored.envelope_v2.expires_at_ms > now_ms {
                    restored.push(StoredMailboxItem::V2(stored));
                }
            }
            restored.sort_by_key(StoredMailboxItem::server_seq);
            for item in restored {
                let sz = item.byte_size();
                bucket.total_bytes = bucket.total_bytes.saturating_add(sz);
                self.total_bytes = self.total_bytes.saturating_add(sz);
                bucket.envelopes.push_back(TrackedMailboxEnvelope {
                    stored: item,
                    sender_client_key: None,
                });
            }
            if !bucket.envelopes.is_empty() {
                self.mailboxes.insert(mailbox_id, bucket);
            }
        }
        Ok(())
    }

    /// Persist unexpired mailbox envelopes atomically using temp-file + sync + rename.
    fn persist_snapshot(&self, now_ms: u64) -> CoordResult<()> {
        let Some(path) = &self.storage_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut mailboxes = BTreeMap::new();
        for (id, bucket) in &self.mailboxes {
            let mut unexpired_v1 = Vec::new();
            let mut unexpired_v2 = Vec::new();
            for entry in &bucket.envelopes {
                if entry.stored.expires_at_ms() <= now_ms {
                    continue;
                }
                match &entry.stored {
                    StoredMailboxItem::V1(s) => unexpired_v1.push(s.clone()),
                    StoredMailboxItem::V2(s) => unexpired_v2.push(s.clone()),
                }
            }
            if !unexpired_v1.is_empty() || !unexpired_v2.is_empty() {
                mailboxes.insert(
                    id.clone(),
                    PersistedMailboxBucket {
                        next_server_seq: bucket.next_server_seq,
                        envelopes: unexpired_v1,
                        envelopes_v2: unexpired_v2,
                        write_claim_hash_hex: bucket.write_claim_hash.map(hex::encode),
                    },
                );
            }
        }
        let snapshot = PersistedMailboxSnapshot {
            version: 1,
            mailboxes,
        };
        let encoded =
            serde_json::to_vec(&snapshot).map_err(|e| CoordError::Serialization(e.to_string()))?;

        let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    fn broadcast_capacity(&self) -> usize {
        self.limits.max_envelopes_per_mailbox.clamp(16, 64)
    }

    /// Evict all expired envelopes across all mailboxes while preserving empty buckets
    /// that still have active WebSocket or HTTP long-poll waiters attached.
    pub fn prune_expired(&mut self, now_ms: u64) {
        let mut empty_ids = Vec::new();
        for (id, bucket) in &mut self.mailboxes {
            let mut removed_bytes = 0usize;
            bucket.envelopes.retain(|entry| {
                if entry.stored.expires_at_ms() <= now_ms {
                    removed_bytes = removed_bytes.saturating_add(entry.stored.byte_size());
                    false
                } else {
                    true
                }
            });
            bucket.total_bytes = bucket.total_bytes.saturating_sub(removed_bytes);
            self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
            if bucket.envelopes.is_empty() {
                empty_ids.push(id.clone());
            }
        }
        for id in empty_ids {
            // Keep bucket if active WS subscribers OR HTTP long-poll waiters exist; otherwise remove.
            if let Some(bucket) = self.mailboxes.get(&id)
                && !bucket.has_active_subscribers()
                && Arc::strong_count(&bucket.notify) <= 1
            {
                self.mailboxes.remove(&id);
            }
        }
    }

    /// Push a sealed encrypted envelope into a bounded per-mailbox ring buffer.
    pub fn push(
        &mut self,
        mailbox_id: &str,
        envelope: SealedMailboxEnvelope,
        now_ms: u64,
    ) -> CoordResult<MailboxPushResponse> {
        self.push_with_context(mailbox_id, envelope, now_ms, None, None)
    }

    /// Push a sealed encrypted v1 envelope with per-client-key quota isolation and optional
    /// SHA-256 write-claim pinning (ADR 0029).
    pub fn push_with_context(
        &mut self,
        mailbox_id: &str,
        envelope: SealedMailboxEnvelope,
        now_ms: u64,
        client_key: Option<&str>,
        write_claim_hash: Option<[u8; 32]>,
    ) -> CoordResult<MailboxPushResponse> {
        self.push_item_with_context(
            mailbox_id,
            MailboxEnvelopeInput::V1(envelope),
            now_ms,
            client_key,
            write_claim_hash,
        )
    }

    /// Push a sealed encrypted v2 envelope (padded + blinded head) with per-client-key quota
    /// isolation and optional SHA-256 write-claim pinning (ADR 0029).
    pub fn push_v2_with_context(
        &mut self,
        mailbox_id: &str,
        envelope: SealedMailboxEnvelopeV2,
        now_ms: u64,
        client_key: Option<&str>,
        write_claim_hash: Option<[u8; 32]>,
    ) -> CoordResult<MailboxPushResponse> {
        self.push_item_with_context(
            mailbox_id,
            MailboxEnvelopeInput::V2(envelope),
            now_ms,
            client_key,
            write_claim_hash,
        )
    }

    /// Push either a v1 or v2 sealed mailbox envelope with uniform multi-tenant isolation,
    /// write-claim pinning, ring-buffer eviction, WS broadcast, and atomic persistence (ADR 0029).
    ///
    /// Security invariant: NEVER evicts envelopes from unrelated mailboxes when global or
    /// per-client quotas are reached; fails closed with [`CoordError::QuotaExceeded`].
    pub fn push_item_with_context(
        &mut self,
        mailbox_id: &str,
        input: MailboxEnvelopeInput,
        now_ms: u64,
        client_key: Option<&str>,
        write_claim_hash: Option<[u8; 32]>,
    ) -> CoordResult<MailboxPushResponse> {
        validate_mailbox_id(mailbox_id)?;
        let (env_mailbox_id, expires_at_ms, env_size) = match &input {
            MailboxEnvelopeInput::V1(env) => (
                env.mailbox_id.as_str(),
                env.expires_at_ms,
                envelope_byte_size(env),
            ),
            MailboxEnvelopeInput::V2(env) => {
                if env.version != 2 {
                    return Err(CoordError::InvalidInput(format!(
                        "unsupported SealedMailboxEnvelopeV2 version: {}",
                        env.version
                    )));
                }
                if env.blinded_head.mailbox_id != mailbox_id {
                    return Err(CoordError::InvalidInput(
                        "envelope_v2 blinded_head mailbox_id does not match route mailbox_id"
                            .to_owned(),
                    ));
                }
                (
                    env.mailbox_id.as_str(),
                    env.expires_at_ms,
                    envelope_v2_byte_size(env),
                )
            }
        };
        if env_mailbox_id != mailbox_id {
            return Err(CoordError::InvalidInput(
                "envelope mailbox_id does not match route mailbox_id".to_owned(),
            ));
        }
        if expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms,
                now_ms,
            });
        }
        let max_expiry = now_ms.saturating_add(self.limits.max_ttl_ms);
        if expires_at_ms > max_expiry {
            return Err(CoordError::QuotaExceeded(format!(
                "envelope TTL exceeds coordinator max_ttl_ms ({} ms)",
                self.limits.max_ttl_ms
            )));
        }
        if env_size > self.limits.max_envelope_bytes
            || env_size > self.limits.max_bytes_per_mailbox
            || env_size > self.limits.max_total_bytes
        {
            return Err(CoordError::PayloadTooLarge);
        }

        self.prune_expired(now_ms);

        // 1. Verify pinned write-claim hash (constant-time) if mailbox already has one.
        if let Some(existing) = self.mailboxes.get(mailbox_id)
            && let Some(pinned) = existing.write_claim_hash
        {
            let Some(presented) = write_claim_hash else {
                return Err(CoordError::Unauthorized(
                    "mailbox requires pinned write-claim token".to_owned(),
                ));
            };
            if !constant_time_eq(&pinned, &presented) {
                return Err(CoordError::Unauthorized(
                    "mailbox write-claim token mismatch".to_owned(),
                ));
            }
        }

        // 2. Enforce global and per-client mailbox count caps.
        let is_new_mailbox = !self.mailboxes.contains_key(mailbox_id);
        let needs_client_ownership = self
            .mailboxes
            .get(mailbox_id)
            .is_none_or(|b| b.owner_client_key.is_none());
        if is_new_mailbox && self.mailboxes.len() >= self.limits.max_mailboxes {
            return Err(CoordError::QuotaExceeded(
                "coordinator max_mailboxes quota reached".to_owned(),
            ));
        }
        if needs_client_ownership && let Some(ck) = client_key {
            let owned_count = self
                .mailboxes
                .values()
                .filter(|b| b.owner_client_key.as_deref() == Some(ck))
                .count();
            if owned_count >= self.limits.max_mailboxes_per_client {
                return Err(CoordError::QuotaExceeded(
                    "per-client max_mailboxes_per_client quota reached".to_owned(),
                ));
            }
        }

        // 3. Dry-run per-mailbox ring-buffer eviction to compute net bytes before mutating.
        let (self_evict_bytes, self_evict_bytes_for_ck) =
            if let Some(bucket) = self.mailboxes.get(mailbox_id) {
                let mut rem_count = bucket.envelopes.len();
                let mut rem_bytes = bucket.total_bytes;
                let mut evicted_bytes = 0usize;
                let mut evicted_for_ck = 0usize;
                for item in &bucket.envelopes {
                    if rem_count < self.limits.max_envelopes_per_mailbox
                        && rem_bytes.saturating_add(env_size) <= self.limits.max_bytes_per_mailbox
                    {
                        break;
                    }
                    let sz = item.stored.byte_size();
                    rem_count = rem_count.saturating_sub(1);
                    rem_bytes = rem_bytes.saturating_sub(sz);
                    evicted_bytes = evicted_bytes.saturating_add(sz);
                    if let Some(ck) = client_key
                        && item.sender_client_key.as_deref() == Some(ck)
                    {
                        evicted_for_ck = evicted_for_ck.saturating_add(sz);
                    }
                }
                (evicted_bytes, evicted_for_ck)
            } else {
                (0, 0)
            };

        // 4. Fail-closed global total byte cap — NEVER evict other tenants' mailboxes!
        if self
            .total_bytes
            .saturating_sub(self_evict_bytes)
            .saturating_add(env_size)
            > self.limits.max_total_bytes
        {
            return Err(CoordError::QuotaExceeded(
                "coordinator max_total_bytes quota reached; cross-tenant eviction refused"
                    .to_owned(),
            ));
        }

        // 5. Fail-closed per-client-key total byte cap.
        if let Some(ck) = client_key {
            let client_bytes: usize = self
                .mailboxes
                .values()
                .flat_map(|b| b.envelopes.iter())
                .filter(|e| e.sender_client_key.as_deref() == Some(ck))
                .map(|e| e.stored.byte_size())
                .sum();
            if client_bytes
                .saturating_sub(self_evict_bytes_for_ck)
                .saturating_add(env_size)
                > self.limits.max_bytes_per_client
            {
                return Err(CoordError::QuotaExceeded(
                    "per-client max_bytes_per_client quota reached".to_owned(),
                ));
            }
        }

        // 6. Apply per-mailbox ring-buffer eviction on the target mailbox ONLY.
        let broadcast_cap = self.broadcast_capacity();
        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| MailboxBucket::new(broadcast_cap));
        if bucket.owner_client_key.is_none()
            && let Some(ck) = client_key
        {
            bucket.owner_client_key = Some(ck.to_owned());
        }
        if bucket.write_claim_hash.is_none()
            && bucket.envelopes.is_empty()
            && let Some(claim) = write_claim_hash
        {
            bucket.write_claim_hash = Some(claim);
        }

        while bucket.envelopes.len() >= self.limits.max_envelopes_per_mailbox
            || bucket.total_bytes.saturating_add(env_size) > self.limits.max_bytes_per_mailbox
        {
            if let Some(evicted) = bucket.envelopes.pop_front() {
                let evicted_sz = evicted.stored.byte_size();
                bucket.total_bytes = bucket.total_bytes.saturating_sub(evicted_sz);
                self.total_bytes = self.total_bytes.saturating_sub(evicted_sz);
            } else {
                break;
            }
        }

        let server_seq = bucket.next_server_seq;
        bucket.next_server_seq += 1;

        let stored_item = match input {
            MailboxEnvelopeInput::V1(mut envelope) => {
                envelope.mailbox_id = mailbox_id.to_owned();
                let s = StoredMailboxEnvelope {
                    server_seq,
                    received_at_ms: now_ms,
                    envelope,
                };
                let _ = bucket.broadcast_v1.send(s.clone());
                StoredMailboxItem::V1(s)
            }
            MailboxEnvelopeInput::V2(mut envelope_v2) => {
                envelope_v2.mailbox_id = mailbox_id.to_owned();
                StoredMailboxItem::V2(StoredMailboxEnvelopeV2 {
                    server_seq,
                    received_at_ms: now_ms,
                    envelope_v2,
                })
            }
        };
        bucket.envelopes.push_back(TrackedMailboxEnvelope {
            stored: stored_item.clone(),
            sender_client_key: client_key.map(str::to_owned),
        });
        bucket.total_bytes = bucket.total_bytes.saturating_add(env_size);
        self.total_bytes = self.total_bytes.saturating_add(env_size);

        let _ = bucket.broadcast.send(stored_item);
        bucket.notify.notify_waiters();

        self.persist_snapshot(now_ms)?;

        Ok(MailboxPushResponse {
            mailbox_id: mailbox_id.to_owned(),
            server_seq,
            expires_at_ms,
        })
    }

    /// Poll all unexpired envelopes with `server_seq > after_seq`, enforcing `max_mailboxes` and
    /// `max_mailboxes_per_client` when `create_waiter` allocates a new waiter-only bucket.
    pub fn poll_with_waiter_for_client(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
        create_waiter: bool,
        client_key: Option<&str>,
    ) -> CoordResult<(MailboxPollResponse, Option<Arc<Notify>>)> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        let is_new = !self.mailboxes.contains_key(mailbox_id);
        if is_new {
            if !create_waiter {
                return Ok((
                    MailboxPollResponse {
                        mailbox_id: mailbox_id.to_owned(),
                        latest_server_seq: 0,
                        envelopes: Vec::new(),
                        envelopes_v2: Vec::new(),
                    },
                    None,
                ));
            }
            if self.mailboxes.len() >= self.limits.max_mailboxes {
                return Err(CoordError::QuotaExceeded(
                    "coordinator max_mailboxes quota reached".to_owned(),
                ));
            }
            if let Some(ck) = client_key {
                let owned_count = self
                    .mailboxes
                    .values()
                    .filter(|b| b.owner_client_key.as_deref() == Some(ck))
                    .count();
                if owned_count >= self.limits.max_mailboxes_per_client {
                    return Err(CoordError::QuotaExceeded(
                        "per-client max_mailboxes_per_client quota reached".to_owned(),
                    ));
                }
            }
        }
        let broadcast_cap = self.broadcast_capacity();
        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| {
                let mut b = MailboxBucket::new(broadcast_cap);
                if let Some(ck) = client_key {
                    b.owner_client_key = Some(ck.to_owned());
                }
                b
            });
        let mut envelopes = Vec::new();
        let mut envelopes_v2 = Vec::new();
        for entry in &bucket.envelopes {
            if entry.stored.server_seq() <= after_seq || entry.stored.expires_at_ms() <= now_ms {
                continue;
            }
            match &entry.stored {
                StoredMailboxItem::V1(s) => envelopes.push(s.clone()),
                StoredMailboxItem::V2(s) => envelopes_v2.push(s.clone()),
            }
        }
        let resp = MailboxPollResponse {
            mailbox_id: mailbox_id.to_owned(),
            latest_server_seq: bucket.latest_server_seq(),
            envelopes,
            envelopes_v2,
        };
        let notify = create_waiter.then(|| Arc::clone(&bucket.notify));
        Ok((resp, notify))
    }

    /// Poll all unexpired envelopes with `server_seq > after_seq` (without per-client tracking).
    pub fn poll_with_waiter(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
        create_waiter: bool,
    ) -> CoordResult<(MailboxPollResponse, Option<Arc<Notify>>)> {
        self.poll_with_waiter_for_client(mailbox_id, after_seq, now_ms, create_waiter, None)
    }

    /// Convenience wrapper polling with waiter registration enabled.
    pub fn poll(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
    ) -> CoordResult<(MailboxPollResponse, Arc<Notify>)> {
        let (resp, notify) = self.poll_with_waiter(mailbox_id, after_seq, now_ms, true)?;
        Ok((resp, notify.expect("waiter notify created")))
    }

    /// Subscribe to a mailbox for WebSocket live delivery, returning backlog (`server_seq > after_seq`)
    /// plus a live broadcast receiver. Enforces both `max_mailboxes` and `max_mailboxes_per_client`
    /// before inserting a new waiter bucket.
    /// Subscribe to a mailbox for WebSocket live delivery of both v1 and v2 items.
    pub fn subscribe_ws_items_for_client(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
        client_key: Option<&str>,
    ) -> CoordResult<(
        Vec<StoredMailboxItem>,
        broadcast::Receiver<StoredMailboxItem>,
    )> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        if !self.mailboxes.contains_key(mailbox_id) {
            if self.mailboxes.len() >= self.limits.max_mailboxes {
                return Err(CoordError::QuotaExceeded(
                    "coordinator max_mailboxes quota reached".to_owned(),
                ));
            }
            if let Some(ck) = client_key {
                let owned_count = self
                    .mailboxes
                    .values()
                    .filter(|b| b.owner_client_key.as_deref() == Some(ck))
                    .count();
                if owned_count >= self.limits.max_mailboxes_per_client {
                    return Err(CoordError::QuotaExceeded(
                        "per-client max_mailboxes_per_client quota reached".to_owned(),
                    ));
                }
            }
        }
        let broadcast_cap = self.broadcast_capacity();
        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| {
                let mut b = MailboxBucket::new(broadcast_cap);
                if let Some(ck) = client_key {
                    b.owner_client_key = Some(ck.to_owned());
                }
                b
            });
        let rx = bucket.broadcast.subscribe();
        let backlog: Vec<StoredMailboxItem> = bucket
            .envelopes
            .iter()
            .filter(|e| e.stored.server_seq() > after_seq && e.stored.expires_at_ms() > now_ms)
            .map(|e| e.stored.clone())
            .collect();
        Ok((backlog, rx))
    }

    pub fn subscribe_ws_for_client(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
        client_key: Option<&str>,
    ) -> CoordResult<(
        Vec<StoredMailboxEnvelope>,
        broadcast::Receiver<StoredMailboxEnvelope>,
    )> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        if !self.mailboxes.contains_key(mailbox_id) {
            if self.mailboxes.len() >= self.limits.max_mailboxes {
                return Err(CoordError::QuotaExceeded(
                    "coordinator max_mailboxes quota reached".to_owned(),
                ));
            }
            if let Some(ck) = client_key {
                let owned_count = self
                    .mailboxes
                    .values()
                    .filter(|b| b.owner_client_key.as_deref() == Some(ck))
                    .count();
                if owned_count >= self.limits.max_mailboxes_per_client {
                    return Err(CoordError::QuotaExceeded(
                        "per-client max_mailboxes_per_client quota reached".to_owned(),
                    ));
                }
            }
        }
        let broadcast_cap = self.broadcast_capacity();
        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| {
                let mut b = MailboxBucket::new(broadcast_cap);
                if let Some(ck) = client_key {
                    b.owner_client_key = Some(ck.to_owned());
                }
                b
            });
        let rx = bucket.broadcast_v1.subscribe();
        let backlog: Vec<StoredMailboxEnvelope> = bucket
            .envelopes
            .iter()
            .filter(|e| e.stored.server_seq() > after_seq && e.stored.expires_at_ms() > now_ms)
            .filter_map(|e| match &e.stored {
                StoredMailboxItem::V1(s) => Some(s.clone()),
                StoredMailboxItem::V2(_) => None,
            })
            .collect();
        Ok((backlog, rx))
    }

    /// Subscribe to a mailbox for WebSocket live delivery (without per-client tracking).
    pub fn subscribe_ws(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
    ) -> CoordResult<(
        Vec<StoredMailboxEnvelope>,
        broadcast::Receiver<StoredMailboxEnvelope>,
    )> {
        self.subscribe_ws_for_client(mailbox_id, after_seq, now_ms, None)
    }

    /// Return the latest [`SignedMailboxHead`] (v1) and [`BlindedMailboxHead`] (v2) per sender
    /// currently held in `mailbox_id`.
    pub fn heads(&mut self, mailbox_id: &str, now_ms: u64) -> CoordResult<MailboxHeadsResponse> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        let Some(bucket) = self.mailboxes.get(mailbox_id) else {
            return Ok(MailboxHeadsResponse {
                mailbox_id: mailbox_id.to_owned(),
                latest_server_seq: 0,
                heads: Vec::new(),
                blinded_heads: Vec::new(),
            });
        };
        let mut latest_by_sender: BTreeMap<String, SignedMailboxHead> = BTreeMap::new();
        let mut latest_blinded: BTreeMap<String, BlindedMailboxHead> = BTreeMap::new();
        for entry in &bucket.envelopes {
            if entry.stored.expires_at_ms() <= now_ms {
                continue;
            }
            match &entry.stored {
                StoredMailboxItem::V1(stored) => {
                    let head = &stored.envelope.signed_head;
                    let key = head.sender_node_id.as_str().to_owned();
                    let replace = latest_by_sender
                        .get(&key)
                        .map(|cur| head.causal_seq >= cur.causal_seq)
                        .unwrap_or(true);
                    if replace {
                        latest_by_sender.insert(key, head.clone());
                    }
                }
                StoredMailboxItem::V2(stored) => {
                    let head = &stored.envelope_v2.blinded_head;
                    let key = head.sender_tag.clone();
                    let replace = latest_blinded
                        .get(&key)
                        .map(|cur| head.causal_seq >= cur.causal_seq)
                        .unwrap_or(true);
                    if replace {
                        latest_blinded.insert(key, head.clone());
                    }
                }
            }
        }
        Ok(MailboxHeadsResponse {
            mailbox_id: mailbox_id.to_owned(),
            latest_server_seq: bucket.latest_server_seq(),
            heads: latest_by_sender.into_values().collect(),
            blinded_heads: latest_blinded.into_values().collect(),
        })
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn mailbox_count(&self) -> usize {
        self.mailboxes.len()
    }
}
