//! Zero-knowledge blinded encrypted mailbox with bounded ring-buffer storage, optional
//! pure-Rust atomic snapshot persistence, live WebSocket/long-poll wakeups, and
//! client-side anti-equivocation signed head-hash chain verification (ADR 0027).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, decode_base64, encode_base64, sha256_hex,
};
use epsilon_proto::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast};

use crate::config::MailboxLimits;
use crate::error::{CoordError, CoordResult};

const MAILBOX_ID_DOMAIN: &[u8] = b"eps-mbox-id-v1";
const MAILBOX_AAD_DOMAIN: &[u8] = b"eps-mbox-v1";
const MAILBOX_PAYLOAD_SIG_DOMAIN: &[u8] = b"eps-mbox-payload-v1";
const MAILBOX_HEAD_HASH_DOMAIN: &[u8] = b"eps-mbox-head-v1";
const MAILBOX_HEAD_SIG_DOMAIN: &[u8] = b"eps-mbox-head-sig-v1";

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

/// Server-sequenced wrapper around a [`SealedMailboxEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredMailboxEnvelope {
    pub server_seq: u64,
    pub received_at_ms: u64,
    pub envelope: SealedMailboxEnvelope,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxHeadsResponse {
    pub mailbox_id: String,
    pub latest_server_seq: u64,
    pub heads: Vec<SignedMailboxHead>,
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
}

struct MailboxBucket {
    next_server_seq: u64,
    envelopes: VecDeque<StoredMailboxEnvelope>,
    total_bytes: usize,
    notify: Arc<Notify>,
    broadcast: broadcast::Sender<StoredMailboxEnvelope>,
}

impl MailboxBucket {
    fn new(broadcast_capacity: usize) -> Self {
        let (broadcast, _) = broadcast::channel(broadcast_capacity.clamp(16, 64));
        Self {
            next_server_seq: 1,
            envelopes: VecDeque::new(),
            total_bytes: 0,
            notify: Arc::new(Notify::new()),
            broadcast,
        }
    }

    fn latest_server_seq(&self) -> u64 {
        self.next_server_seq.saturating_sub(1)
    }
}

fn envelope_byte_size(env: &SealedMailboxEnvelope) -> usize {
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
            for stored in persisted.envelopes {
                if stored.envelope.expires_at_ms > now_ms {
                    let sz = envelope_byte_size(&stored.envelope);
                    bucket.total_bytes = bucket.total_bytes.saturating_add(sz);
                    self.total_bytes = self.total_bytes.saturating_add(sz);
                    bucket.envelopes.push_back(stored);
                }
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
            let unexpired: Vec<StoredMailboxEnvelope> = bucket
                .envelopes
                .iter()
                .filter(|s| s.envelope.expires_at_ms > now_ms)
                .cloned()
                .collect();
            if !unexpired.is_empty() {
                mailboxes.insert(
                    id.clone(),
                    PersistedMailboxBucket {
                        next_server_seq: bucket.next_server_seq,
                        envelopes: unexpired,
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
            bucket.envelopes.retain(|s| {
                if s.envelope.expires_at_ms <= now_ms {
                    removed_bytes = removed_bytes.saturating_add(envelope_byte_size(&s.envelope));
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
                && bucket.broadcast.receiver_count() == 0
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
        mut envelope: SealedMailboxEnvelope,
        now_ms: u64,
    ) -> CoordResult<MailboxPushResponse> {
        validate_mailbox_id(mailbox_id)?;
        if envelope.mailbox_id != mailbox_id {
            return Err(CoordError::InvalidInput(
                "envelope mailbox_id does not match route mailbox_id".to_owned(),
            ));
        }
        if envelope.expires_at_ms <= now_ms {
            return Err(CoordError::Expired {
                expires_at_ms: envelope.expires_at_ms,
                now_ms,
            });
        }
        // Clamp TTL strictly to server cap (note: client signs expires_at_ms in AAD, so reject if > max_ttl_ms).
        let max_expiry = now_ms.saturating_add(self.limits.max_ttl_ms);
        if envelope.expires_at_ms > max_expiry {
            return Err(CoordError::QuotaExceeded(format!(
                "envelope TTL exceeds coordinator max_ttl_ms ({} ms)",
                self.limits.max_ttl_ms
            )));
        }

        let env_size = envelope_byte_size(&envelope);
        if env_size > self.limits.max_envelope_bytes
            || env_size > self.limits.max_bytes_per_mailbox
            || env_size > self.limits.max_total_bytes
        {
            return Err(CoordError::PayloadTooLarge);
        }

        self.prune_expired(now_ms);

        // Enforce global mailbox count cap if creating a new mailbox.
        if !self.mailboxes.contains_key(mailbox_id)
            && self.mailboxes.len() >= self.limits.max_mailboxes
        {
            return Err(CoordError::QuotaExceeded(
                "coordinator max_mailboxes quota reached".to_owned(),
            ));
        }

        let broadcast_cap = self.broadcast_capacity();
        // Evict oldest items in target ring-buffer if per-mailbox count or byte cap would be exceeded.
        {
            let bucket = self
                .mailboxes
                .entry(mailbox_id.to_owned())
                .or_insert_with(|| MailboxBucket::new(broadcast_cap));
            while bucket.envelopes.len() >= self.limits.max_envelopes_per_mailbox
                || bucket.total_bytes.saturating_add(env_size) > self.limits.max_bytes_per_mailbox
            {
                if let Some(evicted) = bucket.envelopes.pop_front() {
                    let evicted_sz = envelope_byte_size(&evicted.envelope);
                    bucket.total_bytes = bucket.total_bytes.saturating_sub(evicted_sz);
                    self.total_bytes = self.total_bytes.saturating_sub(evicted_sz);
                } else {
                    break;
                }
            }
        }

        // Enforce global total byte cap strictly by evicting oldest envelopes across mailboxes.
        while self.total_bytes.saturating_add(env_size) > self.limits.max_total_bytes {
            let oldest_mbox = self
                .mailboxes
                .iter()
                .filter_map(|(id, b)| b.envelopes.front().map(|e| (e.received_at_ms, id.clone())))
                .min_by_key(|(ts, _)| *ts)
                .map(|(_, id)| id);
            let Some(victim_id) = oldest_mbox else {
                return Err(CoordError::QuotaExceeded(
                    "coordinator max_total_bytes quota reached".to_owned(),
                ));
            };
            if let Some(victim) = self.mailboxes.get_mut(&victim_id)
                && let Some(evicted) = victim.envelopes.pop_front()
            {
                let evicted_sz = envelope_byte_size(&evicted.envelope);
                victim.total_bytes = victim.total_bytes.saturating_sub(evicted_sz);
                self.total_bytes = self.total_bytes.saturating_sub(evicted_sz);
            }
        }

        let expires_at_ms = envelope.expires_at_ms;
        // Clear nothing in envelope; store verbatim opaque bytes.
        envelope.mailbox_id = mailbox_id.to_owned();

        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| MailboxBucket::new(broadcast_cap));
        let server_seq = bucket.next_server_seq;
        bucket.next_server_seq += 1;

        let stored = StoredMailboxEnvelope {
            server_seq,
            received_at_ms: now_ms,
            envelope,
        };
        bucket.envelopes.push_back(stored.clone());
        bucket.total_bytes = bucket.total_bytes.saturating_add(env_size);
        self.total_bytes = self.total_bytes.saturating_add(env_size);

        let _ = bucket.broadcast.send(stored);
        bucket.notify.notify_waiters();

        self.persist_snapshot(now_ms)?;

        Ok(MailboxPushResponse {
            mailbox_id: mailbox_id.to_owned(),
            server_seq,
            expires_at_ms,
        })
    }

    /// Poll all unexpired envelopes with `server_seq > after_seq`.
    ///
    /// When `create_waiter` is `false` (non-waiting poll), absent mailboxes return an empty
    /// response without allocating any bucket. When `create_waiter` is `true` (long-poll),
    /// `max_mailboxes` is strictly enforced before creating a waiter bucket.
    pub fn poll_with_waiter(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
        create_waiter: bool,
    ) -> CoordResult<(MailboxPollResponse, Option<Arc<Notify>>)> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        if !self.mailboxes.contains_key(mailbox_id) {
            if !create_waiter {
                return Ok((
                    MailboxPollResponse {
                        mailbox_id: mailbox_id.to_owned(),
                        latest_server_seq: 0,
                        envelopes: Vec::new(),
                    },
                    None,
                ));
            }
            if self.mailboxes.len() >= self.limits.max_mailboxes {
                return Err(CoordError::QuotaExceeded(
                    "coordinator max_mailboxes quota reached".to_owned(),
                ));
            }
        }
        let broadcast_cap = self.broadcast_capacity();
        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| MailboxBucket::new(broadcast_cap));
        let envelopes: Vec<StoredMailboxEnvelope> = bucket
            .envelopes
            .iter()
            .filter(|s| s.server_seq > after_seq && s.envelope.expires_at_ms > now_ms)
            .cloned()
            .collect();
        let resp = MailboxPollResponse {
            mailbox_id: mailbox_id.to_owned(),
            latest_server_seq: bucket.latest_server_seq(),
            envelopes,
        };
        let notify = create_waiter.then(|| Arc::clone(&bucket.notify));
        Ok((resp, notify))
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
    /// plus a live broadcast receiver. Enforces `max_mailboxes` before inserting a new bucket.
    pub fn subscribe_ws(
        &mut self,
        mailbox_id: &str,
        after_seq: u64,
        now_ms: u64,
    ) -> CoordResult<(
        Vec<StoredMailboxEnvelope>,
        broadcast::Receiver<StoredMailboxEnvelope>,
    )> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        if !self.mailboxes.contains_key(mailbox_id)
            && self.mailboxes.len() >= self.limits.max_mailboxes
        {
            return Err(CoordError::QuotaExceeded(
                "coordinator max_mailboxes quota reached".to_owned(),
            ));
        }
        let broadcast_cap = self.broadcast_capacity();
        let bucket = self
            .mailboxes
            .entry(mailbox_id.to_owned())
            .or_insert_with(|| MailboxBucket::new(broadcast_cap));
        let rx = bucket.broadcast.subscribe();
        let backlog: Vec<StoredMailboxEnvelope> = bucket
            .envelopes
            .iter()
            .filter(|s| s.server_seq > after_seq && s.envelope.expires_at_ms > now_ms)
            .cloned()
            .collect();
        Ok((backlog, rx))
    }

    /// Return the latest [`SignedMailboxHead`] per sender currently held in `mailbox_id`.
    pub fn heads(&mut self, mailbox_id: &str, now_ms: u64) -> CoordResult<MailboxHeadsResponse> {
        validate_mailbox_id(mailbox_id)?;
        self.prune_expired(now_ms);
        let Some(bucket) = self.mailboxes.get(mailbox_id) else {
            return Ok(MailboxHeadsResponse {
                mailbox_id: mailbox_id.to_owned(),
                latest_server_seq: 0,
                heads: Vec::new(),
            });
        };
        let mut latest_by_sender: BTreeMap<String, SignedMailboxHead> = BTreeMap::new();
        for stored in &bucket.envelopes {
            if stored.envelope.expires_at_ms <= now_ms {
                continue;
            }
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
        Ok(MailboxHeadsResponse {
            mailbox_id: mailbox_id.to_owned(),
            latest_server_seq: bucket.latest_server_seq(),
            heads: latest_by_sender.into_values().collect(),
        })
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn mailbox_count(&self) -> usize {
        self.mailboxes.len()
    }
}
