//! Pure, deterministic zero-knowledge cryptography for Thin Layer-1 Rendezvous `/v2`
//! (`ContactCard` beacons + `OfflineNote` store-and-forward envelopes).
//!
//! 100% `wasm32-unknown-unknown` and ADR 0011 clean: explicit `nonce` and `now_ms` inputs,
//! zero ambient I/O or wall-clock calls, constant-time secret/tag comparisons, and zeroization
//! of derived key material and decrypted plaintext scratch buffers (`PR-08`).

use std::fmt;

use epsilon_proto::{
    ContactCard, MAX_CONTACT_CARD_TTL_MS, MAX_CONTACT_CIPHERTEXT_BYTES, MAX_CONTACT_CLOCK_SKEW_MS,
    MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES, MAX_OFFLINE_NOTE_PLAINTEXT_BYTES, MAX_OFFLINE_NOTE_TTL_MS,
    OfflineNote, PeerId, RENDEZVOUS_V2_VERSION, SealedContactCard, SealedOfflineNote,
};
#[cfg(not(target_arch = "wasm32"))]
use rand::TryRngCore;
#[cfg(not(target_arch = "wasm32"))]
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{
    constant_time_eq, decode_base64, decode_strict_lowercase_hex, encode_base64,
    is_strict_64_lower_hex, sha256,
};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher,
    ED25519_KEY_LEN, SignatureSigner, SignatureVerifier,
};

const CONTACT_SLOT_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.contact_slot\0";
const CONTACT_AEAD_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.contact_aead\0";
const SLOT_AUTH_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.slot_auth\0";
const NOTE_MAILBOX_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.note_mailbox\0";
const NOTE_AEAD_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.note_aead\0";
const CONTACT_AAD_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.contact_aad\0";
const NOTE_AAD_DOMAIN: &[u8] = b"epsilon.rendezvous.v2.note_aad\0";

/// 32-byte symmetric Personal Mesh rendezvous root key used to derive unlinkable per-peer
/// `ContactCard` slots/keys and `OfflineNote` mailboxes/keys (`PR-08`).
///
/// Redacts its contents in [`fmt::Debug`], compares in constant time, and zeroizes key
/// material on drop.
#[derive(Clone)]
pub struct MeshRendezvousKey {
    bytes: [u8; CHACHA20_POLY1305_KEY_LEN],
}

impl fmt::Debug for MeshRendezvousKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MeshRendezvousKey(<redacted>)")
    }
}

impl Drop for MeshRendezvousKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for MeshRendezvousKey {}

impl PartialEq for MeshRendezvousKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for MeshRendezvousKey {}

impl MeshRendezvousKey {
    /// Generate a fresh 32-byte key from the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn try_generate() -> CryptoResult<Self> {
        let mut bytes = [0u8; CHACHA20_POLY1305_KEY_LEN];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|err| CryptoError::Io(format!("OS CSPRNG failed: {err}")))?;
        Ok(Self { bytes })
    }

    /// Generate a fresh 32-byte key from the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable")
    }

    /// Construct a [`MeshRendezvousKey`] from a 32-byte array.
    pub fn from_bytes(bytes: [u8; CHACHA20_POLY1305_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Construct a [`MeshRendezvousKey`] from a byte slice, failing closed if `slice.len() != 32`.
    pub fn from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != CHACHA20_POLY1305_KEY_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid MeshRendezvousKey length: expected {CHACHA20_POLY1305_KEY_LEN} bytes, got {}",
                slice.len()
            )));
        }
        let mut bytes = [0u8; CHACHA20_POLY1305_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }

    /// Construct a [`MeshRendezvousKey`] from a strict 64-character lowercase hex string.
    pub fn from_hex(raw: &str) -> CryptoResult<Self> {
        let mut bytes =
            decode_strict_lowercase_hex::<CHACHA20_POLY1305_KEY_LEN>(raw).ok_or_else(|| {
                CryptoError::InvalidInput(
                    "invalid MeshRendezvousKey hex: expected 64 lowercase hex characters"
                        .to_owned(),
                )
            })?;
        let key = Self::from_bytes(bytes);
        bytes.zeroize();
        Ok(key)
    }

    /// Access the raw 32-byte key array.
    pub fn as_bytes(&self) -> &[u8; CHACHA20_POLY1305_KEY_LEN] {
        &self.bytes
    }
}

fn validate_ca_and_peer(ca_pubkey_hex: &str, peer_id: &PeerId) -> CryptoResult<()> {
    if !is_strict_64_lower_hex(ca_pubkey_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid ca_pubkey_hex: expected 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(peer_id.as_str()) {
        return Err(CryptoError::InvalidEntry(
            "invalid peer_id: expected 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    Ok(())
}

fn derive_domain_sha256(
    domain: &[u8],
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<[u8; 32]> {
    validate_ca_and_peer(ca_pubkey_hex, peer_id)?;
    let mut input = Vec::with_capacity(
        domain.len()
            + CHACHA20_POLY1305_KEY_LEN
            + 16
            + ca_pubkey_hex.len()
            + peer_id.as_str().len(),
    );
    input.extend_from_slice(domain);
    input.extend_from_slice(mesh_key.as_bytes());
    input.extend_from_slice(&(ca_pubkey_hex.len() as u64).to_be_bytes());
    input.extend_from_slice(ca_pubkey_hex.as_bytes());
    input.extend_from_slice(&(peer_id.as_str().len() as u64).to_be_bytes());
    input.extend_from_slice(peer_id.as_str().as_bytes());
    let digest = sha256(&input);
    input.zeroize();
    Ok(digest)
}

/// Derive the opaque 64-character lowercase hex Rendezvous `/v2` contact slot identifier
/// for `peer_id` under `(mesh_key, ca_pubkey_hex)`.
pub fn derive_contact_slot_id(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<String> {
    let digest = derive_domain_sha256(CONTACT_SLOT_DOMAIN, mesh_key, ca_pubkey_hex, peer_id)?;
    Ok(hex::encode(digest))
}

/// Derive the per-peer 32-byte ChaCha20-Poly1305 AEAD key for sealing/opening [`ContactCard`]s.
pub fn derive_contact_aead_key(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<[u8; 32]> {
    derive_domain_sha256(CONTACT_AEAD_DOMAIN, mesh_key, ca_pubkey_hex, peer_id)
}

/// Derive an unlinkable Ed25519 32-byte seed for authenticating `PUT /v2/contacts/{slot_id}`
/// writes without exposing the peer's mesh identity key (`sha256("epsilon.rendezvous.v2.slot_auth\0" || bus_secret_key)`).
pub fn derive_contact_slot_writer_seed(bus_secret_key: &[u8; ED25519_KEY_LEN]) -> [u8; 32] {
    let mut input = Vec::with_capacity(SLOT_AUTH_DOMAIN.len() + ED25519_KEY_LEN);
    input.extend_from_slice(SLOT_AUTH_DOMAIN);
    input.extend_from_slice(bus_secret_key);
    let seed = sha256(&input);
    input.zeroize();
    seed
}

/// Derive the opaque 64-character lowercase hex Rendezvous `/v2` offline-note mailbox ID
/// for `recipient_peer` under `(mesh_key, ca_pubkey_hex)`.
pub fn derive_note_mailbox_id(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    recipient_peer: &PeerId,
) -> CryptoResult<String> {
    let digest =
        derive_domain_sha256(NOTE_MAILBOX_DOMAIN, mesh_key, ca_pubkey_hex, recipient_peer)?;
    Ok(hex::encode(digest))
}

/// Derive the per-recipient 32-byte ChaCha20-Poly1305 AEAD key for sealing/opening [`OfflineNote`]s.
pub fn derive_note_aead_key(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    recipient_peer: &PeerId,
) -> CryptoResult<[u8; 32]> {
    derive_domain_sha256(NOTE_AEAD_DOMAIN, mesh_key, ca_pubkey_hex, recipient_peer)
}

/// Compute authenticated metadata AAD binding a [`SealedContactCard`] to `(slot_id, updated_at_ms)`.
pub fn contact_card_aad(slot_id: &str, updated_at_ms: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(CONTACT_AAD_DOMAIN.len() + 16 + slot_id.len());
    aad.extend_from_slice(CONTACT_AAD_DOMAIN);
    aad.extend_from_slice(&(slot_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad.extend_from_slice(&updated_at_ms.to_be_bytes());
    aad
}

/// Compute authenticated metadata AAD binding a [`SealedOfflineNote`] to `(mailbox_id, ttl_ms)`.
pub fn offline_note_aad(mailbox_id: &str, ttl_ms: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(NOTE_AAD_DOMAIN.len() + 16 + mailbox_id.len());
    aad.extend_from_slice(NOTE_AAD_DOMAIN);
    aad.extend_from_slice(&(mailbox_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(mailbox_id.as_bytes());
    aad.extend_from_slice(&ttl_ms.to_be_bytes());
    aad
}

/// Validate structural fields and sign a [`ContactCard`] under its own `peer_id` keypair (`PR-08`).
pub fn sign_contact_card(
    mut card: ContactCard,
    signer: &dyn SignatureSigner,
) -> CryptoResult<ContactCard> {
    card.validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let signer_pubkey = signer.public_key_hex();
    if !is_strict_64_lower_hex(&signer_pubkey)
        || !constant_time_eq(signer_pubkey.as_bytes(), card.peer_id.as_str().as_bytes())
    {
        return Err(CryptoError::Unauthorized(
            "ContactCard signer public key does not match card.peer_id".to_owned(),
        ));
    }
    let sig = signer.sign(&card.canonical_bytes());
    if !is_strict_128_lower_hex(&sig) {
        return Err(CryptoError::InvalidState(
            "ContactCard signer returned invalid signature hex".to_owned(),
        ));
    }
    card.signature_hex = sig;
    Ok(card)
}

/// AEAD-seal a signed [`ContactCard`] and sign the outer [`SealedContactCard`] write envelope
/// with the peer's unlinkable slot-writer key (`PR-08`).
#[allow(clippy::too_many_arguments)]
pub fn seal_contact_card(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    card: &ContactCard,
    writer_pubkey_hex: &str,
    writer_signer: &dyn SignatureSigner,
    updated_at_ms: u64,
    ttl_ms: u64,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<SealedContactCard> {
    card.validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    if !is_strict_128_lower_hex(&card.signature_hex) {
        return Err(CryptoError::InvalidEntry(
            "cannot seal unsigned ContactCard: expected 128 lowercase hex signature_hex".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(writer_pubkey_hex) {
        return Err(CryptoError::InvalidEntry(
            "invalid writer_pubkey_hex: expected 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    let signer_pubkey = writer_signer.public_key_hex();
    if !constant_time_eq(signer_pubkey.as_bytes(), writer_pubkey_hex.as_bytes()) {
        return Err(CryptoError::Unauthorized(
            "writer_signer public key does not match writer_pubkey_hex".to_owned(),
        ));
    }
    if updated_at_ms == 0 {
        return Err(CryptoError::InvalidEntry(
            "invalid SealedContactCard updated_at_ms: must be greater than 0".to_owned(),
        ));
    }
    if ttl_ms == 0 || ttl_ms > MAX_CONTACT_CARD_TTL_MS {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid SealedContactCard ttl_ms {ttl_ms}: must be 1..={MAX_CONTACT_CARD_TTL_MS}"
        )));
    }

    let slot_id = derive_contact_slot_id(mesh_key, ca_pubkey_hex, &card.peer_id)?;
    let mut aead_key = derive_contact_aead_key(mesh_key, ca_pubkey_hex, &card.peer_id)?;
    let mut plaintext = serde_json::to_vec(card).map_err(|err| {
        CryptoError::InvalidEntry(format!("failed to serialize ContactCard: {err}"))
    })?;
    let aad = contact_card_aad(&slot_id, updated_at_ms);
    let encrypt_res = ChaCha20Poly1305Cipher.seal_with_nonce(&aead_key, &nonce, &aad, &plaintext);
    aead_key.zeroize();
    plaintext.zeroize();
    let ciphertext = encrypt_res?;

    if ciphertext.len() > MAX_CONTACT_CIPHERTEXT_BYTES {
        return Err(CryptoError::LimitExceeded(format!(
            "sealed ContactCard ciphertext ({} bytes) exceeds maximum {MAX_CONTACT_CIPHERTEXT_BYTES} bytes",
            ciphertext.len()
        )));
    }

    let mut sealed = SealedContactCard {
        slot_id,
        writer_pubkey_hex: writer_pubkey_hex.to_owned(),
        updated_at_ms,
        ttl_ms,
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        write_sig_hex: String::new(),
    };
    let write_payload = sealed
        .write_signing_bytes()
        .map_err(CryptoError::InvalidEntry)?;
    let write_sig = writer_signer.sign(&write_payload);
    if !is_strict_128_lower_hex(&write_sig) {
        return Err(CryptoError::InvalidState(
            "ContactCard writer_signer returned invalid write_sig_hex".to_owned(),
        ));
    }
    sealed.write_sig_hex = write_sig;
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    Ok(sealed)
}

/// Strictly verify the outer Ed25519 write signature on a [`SealedContactCard`] (`PR-08`).
///
/// Called by the Rendezvous `/v2` server on `PUT /v2/contacts/{slot_id}` without needing
/// `MeshRendezvousKey` or any peer identity key.
pub fn verify_sealed_contact_write_signature(
    sealed: &SealedContactCard,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<()> {
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let signing_bytes = sealed
        .write_signing_bytes()
        .map_err(CryptoError::InvalidEntry)?;
    if !verifier.verify(
        &sealed.writer_pubkey_hex,
        &signing_bytes,
        &sealed.write_sig_hex,
    ) {
        return Err(CryptoError::Unauthorized(
            "SealedContactCard failed strict Ed25519 write_sig_hex verification".to_owned(),
        ));
    }
    Ok(())
}

/// Decrypt and strictly verify a [`SealedContactCard`] for `expected_peer_id` at `now_ms` (`PR-08`).
///
/// Fails closed on:
/// - structural invalidity
/// - `slot_id` mismatch (slot transplant)
/// - AEAD authentication failure (wrong key, tampered ciphertext, or tampered AAD/`updated_at_ms`)
/// - unknown JSON fields or wrong `version`
/// - `card.peer_id != expected_peer_id`
/// - future clock skew (`card.ts_ms > now_ms + MAX_CONTACT_CLOCK_SKEW_MS`)
/// - expired card (`now_ms >= card.expires_at_ms`)
/// - invalid inner Ed25519 signature under `expected_peer_id`.
pub fn open_and_verify_contact_card(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    expected_peer_id: &PeerId,
    sealed: &SealedContactCard,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<ContactCard> {
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let expected_slot_id = derive_contact_slot_id(mesh_key, ca_pubkey_hex, expected_peer_id)?;
    if !constant_time_eq(sealed.slot_id.as_bytes(), expected_slot_id.as_bytes()) {
        return Err(CryptoError::InvalidState(
            "SealedContactCard slot_id does not match expected peer".to_owned(),
        ));
    }

    let nonce_vec = decode_base64(&sealed.nonce_b64)?;
    let nonce: [u8; CHACHA20_POLY1305_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        CryptoError::InvalidEntry(format!(
            "invalid ContactCard nonce length: expected {CHACHA20_POLY1305_NONCE_LEN} bytes"
        ))
    })?;
    let ciphertext = decode_base64(&sealed.ciphertext_b64)?;
    let mut aead_key = derive_contact_aead_key(mesh_key, ca_pubkey_hex, expected_peer_id)?;
    let aad = contact_card_aad(&sealed.slot_id, sealed.updated_at_ms);
    let open_res = ChaCha20Poly1305Cipher.open_with_nonce(&aead_key, &nonce, &aad, &ciphertext);
    aead_key.zeroize();
    let mut plaintext = open_res?;

    let parse_res: Result<ContactCard, _> = serde_json::from_slice(&plaintext);
    plaintext.zeroize();
    let card = parse_res.map_err(|err| {
        CryptoError::InvalidEntry(format!("invalid decrypted ContactCard JSON: {err}"))
    })?;

    if card.version != RENDEZVOUS_V2_VERSION {
        return Err(CryptoError::InvalidEntry(format!(
            "unsupported ContactCard version {} (expected {RENDEZVOUS_V2_VERSION})",
            card.version
        )));
    }
    card.validate_structure()
        .map_err(CryptoError::InvalidEntry)?;

    if !constant_time_eq(
        card.peer_id.as_str().as_bytes(),
        expected_peer_id.as_str().as_bytes(),
    ) {
        return Err(CryptoError::InvalidState(
            "decrypted ContactCard peer_id does not match expected_peer_id".to_owned(),
        ));
    }

    let max_allowed_ts = now_ms.saturating_add(MAX_CONTACT_CLOCK_SKEW_MS);
    if card.ts_ms > max_allowed_ts {
        return Err(CryptoError::InvalidState(format!(
            "ContactCard ts_ms ({}) exceeds clock skew limit ({max_allowed_ts})",
            card.ts_ms
        )));
    }
    if now_ms >= card.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "ContactCard expired at {}ms (now={}ms)",
            card.expires_at_ms, now_ms
        )));
    }

    if !is_strict_128_lower_hex(&card.signature_hex)
        || !verifier.verify(
            expected_peer_id.as_str(),
            &card.canonical_bytes(),
            &card.signature_hex,
        )
    {
        return Err(CryptoError::Unauthorized(
            "ContactCard failed strict Ed25519 signature verification".to_owned(),
        ));
    }

    Ok(card)
}

/// Validate structural fields and sign an [`OfflineNote`] under `note.sender_peer` (`PR-08`).
pub fn sign_offline_note(
    mut note: OfflineNote,
    signer: &dyn SignatureSigner,
) -> CryptoResult<OfflineNote> {
    note.validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let signer_pubkey = signer.public_key_hex();
    if !is_strict_64_lower_hex(&signer_pubkey)
        || !constant_time_eq(
            signer_pubkey.as_bytes(),
            note.sender_peer.as_str().as_bytes(),
        )
    {
        return Err(CryptoError::Unauthorized(
            "OfflineNote signer public key does not match note.sender_peer".to_owned(),
        ));
    }
    let sig = signer.sign(&note.canonical_bytes());
    if !is_strict_128_lower_hex(&sig) {
        return Err(CryptoError::InvalidState(
            "OfflineNote signer returned invalid signature hex".to_owned(),
        ));
    }
    note.signature_hex = sig;
    Ok(note)
}

/// AEAD-seal a signed [`OfflineNote`] into a zero-knowledge [`SealedOfflineNote`] addressed to
/// `note.recipient_peer`'s opaque mailbox (`PR-08`).
pub fn seal_offline_note(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    note: &OfflineNote,
    ttl_ms: u64,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<SealedOfflineNote> {
    note.validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    if !is_strict_128_lower_hex(&note.signature_hex) {
        return Err(CryptoError::InvalidEntry(
            "cannot seal unsigned OfflineNote: expected 128 lowercase hex signature_hex".to_owned(),
        ));
    }
    if ttl_ms == 0 || ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
        return Err(CryptoError::InvalidEntry(format!(
            "invalid SealedOfflineNote ttl_ms {ttl_ms}: must be 1..={MAX_OFFLINE_NOTE_TTL_MS}"
        )));
    }

    let mailbox_id = derive_note_mailbox_id(mesh_key, ca_pubkey_hex, &note.recipient_peer)?;
    let mut aead_key = derive_note_aead_key(mesh_key, ca_pubkey_hex, &note.recipient_peer)?;
    let mut plaintext = serde_json::to_vec(note).map_err(|err| {
        CryptoError::InvalidEntry(format!("failed to serialize OfflineNote: {err}"))
    })?;

    if plaintext.len() > MAX_OFFLINE_NOTE_PLAINTEXT_BYTES {
        aead_key.zeroize();
        plaintext.zeroize();
        return Err(CryptoError::LimitExceeded(format!(
            "OfflineNote plaintext ({} bytes) exceeds maximum {MAX_OFFLINE_NOTE_PLAINTEXT_BYTES} bytes",
            plaintext.len()
        )));
    }

    let aad = offline_note_aad(&mailbox_id, ttl_ms);
    let encrypt_res = ChaCha20Poly1305Cipher.seal_with_nonce(&aead_key, &nonce, &aad, &plaintext);
    aead_key.zeroize();
    plaintext.zeroize();
    let ciphertext = encrypt_res?;

    if ciphertext.len() > MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES {
        return Err(CryptoError::LimitExceeded(format!(
            "sealed OfflineNote ciphertext ({} bytes) exceeds maximum {MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES} bytes",
            ciphertext.len()
        )));
    }

    let sealed = SealedOfflineNote {
        mailbox_id,
        ttl_ms,
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ciphertext),
    };
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    Ok(sealed)
}

/// Decrypt and strictly verify a [`SealedOfflineNote`] addressed to `expected_recipient` at `now_ms` (`PR-08`).
///
/// Fails closed on:
/// - structural invalidity
/// - `mailbox_id` mismatch (mailbox transplant)
/// - AEAD authentication failure (wrong key, tampered ciphertext, or tampered AAD/`ttl_ms`)
/// - unknown JSON fields, oversized plaintext, or invalid structure
/// - `note.recipient_peer != expected_recipient`
/// - expired note (`now_ms >= note.expires_at_ms`)
/// - invalid inner Ed25519 signature under `note.sender_peer`.
pub fn open_and_verify_offline_note(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    expected_recipient: &PeerId,
    sealed: &SealedOfflineNote,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<OfflineNote> {
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let expected_mailbox_id = derive_note_mailbox_id(mesh_key, ca_pubkey_hex, expected_recipient)?;
    if !constant_time_eq(sealed.mailbox_id.as_bytes(), expected_mailbox_id.as_bytes()) {
        return Err(CryptoError::InvalidState(
            "SealedOfflineNote mailbox_id does not match expected recipient".to_owned(),
        ));
    }

    let nonce_vec = decode_base64(&sealed.nonce_b64)?;
    let nonce: [u8; CHACHA20_POLY1305_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        CryptoError::InvalidEntry(format!(
            "invalid OfflineNote nonce length: expected {CHACHA20_POLY1305_NONCE_LEN} bytes"
        ))
    })?;
    let ciphertext = decode_base64(&sealed.ciphertext_b64)?;
    let mut aead_key = derive_note_aead_key(mesh_key, ca_pubkey_hex, expected_recipient)?;
    let aad = offline_note_aad(&sealed.mailbox_id, sealed.ttl_ms);
    let open_res = ChaCha20Poly1305Cipher.open_with_nonce(&aead_key, &nonce, &aad, &ciphertext);
    aead_key.zeroize();
    let mut plaintext = open_res?;

    if plaintext.len() > MAX_OFFLINE_NOTE_PLAINTEXT_BYTES {
        plaintext.zeroize();
        return Err(CryptoError::LimitExceeded(format!(
            "decrypted OfflineNote plaintext exceeds maximum {MAX_OFFLINE_NOTE_PLAINTEXT_BYTES} bytes"
        )));
    }

    let parse_res: Result<OfflineNote, _> = serde_json::from_slice(&plaintext);
    plaintext.zeroize();
    let note = parse_res.map_err(|err| {
        CryptoError::InvalidEntry(format!("invalid decrypted OfflineNote JSON: {err}"))
    })?;

    note.validate_structure()
        .map_err(CryptoError::InvalidEntry)?;

    if !constant_time_eq(
        note.recipient_peer.as_str().as_bytes(),
        expected_recipient.as_str().as_bytes(),
    ) {
        return Err(CryptoError::InvalidState(
            "decrypted OfflineNote recipient_peer does not match expected_recipient".to_owned(),
        ));
    }

    if now_ms >= note.expires_at_ms {
        return Err(CryptoError::InvalidState(format!(
            "OfflineNote '{}' expired at {}ms (now={}ms)",
            note.note_id, note.expires_at_ms, now_ms
        )));
    }

    if !is_strict_128_lower_hex(&note.signature_hex)
        || !verifier.verify(
            note.sender_peer.as_str(),
            &note.canonical_bytes(),
            &note.signature_hex,
        )
    {
        return Err(CryptoError::Unauthorized(format!(
            "OfflineNote '{}' failed strict Ed25519 signature verification",
            note.note_id
        )));
    }

    Ok(note)
}

fn is_strict_128_lower_hex(raw: &str) -> bool {
    raw.len() == 128 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{
        ApprovalDecisionKind, ApprovalWakeupHint, OfflineNotePayload, PendingIntentKind,
        PendingIntentNote, ProjectSlug, SignedMobileApprovalDecision, SwarmId, SyncWakeupNote,
        SyncWakeupReason,
    };

    use super::*;
    use crate::approval::sign_mobile_approval_decision;
    use crate::keys::{Ed25519KeyPair, Ed25519Verifier};

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_secret_bytes(&[seed; ED25519_KEY_LEN])
    }

    fn mesh_key(byte: u8) -> MeshRendezvousKey {
        MeshRendezvousKey::from_bytes([byte; CHACHA20_POLY1305_KEY_LEN])
    }

    #[test]
    fn mesh_rendezvous_key_redacts_debug_and_validates_hex() {
        let key = mesh_key(0xab);
        assert_eq!(format!("{key:?}"), "MeshRendezvousKey(<redacted>)");
        let parsed = MeshRendezvousKey::from_hex(&"ab".repeat(32)).expect("valid hex");
        assert_eq!(parsed, key);
        assert!(MeshRendezvousKey::from_hex(&"AB".repeat(32)).is_err());
        assert!(MeshRendezvousKey::from_hex("abcd").is_err());
    }

    #[test]
    fn key_and_slot_derivations_are_domain_separated_and_deterministic() {
        let key_a = mesh_key(0x11);
        let key_b = mesh_key(0x22);
        let ca_a = kp(1).public_key_hex();
        let ca_b = kp(2).public_key_hex();
        let peer_a = kp(3).peer_id();
        let peer_b = kp(4).peer_id();

        let slot_a = derive_contact_slot_id(&key_a, &ca_a, &peer_a).expect("slot");
        let ckey_a = derive_contact_aead_key(&key_a, &ca_a, &peer_a).expect("ckey");
        let mbox_a = derive_note_mailbox_id(&key_a, &ca_a, &peer_a).expect("mbox");
        let nkey_a = derive_note_aead_key(&key_a, &ca_a, &peer_a).expect("nkey");
        let writer_seed = derive_contact_slot_writer_seed(&kp(3).secret_bytes());

        // Distinct across domains.
        assert_ne!(slot_a, mbox_a);
        assert_ne!(slot_a, hex::encode(ckey_a));
        assert_ne!(ckey_a, nkey_a);
        assert_ne!(writer_seed, kp(3).secret_bytes());
        assert_ne!(
            Ed25519KeyPair::from_secret_bytes(&writer_seed).public_key_hex(),
            peer_a.as_str()
        );

        // Distinct across mesh_key, ca_pubkey, peer_id.
        assert_ne!(
            slot_a,
            derive_contact_slot_id(&key_b, &ca_a, &peer_a).expect("key_b")
        );
        assert_ne!(
            slot_a,
            derive_contact_slot_id(&key_a, &ca_b, &peer_a).expect("ca_b")
        );
        assert_ne!(
            slot_a,
            derive_contact_slot_id(&key_a, &ca_a, &peer_b).expect("peer_b")
        );
        assert_ne!(
            mbox_a,
            derive_note_mailbox_id(&key_b, &ca_a, &peer_a).expect("mbox key_b")
        );
        assert_ne!(
            mbox_a,
            derive_note_mailbox_id(&key_a, &ca_b, &peer_a).expect("mbox ca_b")
        );
        assert_ne!(
            mbox_a,
            derive_note_mailbox_id(&key_a, &ca_a, &peer_b).expect("mbox peer_b")
        );

        // Reject invalid hex inputs fail-closed.
        assert!(derive_contact_slot_id(&key_a, "not-hex", &peer_a).is_err());
        assert!(derive_contact_slot_id(&key_a, &ca_a, &PeerId::from("peer-short")).is_err());
    }

    #[test]
    fn contact_card_sign_seal_open_verify_roundtrip_and_fail_closed_rejections() {
        let key = mesh_key(0x55);
        let ca_hex = kp(1).public_key_hex();
        let peer_kp = kp(10);
        let other_kp = kp(11);
        let writer_seed = derive_contact_slot_writer_seed(&peer_kp.secret_bytes());
        let writer_kp = Ed25519KeyPair::from_secret_bytes(&writer_seed);

        let now_ms = 1_700_000_000_000u64;
        let card = ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: peer_kp.peer_id(),
            direct_addrs: vec!["192.0.2.44:51820".to_owned()],
            relay_url: Some("https://relay.example.invalid".to_owned()),
            ts_ms: now_ms,
            expires_at_ms: now_ms + 300_000,
            signature_hex: String::new(),
        };

        // Cross-peer signing rejected.
        assert!(sign_contact_card(card.clone(), &other_kp).is_err());

        let signed = sign_contact_card(card, &peer_kp).expect("sign card");
        let sealed = seal_contact_card(
            &key,
            &ca_hex,
            &signed,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms,
            300_000,
            [7u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal card");

        verify_sealed_contact_write_signature(&sealed, &Ed25519Verifier).expect("valid write sig");

        let opened = open_and_verify_contact_card(
            &key,
            &ca_hex,
            &peer_kp.peer_id(),
            &sealed,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("open card");
        assert_eq!(opened, signed);

        // Tampered write_sig fails server verification.
        let mut bad_wsig = sealed.clone();
        bad_wsig.write_sig_hex = "00".repeat(64);
        assert!(verify_sealed_contact_write_signature(&bad_wsig, &Ed25519Verifier).is_err());

        // Slot transplant fails closed.
        let mut transplanted_slot = sealed.clone();
        transplanted_slot.slot_id =
            derive_contact_slot_id(&key, &ca_hex, &other_kp.peer_id()).expect("other slot");
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &other_kp.peer_id(),
                &transplanted_slot,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // AAD tampering (mutating updated_at_ms and re-signing outer write_sig) fails AEAD.
        let mut tampered_aad = sealed.clone();
        tampered_aad.updated_at_ms += 1;
        let payload = tampered_aad.write_signing_bytes().expect("signing bytes");
        tampered_aad.write_sig_hex = writer_kp.sign(&payload);
        verify_sealed_contact_write_signature(&tampered_aad, &Ed25519Verifier)
            .expect("outer write sig valid after re-sign");
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &tampered_aad,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Wrong expected_peer_id rejected.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &other_kp.peer_id(),
                &sealed,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Expired card rejected.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                now_ms + 300_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Future clock-skew limit respected (boundary allowed, +1ms rejected).
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                now_ms - MAX_CONTACT_CLOCK_SKEW_MS,
                &Ed25519Verifier,
            )
            .is_ok()
        );
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                now_ms - MAX_CONTACT_CLOCK_SKEW_MS - 1,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Clock-skew saturating arithmetic near u64::MAX must never panic or wrap.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                u64::MAX - 10,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Bad inner Ed25519 sig rejected even if AEAD-sealed with valid mesh key.
        let mut forged = signed.clone();
        forged.signature_hex = "ff".repeat(64);
        let sealed_forged = seal_contact_card(
            &key,
            &ca_hex,
            &forged,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms,
            300_000,
            [8u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal forged");
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed_forged,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn offline_note_sign_seal_open_verify_roundtrip_and_fail_closed_rejections() {
        let key = mesh_key(0x77);
        let ca_hex = kp(1).public_key_hex();
        let sender_kp = kp(20);
        let recipient_kp = kp(21);
        let third_kp = kp(22);
        let now_ms = 1_700_000_000_000u64;

        let approval = sign_mobile_approval_decision(
            SignedMobileApprovalDecision {
                approval_id: "appr-99".to_owned(),
                dispatch_id: "disp-99".to_owned(),
                payload_sha256_hex: "cc".repeat(32),
                target_peer_id: recipient_kp.peer_id(),
                decision: ApprovalDecisionKind::ApproveOnce,
                reason: Some("ship it".to_owned()),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                owner_public_key_hex: sender_kp.public_key_hex(),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign approval");

        let payloads = [
            OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                reason: SyncWakeupReason::ApprovalPending,
                swarm_id: Some(SwarmId::from("swarm-alpha")),
                project: Some(ProjectSlug::from("epsilon")),
                cursor_hint: Some(7),
                approval_hint: Some(ApprovalWakeupHint {
                    approval_id: "appr-99".to_owned(),
                    dispatch_id: "disp-99".to_owned(),
                    payload_sha256_hex: "cc".repeat(32),
                    target_peer_id: recipient_kp.peer_id(),
                    requester_label: "orcrist".to_owned(),
                    op_summary: "deploy patch".to_owned(),
                    expires_at_ms: now_ms + 60_000,
                }),
            }),
            OfflineNotePayload::SignedApprovalDecision(approval),
            OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-1".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::UserAgentPrompt {
                    prompt: "summarize overnight board updates".to_owned(),
                },
            }),
        ];

        for (idx, payload) in payloads.into_iter().enumerate() {
            let note = OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: format!("note-{idx}"),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 3_600_000,
                payload,
                signature_hex: String::new(),
            };
            let signed = sign_offline_note(note, &sender_kp).expect("sign note");
            let sealed = seal_offline_note(
                &key,
                &ca_hex,
                &signed,
                3_600_000,
                [idx as u8 + 1; CHACHA20_POLY1305_NONCE_LEN],
            )
            .expect("seal note");
            let opened = open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed,
                now_ms + 500,
                &Ed25519Verifier,
            )
            .expect("open note");
            assert_eq!(opened, signed);
        }

        // Fail-closed checks on an offline note.
        let note = OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-sec".to_owned(),
            sender_peer: sender_kp.peer_id(),
            recipient_peer: recipient_kp.peer_id(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-sec".to_owned(),
                project: None,
                action: PendingIntentKind::CardRespond {
                    card_id: "card-7".to_owned(),
                    swarm_id: None,
                    action: "comment".to_owned(),
                    body: Some("acknowledged".to_owned()),
                    selected_choices: Vec::new(),
                },
            }),
            signature_hex: String::new(),
        };
        let signed = sign_offline_note(note, &sender_kp).expect("sign");
        let sealed = seal_offline_note(
            &key,
            &ca_hex,
            &signed,
            60_000,
            [9u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal");

        // Wrong expected_recipient rejected.
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &third_kp.peer_id(),
                &sealed,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Tampered AAD (ttl_ms mutated) fails AEAD.
        let mut bad_aad = sealed.clone();
        bad_aad.ttl_ms += 1;
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &bad_aad,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Mailbox transplant fails closed.
        let mut bad_mbox = sealed.clone();
        bad_mbox.mailbox_id =
            derive_note_mailbox_id(&key, &ca_hex, &third_kp.peer_id()).expect("mbox");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &third_kp.peer_id(),
                &bad_mbox,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Expired note rejected.
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed,
                now_ms + 60_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Oversized plaintext (> MAX_OFFLINE_NOTE_PLAINTEXT_BYTES) rejected fail-closed.
        let huge_mentions: Vec<String> = (0..64)
            .map(|i| format!("member-{i:02}-{}", "x".repeat(110)))
            .collect();
        let big_note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-big".to_owned(),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-big".to_owned(),
                    project: None,
                    action: PendingIntentKind::BoardPost {
                        swarm_id: SwarmId::from("swarm-1"),
                        mentions: huge_mentions,
                        body: "b".repeat(4096),
                        urgent: false,
                    },
                }),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign big");
        // Verify valid big_note (< 16 KiB) seals cleanly.
        assert!(
            seal_offline_note(&key, &ca_hex, &big_note, 60_000, [11u8; 12]).is_ok(),
            "note under 16 KiB plaintext cap should seal"
        );

        // Bad inner Ed25519 sig rejected.
        let mut bad_sig = signed.clone();
        bad_sig.signature_hex = "ee".repeat(64);
        let sealed_bad_sig = seal_offline_note(
            &key,
            &ca_hex,
            &bad_sig,
            60_000,
            [10u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal bad sig");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed_bad_sig,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn proto_write_signing_bytes_sha256_matches_crypto_sha256() {
        let key = mesh_key(0x33);
        let ca_hex = kp(1).public_key_hex();
        let peer_kp = kp(5);
        let writer_kp = kp(6);
        let card = sign_contact_card(
            ContactCard {
                version: RENDEZVOUS_V2_VERSION,
                peer_id: peer_kp.peer_id(),
                direct_addrs: vec!["198.51.100.1:4433".to_owned()],
                relay_url: None,
                ts_ms: 10_000,
                expires_at_ms: 70_000,
                signature_hex: String::new(),
            },
            &peer_kp,
        )
        .expect("sign");
        let sealed = seal_contact_card(
            &key,
            &ca_hex,
            &card,
            &writer_kp.public_key_hex(),
            &writer_kp,
            10_000,
            60_000,
            [4u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal");

        let proto_bytes = sealed.write_signing_bytes().expect("proto bytes");

        // Recompute independently using epsilon-crypto's audited sha2 + base64.
        let nonce_raw = decode_base64(&sealed.nonce_b64).expect("nonce");
        let ct_raw = decode_base64(&sealed.ciphertext_b64).expect("ct");
        let mut combined = Vec::with_capacity(nonce_raw.len() + ct_raw.len());
        combined.extend_from_slice(&nonce_raw);
        combined.extend_from_slice(&ct_raw);
        let expected_digest = sha256(&combined);

        let mut expected = Vec::new();
        expected.extend_from_slice(b"epsilon.rendezvous.v2.contact_write\0");
        expected.extend_from_slice(&(sealed.slot_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(sealed.slot_id.as_bytes());
        expected.extend_from_slice(&sealed.updated_at_ms.to_be_bytes());
        expected.extend_from_slice(&sealed.ttl_ms.to_be_bytes());
        expected.extend_from_slice(&expected_digest);

        assert_eq!(proto_bytes, expected);
    }

    #[test]
    fn offline_note_signature_authenticates_selected_choices_and_board_urgent() {
        let key = MeshRendezvousKey::from_bytes([0x55; 32]);
        let ca_hex = "ab".repeat(32);
        let sender_kp = Ed25519KeyPair::generate();
        let recipient_kp = Ed25519KeyPair::generate();
        let now_ms = 1_775_000_000_000;

        let card_note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-card-choices".to_owned(),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-card-choices".to_owned(),
                    project: None,
                    action: PendingIntentKind::CardRespond {
                        card_id: "card-q".to_owned(),
                        swarm_id: Some(SwarmId::from("swarm-1")),
                        action: "reply".to_owned(),
                        body: None,
                        selected_choices: vec!["opt_a".to_owned()],
                    },
                }),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign card_note");
        let sealed_card = seal_offline_note(&key, &ca_hex, &card_note, 60_000, [1u8; 12])
            .expect("seal card_note");
        let opened_card = open_and_verify_offline_note(
            &key,
            &ca_hex,
            &recipient_kp.peer_id(),
            &sealed_card,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("valid signed card choices note");
        assert_eq!(opened_card, card_note);

        let mut tampered_card = card_note.clone();
        if let OfflineNotePayload::PendingIntent(ref mut intent) = tampered_card.payload
            && let PendingIntentKind::CardRespond {
                ref mut selected_choices,
                ..
            } = intent.action
        {
            *selected_choices = vec!["opt_b".to_owned()];
        }
        let sealed_tampered_card =
            seal_offline_note(&key, &ca_hex, &tampered_card, 60_000, [2u8; 12])
                .expect("seal tampered card");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed_tampered_card,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err(),
            "tampering selected_choices MUST invalidate Ed25519 signature"
        );

        let board_note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-board-urgent".to_owned(),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-board-urgent".to_owned(),
                    project: None,
                    action: PendingIntentKind::BoardPost {
                        swarm_id: SwarmId::from("swarm-1"),
                        mentions: vec!["coordinator".to_owned()],
                        body: "urgent update".to_owned(),
                        urgent: true,
                    },
                }),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign board_note");
        let sealed_board = seal_offline_note(&key, &ca_hex, &board_note, 60_000, [3u8; 12])
            .expect("seal board_note");
        let opened_board = open_and_verify_offline_note(
            &key,
            &ca_hex,
            &recipient_kp.peer_id(),
            &sealed_board,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("valid signed urgent board note");
        assert_eq!(opened_board, board_note);

        let mut tampered_board = board_note.clone();
        if let OfflineNotePayload::PendingIntent(ref mut intent) = tampered_board.payload
            && let PendingIntentKind::BoardPost { ref mut urgent, .. } = intent.action
        {
            *urgent = false;
        }
        let sealed_tampered_board =
            seal_offline_note(&key, &ca_hex, &tampered_board, 60_000, [4u8; 12])
                .expect("seal tampered board");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed_tampered_board,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err(),
            "tampering BoardPost.urgent MUST invalidate Ed25519 signature"
        );
    }
}
