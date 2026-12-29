//! Pure, deterministic zero-knowledge cryptography for Thin Layer-1 Rendezvous `/v2`
//! (`ContactCard` beacons + generic `OfflineNote<P>` store-and-forward envelopes).
//!
//! 100% `wasm32-unknown-unknown` and ADR 0011 clean: explicit `nonce` and `now_ms` inputs,
//! zero ambient I/O or wall-clock calls, constant-time secret/tag comparisons, and zeroization
//! of derived key material and decrypted plaintext scratch buffers.

use std::fmt;

use mesh_wire::{
    ContactCard, MAX_CONTACT_CARD_TTL_MS, MAX_CONTACT_CIPHERTEXT_BYTES, MAX_CONTACT_CLOCK_SKEW_MS,
    MAX_OFFLINE_NOTE_CIPHERTEXT_BYTES, MAX_OFFLINE_NOTE_PLAINTEXT_BYTES, MAX_OFFLINE_NOTE_TTL_MS,
    OfflineNote, OfflineNoteBody, PeerId, RENDEZVOUS_V2_VERSION, SealedContactCard,
    SealedOfflineNote, is_strict_128_lower_hex,
};
#[cfg(not(target_arch = "wasm32"))]
use rand::TryRngCore;
#[cfg(not(target_arch = "wasm32"))]
use rand::rngs::OsRng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::domain::ProtocolDomain;
use crate::encoding::{
    constant_time_eq, decode_base64, decode_strict_lowercase_hex, encode_base64,
    is_strict_64_lower_hex, sha256,
};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher,
    ED25519_KEY_LEN, SignatureSigner, SignatureVerifier,
};

/// 32-byte symmetric Personal Mesh rendezvous root key used to derive unlinkable per-peer
/// `ContactCard` slots/keys and `OfflineNote` mailboxes/keys.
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
/// for `peer_id` under `(mesh_key, ca_pubkey_hex)` using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn derive_contact_slot_id(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<String> {
    derive_contact_slot_id_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        peer_id,
    )
}

/// Derive the opaque 64-character lowercase hex Rendezvous `/v2` contact slot identifier
/// under an explicit [`ProtocolDomain`].
pub fn derive_contact_slot_id_with_domain(
    domain: ProtocolDomain,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<String> {
    let digest =
        derive_domain_sha256(domain.contact_slot_domain, mesh_key, ca_pubkey_hex, peer_id)?;
    Ok(hex::encode(digest))
}

/// Derive the per-peer 32-byte ChaCha20-Poly1305 AEAD key for sealing/opening [`ContactCard`]s
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn derive_contact_aead_key(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<[u8; 32]> {
    derive_contact_aead_key_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        peer_id,
    )
}

/// Derive the per-peer 32-byte ChaCha20-Poly1305 AEAD key for [`ContactCard`]s under an explicit
/// [`ProtocolDomain`].
pub fn derive_contact_aead_key_with_domain(
    domain: ProtocolDomain,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    peer_id: &PeerId,
) -> CryptoResult<[u8; 32]> {
    derive_domain_sha256(domain.contact_aead_domain, mesh_key, ca_pubkey_hex, peer_id)
}

/// Derive an unlinkable Ed25519 32-byte seed for authenticating `PUT /v2/contacts/{slot_id}`
/// writes without exposing the peer's mesh identity key, using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn derive_contact_slot_writer_seed(bus_secret_key: &[u8; ED25519_KEY_LEN]) -> [u8; 32] {
    derive_contact_slot_writer_seed_with_domain(ProtocolDomain::EPSILON_DEFAULT, bus_secret_key)
}

/// Derive an unlinkable Ed25519 32-byte slot-writer seed under an explicit [`ProtocolDomain`].
pub fn derive_contact_slot_writer_seed_with_domain(
    domain: ProtocolDomain,
    bus_secret_key: &[u8; ED25519_KEY_LEN],
) -> [u8; 32] {
    let mut input = Vec::with_capacity(domain.slot_auth_domain.len() + ED25519_KEY_LEN);
    input.extend_from_slice(domain.slot_auth_domain);
    input.extend_from_slice(bus_secret_key);
    let seed = sha256(&input);
    input.zeroize();
    seed
}

/// Derive the opaque 64-character lowercase hex Rendezvous `/v2` offline-note mailbox ID
/// for `recipient_peer` under `(mesh_key, ca_pubkey_hex)` using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn derive_note_mailbox_id(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    recipient_peer: &PeerId,
) -> CryptoResult<String> {
    derive_note_mailbox_id_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        recipient_peer,
    )
}

/// Derive the opaque 64-character lowercase hex offline-note mailbox ID under an explicit
/// [`ProtocolDomain`].
pub fn derive_note_mailbox_id_with_domain(
    domain: ProtocolDomain,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    recipient_peer: &PeerId,
) -> CryptoResult<String> {
    let digest = derive_domain_sha256(
        domain.note_mailbox_domain,
        mesh_key,
        ca_pubkey_hex,
        recipient_peer,
    )?;
    Ok(hex::encode(digest))
}

/// Derive the per-recipient 32-byte ChaCha20-Poly1305 AEAD key for sealing/opening [`OfflineNote`]s
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn derive_note_aead_key(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    recipient_peer: &PeerId,
) -> CryptoResult<[u8; 32]> {
    derive_note_aead_key_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        recipient_peer,
    )
}

/// Derive the per-recipient 32-byte ChaCha20-Poly1305 AEAD key for [`OfflineNote`]s under an
/// explicit [`ProtocolDomain`].
pub fn derive_note_aead_key_with_domain(
    domain: ProtocolDomain,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    recipient_peer: &PeerId,
) -> CryptoResult<[u8; 32]> {
    derive_domain_sha256(
        domain.note_aead_domain,
        mesh_key,
        ca_pubkey_hex,
        recipient_peer,
    )
}

/// Compute authenticated metadata AAD binding a [`SealedContactCard`] to `(slot_id, updated_at_ms)`
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn contact_card_aad(slot_id: &str, updated_at_ms: u64) -> Vec<u8> {
    contact_card_aad_with_domain(ProtocolDomain::EPSILON_DEFAULT, slot_id, updated_at_ms)
}

/// Compute authenticated metadata AAD for a [`SealedContactCard`] under an explicit [`ProtocolDomain`].
pub fn contact_card_aad_with_domain(
    domain: ProtocolDomain,
    slot_id: &str,
    updated_at_ms: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.contact_aad_domain.len() + 16 + slot_id.len());
    aad.extend_from_slice(domain.contact_aad_domain);
    aad.extend_from_slice(&(slot_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad.extend_from_slice(&updated_at_ms.to_be_bytes());
    aad
}

/// Compute authenticated metadata AAD binding a [`SealedOfflineNote`] to `(mailbox_id, ttl_ms)`
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn offline_note_aad(mailbox_id: &str, ttl_ms: u64) -> Vec<u8> {
    offline_note_aad_with_domain(ProtocolDomain::EPSILON_DEFAULT, mailbox_id, ttl_ms)
}

/// Compute authenticated metadata AAD for a [`SealedOfflineNote`] under an explicit [`ProtocolDomain`].
pub fn offline_note_aad_with_domain(
    domain: ProtocolDomain,
    mailbox_id: &str,
    ttl_ms: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.note_aad_domain.len() + 16 + mailbox_id.len());
    aad.extend_from_slice(domain.note_aad_domain);
    aad.extend_from_slice(&(mailbox_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(mailbox_id.as_bytes());
    aad.extend_from_slice(&ttl_ms.to_be_bytes());
    aad
}

/// Validate structural fields and sign a [`ContactCard`] under its own `peer_id` keypair
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn sign_contact_card(
    card: ContactCard,
    signer: &dyn SignatureSigner,
) -> CryptoResult<ContactCard> {
    sign_contact_card_with_domain(ProtocolDomain::EPSILON_DEFAULT, card, signer)
}

/// Validate structural fields and sign a [`ContactCard`] under an explicit [`ProtocolDomain`].
pub fn sign_contact_card_with_domain(
    domain: ProtocolDomain,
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
    let sig = signer.sign(&card.canonical_bytes_with_domain(domain.contact_card_domain));
    if !is_strict_128_lower_hex(&sig) {
        return Err(CryptoError::InvalidState(
            "ContactCard signer returned invalid signature hex".to_owned(),
        ));
    }
    card.signature_hex = sig;
    Ok(card)
}

/// AEAD-seal a signed [`ContactCard`] and sign the outer [`SealedContactCard`] write envelope
/// with the peer's unlinkable slot-writer key using [`ProtocolDomain::EPSILON_DEFAULT`].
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
    seal_contact_card_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        card,
        writer_pubkey_hex,
        writer_signer,
        updated_at_ms,
        ttl_ms,
        nonce,
    )
}

/// AEAD-seal a signed [`ContactCard`] and sign the outer write envelope under an explicit
/// [`ProtocolDomain`].
#[allow(clippy::too_many_arguments)]
pub fn seal_contact_card_with_domain(
    domain: ProtocolDomain,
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

    let slot_id =
        derive_contact_slot_id_with_domain(domain, mesh_key, ca_pubkey_hex, &card.peer_id)?;
    let mut aead_key =
        derive_contact_aead_key_with_domain(domain, mesh_key, ca_pubkey_hex, &card.peer_id)?;
    let mut plaintext = serde_json::to_vec(card).map_err(|err| {
        CryptoError::InvalidEntry(format!("failed to serialize ContactCard: {err}"))
    })?;
    let aad = contact_card_aad_with_domain(domain, &slot_id, updated_at_ms);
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
        .write_signing_bytes_with_domain(domain.contact_write_domain)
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

/// Strictly verify the outer Ed25519 write signature on a [`SealedContactCard`]
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn verify_sealed_contact_write_signature(
    sealed: &SealedContactCard,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<()> {
    verify_sealed_contact_write_signature_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        sealed,
        verifier,
    )
}

/// Strictly verify the outer Ed25519 write signature on a [`SealedContactCard`] under an explicit
/// [`ProtocolDomain`].
pub fn verify_sealed_contact_write_signature_with_domain(
    domain: ProtocolDomain,
    sealed: &SealedContactCard,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<()> {
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let signing_bytes = sealed
        .write_signing_bytes_with_domain(domain.contact_write_domain)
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

/// Decrypt and strictly verify a [`SealedContactCard`] for `expected_peer_id` at `now_ms`
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn open_and_verify_contact_card(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    expected_peer_id: &PeerId,
    sealed: &SealedContactCard,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<ContactCard> {
    open_and_verify_contact_card_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        expected_peer_id,
        sealed,
        now_ms,
        verifier,
    )
}

/// Decrypt and strictly verify a [`SealedContactCard`] under an explicit [`ProtocolDomain`].
pub fn open_and_verify_contact_card_with_domain(
    domain: ProtocolDomain,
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
    let expected_slot_id =
        derive_contact_slot_id_with_domain(domain, mesh_key, ca_pubkey_hex, expected_peer_id)?;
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
    let mut aead_key =
        derive_contact_aead_key_with_domain(domain, mesh_key, ca_pubkey_hex, expected_peer_id)?;
    let aad = contact_card_aad_with_domain(domain, &sealed.slot_id, sealed.updated_at_ms);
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
            &card.canonical_bytes_with_domain(domain.contact_card_domain),
            &card.signature_hex,
        )
    {
        return Err(CryptoError::Unauthorized(
            "ContactCard failed strict Ed25519 signature verification".to_owned(),
        ));
    }

    Ok(card)
}

/// Validate structural fields and sign an [`OfflineNote`] under `note.sender_peer`
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn sign_offline_note<P: OfflineNoteBody>(
    note: OfflineNote<P>,
    signer: &dyn SignatureSigner,
) -> CryptoResult<OfflineNote<P>> {
    sign_offline_note_with_domain(ProtocolDomain::EPSILON_DEFAULT, note, signer)
}

/// Validate structural fields and sign an [`OfflineNote`] under an explicit [`ProtocolDomain`].
pub fn sign_offline_note_with_domain<P: OfflineNoteBody>(
    domain: ProtocolDomain,
    mut note: OfflineNote<P>,
    signer: &dyn SignatureSigner,
) -> CryptoResult<OfflineNote<P>> {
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
    let sig = signer.sign(&note.canonical_bytes_with_domain(domain.offline_note_domain));
    if !is_strict_128_lower_hex(&sig) {
        return Err(CryptoError::InvalidState(
            "OfflineNote signer returned invalid signature hex".to_owned(),
        ));
    }
    note.signature_hex = sig;
    Ok(note)
}

/// AEAD-seal a signed [`OfflineNote`] into a zero-knowledge [`SealedOfflineNote`] addressed to
/// `note.recipient_peer`'s opaque mailbox using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn seal_offline_note<P: OfflineNoteBody + Serialize>(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    note: &OfflineNote<P>,
    ttl_ms: u64,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<SealedOfflineNote> {
    seal_offline_note_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        note,
        ttl_ms,
        nonce,
    )
}

/// AEAD-seal a signed [`OfflineNote`] under an explicit [`ProtocolDomain`].
pub fn seal_offline_note_with_domain<P: OfflineNoteBody + Serialize>(
    domain: ProtocolDomain,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    note: &OfflineNote<P>,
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

    let mailbox_id =
        derive_note_mailbox_id_with_domain(domain, mesh_key, ca_pubkey_hex, &note.recipient_peer)?;
    let mut aead_key =
        derive_note_aead_key_with_domain(domain, mesh_key, ca_pubkey_hex, &note.recipient_peer)?;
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

    let aad = offline_note_aad_with_domain(domain, &mailbox_id, ttl_ms);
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

/// Decrypt and strictly verify a [`SealedOfflineNote`] addressed to `expected_recipient` at `now_ms`
/// using [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn open_and_verify_offline_note<P: OfflineNoteBody + DeserializeOwned>(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    expected_recipient: &PeerId,
    sealed: &SealedOfflineNote,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<OfflineNote<P>> {
    open_and_verify_offline_note_with_domain(
        ProtocolDomain::EPSILON_DEFAULT,
        mesh_key,
        ca_pubkey_hex,
        expected_recipient,
        sealed,
        now_ms,
        verifier,
    )
}

/// Decrypt and strictly verify a [`SealedOfflineNote`] under an explicit [`ProtocolDomain`].
pub fn open_and_verify_offline_note_with_domain<P: OfflineNoteBody + DeserializeOwned>(
    domain: ProtocolDomain,
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    expected_recipient: &PeerId,
    sealed: &SealedOfflineNote,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<OfflineNote<P>> {
    sealed
        .validate_structure()
        .map_err(CryptoError::InvalidEntry)?;
    let expected_mailbox_id =
        derive_note_mailbox_id_with_domain(domain, mesh_key, ca_pubkey_hex, expected_recipient)?;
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
    let mut aead_key =
        derive_note_aead_key_with_domain(domain, mesh_key, ca_pubkey_hex, expected_recipient)?;
    let aad = offline_note_aad_with_domain(domain, &sealed.mailbox_id, sealed.ttl_ms);
    let open_res = ChaCha20Poly1305Cipher.open_with_nonce(&aead_key, &nonce, &aad, &ciphertext);
    aead_key.zeroize();
    let mut plaintext = open_res?;

    if plaintext.len() > MAX_OFFLINE_NOTE_PLAINTEXT_BYTES {
        plaintext.zeroize();
        return Err(CryptoError::LimitExceeded(format!(
            "decrypted OfflineNote plaintext exceeds maximum {MAX_OFFLINE_NOTE_PLAINTEXT_BYTES} bytes"
        )));
    }

    let parse_res: Result<OfflineNote<P>, _> = serde_json::from_slice(&plaintext);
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
            &note.canonical_bytes_with_domain(domain.offline_note_domain),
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

#[cfg(test)]
mod tests {
    use mesh_wire::OpaqueNotePayload;

    use super::*;
    use crate::keys::{Ed25519KeyPair, Ed25519Verifier};

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_secret_bytes(&[seed; ED25519_KEY_LEN])
    }

    #[test]
    fn rendezvous_key_redaction_and_hex_validation() {
        let key = MeshRendezvousKey::from_hex(&"0a".repeat(32)).expect("valid key");
        assert_eq!(format!("{key:?}"), "MeshRendezvousKey(<redacted>)");
        assert_eq!(key, MeshRendezvousKey::from_bytes([0x0a; 32]));
        assert!(MeshRendezvousKey::from_slice(&[0u8; 31]).is_err());
        assert!(MeshRendezvousKey::from_hex(&"0A".repeat(32)).is_err());
    }

    #[test]
    fn contact_card_and_opaque_offline_note_roundtrip_and_fail_closed() {
        let key = MeshRendezvousKey::from_bytes([0x44; 32]);
        let ca_hex = kp(0x01).public_key_hex();
        let peer_a = kp(0x11);
        let peer_b = kp(0x22);
        let writer = Ed25519KeyPair::from_secret_bytes(&derive_contact_slot_writer_seed(
            &peer_a.secret_bytes(),
        ));
        let verifier = Ed25519Verifier;
        let now_ms = 1_750_000_000_000u64;

        let card = sign_contact_card(
            ContactCard {
                version: RENDEZVOUS_V2_VERSION,
                peer_id: peer_a.peer_id(),
                direct_addrs: vec!["198.51.100.10:4433".to_owned()],
                relay_url: Some("https://relay.example.com".to_owned()),
                ts_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                signature_hex: String::new(),
            },
            &peer_a,
        )
        .expect("sign card");

        let sealed = seal_contact_card(
            &key,
            &ca_hex,
            &card,
            &writer.public_key_hex(),
            &writer,
            now_ms,
            60_000,
            [0x19; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal card");

        verify_sealed_contact_write_signature(&sealed, &verifier).expect("write sig valid");
        let opened = open_and_verify_contact_card(
            &key,
            &ca_hex,
            &peer_a.peer_id(),
            &sealed,
            now_ms + 1_000,
            &verifier,
        )
        .expect("open card");
        assert_eq!(opened, card);

        // Wrong peer fails closed.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_b.peer_id(),
                &sealed,
                now_ms + 1_000,
                &verifier,
            )
            .is_err()
        );

        // Generic OpaqueNotePayload roundtrip.
        let note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-generic-1".to_owned(),
                sender_peer: peer_a.peer_id(),
                recipient_peer: peer_b.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OpaqueNotePayload(b"opaque-mesh-payload".to_vec()),
                signature_hex: String::new(),
            },
            &peer_a,
        )
        .expect("sign opaque note");

        let sealed_note = seal_offline_note(
            &key,
            &ca_hex,
            &note,
            60_000,
            [0x29; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal opaque note");

        let opened_note: OfflineNote<OpaqueNotePayload> = open_and_verify_offline_note(
            &key,
            &ca_hex,
            &peer_b.peer_id(),
            &sealed_note,
            now_ms + 1_000,
            &verifier,
        )
        .expect("open opaque note");
        assert_eq!(opened_note, note);

        // Expired note fails closed.
        assert!(
            open_and_verify_offline_note::<OpaqueNotePayload>(
                &key,
                &ca_hex,
                &peer_b.peer_id(),
                &sealed_note,
                now_ms + 60_000,
                &verifier,
            )
            .is_err()
        );
    }
}
