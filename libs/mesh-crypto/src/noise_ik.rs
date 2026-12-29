//! Noise Protocol Framework rev 34 `Noise_IK_25519_ChaChaPoly_SHA256`, RFC 5869 HKDF-SHA256,
//! Epsilon authenticated handshake payloads, deterministic Flight 1 replay cache, and 3-lane
//! inner mux (`PR-08`, ADR 0011).
//!
//! Pure, WASM-clean, `#[forbid(unsafe_code)]`, zero ambient RNG or wall-clock dependencies,
//! automatic secret zeroization on drop.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mesh_wire::SignedNodeCert;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::domain::ProtocolDomain;
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier, EnvelopeCipher,
};
use crate::x25519::{X25519_KEY_LEN, X25519KeyPair};

/// Exact Noise rev 34 protocol name (32 bytes -> fits directly into `h` without hashing).
pub const NOISE_IK_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_SHA256";

/// Wire discriminator byte prefixing a Noise_IK Flight 1 frame on a relay stream.
pub const WIRE_TAG_NOISE_IK: u8 = 0x01;

/// Wire discriminator byte prefixing a SPAKE2 pairing frame on a relay stream.
pub const WIRE_TAG_PAIR_SPAKE2: u8 = 0x02;

/// Maximum permitted byte length of a wire-tagged Flight 1 frame (1-byte tag + Noise message).
pub const MAX_FLIGHT1_BYTES: usize = 8192;

/// Minimum permitted byte length of a wire-tagged Flight 1 frame:
/// `1` (wire tag) + `32` (`e`) + `48` (`enc_s` = 32 + 16 tag) + `16` (empty payload tag) = `97`.
pub const MIN_FLIGHT1_BYTES: usize = 97;

/// Minimum raw Noise_IK Flight 1 message length (without the 1-byte wire tag): `32 + 48 + 16 = 96`.
pub const MIN_NOISE_IK_MSG1_BYTES: usize =
    X25519_KEY_LEN + (X25519_KEY_LEN + CHACHA20_POLY1305_TAG_LEN) + CHACHA20_POLY1305_TAG_LEN;

/// Minimum raw Noise_IK Flight 2 message length: `32` (`e`) + `16` (empty payload tag) = `48`.
pub const MIN_NOISE_IK_MSG2_BYTES: usize = X25519_KEY_LEN + CHACHA20_POLY1305_TAG_LEN;

/// Default maximum permitted timestamp skew (`±120s`) on authenticated Flight 1 / Flight 2 payloads.
pub const DEFAULT_FLIGHT1_SKEW_MS: u64 = 120_000;

/// Default replay protection window (`240s` = `2 * DEFAULT_FLIGHT1_SKEW_MS`) for Flight 1 `e_c`.
pub const DEFAULT_REPLAY_WINDOW_MS: u64 = 240_000;

const NOISE_IK_C2S_SIG_DOMAIN: &[u8; 20] = b"eps-noise-ik-c2s-v1\0";
const NOISE_IK_S2C_SIG_DOMAIN: &[u8; 20] = b"eps-noise-ik-s2c-v1\0";

/// Byte length of canonical c2s / s2c Ed25519 signing input (`20 + 32 + 32 + 8 = 92`).
pub const NOISE_IK_SIGN_INPUT_LEN: usize = 20 + 32 + 32 + 8;

/// Length of the 3-lane inner mux frame header: `[lane: u8, flags: u8, payload_len: u32 BE]`.
pub const NOISE_MUX_HEADER_LEN: usize = 6;

/// Allowed v1 flags bitmask for [`NoiseMuxFrame`] (all bits reserved = `0x00`).
pub const NOISE_MUX_ALLOWED_FLAGS_MASK: u8 = 0x00;

/// Default maximum payload length accepted by [`NoiseMuxFrame::encode`] / [`NoiseMuxFrame::decode`].
pub const MAX_NOISE_MUX_PAYLOAD_BYTES: usize = 1024 * 1024;

// ============================================================================
// RFC 5869 HKDF-SHA256 & Noise §4.3 HKDF
// ============================================================================

/// General HMAC-SHA256 over arbitrary-length key bytes (RFC 2104) with full secret zeroization.
fn hmac_sha256_bytes(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let mut hashed: [u8; 32] = Sha256::digest(key).into();
        key_block[..32].copy_from_slice(&hashed);
        hashed.zeroize();
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let mut inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac: [u8; 32] = outer.finalize().into();

    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    mac
}

/// RFC 5869 §2.2 `HKDF-Extract(salt, IKM) -> PRK` using SHA-256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let effective_salt = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    Zeroizing::new(hmac_sha256_bytes(effective_salt, ikm))
}

/// RFC 5869 §2.3 `HKDF-Expand(PRK, info, L) -> OKM` using SHA-256.
///
/// Fails closed if `out_len > 255 * 32` (`8160` bytes).
pub fn hkdf_sha256_expand(
    prk: &[u8; 32],
    info: &[u8],
    out_len: usize,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    const MAX_OUT: usize = 255 * 32;
    if out_len > MAX_OUT {
        return Err(CryptoError::InvalidInput(format!(
            "HKDF-SHA256 output length {out_len} exceeds RFC 5869 maximum {MAX_OUT}"
        )));
    }
    if out_len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }

    let n = out_len.div_ceil(32);
    let mut okm = Vec::with_capacity(n * 32);
    let mut prev = Zeroizing::new([0u8; 32]);
    let mut msg = Vec::with_capacity(32 + info.len() + 1);

    for counter in 1..=n {
        msg.clear();
        if counter > 1 {
            msg.extend_from_slice(&*prev);
        }
        msg.extend_from_slice(info);
        msg.push(counter as u8);
        let mut block = hmac_sha256_bytes(prk, &msg);
        msg.zeroize();
        *prev = block;
        okm.extend_from_slice(&block);
        block.zeroize();
    }

    okm.truncate(out_len);
    Ok(Zeroizing::new(okm))
}

/// Full RFC 5869 `HKDF(salt, IKM, info, L)` using SHA-256.
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let prk = hkdf_sha256_extract(salt, ikm);
    hkdf_sha256_expand(&prk, info, out_len)
}

/// Noise Protocol Framework rev 34 §4.3 `HKDF(chaining_key, input_key_material, 2)`.
pub fn hkdf_noise_2(
    chaining_key: &[u8; 32],
    input_key_material: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let temp_key = Zeroizing::new(hmac_sha256_bytes(chaining_key, input_key_material));
    let output1 = Zeroizing::new(hmac_sha256_bytes(&*temp_key, &[0x01]));
    let mut buf = Zeroizing::new([0u8; 33]);
    buf[..32].copy_from_slice(&*output1);
    buf[32] = 0x02;
    let output2 = Zeroizing::new(hmac_sha256_bytes(&*temp_key, &*buf));
    (output1, output2)
}

/// Three zeroized 32-byte outputs from Noise §4.3 `HKDF(..., 3)`.
pub type HkdfNoise3Outputs = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
);

/// Noise Protocol Framework rev 34 §4.3 `HKDF(chaining_key, input_key_material, 3)`.
pub fn hkdf_noise_3(chaining_key: &[u8; 32], input_key_material: &[u8]) -> HkdfNoise3Outputs {
    let temp_key = Zeroizing::new(hmac_sha256_bytes(chaining_key, input_key_material));
    let output1 = Zeroizing::new(hmac_sha256_bytes(&*temp_key, &[0x01]));
    let mut buf = Zeroizing::new([0u8; 33]);
    buf[..32].copy_from_slice(&*output1);
    buf[32] = 0x02;
    let output2 = Zeroizing::new(hmac_sha256_bytes(&*temp_key, &*buf));
    buf[..32].copy_from_slice(&*output2);
    buf[32] = 0x03;
    let output3 = Zeroizing::new(hmac_sha256_bytes(&*temp_key, &*buf));
    (output1, output2, output3)
}

// ============================================================================
// Noise CipherState & SymmetricState (Noise Protocol Framework rev 34 §5.1-5.2)
// ============================================================================

#[inline]
fn noise_nonce(n: u64) -> [u8; CHACHA20_POLY1305_NONCE_LEN] {
    let mut out = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    out[4..12].copy_from_slice(&n.to_le_bytes());
    out
}

/// Noise rev 34 §5.1 `CipherState` for `ChaChaPoly`.
///
/// Nonce format is `[0, 0, 0, 0] || nonce.to_le_bytes()`. Fails closed on `nonce == u64::MAX`
/// (never wraps). Secret key material is zeroized on drop and on [`Self::rekey`].
pub struct CipherState {
    key: Option<Zeroizing<[u8; CHACHA20_POLY1305_KEY_LEN]>>,
    nonce: u64,
}

impl Drop for CipherState {
    fn drop(&mut self) {
        self.key = None;
        self.nonce = 0;
    }
}

impl fmt::Debug for CipherState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipherState")
            .field("has_key", &self.key.is_some())
            .field("nonce", &self.nonce)
            .finish()
    }
}

impl CipherState {
    pub fn empty() -> Self {
        Self {
            key: None,
            nonce: 0,
        }
    }

    pub fn initialize_key(&mut self, mut key: [u8; CHACHA20_POLY1305_KEY_LEN]) {
        self.key = Some(Zeroizing::new(key));
        key.zeroize();
        self.nonce = 0;
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Encrypt `plaintext` with associated data `ad` (Noise §5.1 `EncryptWithAd`).
    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let Some(ref key) = self.key else {
            return Ok(plaintext.to_vec());
        };
        if self.nonce == u64::MAX {
            return Err(CryptoError::LimitExceeded(
                "Noise CipherState nonce exhausted (u64::MAX reached)".to_owned(),
            ));
        }
        let nonce = noise_nonce(self.nonce);
        let ciphertext = ChaCha20Poly1305Cipher.encrypt(key, &nonce, ad, plaintext)?;
        self.nonce += 1;
        Ok(ciphertext)
    }

    /// Decrypt `ciphertext` with associated data `ad` (Noise §5.1 `DecryptWithAd`).
    ///
    /// Does NOT increment `nonce` on authentication failure.
    pub fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        let Some(ref key) = self.key else {
            return Ok(ciphertext.to_vec());
        };
        if self.nonce == u64::MAX {
            return Err(CryptoError::LimitExceeded(
                "Noise CipherState nonce exhausted (u64::MAX reached)".to_owned(),
            ));
        }
        let nonce = noise_nonce(self.nonce);
        let plaintext = ChaCha20Poly1305Cipher.decrypt(key, &nonce, ad, ciphertext)?;
        self.nonce += 1;
        Ok(plaintext)
    }

    /// Epsilon transport rekey using Noise §4.2/§11.3 `REKEY(k)`:
    /// `k' = ENCRYPT(k, u64::MAX, "", [0u8; 32])[..32]`, zeroizing the previous key and
    /// resetting `nonce` to `0`.
    ///
    /// Note: unlike Noise §5.1's nonce-preserving `Rekey()`, this transport rekey resets
    /// `nonce` to `0` and MUST be coordinated symmetrically via synchronized `rekey_send` /
    /// `rekey_recv` Control-lane signaling.
    pub fn rekey(&mut self) -> CryptoResult<()> {
        let Some(ref old_key) = self.key else {
            return Err(CryptoError::InvalidState(
                "cannot rekey uninitialized Noise CipherState".to_owned(),
            ));
        };
        let max_nonce = noise_nonce(u64::MAX);
        let mut ct = ChaCha20Poly1305Cipher.encrypt(old_key, &max_nonce, &[], &[0u8; 32])?;
        let mut next_key = [0u8; CHACHA20_POLY1305_KEY_LEN];
        next_key.copy_from_slice(&ct[..CHACHA20_POLY1305_KEY_LEN]);
        ct.zeroize();
        // Dropping the previous Option<Zeroizing<[u8; 32]>> zeroizes the old key immediately.
        self.key = Some(Zeroizing::new(next_key));
        next_key.zeroize();
        self.nonce = 0;
        Ok(())
    }
}

/// Noise rev 34 §5.2 `SymmetricState` for `SHA256` + `ChaChaPoly`.
pub struct SymmetricState {
    cipher: CipherState,
    ck: Zeroizing<[u8; 32]>,
    h: [u8; 32],
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        self.h.zeroize();
    }
}

impl fmt::Debug for SymmetricState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricState")
            .field("cipher", &self.cipher)
            .field("ck", &"<redacted>")
            .field("h", &hex::encode(self.h))
            .finish()
    }
}

impl SymmetricState {
    pub fn initialize_symmetric(protocol_name: &[u8]) -> Self {
        let h = if protocol_name.len() <= 32 {
            let mut buf = [0u8; 32];
            buf[..protocol_name.len()].copy_from_slice(protocol_name);
            buf
        } else {
            Sha256::digest(protocol_name).into()
        };
        Self {
            cipher: CipherState::empty(),
            ck: Zeroizing::new(h),
            h,
        }
    }

    pub fn mix_key(&mut self, input_key_material: &[u8]) {
        let (ck, temp_k) = hkdf_noise_2(&self.ck, input_key_material);
        self.ck = ck;
        self.cipher.initialize_key(*temp_k);
    }

    pub fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.h
    }

    pub fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let ciphertext = self.cipher.encrypt_with_ad(&self.h, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    pub fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        let plaintext = self.cipher.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    pub fn split(&self) -> (CipherState, CipherState) {
        let (temp_k1, temp_k2) = hkdf_noise_2(&self.ck, &[]);
        let mut c1 = CipherState::empty();
        let mut c2 = CipherState::empty();
        c1.initialize_key(*temp_k1);
        c2.initialize_key(*temp_k2);
        (c1, c2)
    }
}

// ============================================================================
// Noise_IK_25519_ChaChaPoly_SHA256 Handshake & Transport
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeStage {
    AwaitingFlight1,
    AwaitingFlight2,
    Completed,
    Failed,
}

/// Decrypted Flight 1 output produced by [`NoiseIkResponder::read_message_1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseFlight1Received {
    /// Decrypted Flight 1 payload bytes.
    pub payload: Vec<u8>,
    /// Noise handshake hash `h` immediately after `e, es, s, ss` and BEFORE encrypting `payload_1`.
    pub h_before_payload1: [u8; 32],
    /// Decrypted initiator static X25519 public key (`s_c`).
    pub remote_static_pub: [u8; X25519_KEY_LEN],
    /// Initiator ephemeral X25519 public key (`e_c`), suitable for [`Flight1ReplayCache`].
    pub remote_ephemeral_pub: [u8; X25519_KEY_LEN],
}

/// Completed bidirectional `Noise_IK_25519_ChaChaPoly_SHA256` transport session.
#[derive(Debug)]
pub struct NoiseTransport {
    send: CipherState,
    recv: CipherState,
    handshake_hash: [u8; 32],
    remote_static_pub: [u8; X25519_KEY_LEN],
}

impl NoiseTransport {
    /// Encrypt an outbound transport frame with empty associated data.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.send.encrypt_with_ad(&[], plaintext)
    }

    /// Decrypt an inbound transport frame with empty associated data.
    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.recv.decrypt_with_ad(&[], ciphertext)
    }

    /// Encrypt an outbound transport frame with explicit associated data.
    pub fn encrypt_frame_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.send.encrypt_with_ad(ad, plaintext)
    }

    /// Decrypt an inbound transport frame with explicit associated data.
    pub fn decrypt_frame_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.recv.decrypt_with_ad(ad, ciphertext)
    }

    /// Rekey the outbound send [`CipherState`] (Noise §11.3, resetting send nonce to 0).
    pub fn rekey_send(&mut self) -> CryptoResult<()> {
        self.send.rekey()
    }

    /// Rekey the inbound receive [`CipherState`] (Noise §11.3, resetting recv nonce to 0).
    pub fn rekey_recv(&mut self) -> CryptoResult<()> {
        self.recv.rekey()
    }

    /// Return the final Noise handshake hash `h` after Flight 2.
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Return the authenticated remote static X25519 public key.
    pub fn remote_static_pub(&self) -> &[u8; X25519_KEY_LEN] {
        &self.remote_static_pub
    }

    pub fn send_nonce(&self) -> u64 {
        self.send.nonce()
    }

    pub fn recv_nonce(&self) -> u64 {
        self.recv.nonce()
    }
}

/// Initiator side of `Noise_IK_25519_ChaChaPoly_SHA256`:
/// - Pre-message: `<- s`
/// - Flight 1 (`->`): `e, es, s, ss` + encrypted `payload_1`
/// - Flight 2 (`<-`): `e, ee, se` + encrypted `payload_2`
pub struct NoiseIkInitiator {
    ss: SymmetricState,
    local_static: X25519KeyPair,
    local_ephemeral: Option<X25519KeyPair>,
    remote_static_pub: [u8; X25519_KEY_LEN],
    stage: HandshakeStage,
}

impl fmt::Debug for NoiseIkInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseIkInitiator")
            .field("local_static_pub", &self.local_static.public_key_hex())
            .field("remote_static_pub", &hex::encode(self.remote_static_pub))
            .field("stage", &self.stage)
            .finish()
    }
}

impl NoiseIkInitiator {
    /// Initialize a `Noise_IK_25519_ChaChaPoly_SHA256` initiator knowing `remote_static_pub`.
    pub fn new(
        local_static: X25519KeyPair,
        remote_static_pub: [u8; X25519_KEY_LEN],
        prologue: &[u8],
    ) -> Self {
        let mut ss = SymmetricState::initialize_symmetric(NOISE_IK_PROTOCOL_NAME);
        ss.mix_hash(prologue);
        // Pre-message: <- s
        ss.mix_hash(&remote_static_pub);
        Self {
            ss,
            local_static,
            local_ephemeral: None,
            remote_static_pub,
            stage: HandshakeStage::AwaitingFlight1,
        }
    }

    /// Write raw Flight 1 (`-> e, es, s, ss, payload`).
    pub fn write_message_1(
        &mut self,
        ephemeral_seed: [u8; X25519_KEY_LEN],
        payload: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let (msg, _h1) = self.write_message_1_with(ephemeral_seed, |_| Ok(payload.to_vec()))?;
        Ok(msg)
    }

    /// Write Flight 1 (`-> e, es, s, ss`), invoking `build_payload(&h_before_payload1)` after
    /// processing `e, es, s, ss` so application code can sign `h_before_payload1` inside
    /// `payload_1`. Returns `(flight1_bytes, h_before_payload1)`.
    pub fn write_message_1_with<F>(
        &mut self,
        mut ephemeral_seed: [u8; X25519_KEY_LEN],
        build_payload: F,
    ) -> CryptoResult<(Vec<u8>, [u8; 32])>
    where
        F: FnOnce(&[u8; 32]) -> CryptoResult<Vec<u8>>,
    {
        if self.stage != HandshakeStage::AwaitingFlight1 {
            ephemeral_seed.zeroize();
            return Err(CryptoError::InvalidState(
                "NoiseIkInitiator::write_message_1 called out of order".to_owned(),
            ));
        }
        // Fail closed on any error so partial state can never be reused.
        self.stage = HandshakeStage::Failed;

        let e = X25519KeyPair::from_secret_bytes(ephemeral_seed);
        ephemeral_seed.zeroize();
        let e_pub = e.public_key_bytes();

        // -> e
        self.ss.mix_hash(&e_pub);
        // -> es
        let dh_es = e.diffie_hellman(&self.remote_static_pub)?;
        self.ss.mix_key(&*dh_es);
        // -> s
        let enc_s = self
            .ss
            .encrypt_and_hash(&self.local_static.public_key_bytes())?;
        // -> ss
        let dh_ss = self.local_static.diffie_hellman(&self.remote_static_pub)?;
        self.ss.mix_key(&*dh_ss);

        let h_before_payload1 = self.ss.handshake_hash();
        let mut payload = build_payload(&h_before_payload1)?;
        let enc_payload = self.ss.encrypt_and_hash(&payload)?;
        payload.zeroize();

        let mut out = Vec::with_capacity(e_pub.len() + enc_s.len() + enc_payload.len());
        out.extend_from_slice(&e_pub);
        out.extend_from_slice(&enc_s);
        out.extend_from_slice(&enc_payload);

        self.local_ephemeral = Some(e);
        self.stage = HandshakeStage::AwaitingFlight2;
        Ok((out, h_before_payload1))
    }

    /// Process Flight 2 (`<- e, ee, se, payload_2`) and split into [`NoiseTransport`].
    ///
    /// Returns `(payload_2, h_before_payload2, transport)` so the initiator can verify
    /// `server_ed25519_sig` against `h_before_payload2` before accepting `transport`.
    pub fn read_message_2(
        mut self,
        message: &[u8],
    ) -> CryptoResult<(Vec<u8>, [u8; 32], NoiseTransport)> {
        if self.stage != HandshakeStage::AwaitingFlight2 {
            return Err(CryptoError::InvalidState(
                "NoiseIkInitiator::read_message_2 called out of order".to_owned(),
            ));
        }
        self.stage = HandshakeStage::Failed;

        if message.len() < MIN_NOISE_IK_MSG2_BYTES {
            return Err(CryptoError::InvalidInput(format!(
                "Noise_IK Flight 2 too short ({} < {MIN_NOISE_IK_MSG2_BYTES})",
                message.len()
            )));
        }
        let local_e = self.local_ephemeral.take().ok_or_else(|| {
            CryptoError::InvalidState("missing initiator ephemeral key".to_owned())
        })?;

        let mut re = [0u8; X25519_KEY_LEN];
        re.copy_from_slice(&message[..X25519_KEY_LEN]);
        let enc_payload = &message[X25519_KEY_LEN..];

        // <- e
        self.ss.mix_hash(&re);
        // <- ee
        let dh_ee = local_e.diffie_hellman(&re)?;
        self.ss.mix_key(&*dh_ee);
        // <- se
        let dh_se = self.local_static.diffie_hellman(&re)?;
        self.ss.mix_key(&*dh_se);

        let h_before_payload2 = self.ss.handshake_hash();
        let payload_2 = self.ss.decrypt_and_hash(enc_payload)?;
        let handshake_hash = self.ss.handshake_hash();
        let (send, recv) = self.ss.split();
        self.stage = HandshakeStage::Completed;

        Ok((
            payload_2,
            h_before_payload2,
            NoiseTransport {
                send,
                recv,
                handshake_hash,
                remote_static_pub: self.remote_static_pub,
            },
        ))
    }
}

/// Responder side of `Noise_IK_25519_ChaChaPoly_SHA256`.
pub struct NoiseIkResponder {
    ss: SymmetricState,
    local_static: X25519KeyPair,
    remote_static_pub: Option<[u8; X25519_KEY_LEN]>,
    remote_ephemeral_pub: Option<[u8; X25519_KEY_LEN]>,
    stage: HandshakeStage,
}

impl fmt::Debug for NoiseIkResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseIkResponder")
            .field("local_static_pub", &self.local_static.public_key_hex())
            .field("stage", &self.stage)
            .finish()
    }
}

impl NoiseIkResponder {
    /// Initialize a `Noise_IK_25519_ChaChaPoly_SHA256` responder with its static X25519 keypair.
    pub fn new(local_static: X25519KeyPair, prologue: &[u8]) -> Self {
        let mut ss = SymmetricState::initialize_symmetric(NOISE_IK_PROTOCOL_NAME);
        ss.mix_hash(prologue);
        // Pre-message: <- s
        ss.mix_hash(&local_static.public_key_bytes());
        Self {
            ss,
            local_static,
            remote_static_pub: None,
            remote_ephemeral_pub: None,
            stage: HandshakeStage::AwaitingFlight1,
        }
    }

    /// Read and decrypt Flight 1 (`-> e, es, s, ss, payload_1`).
    pub fn read_message_1(&mut self, message: &[u8]) -> CryptoResult<NoiseFlight1Received> {
        if self.stage != HandshakeStage::AwaitingFlight1 {
            return Err(CryptoError::InvalidState(
                "NoiseIkResponder::read_message_1 called out of order".to_owned(),
            ));
        }
        self.stage = HandshakeStage::Failed;

        if message.len() < MIN_NOISE_IK_MSG1_BYTES {
            return Err(CryptoError::InvalidInput(format!(
                "Noise_IK Flight 1 too short ({} < {MIN_NOISE_IK_MSG1_BYTES})",
                message.len()
            )));
        }

        let mut re = [0u8; X25519_KEY_LEN];
        re.copy_from_slice(&message[..X25519_KEY_LEN]);
        let enc_s_end = X25519_KEY_LEN + X25519_KEY_LEN + CHACHA20_POLY1305_TAG_LEN;
        let enc_s = &message[X25519_KEY_LEN..enc_s_end];
        let enc_payload = &message[enc_s_end..];

        // -> e
        self.ss.mix_hash(&re);
        // -> es
        let dh_es = self.local_static.diffie_hellman(&re)?;
        self.ss.mix_key(&*dh_es);
        // -> s
        let rs_vec = self.ss.decrypt_and_hash(enc_s)?;
        if rs_vec.len() != X25519_KEY_LEN {
            return Err(CryptoError::Crypto(
                "decrypted initiator static key had unexpected length".to_owned(),
            ));
        }
        let mut rs = [0u8; X25519_KEY_LEN];
        rs.copy_from_slice(&rs_vec);
        // -> ss
        let dh_ss = self.local_static.diffie_hellman(&rs)?;
        self.ss.mix_key(&*dh_ss);

        let h_before_payload1 = self.ss.handshake_hash();
        let payload = self.ss.decrypt_and_hash(enc_payload)?;

        self.remote_static_pub = Some(rs);
        self.remote_ephemeral_pub = Some(re);
        self.stage = HandshakeStage::AwaitingFlight2;

        Ok(NoiseFlight1Received {
            payload,
            h_before_payload1,
            remote_static_pub: rs,
            remote_ephemeral_pub: re,
        })
    }

    /// Write raw Flight 2 (`<- e, ee, se, payload`) and split into [`NoiseTransport`].
    pub fn write_message_2(
        self,
        ephemeral_seed: [u8; X25519_KEY_LEN],
        payload: &[u8],
    ) -> CryptoResult<(Vec<u8>, NoiseTransport)> {
        let (msg, _h2, transport) =
            self.write_message_2_with(ephemeral_seed, |_| Ok(payload.to_vec()))?;
        Ok((msg, transport))
    }

    /// Write Flight 2 (`<- e, ee, se`), invoking `build_payload(&h_before_payload2)` after
    /// processing `e, ee, se` so the daemon can sign `h_before_payload2` inside `payload_2`.
    /// Returns `(flight2_bytes, h_before_payload2, transport)`.
    pub fn write_message_2_with<F>(
        mut self,
        mut ephemeral_seed: [u8; X25519_KEY_LEN],
        build_payload: F,
    ) -> CryptoResult<(Vec<u8>, [u8; 32], NoiseTransport)>
    where
        F: FnOnce(&[u8; 32]) -> CryptoResult<Vec<u8>>,
    {
        if self.stage != HandshakeStage::AwaitingFlight2 {
            ephemeral_seed.zeroize();
            return Err(CryptoError::InvalidState(
                "NoiseIkResponder::write_message_2 called out of order".to_owned(),
            ));
        }
        self.stage = HandshakeStage::Failed;

        let re = self
            .remote_ephemeral_pub
            .ok_or_else(|| CryptoError::InvalidState("missing remote ephemeral key".to_owned()))?;
        let rs = self
            .remote_static_pub
            .ok_or_else(|| CryptoError::InvalidState("missing remote static key".to_owned()))?;

        let e = X25519KeyPair::from_secret_bytes(ephemeral_seed);
        ephemeral_seed.zeroize();
        let e_pub = e.public_key_bytes();

        // <- e
        self.ss.mix_hash(&e_pub);
        // <- ee
        let dh_ee = e.diffie_hellman(&re)?;
        self.ss.mix_key(&*dh_ee);
        // <- se
        let dh_se = e.diffie_hellman(&rs)?;
        self.ss.mix_key(&*dh_se);

        let h_before_payload2 = self.ss.handshake_hash();
        let mut payload = build_payload(&h_before_payload2)?;
        let enc_payload = self.ss.encrypt_and_hash(&payload)?;
        payload.zeroize();

        let handshake_hash = self.ss.handshake_hash();
        let (recv, send) = self.ss.split();
        self.stage = HandshakeStage::Completed;

        let mut out = Vec::with_capacity(e_pub.len() + enc_payload.len());
        out.extend_from_slice(&e_pub);
        out.extend_from_slice(&enc_payload);

        Ok((
            out,
            h_before_payload2,
            NoiseTransport {
                send,
                recv,
                handshake_hash,
                remote_static_pub: rs,
            },
        ))
    }
}

// ============================================================================
// Epsilon Authenticated Handshake Payloads & Canonical Signing Inputs
// ============================================================================

/// Canonical Ed25519 signing input for Flight 1 client authentication:
/// `"eps-noise-ik-c2s-v1\0" || h_before_payload1 || responder_static_pub || client_ts_ms.to_be_bytes()`.
pub fn noise_ik_c2s_sign_input(
    h_before_payload1: &[u8; 32],
    responder_static_pub: &[u8; X25519_KEY_LEN],
    client_ts_ms: u64,
) -> [u8; NOISE_IK_SIGN_INPUT_LEN] {
    let mut out = [0u8; NOISE_IK_SIGN_INPUT_LEN];
    out[..20].copy_from_slice(NOISE_IK_C2S_SIG_DOMAIN);
    out[20..52].copy_from_slice(h_before_payload1);
    out[52..84].copy_from_slice(responder_static_pub);
    out[84..92].copy_from_slice(&client_ts_ms.to_be_bytes());
    out
}

/// Canonical Ed25519 signing input for Flight 1 client authentication under an explicit
/// [`ProtocolDomain`]. Byte-for-byte identical to [`noise_ik_c2s_sign_input`] under
/// [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn noise_ik_c2s_sign_input_with_domain(
    domain: ProtocolDomain,
    h_before_payload1: &[u8; 32],
    responder_static_pub: &[u8; X25519_KEY_LEN],
    client_ts_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.noise_c2s_sig_domain.len() + 32 + X25519_KEY_LEN + 8);
    out.extend_from_slice(domain.noise_c2s_sig_domain);
    out.extend_from_slice(h_before_payload1);
    out.extend_from_slice(responder_static_pub);
    out.extend_from_slice(&client_ts_ms.to_be_bytes());
    out
}

/// Canonical Ed25519 signing input for Flight 2 server authentication:
/// `"eps-noise-ik-s2c-v1\0" || h_before_payload2 || initiator_static_pub || server_ts_ms.to_be_bytes()`.
pub fn noise_ik_s2c_sign_input(
    h_before_payload2: &[u8; 32],
    initiator_static_pub: &[u8; X25519_KEY_LEN],
    server_ts_ms: u64,
) -> [u8; NOISE_IK_SIGN_INPUT_LEN] {
    let mut out = [0u8; NOISE_IK_SIGN_INPUT_LEN];
    out[..20].copy_from_slice(NOISE_IK_S2C_SIG_DOMAIN);
    out[20..52].copy_from_slice(h_before_payload2);
    out[52..84].copy_from_slice(initiator_static_pub);
    out[84..92].copy_from_slice(&server_ts_ms.to_be_bytes());
    out
}

/// Canonical Ed25519 signing input for Flight 2 server authentication under an explicit
/// [`ProtocolDomain`]. Byte-for-byte identical to [`noise_ik_s2c_sign_input`] under
/// [`ProtocolDomain::EPSILON_DEFAULT`].
pub fn noise_ik_s2c_sign_input_with_domain(
    domain: ProtocolDomain,
    h_before_payload2: &[u8; 32],
    initiator_static_pub: &[u8; X25519_KEY_LEN],
    server_ts_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.noise_s2c_sig_domain.len() + 32 + X25519_KEY_LEN + 8);
    out.extend_from_slice(domain.noise_s2c_sig_domain);
    out.extend_from_slice(h_before_payload2);
    out.extend_from_slice(initiator_static_pub);
    out.extend_from_slice(&server_ts_ms.to_be_bytes());
    out
}

/// Encrypted payload carried inside `Noise_IK` Flight 1 (client -> daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseFlight1Payload<Scope = String> {
    pub client_cert: SignedNodeCert<Scope>,
    pub client_ts_ms: u64,
    pub client_ed25519_sig: String,
    pub protocol_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
}

impl<Scope> NoiseFlight1Payload<Scope> {
    /// Construct and Ed25519-sign a [`NoiseFlight1Payload`] bound to `h_before_payload1` and `s_d`
    /// using [`ProtocolDomain::EPSILON_DEFAULT`].
    pub fn sign(
        client_cert: SignedNodeCert<Scope>,
        client_keypair: &Ed25519KeyPair,
        h_before_payload1: &[u8; 32],
        responder_static_pub: &[u8; X25519_KEY_LEN],
        client_ts_ms: u64,
        protocol_version: u32,
        client_version: Option<String>,
    ) -> Self {
        Self::sign_with_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            client_cert,
            client_keypair,
            h_before_payload1,
            responder_static_pub,
            client_ts_ms,
            protocol_version,
            client_version,
        )
    }

    /// Construct and Ed25519-sign a [`NoiseFlight1Payload`] under an explicit [`ProtocolDomain`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_domain(
        domain: ProtocolDomain,
        client_cert: SignedNodeCert<Scope>,
        client_keypair: &Ed25519KeyPair,
        h_before_payload1: &[u8; 32],
        responder_static_pub: &[u8; X25519_KEY_LEN],
        client_ts_ms: u64,
        protocol_version: u32,
        client_version: Option<String>,
    ) -> Self {
        let sign_input = noise_ik_c2s_sign_input_with_domain(
            domain,
            h_before_payload1,
            responder_static_pub,
            client_ts_ms,
        );
        let client_ed25519_sig = client_keypair.sign_bytes(&sign_input);
        Self {
            client_cert,
            client_ts_ms,
            client_ed25519_sig,
            protocol_version,
            client_version,
        }
    }

    /// Verify timestamp skew (`|now_ms - client_ts_ms| <= max_skew_ms`) and the client's
    /// Ed25519 signature bound to `(h_before_payload1, responder_static_pub, client_ts_ms)`
    /// using [`ProtocolDomain::EPSILON_DEFAULT`].
    ///
    /// Callers MUST also authorize `self.client_cert` through [`crate::MeshNodeAuthorizer`].
    pub fn verify_signature(
        &self,
        h_before_payload1: &[u8; 32],
        responder_static_pub: &[u8; X25519_KEY_LEN],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> CryptoResult<()> {
        self.verify_signature_with_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            h_before_payload1,
            responder_static_pub,
            now_ms,
            max_skew_ms,
        )
    }

    /// Verify timestamp skew and Ed25519 signature under an explicit [`ProtocolDomain`].
    pub fn verify_signature_with_domain(
        &self,
        domain: ProtocolDomain,
        h_before_payload1: &[u8; 32],
        responder_static_pub: &[u8; X25519_KEY_LEN],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> CryptoResult<()> {
        if now_ms.abs_diff(self.client_ts_ms) > max_skew_ms {
            return Err(CryptoError::Unauthorized(format!(
                "Noise Flight 1 timestamp skew exceeds limit (client_ts_ms={}, now_ms={}, max_skew_ms={})",
                self.client_ts_ms, now_ms, max_skew_ms
            )));
        }
        let sign_input = noise_ik_c2s_sign_input_with_domain(
            domain,
            h_before_payload1,
            responder_static_pub,
            self.client_ts_ms,
        );
        if !Ed25519Verifier::verify_strict_hex(
            self.client_cert.claims.peer_id.as_str(),
            &sign_input,
            &self.client_ed25519_sig,
        ) {
            return Err(CryptoError::Unauthorized(
                "Noise Flight 1 client Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Encrypted payload carried inside `Noise_IK` Flight 2 (daemon -> client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoiseFlight2Payload<Scope = String> {
    pub server_cert: SignedNodeCert<Scope>,
    pub server_ts_ms: u64,
    pub server_ed25519_sig: String,
    pub negotiated_protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
}

impl<Scope> NoiseFlight2Payload<Scope> {
    /// Construct and Ed25519-sign a [`NoiseFlight2Payload`] bound to `h_before_payload2` and `s_c`
    /// using [`ProtocolDomain::EPSILON_DEFAULT`].
    pub fn sign(
        server_cert: SignedNodeCert<Scope>,
        server_keypair: &Ed25519KeyPair,
        h_before_payload2: &[u8; 32],
        initiator_static_pub: &[u8; X25519_KEY_LEN],
        server_ts_ms: u64,
        negotiated_protocol: u32,
        daemon_version: Option<String>,
    ) -> Self {
        Self::sign_with_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            server_cert,
            server_keypair,
            h_before_payload2,
            initiator_static_pub,
            server_ts_ms,
            negotiated_protocol,
            daemon_version,
        )
    }

    /// Construct and Ed25519-sign a [`NoiseFlight2Payload`] under an explicit [`ProtocolDomain`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_domain(
        domain: ProtocolDomain,
        server_cert: SignedNodeCert<Scope>,
        server_keypair: &Ed25519KeyPair,
        h_before_payload2: &[u8; 32],
        initiator_static_pub: &[u8; X25519_KEY_LEN],
        server_ts_ms: u64,
        negotiated_protocol: u32,
        daemon_version: Option<String>,
    ) -> Self {
        let sign_input = noise_ik_s2c_sign_input_with_domain(
            domain,
            h_before_payload2,
            initiator_static_pub,
            server_ts_ms,
        );
        let server_ed25519_sig = server_keypair.sign_bytes(&sign_input);
        Self {
            server_cert,
            server_ts_ms,
            server_ed25519_sig,
            negotiated_protocol,
            daemon_version,
        }
    }

    /// Verify timestamp skew (`|now_ms - server_ts_ms| <= max_skew_ms`) and the daemon's
    /// Ed25519 signature bound to `(h_before_payload2, initiator_static_pub, server_ts_ms)`
    /// using [`ProtocolDomain::EPSILON_DEFAULT`].
    ///
    /// Callers MUST also authorize `self.server_cert` through [`crate::MeshNodeAuthorizer`].
    pub fn verify_signature(
        &self,
        h_before_payload2: &[u8; 32],
        initiator_static_pub: &[u8; X25519_KEY_LEN],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> CryptoResult<()> {
        self.verify_signature_with_domain(
            ProtocolDomain::EPSILON_DEFAULT,
            h_before_payload2,
            initiator_static_pub,
            now_ms,
            max_skew_ms,
        )
    }

    /// Verify timestamp skew and Ed25519 signature under an explicit [`ProtocolDomain`].
    pub fn verify_signature_with_domain(
        &self,
        domain: ProtocolDomain,
        h_before_payload2: &[u8; 32],
        initiator_static_pub: &[u8; X25519_KEY_LEN],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> CryptoResult<()> {
        if now_ms.abs_diff(self.server_ts_ms) > max_skew_ms {
            return Err(CryptoError::Unauthorized(format!(
                "Noise Flight 2 timestamp skew exceeds limit (server_ts_ms={}, now_ms={}, max_skew_ms={})",
                self.server_ts_ms, now_ms, max_skew_ms
            )));
        }
        let sign_input = noise_ik_s2c_sign_input_with_domain(
            domain,
            h_before_payload2,
            initiator_static_pub,
            self.server_ts_ms,
        );
        if !Ed25519Verifier::verify_strict_hex(
            self.server_cert.claims.peer_id.as_str(),
            &sign_input,
            &self.server_ed25519_sig,
        ) {
            return Err(CryptoError::Unauthorized(
                "Noise Flight 2 server Ed25519 signature invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// Deterministic Bounded Flight 1 Replay Cache (ADR 0011)
// ============================================================================

/// Deterministic, bounded fail-closed replay cache for Noise_IK Flight 1 initiator ephemeral
/// keys (`e_c`).
///
/// Uses `BTreeMap` + `BTreeSet<(u64, [u8; 32])>` (ADR 0011 clean) and explicit `now_ms: u64`
/// timestamps so expiry eviction is always exact even under backward clock steps, and never
/// evicts unexpired replay-protection entries (fails closed with [`CryptoError::LimitExceeded`]
/// when full).
#[derive(Debug, Clone)]
pub struct Flight1ReplayCache {
    entries: BTreeMap<[u8; X25519_KEY_LEN], u64>,
    by_expiry: BTreeSet<(u64, [u8; X25519_KEY_LEN])>,
    window_ms: u64,
    max_entries: usize,
}

impl Flight1ReplayCache {
    pub fn new(window_ms: u64, max_entries: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            window_ms,
            max_entries,
        }
    }

    pub fn with_default_window(max_entries: usize) -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW_MS, max_entries)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evict all entries whose expiry timestamp `<= now_ms` in exact expiry order.
    pub fn evict_expired(&mut self, now_ms: u64) {
        while let Some(&(exp, key)) = self.by_expiry.first() {
            if exp > now_ms {
                break;
            }
            self.by_expiry.pop_first();
            if self.entries.get(&key) == Some(&exp) {
                self.entries.remove(&key);
            }
        }
    }

    /// Reject duplicate `ephemeral_pub` within `window_ms` or record it, failing closed with
    /// [`CryptoError::LimitExceeded`] if `max_entries` is reached with unexpired entries.
    pub fn check_and_insert(
        &mut self,
        ephemeral_pub: [u8; X25519_KEY_LEN],
        now_ms: u64,
    ) -> CryptoResult<()> {
        if self.max_entries == 0 {
            return Err(CryptoError::LimitExceeded(
                "Flight1ReplayCache max_entries is 0".to_owned(),
            ));
        }

        self.evict_expired(now_ms);

        if let Some(&existing_exp) = self.entries.get(&ephemeral_pub) {
            if existing_exp > now_ms {
                return Err(CryptoError::Unauthorized(
                    "replayed Noise_IK Flight 1 ephemeral key rejected".to_owned(),
                ));
            }
            self.entries.remove(&ephemeral_pub);
            self.by_expiry.remove(&(existing_exp, ephemeral_pub));
        }

        if self.entries.len() >= self.max_entries {
            return Err(CryptoError::LimitExceeded(format!(
                "Flight1ReplayCache full ({} unexpired entries); refusing to evict active replay protection",
                self.entries.len()
            )));
        }

        let expires_at_ms = now_ms.saturating_add(self.window_ms);
        self.entries.insert(ephemeral_pub, expires_at_ms);
        self.by_expiry.insert((expires_at_ms, ephemeral_pub));
        Ok(())
    }
}

// ============================================================================
// 3-Lane Inner Multiplexer Framing
// ============================================================================

/// Logical lane multiplexed inside an encrypted [`NoiseTransport`] session.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NoiseLane {
    /// Control plane frames (keepalive ping/pong, rekey notification, clean close).
    Control = 0,
    /// Full-duplex newline-delimited JSON-RPC + streaming `events.subscribe`.
    RpcNdjson = 1,
    /// Binary artifact/blob transfer chunks.
    BinaryChunk = 2,
}

impl NoiseLane {
    pub fn from_u8(byte: u8) -> CryptoResult<Self> {
        match byte {
            0 => Ok(Self::Control),
            1 => Ok(Self::RpcNdjson),
            2 => Ok(Self::BinaryChunk),
            other => Err(CryptoError::InvalidInput(format!(
                "unknown NoiseLane discriminator 0x{other:02x}"
            ))),
        }
    }
}

/// Framed inner-mux payload carried inside a [`NoiseTransport`] AEAD message.
///
/// Wire layout: `[lane: u8, flags: u8, payload_len: u32 BE, payload: [u8; payload_len]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseMuxFrame {
    pub lane: NoiseLane,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl NoiseMuxFrame {
    pub fn new(lane: NoiseLane, payload: Vec<u8>) -> Self {
        Self {
            lane,
            flags: 0,
            payload,
        }
    }

    /// Encode using the default [`MAX_NOISE_MUX_PAYLOAD_BYTES`] limit.
    pub fn encode(&self) -> CryptoResult<Vec<u8>> {
        self.encode_with_limit(MAX_NOISE_MUX_PAYLOAD_BYTES)
    }

    /// Encode failing closed on reserved flags or payloads exceeding `max_payload_bytes`.
    pub fn encode_with_limit(&self, max_payload_bytes: usize) -> CryptoResult<Vec<u8>> {
        if self.flags & !NOISE_MUX_ALLOWED_FLAGS_MASK != 0 {
            return Err(CryptoError::InvalidInput(format!(
                "NoiseMuxFrame carries reserved flag bits 0x{:02x}",
                self.flags
            )));
        }
        if self.payload.len() > max_payload_bytes {
            return Err(CryptoError::LimitExceeded(format!(
                "NoiseMuxFrame payload {} bytes exceeds limit {max_payload_bytes}",
                self.payload.len()
            )));
        }
        let len_u32 = u32::try_from(self.payload.len()).map_err(|_| {
            CryptoError::LimitExceeded("NoiseMuxFrame payload length exceeds u32".to_owned())
        })?;
        let mut out = Vec::with_capacity(NOISE_MUX_HEADER_LEN + self.payload.len());
        out.push(self.lane as u8);
        out.push(self.flags);
        out.extend_from_slice(&len_u32.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode using the default [`MAX_NOISE_MUX_PAYLOAD_BYTES`] limit.
    pub fn decode(bytes: &[u8]) -> CryptoResult<Self> {
        Self::decode_with_limit(bytes, MAX_NOISE_MUX_PAYLOAD_BYTES)
    }

    /// Decode failing closed on unknown lane, reserved flags, oversized payload, truncation,
    /// or trailing unframed bytes.
    pub fn decode_with_limit(bytes: &[u8], max_payload_bytes: usize) -> CryptoResult<Self> {
        if bytes.len() < NOISE_MUX_HEADER_LEN {
            return Err(CryptoError::InvalidInput(format!(
                "truncated NoiseMuxFrame header ({} < {NOISE_MUX_HEADER_LEN} bytes)",
                bytes.len()
            )));
        }
        let lane = NoiseLane::from_u8(bytes[0])?;
        let flags = bytes[1];
        if flags & !NOISE_MUX_ALLOWED_FLAGS_MASK != 0 {
            return Err(CryptoError::InvalidInput(format!(
                "NoiseMuxFrame carries reserved flag bits 0x{flags:02x}"
            )));
        }
        let payload_len = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
        if payload_len > max_payload_bytes {
            return Err(CryptoError::LimitExceeded(format!(
                "NoiseMuxFrame declared payload {payload_len} bytes exceeds limit {max_payload_bytes}"
            )));
        }
        let expected_len = NOISE_MUX_HEADER_LEN
            .checked_add(payload_len)
            .ok_or_else(|| {
                CryptoError::LimitExceeded("NoiseMuxFrame length overflow".to_owned())
            })?;
        if bytes.len() != expected_len {
            return Err(CryptoError::InvalidInput(format!(
                "NoiseMuxFrame length mismatch: got {} bytes, expected {expected_len}",
                bytes.len()
            )));
        }
        Ok(Self {
            lane,
            flags,
            payload: bytes[NOISE_MUX_HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use mesh_wire::{NodeCertClaims, NodeTrustTier};

    use super::*;
    use crate::authz::{MeshNodeAuthorizer, issue_root_node_cert};

    fn decode_hex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    fn decode_32(s: &str) -> [u8; 32] {
        decode_hex(s).try_into().expect("32 bytes")
    }

    // =========================================================================
    // RFC 5869 Official Test Cases 1, 2, and 3
    // =========================================================================

    #[test]
    fn rfc5869_test_case_1_basic() {
        let ikm = decode_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_sha256(&salt, &ikm, &info, 42).expect("okm");
        assert_eq!(
            hex::encode(&*okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn rfc5869_test_case_2_longer_inputs_and_outputs() {
        let ikm = decode_hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
             404142434445464748494a4b4c4d4e4f",
        );
        let salt = decode_hex(
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
             808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
             a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        );
        let info = decode_hex(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
             d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        );
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(*prk),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
        let okm = hkdf_sha256(&salt, &ikm, &info, 82).expect("okm");
        assert_eq!(
            hex::encode(&*okm),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
    }

    #[test]
    fn rfc5869_test_case_3_zero_length_salt_and_info() {
        let ikm = decode_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let prk = hkdf_sha256_extract(&[], &ikm);
        assert_eq!(
            hex::encode(*prk),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let okm = hkdf_sha256(&[], &ikm, &[], 42).expect("okm");
        assert_eq!(
            hex::encode(&*okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
        assert!(hkdf_sha256_expand(&prk, &[], 255 * 32 + 1).is_err());
    }

    // =========================================================================
    // Noise Protocol Framework rev 34: Noise_IK_25519_ChaChaPoly_SHA256 Vector
    // (Standard cacophony/snow inputs cross-verified against independent Noise rev 34
    //  reference built from RFC 7748 + RFC 8439 + RFC 5869 verified primitives)
    // =========================================================================

    #[test]
    fn noise_ik_25519_chachapoly_sha256_standard_vector() {
        assert_eq!(NOISE_IK_PROTOCOL_NAME.len(), 32);

        let prologue = decode_hex("4a6f686e2047616c74"); // "John Galt"
        let init_static = X25519KeyPair::from_secret_bytes(decode_32(
            "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1",
        ));
        let init_ephemeral_seed =
            decode_32("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
        let resp_static = X25519KeyPair::from_secret_bytes(decode_32(
            "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893",
        ));
        let resp_ephemeral_seed =
            decode_32("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");

        assert_eq!(
            resp_static.public_key_hex(),
            "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62"
        );

        let mut initiator = NoiseIkInitiator::new(
            init_static.clone(),
            resp_static.public_key_bytes(),
            &prologue,
        );
        let mut responder = NoiseIkResponder::new(resp_static, &prologue);

        // Flight 1: -> e, es, s, ss
        let m0_pt = decode_hex("4c756477696720766f6e204d69736573"); // "Ludwig von Mises"
        let (f1, init_h1) = initiator
            .write_message_1_with(init_ephemeral_seed, |_| Ok(m0_pt.clone()))
            .expect("flight 1");
        assert_eq!(
            hex::encode(init_h1),
            "7ece73f0675c327cb6a3ab603a4c4b7920889f0ee069085eb4553050bdedcf4a"
        );
        assert_eq!(
            hex::encode(&f1),
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944\
             718da798efbcd91528520204f904b9bd6c7413dccdc214d951e15253e39987f1\
             8146e8cd0873654207148333479d4d16c289f0294b29960a72f48e0b7bba2e89\
             083169825e59642148d492020664ccf7"
        );

        let f1_recv = responder.read_message_1(&f1).expect("read flight 1");
        assert_eq!(f1_recv.payload, m0_pt);
        assert_eq!(f1_recv.h_before_payload1, init_h1);
        assert_eq!(f1_recv.remote_static_pub, init_static.public_key_bytes());

        // Flight 2: <- e, ee, se
        let m1_pt = decode_hex("4d757272617920526f746862617264"); // "Murray Rothbard"
        let (f2, resp_h2, mut resp_transport) = responder
            .write_message_2_with(resp_ephemeral_seed, |_| Ok(m1_pt.clone()))
            .expect("flight 2");
        assert_eq!(
            hex::encode(resp_h2),
            "3a277973784134fd971d9504e838aa80b9bdfade609a718a2297205cee80c10b"
        );
        assert_eq!(
            hex::encode(&f2),
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843\
             5361e70b2ed446e6c9ec387d1d6b3b840f194e373979d241b203c4acafccf5"
        );

        let (m1_dec, init_h2, mut init_transport) =
            initiator.read_message_2(&f2).expect("read flight 2");
        assert_eq!(m1_dec, m1_pt);
        assert_eq!(init_h2, resp_h2);

        let expected_final_h =
            decode_32("0b0f68fb0c27e03ce9b97565995ed4838cc0581b762ef72b062f6a546419fad7");
        assert_eq!(init_transport.handshake_hash(), &expected_final_h);
        assert_eq!(resp_transport.handshake_hash(), &expected_final_h);

        // Transport messages 2, 3, 4, 5
        let m2_pt = decode_hex("462e20412e20486179656b");
        let m2_ct = init_transport.encrypt_frame(&m2_pt).expect("m2");
        assert_eq!(
            hex::encode(&m2_ct),
            "050e9f3c8fac16b68dbce8f8c4bfbf6617c897f9ada4aa29aa19c8"
        );
        assert_eq!(resp_transport.decrypt_frame(&m2_ct).expect("dec m2"), m2_pt);

        let m3_pt = decode_hex("4361726c204d656e676572");
        let m3_ct = resp_transport.encrypt_frame(&m3_pt).expect("m3");
        assert_eq!(
            hex::encode(&m3_ct),
            "344233a6cabb7141d80f3da2fedc311d9646bbb0f505afe403a667"
        );
        assert_eq!(init_transport.decrypt_frame(&m3_ct).expect("dec m3"), m3_pt);

        let m4_pt = decode_hex("4a65616e2d426170746973746520536179");
        let m4_ct = init_transport.encrypt_frame(&m4_pt).expect("m4");
        assert_eq!(
            hex::encode(&m4_ct),
            "62cdeeb172ad7ade7aa7d9e069da5790f12331bfa00177787a1d0810c67dc3b2b4"
        );
        assert_eq!(resp_transport.decrypt_frame(&m4_ct).expect("dec m4"), m4_pt);

        let m5_pt = decode_hex("457567656e2042f6686d20766f6e2042617765726b");
        let m5_ct = resp_transport.encrypt_frame(&m5_pt).expect("m5");
        assert_eq!(
            hex::encode(&m5_ct),
            "029bead1b40992327044d409d9a1f3ad8f36c3c452775d557e18bbeb2e8dfcead32d514024"
        );
        assert_eq!(init_transport.decrypt_frame(&m5_ct).expect("dec m5"), m5_pt);
    }

    #[test]
    fn cipher_state_rekey_and_nonce_exhaustion_fail_closed() {
        let mut send = CipherState::empty();
        let mut recv = CipherState::empty();
        send.initialize_key([0x5A; 32]);
        recv.initialize_key([0x5A; 32]);

        let ct0 = send.encrypt_with_ad(b"ad", b"hello").expect("enc 0");
        // Failed decrypt must NOT increment nonce.
        let mut tampered = ct0.clone();
        tampered[0] ^= 0xFF;
        assert!(recv.decrypt_with_ad(b"ad", &tampered).is_err());
        assert_eq!(recv.nonce(), 0);
        assert_eq!(recv.decrypt_with_ad(b"ad", &ct0).expect("dec 0"), b"hello");
        assert_eq!(recv.nonce(), 1);

        // Synchronized rekey resets nonce to 0 and derives new key.
        send.rekey().expect("rekey send");
        recv.rekey().expect("rekey recv");
        assert_eq!(send.nonce(), 0);
        assert_eq!(recv.nonce(), 0);
        let ct_post = send.encrypt_with_ad(b"", b"post-rekey").expect("enc post");
        assert_eq!(
            recv.decrypt_with_ad(b"", &ct_post).expect("dec post"),
            b"post-rekey"
        );
        // Old ciphertext cannot be replayed under rekeyed cipher.
        assert!(recv.decrypt_with_ad(b"ad", &ct0).is_err());

        // Nonce == u64::MAX must fail closed (never wrap).
        send.nonce = u64::MAX;
        assert!(matches!(
            send.encrypt_with_ad(b"", b"overflow"),
            Err(CryptoError::LimitExceeded(_))
        ));
        recv.nonce = u64::MAX;
        assert!(matches!(
            recv.decrypt_with_ad(b"", &ct_post),
            Err(CryptoError::LimitExceeded(_))
        ));
    }

    #[test]
    fn epsilon_authenticated_noise_ik_handshake_and_payload_binding() {
        let now_ms = 1_700_000_000_000u64;
        let ca = Ed25519KeyPair::from_secret_bytes(&[0x01; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[0x02; 32]);
        let server_ed = Ed25519KeyPair::from_secret_bytes(&[0x03; 32]);
        let client_x = X25519KeyPair::from_secret_bytes([0x12; 32]);
        let server_x = X25519KeyPair::from_secret_bytes([0x13; 32]);

        let client_cert = issue_root_node_cert(
            NodeCertClaims::<String> {
                cert_id: "cert-client-1".to_owned(),
                peer_id: client_ed.peer_id(),
                label: "owner-web".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1000,
                expires_at_ms: now_ms + 3_600_000,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca,
        )
        .expect("issue client cert");
        let server_cert = issue_root_node_cert(
            NodeCertClaims::<String> {
                cert_id: "cert-server-1".to_owned(),
                peer_id: server_ed.peer_id(),
                label: "dev-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1000,
                expires_at_ms: now_ms + 3_600_000,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca,
        )
        .expect("issue server cert");

        let mut initiator =
            NoiseIkInitiator::new(client_x.clone(), server_x.public_key_bytes(), b"");
        let mut responder = NoiseIkResponder::new(server_x.clone(), b"");

        let (f1, _h1) = initiator
            .write_message_1_with([0x21; 32], |h_before_p1| {
                let payload = NoiseFlight1Payload::sign(
                    client_cert.clone(),
                    &client_ed,
                    h_before_p1,
                    &server_x.public_key_bytes(),
                    now_ms,
                    1,
                    Some("web-ui-0.1".to_owned()),
                );
                serde_json::to_vec(&payload).map_err(|e| CryptoError::InvalidEntry(e.to_string()))
            })
            .expect("write f1");

        assert!(f1.len() + 1 >= MIN_FLIGHT1_BYTES);
        assert!(f1.len() < MAX_FLIGHT1_BYTES);

        let f1_recv = responder.read_message_1(&f1).expect("read f1");
        let p1: NoiseFlight1Payload = serde_json::from_slice(&f1_recv.payload).expect("decode p1");
        p1.verify_signature(
            &f1_recv.h_before_payload1,
            &server_x.public_key_bytes(),
            now_ms + 500,
            DEFAULT_FLIGHT1_SKEW_MS,
        )
        .expect("p1 sig ok");

        // Skew > DEFAULT_FLIGHT1_SKEW_MS fails closed.
        assert!(
            p1.verify_signature(
                &f1_recv.h_before_payload1,
                &server_x.public_key_bytes(),
                now_ms + DEFAULT_FLIGHT1_SKEW_MS + 1,
                DEFAULT_FLIGHT1_SKEW_MS,
            )
            .is_err()
        );

        // Wrong responder static key fails closed.
        assert!(
            p1.verify_signature(
                &f1_recv.h_before_payload1,
                &[0x99; 32],
                now_ms,
                DEFAULT_FLIGHT1_SKEW_MS,
            )
            .is_err()
        );

        // Authorize client cert against CA.
        let authz = MeshNodeAuthorizer::new(ca.public_key_hex());
        let authed_client = authz
            .authorize(
                &p1.client_cert,
                &p1.client_cert.claims.peer_id,
                now_ms,
                &Ed25519Verifier,
            )
            .expect("auth client cert");
        assert_eq!(authed_client.trust_tier, NodeTrustTier::OwnerDevice);

        // Replay cache accepts first e_c and rejects replay within 240s.
        let mut replay = Flight1ReplayCache::with_default_window(1024);
        replay
            .check_and_insert(f1_recv.remote_ephemeral_pub, now_ms)
            .expect("first ok");
        assert!(
            replay
                .check_and_insert(f1_recv.remote_ephemeral_pub, now_ms + 1000)
                .is_err()
        );

        // Flight 2
        let (f2, _h2, mut resp_transport) = responder
            .write_message_2_with([0x22; 32], |h_before_p2| {
                let payload = NoiseFlight2Payload::sign(
                    server_cert.clone(),
                    &server_ed,
                    h_before_p2,
                    &f1_recv.remote_static_pub,
                    now_ms + 10,
                    1,
                    Some("epsilon-0.1".to_owned()),
                );
                serde_json::to_vec(&payload).map_err(|e| CryptoError::InvalidEntry(e.to_string()))
            })
            .expect("write f2");

        let (p2_bytes, h2_init, mut init_transport) =
            initiator.read_message_2(&f2).expect("read f2");
        let p2: NoiseFlight2Payload = serde_json::from_slice(&p2_bytes).expect("decode p2");
        p2.verify_signature(
            &h2_init,
            &client_x.public_key_bytes(),
            now_ms + 20,
            DEFAULT_FLIGHT1_SKEW_MS,
        )
        .expect("p2 sig ok");

        // Send a 3-lane mux frame over NoiseTransport!
        let mux_in = NoiseMuxFrame::new(
            NoiseLane::RpcNdjson,
            br#"{"id":1,"method":"daemon.ping"}"#.to_vec(),
        );
        let encoded = mux_in.encode().expect("mux encode");
        let wire_ct = init_transport.encrypt_frame(&encoded).expect("enc mux");
        let wire_pt = resp_transport.decrypt_frame(&wire_ct).expect("dec mux");
        let mux_out = NoiseMuxFrame::decode(&wire_pt).expect("mux decode");
        assert_eq!(mux_out, mux_in);
    }

    #[test]
    fn replay_cache_fail_closed_when_full_and_exact_expiry_under_backward_clock() {
        let mut cache = Flight1ReplayCache::new(DEFAULT_REPLAY_WINDOW_MS, 2);
        let k1 = [0x01; 32];
        let k2 = [0x02; 32];
        let k3 = [0x03; 32];

        // Insert k1 at t=1000, k2 at t=2000 (fills max_entries=2).
        cache.check_and_insert(k1, 1000).expect("insert k1");
        assert!(matches!(
            cache.check_and_insert(k1, 1000 + DEFAULT_REPLAY_WINDOW_MS - 1),
            Err(CryptoError::Unauthorized(_))
        ));
        cache.check_and_insert(k2, 2000).expect("insert k2");
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.by_expiry.len(), 2);

        // When full with unexpired entries, k3 MUST fail closed (LimitExceeded) and MUST NOT
        // evict k1 so replaying k1 STILL fails with Unauthorized!
        assert!(matches!(
            cache.check_and_insert(k3, 3000),
            Err(CryptoError::LimitExceeded(_))
        ));
        assert!(matches!(
            cache.check_and_insert(k1, 3001),
            Err(CryptoError::Unauthorized(_))
        ));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.by_expiry.len(), 2);

        // Once k1 expires at 1000 + window_ms, k1 is evicted cleanly while k2 stays active.
        cache
            .check_and_insert(k3, 1000 + DEFAULT_REPLAY_WINDOW_MS)
            .expect("k3 allowed after k1 expires");
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.by_expiry.len(), 2);
        assert!(matches!(
            cache.check_and_insert(k2, 1000 + DEFAULT_REPLAY_WINDOW_MS + 1),
            Err(CryptoError::Unauthorized(_))
        ));

        // Backward clock steps: insert entries with non-monotonic timestamps and verify exact
        // expiry order with zero stale index entries in `by_expiry`.
        let mut back_cache = Flight1ReplayCache::new(1000, 3);
        back_cache.check_and_insert(k1, 5000).expect("k1 at 5000"); // exp 6000
        back_cache.check_and_insert(k2, 4000).expect("k2 at 4000"); // exp 5000 (earlier!)
        back_cache.check_and_insert(k3, 4500).expect("k3 at 4500"); // exp 5500
        assert_eq!(back_cache.len(), 3);
        assert_eq!(back_cache.by_expiry.len(), 3);

        // At t=5000, k2 (exp=5000) MUST be evicted even though k1 was inserted first!
        back_cache.evict_expired(5000);
        assert_eq!(back_cache.len(), 2);
        assert_eq!(back_cache.by_expiry.len(), 2);
        assert!(!back_cache.entries.contains_key(&k2));
        assert!(back_cache.entries.contains_key(&k1));
        assert!(back_cache.entries.contains_key(&k3));

        // At t=5500, k3 (exp=5500) is evicted; at t=6000, k1 (exp=6000) is evicted.
        back_cache.evict_expired(5500);
        assert_eq!(back_cache.len(), 1);
        assert_eq!(back_cache.by_expiry.len(), 1);
        assert!(back_cache.entries.contains_key(&k1));

        back_cache.evict_expired(6000);
        assert!(back_cache.is_empty());
        assert!(back_cache.by_expiry.is_empty());
    }

    #[test]
    fn noise_mux_frame_strict_validation() {
        for lane in [
            NoiseLane::Control,
            NoiseLane::RpcNdjson,
            NoiseLane::BinaryChunk,
        ] {
            let f = NoiseMuxFrame::new(lane, vec![1, 2, 3, 4]);
            let enc = f.encode().expect("encode");
            assert_eq!(NoiseMuxFrame::decode(&enc).expect("decode"), f);
        }

        // Unknown lane fails closed.
        assert!(NoiseMuxFrame::decode(&[0x03, 0x00, 0, 0, 0, 0]).is_err());
        // Reserved flags fail closed on both encode and decode.
        let bad_flags = NoiseMuxFrame {
            lane: NoiseLane::Control,
            flags: 0x01,
            payload: vec![],
        };
        assert!(bad_flags.encode().is_err());
        assert!(NoiseMuxFrame::decode(&[0x00, 0x80, 0, 0, 0, 0]).is_err());
        // Truncated header & body fail closed.
        assert!(NoiseMuxFrame::decode(&[0x00, 0x00, 0x00]).is_err());
        assert!(NoiseMuxFrame::decode(&[0x00, 0x00, 0, 0, 0, 4, 1, 2]).is_err());
        // Trailing garbage fails closed.
        assert!(NoiseMuxFrame::decode(&[0x00, 0x00, 0, 0, 0, 1, 0xAA, 0xBB]).is_err());
        // Oversized payload fails closed.
        let f = NoiseMuxFrame::new(NoiseLane::BinaryChunk, vec![0u8; 10]);
        assert!(matches!(
            f.encode_with_limit(4),
            Err(CryptoError::LimitExceeded(_))
        ));
        let enc = f.encode().expect("enc");
        assert!(matches!(
            NoiseMuxFrame::decode_with_limit(&enc, 4),
            Err(CryptoError::LimitExceeded(_))
        ));
    }
}
