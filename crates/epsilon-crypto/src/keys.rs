//! Ed25519 signing/verification keys and ChaCha20-Poly1305 AEAD symmetric cipher
//! (`[D39]`, `[D50]`, `[D52]`, `PR-08`, ADR 0016, ADR 0021).
//!
//! 100% `wasm32-unknown-unknown` clean: deterministic/explicit-bytes constructors work
//! unconditionally, while OS CSPRNG generators (`try_generate`, `generate`, `try_generate_nonce`,
//! `generate_nonce`, `EnvelopeCipher::seal`) are gated behind `#[cfg(not(target_arch = "wasm32"))]`.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use epsilon_proto::PeerId;
#[cfg(not(target_arch = "wasm32"))]
use rand::TryRngCore;
#[cfg(not(target_arch = "wasm32"))]
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{constant_time_eq, decode_strict_lowercase_hex};
use crate::error::{CryptoError, CryptoResult};

/// Expected byte length of an Ed25519 private seed or public key.
pub const ED25519_KEY_LEN: usize = 32;

/// Expected byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Expected byte length of a ChaCha20-Poly1305 symmetric swarm key.
pub const CHACHA20_POLY1305_KEY_LEN: usize = 32;

/// Expected byte length of a ChaCha20-Poly1305 AEAD nonce.
pub const CHACHA20_POLY1305_NONCE_LEN: usize = 12;

/// Byte length of the Poly1305 authentication tag appended to ciphertext.
pub const CHACHA20_POLY1305_TAG_LEN: usize = 16;

/// Pure signature verification seam keeping callers crypto-implementation agnostic (`[D39]` `[D50]`).
pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool;
}

/// Pure signature generation seam keeping callers crypto-implementation agnostic (`[D39]` `[D50]`).
pub trait SignatureSigner: Send + Sync {
    fn public_key_hex(&self) -> String;
    fn sign(&self, payload: &[u8]) -> String;
}

/// Pure symmetric AEAD cipher seam for zero-knowledge `RendezvousEnvelope`s (`[D52]`, ADR 0016).
pub trait EnvelopeCipher: Send + Sync {
    fn encrypt(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>>;

    fn decrypt(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>>;

    /// Generate a fresh 12-byte OS CSPRNG nonce and AEAD-seal `plaintext` with `aad`.
    #[cfg(not(target_arch = "wasm32"))]
    fn seal(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<([u8; CHACHA20_POLY1305_NONCE_LEN], Vec<u8>)> {
        let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| CryptoError::Io(format!("OS CSPRNG failed: {err}")))?;
        let ciphertext = self.encrypt(key, &nonce, aad, plaintext)?;
        Ok((nonce, ciphertext))
    }
}

/// Real Ed25519 signing keypair for swarm CA root keys, Personal Mesh identities, and
/// owner mobile approval signing (`[D39]`, `[D50]`, `[D70]`, ADR 0016, ADR 0021).
///
/// The underlying [`SigningKey`] is zeroized on drop via `ed25519-dalek`'s `zeroize` feature,
/// [`fmt::Debug`] strictly redacts private key material, and [`PartialEq`] compares secret
/// key material in constant time.
#[derive(Clone)]
pub struct Ed25519KeyPair {
    signing_key: SigningKey,
}

impl ZeroizeOnDrop for Ed25519KeyPair {}

impl fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public_key_hex", &self.public_key_hex())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl PartialEq for Ed25519KeyPair {
    fn eq(&self, other: &Self) -> bool {
        let mut lhs = self.signing_key.to_bytes();
        let mut rhs = other.signing_key.to_bytes();
        let eq = constant_time_eq(&lhs, &rhs);
        lhs.zeroize();
        rhs.zeroize();
        eq
    }
}

impl Eq for Ed25519KeyPair {}

impl Ed25519KeyPair {
    /// Generate a fresh Ed25519 keypair from the operating system CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn try_generate() -> CryptoResult<Self> {
        let mut seed = [0u8; ED25519_KEY_LEN];
        OsRng
            .try_fill_bytes(&mut seed)
            .map_err(|err| CryptoError::Io(format!("OS CSPRNG failed: {err}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { signing_key })
    }

    /// Generate a fresh Ed25519 keypair from the operating system CSPRNG.
    ///
    /// Panics only if the OS CSPRNG is completely unavailable.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable")
    }

    /// Construct an [`Ed25519KeyPair`] from a raw 32-byte private seed.
    pub fn from_secret_bytes(bytes: &[u8; ED25519_KEY_LEN]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    /// Alias for [`Self::from_secret_bytes`].
    pub fn from_secret_key_bytes(bytes: &[u8; ED25519_KEY_LEN]) -> Self {
        Self::from_secret_bytes(bytes)
    }

    /// Alias for [`Self::from_secret_bytes`].
    pub fn from_bytes(bytes: &[u8; ED25519_KEY_LEN]) -> Self {
        Self::from_secret_bytes(bytes)
    }

    /// Construct an [`Ed25519KeyPair`] from a byte slice, failing closed if length != 32.
    pub fn from_secret_slice(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != ED25519_KEY_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid Ed25519 secret key length: expected {ED25519_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; ED25519_KEY_LEN];
        arr.copy_from_slice(bytes);
        let kp = Self::from_secret_bytes(&arr);
        arr.zeroize();
        Ok(kp)
    }

    /// Construct an [`Ed25519KeyPair`] from a strict 64-character lowercase hexadecimal seed.
    pub fn from_secret_hex(raw: &str) -> CryptoResult<Self> {
        let mut seed = decode_strict_lowercase_hex::<ED25519_KEY_LEN>(raw).ok_or_else(|| {
            CryptoError::InvalidInput(
                "invalid Ed25519 secret key hex: expected exactly 64 lowercase hex characters"
                    .to_owned(),
            )
        })?;
        let kp = Self::from_secret_bytes(&seed);
        seed.zeroize();
        Ok(kp)
    }

    /// Export the raw 32-byte private seed. Callers should zeroize copies promptly.
    pub fn secret_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.signing_key.to_bytes()
    }

    /// Return the 32-byte compressed Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Return the 64-character lowercase hex Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    /// Return this keypair's public key formatted as a validated [`PeerId`].
    pub fn peer_id(&self) -> PeerId {
        PeerId(self.public_key_hex())
    }

    /// Sign arbitrary bytes and return the 128-character lowercase hex Ed25519 signature.
    pub fn sign_bytes(&self, payload: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(payload);
        hex::encode(sig.to_bytes())
    }
}

impl SignatureSigner for Ed25519KeyPair {
    fn public_key_hex(&self) -> String {
        Ed25519KeyPair::public_key_hex(self)
    }

    fn sign(&self, payload: &[u8]) -> String {
        Ed25519KeyPair::sign_bytes(self, payload)
    }
}

/// Strict Ed25519 signature verifier implementing [`SignatureVerifier`] using
/// [`VerifyingKey::verify_strict`] (`[D39]`, `[D50]`, `PR-08`).
///
/// Rejects malformed hex, non-lowercase hex, invalid curve points, small-order keys,
/// and malleable / non-canonical Ed25519 signatures.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519Verifier;

impl Ed25519Verifier {
    /// Standalone strict Ed25519 verification helper over hex-encoded key and signature.
    pub fn verify_strict_hex(public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
        let Some(pk_bytes) = decode_strict_lowercase_hex::<ED25519_KEY_LEN>(public_key_hex) else {
            return false;
        };
        let Some(sig_bytes) = decode_strict_lowercase_hex::<ED25519_SIGNATURE_LEN>(signature_hex)
        else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key.verify_strict(payload, &signature).is_ok()
    }
}

impl SignatureVerifier for Ed25519Verifier {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
        Self::verify_strict_hex(public_key_hex, payload, signature_hex)
    }
}

/// 32-byte symmetric swarm key for zero-knowledge `RendezvousEnvelope` encryption (`[D52]`).
///
/// Redacts its contents in [`fmt::Debug`], compares in constant time, and zeroizes key material on drop.
#[derive(Clone)]
pub struct SwarmKey {
    bytes: [u8; CHACHA20_POLY1305_KEY_LEN],
}

impl fmt::Debug for SwarmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SwarmKey(<redacted>)")
    }
}

impl Drop for SwarmKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for SwarmKey {}

impl PartialEq for SwarmKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for SwarmKey {}

impl SwarmKey {
    /// Generate a fresh 32-byte swarm key using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn try_generate() -> CryptoResult<Self> {
        let mut bytes = [0u8; CHACHA20_POLY1305_KEY_LEN];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|err| CryptoError::Io(format!("OS CSPRNG failed: {err}")))?;
        Ok(Self { bytes })
    }

    /// Generate a fresh 32-byte swarm key using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable")
    }

    /// Construct a [`SwarmKey`] from a 32-byte array.
    pub fn from_bytes(bytes: [u8; CHACHA20_POLY1305_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Construct a [`SwarmKey`] from a byte slice, failing closed if `slice.len() != 32`.
    pub fn from_slice(slice: &[u8]) -> CryptoResult<Self> {
        if slice.len() != CHACHA20_POLY1305_KEY_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid ChaCha20-Poly1305 key length: expected {CHACHA20_POLY1305_KEY_LEN} bytes, got {}",
                slice.len()
            )));
        }
        let mut bytes = [0u8; CHACHA20_POLY1305_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }

    /// Construct a [`SwarmKey`] from a strict 64-character lowercase hexadecimal string.
    pub fn from_hex(raw: &str) -> CryptoResult<Self> {
        let mut bytes =
            decode_strict_lowercase_hex::<CHACHA20_POLY1305_KEY_LEN>(raw).ok_or_else(|| {
                CryptoError::InvalidInput(
                    "invalid swarm key hex: expected exactly 64 lowercase hex characters"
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

/// Real ChaCha20-Poly1305 AEAD cipher implementing [`EnvelopeCipher`] for zero-knowledge
/// `RendezvousEnvelope`s (`[D52]`, `PR-08`, ADR 0016, ADR 0021).
///
/// Requires a 32-byte symmetric swarm key and a 12-byte nonce, authenticating `aad` metadata
/// alongside the ciphertext. Fails closed on wrong key length, wrong nonce length, tampered
/// ciphertext, or tampered AAD.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChaCha20Poly1305Cipher;

impl ChaCha20Poly1305Cipher {
    /// Generate a fresh 12-byte random nonce using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn try_generate_nonce() -> CryptoResult<[u8; CHACHA20_POLY1305_NONCE_LEN]> {
        let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| CryptoError::Io(format!("OS CSPRNG failed: {err}")))?;
        Ok(nonce)
    }

    /// Generate a fresh 12-byte random nonce using the OS CSPRNG.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate_nonce() -> [u8; CHACHA20_POLY1305_NONCE_LEN] {
        Self::try_generate_nonce().expect("OS CSPRNG unavailable")
    }

    /// WASM-clean explicit-nonce AEAD encryption.
    pub fn seal_with_nonce(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.encrypt(key, nonce, aad, plaintext)
    }

    /// WASM-clean explicit-nonce AEAD decryption.
    pub fn open_with_nonce(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.decrypt(key, nonce, aad, ciphertext)
    }

    /// Encrypt `plaintext` with `aad` using an arbitrary key slice, failing closed if
    /// `key.len() != 32` or `nonce.len() != 12`.
    pub fn encrypt_with_key_slice(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let swarm_key = SwarmKey::from_slice(key)?;
        self.encrypt(swarm_key.as_bytes(), nonce, aad, plaintext)
    }

    /// Decrypt `ciphertext` with `aad` using an arbitrary key slice, failing closed if
    /// `key.len() != 32`, `nonce.len() != 12`, or AEAD authentication fails.
    pub fn decrypt_with_key_slice(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let swarm_key = SwarmKey::from_slice(key)?;
        self.decrypt(swarm_key.as_bytes(), nonce, aad, ciphertext)
    }
}

impl EnvelopeCipher for ChaCha20Poly1305Cipher {
    fn encrypt(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid ChaCha20-Poly1305 nonce length: expected {CHACHA20_POLY1305_NONCE_LEN} bytes, got {}",
                nonce.len()
            )));
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let nonce = Nonce::from_slice(nonce);
        cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::Crypto("ChaCha20-Poly1305 AEAD encryption failed".to_owned()))
    }

    fn decrypt(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
            return Err(CryptoError::InvalidEntry(format!(
                "invalid ChaCha20-Poly1305 nonce length: expected {CHACHA20_POLY1305_NONCE_LEN} bytes, got {}",
                nonce.len()
            )));
        }
        if ciphertext.len() < CHACHA20_POLY1305_TAG_LEN {
            return Err(CryptoError::Crypto(format!(
                "invalid ChaCha20-Poly1305 ciphertext: length {} is shorter than {CHACHA20_POLY1305_TAG_LEN}-byte tag",
                ciphertext.len()
            )));
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let nonce = Nonce::from_slice(nonce);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                CryptoError::Crypto(
                    "ChaCha20-Poly1305 AEAD authentication failed (wrong key, wrong nonce, tampered ciphertext, or tampered AAD)".to_owned(),
                )
            })
    }
}
