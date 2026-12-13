//! Real Ed25519 swarm CA / peer keys and ChaCha20-Poly1305 AEAD cipher (ADR 0016, `[D39]` `[D50]` `[D52]`).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use epsilon_core::{CoreError, CoreResult, EnvelopeCipher, SignatureSigner, SignatureVerifier};
use epsilon_proto::PeerId;
use rand::TryRngCore;
use rand::rngs::OsRng;
use zeroize::Zeroize;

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

/// Upper bound on key file size when loading from disk (`PR-08` bounded read).
const MAX_KEY_FILE_BYTES: u64 = 256;

/// Real Ed25519 signing keypair for swarm CA root keys and `iroh` peer identities
/// (`[D39]` `[D50]`, ADR 0016).
///
/// The underlying [`SigningKey`] is zeroized on drop via `ed25519-dalek`'s `zeroize` feature,
/// and [`fmt::Debug`] strictly redacts private key material.
#[derive(Clone)]
pub struct Ed25519KeyPair {
    signing_key: SigningKey,
}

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
        epsilon_core::constant_time_eq(&self.signing_key.to_bytes(), &other.signing_key.to_bytes())
    }
}

impl Eq for Ed25519KeyPair {}

impl Ed25519KeyPair {
    /// Generate a fresh Ed25519 keypair from the operating system CSPRNG.
    pub fn try_generate() -> CoreResult<Self> {
        let mut seed = [0u8; ED25519_KEY_LEN];
        OsRng
            .try_fill_bytes(&mut seed)
            .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { signing_key })
    }

    /// Generate a fresh Ed25519 keypair from the operating system CSPRNG.
    ///
    /// Panics only if the OS CSPRNG is completely unavailable.
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable")
    }

    /// Construct an [`Ed25519KeyPair`] from a raw 32-byte private seed.
    pub fn from_secret_bytes(bytes: &[u8; ED25519_KEY_LEN]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    /// Construct an [`Ed25519KeyPair`] from a byte slice, failing closed if length != 32.
    pub fn from_secret_slice(bytes: &[u8]) -> CoreResult<Self> {
        let mut arr = [0u8; ED25519_KEY_LEN];
        if bytes.len() != ED25519_KEY_LEN {
            return Err(CoreError::InvalidEntry(format!(
                "invalid Ed25519 secret key length: expected {ED25519_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        arr.copy_from_slice(bytes);
        let kp = Self::from_secret_bytes(&arr);
        arr.zeroize();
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

    /// Convert this keypair into an [`iroh::SecretKey`] sharing the exact same Ed25519 identity.
    pub fn to_iroh_secret_key(&self) -> iroh::SecretKey {
        let mut bytes = self.secret_bytes();
        let sk = iroh::SecretKey::from_bytes(&bytes);
        bytes.zeroize();
        sk
    }

    /// Construct an [`Ed25519KeyPair`] from an [`iroh::SecretKey`].
    pub fn from_iroh_secret_key(secret: &iroh::SecretKey) -> Self {
        let mut bytes = secret.to_bytes();
        let kp = Self::from_secret_bytes(&bytes);
        bytes.zeroize();
        kp
    }

    /// Atomically save this private key to `path` with strict `0600` Unix permissions
    /// (temp file in the same directory + `sync_all` + `rename`).
    ///
    /// Fails closed if `path` is a symlink or directory.
    pub fn save_to_file(&self, path: &Path) -> CoreResult<()> {
        let parent = path.parent().ok_or_else(|| {
            CoreError::InvalidEntry(format!(
                "key path '{}' has no parent directory",
                path.display()
            ))
        })?;
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        ensure_private_parent_dir(dir)?;

        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to write key through symlink '{}'",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to write key to directory '{}'",
                    path.display()
                )));
            }
        }

        let tmp_path = unique_temp_path(dir, path)?;
        let mut secret = self.secret_bytes();
        let mut encoded = hex::encode(secret);
        secret.zeroize();
        encoded.push('\n');

        let write_result = (|| -> CoreResult<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .map_err(|err| {
                        CoreError::Io(format!(
                            "failed to create temp key file '{}': {err}",
                            tmp_path.display()
                        ))
                    })?;
                f.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|err| {
                        CoreError::Io(format!(
                            "failed to set 0600 permissions on '{}': {err}",
                            tmp_path.display()
                        ))
                    })?;
                f
            };
            #[cfg(not(unix))]
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed to create temp key file '{}': {err}",
                        tmp_path.display()
                    ))
                })?;

            file.write_all(encoded.as_bytes()).map_err(|err| {
                CoreError::Io(format!(
                    "failed to write temp key file '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                CoreError::Io(format!(
                    "failed to sync temp key file '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            drop(file);

            fs::rename(&tmp_path, path).map_err(|err| {
                CoreError::Io(format!(
                    "failed to atomically rename temp key '{}' to '{}': {err}",
                    tmp_path.display(),
                    path.display()
                ))
            })?;
            Ok(())
        })();

        encoded.zeroize();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Load an Ed25519 private key from `path`, failing closed on:
    /// - missing file (`CoreError::NotFound`)
    /// - symlinks (`O_NOFOLLOW` on Unix) or non-regular files (opened with `O_NONBLOCK` on Unix
    ///   so FIFOs never hang `open(2)`)
    /// - insecure Unix permissions (any group, other, execute, or special mode bits set)
    /// - oversized or malformed key content
    pub fn load_from_file(path: &Path) -> CoreResult<Self> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new().read(true).open(path);

        let file = match file {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CoreError::NotFound(format!(
                    "key file '{}' not found",
                    path.display()
                )));
            }
            Err(err) => {
                return Err(CoreError::Io(format!(
                    "failed to open key file '{}': {err}",
                    path.display()
                )));
            }
        };

        let meta = file.metadata().map_err(|err| {
            CoreError::Io(format!(
                "failed to stat key file '{}': {err}",
                path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(CoreError::InvalidState(format!(
                "refusing to load non-regular key path '{}'",
                path.display()
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            // Reject any group/other bits (0o077), execute bit (0o100), or special bits (0o7000).
            if (mode & 0o7177) != 0 {
                return Err(CoreError::InvalidState(format!(
                    "refusing to load key file '{}' with insecure permissions {:04o}; expected 0600",
                    path.display(),
                    mode & 0o7777
                )));
            }
        }

        let mut raw = Vec::with_capacity(65);
        file.take(MAX_KEY_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|err| {
                CoreError::Io(format!(
                    "failed to read key file '{}': {err}",
                    path.display()
                ))
            })?;
        if (raw.len() as u64) > MAX_KEY_FILE_BYTES {
            raw.zeroize();
            return Err(CoreError::InvalidEntry(format!(
                "key file '{}' exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)",
                path.display()
            )));
        }

        let parse_res = parse_key_file_bytes(&raw);
        raw.zeroize();
        parse_res
    }

    /// Load an existing `0600` key from `path`, or generate and atomically save one if `path`
    /// does not exist.
    ///
    /// Fails closed (without overwriting) if `path` exists with insecure permissions or
    /// malformed contents.
    pub fn load_or_generate(path: &Path) -> CoreResult<Self> {
        match Self::load_from_file(path) {
            Ok(kp) => Ok(kp),
            Err(CoreError::NotFound(_)) => {
                let kp = Self::try_generate()?;
                kp.save_to_file(path)?;
                Ok(kp)
            }
            Err(err) => Err(err),
        }
    }
}

impl SignatureSigner for Ed25519KeyPair {
    fn public_key_hex(&self) -> String {
        Ed25519KeyPair::public_key_hex(self)
    }

    fn sign(&self, payload: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(payload);
        hex::encode(sig.to_bytes())
    }
}

/// Strict Ed25519 signature verifier implementing [`SignatureVerifier`] using
/// [`VerifyingKey::verify_strict`] (`[D39]` `[D50]`, `PR-08`).
///
/// Rejects malformed hex, non-lowercase hex, invalid curve points, small-order keys,
/// and malleable / non-canonical Ed25519 signatures.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519Verifier;

impl SignatureVerifier for Ed25519Verifier {
    fn verify(&self, public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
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

/// 32-byte symmetric swarm key for zero-knowledge `RendezvousEnvelope` encryption (`[D52]`).
///
/// Redacts its contents in [`fmt::Debug`] and zeroizes key material on drop.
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

impl PartialEq for SwarmKey {
    fn eq(&self, other: &Self) -> bool {
        epsilon_core::constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for SwarmKey {}

impl SwarmKey {
    /// Generate a fresh 32-byte swarm key using the OS CSPRNG.
    pub fn try_generate() -> CoreResult<Self> {
        let mut bytes = [0u8; CHACHA20_POLY1305_KEY_LEN];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
        Ok(Self { bytes })
    }

    /// Generate a fresh 32-byte swarm key using the OS CSPRNG.
    pub fn generate() -> Self {
        Self::try_generate().expect("OS CSPRNG unavailable")
    }

    /// Construct a [`SwarmKey`] from a 32-byte array.
    pub fn from_bytes(bytes: [u8; CHACHA20_POLY1305_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Construct a [`SwarmKey`] from a byte slice, failing closed if `slice.len() != 32`.
    pub fn from_slice(slice: &[u8]) -> CoreResult<Self> {
        if slice.len() != CHACHA20_POLY1305_KEY_LEN {
            return Err(CoreError::InvalidEntry(format!(
                "invalid ChaCha20-Poly1305 key length: expected {CHACHA20_POLY1305_KEY_LEN} bytes, got {}",
                slice.len()
            )));
        }
        let mut bytes = [0u8; CHACHA20_POLY1305_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }

    /// Access the raw 32-byte key array.
    pub fn as_bytes(&self) -> &[u8; CHACHA20_POLY1305_KEY_LEN] {
        &self.bytes
    }
}

/// Real ChaCha20-Poly1305 AEAD cipher implementing [`EnvelopeCipher`] for zero-knowledge
/// `RendezvousEnvelope`s (`[D52]`, `PR-08`, ADR 0016).
///
/// Requires a 32-byte symmetric swarm key and a 12-byte nonce, authenticating `aad` metadata
/// alongside the ciphertext. Fails closed on wrong key length, wrong nonce length, tampered
/// ciphertext, or tampered AAD.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChaCha20Poly1305Cipher;

impl ChaCha20Poly1305Cipher {
    /// Generate a fresh 12-byte random nonce using the OS CSPRNG.
    pub fn try_generate_nonce() -> CoreResult<[u8; CHACHA20_POLY1305_NONCE_LEN]> {
        let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
        Ok(nonce)
    }

    /// Generate a fresh 12-byte random nonce using the OS CSPRNG.
    pub fn generate_nonce() -> [u8; CHACHA20_POLY1305_NONCE_LEN] {
        Self::try_generate_nonce().expect("OS CSPRNG unavailable")
    }

    /// Encrypt `plaintext` with `aad` using an arbitrary key slice, failing closed if
    /// `key.len() != 32` or `nonce.len() != 12`.
    pub fn encrypt_with_key_slice(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CoreResult<Vec<u8>> {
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
    ) -> CoreResult<Vec<u8>> {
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
    ) -> CoreResult<Vec<u8>> {
        if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
            return Err(CoreError::InvalidEntry(format!(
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
            .map_err(|_| {
                CoreError::InvalidState("ChaCha20-Poly1305 AEAD encryption failed".to_owned())
            })
    }

    fn decrypt(
        &self,
        key: &[u8; CHACHA20_POLY1305_KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CoreResult<Vec<u8>> {
        if nonce.len() != CHACHA20_POLY1305_NONCE_LEN {
            return Err(CoreError::InvalidEntry(format!(
                "invalid ChaCha20-Poly1305 nonce length: expected {CHACHA20_POLY1305_NONCE_LEN} bytes, got {}",
                nonce.len()
            )));
        }
        if ciphertext.len() < CHACHA20_POLY1305_TAG_LEN {
            return Err(CoreError::InvalidState(format!(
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
                CoreError::InvalidState(
                    "ChaCha20-Poly1305 AEAD authentication failed (wrong key, wrong nonce, tampered ciphertext, or tampered AAD)".to_owned(),
                )
            })
    }
}

fn parse_key_file_bytes(raw: &[u8]) -> CoreResult<Ed25519KeyPair> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| CoreError::InvalidEntry("key file contains non-UTF-8 bytes".to_owned()))?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    let mut seed = decode_strict_lowercase_hex::<ED25519_KEY_LEN>(trimmed).ok_or_else(|| {
        CoreError::InvalidEntry(
            "invalid Ed25519 key file: expected exactly 64 lowercase hex characters".to_owned(),
        )
    })?;
    let kp = Ed25519KeyPair::from_secret_bytes(&seed);
    seed.zeroize();
    Ok(kp)
}

fn decode_strict_lowercase_hex<const N: usize>(input: &str) -> Option<[u8; N]> {
    if input.len() != N * 2 {
        return None;
    }
    if !input
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(input, &mut out).ok()?;
    Some(out)
}

fn ensure_private_parent_dir(dir: &Path) -> CoreResult<()> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(CoreError::InvalidState(format!(
                "key parent path '{}' is not a directory",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|err| {
        CoreError::Io(format!(
            "failed to create key directory '{}': {err}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            CoreError::Io(format!(
                "failed to set 0700 permissions on '{}': {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn unique_temp_path(dir: &Path, target: &Path) -> CoreResult<PathBuf> {
    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("key");
    let suffix = hex::encode(rand_bytes);
    Ok(dir.join(format!(".{base}.tmp.{}.{suffix}", std::process::id())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_keypair_debug_redacts_secret_and_matches_iroh_identity() {
        let kp = Ed25519KeyPair::generate();
        let secret_hex = hex::encode(kp.secret_bytes());
        let debug_str = format!("{kp:?}");
        assert!(debug_str.contains(&kp.public_key_hex()));
        assert!(debug_str.contains("<redacted>"));
        assert!(!debug_str.contains(&secret_hex));

        // Verify byte-identical identity with iroh::SecretKey / EndpointId.
        let iroh_sk = kp.to_iroh_secret_key();
        assert_eq!(iroh_sk.public().to_string(), kp.public_key_hex());
        assert_eq!(Ed25519KeyPair::from_iroh_secret_key(&iroh_sk), kp);
    }

    #[test]
    fn ed25519_verifier_rejects_malleable_and_non_canonical_signatures() {
        let kp = Ed25519KeyPair::generate();
        let verifier = Ed25519Verifier;
        let msg = b"epsilon zero-trust payload";
        let sig_hex = kp.sign(msg);
        assert!(verifier.verify(&kp.public_key_hex(), msg, &sig_hex));

        // Uppercase hex must fail closed.
        assert!(!verifier.verify(&kp.public_key_hex().to_uppercase(), msg, &sig_hex));
        assert!(!verifier.verify(&kp.public_key_hex(), msg, &sig_hex.to_uppercase()));

        // Construct a non-canonical signature with S >= L (all 0xff in S half).
        let mut sig_bytes = hex::decode(&sig_hex).expect("valid hex");
        sig_bytes[32..64].fill(0xff);
        let non_canonical_hex = hex::encode(&sig_bytes);
        assert!(!verifier.verify(&kp.public_key_hex(), msg, &non_canonical_hex));

        // Small-order public key (identity point: 0x01 followed by 31 zero bytes) must fail closed.
        let mut small_order_pk = [0u8; 32];
        small_order_pk[0] = 1;
        let small_order_sig = [0u8; 64];
        assert!(!verifier.verify(
            &hex::encode(small_order_pk),
            msg,
            &hex::encode(small_order_sig)
        ));
    }

    #[test]
    fn swarm_key_debug_redacts_secret_and_checks_length() {
        let key = SwarmKey::generate();
        let debug_str = format!("{key:?}");
        assert_eq!(debug_str, "SwarmKey(<redacted>)");
        assert!(SwarmKey::from_slice(&[0u8; 31]).is_err());
        assert!(SwarmKey::from_slice(&[0u8; 33]).is_err());
        assert!(SwarmKey::from_slice(key.as_bytes()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn ed25519_load_from_file_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::sync::mpsc;
        use std::time::Duration;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let fifo_path = tmp.path().join("key.fifo");
        let c_path = CString::new(fifo_path.as_os_str().as_bytes()).expect("valid CString path");

        // SAFETY: c_path is a valid NUL-terminated path created from CString.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

        let path_for_thread = fifo_path.clone();
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let load_res = Ed25519KeyPair::load_from_file(&path_for_thread);
            let load_or_gen_res = Ed25519KeyPair::load_or_generate(&path_for_thread);
            let _ = tx.send((load_res, load_or_gen_res));
        });

        let (load_res, load_or_gen_res) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("load_from_file hung on FIFO instead of failing closed via O_NONBLOCK");
        handle.join().expect("fifo loader thread panicked");

        match load_res {
            Err(CoreError::InvalidState(msg)) => {
                assert!(
                    msg.contains("non-regular"),
                    "expected non-regular error message, got: {msg}"
                );
            }
            other => panic!("expected InvalidState(non-regular) for FIFO, got: {other:?}"),
        }
        assert!(
            matches!(load_or_gen_res, Err(CoreError::InvalidState(_))),
            "expected load_or_generate to fail closed on FIFO without overwriting, got: {load_or_gen_res:?}"
        );
    }
}
