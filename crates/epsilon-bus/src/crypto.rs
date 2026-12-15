//! OS key-file persistence (`0600` + `O_NOFOLLOW` + `O_NONBLOCK`) and `iroh::SecretKey`
//! conversion adapters over [`epsilon_crypto::Ed25519KeyPair`] (ADR 0016, ADR 0021,
//! `OPP-01`, `[D39]`, `[D50]`, `[D52]`, `[D85]`).
//!
//! All cryptographic primitives live in the single audited `epsilon-crypto` leaf crate.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use epsilon_crypto::Zeroize;
pub use epsilon_crypto::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, SwarmKey,
};
use rand::TryRngCore;
use rand::rngs::OsRng;

use crate::{BusError, BusResult};

/// Upper bound on key file size when loading from disk (`PR-08` bounded read).
const MAX_KEY_FILE_BYTES: u64 = 256;

/// OS filesystem and `iroh` identity extension methods for [`Ed25519KeyPair`].
pub trait Ed25519KeyPairExt: Sized {
    /// Convert this keypair into an [`iroh::SecretKey`] sharing the exact same Ed25519 identity.
    fn to_iroh_secret_key(&self) -> iroh::SecretKey;

    /// Construct an [`Ed25519KeyPair`] from an [`iroh::SecretKey`].
    fn from_iroh_secret_key(secret: &iroh::SecretKey) -> Self;

    /// Atomically save this private key to `path` with strict `0600` Unix permissions
    /// (temp file in the same directory + `sync_all` + `rename`).
    ///
    /// Fails closed if `path` is a symlink or directory.
    fn save_to_file(&self, path: &Path) -> BusResult<()>;

    /// Load an Ed25519 private key from `path`, failing closed on missing file, symlinks,
    /// non-regular files (including FIFOs via `O_NONBLOCK`), insecure permissions, or malformed
    /// content.
    fn load_from_file(path: &Path) -> BusResult<Self>;

    /// Load an existing `0600` key from `path`, or generate and atomically save one if `path`
    /// does not exist. Fails closed without overwriting on insecure permissions or corruption.
    fn load_or_generate(path: &Path) -> BusResult<Self>;
}

impl Ed25519KeyPairExt for Ed25519KeyPair {
    fn to_iroh_secret_key(&self) -> iroh::SecretKey {
        let mut bytes = self.secret_bytes();
        let sk = iroh::SecretKey::from_bytes(&bytes);
        bytes.zeroize();
        sk
    }

    fn from_iroh_secret_key(secret: &iroh::SecretKey) -> Self {
        let mut bytes = secret.to_bytes();
        let kp = Self::from_secret_bytes(&bytes);
        bytes.zeroize();
        kp
    }

    fn save_to_file(&self, path: &Path) -> BusResult<()> {
        let parent = path.parent().ok_or_else(|| {
            BusError::InvalidEntry(format!(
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
                return Err(BusError::InvalidState(format!(
                    "refusing to write key through symlink '{}'",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(BusError::InvalidState(format!(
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

        let write_result = (|| -> BusResult<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .map_err(|err| {
                        BusError::Io(format!(
                            "failed to create temp key file '{}': {err}",
                            tmp_path.display()
                        ))
                    })?;
                f.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|err| {
                        BusError::Io(format!(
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
                    BusError::Io(format!(
                        "failed to create temp key file '{}': {err}",
                        tmp_path.display()
                    ))
                })?;

            file.write_all(encoded.as_bytes()).map_err(|err| {
                BusError::Io(format!(
                    "failed to write temp key file '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                BusError::Io(format!(
                    "failed to sync temp key file '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            drop(file);

            fs::rename(&tmp_path, path).map_err(|err| {
                BusError::Io(format!(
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

    fn load_from_file(path: &Path) -> BusResult<Self> {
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
                return Err(BusError::NotFound(format!(
                    "key file '{}' not found",
                    path.display()
                )));
            }
            Err(err) => {
                return Err(BusError::Io(format!(
                    "failed to open key file '{}': {err}",
                    path.display()
                )));
            }
        };

        let meta = file.metadata().map_err(|err| {
            BusError::Io(format!(
                "failed to stat key file '{}': {err}",
                path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(BusError::InvalidState(format!(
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
                return Err(BusError::InvalidState(format!(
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
                BusError::Io(format!(
                    "failed to read key file '{}': {err}",
                    path.display()
                ))
            })?;
        if (raw.len() as u64) > MAX_KEY_FILE_BYTES {
            raw.zeroize();
            return Err(BusError::InvalidEntry(format!(
                "key file '{}' exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)",
                path.display()
            )));
        }

        let parse_res = parse_key_file_bytes(&raw);
        raw.zeroize();
        parse_res
    }

    fn load_or_generate(path: &Path) -> BusResult<Self> {
        match Self::load_from_file(path) {
            Ok(kp) => Ok(kp),
            Err(BusError::NotFound(_)) => {
                let kp = Self::try_generate()?;
                kp.save_to_file(path)?;
                Ok(kp)
            }
            Err(err) => Err(err),
        }
    }
}

fn parse_key_file_bytes(raw: &[u8]) -> BusResult<Ed25519KeyPair> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| BusError::InvalidEntry("key file contains non-UTF-8 bytes".to_owned()))?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    let mut seed = decode_strict_lowercase_hex::<ED25519_KEY_LEN>(trimmed).ok_or_else(|| {
        BusError::InvalidEntry(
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

fn ensure_private_parent_dir(dir: &Path) -> BusResult<()> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(BusError::InvalidState(format!(
                "key parent path '{}' is not a directory",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|err| {
        BusError::Io(format!(
            "failed to create key directory '{}': {err}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            BusError::Io(format!(
                "failed to set 0700 permissions on '{}': {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn unique_temp_path(dir: &Path, target: &Path) -> BusResult<PathBuf> {
    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| BusError::Io(format!("OS CSPRNG failed: {err}")))?;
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
    use crate::{SignatureSigner, SignatureVerifier};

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

        assert!(!verifier.verify(&kp.public_key_hex().to_uppercase(), msg, &sig_hex));
        assert!(!verifier.verify(&kp.public_key_hex(), msg, &sig_hex.to_uppercase()));

        let mut sig_bytes = hex::decode(&sig_hex).expect("valid hex");
        sig_bytes[32..64].fill(0xff);
        let non_canonical_hex = hex::encode(&sig_bytes);
        assert!(!verifier.verify(&kp.public_key_hex(), msg, &non_canonical_hex));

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
            Err(BusError::InvalidState(msg)) => {
                assert!(
                    msg.contains("non-regular"),
                    "expected non-regular error message, got: {msg}"
                );
            }
            other => panic!("expected InvalidState(non-regular) for FIFO, got: {other:?}"),
        }
        assert!(
            matches!(load_or_gen_res, Err(BusError::InvalidState(_))),
            "expected load_or_generate to fail closed on FIFO without overwriting, got: {load_or_gen_res:?}"
        );
    }
}
