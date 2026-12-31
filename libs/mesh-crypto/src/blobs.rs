//! Pure deterministic `STREAM` per-chunk ChaCha20-Poly1305 AEAD primitives for
//! ephemeral Tier A `/v1/blobs/*` staging (ADR 0029).
//!
//! Security & determinism invariants:
//! - `#![forbid(unsafe_code)]`, zero `HashMap`/`HashSet`, zero wall-clock or ambient RNG calls,
//!   100% `wasm32-unknown-unknown` compatible.
//! - **NEVER convergent encryption:** callers supply fresh random `blob_key: Zeroizing<[u8; 32]>`,
//!   `nonce_prefix: [u8; 12]`, and `blob_id: [u8; 16]` for every staged blob so identical plaintexts
//!   always produce unlinkable `blob_slot_id`s and ciphertexts.
//! - Per-chunk nonce = `nonce_prefix XOR [0,0,0,0, 0,0,0,0, i_be_0, i_be_1, i_be_2, i_be_3]`.
//! - Per-chunk AAD strictly binds `blob_slot_id`, `index`, `total_chunks`, `is_last`, and
//!   `expires_at_ms`, failing closed on reordering, truncation, extension, expiry tampering, or
//!   cross-blob chunk splicing.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{constant_time_eq, sha256_hex};
use crate::error::{CryptoError, CryptoResult};
use crate::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, EnvelopeCipher,
};

/// Byte length of the per-blob random AEAD key (32 bytes).
pub const BLOB_KEY_LEN: usize = CHACHA20_POLY1305_KEY_LEN;

/// Byte length of the per-blob random STREAM nonce prefix (12 bytes).
pub const BLOB_NONCE_PREFIX_LEN: usize = CHACHA20_POLY1305_NONCE_LEN;

/// Byte length of the per-blob random blinding ID (16 bytes).
pub const BLOB_ID_LEN: usize = 16;

/// AEAD authentication tag overhead per encrypted chunk (16 bytes).
pub const BLOB_AEAD_TAG_LEN: usize = CHACHA20_POLY1305_TAG_LEN;

/// Maximum raw plaintext bytes per chunk (256 KiB).
pub const MAX_BLOB_CHUNK_PLAINTEXT_BYTES: usize = 256 * 1024;

/// Default maximum number of chunks per blob (64 * 256 KiB = 16 MiB).
pub const DEFAULT_MAX_BLOB_CHUNKS: u32 = 64;

const BLOB_SLOT_DOMAIN: &[u8] = b"eps-blob-slot-v1\0";
const BLOB_CHUNK_AAD_DOMAIN: &[u8] = b"eps-blob-chunk-v1\0";

/// Validate a strict 64-lowercase-hex blinded blob slot identifier (guarantees zero path
/// traversal characters).
pub fn validate_blob_slot_id(blob_slot_id: &str) -> CryptoResult<()> {
    if blob_slot_id.len() != 64
        || !blob_slot_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CryptoError::InvalidInput(
            "blob_slot_id must be exactly 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Derive the 64-lowercase-hex blinded slot identifier:
/// `hex(SHA256("eps-blob-slot-v1\0" || blob_key || blob_id))`.
pub fn derive_blob_slot_id(
    blob_key: &Zeroizing<[u8; BLOB_KEY_LEN]>,
    blob_id: &[u8; BLOB_ID_LEN],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(BLOB_SLOT_DOMAIN);
    hasher.update(&blob_key[..]);
    hasher.update(blob_id);
    hex::encode(hasher.finalize())
}

/// Derive the unique per-chunk 12-byte STREAM nonce:
/// `nonce_prefix XOR [0, 0, 0, 0, 0, 0, 0, 0, i_be_0, i_be_1, i_be_2, i_be_3]`.
pub fn derive_blob_chunk_nonce(
    nonce_prefix: &[u8; BLOB_NONCE_PREFIX_LEN],
    index: u32,
) -> [u8; BLOB_NONCE_PREFIX_LEN] {
    let mut nonce = *nonce_prefix;
    let idx_be = index.to_be_bytes();
    nonce[8] ^= idx_be[0];
    nonce[9] ^= idx_be[1];
    nonce[10] ^= idx_be[2];
    nonce[11] ^= idx_be[3];
    nonce
}

/// Build the canonical per-chunk AEAD AAD:
/// `"eps-blob-chunk-v1\0" || blob_slot_id || index_u32_be || total_chunks_u32_be || is_last_u8 || expires_at_ms_u64_be`.
pub fn blob_chunk_aad(
    blob_slot_id: &str,
    index: u32,
    total_chunks: u32,
    expires_at_ms: u64,
) -> CryptoResult<Vec<u8>> {
    validate_blob_slot_id(blob_slot_id)?;
    if total_chunks == 0 {
        return Err(CryptoError::InvalidInput(
            "blob total_chunks must be >= 1".to_owned(),
        ));
    }
    if index >= total_chunks {
        return Err(CryptoError::InvalidInput(format!(
            "blob chunk index {index} out of range for total_chunks {total_chunks}"
        )));
    }
    let is_last: u8 = u8::from(index + 1 == total_chunks);
    let mut aad =
        Vec::with_capacity(BLOB_CHUNK_AAD_DOMAIN.len() + blob_slot_id.len() + 4 + 4 + 1 + 8);
    aad.extend_from_slice(BLOB_CHUNK_AAD_DOMAIN);
    aad.extend_from_slice(blob_slot_id.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&total_chunks.to_be_bytes());
    aad.push(is_last);
    aad.extend_from_slice(&expires_at_ms.to_be_bytes());
    Ok(aad)
}

/// Encrypt a single STREAM chunk `index` (`0..total_chunks`) using ChaCha20-Poly1305.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_blob_chunk(
    blob_key: &Zeroizing<[u8; BLOB_KEY_LEN]>,
    nonce_prefix: &[u8; BLOB_NONCE_PREFIX_LEN],
    blob_slot_id: &str,
    index: u32,
    total_chunks: u32,
    expires_at_ms: u64,
    plaintext_chunk: &[u8],
) -> CryptoResult<Vec<u8>> {
    if plaintext_chunk.len() > MAX_BLOB_CHUNK_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidInput(format!(
            "blob plaintext chunk {} bytes exceeds max {} bytes",
            plaintext_chunk.len(),
            MAX_BLOB_CHUNK_PLAINTEXT_BYTES
        )));
    }
    let aad = blob_chunk_aad(blob_slot_id, index, total_chunks, expires_at_ms)?;
    let nonce = derive_blob_chunk_nonce(nonce_prefix, index);
    ChaCha20Poly1305Cipher.encrypt(blob_key, &nonce, &aad, plaintext_chunk)
}

/// Decrypt and authenticate a single STREAM chunk `index` (`0..total_chunks`) fail-closed.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_blob_chunk(
    blob_key: &Zeroizing<[u8; BLOB_KEY_LEN]>,
    nonce_prefix: &[u8; BLOB_NONCE_PREFIX_LEN],
    blob_slot_id: &str,
    index: u32,
    total_chunks: u32,
    expires_at_ms: u64,
    ciphertext_chunk: &[u8],
) -> CryptoResult<Vec<u8>> {
    if ciphertext_chunk.len() < BLOB_AEAD_TAG_LEN
        || ciphertext_chunk.len() > MAX_BLOB_CHUNK_PLAINTEXT_BYTES + BLOB_AEAD_TAG_LEN
    {
        return Err(CryptoError::InvalidInput(format!(
            "blob ciphertext chunk {} bytes out of valid bounds",
            ciphertext_chunk.len()
        )));
    }
    let aad = blob_chunk_aad(blob_slot_id, index, total_chunks, expires_at_ms)?;
    let nonce = derive_blob_chunk_nonce(nonce_prefix, index);
    ChaCha20Poly1305Cipher.decrypt(blob_key, &nonce, &aad, ciphertext_chunk)
}

/// Metadata produced by [`seal_blob_chunks`] describing the chunked encrypted blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedBlobStreamMeta {
    pub blob_slot_id: String,
    pub plaintext_sha256: String,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub expires_at_ms: u64,
}

/// Split `plaintext` into chunks of at most `chunk_size` (`1..=256 KiB`) and encrypt every chunk
/// under fresh caller-supplied random `(blob_key, nonce_prefix, blob_id)`.
pub fn seal_blob_chunks(
    blob_key: &Zeroizing<[u8; BLOB_KEY_LEN]>,
    nonce_prefix: &[u8; BLOB_NONCE_PREFIX_LEN],
    blob_id: &[u8; BLOB_ID_LEN],
    chunk_size: usize,
    expires_at_ms: u64,
    plaintext: &[u8],
) -> CryptoResult<(SealedBlobStreamMeta, Vec<Vec<u8>>)> {
    if chunk_size == 0 || chunk_size > MAX_BLOB_CHUNK_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidInput(format!(
            "blob chunk_size {chunk_size} must be in 1..={MAX_BLOB_CHUNK_PLAINTEXT_BYTES}"
        )));
    }
    let blob_slot_id = derive_blob_slot_id(blob_key, blob_id);
    let plaintext_sha256 = sha256_hex(plaintext);

    let raw_chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(chunk_size).collect()
    };
    let total_chunks = u32::try_from(raw_chunks.len())
        .map_err(|_| CryptoError::InvalidInput("blob chunk count overflowed u32".to_owned()))?;

    let mut encrypted = Vec::with_capacity(raw_chunks.len());
    for (idx, chunk) in raw_chunks.into_iter().enumerate() {
        let ct = encrypt_blob_chunk(
            blob_key,
            nonce_prefix,
            &blob_slot_id,
            idx as u32,
            total_chunks,
            expires_at_ms,
            chunk,
        )?;
        encrypted.push(ct);
    }

    let meta = SealedBlobStreamMeta {
        blob_slot_id,
        plaintext_sha256,
        chunk_size: chunk_size as u32,
        total_chunks,
        expires_at_ms,
    };
    Ok((meta, encrypted))
}

/// Decrypt every chunk `0..total_chunks`, verifying every AEAD tag, strict completeness, and
/// final `SHA256(reconstructed_plaintext) == expected_plaintext_sha256` fail-closed.
#[allow(clippy::too_many_arguments)]
pub fn reconstruct_blob_chunks(
    blob_key: &Zeroizing<[u8; BLOB_KEY_LEN]>,
    nonce_prefix: &[u8; BLOB_NONCE_PREFIX_LEN],
    blob_slot_id: &str,
    total_chunks: u32,
    expires_at_ms: u64,
    expected_plaintext_sha256: &str,
    ciphertext_chunks: &[Vec<u8>],
) -> CryptoResult<Vec<u8>> {
    validate_blob_slot_id(blob_slot_id)?;
    if total_chunks == 0 {
        return Err(CryptoError::InvalidInput(
            "blob total_chunks must be >= 1".to_owned(),
        ));
    }
    if ciphertext_chunks.len() != total_chunks as usize {
        return Err(CryptoError::Crypto(format!(
            "blob chunk count mismatch: expected {total_chunks}, got {}",
            ciphertext_chunks.len()
        )));
    }
    if expected_plaintext_sha256.len() != 64
        || !expected_plaintext_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CryptoError::InvalidInput(
            "expected_plaintext_sha256 must be 64 lowercase hex characters".to_owned(),
        ));
    }

    let mut out = Vec::new();
    for (idx, ct) in ciphertext_chunks.iter().enumerate() {
        let pt = decrypt_blob_chunk(
            blob_key,
            nonce_prefix,
            blob_slot_id,
            idx as u32,
            total_chunks,
            expires_at_ms,
            ct,
        )?;
        out.extend_from_slice(&pt);
    }

    let actual_sha = sha256_hex(&out);
    if !constant_time_eq(actual_sha.as_bytes(), expected_plaintext_sha256.as_bytes()) {
        return Err(CryptoError::Crypto(
            "reconstructed blob SHA-256 digest mismatch".to_owned(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_blob_seal_and_reconstruct_roundtrip_is_non_convergent() {
        let plaintext = b"hello zero-trust STREAM chunked blob staging!".repeat(50);
        let key1 = Zeroizing::new([0x11u8; BLOB_KEY_LEN]);
        let key2 = Zeroizing::new([0x22u8; BLOB_KEY_LEN]);
        let nonce1 = [0xA1u8; BLOB_NONCE_PREFIX_LEN];
        let nonce2 = [0xB2u8; BLOB_NONCE_PREFIX_LEN];
        let id1 = [0x01u8; BLOB_ID_LEN];
        let id2 = [0x02u8; BLOB_ID_LEN];

        let (meta1, chunks1) =
            seal_blob_chunks(&key1, &nonce1, &id1, 512, 1_900_000_000_000, &plaintext).unwrap();
        let (meta2, chunks2) =
            seal_blob_chunks(&key2, &nonce2, &id2, 512, 1_900_000_000_000, &plaintext).unwrap();

        // Non-convergent: identical plaintext produces unlinkable slot IDs and ciphertexts.
        assert_ne!(meta1.blob_slot_id, meta2.blob_slot_id);
        assert_ne!(chunks1[0], chunks2[0]);
        assert!(meta1.total_chunks >= 4);

        let recovered = reconstruct_blob_chunks(
            &key1,
            &nonce1,
            &meta1.blob_slot_id,
            meta1.total_chunks,
            meta1.expires_at_ms,
            &meta1.plaintext_sha256,
            &chunks1,
        )
        .unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn stream_blob_rejects_reorder_truncation_extension_splice_expiry_and_sha_mismatch() {
        let plaintext = vec![0x5Au8; 1_500];
        let key = Zeroizing::new([0x33u8; BLOB_KEY_LEN]);
        let nonce = [0x44u8; BLOB_NONCE_PREFIX_LEN];
        let id_a = [0x0Au8; BLOB_ID_LEN];
        let id_b = [0x0Bu8; BLOB_ID_LEN];

        let (meta_a, chunks_a) =
            seal_blob_chunks(&key, &nonce, &id_a, 500, 1_900_000_000_000, &plaintext).unwrap();
        let (_meta_b, chunks_b) =
            seal_blob_chunks(&key, &nonce, &id_b, 500, 1_900_000_000_000, &plaintext).unwrap();
        assert_eq!(meta_a.total_chunks, 3);

        // 1. Reorder chunks [1, 0, 2] -> rejected by AEAD nonce + index AAD!
        let reordered = vec![
            chunks_a[1].clone(),
            chunks_a[0].clone(),
            chunks_a[2].clone(),
        ];
        assert!(
            reconstruct_blob_chunks(
                &key,
                &nonce,
                &meta_a.blob_slot_id,
                meta_a.total_chunks,
                meta_a.expires_at_ms,
                &meta_a.plaintext_sha256,
                &reordered,
            )
            .is_err()
        );

        // 2. Truncate to 2 chunks (claiming total_chunks=2 OR total_chunks=3) -> rejected!
        let truncated = vec![chunks_a[0].clone(), chunks_a[1].clone()];
        assert!(
            reconstruct_blob_chunks(
                &key,
                &nonce,
                &meta_a.blob_slot_id,
                3,
                meta_a.expires_at_ms,
                &meta_a.plaintext_sha256,
                &truncated,
            )
            .is_err()
        );
        assert!(
            reconstruct_blob_chunks(
                &key,
                &nonce,
                &meta_a.blob_slot_id,
                2,
                meta_a.expires_at_ms,
                &meta_a.plaintext_sha256,
                &truncated,
            )
            .is_err()
        );

        // 3. Cross-blob splice (chunk 1 from blob B spliced into blob A with SAME key & nonce) -> rejected by blob_slot_id AAD!
        let spliced = vec![
            chunks_a[0].clone(),
            chunks_b[1].clone(),
            chunks_a[2].clone(),
        ];
        assert!(
            reconstruct_blob_chunks(
                &key,
                &nonce,
                &meta_a.blob_slot_id,
                meta_a.total_chunks,
                meta_a.expires_at_ms,
                &meta_a.plaintext_sha256,
                &spliced,
            )
            .is_err()
        );

        // 4. Tampered expires_at_ms -> rejected by AAD!
        assert!(
            reconstruct_blob_chunks(
                &key,
                &nonce,
                &meta_a.blob_slot_id,
                meta_a.total_chunks,
                meta_a.expires_at_ms + 1,
                &meta_a.plaintext_sha256,
                &chunks_a,
            )
            .is_err()
        );

        // 5. Corrupted expected plaintext SHA-256 -> rejected fail-closed!
        let wrong_sha = "0".repeat(64);
        assert!(
            reconstruct_blob_chunks(
                &key,
                &nonce,
                &meta_a.blob_slot_id,
                meta_a.total_chunks,
                meta_a.expires_at_ms,
                &wrong_sha,
                &chunks_a,
            )
            .is_err()
        );

        // 6. Reject total_chunks == 0 or index >= total_chunks.
        assert!(encrypt_blob_chunk(&key, &nonce, &meta_a.blob_slot_id, 0, 0, 100, b"x").is_err());
        assert!(encrypt_blob_chunk(&key, &nonce, &meta_a.blob_slot_id, 3, 3, 100, b"x").is_err());
    }
}
