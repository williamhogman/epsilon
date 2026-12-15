//! Pure Layer 1 cryptographic and encoding primitives (`PR-01`, `PR-08`, ADR 0021).
//!
//! Self-contained on `epsilon-proto` so `epsilon-bus` has zero dependency on `epsilon-core`
//! and can re-export `epsilon-crypto` cleanly during Wave 1 integration.

use epsilon_proto::{PeerId, RendezvousEnvelope, SwarmId};

use crate::error::{BusError, BusResult};
use crate::traits::EnvelopeCipher;

const MAX_ID_LEN: usize = 128;

/// Constant-time byte slice equality check for cryptographic keys, digests, and MAC tags.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust FIPS 180-4 SHA-256 returning the 32-byte digest (`PR-01`, zero ambient I/O).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust SHA-256 returning a 64-character lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Pure-Rust standard RFC 4648 base64 encoder.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 standard base64 decoder (`PR-08`).
///
/// Fails closed on non-multiple-of-4 lengths, non-alphabet bytes (including whitespace),
/// misplaced `=` padding, or non-zero canonical padding bits.
pub fn decode_base64(input: &str) -> BusResult<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(BusError::InvalidEntry(
            "invalid base64 length: must be a multiple of 4".to_owned(),
        ));
    }

    let decoded_len = exact_base64_decoded_len(bytes)?;
    let mut out = Vec::with_capacity(decoded_len);

    let (quads, _) = bytes.as_chunks::<4>();
    let total_quads = quads.len();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = idx + 1 == total_quads;
        let a = decode_b64_char(quad[0])?;
        let b = decode_b64_char(quad[1])?;

        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err(BusError::InvalidEntry(
                    "invalid base64 padding placement".to_owned(),
                ));
            }
            if (b & 0x0f) != 0 {
                return Err(BusError::InvalidEntry(
                    "non-canonical non-zero base64 padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
        } else if quad[3] == b'=' {
            if !is_last {
                return Err(BusError::InvalidEntry(
                    "invalid base64 padding placement".to_owned(),
                ));
            }
            let c = decode_b64_char(quad[2])?;
            if (c & 0x03) != 0 {
                return Err(BusError::InvalidEntry(
                    "non-canonical non-zero base64 padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = decode_b64_char(quad[2])?;
            let d = decode_b64_char(quad[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }

    Ok(out)
}

fn exact_base64_decoded_len(bytes: &[u8]) -> BusResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(BusError::InvalidEntry(
            "invalid base64 length: must be a multiple of 4".to_owned(),
        ));
    }
    let groups = bytes.len() / 4;
    let raw = groups * 3;
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    Ok(raw - pad)
}

fn decode_b64_char(b: u8) -> BusResult<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(BusError::InvalidEntry(format!(
            "invalid base64 byte 0x{b:02x}"
        ))),
    }
}

/// Compute the deterministic domain-separated SHA-256 routing tag for a swarm (`[D52]`).
pub fn hash_swarm_id(swarm_id: &SwarmId) -> String {
    let mut input = Vec::with_capacity(64 + swarm_id.as_str().len());
    input.extend_from_slice(b"epsilon.bus.rendezvous.swarm_id.v1\0");
    input.extend_from_slice(swarm_id.as_str().as_bytes());
    sha256_hex(&input)
}

/// Seal `plaintext` into a zero-knowledge [`RendezvousEnvelope`] with authenticated metadata AAD.
pub fn seal_rendezvous_envelope(
    swarm_id: &SwarmId,
    sender_peer: PeerId,
    nonce: &[u8],
    created_at_ms: u64,
    plaintext: &[u8],
    swarm_key: &[u8; 32],
    cipher: &dyn EnvelopeCipher,
) -> BusResult<RendezvousEnvelope> {
    validate_non_empty_id("swarm_id", swarm_id.as_str())?;
    PeerId::parse(sender_peer.as_str()).map_err(BusError::InvalidEntry)?;
    if nonce.is_empty() {
        return Err(BusError::InvalidEntry(
            "rendezvous envelope nonce must not be empty".to_owned(),
        ));
    }
    let swarm_id_hash = hash_swarm_id(swarm_id);
    let aad = rendezvous_aad(&swarm_id_hash, &sender_peer, created_at_ms);
    let ciphertext = cipher.encrypt(swarm_key, nonce, &aad, plaintext)?;
    let env = RendezvousEnvelope {
        swarm_id_hash,
        sender_peer,
        nonce_b64: encode_base64(nonce),
        ciphertext_b64: encode_base64(&ciphertext),
        created_at_ms,
    };
    env.validate().map_err(BusError::InvalidEntry)?;
    Ok(env)
}

/// Verify and decrypt a zero-knowledge [`RendezvousEnvelope`] fail-closed (`[D52]`, `PR-08`).
pub fn open_rendezvous_envelope(
    env: &RendezvousEnvelope,
    expected_swarm_id: &SwarmId,
    swarm_key: &[u8; 32],
    cipher: &dyn EnvelopeCipher,
) -> BusResult<Vec<u8>> {
    env.validate().map_err(BusError::InvalidEntry)?;
    let expected_hash = hash_swarm_id(expected_swarm_id);
    if !constant_time_eq(env.swarm_id_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(BusError::InvalidState(
            "rendezvous envelope swarm_id_hash does not match expected swarm".to_owned(),
        ));
    }
    let nonce = decode_base64(&env.nonce_b64)?;
    let ciphertext = decode_base64(&env.ciphertext_b64)?;
    let aad = rendezvous_aad(&env.swarm_id_hash, &env.sender_peer, env.created_at_ms);
    cipher.decrypt(swarm_key, &nonce, &aad, &ciphertext)
}

fn rendezvous_aad(swarm_id_hash: &str, sender_peer: &PeerId, created_at_ms: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(b"epsilon.bus.rendezvous.aad.v1\0");
    aad.extend_from_slice(&(swarm_id_hash.len() as u64).to_be_bytes());
    aad.extend_from_slice(swarm_id_hash.as_bytes());
    aad.extend_from_slice(&(sender_peer.as_str().len() as u64).to_be_bytes());
    aad.extend_from_slice(sender_peer.as_str().as_bytes());
    aad.extend_from_slice(&created_at_ms.to_be_bytes());
    aad
}

pub(crate) fn validate_non_empty_id(label: &str, value: &str) -> BusResult<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid {label}: must be 1..={MAX_ID_LEN} bytes"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(BusError::InvalidEntry(format!(
            "invalid {label}: contains NUL or control characters"
        )));
    }
    Ok(())
}
