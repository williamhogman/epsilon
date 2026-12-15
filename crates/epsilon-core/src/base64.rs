//! Pure, fail-closed canonical RFC 4648 base64 codec (`PR-01`, `PR-08`, ADR 0021).
//!
//! Leaf module with zero upward dependencies on `agent_loop` or `bus`.

use crate::error::{CoreError, CoreResult};

/// Pure-Rust standard RFC 4648 base64 encoder (zero extra dependencies).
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
pub fn decode_base64(input: &str) -> CoreResult<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(CoreError::InvalidEntry(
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
                return Err(CoreError::InvalidEntry(
                    "invalid base64 padding placement".to_owned(),
                ));
            }
            if (b & 0x0f) != 0 {
                return Err(CoreError::InvalidEntry(
                    "non-canonical non-zero base64 padding bits".to_owned(),
                ));
            }
            out.push((a << 2) | (b >> 4));
        } else if quad[3] == b'=' {
            if !is_last {
                return Err(CoreError::InvalidEntry(
                    "invalid base64 padding placement".to_owned(),
                ));
            }
            let c = decode_b64_char(quad[2])?;
            if (c & 0x03) != 0 {
                return Err(CoreError::InvalidEntry(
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

pub(crate) fn exact_base64_decoded_len(bytes: &[u8]) -> CoreResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(CoreError::InvalidEntry(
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

fn decode_b64_char(b: u8) -> CoreResult<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(CoreError::InvalidEntry(format!(
            "invalid base64 byte 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_and_fails_closed_on_malformed_input() {
        for sample in [
            &[][..],
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            b"\x00\xff\x10\x20\x80\x7f",
        ] {
            let encoded = encode_base64(sample);
            let decoded = decode_base64(&encoded).expect("valid base64");
            assert_eq!(decoded, sample);
        }

        // Non-multiple-of-4 length
        assert!(decode_base64("abc").is_err());
        // Whitespace / non-alphabet characters
        assert!(decode_base64("ab c").is_err());
        assert!(decode_base64("ab!c").is_err());
        // Misplaced padding
        assert!(decode_base64("=AAA").is_err());
        assert!(decode_base64("AA=A").is_err());
        assert!(decode_base64("AA==AAAA").is_err());
        // Non-canonical non-zero padding bits (2-pad: low 4 bits of 2nd char must be 0)
        assert!(decode_base64("Zh==").is_err());
        // Non-canonical non-zero padding bits (1-pad: low 2 bits of 3rd char must be 0)
        assert!(decode_base64("Zm9=").is_err());
    }
}
