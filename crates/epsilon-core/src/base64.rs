//! Canonical RFC 4648 base64 re-exports backed by the single audited `epsilon-crypto`
//! leaf crate (`OPP-01`, `OPP-02`, `PR-08`, ADR 0021).

pub use epsilon_crypto::{decode_base64, encode_base64};

use crate::error::{CoreError, CoreResult};

/// Compute the exact decoded byte length of a strict canonical base64 string without allocating
/// (used by bounded file transfer receivers for `PR-08` OOM defense).
pub(crate) fn exact_base64_decoded_len(bytes: &[u8]) -> CoreResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(CoreError::InvalidEntry(
            "invalid base64 length: must be a multiple of 4".to_owned(),
        ));
    }
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    Ok((bytes.len() / 4) * 3 - pad)
}
