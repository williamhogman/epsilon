//! Low-level C-ABI string safety, bounded reads, uniform JSON envelopes, and
//! volatile secret scrubbing (`PR-08`).

use std::ffi::{CString, c_char};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{Ordering, compiler_fence};

use serde::Serialize;
use thiserror::Error;

/// Maximum UTF-8 byte length accepted for hex key / public-key inputs (`PR-08`).
pub const MAX_HEX_INPUT_BYTES: usize = 128;

/// Maximum UTF-8 byte length accepted for `#fragment` v1 pairing URIs (`PR-08`).
pub const MAX_PAIRING_URI_BYTES: usize = 4096;

/// Maximum UTF-8 byte length accepted for `#fragment` v2 mesh pairing URIs (`PR-08`).
pub const MAX_PAIRING_URI_V2_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length accepted for peer IDs and RPC method names (`PR-08`).
pub const MAX_SHORT_TOKEN_BYTES: usize = 128;

/// Maximum UTF-8 byte length accepted for JSON payloads, snapshots, and envelopes (`PR-08`).
pub const MAX_JSON_INPUT_BYTES: usize = 512 * 1024;

/// Static panic envelope returned if a Rust panic is caught at an FFI boundary.
const PANIC_JSON: &str =
    r#"{"ok":false,"error":{"code":"internal_panic","message":"internal error"}}"#;

/// Static fallback envelope returned if JSON serialization or C-string conversion fails.
const ENCODE_FALLBACK_JSON: &str =
    r#"{"ok":false,"error":{"code":"internal_error","message":"failed to encode response"}}"#;

/// Typed FFI error mapped onto uniform `{"ok":false,"error":{"code","message"}}` envelopes.
///
/// Messages are strictly non-secret and must never include private keys, symmetric swarm keys,
/// or raw pairing URIs.
#[derive(Debug, Error)]
pub enum FfiError {
    #[error("{0}")]
    NullPointer(String),
    #[error("{0}")]
    InvalidUtf8(String),
    #[error("{0}")]
    InputTooLarge(String),
    #[error("{0}")]
    InvalidJson(String),
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0}")]
    InvalidHex(String),
    #[error("{0}")]
    InvalidPairingUri(String),
    #[error("{0}")]
    NotPaired(String),
    #[error("{0}")]
    CryptoError(String),
    #[error("{0}")]
    VerificationFailed(String),
    #[error("{0}")]
    InternalState(String),
    #[error("{0}")]
    NotConfigured(String),
    #[error("{0}")]
    NotConnected(String),
    #[error("{0}")]
    Revoked(String),
    #[error("{0}")]
    Timeout(String),
    #[error("{0}")]
    TransportError(String),
    #[error("{message}")]
    RpcError {
        rpc_code: i32,
        message: String,
        data: Option<serde_json::Value>,
    },
}

impl FfiError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NullPointer(_) => "null_pointer",
            Self::InvalidUtf8(_) => "invalid_utf8",
            Self::InputTooLarge(_) => "input_too_large",
            Self::InvalidJson(_) => "invalid_json",
            Self::InvalidInput(_) => "invalid_input",
            Self::InvalidHex(_) => "invalid_hex",
            Self::InvalidPairingUri(_) => "invalid_pairing_uri",
            Self::NotPaired(_) => "not_paired",
            Self::CryptoError(_) => "crypto_error",
            Self::VerificationFailed(_) => "verification_failed",
            Self::InternalState(_) => "internal_state",
            Self::NotConfigured(_) => "not_configured",
            Self::NotConnected(_) => "not_connected",
            Self::Revoked(_) => "revoked",
            Self::Timeout(_) => "timeout",
            Self::TransportError(_) => "transport_error",
            Self::RpcError { .. } => "rpc_error",
        }
    }
}

#[derive(Serialize)]
struct OkEnvelope<T: Serialize> {
    ok: bool,
    data: T,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpc_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'a serde_json::Value>,
}

#[derive(Serialize)]
struct ErrEnvelope<'a> {
    ok: bool,
    error: ErrorBody<'a>,
}

/// Safely read a NUL-terminated UTF-8 C string scanning at most `max_bytes + 1` bytes (`PR-08`).
///
/// Fails closed on NULL pointers, strings longer than `max_bytes` bytes (or lacking a NUL
/// terminator within `max_bytes + 1` bytes), and invalid UTF-8.
///
/// # Safety
/// If `ptr` is non-NULL, it must point to readable memory valid up to the first NUL byte or
/// `max_bytes + 1` bytes, whichever comes first, for the lifetime `'a`.
pub(crate) unsafe fn read_c_str_bounded<'a>(
    ptr: *const c_char,
    max_bytes: usize,
    label: &str,
) -> Result<&'a str, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::NullPointer(format!(
            "{label} pointer must not be null"
        )));
    }
    let base = ptr.cast::<u8>();
    let limit = max_bytes.saturating_add(1);
    let mut len = 0usize;
    while len < limit {
        // SAFETY: Caller guarantees `base` is readable up to the terminating NUL or `limit` bytes.
        let byte = unsafe { *base.add(len) };
        if byte == 0 {
            // SAFETY: We just scanned `len` contiguous readable non-NUL bytes starting at `base`.
            let slice = unsafe { std::slice::from_raw_parts(base, len) };
            return std::str::from_utf8(slice)
                .map_err(|_| FfiError::InvalidUtf8(format!("{label} contains invalid UTF-8")));
        }
        len += 1;
    }
    Err(FfiError::InputTooLarge(format!(
        "{label} exceeds maximum length of {max_bytes} bytes"
    )))
}

/// Allocate an owned NUL-terminated C string from a Rust `&str`.
pub(crate) fn alloc_c_string(s: &str) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => CString::new(ENCODE_FALLBACK_JSON)
            .expect("static fallback JSON contains no interior NUL")
            .into_raw(),
    }
}

/// Serialize a `Result<T, FfiError>` into an owned JSON envelope C string.
pub(crate) fn encode_result_json<T: Serialize>(result: Result<T, FfiError>) -> *mut c_char {
    match result {
        Ok(data) => match serde_json::to_string(&OkEnvelope { ok: true, data }) {
            Ok(json) => alloc_c_string(&json),
            Err(_) => alloc_c_string(ENCODE_FALLBACK_JSON),
        },
        Err(err) => encode_error_json(&err),
    }
}

/// Serialize an [`FfiError`] into an owned JSON error envelope C string.
pub(crate) fn encode_error_json(err: &FfiError) -> *mut c_char {
    let msg = err.to_string();
    let (rpc_code, data) = match err {
        FfiError::RpcError { rpc_code, data, .. } => (Some(*rpc_code), data.as_ref()),
        _ => (None, None),
    };
    let env = ErrEnvelope {
        ok: false,
        error: ErrorBody {
            code: err.code(),
            message: &msg,
            rpc_code,
            data,
        },
    };
    match serde_json::to_string(&env) {
        Ok(json) => alloc_c_string(&json),
        Err(_) => alloc_c_string(ENCODE_FALLBACK_JSON),
    }
}

/// Execute an FFI closure that returns an owned JSON C string, catching any Rust panic so it
/// NEVER unwinds across the C ABI boundary (`PR-08`).
pub(crate) fn catch_ffi_raw<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> *mut c_char,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(ptr) => ptr,
        Err(_) => alloc_c_string(PANIC_JSON),
    }
}

/// Execute an FFI closure returning `Result<T, FfiError>`, serializing the uniform JSON envelope
/// and catching any Rust panic so it NEVER unwinds across the C ABI boundary (`PR-08`).
pub(crate) fn catch_ffi<T, F>(f: F) -> *mut c_char
where
    T: Serialize,
    F: FnOnce() -> Result<T, FfiError>,
{
    catch_ffi_raw(|| encode_result_json(f()))
}

/// Volatile-zeroize every byte in a mutable byte slice and issue a `SeqCst` compiler fence.
pub(crate) fn volatile_zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, writable reference to a byte inside `bytes`.
        unsafe { std::ptr::write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Volatile-zeroize every initialized byte inside a `String` and clear it.
pub(crate) fn volatile_zeroize_string(s: &mut String) {
    // SAFETY: Overwriting every initialized byte of a UTF-8 `String` with `0u8` keeps it valid UTF-8.
    let bytes = unsafe { s.as_bytes_mut() };
    volatile_zeroize_bytes(bytes);
    s.clear();
}

/// Reclaim a `CString` allocated by this library, volatile-zeroizing its underlying buffer in
/// place prior to deallocation.
///
/// # Safety
/// `ptr` must be a non-NULL pointer previously returned by `CString::into_raw` in this library
/// and must not have been freed or mutated to remove its NUL terminator.
pub(crate) unsafe fn free_secret_c_string_in_place(ptr: *mut c_char) {
    // SAFETY: Caller guarantees `ptr` came from `CString::into_raw` and is still valid and NUL-terminated.
    // Reclaiming via `CString::from_raw` BEFORE zeroizing ensures `strlen` computes the exact original
    // allocation layout, and `into_bytes_with_nul` transfers ownership of that exact buffer without
    // reallocating so `volatile_zeroize_bytes` scrubs the original memory in place prior to free.
    let cstr = unsafe { CString::from_raw(ptr) };
    let mut bytes = cstr.into_bytes_with_nul();
    volatile_zeroize_bytes(&mut bytes);
    drop(bytes);
}

/// Validate and decode an exact 64-character lowercase hex string into `[u8; 32]`.
pub(crate) fn decode_strict_64_lower_hex(raw: &str, label: &str) -> Result<[u8; 32], FfiError> {
    if !is_strict_64_lower_hex(raw) {
        return Err(FfiError::InvalidHex(format!(
            "invalid {label}: expected exactly 64 lowercase hex characters"
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out).map_err(|_| {
        FfiError::InvalidHex(format!(
            "invalid {label}: expected exactly 64 lowercase hex characters"
        ))
    })?;
    Ok(out)
}

/// Return `true` iff `raw` is exactly 64 lowercase ASCII hexadecimal characters.
pub(crate) fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Return `true` if `raw` looks like a noisy raw hexadecimal digest/PeerId wall (>= 32 hex chars).
pub(crate) fn is_raw_hex_wall(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Calm up-to-8-character short fingerprint prefix for UI display and tooltips.
pub(crate) fn short_fingerprint(raw: &str) -> String {
    raw.trim().chars().take(8).collect()
}

/// Extract the `host[:port]` authority from an already-validated `http://` or `https://` URL.
pub(crate) fn extract_url_host(url: &str) -> String {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    rest.split('/').next().unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn catch_ffi_converts_rust_panic_into_internal_panic_envelope() {
        let ptr = catch_ffi::<serde_json::Value, _>(|| -> Result<serde_json::Value, FfiError> {
            panic!("simulated internal panic");
        });
        assert!(!ptr.is_null());
        // SAFETY: `ptr` was returned by `catch_ffi` as an owned NUL-terminated UTF-8 C string.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8")
            .to_owned();
        // SAFETY: `ptr` came from `CString::into_raw` and is reclaimed once here.
        drop(unsafe { CString::from_raw(ptr) });
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "internal_panic");
        assert_eq!(parsed["error"]["message"], "internal error");
    }

    #[test]
    fn secret_cstring_reclaim_zeroizes_original_buffer_in_place_without_reallocation() {
        let cstr = CString::new("0123456789abcdef".repeat(4)).expect("valid CString");
        let raw = cstr.into_raw();
        let orig_addr = raw as usize;

        // Verify `CString::from_raw` + `into_bytes_with_nul` keeps the exact same heap buffer
        // address so `volatile_zeroize_bytes` scrubs the original allocation in place.
        // SAFETY: `raw` was just produced by `CString::into_raw`.
        let mut bytes = unsafe { CString::from_raw(raw) }.into_bytes_with_nul();
        assert_eq!(bytes.as_ptr() as usize, orig_addr);
        volatile_zeroize_bytes(&mut bytes);
        assert!(bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn read_c_str_bounded_stops_at_max_bytes_without_reading_past_limit() {
        // Buffer with NO NUL terminator at all — `read_c_str_bounded` must stop at `max_bytes + 1`
        // and never read out of bounds.
        let buf = [b'x'; 16];
        // SAFETY: `buf` has 16 readable bytes, which is `>= max_bytes + 1` (15 + 1 = 16).
        let err = unsafe { read_c_str_bounded(buf.as_ptr().cast::<c_char>(), 15, "test") }
            .expect_err("expected InputTooLarge");
        assert_eq!(err.code(), "input_too_large");

        // Exact max_bytes + NUL succeeds.
        let mut ok_buf = [b'y'; 16];
        ok_buf[15] = 0;
        // SAFETY: `ok_buf` has 15 bytes + NUL terminator.
        let val = unsafe { read_c_str_bounded(ok_buf.as_ptr().cast::<c_char>(), 15, "test") }
            .expect("exact max_bytes succeeds");
        assert_eq!(val.len(), 15);
    }
}
