//! Hand-crafted C-ABI FFI crate for the `[D81]` iOS Companion App.
//!
//! Exposes zero-knowledge ChaCha20-Poly1305 AEAD rendezvous crypto (`epsilon-crypto` + `epsilon-proto`),
//! Ed25519 owner-signed mobile approvals (`[D70]`), strict `#fragment`-only pairing validation
//! (`ADR 0017`, `PR-08`), and pure deterministic mobile UI projections (`[D77]`, `[D78]`, `[D81]`).
//!
//! Every `extern "C"` entrypoint:
//! - Catches all Rust panics via `std::panic::catch_unwind` (never unwinding across FFI).
//! - Reads C strings with tight explicit byte bounds (`PR-08`).
//! - Returns a uniform owned JSON envelope (`{"ok":true,"data":...}` or
//!   `{"ok":false,"error":{"code":"...","message":"..."}}`).
//! - Zeroizes all secret material on drop or via `epsilon_mobile_secret_string_free`.

pub mod crypto;
pub mod ffi_util;
pub mod local_daemon_client;
pub mod mesh_client;
pub mod projections;
pub mod ui_model_ffi;

use std::ffi::{CString, c_char, c_void};
use std::panic::{self, AssertUnwindSafe};

pub use crypto::{
    ClearPairingResponse, EpsilonMobileClient, OwnerIdentity, PairingInfo, SignApprovalRequest,
    SignApprovalResponse, VerifyApprovalResponse,
};
use ffi_util::{
    FfiError, MAX_HEX_INPUT_BYTES, MAX_JSON_INPUT_BYTES, MAX_PAIRING_URI_BYTES,
    MAX_PAIRING_URI_V2_BYTES, MAX_SHORT_TOKEN_BYTES, catch_ffi, catch_ffi_raw, encode_error_json,
    free_secret_c_string_in_place, read_c_str_bounded,
};
pub use local_daemon_client::{
    EpsilonLocalDaemonClient, epsilon_local_daemon_attach_ui_model, epsilon_local_daemon_connect,
    epsilon_local_daemon_free, epsilon_local_daemon_rpc_call,
};
pub use mesh_client::{
    DisconnectPeerResponse, DrainOfflineNotesResponse, DrainedOfflineNote,
    EpsilonMeshEventCallback, MAX_KNOWN_PEERS, MESH_CREDENTIALS_V2_VERSION, MeshCallbackEvent,
    MeshClientConfig, MeshCreateResponse, MeshIdentitySummary, MeshLifecycleResponse,
    MeshOwnerCredentialsV2, MeshOwnerIdentity, MeshPairingV2Preview, MeshPeerSummary,
    MobileMeshClient, NetworkChangeResponse, PairedPeerEntry, PeerConnectionInfo,
    PeerTelemetrySnapshot, RefreshContactCardResponse, SendOfflineNoteResponse,
    UnsubscribeEventsResponse, parse_mesh_pairing_uri_v2,
};
pub use ui_model_ffi::{
    EpsilonHotPatchHeader, EpsilonHotPatchSlice, EpsilonUiModel, EpsilonUiUpdateCallback,
    MAX_WIRE_BATCH_ITEMS, MAX_WIRE_BATCH_JSON_BYTES, epsilon_ui_apply_wire,
    epsilon_ui_apply_wire_batch, epsilon_ui_bootstrap, epsilon_ui_create,
    epsilon_ui_dispatch_intent, epsilon_ui_drain_hot_patches, epsilon_ui_free,
    epsilon_ui_read_section, epsilon_ui_set_capabilities,
};

/// Opaque C-ABI handle type alias for [`MobileMeshClient`].
pub type EpsilonMeshClient = MobileMeshClient;

/// Convert a non-NULL const client pointer into a shared reference, failing closed on NULL.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`] created by this
/// library that will not be freed during the call.
unsafe fn client_ref<'a>(
    handle: *const EpsilonMobileClient,
) -> Result<&'a EpsilonMobileClient, FfiError> {
    if handle.is_null() {
        return Err(FfiError::NullPointer(
            "client handle pointer must not be null".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `handle` is a valid, aligned, live `EpsilonMobileClient` pointer.
    Ok(unsafe { &*handle })
}

// -----------------------------------------------------------------------------
// Identity & Keychain Lifecycle
// -----------------------------------------------------------------------------

/// Generate a fresh Ed25519 owner identity using the OS CSPRNG.
///
/// # Safety
/// If `out_handle` is non-NULL, it must be a valid, aligned, writable pointer to a
/// `*mut EpsilonMobileClient`. Free the returned JSON string with `epsilon_mobile_string_free`,
/// and destroy `*out_handle` with `epsilon_mobile_handle_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_create_generated(
    out_handle: *mut *mut EpsilonMobileClient,
) -> *mut c_char {
    catch_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer(
                "out_handle pointer must not be null".to_owned(),
            ));
        }
        // SAFETY: `out_handle` was checked non-NULL and caller guarantees it is writable.
        unsafe { *out_handle = std::ptr::null_mut() };

        let client = EpsilonMobileClient::create_generated()?;
        let identity = client.owner_identity();
        let raw = Box::into_raw(Box::new(client));
        // SAFETY: `out_handle` was checked non-NULL and caller guarantees it is writable.
        unsafe { *out_handle = raw };
        Ok(identity)
    })
}

/// Construct a client from an existing 64-character lowercase hex Ed25519 seed.
///
/// # Safety
/// - If `seed_hex` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
///   `MAX_HEX_INPUT_BYTES + 1` bytes).
/// - If `out_handle` is non-NULL, it must be a valid, aligned, writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_create_from_seed_hex(
    seed_hex: *const c_char,
    out_handle: *mut *mut EpsilonMobileClient,
) -> *mut c_char {
    catch_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer(
                "out_handle pointer must not be null".to_owned(),
            ));
        }
        // SAFETY: `out_handle` was checked non-NULL and caller guarantees it is writable.
        unsafe { *out_handle = std::ptr::null_mut() };

        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_HEX_INPUT_BYTES + 1` bytes.
        let seed_str = unsafe { read_c_str_bounded(seed_hex, MAX_HEX_INPUT_BYTES, "seed_hex") }?;
        let client = EpsilonMobileClient::create_from_seed_hex(seed_str)?;
        let identity = client.owner_identity();
        let raw = Box::into_raw(Box::new(client));
        // SAFETY: `out_handle` was checked non-NULL and caller guarantees it is writable.
        unsafe { *out_handle = raw };
        Ok(identity)
    })
}

/// Export the client's 64-character lowercase hex Ed25519 seed for immediate Keychain storage.
///
/// SECURITY: Caller MUST free the returned pointer with `epsilon_mobile_secret_string_free`.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`] created by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_export_seed_hex(
    handle: *const EpsilonMobileClient,
) -> *mut c_char {
    catch_ffi_raw(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees liveness for the call duration.
        match unsafe { client_ref(handle) } {
            Ok(client) => client.export_seed_hex_c_string(),
            Err(err) => encode_error_json(&err),
        }
    })
}

/// Return public owner identity metadata without exposing any private key bytes.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`] created by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_owner_identity(
    handle: *const EpsilonMobileClient,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees liveness for the call duration.
        let client = unsafe { client_ref(handle) }?;
        Ok(client.owner_identity())
    })
}

/// Destroy an [`EpsilonMobileClient`] handle, zeroizing all held secret key material. NULL-safe.
///
/// # Safety
/// `handle` must be NULL or a pointer previously created by `epsilon_mobile_client_create_*`
/// that has not yet been freed and is not concurrently accessed by another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_handle_free(handle: *mut EpsilonMobileClient) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        // SAFETY: Caller guarantees `handle` was produced by `Box::into_raw` from this library
        // and is uniquely owned for destruction.
        let boxed = unsafe { Box::from_raw(handle) };
        drop(boxed);
    }));
}

/// Free an owned non-secret C string returned by this library. NULL-safe.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_string_free(ptr: *mut c_char) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Caller guarantees `ptr` came from `CString::into_raw` in this library and has
        // not yet been freed.
        let cstr = unsafe { CString::from_raw(ptr) };
        drop(cstr);
    }));
}

/// Volatile-zeroize every byte in place and free an owned secret C string returned by
/// `epsilon_mobile_client_export_seed_hex`. NULL-safe.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_secret_string_free(ptr: *mut c_char) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Caller guarantees `ptr` came from `CString::into_raw` in this library and has
        // not yet been freed.
        unsafe { free_secret_c_string_in_place(ptr) };
    }));
}

// -----------------------------------------------------------------------------
// #fragment-Only Zero-Knowledge Pairing
// -----------------------------------------------------------------------------

/// Parse and validate an `epsilon-pair://v1#...` pairing URI and return SAFE preview metadata.
///
/// # Safety
/// If `uri` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_PAIRING_URI_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_parse_pairing_uri(uri: *const c_char) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_PAIRING_URI_BYTES + 1` bytes.
        let uri_str = unsafe { read_c_str_bounded(uri, MAX_PAIRING_URI_BYTES, "pairing_uri") }?;
        crypto::parse_pairing_uri_preview(uri_str)
    })
}

/// Parse an `epsilon-pair://v1#...` pairing URI, store the derived `SwarmKey` and `swarm_id_hash`
/// in `handle`, and return SAFE pairing metadata.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`].
/// - If `uri` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
///   `MAX_PAIRING_URI_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_configure_pairing(
    handle: *mut EpsilonMobileClient,
    uri: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees `handle` is live.
        let client = unsafe { client_ref(handle.cast_const()) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_PAIRING_URI_BYTES + 1` bytes.
        let uri_str = unsafe { read_c_str_bounded(uri, MAX_PAIRING_URI_BYTES, "pairing_uri") }?;
        client.configure_pairing(uri_str)
    })
}

/// Return SAFE pairing metadata currently stored in `handle`, or `null` when unpaired.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_pairing_info(
    handle: *const EpsilonMobileClient,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees `handle` is live.
        let client = unsafe { client_ref(handle) }?;
        client.pairing_info()
    })
}

/// Clear and zeroize any stored pairing state in `handle`.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_clear_pairing(
    handle: *mut EpsilonMobileClient,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees `handle` is live.
        let client = unsafe { client_ref(handle.cast_const()) }?;
        client.clear_pairing()
    })
}

// -----------------------------------------------------------------------------
// Zero-Knowledge ChaCha20-Poly1305 AEAD Rendezvous Codec
// -----------------------------------------------------------------------------

/// Encrypt a validated `MobileRendezvousMessage` JSON payload into a zero-knowledge
/// `RendezvousEnvelope`.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`].
/// - If `message_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at
///   most `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_seal_envelope(
    handle: *const EpsilonMobileClient,
    message_json: *const c_char,
    created_at_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees `handle` is live.
        let client = unsafe { client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let msg_str =
            unsafe { read_c_str_bounded(message_json, MAX_JSON_INPUT_BYTES, "message_json") }?;
        client.seal_envelope(msg_str, created_at_ms)
    })
}

/// Verify and decrypt a `RendezvousEnvelope` JSON payload into a `MobileRendezvousMessage`.
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`].
/// - If `envelope_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at
///   most `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_open_envelope(
    handle: *const EpsilonMobileClient,
    envelope_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees `handle` is live.
        let client = unsafe { client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let env_str =
            unsafe { read_c_str_bounded(envelope_json, MAX_JSON_INPUT_BYTES, "envelope_json") }?;
        client.open_envelope(env_str)
    })
}

// -----------------------------------------------------------------------------
// Owner-Signed Mobile Approvals
// -----------------------------------------------------------------------------

/// Sign and self-verify an owner mobile Attention Inbox approval decision (`[D70]`).
///
/// # Safety
/// - If `handle` is non-NULL, it must point to a live [`EpsilonMobileClient`].
/// - If `request_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at
///   most `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_client_sign_approval(
    handle: *const EpsilonMobileClient,
    request_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `client_ref` checks NULL and caller guarantees `handle` is live.
        let client = unsafe { client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let req_str =
            unsafe { read_c_str_bounded(request_json, MAX_JSON_INPUT_BYTES, "request_json") }?;
        client.sign_approval(req_str)
    })
}

/// Strictly verify a `SignedMobileApprovalDecision` JSON payload against
/// `expected_owner_pubkey_hex` and `now_ms`.
///
/// # Safety
/// - If `decision_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at
///   most `MAX_JSON_INPUT_BYTES + 1` bytes).
/// - If `expected_owner_pubkey_hex` is non-NULL, it must point to readable NUL-terminated bytes
///   (scanned at most `MAX_HEX_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_verify_approval(
    decision_json: *const c_char,
    expected_owner_pubkey_hex: *const c_char,
    now_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let decision_str =
            unsafe { read_c_str_bounded(decision_json, MAX_JSON_INPUT_BYTES, "decision_json") }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_HEX_INPUT_BYTES + 1` bytes.
        let pubkey_str = unsafe {
            read_c_str_bounded(
                expected_owner_pubkey_hex,
                MAX_HEX_INPUT_BYTES,
                "expected_owner_pubkey_hex",
            )
        }?;
        crypto::verify_approval(decision_str, pubkey_str, now_ms)
    })
}

// -----------------------------------------------------------------------------
// Pure Deterministic Mobile Projections
// -----------------------------------------------------------------------------

/// Project Attention Inbox JSON (canonical `InboxProjectionSnapshot` or PR-02 fallback
/// `{cards?, open_cards?, approvals?, triage_ops?, items?, decisions?, alerts?}`) into the
/// canonical 5-tier unblock-oldest-first mobile view (`OPP-07`, `[D83]`, ADR 0021).
///
/// # Safety
/// If `raw_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_parse_inbox_snapshot(
    raw_json: *const c_char,
    now_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let raw_str = unsafe { read_c_str_bounded(raw_json, MAX_JSON_INPUT_BYTES, "raw_json") }?;
        projections::parse_inbox_snapshot(raw_str, now_ms)
    })
}

/// Construct and validate a `CardResponsePayload`, daemon-compatible `card.respond` (or cross-node
/// `inbox.respond` when `peer_id` is present) `RpcRequest`, and `MobileRendezvousMessage::RpcRequest`.
///
/// # Safety
/// If `request_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_build_card_response_payload(
    request_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let req_str =
            unsafe { read_c_str_bounded(request_json, MAX_JSON_INPUT_BYTES, "request_json") }?;
        projections::build_card_response_payload(req_str)
    })
}

/// Construct and validate a durable snooze/unsnooze `CardTriageOp`, daemon-compatible
/// `inbox.triage` `RpcRequest`, and `MobileRendezvousMessage::RpcRequest` (`OPP-06`, `[D83]`,
/// ADR 0021).
///
/// # Safety
/// If `request_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_build_inbox_triage_request(
    request_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let req_str =
            unsafe { read_c_str_bounded(request_json, MAX_JSON_INPUT_BYTES, "request_json") }?;
        projections::build_inbox_triage_request(req_str)
    })
}

/// Project raw mesh/projects/swarms/board JSON into a calm Swarm Pulse view with zero raw
/// 64-character hex PeerIds in display fields.
///
/// # Safety
/// If `raw_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_parse_swarm_pulse_snapshot(
    raw_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let raw_str = unsafe { read_c_str_bounded(raw_json, MAX_JSON_INPUT_BYTES, "raw_json") }?;
        projections::parse_swarm_pulse_snapshot(raw_str)
    })
}

/// Build a crisp, bounded `user_agent.prompt` `RpcRequest` and `MobileRendezvousMessage::RpcRequest`
/// for 1-tap "Discuss Card with CoS".
///
/// # Safety
/// If `request_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_build_cos_card_handoff_request(
    request_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let req_str =
            unsafe { read_c_str_bounded(request_json, MAX_JSON_INPUT_BYTES, "request_json") }?;
        projections::build_cos_card_handoff_request(req_str)
    })
}

// -----------------------------------------------------------------------------
// Embedded `iroh 1.7` Personal Mesh Peer & Thin `/v2` Rendezvous C-ABI
// -----------------------------------------------------------------------------

/// Convert a non-NULL const mesh client pointer into a shared reference, failing closed on NULL.
///
/// # Safety
/// If `handle` is non-NULL, it must point to a live [`EpsilonMeshClient`] created by
/// `epsilon_mobile_mesh_create` that will not be freed during the call.
unsafe fn mesh_client_ref<'a>(
    handle: *const EpsilonMeshClient,
) -> Result<&'a EpsilonMeshClient, FfiError> {
    if handle.is_null() {
        return Err(FfiError::NullPointer(
            "mesh client handle pointer must not be null".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `handle` is a valid, aligned, live `EpsilonMeshClient` pointer.
    Ok(unsafe { &*handle })
}

/// Create an embedded `iroh 1.7` Personal Mesh peer client with an owned bounded Tokio runtime
/// and dedicated non-blocking callback dispatcher thread.
///
/// # Safety
/// - If `config_json` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
///   `MAX_JSON_INPUT_BYTES + 1` bytes).
/// - If `out_handle` is non-NULL, it must be a valid, aligned, writable pointer to a
///   `*mut EpsilonMeshClient`.
/// - If `callback` is non-NULL, `callback_ctx` must remain valid until
///   `epsilon_mobile_mesh_handle_free` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_create(
    config_json: *const c_char,
    callback: EpsilonMeshEventCallback,
    callback_ctx: *mut c_void,
    out_handle: *mut *mut EpsilonMeshClient,
) -> *mut c_char {
    catch_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer(
                "out_handle pointer must not be null".to_owned(),
            ));
        }
        // SAFETY: `out_handle` was checked non-NULL and caller guarantees it is writable.
        unsafe { *out_handle = std::ptr::null_mut() };

        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let cfg_str =
            unsafe { read_c_str_bounded(config_json, MAX_JSON_INPUT_BYTES, "config_json") }?;
        let (client, resp) = MobileMeshClient::create(cfg_str, callback, callback_ctx)?;
        let raw = Box::into_raw(Box::new(client));
        // SAFETY: `out_handle` was checked non-NULL and caller guarantees it is writable.
        unsafe { *out_handle = raw };
        Ok(resp)
    })
}

/// Strictly parse and validate a `#fragment`-only `epsilon-pair://v2#<base64url>` pairing URI,
/// returning safe preview metadata WITHOUT echoing `rendezvous_key_hex`.
///
/// # Safety
/// If `uri` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_PAIRING_URI_V2_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_parse_pairing_uri_v2(
    uri: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_PAIRING_URI_V2_BYTES + 1` bytes.
        let uri_str = unsafe { read_c_str_bounded(uri, MAX_PAIRING_URI_V2_BYTES, "uri") }?;
        mesh_client::parse_mesh_pairing_uri_v2(uri_str)
    })
}

/// Strictly parse and validate a `#fragment`-only `epsilon-pair://v3#<base64url>` pairing URI,
/// returning safe non-secret preview metadata WITHOUT echoing `ephemeral_secret` or the raw URI.
///
/// # Safety
/// If `uri` is non-NULL, it must point to readable NUL-terminated bytes (scanned at most
/// `MAX_PAIRING_URI_V2_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_parse_pairing_uri_v3(
    uri: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_PAIRING_URI_V2_BYTES + 1` bytes.
        let uri_str = unsafe { read_c_str_bounded(uri, MAX_PAIRING_URI_V2_BYTES, "uri") }?;
        mesh_client::parse_mesh_pairing_uri_v3(uri_str)
    })
}

/// Execute a 1-way ephemeral v3 pairing handshake over `/epsilon/pair/1` (`ALPN_PAIR_V1`)
/// using `handle`'s client identity and `iroh` transport.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `uri` must be NULL or readable NUL-terminated bytes.
/// - `device_label` may be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_pair_v3_join(
    handle: *mut EpsilonMeshClient,
    uri: *const c_char,
    device_label: *const c_char,
    timeout_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scan length.
        let uri_str = unsafe { read_c_str_bounded(uri, MAX_PAIRING_URI_V2_BYTES, "uri") }?;
        let label = if device_label.is_null() {
            None
        } else {
            // SAFETY: `read_c_str_bounded` checks NULL and bounds scan length.
            let lbl = unsafe { read_c_str_bounded(device_label, 256, "device_label") }?;
            if lbl.trim().is_empty() {
                None
            } else {
                Some(lbl.trim().to_owned())
            }
        };
        client.pair_v3_join(uri_str, label, timeout_ms)
    })
}

/// Fail-closed validate and activate Keychain-backed `MeshOwnerCredentialsV2` JSON.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `creds_json` must be NULL or readable NUL-terminated bytes (scanned at most
///   `MAX_JSON_INPUT_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_apply_credentials(
    handle: *mut EpsilonMeshClient,
    creds_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_JSON_INPUT_BYTES + 1` bytes.
        let creds_str =
            unsafe { read_c_str_bounded(creds_json, MAX_JSON_INPUT_BYTES, "creds_json") }?;
        client.apply_credentials(creds_str)
    })
}

/// Idempotently bind a fresh client-only `iroh::Endpoint` (`PortmapperConfig::Disabled`) and
/// mark the mesh client running.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_resume(handle: *mut EpsilonMeshClient) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        client.resume()
    })
}

/// Drain in-flight RPCs (bounded timeout), close active QUIC streams (preserving `last_seen_seq`),
/// and cleanly close and drop the `iroh::Endpoint` for iOS background suspend.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_suspend(
    handle: *mut EpsilonMeshClient,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        client.suspend()
    })
}

/// Notify the active `iroh::Endpoint` of a network interface transition (`NWPathMonitor`).
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_notify_network_change(
    handle: *mut EpsilonMeshClient,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        client.notify_network_change()
    })
}

/// Run the 4-stage dial cascade for `peer_id` and open a mutually authenticated `/epsilon/rpc/1`
/// QUIC stream.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id` must be NULL or readable NUL-terminated bytes (scanned at most
///   `MAX_SHORT_TOKEN_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_connect_peer(
    handle: *mut EpsilonMeshClient,
    peer_id: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_SHORT_TOKEN_BYTES + 1` bytes.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        client.connect_peer(peer_str)
    })
}

/// Cleanly disconnect an active `/epsilon/rpc/1` stream for `peer_id` (preserving `last_seen_seq`).
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id` must be NULL or readable NUL-terminated bytes (scanned at most
///   `MAX_SHORT_TOKEN_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_disconnect_peer(
    handle: *mut EpsilonMeshClient,
    peer_id: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: `read_c_str_bounded` checks NULL and scans at most `MAX_SHORT_TOKEN_BYTES + 1` bytes.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        client.disconnect_peer(peer_str)
    })
}

/// Execute a correlated JSON-RPC call over `peer_id`'s active `/epsilon/rpc/1` stream.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id`, `method`, and `params_json` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_rpc_call(
    handle: *mut EpsilonMeshClient,
    peer_id: *const c_char,
    method: *const c_char,
    params_json: *const c_char,
    timeout_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string reads check NULL.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        let method_str = unsafe { read_c_str_bounded(method, MAX_SHORT_TOKEN_BYTES, "method") }?;
        let params_str =
            unsafe { read_c_str_bounded(params_json, MAX_JSON_INPUT_BYTES, "params_json") }?;
        client.rpc_call(peer_str, method_str, params_str, timeout_ms)
    })
}

/// Subscribe to sequenced daemon events on `peer_id` over `/epsilon/rpc/1`.
///
/// `after_seq < 0` means `None` (automatically reusing preserved `last_seen_seq` if present);
/// `after_seq >= 0` means `Some(after_seq as u64)`.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id` and `scope_json` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_subscribe_events(
    handle: *mut EpsilonMeshClient,
    peer_id: *const c_char,
    scope_json: *const c_char,
    after_seq: i64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string reads check NULL.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        let scope_str =
            unsafe { read_c_str_bounded(scope_json, MAX_JSON_INPUT_BYTES, "scope_json") }?;
        let after_seq_opt = if after_seq < 0 {
            None
        } else {
            Some(after_seq as u64)
        };
        client.subscribe_events(peer_str, scope_str, after_seq_opt)
    })
}

/// Stop forwarding daemon event callbacks for `peer_id` while preserving `last_seen_seq`.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_unsubscribe_events(
    handle: *mut EpsilonMeshClient,
    peer_id: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string read checks NULL.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        client.unsubscribe_events(peer_str)
    })
}

/// Return live connection state, `TransportPath`, RTT, active addr, and `last_seen_seq` for `peer_id`.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_peer_telemetry(
    handle: *const EpsilonMeshClient,
    peer_id: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string read checks NULL.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        client.peer_telemetry(peer_str)
    })
}

/// Fetch, decrypt, verify, and apply a peer's `/v2` `ContactCard` from Rendezvous.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `peer_id` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_refresh_contact_card(
    handle: *mut EpsilonMeshClient,
    peer_id: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string read checks NULL.
        let peer_str = unsafe { read_c_str_bounded(peer_id, MAX_SHORT_TOKEN_BYTES, "peer_id") }?;
        client.refresh_contact_card(peer_str)
    })
}

/// Sign, AEAD-seal, and post a `/v2` `OfflineNote` to `target_peer_id`'s opaque Rendezvous mailbox.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `target_peer_id` and `payload_json` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_send_offline_note(
    handle: *mut EpsilonMeshClient,
    target_peer_id: *const c_char,
    payload_json: *const c_char,
    ttl_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string reads check NULL.
        let peer_str =
            unsafe { read_c_str_bounded(target_peer_id, MAX_SHORT_TOKEN_BYTES, "target_peer_id") }?;
        let payload_str =
            unsafe { read_c_str_bounded(payload_json, MAX_JSON_INPUT_BYTES, "payload_json") }?;
        client.send_offline_note(peer_str, payload_str, ttl_ms)
    })
}

/// Poll, open, and individually verify `/v2` `OfflineNote`s addressed to this device's opaque
/// Rendezvous mailbox.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_drain_offline_notes(
    handle: *mut EpsilonMeshClient,
    after_seq: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        client.drain_offline_notes(after_seq)
    })
}

/// Sign and self-verify an owner Attention Inbox approval decision (`[D70]`) using the mesh
/// client's Ed25519 owner key.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `request_json` must be NULL or readable NUL-terminated bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_sign_approval(
    handle: *const EpsilonMeshClient,
    request_json: *const c_char,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `mesh_client_ref` checks NULL and caller guarantees live handle.
        let client = unsafe { mesh_client_ref(handle) }?;
        // SAFETY: bounded C-string read checks NULL.
        let req_str =
            unsafe { read_c_str_bounded(request_json, MAX_JSON_INPUT_BYTES, "request_json") }?;
        client.sign_approval(req_str)
    })
}

/// Attach (or detach when `ui_model == NULL`) an [`EpsilonUiModel`] to this `EpsilonMeshClient`
/// so inbound `/epsilon/rpc/1` `EventEnvelope`s and peer `ConnectionChanged` transitions feed
/// directly into `ui_model` with serial coalesced callback notifications via
/// `callback(dirty_mask, effects_json, user_ctx)`.
///
/// Returns `0` on success, `-1` if `handle` is NULL, or `-2` on internal error/panic.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create`.
/// - `ui_model` must be NULL (to detach) or a live pointer returned by `epsilon_ui_create`.
/// - If `callback` is non-NULL, `user_ctx` must remain valid and safe for serial background
///   callback invocations until detached or `epsilon_mobile_mesh_handle_free(handle)` completes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_attach_ui_model(
    handle: *mut EpsilonMeshClient,
    ui_model: *mut EpsilonUiModel,
    callback: EpsilonUiUpdateCallback,
    user_ctx: *mut c_void,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` checked non-NULL and caller guarantees live handle.
        let client = unsafe { &*handle };
        let model_opt = if ui_model.is_null() {
            None
        } else {
            // SAFETY: `ui_model` checked non-NULL and caller guarantees live handle.
            Some(unsafe { &*ui_model })
        };
        client.attach_ui_model(model_opt, callback, user_ctx)
    }));
    match result {
        Ok(Ok(())) => 0,
        _ => -2,
    }
}

/// Safely tear down and free an [`EpsilonMeshClient`] handle.
///
/// Stops active streams, closes the `iroh::Endpoint`, shuts down the Tokio runtime, and joins the
/// callback dispatcher thread BEFORE returning — guaranteeing zero callbacks can ever fire on
/// `callback_ctx` after this function returns. NULL-safe.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `epsilon_mobile_mesh_create` that has not
/// already been freed and is not concurrently accessed by another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_mobile_mesh_handle_free(handle: *mut EpsilonMeshClient) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: Caller transfers unique ownership of a live `Box::into_raw` handle.
            unsafe { drop(Box::from_raw(handle)) };
        }
    }));
}

// -----------------------------------------------------------------------------
// Zero-Runtime Synchronous iOS NSE E2EE Push Envelope Decryptor (ADR 0029 `[D89]`)
// -----------------------------------------------------------------------------

/// Pure synchronous E2EE push envelope decryptor designed for iOS Notification Service Extensions
/// under the strict 24 MB Jetsam limit (ZERO Tokio or `iroh` runtime initialization).
///
/// Decrypts ChaCha20-Poly1305 AEAD, verifies both outer envelope and inner `PushAlertPlaintextV1`
/// Ed25519 sender signatures against `known_peer_pubkeys_json`, enforces `now_ms < expires_at_ms`,
/// and enforces fail-closed `SEC-11` redaction whenever `project_sealed == true`.
///
/// Free the returned JSON string with `epsilon_mobile_string_free`.
///
/// # Safety
/// - `envelope_json`, `push_aead_key_hex`, and `known_peer_pubkeys_json` must be valid
///   NUL-terminated UTF-8 C strings (NULL pointers fail closed with a JSON error envelope).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eps_open_push_envelope(
    envelope_json: *const c_char,
    push_aead_key_hex: *const c_char,
    known_peer_pubkeys_json: *const c_char,
    now_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: bounded C-string reads reject NULL pointers and enforce tight byte limits.
        let env_str = unsafe { read_c_str_bounded(envelope_json, 16 * 1024, "envelope_json") }?;
        let key_str = unsafe {
            read_c_str_bounded(push_aead_key_hex, MAX_HEX_INPUT_BYTES, "push_aead_key_hex")
        }?;
        let pubkeys_str = unsafe {
            read_c_str_bounded(
                known_peer_pubkeys_json,
                64 * 1024,
                "known_peer_pubkeys_json",
            )
        }?;

        let key_bytes = epsilon_crypto::encoding::decode_strict_lowercase_hex::<32>(key_str)
            .ok_or_else(|| {
                FfiError::InvalidHex(
                    "push_aead_key_hex must be 64 lowercase hexadecimal characters".to_owned(),
                )
            })?;
        let aead_key = zeroize::Zeroizing::new(key_bytes);

        let known_pubkeys: Vec<String> = serde_json::from_str(pubkeys_str).map_err(|e| {
            FfiError::InvalidJson(format!("invalid known_peer_pubkeys_json array: {e}"))
        })?;
        if known_pubkeys.is_empty() || known_pubkeys.len() > MAX_KNOWN_PEERS {
            return Err(FfiError::InvalidInput(format!(
                "known_peer_pubkeys_json must contain 1..={MAX_KNOWN_PEERS} hex public keys"
            )));
        }
        for pk in &known_pubkeys {
            if !epsilon_crypto::encoding::is_strict_64_lower_hex(pk) {
                return Err(FfiError::InvalidHex(
                    "known_peer_pubkeys_json entries must be 64 lowercase hex characters"
                        .to_owned(),
                ));
            }
        }

        let envelope: epsilon_crypto::push::SealedPushEnvelope = serde_json::from_str(env_str)
            .map_err(|e| FfiError::InvalidJson(format!("invalid push envelope JSON: {e}")))?;

        let alert = epsilon_crypto::push::open_push_alert(
            &envelope,
            &aead_key,
            &known_pubkeys,
            None,
            now_ms,
        )
        .map_err(|err| match err {
            epsilon_crypto::CryptoError::Unauthorized(msg) => FfiError::VerificationFailed(msg),
            other => FfiError::CryptoError(other.to_string()),
        })?;

        Ok(alert)
    })
}
