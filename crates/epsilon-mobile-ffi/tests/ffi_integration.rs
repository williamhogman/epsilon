//! Comprehensive offline C-ABI, cryptographic, memory-safety, and projection tests for
//! `epsilon-mobile-ffi` (`[D8]`, `[D52]`, `[D70]`, `[D77]`, `[D78]`, `[D81]`, `PR-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::Arc;
use std::thread;

use epsilon_crypto::{
    ChaCha20Poly1305Cipher, Ed25519Verifier, SwarmKey, hash_swarm_id, open_rendezvous_envelope,
    seal_rendezvous_envelope, verify_mobile_approval_decision,
};
use epsilon_mobile_ffi::ffi_util::{
    MAX_HEX_INPUT_BYTES, MAX_JSON_INPUT_BYTES, MAX_PAIRING_URI_BYTES,
};
use epsilon_mobile_ffi::projections::{MAX_INBOX_CARDS, MAX_INBOX_RAW_INPUT_ITEMS};
use epsilon_mobile_ffi::{
    EpsilonMobileClient, epsilon_mobile_build_card_response_payload,
    epsilon_mobile_build_cos_card_handoff_request, epsilon_mobile_build_inbox_triage_request,
    epsilon_mobile_client_clear_pairing, epsilon_mobile_client_configure_pairing,
    epsilon_mobile_client_create_from_seed_hex, epsilon_mobile_client_create_generated,
    epsilon_mobile_client_export_seed_hex, epsilon_mobile_client_open_envelope,
    epsilon_mobile_client_owner_identity, epsilon_mobile_client_pairing_info,
    epsilon_mobile_client_seal_envelope, epsilon_mobile_client_sign_approval,
    epsilon_mobile_handle_free, epsilon_mobile_parse_inbox_snapshot,
    epsilon_mobile_parse_pairing_uri, epsilon_mobile_parse_swarm_pulse_snapshot,
    epsilon_mobile_secret_string_free, epsilon_mobile_string_free, epsilon_mobile_verify_approval,
};
use epsilon_proto::{
    ApprovalRecord, ApprovalStatus, Card, CardChoice, CardKind, CardLifecycleState, CardResponse,
    CardTriageOp, CrossNodeBudgetSummary, GatewayNodeSnapshot, InboxItem, InboxItemKind,
    InboxProjectionItem, InboxProjectionSnapshot, InboxTier, MAX_CARD_BODY_BYTES,
    MAX_MOBILE_APPROVAL_TTL_MS, MOBILE_PAIRING_BUNDLE_VERSION, MemberState, MeshGatewaySnapshot,
    MobilePairingBundle, MobileRendezvousMessage, ModelConfig, NodeCapabilities, NodeTrustTier,
    PeerId, ProjectRecord, ProjectSlug, ReflectionPolicy, RemoteDispatchOp, RemoteDispatchRequest,
    RendezvousEnvelope, RpcRequest, SessionId, SignedMobileApprovalDecision, SwarmId, SwarmMember,
    SwarmRoster, WorkspaceMode,
};
use serde_json::{Value, json};

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned unexpected NULL pointer");
    // SAFETY: `ptr` was just returned by our FFI library as a valid NUL-terminated UTF-8 string.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI returned valid UTF-8")
        .to_owned();
    // SAFETY: `ptr` was allocated by our FFI library and is freed exactly once here.
    unsafe { epsilon_mobile_string_free(ptr) };
    serde_json::from_str(&text).expect("FFI returned valid JSON envelope")
}

fn take_secret_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned unexpected NULL pointer");
    // SAFETY: `ptr` was just returned by our FFI library as a valid NUL-terminated UTF-8 string.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI returned valid UTF-8")
        .to_owned();
    // SAFETY: `ptr` was allocated by `epsilon_mobile_client_export_seed_hex` and is scrubbed + freed here.
    unsafe { epsilon_mobile_secret_string_free(ptr) };
    serde_json::from_str(&text).expect("FFI returned valid JSON envelope")
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("test input has no interior NUL")
}

fn sample_pairing_uri(url: &str, swarm: &str, target: &str, key_hex: &str) -> String {
    let bundle = MobilePairingBundle {
        version: MOBILE_PAIRING_BUNDLE_VERSION,
        rendezvous_url: url.to_owned(),
        swarm_id: SwarmId::from(swarm),
        target_peer_id: PeerId::from(target),
        swarm_key_hex: key_hex.to_owned(),
    };
    bundle.to_pairing_uri().expect("valid pairing URI")
}

#[test]
fn identity_keygen_export_reimport_and_redacted_debug_roundtrip() {
    let mut handle: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: `handle` is a valid writable stack pointer.
    let created = take_json(unsafe { epsilon_mobile_client_create_generated(&mut handle) });
    assert_eq!(created["ok"], true);
    assert!(!handle.is_null());

    let pub_hex = created["data"]["owner_public_key_hex"]
        .as_str()
        .expect("owner_public_key_hex")
        .to_owned();
    let peer_id = created["data"]["owner_peer_id"]
        .as_str()
        .expect("owner_peer_id")
        .to_owned();
    let fp = created["data"]["short_fingerprint"]
        .as_str()
        .expect("short_fingerprint")
        .to_owned();
    assert_eq!(pub_hex.len(), 64);
    assert_eq!(peer_id, pub_hex);
    assert_eq!(fp, &pub_hex[..8]);

    // SAFETY: `handle` is live.
    let id_again = take_json(unsafe { epsilon_mobile_client_owner_identity(handle) });
    assert_eq!(id_again, created);

    // Export seed and free with secret scrubber.
    // SAFETY: `handle` is live.
    let exported = take_secret_json(unsafe { epsilon_mobile_client_export_seed_hex(handle) });
    assert_eq!(exported["ok"], true);
    let seed_hex = exported["data"]["seed_hex"]
        .as_str()
        .expect("seed_hex")
        .to_owned();
    assert_eq!(seed_hex.len(), 64);

    // Debug output on client must NEVER leak seed_hex.
    // SAFETY: `handle` is live for this shared reference.
    let dbg = format!("{:?}", unsafe { &*handle });
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains(&seed_hex));

    // Re-import seed into a second handle and verify exact identity parity.
    let c_seed = cstr(&seed_hex);
    let mut handle2: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: `c_seed` is NUL-terminated and `handle2` is writable.
    let imported = take_json(unsafe {
        epsilon_mobile_client_create_from_seed_hex(c_seed.as_ptr(), &mut handle2)
    });
    assert_eq!(imported, created);
    assert!(!handle2.is_null());

    // Reject uppercase, short, and malformed seeds without echoing seed.
    for bad in [&seed_hex.to_uppercase(), "abcd", &"g".repeat(64)] {
        let c_bad = cstr(bad);
        let mut bad_handle: *mut EpsilonMobileClient = ptr::null_mut();
        // SAFETY: valid C string and writable out pointer.
        let res = take_json(unsafe {
            epsilon_mobile_client_create_from_seed_hex(c_bad.as_ptr(), &mut bad_handle)
        });
        assert_eq!(res["ok"], false);
        assert_eq!(res["error"]["code"], "invalid_hex");
        assert!(bad_handle.is_null());
        assert!(!res.to_string().contains(bad));
    }

    // SAFETY: Both handles were created by this library and are freed once.
    unsafe {
        epsilon_mobile_handle_free(handle);
        epsilon_mobile_handle_free(handle2);
    }
}

#[test]
fn null_pointers_invalid_utf8_and_oversized_inputs_fail_closed_without_panics() {
    // NULL free functions must be safe no-ops.
    // SAFETY: NULL is explicitly allowed for all free functions.
    unsafe {
        epsilon_mobile_handle_free(ptr::null_mut());
        epsilon_mobile_string_free(ptr::null_mut());
        epsilon_mobile_secret_string_free(ptr::null_mut());
    }

    // NULL pointers on every function return `null_pointer` error envelope.
    let mut dummy_handle: *mut EpsilonMobileClient = ptr::null_mut();
    let null_cases = vec![
        // SAFETY: NULL pointers are explicitly handled fail-closed.
        unsafe { epsilon_mobile_client_create_generated(ptr::null_mut()) },
        unsafe { epsilon_mobile_client_create_from_seed_hex(ptr::null(), &mut dummy_handle) },
        unsafe { epsilon_mobile_client_create_from_seed_hex(cstr("aa").as_ptr(), ptr::null_mut()) },
        unsafe { epsilon_mobile_client_export_seed_hex(ptr::null()) },
        unsafe { epsilon_mobile_client_owner_identity(ptr::null()) },
        unsafe { epsilon_mobile_parse_pairing_uri(ptr::null()) },
        unsafe { epsilon_mobile_client_configure_pairing(ptr::null_mut(), ptr::null()) },
        unsafe { epsilon_mobile_client_pairing_info(ptr::null()) },
        unsafe { epsilon_mobile_client_clear_pairing(ptr::null_mut()) },
        unsafe { epsilon_mobile_client_seal_envelope(ptr::null(), ptr::null(), 1) },
        unsafe { epsilon_mobile_client_open_envelope(ptr::null(), ptr::null()) },
        unsafe { epsilon_mobile_client_sign_approval(ptr::null(), ptr::null()) },
        unsafe { epsilon_mobile_verify_approval(ptr::null(), ptr::null(), 1) },
        unsafe { epsilon_mobile_parse_inbox_snapshot(ptr::null(), 1) },
        unsafe { epsilon_mobile_build_card_response_payload(ptr::null()) },
        unsafe { epsilon_mobile_build_inbox_triage_request(ptr::null()) },
        unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(ptr::null()) },
        unsafe { epsilon_mobile_build_cos_card_handoff_request(ptr::null()) },
    ];
    for ptr in null_cases {
        let env = take_json(ptr);
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "null_pointer");
    }

    // Invalid UTF-8 bytes fail closed with `invalid_utf8`.
    let bad_utf8: [u8; 4] = [0xff, 0xfe, 0xfd, 0x00];
    // SAFETY: `bad_utf8` is NUL-terminated.
    let utf8_res =
        take_json(unsafe { epsilon_mobile_parse_pairing_uri(bad_utf8.as_ptr().cast::<c_char>()) });
    assert_eq!(utf8_res["ok"], false);
    assert_eq!(utf8_res["error"]["code"], "invalid_utf8");

    // Oversized hex (> MAX_HEX_INPUT_BYTES) fails closed with `input_too_large`.
    let huge_hex = cstr(&"a".repeat(MAX_HEX_INPUT_BYTES + 16));
    let mut out_h: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: valid C string and writable out pointer.
    let hex_res = take_json(unsafe {
        epsilon_mobile_client_create_from_seed_hex(huge_hex.as_ptr(), &mut out_h)
    });
    assert_eq!(hex_res["ok"], false);
    assert_eq!(hex_res["error"]["code"], "input_too_large");
    assert!(out_h.is_null());

    // Oversized pairing URI (> MAX_PAIRING_URI_BYTES) fails closed with `input_too_large`.
    let huge_uri = cstr(&"a".repeat(MAX_PAIRING_URI_BYTES + 16));
    // SAFETY: valid C string.
    let uri_res = take_json(unsafe { epsilon_mobile_parse_pairing_uri(huge_uri.as_ptr()) });
    assert_eq!(uri_res["ok"], false);
    assert_eq!(uri_res["error"]["code"], "input_too_large");

    // Oversized JSON (> MAX_JSON_INPUT_BYTES) fails closed with `input_too_large`.
    let huge_json = cstr(&" ".repeat(MAX_JSON_INPUT_BYTES + 32));
    // SAFETY: valid C string.
    let json_res =
        take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(huge_json.as_ptr(), 1000) });
    assert_eq!(json_res["ok"], false);
    assert_eq!(json_res["error"]["code"], "input_too_large");
}

#[test]
fn pairing_uri_enforces_fragment_only_https_and_zero_secret_leakage() {
    let secret_key = "0123456789abcdef".repeat(4);
    let target_peer = "a".repeat(64);
    let valid_uri = sample_pairing_uri(
        "https://rendezvous.example.invalid:8443/api",
        "sw-alpha",
        &target_peer,
        &secret_key,
    );

    // Preview returns SAFE metadata only and NEVER echoes `swarm_key_hex`.
    let c_valid = cstr(&valid_uri);
    // SAFETY: valid C string.
    let preview = take_json(unsafe { epsilon_mobile_parse_pairing_uri(c_valid.as_ptr()) });
    assert_eq!(preview["ok"], true);
    assert!(!preview.to_string().contains(&secret_key));
    assert_eq!(preview["data"]["version"], 1);
    assert_eq!(
        preview["data"]["rendezvous_url"],
        "https://rendezvous.example.invalid:8443/api"
    );
    assert_eq!(
        preview["data"]["rendezvous_host"],
        "rendezvous.example.invalid:8443"
    );
    assert_eq!(preview["data"]["swarm_id"], "sw-alpha");
    assert_eq!(
        preview["data"]["swarm_id_hash"],
        hash_swarm_id(&SwarmId::from("sw-alpha"))
    );
    assert_eq!(preview["data"]["target_peer_id"], target_peer);
    assert_eq!(preview["data"]["target_short_fingerprint"], "aaaaaaaa");

    // Loopback HTTP is accepted.
    for loopback_url in [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
    ] {
        let uri = sample_pairing_uri(loopback_url, "sw-local", &target_peer, &secret_key);
        let c_uri = cstr(&uri);
        // SAFETY: valid C string.
        let res = take_json(unsafe { epsilon_mobile_parse_pairing_uri(c_uri.as_ptr()) });
        assert_eq!(
            res["ok"], true,
            "expected loopback URL {loopback_url} to succeed"
        );
        assert!(!res.to_string().contains(&secret_key));
    }

    // Reject query-string secret, non-HTTPS remote, uppercase key, short key; NEVER echo secret.
    let invalid_uris = [
        format!(
            "epsilon-pair://v1?key={secret_key}#url=https%3A%2F%2Frendezvous.example.invalid&swarm=sw-1&target={target_peer}&key={secret_key}"
        ),
        format!(
            "epsilon-pair://v1#url=http%3A%2F%2Frendezvous.example.invalid&swarm=sw-1&target={target_peer}&key={secret_key}"
        ),
        format!(
            "epsilon-pair://v1#url=https%3A%2F%2Frendezvous.example.invalid&swarm=sw-1&target={target_peer}&key={}",
            secret_key.to_uppercase()
        ),
        format!(
            "epsilon-pair://v1#url=https%3A%2F%2Frendezvous.example.invalid&swarm=sw-1&target={target_peer}&key=deadbeef"
        ),
        format!("epsilon-pair://v1?url=https://rendezvous.example.invalid&key={secret_key}"),
    ];
    for bad in &invalid_uris {
        let c_bad = cstr(bad);
        // SAFETY: valid C string.
        let res = take_json(unsafe { epsilon_mobile_parse_pairing_uri(c_bad.as_ptr()) });
        assert_eq!(res["ok"], false, "expected bad URI to be rejected");
        assert_eq!(res["error"]["code"], "invalid_pairing_uri");
        let serialized = res.to_string();
        assert!(!serialized.contains(&secret_key));
        assert!(!serialized.contains(&secret_key.to_uppercase()));
    }

    // Client pairing lifecycle: unpaired -> paired -> clear -> unpaired.
    let mut handle: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: writable stack pointer.
    let _ = take_json(unsafe { epsilon_mobile_client_create_generated(&mut handle) });
    // SAFETY: `handle` is live.
    let info_before = take_json(unsafe { epsilon_mobile_client_pairing_info(handle) });
    assert_eq!(info_before["ok"], true);
    assert!(info_before["data"].is_null());

    // SAFETY: `handle` is live and `c_valid` is NUL-terminated.
    let configured =
        take_json(unsafe { epsilon_mobile_client_configure_pairing(handle, c_valid.as_ptr()) });
    assert_eq!(configured["ok"], true);
    assert_eq!(configured["data"], preview["data"]);
    assert!(!configured.to_string().contains(&secret_key));

    // SAFETY: `handle` is live.
    let info_after = take_json(unsafe { epsilon_mobile_client_pairing_info(handle) });
    assert_eq!(info_after["data"], preview["data"]);

    // SAFETY: `handle` is live.
    let cleared = take_json(unsafe { epsilon_mobile_client_clear_pairing(handle) });
    assert_eq!(cleared["ok"], true);
    assert_eq!(cleared["data"]["cleared"], true);

    // SAFETY: `handle` is live.
    let info_cleared = take_json(unsafe { epsilon_mobile_client_pairing_info(handle) });
    assert_eq!(info_cleared["ok"], true);
    assert!(info_cleared["data"].is_null());

    // SAFETY: `handle` freed once.
    unsafe { epsilon_mobile_handle_free(handle) };
}

#[test]
fn chacha20_poly1305_aead_rendezvous_roundtrip_and_tamper_resistance() {
    let swarm_key = SwarmKey::generate();
    let swarm_key_hex = hex::encode(swarm_key.as_bytes());
    let target_peer = "b".repeat(64);
    let uri = sample_pairing_uri(
        "https://rendezvous.example.invalid",
        "sw-zk",
        &target_peer,
        &swarm_key_hex,
    );

    let mut handle: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: writable stack pointer.
    let _ = take_json(unsafe { epsilon_mobile_client_create_generated(&mut handle) });

    let msg = MobileRendezvousMessage::RpcRequest(RpcRequest::new(
        42u64,
        "inbox.list",
        json!({"pending_only": true}),
    ));
    let msg_json = serde_json::to_string(&msg).expect("serialize message");
    let c_msg = cstr(&msg_json);

    // Unpaired client must fail closed on seal and open.
    // SAFETY: `handle` is live and `c_msg` is NUL-terminated.
    let unpaired_seal =
        take_json(unsafe { epsilon_mobile_client_seal_envelope(handle, c_msg.as_ptr(), 10_000) });
    assert_eq!(unpaired_seal["ok"], false);
    assert_eq!(unpaired_seal["error"]["code"], "not_paired");

    // Pair client.
    let c_uri = cstr(&uri);
    // SAFETY: `handle` is live and `c_uri` is NUL-terminated.
    let paired =
        take_json(unsafe { epsilon_mobile_client_configure_pairing(handle, c_uri.as_ptr()) });
    assert_eq!(paired["ok"], true);

    // Seal twice via FFI -> distinct nonces & ciphertexts.
    // SAFETY: `handle` is live and `c_msg` is NUL-terminated.
    let sealed1 =
        take_json(unsafe { epsilon_mobile_client_seal_envelope(handle, c_msg.as_ptr(), 10_000) });
    assert_eq!(sealed1["ok"], true);
    let sealed2 =
        take_json(unsafe { epsilon_mobile_client_seal_envelope(handle, c_msg.as_ptr(), 10_000) });
    assert_eq!(sealed2["ok"], true);
    assert_ne!(sealed1["data"]["nonce_b64"], sealed2["data"]["nonce_b64"]);
    assert_ne!(
        sealed1["data"]["ciphertext_b64"],
        sealed2["data"]["ciphertext_b64"]
    );

    // Decrypt FFI-sealed envelope directly using `epsilon_core::open_rendezvous_envelope`!
    let env: RendezvousEnvelope =
        serde_json::from_value(sealed1["data"].clone()).expect("RendezvousEnvelope");
    let decrypted_bytes = open_rendezvous_envelope(
        &env,
        &SwarmId::from("sw-zk"),
        swarm_key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("epsilon_core decrypts FFI-sealed envelope");
    let decoded_direct: MobileRendezvousMessage =
        serde_json::from_slice(&decrypted_bytes).expect("valid MobileRendezvousMessage");
    assert_eq!(decoded_direct, msg);

    // Open via FFI -> exact round-trip parity.
    let env_json = serde_json::to_string(&env).expect("serialize envelope");
    let c_env = cstr(&env_json);
    // SAFETY: `handle` is live and `c_env` is NUL-terminated.
    let opened = take_json(unsafe { epsilon_mobile_client_open_envelope(handle, c_env.as_ptr()) });
    assert_eq!(opened["ok"], true);
    let decoded_ffi: MobileRendezvousMessage =
        serde_json::from_value(opened["data"].clone()).expect("MobileRendezvousMessage");
    assert_eq!(decoded_ffi, msg);

    // Tampered ciphertext must fail closed.
    let mut tampered_ct = env.clone();
    let mut ct_bytes = tampered_ct.ciphertext_b64.into_bytes();
    ct_bytes[0] = if ct_bytes[0] == b'A' { b'B' } else { b'A' };
    tampered_ct.ciphertext_b64 = String::from_utf8(ct_bytes).expect("ascii");
    let c_tampered_ct = cstr(&serde_json::to_string(&tampered_ct).expect("json"));
    // SAFETY: `handle` is live.
    let ct_res =
        take_json(unsafe { epsilon_mobile_client_open_envelope(handle, c_tampered_ct.as_ptr()) });
    assert_eq!(ct_res["ok"], false);
    assert_eq!(ct_res["error"]["code"], "crypto_error");

    // Tampered AAD (`created_at_ms`) must fail closed.
    let mut tampered_aad = env.clone();
    tampered_aad.created_at_ms += 1;
    let c_tampered_aad = cstr(&serde_json::to_string(&tampered_aad).expect("json"));
    // SAFETY: `handle` is live.
    let aad_res =
        take_json(unsafe { epsilon_mobile_client_open_envelope(handle, c_tampered_aad.as_ptr()) });
    assert_eq!(aad_res["ok"], false);
    assert_eq!(aad_res["error"]["code"], "crypto_error");

    // Wrong `swarm_id_hash` must fail closed before decryption.
    let mut wrong_swarm = env.clone();
    wrong_swarm.swarm_id_hash = hash_swarm_id(&SwarmId::from("sw-other"));
    let c_wrong_swarm = cstr(&serde_json::to_string(&wrong_swarm).expect("json"));
    // SAFETY: `handle` is live.
    let sw_res =
        take_json(unsafe { epsilon_mobile_client_open_envelope(handle, c_wrong_swarm.as_ptr()) });
    assert_eq!(sw_res["ok"], false);
    assert_eq!(sw_res["error"]["code"], "verification_failed");

    // Envelope sealed directly by `epsilon_core` with a different swarm key must fail closed.
    let wrong_key = SwarmKey::generate();
    let foreign_env = seal_rendezvous_envelope(
        &SwarmId::from("sw-zk"),
        PeerId::from("c".repeat(64)),
        &ChaCha20Poly1305Cipher::generate_nonce(),
        20_000,
        msg_json.as_bytes(),
        wrong_key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal with foreign key");
    let c_foreign = cstr(&serde_json::to_string(&foreign_env).expect("json"));
    // SAFETY: `handle` is live.
    let foreign_res =
        take_json(unsafe { epsilon_mobile_client_open_envelope(handle, c_foreign.as_ptr()) });
    assert_eq!(foreign_res["ok"], false);
    assert_eq!(foreign_res["error"]["code"], "crypto_error");

    // SAFETY: `handle` freed once.
    unsafe { epsilon_mobile_handle_free(handle) };
}

#[test]
fn ed25519_mobile_approval_sign_verify_and_tamper_rejection() {
    let mut handle: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: writable stack pointer.
    let id_res = take_json(unsafe { epsilon_mobile_client_create_generated(&mut handle) });
    let owner_pub = id_res["data"]["owner_public_key_hex"]
        .as_str()
        .expect("owner_public_key_hex")
        .to_owned();

    let payload_sha = "ab".repeat(32);
    let target_peer = "cd".repeat(32);
    let req_json = json!({
        "approval_id": "appr-42",
        "dispatch_id": "disp-99",
        "payload_sha256_hex": payload_sha,
        "target_peer_id": target_peer,
        "decision": "approve_once",
        "reason": "Reviewed diff cleanly",
        "issued_at_ms": 100_000u64,
        "expires_at_ms": 160_000u64
    })
    .to_string();
    let c_req = cstr(&req_json);

    // SAFETY: `handle` is live and `c_req` is NUL-terminated.
    let signed_res =
        take_json(unsafe { epsilon_mobile_client_sign_approval(handle, c_req.as_ptr()) });
    assert_eq!(signed_res["ok"], true);

    let decision: SignedMobileApprovalDecision =
        serde_json::from_value(signed_res["data"]["decision"].clone())
            .expect("SignedMobileApprovalDecision");
    let message: MobileRendezvousMessage =
        serde_json::from_value(signed_res["data"]["message"].clone())
            .expect("MobileRendezvousMessage");
    assert_eq!(
        message,
        MobileRendezvousMessage::ApprovalDecision(decision.clone())
    );

    // 1. Verify via FFI `epsilon_mobile_verify_approval`.
    let decision_json = serde_json::to_string(&decision).expect("json");
    let c_dec = cstr(&decision_json);
    let c_pub = cstr(&owner_pub);
    // SAFETY: both C strings are NUL-terminated.
    let verified = take_json(unsafe {
        epsilon_mobile_verify_approval(c_dec.as_ptr(), c_pub.as_ptr(), 120_000)
    });
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["data"]["valid"], true);

    // 2. Verify directly via `epsilon_core::verify_mobile_approval_decision(&Ed25519Verifier)`.
    let expected_record = sample_approval_record(
        "appr-42",
        "disp-99",
        &payload_sha,
        &target_peer,
        ApprovalStatus::Pending,
        90_000,
        160_000,
    );
    let mut authorized = BTreeSet::new();
    authorized.insert(owner_pub.clone());
    verify_mobile_approval_decision(
        &decision,
        &expected_record,
        &PeerId::from(target_peer.clone()),
        &authorized,
        120_000,
        &Ed25519Verifier,
    )
    .expect("epsilon_core verifies FFI-signed Ed25519 decision");

    // Tampered payload_sha256_hex fails closed.
    let mut bad_sha = decision.clone();
    bad_sha.payload_sha256_hex = "ff".repeat(32);
    let c_bad_sha = cstr(&serde_json::to_string(&bad_sha).expect("json"));
    // SAFETY: valid C strings.
    let res = take_json(unsafe {
        epsilon_mobile_verify_approval(c_bad_sha.as_ptr(), c_pub.as_ptr(), 120_000)
    });
    assert_eq!(res["ok"], false);
    assert_eq!(res["error"]["code"], "verification_failed");

    // Tampered decision kind fails closed.
    let mut bad_kind = decision.clone();
    bad_kind.decision = epsilon_proto::ApprovalDecisionKind::Deny;
    let c_bad_kind = cstr(&serde_json::to_string(&bad_kind).expect("json"));
    // SAFETY: valid C strings.
    let res = take_json(unsafe {
        epsilon_mobile_verify_approval(c_bad_kind.as_ptr(), c_pub.as_ptr(), 120_000)
    });
    assert_eq!(res["ok"], false);

    // Tampered target_peer_id fails closed.
    let mut bad_target = decision.clone();
    bad_target.target_peer_id = PeerId::from("ee".repeat(32));
    let c_bad_target = cstr(&serde_json::to_string(&bad_target).expect("json"));
    // SAFETY: valid C strings.
    let res = take_json(unsafe {
        epsilon_mobile_verify_approval(c_bad_target.as_ptr(), c_pub.as_ptr(), 120_000)
    });
    assert_eq!(res["ok"], false);

    // Expired (`now_ms >= expires_at_ms`) and pre-issued (`now_ms < issued_at_ms`) fail closed.
    // SAFETY: valid C strings.
    let expired_res = take_json(unsafe {
        epsilon_mobile_verify_approval(c_dec.as_ptr(), c_pub.as_ptr(), 160_000)
    });
    assert_eq!(expired_res["ok"], false);
    let pre_res = take_json(unsafe {
        epsilon_mobile_verify_approval(c_dec.as_ptr(), c_pub.as_ptr(), 99_999)
    });
    assert_eq!(pre_res["ok"], false);

    // Wrong expected owner public key fails closed.
    let c_wrong_pub = cstr(&"11".repeat(32));
    // SAFETY: valid C strings.
    let wrong_pub_res = take_json(unsafe {
        epsilon_mobile_verify_approval(c_dec.as_ptr(), c_wrong_pub.as_ptr(), 120_000)
    });
    assert_eq!(wrong_pub_res["ok"], false);

    // Reject invalid signing inputs fail-closed (empty IDs, reversed expiry, >TTL, oversized reason).
    let bad_reqs = [
        json!({
            "approval_id": "",
            "dispatch_id": "d1",
            "payload_sha256_hex": payload_sha,
            "target_peer_id": target_peer,
            "decision": "deny",
            "issued_at_ms": 1000,
            "expires_at_ms": 2000
        }),
        json!({
            "approval_id": "a1",
            "dispatch_id": "d1",
            "payload_sha256_hex": "NOT_HEX",
            "target_peer_id": target_peer,
            "decision": "deny",
            "issued_at_ms": 1000,
            "expires_at_ms": 2000
        }),
        json!({
            "approval_id": "a1",
            "dispatch_id": "d1",
            "payload_sha256_hex": payload_sha,
            "target_peer_id": target_peer,
            "decision": "deny",
            "issued_at_ms": 2000,
            "expires_at_ms": 2000
        }),
        json!({
            "approval_id": "a1",
            "dispatch_id": "d1",
            "payload_sha256_hex": payload_sha,
            "target_peer_id": target_peer,
            "decision": "deny",
            "issued_at_ms": 1000,
            "expires_at_ms": 1000 + MAX_MOBILE_APPROVAL_TTL_MS + 1
        }),
        json!({
            "approval_id": "a1",
            "dispatch_id": "d1",
            "payload_sha256_hex": payload_sha,
            "target_peer_id": target_peer,
            "decision": "deny",
            "reason": "x".repeat(1025),
            "issued_at_ms": 1000,
            "expires_at_ms": 5000
        }),
    ];
    for bad in bad_reqs {
        let c_bad = cstr(&bad.to_string());
        // SAFETY: `handle` is live.
        let r = take_json(unsafe { epsilon_mobile_client_sign_approval(handle, c_bad.as_ptr()) });
        assert_eq!(
            r["ok"], false,
            "expected invalid sign request to fail closed"
        );
    }

    // SAFETY: `handle` freed once.
    unsafe { epsilon_mobile_handle_free(handle) };
}

#[test]
fn client_handle_is_thread_safe_under_concurrent_ffi_calls() {
    let mut handle: *mut EpsilonMobileClient = ptr::null_mut();
    // SAFETY: writable stack pointer.
    let _ = take_json(unsafe { epsilon_mobile_client_create_generated(&mut handle) });
    let key = "0123456789abcdef".repeat(4);
    let uri = sample_pairing_uri(
        "https://rendezvous.example.invalid",
        "sw-mt",
        &"a".repeat(64),
        &key,
    );
    let c_uri = cstr(&uri);
    // SAFETY: `handle` is live.
    let _ = take_json(unsafe { epsilon_mobile_client_configure_pairing(handle, c_uri.as_ptr()) });

    // Wrap raw address in usize solely to send across scoped test threads while `handle` stays live.
    let handle_addr = Arc::new(handle as usize);
    let mut threads = Vec::new();
    for i in 0..8usize {
        let addr = Arc::clone(&handle_addr);
        threads.push(thread::spawn(move || {
            let ptr = (*addr) as *const EpsilonMobileClient;
            for j in 0..10u64 {
                let msg = MobileRendezvousMessage::RpcRequest(RpcRequest::new(
                    j + (i as u64) * 100,
                    "status",
                    json!({}),
                ));
                let c_msg = cstr(&serde_json::to_string(&msg).expect("json"));
                // SAFETY: `ptr` remains live until all threads are joined below.
                let sealed = take_json(unsafe {
                    epsilon_mobile_client_seal_envelope(ptr, c_msg.as_ptr(), 1000 + j)
                });
                assert_eq!(sealed["ok"], true);
                let c_env = cstr(&sealed["data"].to_string());
                // SAFETY: `ptr` remains live until all threads are joined below.
                let opened =
                    take_json(unsafe { epsilon_mobile_client_open_envelope(ptr, c_env.as_ptr()) });
                assert_eq!(opened["ok"], true);
            }
        }));
    }
    for t in threads {
        t.join().expect("worker thread succeeded");
    }

    // SAFETY: All threads have joined; free `handle` once.
    unsafe { epsilon_mobile_handle_free(handle) };
}

#[test]
fn inbox_snapshot_sorts_by_urgency_projects_expiry_and_hides_raw_hex_titles() {
    let hex_peer = "a1b2c3d4".repeat(8);
    let hex_digest = "f0e1d2c3".repeat(8);

    let open_approval = sample_approval_record(
        "appr-open",
        "disp-1",
        &hex_digest,
        &hex_peer,
        ApprovalStatus::Pending,
        1_000,
        50_000,
    );
    let expired_approval = sample_approval_record(
        "appr-expired",
        "disp-2",
        &hex_digest,
        &hex_peer,
        ApprovalStatus::Pending,
        900,
        5_000,
    );

    let open_question = Card {
        card_id: "card-q1".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 1,
        from: hex_peer.clone(),
        delegated_by: None,
        to: vec!["owner".to_owned()],
        parent_card_id: None,
        thread_id: None,
        title: Some(hex_peer.clone()), // Raw 64-hex title MUST NOT be surfaced raw!
        kind: CardKind::Question {
            prompt: "Choose rollout strategy".to_owned(),
            choices: vec![CardChoice {
                id: "canary".to_owned(),
                label: "Canary".to_owned(),
                description: None,
            }],
            multi_select: false,
            allow_freeform: true,
        },
        state: CardLifecycleState::Open,
        created_at_ms: 2_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };

    let resolved_card = Card {
        card_id: "card-done".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 2,
        from: "coordinator".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: Some("Completed Handoff".to_owned()),
        kind: CardKind::Handoff {
            branch: Some("epsilon/mobile-rust-ffi".to_owned()),
            commit: None,
            tree: None,
            checks: vec!["nextest".to_owned()],
            summary: "All tests green".to_owned(),
        },
        state: CardLifecycleState::Resolved,
        created_at_ms: 3_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };

    // Duplicate approval card with same approval_id as `open_approval` should be deduplicated.
    let dup_approval_card = Card {
        card_id: "card-appr-dup".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 3,
        from: "coordinator".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: None,
        kind: CardKind::Approval {
            approval_id: "appr-open".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            payload_sha256: hex_digest.clone(),
            target_peer_id: Some(PeerId::from(hex_peer.clone())),
            expires_at_ms: 50_000,
            summary: "spawn worker".to_owned(),
        },
        state: CardLifecycleState::Open,
        created_at_ms: 1_000,
        expires_at_ms: Some(50_000),
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };

    let snapshot = json!({
        "cards": [resolved_card, open_question, dup_approval_card],
        "approvals": [expired_approval, open_approval]
    });
    let c_snap = cstr(&snapshot.to_string());
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(c_snap.as_ptr(), 10_000) });
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["open_count"], 2);
    assert_eq!(res["data"]["approval_count"], 1);
    assert_eq!(res["data"]["question_count"], 1);

    assert_eq!(res["data"]["tier_counts"]["needs_approval"], 1);
    assert_eq!(res["data"]["tier_counts"]["questions"], 1);
    assert_eq!(res["data"]["tier_counts"]["alerts_and_updates"], 0);
    assert_eq!(res["data"]["tier_counts"]["snoozed"], 0);
    assert_eq!(res["data"]["tier_counts"]["resolved"], 2);

    let items = res["data"]["items"].as_array().expect("items array");
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["id"], "appr-open");
    assert_eq!(items[0]["tier"], 0);
    assert_eq!(items[0]["tier_name"], "needs_approval");
    assert_eq!(items[0]["approval"]["short_target_fingerprint"], "a1b2c3d4");
    assert_eq!(items[0]["approval"]["short_digest_fingerprint"], "f0e1d2c3");
    assert_eq!(items[0]["approval"]["payload_sha256_hex"], hex_digest);

    assert_eq!(items[1]["id"], "card-q1");
    assert_eq!(items[1]["tier"], 1);
    assert_eq!(items[1]["tier_name"], "questions");
    // Display title must NOT be the raw 64-char hex PeerId!
    let q_title = items[1]["title"].as_str().expect("title");
    assert!(!q_title.contains(&hex_peer));
    assert!(q_title.contains("Peer a1b2c3d4"));

    // Both `card-done` (resolved, updated 3_000) and `appr-expired` (expired, updated 1_000)
    // land in Tier 4 (`resolved`) sorted newest `updated_at_ms` DESC.
    assert_eq!(items[2]["id"], "card-done");
    assert_eq!(items[2]["tier"], 4);
    assert_eq!(items[2]["tier_name"], "resolved");
    assert_eq!(items[3]["id"], "appr-expired");
    assert_eq!(items[3]["tier"], 4);
    assert_eq!(items[3]["tier_name"], "resolved");
    assert_eq!(items[3]["state"], "expired");
    assert_eq!(items[3]["is_expired"], true);

    // Bounded pruning past 256 cards: 300 cards (10 open + 5 snoozed + 285 resolved) NEVER freeze
    // or fail silently; instead the 44 oldest resolved cards are deterministically evicted while
    // every active open and snoozed item survives!
    let mut mixed_cards: Vec<Card> = Vec::with_capacity(300);
    let mut triage_ops: Vec<CardTriageOp> = Vec::new();
    for i in 0..10u64 {
        mixed_cards.push(Card {
            card_id: format!("open-{i:02}"),
            swarm_id: SwarmId::from("sw-1"),
            scope_id: None,
            seq: i,
            from: "coord".to_owned(),
            delegated_by: None,
            to: vec![],
            parent_card_id: None,
            thread_id: None,
            title: Some(format!("Open {i}")),
            kind: CardKind::Question {
                prompt: "p".to_owned(),
                choices: vec![],
                multi_select: false,
                allow_freeform: true,
            },
            state: CardLifecycleState::Open,
            created_at_ms: 1_000 + i,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        });
    }
    for i in 0..5u64 {
        let cid = format!("snoozed-{i:02}");
        mixed_cards.push(Card {
            card_id: cid.clone(),
            swarm_id: SwarmId::from("sw-1"),
            scope_id: None,
            seq: 100 + i,
            from: "coord".to_owned(),
            delegated_by: None,
            to: vec![],
            parent_card_id: None,
            thread_id: None,
            title: Some(format!("Snoozed {i}")),
            kind: CardKind::Handoff {
                branch: None,
                commit: None,
                tree: None,
                checks: vec![],
                summary: "s".to_owned(),
            },
            state: CardLifecycleState::Open,
            created_at_ms: 2_000 + i,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        });
        triage_ops.push(CardTriageOp {
            card_id: cid,
            actor: "user".to_owned(),
            snoozed_until_ms: Some(90_000 + i * 1_000),
            wake_on_activity: true,
            updated_at_ms: 5_000,

            recommendation: None,
        });
    }
    for i in 0..285u64 {
        mixed_cards.push(Card {
            card_id: format!("resolved-{i:03}"),
            swarm_id: SwarmId::from("sw-1"),
            scope_id: None,
            seq: 200 + i,
            from: "coord".to_owned(),
            delegated_by: None,
            to: vec![],
            parent_card_id: None,
            thread_id: None,
            title: Some(format!("Resolved {i}")),
            kind: CardKind::Handoff {
                branch: None,
                commit: None,
                tree: None,
                checks: vec![],
                summary: "done".to_owned(),
            },
            state: CardLifecycleState::Resolved,
            created_at_ms: 100 + i,
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            responses: vec![],
        });
    }
    let c_many = cstr(&json!({"cards": mixed_cards, "triage_ops": triage_ops}).to_string());
    // SAFETY: valid C string.
    let pruned_res =
        take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(c_many.as_ptr(), 10_000) });
    assert_eq!(pruned_res["ok"], true);
    assert_eq!(pruned_res["data"]["pruned_count"], 44);
    assert_eq!(pruned_res["data"]["tier_counts"]["questions"], 10);
    assert_eq!(pruned_res["data"]["tier_counts"]["snoozed"], 5);
    assert_eq!(pruned_res["data"]["tier_counts"]["resolved"], 241);
    let pruned_items = pruned_res["data"]["items"].as_array().expect("items");
    assert_eq!(pruned_items.len(), MAX_INBOX_CARDS);
    // All 10 open items and all 5 snoozed items survive at the front.
    assert_eq!(pruned_items[0]["id"], "open-00");
    assert_eq!(pruned_items[9]["id"], "open-09");
    assert_eq!(pruned_items[10]["id"], "snoozed-00");
    assert_eq!(pruned_items[14]["id"], "snoozed-04");
    // Newest resolved card (`resolved-284`) is retained, oldest 44 (`resolved-000`..`resolved-043`) evicted.
    assert_eq!(pruned_items[15]["id"], "resolved-284");
    assert_eq!(pruned_items[255]["id"], "resolved-044");
    assert!(
        !pruned_items.iter().any(|it| it["id"] == "resolved-043"),
        "oldest resolved items must be evicted deterministically"
    );

    // Hard DoS cap > MAX_INBOX_RAW_INPUT_ITEMS still fails closed with `input_too_large`.
    let dos_ops: Vec<CardTriageOp> = (0..=MAX_INBOX_RAW_INPUT_ITEMS)
        .map(|i| CardTriageOp {
            card_id: format!("c-{i}"),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(99_000),
            wake_on_activity: true,
            updated_at_ms: 1,

            recommendation: None,
        })
        .collect();
    let c_dos = cstr(&json!({"triage_ops": dos_ops}).to_string());
    // SAFETY: valid C string.
    let cap_res = take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(c_dos.as_ptr(), 10_000) });
    assert_eq!(cap_res["ok"], false);
    assert_eq!(cap_res["error"]["code"], "input_too_large");
}

#[test]
fn card_response_builder_validates_and_emits_daemon_compatible_rpc() {
    let valid_req = json!({
        "request_id": "req-7",
        "swarm_id": "sw-1",
        "card_id": "card-q1",
        "actor": "owner",
        "choice_ids": ["canary"],
        "text": "Proceed with canary rollout",
        "approved": true,
        "next_state": "responded"
    });
    let c_req = cstr(&valid_req.to_string());
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_build_card_response_payload(c_req.as_ptr()) });
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["payload"]["card_id"], "card-q1");
    assert_eq!(
        res["data"]["payload"]["selected_choices"],
        json!(["canary"])
    );
    assert_eq!(res["data"]["payload"]["action"], "approve");
    assert_eq!(res["data"]["rpc_request"]["method"], "card.respond");
    assert_eq!(res["data"]["rpc_request"]["params"]["swarm_id"], "sw-1");
    assert_eq!(res["data"]["rpc_request"]["params"]["from"], "owner");
    assert_eq!(res["data"]["message"]["kind"], "rpc_request");

    // Reject empty response, invalid next_state (`open` / `expired`), and oversized text.
    for bad in [
        json!({"swarm_id": "sw-1", "card_id": "card-q1"}),
        json!({"swarm_id": "sw-1", "card_id": "card-q1", "text": "ok", "next_state": "open"}),
        json!({"swarm_id": "sw-1", "card_id": "card-q1", "text": "ok", "next_state": "expired"}),
        json!({"swarm_id": "sw-1", "card_id": "card-q1", "text": "x".repeat(MAX_CARD_BODY_BYTES + 1)}),
        json!({"swarm_id": "../escape", "card_id": "card-q1", "text": "ok"}),
    ] {
        let c_bad = cstr(&bad.to_string());
        // SAFETY: valid C string.
        let r = take_json(unsafe { epsilon_mobile_build_card_response_payload(c_bad.as_ptr()) });
        assert_eq!(
            r["ok"], false,
            "expected invalid card response to fail closed"
        );
    }
}

#[test]
fn swarm_pulse_strips_raw_hex_peer_ids_from_all_display_fields() {
    let raw_peer_a = "0123456789abcdef".repeat(4);
    let raw_peer_b = "fedcba9876543210".repeat(4);
    let snapshot = json!({
        "nodes": [
            {
                "peer_id": raw_peer_a,
                "label": raw_peer_a,
                "trust_tier": "dev_server",
                "online": true,
                "active_swarms": 2,
                "active_workers": 5
            },
            {
                "peer_id": raw_peer_b,
                "label": "Primary Workstation",
                "role": "owner_device",
                "status": "online",
                "active_swarms": 1,
                "active_workers": 1
            }
        ],
        "projects": [
            {"slug": "epsilon", "name": "Epsilon", "active_swarms": 2, "open_cards": 3, "spend_usd": 4.5}
        ],
        "swarms": [
            {"swarm_id": "sw-1", "project_slug": "epsilon", "status": "active", "member_count": 4, "active_workers": 3, "open_cards": 2, "stalled_count": 0}
        ],
        "board_highlights": [
            {
                "id": "b-1",
                "swarm_id": "sw-1",
                "from": raw_peer_a,
                "kind": "handoff",
                "summary": format!("Peer {raw_peer_b} finished checks"),
                "created_at_ms": 5000
            }
        ]
    });
    let c_snap = cstr(&snapshot.to_string());
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_snap.as_ptr()) });
    assert_eq!(res["ok"], true);

    // Every display field MUST remain completely free of raw 64-char hex PeerIds,
    // while machine-routing `nodes[*].peer_id` carries the full peer ID for target switching.
    let nodes = res["data"]["nodes"].as_array().expect("nodes array");
    for node in nodes {
        for field in [
            "label",
            "role",
            "status",
            "short_fingerprint",
            "transport_path",
        ] {
            let val = node[field].as_str().expect("string display field");
            assert!(
                !val.contains(&raw_peer_a) && !val.contains(&raw_peer_b),
                "raw 64-hex peer leaked into node display field '{field}': {val}"
            );
        }
    }
    let board_out = res["data"]["board_highlights"].to_string();
    assert!(!board_out.contains(&raw_peer_a) && !board_out.contains(&raw_peer_b));
    let projects_out = res["data"]["projects"].to_string();
    assert!(!projects_out.contains(&raw_peer_a) && !projects_out.contains(&raw_peer_b));

    assert_eq!(res["data"]["summary"]["total_nodes"], 2);
    assert_eq!(res["data"]["summary"]["online_nodes"], 2);
    assert_eq!(res["data"]["summary"]["open_cards"], 3);
    assert_eq!(res["data"]["nodes"][0]["label"], "Node 01234567");
    assert_eq!(res["data"]["nodes"][0]["short_fingerprint"], "01234567");
    assert_eq!(res["data"]["nodes"][0]["peer_id"], raw_peer_a);
    assert_eq!(res["data"]["nodes"][0]["transport_path"], "unknown");
    assert_eq!(res["data"]["nodes"][1]["label"], "Primary Workstation");
    assert_eq!(res["data"]["nodes"][1]["peer_id"], raw_peer_b);
    assert_eq!(res["data"]["board_highlights"][0]["from"], "Peer 01234567");
    assert!(
        res["data"]["board_highlights"][0]["summary"]
            .as_str()
            .expect("summary")
            .contains("fedcba98")
    );
}

#[test]
fn cos_card_handoff_builder_emits_bounded_user_agent_prompt_rpc() {
    let req = json!({
        "request_id": "handoff-1",
        "card_id": "card-42",
        "card_title": "Approve release deploy",
        "card_kind": "approval",
        "swarm_id": "sw-prod",
        "project_slug": "epsilon",
        "user_note": "Did all integration checks pass?"
    });
    let c_req = cstr(&req.to_string());
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_build_cos_card_handoff_request(c_req.as_ptr()) });
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["rpc_request"]["id"], "handoff-1");
    assert_eq!(res["data"]["rpc_request"]["method"], "user_agent.prompt");
    assert_eq!(res["data"]["rpc_request"]["params"]["wait"], false);
    assert_eq!(res["data"]["message"]["kind"], "rpc_request");
    let prompt = res["data"]["prompt"].as_str().expect("prompt");
    assert!(prompt.contains("Approve release deploy"));
    assert!(prompt.contains("card-42"));
    assert!(prompt.contains("sw-prod"));
    assert!(prompt.contains("Did all integration checks pass?"));

    // Reject empty card_id, empty title, or oversized user_note.
    for bad in [
        json!({"card_id": "", "card_title": "t", "card_kind": "question"}),
        json!({"card_id": "c1", "card_title": "  ", "card_kind": "question"}),
        json!({"card_id": "c1", "card_title": "t", "card_kind": "question", "user_note": "a".repeat(3000)}),
    ] {
        let c_bad = cstr(&bad.to_string());
        // SAFETY: valid C string.
        let r = take_json(unsafe { epsilon_mobile_build_cos_card_handoff_request(c_bad.as_ptr()) });
        assert_eq!(r["ok"], false);
    }
}

fn sample_approval_record(
    approval_id: &str,
    dispatch_id: &str,
    payload_sha256_hex: &str,
    target_peer: &str,
    status: ApprovalStatus,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> ApprovalRecord {
    let swarm_id = SwarmId::from("sw-1");
    let project = ProjectSlug::from("epsilon");
    let requester_peer = PeerId::from("d".repeat(64));
    let target = PeerId::from(target_peer.to_owned());
    let req = RemoteDispatchRequest {
        dispatch_id: dispatch_id.to_owned(),
        requester_peer: requester_peer.clone(),
        target_peer: target,
        swarm_id: swarm_id.clone(),
        project: project.clone(),
        op: RemoteDispatchOp::CancelTurn {
            swarm_id: swarm_id.clone(),
            member_name: "worker-1".to_owned(),
        },
        issued_at_ms: created_at_ms,
        expires_at_ms,
        payload_sha256_hex: payload_sha256_hex.to_owned(),
        signature_hex: "00".repeat(64),
    };
    ApprovalRecord {
        approval_id: approval_id.to_owned(),
        dispatch_id: dispatch_id.to_owned(),
        requester_peer,
        requester_label: "Dev Server".to_owned(),
        requester_tier: NodeTrustTier::DevServer,
        swarm_id,
        project,
        op_summary: "spawn_member worker-1".to_owned(),
        payload_sha256_hex: payload_sha256_hex.to_owned(),
        request: req,
        status,
        created_at_ms,
        expires_at_ms,
        decided_at_ms: None,
        decided_by: None,
    }
}

#[test]
fn swarm_pulse_enforces_strict_bounds() {
    // >256 Swarm Pulse nodes fails closed.
    let too_many_nodes: Vec<Value> = (0..257)
        .map(|i| json!({"peer_id": format!("{i:064x}"), "online": true}))
        .collect();
    let c_over_pulse = cstr(&json!({"nodes": too_many_nodes}).to_string());
    // SAFETY: valid C string.
    let over_pulse =
        take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_over_pulse.as_ptr()) });
    assert_eq!(over_pulse["ok"], false);
    assert_eq!(over_pulse["error"]["code"], "input_too_large");

    // >256 nested projects across MeshGatewaySnapshot nodes fails closed.
    let nested_projects_a: Vec<Value> = (0..130)
        .map(|i| json!({"slug": format!("proj-a-{i}"), "title": format!("Proj A {i}")}))
        .collect();
    let nested_projects_b: Vec<Value> = (0..127)
        .map(|i| json!({"slug": format!("proj-b-{i}"), "title": format!("Proj B {i}")}))
        .collect();
    let c_over_nested_proj = cstr(
        &json!({
            "nodes": [
                {"peer_id": "aa".repeat(32), "online": true, "projects": nested_projects_a},
                {"peer_id": "bb".repeat(32), "online": true, "projects": nested_projects_b}
            ]
        })
        .to_string(),
    );
    // SAFETY: valid C string.
    let over_nested_proj = take_json(unsafe {
        epsilon_mobile_parse_swarm_pulse_snapshot(c_over_nested_proj.as_ptr())
    });
    assert_eq!(over_nested_proj["ok"], false);
    assert_eq!(over_nested_proj["error"]["code"], "input_too_large");

    // >256 nested swarms across MeshGatewaySnapshot nodes fails closed.
    let nested_swarms_a: Vec<Value> = (0..130)
        .map(|i| json!({"swarm_id": format!("sw-a-{i}"), "title": format!("Swarm A {i}")}))
        .collect();
    let nested_swarms_b: Vec<Value> = (0..127)
        .map(|i| json!({"swarm_id": format!("sw-b-{i}"), "title": format!("Swarm B {i}")}))
        .collect();
    let c_over_nested_sw = cstr(
        &json!({
            "nodes": [
                {"peer_id": "aa".repeat(32), "online": true, "swarms": nested_swarms_a},
                {"peer_id": "bb".repeat(32), "online": true, "swarms": nested_swarms_b}
            ]
        })
        .to_string(),
    );
    // SAFETY: valid C string.
    let over_nested_sw =
        take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_over_nested_sw.as_ptr()) });
    assert_eq!(over_nested_sw["ok"], false);
    assert_eq!(over_nested_sw["error"]["code"], "input_too_large");
}

fn make_test_project(slug: &str, title: &str) -> ProjectRecord {
    ProjectRecord {
        slug: ProjectSlug::from(slug),
        title: title.to_owned(),
        repo_path: format!("/srv/repos/{slug}"),
        kind: epsilon_proto::ProjectKind::Repo,
        area_uuid: None,
        canonical_git_remote: None,
        default_model: None,
        token_budget: None,
        mcp_config_path: None,
        inherit_global_mcp: None,
        skills_paths: Vec::new(),
        reflection_policy: ReflectionPolicy::Off,
        direnv_mode: None,
        cos: None,
        created_at_ms: 1_000,
        updated_at_ms: 2_000,
    }
}

fn make_test_member(name: &str, state: MemberState) -> SwarmMember {
    SwarmMember {
        name: name.to_owned(),
        session_id: SessionId::from(format!("sess-{name}")),
        state,
        model: ModelConfig::new("gemini-2.5-pro"),
        workspace_mode: WorkspaceMode::Worktree,
        workspace_path: format!("/tmp/wt/{name}"),
        branch: Some(format!("epsilon/{name}")),
        spawned_by: None,
        parent: None,
        depth: 0,
        last_board_seq: 0,
        host_peer: None,
        ephemeral: false,
        dispatch_epoch: 0,
        fault_counters: Default::default(),
        disposition: None,
    }
}

#[test]
fn swarm_pulse_roundtrips_real_mesh_gateway_snapshot_with_nested_projects_and_swarms() {
    let dev_peer = "11223344".repeat(8);
    let laptop_peer = "aabbccdd".repeat(8);
    let vm_peer = "99887766".repeat(8);

    let mut self_host_members = BTreeMap::new();
    self_host_members.insert(
        "coordinator".to_owned(),
        make_test_member("coordinator", MemberState::Working),
    );
    self_host_members.insert(
        "worker-1".to_owned(),
        make_test_member("worker-1", MemberState::Waiting),
    );
    self_host_members.insert(
        "worker-done".to_owned(),
        make_test_member("worker-done", MemberState::Stopped),
    );

    let mut archived_members = BTreeMap::new();
    archived_members.insert(
        "coordinator".to_owned(),
        make_test_member("coordinator", MemberState::Stopped),
    );

    let mut ios_members = BTreeMap::new();
    ios_members.insert(
        "coordinator".to_owned(),
        make_test_member("coordinator", MemberState::Working),
    );

    let snapshot = MeshGatewaySnapshot {
        local_peer_id: PeerId::from(dev_peer.as_str()),
        nodes: vec![
            GatewayNodeSnapshot {
                peer_id: PeerId::from(dev_peer.as_str()),
                label: "dev-server".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                is_local: true,
                online: true,
                capabilities: NodeCapabilities::default(),
                projects: vec![
                    make_test_project("epsilon", "Epsilon Harness"),
                    make_test_project("sim-bench", "Sim Bench"),
                ],
                swarms: vec![
                    SwarmRoster {
                        swarm_id: SwarmId::from("self-host"),
                        title: "Self-Host Swarm".to_owned(),
                        base_repo_path: "/srv/repos/epsilon".to_owned(),
                        project: Some(ProjectSlug::from("epsilon")),
                        members: self_host_members,
                        stall_timeout_ms: Some(60_000),
                        created_at_ms: 1_000,
                        archived: false,
                        archived_at_ms: None,
                    },
                    SwarmRoster {
                        swarm_id: SwarmId::from("archived-audit"),
                        title: "Archived Audit".to_owned(),
                        base_repo_path: "/srv/repos/sim-bench".to_owned(),
                        project: Some(ProjectSlug::from("sim-bench")),
                        members: archived_members,
                        stall_timeout_ms: None,
                        created_at_ms: 1_500,
                        archived: false,
                        archived_at_ms: None,
                    },
                ],
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(5_000),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: PeerId::from(laptop_peer.as_str()),
                label: "laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                is_local: false,
                online: true,
                capabilities: NodeCapabilities::default(),
                // Duplicate `epsilon` slug across nodes must deduplicate cleanly.
                projects: vec![make_test_project("epsilon", "Epsilon Harness")],
                swarms: vec![SwarmRoster {
                    swarm_id: SwarmId::from("ios-hotfix"),
                    title: "iOS Hotfix".to_owned(),
                    base_repo_path: "/Users/owner/epsilon".to_owned(),
                    project: Some(ProjectSlug::from("epsilon")),
                    members: ios_members,
                    stall_timeout_ms: None,
                    created_at_ms: 2_000,
                    archived: false,
                    archived_at_ms: None,
                }],
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: Some(5_100),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
            GatewayNodeSnapshot {
                peer_id: PeerId::from(vm_peer.as_str()),
                label: "ephemeral-vm".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                is_local: false,
                online: false,
                capabilities: NodeCapabilities::default(),
                projects: Vec::new(),
                swarms: Vec::new(),
                sessions: Vec::new(),
                cos_agents: Vec::new(),
                last_refreshed_ms: None,
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            },
        ],
        budgets: vec![CrossNodeBudgetSummary {
            project: ProjectSlug::from("epsilon"),
            local_spent_total: 12_000,
            local_cap_total: Some(100_000),
            aggregate_spent_total: 18_000,
            per_node: Vec::new(),
        }],
        pending_approvals_count: 2,
        relay: None,
    };

    let wire_json = serde_json::to_string(&snapshot).expect("serialize MeshGatewaySnapshot");
    let c_wire = cstr(&wire_json);
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_wire.as_ptr()) });
    assert_eq!(
        res["ok"], true,
        "MeshGatewaySnapshot must parse cleanly: {res}"
    );

    let data = &res["data"];
    for node in data["nodes"].as_array().expect("nodes") {
        for field in [
            "label",
            "role",
            "status",
            "short_fingerprint",
            "transport_path",
        ] {
            let val = node[field].as_str().expect("string display field");
            assert!(
                !val.contains(&dev_peer) && !val.contains(&laptop_peer) && !val.contains(&vm_peer),
                "raw 64-hex peer leaked into display field '{field}': {val}"
            );
        }
    }
    let projects_str = data["projects"].to_string();
    assert!(
        !projects_str.contains(&dev_peer)
            && !projects_str.contains(&laptop_peer)
            && !projects_str.contains(&vm_peer)
    );
    assert_eq!(data["summary"]["total_nodes"], 3);
    assert_eq!(data["summary"]["online_nodes"], 2);
    assert_eq!(data["summary"]["total_projects"], 2);
    assert_eq!(data["summary"]["active_swarms"], 2);
    assert_eq!(data["summary"]["stalled_swarms"], 0);

    let nodes = data["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0]["label"], "dev-server");
    assert_eq!(nodes[0]["role"], "dev_server");
    assert_eq!(nodes[0]["status"], "online");
    assert_eq!(nodes[0]["active_swarms"], 1);
    assert_eq!(nodes[0]["active_workers"], 2);
    assert_eq!(nodes[1]["label"], "laptop");
    assert_eq!(nodes[1]["role"], "owner_device");
    assert_eq!(nodes[1]["status"], "online");
    assert_eq!(nodes[1]["active_swarms"], 1);
    assert_eq!(nodes[1]["active_workers"], 1);
    assert_eq!(nodes[2]["label"], "ephemeral-vm");
    assert_eq!(nodes[2]["status"], "offline");
    assert_eq!(nodes[2]["active_swarms"], 0);
    assert_eq!(nodes[2]["active_workers"], 0);

    let projects = data["projects"].as_array().expect("projects array");
    assert_eq!(projects.len(), 2);
    assert_eq!(projects[0]["slug"], "epsilon");
    assert_eq!(projects[0]["label"], "Epsilon Harness");
    assert_eq!(projects[0]["status"], "active");
    assert_eq!(projects[0]["active_swarms"], 2);
    assert_eq!(projects[1]["slug"], "sim-bench");
    assert_eq!(projects[1]["label"], "Sim Bench");
    assert_eq!(projects[1]["status"], "idle");
    assert_eq!(projects[1]["active_swarms"], 0);

    let swarms = data["swarms"].as_array().expect("swarms array");
    assert_eq!(swarms.len(), 3);
    // Active swarms sorted by swarm_id before idle swarms.
    assert_eq!(swarms[0]["swarm_id"], "ios-hotfix");
    assert_eq!(swarms[0]["label"], "iOS Hotfix");
    assert_eq!(swarms[0]["project_slug"], "epsilon");
    assert_eq!(swarms[0]["status"], "active");
    assert_eq!(swarms[0]["member_count"], 1);
    assert_eq!(swarms[0]["active_workers"], 1);
    assert_eq!(swarms[1]["swarm_id"], "self-host");
    assert_eq!(swarms[1]["label"], "Self-Host Swarm");
    assert_eq!(swarms[1]["project_slug"], "epsilon");
    assert_eq!(swarms[1]["status"], "active");
    assert_eq!(swarms[1]["member_count"], 3);
    assert_eq!(swarms[1]["active_workers"], 2);
    assert_eq!(swarms[2]["swarm_id"], "archived-audit");
    assert_eq!(swarms[2]["label"], "Archived Audit");
    assert_eq!(swarms[2]["project_slug"], "sim-bench");
    assert_eq!(swarms[2]["status"], "idle");
    assert_eq!(swarms[2]["member_count"], 1);
    assert_eq!(swarms[2]["active_workers"], 0);

    // Backwards-compatible flat top-level payload still parses cleanly.
    let flat_json = json!({
        "nodes": [{"peer_id": "22".repeat(32), "label": "flat-node", "online": true, "active_swarms": 1, "active_workers": 2}],
        "projects": [{"slug": "flat-proj", "name": "Flat Project", "active_swarms": 1, "open_cards": 4}],
        "swarms": [{"swarm_id": "flat-sw", "project_slug": "flat-proj", "status": "active", "member_count": 2, "active_workers": 2, "open_cards": 4}]
    })
    .to_string();
    let c_flat = cstr(&flat_json);
    // SAFETY: valid C string.
    let flat_res = take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_flat.as_ptr()) });
    assert_eq!(flat_res["ok"], true);
    assert_eq!(flat_res["data"]["summary"]["total_projects"], 1);
    assert_eq!(flat_res["data"]["summary"]["active_swarms"], 1);
    assert_eq!(flat_res["data"]["summary"]["open_cards"], 4);
    assert_eq!(flat_res["data"]["projects"][0]["label"], "Flat Project");
    assert_eq!(flat_res["data"]["swarms"][0]["swarm_id"], "flat-sw");
}

#[test]
fn canonical_inbox_projection_passthrough_and_fallback_parity_5_tiers() {
    let hex_peer = "ab".repeat(32);
    let hex_digest = "cd".repeat(32);
    let now_ms = 50_000u64;

    // 1. PR-02 fallback input exercising ALL 5 canonical tiers, unblock-oldest-first ordering,
    //    `delegated_by` provenance, `node_label` / `peer_id`, durable `CardTriageOp` snooze,
    //    automatic wake-on-activity, `ApprovalRecord` vs `CardKind::Approval` dedup, and legacy
    //    `DecisionRequest` / `SystemAlert` entries!
    let appr_later_expiry = sample_approval_record(
        "appr-later-exp",
        "disp-later",
        &hex_digest,
        &hex_peer,
        ApprovalStatus::Pending,
        1_000,
        90_000,
    );
    let appr_earlier_expiry = sample_approval_record(
        "appr-earlier-exp",
        "disp-earlier",
        &hex_digest,
        &hex_peer,
        ApprovalStatus::Pending,
        2_000,
        60_000,
    );
    let dup_approval_card = Card {
        card_id: "card-appr-dup".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 1,
        from: "chief-of-staff".to_owned(),
        delegated_by: Some("user".to_owned()),
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: None,
        kind: CardKind::Approval {
            approval_id: "appr-earlier-exp".to_owned(),
            dispatch_id: "disp-earlier".to_owned(),
            payload_sha256: hex_digest.clone(),
            target_peer_id: Some(PeerId::from(hex_peer.clone())),
            expires_at_ms: 60_000,
            summary: "duplicate".to_owned(),
        },
        state: CardLifecycleState::Open,
        created_at_ms: 2_000,
        expires_at_ms: Some(60_000),
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };

    let q_older = Card {
        card_id: "card-q-older".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 2,
        from: "chief-of-staff".to_owned(),
        delegated_by: Some("user".to_owned()),
        to: vec!["user".to_owned()],
        parent_card_id: None,
        thread_id: None,
        title: Some("Older Question".to_owned()),
        kind: CardKind::Question {
            prompt: "Unblock me first".to_owned(),
            choices: vec![CardChoice {
                id: "opt-a".to_owned(),
                label: "Option A".to_owned(),
                description: None,
            }],
            multi_select: false,
            allow_freeform: true,
        },
        state: CardLifecycleState::Open,
        created_at_ms: 1_500,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let q_newer_woken = Card {
        card_id: "card-q-woken".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 3,
        from: "director".to_owned(),
        delegated_by: None,
        to: vec!["user".to_owned()],
        parent_card_id: None,
        thread_id: None,
        title: Some("Woken Question".to_owned()),
        kind: CardKind::Question {
            prompt: "Snoozed at 10k, new response at 12k wakes me!".to_owned(),
            choices: vec![],
            multi_select: false,
            allow_freeform: true,
        },
        state: CardLifecycleState::Open,
        created_at_ms: 2_500,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![CardResponse {
            response_id: "resp-wake".to_owned(),
            card_id: "card-q-woken".to_owned(),
            from: "worker-1".to_owned(),
            delegated_by: None,
            selected_choices: vec![],
            action: None,
            text: Some("Added new diagnostic evidence".to_owned()),
            data_json: None,
            next_state: None,
            delivery_status: None,
            resumed_targets: Vec::new(),
            created_at_ms: 12_000, // > triage.updated_at_ms (10_000) -> WAKE ON ACTIVITY!
        }],
    };
    let alert_card = Card {
        card_id: "card-alert-1".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 4,
        from: "self-reflect".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: Some("Cache Pressure".to_owned()),
        kind: CardKind::Alert {
            severity: epsilon_proto::AlertSeverity::Warning,
            code: "cache-pressure".to_owned(),
            summary: "Target dir > 85%".to_owned(),
            details: BTreeMap::new(),
        },
        state: CardLifecycleState::Open,
        created_at_ms: 1_800,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let snoozed_soon = Card {
        card_id: "card-snooze-soon".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 5,
        from: "director".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: Some("Snoozed Soon".to_owned()),
        kind: CardKind::Question {
            prompt: "Later".to_owned(),
            choices: vec![],
            multi_select: false,
            allow_freeform: true,
        },
        state: CardLifecycleState::Open,
        created_at_ms: 3_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let snoozed_later = Card {
        card_id: "card-snooze-later".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 6,
        from: "director".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: Some("Snoozed Later".to_owned()),
        kind: CardKind::Handoff {
            branch: None,
            commit: None,
            tree: None,
            checks: vec![],
            summary: "Later".to_owned(),
        },
        state: CardLifecycleState::Open,
        created_at_ms: 1_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let resolved_older = Card {
        card_id: "card-res-older".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 7,
        from: "coord".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: Some("Resolved Older".to_owned()),
        kind: CardKind::Handoff {
            branch: None,
            commit: None,
            tree: None,
            checks: vec![],
            summary: "old".to_owned(),
        },
        state: CardLifecycleState::Resolved,
        created_at_ms: 1_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };
    let resolved_newer = Card {
        card_id: "card-res-newer".to_owned(),
        swarm_id: SwarmId::from("sw-1"),
        scope_id: None,
        seq: 8,
        from: "coord".to_owned(),
        delegated_by: None,
        to: vec![],
        parent_card_id: None,
        thread_id: None,
        title: Some("Resolved Newer".to_owned()),
        kind: CardKind::Handoff {
            branch: None,
            commit: None,
            tree: None,
            checks: vec![],
            summary: "new".to_owned(),
        },
        state: CardLifecycleState::Responded,
        created_at_ms: 4_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: vec![],
    };

    let legacy_decision = InboxItem {
        item_id: "dec-legacy-1".to_owned(),
        kind: InboxItemKind::DecisionRequest,
        title: "Legacy Decision".to_owned(),
        summary: "Pick rollout window".to_owned(),
        swarm_id: Some(SwarmId::from("sw-1")),
        project: Some(ProjectSlug::from("epsilon")),
        from: Some("coordinator".to_owned()),
        source_peer: Some(PeerId::from(hex_peer.clone())),
        thread_id: None,
        target_op_id: None,
        approval_id: None,
        status: "open".to_owned(),
        created_at_ms: 2_200,
        expires_at_ms: None,
        metadata: BTreeMap::from([
            ("node_label".to_owned(), "dev-server".to_owned()),
            ("delegated_by".to_owned(), "user".to_owned()),
        ]),
    };

    let triage_ops = vec![
        CardTriageOp {
            card_id: "card-q-woken".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(90_000),
            wake_on_activity: true,
            updated_at_ms: 10_000, // card has response at 12_000 -> wakes!,
            recommendation: None,
        },
        CardTriageOp {
            card_id: "card-snooze-soon".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(70_000),
            wake_on_activity: true,
            updated_at_ms: 10_000,

            recommendation: None,
        },
        CardTriageOp {
            card_id: "card-snooze-later".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(95_000),
            wake_on_activity: false,
            updated_at_ms: 10_000,

            recommendation: None,
        },
    ];

    let fallback_payload = json!({
        "node_label": "laptop",
        "peer_id": hex_peer,
        "approvals": [appr_later_expiry, appr_earlier_expiry],
        "cards": [
            dup_approval_card,
            q_newer_woken,
            q_older,
            alert_card,
            snoozed_later,
            snoozed_soon,
            resolved_older,
            resolved_newer
        ],
        "triage_ops": triage_ops,
        "items": [legacy_decision]
    });
    let c_fb = cstr(&fallback_payload.to_string());
    // SAFETY: valid C string.
    let fb_res = take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(c_fb.as_ptr(), now_ms) });
    assert_eq!(fb_res["ok"], true);
    let fb_data = &fb_res["data"];
    assert_eq!(fb_data["open_count"], 6);
    assert_eq!(fb_data["approval_count"], 2);
    assert_eq!(fb_data["question_count"], 2);
    assert_eq!(fb_data["tier_counts"]["needs_approval"], 2);
    assert_eq!(fb_data["tier_counts"]["questions"], 2);
    assert_eq!(fb_data["tier_counts"]["alerts_and_updates"], 2);
    assert_eq!(fb_data["tier_counts"]["snoozed"], 2);
    assert_eq!(fb_data["tier_counts"]["resolved"], 2);

    let fb_ids: Vec<&str> = fb_data["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|it| it["id"].as_str().expect("id"))
        .collect();
    // Strict 5-tier unblock-oldest-first order!
    assert_eq!(
        fb_ids,
        vec![
            "appr-earlier-exp",  // Tier 0: expires 60k < 90k
            "appr-later-exp",    // Tier 0: expires 90k
            "card-q-older",      // Tier 1: created 1.5k < 2.5k
            "card-q-woken", // Tier 1: woke automatically from snooze due to response at 12k > 10k!
            "card-alert-1", // Tier 2: created 1.8k < 2.2k
            "dec-legacy-1", // Tier 2: legacy DecisionRequest, created 2.2k
            "card-snooze-soon", // Tier 3: snoozed_until 70k < 95k
            "card-snooze-later", // Tier 3: snoozed_until 95k
            "card-res-newer", // Tier 4: newest updated_at_ms DESC (4k > 1k)
            "card-res-older", // Tier 4: older resolved
        ]
    );
    // Verify provenance & node_label surfaced cleanly.
    let q_older_item = &fb_data["items"][2];
    assert_eq!(q_older_item["from"], "chief-of-staff");
    assert_eq!(q_older_item["delegated_by"], "user");
    assert_eq!(q_older_item["node_label"], "laptop");
    assert_eq!(q_older_item["peer_id"], hex_peer);
    let legacy_dec_item = &fb_data["items"][5];
    assert_eq!(legacy_dec_item["node_label"], "dev-server");
    assert_eq!(legacy_dec_item["delegated_by"], "user");
    let snoozed_soon_item = &fb_data["items"][6];
    assert_eq!(snoozed_soon_item["tier"], 3);
    assert_eq!(snoozed_soon_item["is_snoozed"], true);
    assert_eq!(snoozed_soon_item["is_open"], false);
    assert_eq!(snoozed_soon_item["snoozed_until_ms"], 70_000);
    assert_eq!(snoozed_soon_item["wake_on_activity"], true);

    // 2. Direct canonical `InboxProjectionSnapshot` pass-through (daemon `inbox.list` `"projection"`
    //    field + optional enrichment) produces exact 5-tier parity!
    let canonical_snap = InboxProjectionSnapshot::from_items(
        vec![
            InboxProjectionItem {
                id: "card-res-older".to_owned(),
                card_id: Some("card-res-older".to_owned()),
                tier: InboxTier::Resolved,
                item_kind: Some(InboxItemKind::Card),
                card_kind: Some("handoff".to_owned()),
                swarm_id: Some(SwarmId::from("sw-1")),
                node_label: Some("laptop".to_owned()),
                title: "Resolved Older".to_owned(),
                summary: "old".to_owned(),
                status: "resolved".to_owned(),
                created_at_ms: 1_000,
                updated_at_ms: 1_000,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "card-q-older".to_owned(),
                card_id: Some("card-q-older".to_owned()),
                tier: InboxTier::Questions,
                item_kind: Some(InboxItemKind::Card),
                card_kind: Some("question".to_owned()),
                swarm_id: Some(SwarmId::from("sw-1")),
                project_slug: Some(ProjectSlug::from("epsilon")),
                peer_id: Some(PeerId::from(hex_peer.clone())),
                node_label: Some("dev-server".to_owned()),
                title: "Older Question".to_owned(),
                summary: "Unblock me first".to_owned(),
                from: Some("chief-of-staff".to_owned()),
                delegated_by: Some("user".to_owned()),
                status: "open".to_owned(),
                created_at_ms: 1_500,
                updated_at_ms: 1_500,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "appr-earlier-exp".to_owned(),
                approval_id: Some("appr-earlier-exp".to_owned()),
                tier: InboxTier::NeedsApproval,
                item_kind: Some(InboxItemKind::Approval),
                card_kind: Some("approval".to_owned()),
                swarm_id: Some(SwarmId::from("sw-1")),
                project_slug: Some(ProjectSlug::from("epsilon")),
                peer_id: Some(PeerId::from(hex_peer.clone())),
                node_label: Some("Dev Server".to_owned()),
                title: "spawn_member worker-1".to_owned(),
                summary: "spawn_member worker-1".to_owned(),
                from: Some("Dev Server".to_owned()),
                delegated_by: Some("user".to_owned()),
                status: "pending".to_owned(),
                created_at_ms: 2_000,
                updated_at_ms: 2_000,
                expires_at_ms: Some(60_000),
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "card-snooze-soon".to_owned(),
                card_id: Some("card-snooze-soon".to_owned()),
                tier: InboxTier::Snoozed,
                item_kind: Some(InboxItemKind::Card),
                card_kind: Some("question".to_owned()),
                swarm_id: Some(SwarmId::from("sw-1")),
                node_label: Some("home-server".to_owned()),
                title: "Snoozed Soon".to_owned(),
                summary: "Later".to_owned(),
                status: "open".to_owned(),
                snoozed_until_ms: Some(70_000),
                wake_on_activity: true,
                created_at_ms: 3_000,
                updated_at_ms: 3_000,
                ..InboxProjectionItem::default()
            },
        ],
        now_ms,
        42,
        Some("cur-42".to_owned()),
    );

    let wrapped = json!({
        "projection": canonical_snap,
        "remote_nodes": [{"label": "dev-server", "online": true}],
        "cards": [q_older],
        "approvals": [appr_earlier_expiry]
    });
    let c_wrapped = cstr(&wrapped.to_string());
    // SAFETY: valid C string.
    let canon_res =
        take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(c_wrapped.as_ptr(), now_ms) });
    assert_eq!(canon_res["ok"], true);
    let cd = &canon_res["data"];
    assert_eq!(cd["revision"], 42);
    assert_eq!(cd["cursor"], "cur-42");
    assert_eq!(cd["tier_counts"]["needs_approval"], 1);
    assert_eq!(cd["tier_counts"]["questions"], 1);
    assert_eq!(cd["tier_counts"]["snoozed"], 1);
    assert_eq!(cd["tier_counts"]["resolved"], 1);
    let c_items = cd["items"].as_array().expect("items");
    assert_eq!(c_items[0]["id"], "appr-earlier-exp");
    assert_eq!(c_items[0]["tier"], 0);
    // Enriched approval signing metadata attached seamlessly!
    assert_eq!(c_items[0]["approval"]["dispatch_id"], "disp-earlier");
    assert_eq!(c_items[0]["approval"]["payload_sha256_hex"], hex_digest);
    assert_eq!(c_items[1]["id"], "card-q-older");
    assert_eq!(c_items[1]["tier"], 1);
    assert_eq!(c_items[1]["delegated_by"], "user");
    assert_eq!(c_items[1]["node_label"], "dev-server");
    // Enriched card choices attached seamlessly!
    assert_eq!(c_items[1]["card"]["choices"][0]["id"], "opt-a");
    assert_eq!(c_items[2]["id"], "card-snooze-soon");
    assert_eq!(c_items[2]["tier"], 3);
    assert_eq!(c_items[2]["is_snoozed"], true);
    assert_eq!(c_items[3]["id"], "card-res-older");
    assert_eq!(c_items[3]["tier"], 4);

    // 3. Bare top-level `InboxProjectionSnapshot` JSON also works directly, and snooze timer
    //    expiration (`now_ms >= 70_000`) automatically wakes `card-snooze-soon` into Tier 1!
    let c_bare = cstr(&serde_json::to_string(&canonical_snap).expect("json"));
    // SAFETY: valid C string.
    let woken_res =
        take_json(unsafe { epsilon_mobile_parse_inbox_snapshot(c_bare.as_ptr(), 75_000) });
    assert_eq!(woken_res["ok"], true);
    // At now_ms = 75_000: `appr-earlier-exp` expired (60k -> Tier 4), `card-snooze-soon` woke up (70k -> Tier 1)!
    assert_eq!(woken_res["data"]["tier_counts"]["needs_approval"], 0);
    assert_eq!(woken_res["data"]["tier_counts"]["questions"], 2);
    assert_eq!(woken_res["data"]["tier_counts"]["snoozed"], 0);
    assert_eq!(woken_res["data"]["tier_counts"]["resolved"], 2);
}

#[test]
fn inbox_triage_and_cross_node_respond_builders_validate_and_match_wire_contract() {
    let remote_peer = "3b1e".repeat(16);

    // Snooze request -> `inbox.triage` with wake_on_activity defaulting to true and actor to "user".
    let snooze_req = json!({
        "request_id": "triage-1",
        "card_id": "card-q-42",
        "snoozed_until_ms": 1_700_003_600_000u64,
        "peer_id": remote_peer,
        "updated_at_ms": 1_700_000_000_000u64
    });
    let c_snooze = cstr(&snooze_req.to_string());
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_build_inbox_triage_request(c_snooze.as_ptr()) });
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["op"]["card_id"], "card-q-42");
    assert_eq!(res["data"]["op"]["actor"], "user");
    assert_eq!(res["data"]["op"]["snoozed_until_ms"], 1_700_003_600_000u64);
    assert_eq!(res["data"]["op"]["wake_on_activity"], true);
    assert_eq!(res["data"]["rpc_request"]["method"], "inbox.triage");
    assert_eq!(res["data"]["rpc_request"]["params"]["card_id"], "card-q-42");
    assert_eq!(res["data"]["rpc_request"]["params"]["actor"], "user");
    assert_eq!(
        res["data"]["rpc_request"]["params"]["wake_on_activity"],
        true
    );
    assert_eq!(res["data"]["rpc_request"]["params"]["peer_id"], remote_peer);
    assert_eq!(res["data"]["message"]["kind"], "rpc_request");

    // Unsnooze request (`snoozed_until_ms: null`).
    let unsnooze_req = json!({
        "card_id": "card-q-42",
        "snoozed_until_ms": null,
        "wake_on_activity": true
    });
    let c_unsnooze = cstr(&unsnooze_req.to_string());
    // SAFETY: valid C string.
    let u_res =
        take_json(unsafe { epsilon_mobile_build_inbox_triage_request(c_unsnooze.as_ptr()) });
    assert_eq!(u_res["ok"], true);
    assert!(u_res["data"]["rpc_request"]["params"]["snoozed_until_ms"].is_null());
    assert!(u_res["data"]["op"].get("snoozed_until_ms").is_none());

    // Invalid triage inputs fail closed.
    for bad in [
        json!({"card_id": "", "snoozed_until_ms": 1000}),
        json!({"card_id": "card-1", "snoozed_until_ms": 0}),
        json!({"card_id": "card-1", "peer_id": "../bad"}),
        json!({"card_id": "card-1", "actor": "   "}),
    ] {
        let c_bad = cstr(&bad.to_string());
        // SAFETY: valid C string.
        let r = take_json(unsafe { epsilon_mobile_build_inbox_triage_request(c_bad.as_ptr()) });
        assert_eq!(r["ok"], false, "bad triage request must fail closed");
    }

    // Cross-node `inbox.respond` when `peer_id` is supplied preserves `delegated_by` and wire fields.
    let cross_node_resp = json!({
        "card_id": "card-remote-9",
        "swarm_id": "sw-remote",
        "peer_id": remote_peer,
        "actor": "chief-of-staff",
        "delegated_by": "user",
        "choice_ids": ["canary"],
        "text": "Proceed with canary"
    });
    let c_resp = cstr(&cross_node_resp.to_string());
    // SAFETY: valid C string.
    let r_resp = take_json(unsafe { epsilon_mobile_build_card_response_payload(c_resp.as_ptr()) });
    assert_eq!(r_resp["ok"], true);
    assert_eq!(r_resp["data"]["rpc_request"]["method"], "inbox.respond");
    assert_eq!(
        r_resp["data"]["rpc_request"]["params"]["peer_id"],
        remote_peer
    );
    assert_eq!(
        r_resp["data"]["rpc_request"]["params"]["selected_choice"],
        "canary"
    );
    assert_eq!(
        r_resp["data"]["rpc_request"]["params"]["answer"],
        "Proceed with canary"
    );
    assert_eq!(
        r_resp["data"]["rpc_request"]["params"]["from"],
        "chief-of-staff"
    );
    assert_eq!(
        r_resp["data"]["rpc_request"]["params"]["delegated_by"],
        "user"
    );
}

#[test]
fn swarm_pulse_handles_node_label_on_nested_mesh_gateway_snapshot() {
    let raw = json!({
        "local_peer_id": "11".repeat(32),
        "nodes": [{
            "peer_id": "22".repeat(32),
            "node_label": "gpu-box",
            "online": true,
            "projects": [{"slug": "epsilon", "title": "Epsilon"}],
            "swarms": [{"swarm_id": "sw-gpu", "project_slug": "epsilon", "status": "active", "active_workers": 2}]
        }]
    })
    .to_string();
    let c_raw = cstr(&raw);
    // SAFETY: valid C string.
    let res = take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_raw.as_ptr()) });
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["nodes"][0]["label"], "gpu-box");
    assert_eq!(res["data"]["summary"]["total_projects"], 1);
    assert_eq!(res["data"]["summary"]["active_swarms"], 1);
}

#[test]
fn c_abi_symbol_parity_and_ios_invariants_hold_mechanically() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let header = std::fs::read_to_string(manifest_dir.join("include/epsilon_mobile_ffi.h"))
        .expect("read C header");
    let lib_rs = std::fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("read lib.rs");
    let swift_ffi = std::fs::read_to_string(
        repo_root.join("mobile/ios/Sources/EpsilonCompanion/FFI/EpsilonFFI.swift"),
    )
    .expect("read EpsilonFFI.swift");

    let extract_symbols = |text: &str, filter_fn: &dyn Fn(&str) -> bool| -> BTreeSet<String> {
        let mut syms = BTreeSet::new();
        for line in text.lines() {
            if !filter_fn(line) {
                continue;
            }
            let mut rest = line;
            while let Some(idx) = rest.find("epsilon_mobile_") {
                let tail = &rest[idx..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(tail.len());
                syms.insert(tail[..end].to_owned());
                rest = &tail[end..];
            }
        }
        syms
    };

    let header_syms = extract_symbols(&header, &|line| {
        let t = line.trim_start();
        (t.starts_with("char *epsilon_mobile_")
            || t.starts_with("void epsilon_mobile_")
            || t.starts_with("int32_t epsilon_mobile_"))
            && t.contains('(')
    });
    let rust_syms = extract_symbols(&lib_rs, &|line| {
        line.contains("pub unsafe extern \"C\" fn epsilon_mobile_")
    });
    let swift_syms = extract_symbols(&swift_ffi, &|line| {
        let t = line.trim_start();
        !t.starts_with("//")
            && !t.starts_with("///")
            && t.contains("epsilon_mobile_")
            && t.contains('(')
    });

    assert_eq!(
        header_syms.len(),
        40,
        "expected 40 C-ABI epsilon_mobile_* symbols (20 legacy + 20 mesh) in header"
    );
    assert_eq!(
        header_syms, rust_syms,
        "C header and Rust lib.rs C-ABI symbols must have 100% parity"
    );

    // Mechanically verify 100% parity for the 9 `epsilon_ui_*` and 4 `epsilon_local_daemon_*` C-ABI symbols.
    let extract_prefixed =
        |text: &str, prefix: &str, filter_fn: &dyn Fn(&str) -> bool| -> BTreeSet<String> {
            let mut syms = BTreeSet::new();
            for line in text.lines() {
                if !filter_fn(line) {
                    continue;
                }
                let mut rest = line;
                while let Some(idx) = rest.find(prefix) {
                    let tail = &rest[idx..];
                    let end = tail
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(tail.len());
                    syms.insert(tail[..end].to_owned());
                    rest = &tail[end..];
                }
            }
            syms
        };

    let ui_model_rs =
        std::fs::read_to_string(repo_root.join("crates/epsilon-mobile-ffi/src/ui_model_ffi.rs"))
            .expect("read ui_model_ffi.rs");
    let ui_header_syms = extract_prefixed(&header, "epsilon_ui_", &|line| {
        let t = line.trim_start();
        (t.starts_with("EpsilonUiModel *epsilon_ui_")
            || t.starts_with("void epsilon_ui_")
            || t.starts_with("char *epsilon_ui_")
            || t.starts_with("EpsilonHotPatchSlice epsilon_ui_"))
            && t.contains('(')
    });
    let ui_rust_syms = extract_prefixed(&ui_model_rs, "epsilon_ui_", &|line| {
        line.contains("pub unsafe extern \"C\" fn epsilon_ui_")
    });
    assert_eq!(ui_header_syms.len(), 9, "expected 9 epsilon_ui_* symbols");
    assert_eq!(
        ui_header_syms, ui_rust_syms,
        "C header and ui_model_ffi.rs symbols must have 100% parity"
    );

    let local_daemon_rs = std::fs::read_to_string(
        repo_root.join("crates/epsilon-mobile-ffi/src/local_daemon_client.rs"),
    )
    .expect("read local_daemon_client.rs");
    let local_header_syms = extract_prefixed(&header, "epsilon_local_daemon_", &|line| {
        let t = line.trim_start();
        (t.starts_with("EpsilonLocalDaemonClient *epsilon_local_daemon_")
            || t.starts_with("void epsilon_local_daemon_")
            || t.starts_with("char *epsilon_local_daemon_")
            || t.starts_with("int32_t epsilon_local_daemon_"))
            && t.contains('(')
    });
    let local_rust_syms = extract_prefixed(&local_daemon_rs, "epsilon_local_daemon_", &|line| {
        line.contains("pub unsafe extern \"C\" fn epsilon_local_daemon_")
    });
    assert_eq!(
        local_header_syms.len(),
        4,
        "expected 4 epsilon_local_daemon_* symbols"
    );
    assert_eq!(
        local_header_syms, local_rust_syms,
        "C header and local_daemon_client.rs symbols must have 100% parity"
    );
    let legacy_header_syms: BTreeSet<String> = header_syms
        .iter()
        .filter(|s| !s.starts_with("epsilon_mobile_mesh_"))
        .cloned()
        .collect();
    assert_eq!(
        legacy_header_syms.len(),
        20,
        "all 20 active legacy C-ABI symbols must remain preserved"
    );
    assert!(
        !header_syms.contains("epsilon_mobile_parse_cos_messages"),
        "purged symbol epsilon_mobile_parse_cos_messages must not exist in C header"
    );
    assert!(
        !swift_syms.contains("epsilon_mobile_parse_cos_messages"),
        "purged symbol epsilon_mobile_parse_cos_messages must not exist in EpsilonFFI.swift"
    );
    assert!(
        swift_syms.is_subset(&header_syms),
        "every Swift EpsilonFFI.swift C-ABI symbol must exist in the C header"
    );
    assert!(
        legacy_header_syms.is_subset(&swift_syms),
        "all legacy C-ABI symbols must have 100% exact parity with Swift EpsilonFFI.swift; missing: {:?}",
        legacy_header_syms
            .difference(&swift_syms)
            .collect::<Vec<_>>()
    );
    assert!(
        swift_syms.contains("epsilon_mobile_mesh_attach_ui_model"),
        "EpsilonFFI.swift must bind epsilon_mobile_mesh_attach_ui_model"
    );

    let ui_bridge_swift = std::fs::read_to_string(
        repo_root.join("mobile/ios/Sources/EpsilonShared/FFI/UiModelFFIBridge.swift"),
    )
    .expect("read UiModelFFIBridge.swift");
    let ui_swift_syms = extract_prefixed(&ui_bridge_swift, "epsilon_ui_", &|line| {
        let t = line.trim_start();
        !t.starts_with("//") && t.contains('(')
    });
    assert_eq!(
        ui_header_syms, ui_swift_syms,
        "UiModelFFIBridge.swift must bind all 9 epsilon_ui_* C-ABI symbols"
    );

    let local_transport_swift = std::fs::read_to_string(
        repo_root.join("mobile/ios/Sources/EpsilonShared/Transport/RustLocalDaemonTransport.swift"),
    )
    .expect("read RustLocalDaemonTransport.swift");
    let local_swift_syms =
        extract_prefixed(&local_transport_swift, "epsilon_local_daemon_", &|line| {
            let t = line.trim_start();
            !t.starts_with("//") && t.contains('(')
        });
    assert_eq!(
        local_header_syms, local_swift_syms,
        "RustLocalDaemonTransport.swift must bind all 4 epsilon_local_daemon_* C-ABI symbols"
    );

    // Mechanically verify ZERO Swift urgencyRank/canonicalSort drift & ZERO native Swift crypto across mobile/ios/**.
    let mut stack = vec![
        repo_root.join("mobile/ios/Sources/EpsilonCompanion"),
        repo_root.join("mobile/ios/Sources/EpsilonShared"),
        repo_root.join("mobile/ios/Sources/EpsilonMac"),
    ];
    let mut checked_swift_files = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read iOS dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("swift") {
                checked_swift_files += 1;
                let content = std::fs::read_to_string(&path).expect("read swift file");
                assert!(
                    !content.contains("urgencyRank") && !content.contains("urgency_rank"),
                    "Swift file {} must NOT contain forked urgencyRank drift",
                    path.display()
                );
                assert!(
                    !content.contains("import CryptoKit")
                        && !content.contains("import CommonCrypto"),
                    "Swift file {} must NOT import native Swift crypto frameworks",
                    path.display()
                );
            }
        }
    }
    assert!(
        checked_swift_files >= 10,
        "expected to audit all iOS Swift source files"
    );

    // Mechanically verify that every instance method inside `final class EpsilonFFI` qualifies
    // calls to `private static` helpers with `Self.` (real Xcode 26.6 compile requirement).
    let ffi_class = swift_ffi
        .split("final class EpsilonFFI")
        .nth(1)
        .expect("final class EpsilonFFI block");
    let mut in_instance_method = false;
    for (idx, line) in ffi_class.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("static func ") || trimmed.starts_with("private static func ") {
            in_instance_method = false;
        } else if trimmed.starts_with("func ") {
            in_instance_method = true;
        }
        if in_instance_method {
            for helper in [
                "consumeJSON(",
                "consumeOptionalJSON(",
                "consumeSecretJSON(",
                "encodeJSONString(",
            ] {
                if let Some(pos) = trimmed.find(helper) {
                    let prefix = &trimmed[..pos];
                    assert!(
                        prefix.ends_with("Self."),
                        "EpsilonFFI.swift instance method line {} must prefix `{helper}` with `Self.` (got: `{trimmed}`)",
                        idx + 1
                    );
                }
            }
        }
    }

    // Mechanically verify iOS-on-Iroh `/epsilon/rpc/1` + thin `/v2` Rendezvous invariants:
    // - CompanionStore routes live `.daemonEvent` / `.offlineNotesDrained` via MeshConnectionManager + ChatThreadStore
    // - Zero retired `/v1/envelopes` live-RPC dead-drop polling remains
    // - KeychainStore v2 credentials use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
    // - EpsilonFFI guards `epsilon_mobile_mesh_handle_free` with `inFlightCount` and unwraps `EventEnvelope["event"]`
    // - Info.plist declares `NSLocalNetworkUsageDescription` for direct LAN QUIC dials
    let store_path =
        repo_root.join("mobile/ios/Sources/EpsilonCompanion/Store/CompanionStore.swift");
    let store_swift = std::fs::read_to_string(&store_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", store_path.display()));
    assert!(
        store_swift.contains("MeshConnectionManager"),
        "CompanionStore.swift must coordinate live iroh connections via MeshConnectionManager"
    );
    assert!(
        store_swift.contains("ChatThreadStore"),
        "CompanionStore.swift must isolate streaming threads via ChatThreadStore"
    );
    assert!(
        store_swift.contains("case .daemonEvent("),
        "CompanionStore.swift must handle live streamed .daemonEvent frames"
    );
    assert!(
        !store_swift.contains("/v1/envelopes"),
        "CompanionStore.swift must not contain retired /v1/envelopes dead-drop polling"
    );
    assert!(
        swift_ffi.contains("inFlightCount") && swift_ffi.contains("NSCondition"),
        "EpsilonFFI.swift must guard handle free against concurrent FFI calls via NSCondition/inFlightCount"
    );
    assert!(
        swift_ffi.contains("raw.objectValue?[\"event\"]?.objectValue"),
        "EpsilonFFI.swift must unwrap EventEnvelope[\"event\"] in DaemonEventPayload.decode"
    );
    let keychain_path =
        repo_root.join("mobile/ios/Sources/EpsilonCompanion/Security/KeychainStore.swift");
    let keychain_swift = std::fs::read_to_string(&keychain_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", keychain_path.display()));
    assert!(
        keychain_swift.contains("mesh_owner_credentials_v2")
            && keychain_swift.contains("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"),
        "KeychainStore.swift must persist mesh_owner_credentials_v2 with ThisDeviceOnly accessibility"
    );
    let rv_path =
        repo_root.join("mobile/ios/Sources/EpsilonCompanion/Network/RendezvousClient.swift");
    let rv_swift = std::fs::read_to_string(&rv_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", rv_path.display()));
    assert!(
        rv_swift.contains("5 * 60 * 1000") && !rv_swift.contains("URLSession"),
        "RendezvousClient.swift must enforce 300s approval TTL and retire URLSession dead-drop mailbox"
    );
    let plist_path = repo_root.join("mobile/ios/Resources/Info.plist");
    let plist_xml = std::fs::read_to_string(&plist_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", plist_path.display()));
    assert!(
        plist_xml.contains("NSLocalNetworkUsageDescription"),
        "Info.plist must declare NSLocalNetworkUsageDescription for direct LAN QUIC dials"
    );

    // ADR 0029 Wave 2: verify `eps_open_push_envelope` C11 header / Rust / Swift NSE parity
    // and strict `ownerSeedHex` vs App-Group `PushDecryptBundle` Keychain isolation.
    assert!(
        header.contains("char *eps_open_push_envelope("),
        "epsilon_mobile_ffi.h must declare eps_open_push_envelope"
    );
    assert!(
        lib_rs.contains("pub unsafe extern \"C\" fn eps_open_push_envelope("),
        "src/lib.rs must export eps_open_push_envelope"
    );
    let nse_path = repo_root
        .join("mobile/ios/Sources/EpsilonCompanion/Services/PushNotificationDecryptor.swift");
    let nse_swift = std::fs::read_to_string(&nse_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", nse_path.display()));
    assert!(
        nse_swift.contains("eps_open_push_envelope(")
            && nse_swift.contains("New Epsilon update")
            && nse_swift.contains("Private item requires attention"),
        "PushNotificationDecryptor.swift must bind eps_open_push_envelope with fail-closed fallback and SEC-11 guard"
    );
    assert!(
        keychain_swift.contains("push_decrypt_bundle_v1")
            && keychain_swift.contains("account == .pushDecryptBundle"),
        "KeychainStore.swift must scope kSecAttrAccessGroup strictly to pushDecryptBundle only"
    );
}

#[test]
fn eps_open_push_envelope_c_abi_decrypts_verifies_and_enforces_sec11_redaction() {
    use epsilon_crypto::Ed25519KeyPair;
    use epsilon_crypto::push::{
        PUSH_ALERT_VERSION, PushAlertAction, PushAlertKind, PushAlertPlaintextV1, SEALED_PUSH_BODY,
        SEALED_PUSH_TITLE, derive_mesh_push_secret, derive_push_aead_key, derive_push_collapse_tag,
        derive_push_topic_id, seal_push_alert_with_nonce, seal_push_envelope_with_nonce,
    };
    use epsilon_mobile_ffi::eps_open_push_envelope;
    use epsilon_proto::{PeerId, ProjectSlug};

    let daemon = Ed25519KeyPair::from_secret_bytes(&[0x61; 32]);
    let attacker = Ed25519KeyPair::from_secret_bytes(&[0x62; 32]);
    let push_secret = derive_mesh_push_secret(&[0x63; 32]);
    let topic = derive_push_topic_id(&push_secret, "iphone-nse").expect("topic");
    let aead_key = derive_push_aead_key(&push_secret, "iphone-nse", 7).expect("aead key");
    let aead_key_hex = hex::encode(*aead_key);
    let collapse = derive_push_collapse_tag(&push_secret, &topic, "ev-nse-1").expect("collapse");
    let now_ms = 1_750_000_000_000u64;

    let known_pubkeys_json = serde_json::to_string(&vec![daemon.public_key_hex()]).unwrap();
    let call_open = |env_json: &str, key_hex: &str, pubkeys_json: &str, ts_ms: u64| -> Value {
        let c_env = CString::new(env_json).unwrap();
        let c_key = CString::new(key_hex).unwrap();
        let c_pk = CString::new(pubkeys_json).unwrap();
        let raw =
            unsafe { eps_open_push_envelope(c_env.as_ptr(), c_key.as_ptr(), c_pk.as_ptr(), ts_ms) };
        take_json(raw)
    };

    // 1. Valid non-sealed alert decrypts and verifies Ed25519 sender signature.
    let public_alert = PushAlertPlaintextV1 {
        v: PUSH_ALERT_VERSION,
        event_id: "ev-nse-1".to_owned(),
        dedup_key: "ev-nse-1".to_owned(),
        action: PushAlertAction::Notify,
        kind: PushAlertKind::Approval,
        project_sealed: false,
        project_slug: Some(ProjectSlug::from("epsilon")),
        tree_path: Some("/epsilon/worker-1".to_owned()),
        title: "Approval needed".to_owned(),
        subtitle: Some("epsilon / worker-1".to_owned()),
        body: "Run cargo test".to_owned(),
        badge_count: 2,
        node_peer_id: PeerId::from(daemon.public_key_hex()),
        swarm_id: Some("sw-1".to_owned()),
        card_id: Some("card-1".to_owned()),
        approval_id: Some("appr-1".to_owned()),
        snapshot_seq: 11,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 60_000,
        sender_pubkey_hex: daemon.public_key_hex(),
        sender_sig_ed25519: String::new(),
    };
    let sealed_set = BTreeSet::from([ProjectSlug::from("top-secret")]);
    let env = seal_push_alert_with_nonce(
        &public_alert,
        &topic,
        7,
        &collapse,
        &aead_key,
        &daemon,
        &sealed_set,
        &[0x11; 12],
    )
    .expect("seal public alert");
    let env_json = serde_json::to_string(&env).unwrap();

    let ok_res = call_open(
        &env_json,
        &aead_key_hex,
        &known_pubkeys_json,
        now_ms + 1_000,
    );
    assert_eq!(ok_res["ok"], true);
    assert_eq!(ok_res["data"]["title"], "Approval needed");
    assert_eq!(ok_res["data"]["body"], "Run cargo test");
    assert_eq!(ok_res["data"]["project_sealed"], false);
    assert_eq!(ok_res["data"]["badge_count"], 2);

    // 2. Forged signature (attacker signed with unpinned key even knowing aead_key) fails closed!
    let forged_env = seal_push_alert_with_nonce(
        &public_alert,
        &topic,
        7,
        &collapse,
        &aead_key,
        &attacker,
        &sealed_set,
        &[0x12; 12],
    )
    .expect("seal forged alert");
    let forged_res = call_open(
        &serde_json::to_string(&forged_env).unwrap(),
        &aead_key_hex,
        &known_pubkeys_json,
        now_ms + 1_000,
    );
    assert_eq!(forged_res["ok"], false);
    assert_eq!(forged_res["error"]["code"], "verification_failed");

    // 3. Expired alert fails closed!
    let expired_res = call_open(
        &env_json,
        &aead_key_hex,
        &known_pubkeys_json,
        now_ms + 60_000,
    );
    assert_eq!(expired_res["ok"], false);
    assert_eq!(expired_res["error"]["code"], "verification_failed");

    // 4. SEC-11 redaction at seal-time: alert referencing `top-secret` is redacted before sealing.
    let mut sealed_proj_alert = public_alert.clone();
    sealed_proj_alert.project_slug = Some(ProjectSlug::from("top-secret"));
    sealed_proj_alert.title = "TOP-SECRET LEAK".to_owned();
    sealed_proj_alert.body = "Sensitive prod credentials".to_owned();
    let sealed_env = seal_push_alert_with_nonce(
        &sealed_proj_alert,
        &topic,
        7,
        &collapse,
        &aead_key,
        &daemon,
        &sealed_set,
        &[0x13; 12],
    )
    .expect("seal sealed-project alert");
    let sealed_res = call_open(
        &serde_json::to_string(&sealed_env).unwrap(),
        &aead_key_hex,
        &known_pubkeys_json,
        now_ms + 1_000,
    );
    assert_eq!(sealed_res["ok"], true);
    assert_eq!(sealed_res["data"]["project_sealed"], true);
    assert_eq!(sealed_res["data"]["title"], SEALED_PUSH_TITLE);
    assert_eq!(sealed_res["data"]["body"], SEALED_PUSH_BODY);
    assert!(sealed_res["data"]["subtitle"].is_null());

    // 5. SEC-11 defense-in-depth redaction at decrypt-time (even if a buggy daemon failed to
    //    blank fields before sealing an alert marked `project_sealed: true`).
    let mut buggy_alert = public_alert.clone();
    buggy_alert.project_sealed = true;
    buggy_alert.title = "UNREDACTED BUGGY TITLE".to_owned();
    buggy_alert.body = "UNREDACTED BUGGY BODY".to_owned();
    buggy_alert.sender_sig_ed25519 = daemon.sign_bytes(&buggy_alert.canonical_bytes());
    let buggy_env = seal_push_envelope_with_nonce(
        &topic,
        7,
        buggy_alert.expires_at_ms,
        &collapse,
        &serde_json::to_vec(&buggy_alert).unwrap(),
        &aead_key,
        &daemon,
        &[0x14; 12],
    )
    .expect("seal buggy unredacted envelope");
    let buggy_res = call_open(
        &serde_json::to_string(&buggy_env).unwrap(),
        &aead_key_hex,
        &known_pubkeys_json,
        now_ms + 1_000,
    );
    assert_eq!(buggy_res["ok"], true);
    assert_eq!(buggy_res["data"]["project_sealed"], true);
    assert_eq!(buggy_res["data"]["title"], SEALED_PUSH_TITLE);
    assert_eq!(buggy_res["data"]["body"], SEALED_PUSH_BODY);
    assert!(buggy_res["data"]["subtitle"].is_null());

    // 6. NULL pointer and malformed key fail closed without echoing secret material!
    let null_res = take_json(unsafe {
        eps_open_push_envelope(std::ptr::null(), std::ptr::null(), std::ptr::null(), now_ms)
    });
    assert_eq!(null_res["ok"], false);
    assert_eq!(null_res["error"]["code"], "null_pointer");

    let secret_bad_key = "not-valid-secret-key-material-12345";
    let bad_key_res = call_open(
        &env_json,
        secret_bad_key,
        &known_pubkeys_json,
        now_ms + 1_000,
    );
    assert_eq!(bad_key_res["ok"], false);
    assert!(!bad_key_res.to_string().contains(secret_bad_key));
}
