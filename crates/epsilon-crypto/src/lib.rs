//! Zero-runtime, WASM-clean cryptographic leaf crate for `epsilon`
//! (`OPP-01`, `[D85]`, `PR-08`, ADR 0021).
//!
//! Provides a single audited implementation of Ed25519 signing/verification,
//! ChaCha20-Poly1305 AEAD zero-knowledge rendezvous envelopes, `#fragment`-only
//! pairing URIs, owner-signed mobile approval verification, canonical base64/SHA-256,
//! and pure L1 certificate issuance & authorization shared across daemon, CLI,
//! WASM WebUI, and iOS FFI.

pub mod approval;
pub mod authz;
pub mod blobs;
pub mod encoding;
pub mod error;
pub mod keys;
pub mod noise_ik;
pub mod pairing;
pub mod push;
pub mod release_manifest;
pub mod rendezvous;
pub mod rendezvous_v2;
pub mod spake2;
#[cfg(feature = "transport")]
pub mod transport;
pub mod webauthn;
pub mod x25519;

pub use approval::{
    canonical_mobile_approval_payload, sign_mobile_approval_decision,
    verify_mobile_approval_decision,
};
pub use authz::{
    AuthorizedNode, JoinCertAuthorizer, MeshNodeAuthorizer, MultiScopeAuthorizer,
    canonical_join_cert_payload, canonical_node_cert_payload, issue_delegated_ephemeral_cert,
    issue_join_cert, issue_node_cert, issue_root_node_cert, verify_join_cert, verify_node_cert,
};
pub use blobs::{
    BLOB_AEAD_TAG_LEN, BLOB_ID_LEN, BLOB_KEY_LEN, BLOB_NONCE_PREFIX_LEN, DEFAULT_MAX_BLOB_CHUNKS,
    MAX_BLOB_CHUNK_PLAINTEXT_BYTES, SealedBlobStreamMeta, blob_chunk_aad, decrypt_blob_chunk,
    derive_blob_chunk_nonce, derive_blob_slot_id, encrypt_blob_chunk, reconstruct_blob_chunks,
    seal_blob_chunks, validate_blob_slot_id,
};
pub use encoding::{constant_time_eq, decode_base64, encode_base64, sha256, sha256_hex};
pub use error::{CryptoError, CryptoResult};
pub use keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, SignatureSigner, SignatureVerifier, SwarmKey,
};
pub use mesh_crypto::{
    Clock, MAX_CERT_ID_LEN, MAX_ENDPOINT_ADDR_LEN, MAX_ENDPOINT_DIRECT_ADDRS,
    MAX_REPLAY_ENTRIES_GLOBAL, MAX_REPLAY_ENTRIES_PER_PEER, MAX_REPLAY_REQUEST_ID_LEN,
    PeerStore as GenericPeerStore, ProtocolDomain, RpcReplayCache, Zeroize, Zeroizing, domain,
    peer_store, sign_peer_endpoint_record, verify_signed_peer_endpoint_record,
};
pub use noise_ik::{
    CipherState, DEFAULT_FLIGHT1_SKEW_MS, DEFAULT_REPLAY_WINDOW_MS, Flight1ReplayCache,
    HkdfNoise3Outputs, MAX_FLIGHT1_BYTES, MAX_NOISE_MUX_PAYLOAD_BYTES, MIN_FLIGHT1_BYTES,
    MIN_NOISE_IK_MSG1_BYTES, MIN_NOISE_IK_MSG2_BYTES, NOISE_IK_PROTOCOL_NAME,
    NOISE_IK_SIGN_INPUT_LEN, NOISE_MUX_ALLOWED_FLAGS_MASK, NOISE_MUX_HEADER_LEN,
    NoiseFlight1Payload, NoiseFlight1Received, NoiseFlight2Payload, NoiseIkInitiator,
    NoiseIkResponder, NoiseLane, NoiseMuxFrame, NoiseTransport, SymmetricState, WIRE_TAG_NOISE_IK,
    WIRE_TAG_PAIR_SPAKE2, hkdf_noise_2, hkdf_noise_3, hkdf_sha256, hkdf_sha256_expand,
    hkdf_sha256_extract, noise_ik_c2s_sign_input, noise_ik_s2c_sign_input,
};
pub use pairing::{
    MAX_PAIR_V3_FAILED_ATTEMPTS, PairV3ConfirmOutcome, PairV3SessionConfig, PairV3SessionManager,
    compute_host_proof_mac, compute_joiner_proof_mac, decode_pair_v3_secret, derive_pair_v3_sas,
    format_pairing_uri_v3, format_sas_display, normalize_rendezvous_v2_url, parse_pairing_uri_v3,
    verify_host_proof_mac_ct, verify_joiner_proof_mac_ct, verify_sas_code_ct,
};
pub use push::{
    MAX_PUSH_ENVELOPE_INNER_BYTES, MAX_VAPID_CLAIM_STR_LEN, OpenedPushPayload, PUSH_ALERT_VERSION,
    PUSH_ENVELOPE_AAD_DOMAIN, PUSH_ENVELOPE_PADDING_BUCKETS, PUSH_ENVELOPE_VERSION,
    PushAlertAction, PushAlertKind, PushAlertPlaintextV1, SEALED_PUSH_BODY, SEALED_PUSH_TITLE,
    SealedPushEnvelope, VAPID_DEFAULT_EXP_SECS, VAPID_ES256_SIG_LEN, VAPID_MAX_EXP_SECS,
    VAPID_UNCOMPRESSED_PUBKEY_LEN, VapidClaims, VapidKeyPair, build_vapid_authorization_header,
    build_vapid_jwt, canonical_push_payload_sig_bytes, derive_mesh_push_secret,
    derive_push_aead_key, derive_push_collapse_tag, derive_push_topic_id, is_strict_32_lower_hex,
    open_push_alert, open_push_envelope, push_envelope_aad, seal_push_alert_with_nonce,
    seal_push_envelope_with_nonce, verify_vapid_jwt,
};
#[cfg(not(target_arch = "wasm32"))]
pub use push::{seal_push_alert, seal_push_envelope};
pub use release_manifest::{
    MAX_PWA_ASSET_PATH_LEN, MAX_PWA_RELEASE_FILES, MAX_PWA_RELEASE_VERSION_LEN,
    OPTIONAL_PWA_RELEASE_FILES, PWA_RELEASE_MANIFEST_DOMAIN, PwaReleaseManifest,
    PwaReleaseSignature, REQUIRED_PWA_RELEASE_FILES, sign_pwa_release_manifest,
    validate_manifest_structure, validate_pwa_asset_path, verify_asset_digest,
    verify_pwa_release_manifest,
};
pub use rendezvous::{
    format_pairing_uri, hash_swarm_id, open_rendezvous_envelope, parse_pairing_uri, rendezvous_aad,
    seal_rendezvous_envelope,
};
pub use rendezvous_v2::{
    MeshRendezvousKey, contact_card_aad, derive_contact_aead_key, derive_contact_slot_id,
    derive_contact_slot_writer_seed, derive_note_aead_key, derive_note_mailbox_id,
    offline_note_aad, open_and_verify_contact_card, open_and_verify_offline_note,
    seal_contact_card, seal_offline_note, sign_contact_card, sign_offline_note,
    verify_sealed_contact_write_signature,
};
#[cfg(not(target_arch = "wasm32"))]
pub use spake2::seal_pair_confirm_frame;
pub use spake2::{
    PairConfirmFrame, PairIdentityProof, PairRole, Spake2DerivedKeys, Spake2Host, Spake2Joiner,
    canonicalize_pin, derive_pair_sas, open_pair_confirm_frame, seal_pair_confirm_frame_with_nonce,
    validate_slot_id,
};
#[cfg(feature = "transport")]
pub use transport::BusTransport;
pub use webauthn::{
    APPROVAL_CARD_RESPONSE_DOMAIN, WEBAUTHN_APPROVAL_CHALLENGE_DOMAIN, WEBAUTHN_FLAG_UP,
    WEBAUTHN_FLAG_UV, WEBAUTHN_MAX_AUTH_DATA_LEN, WEBAUTHN_MAX_CLIENT_DATA_LEN,
    WEBAUTHN_MAX_CREDENTIAL_ID_LEN, WEBAUTHN_MAX_DER_SIG_LEN, WEBAUTHN_MIN_AUTH_DATA_LEN,
    canonical_webauthn_approval_digest, compute_webauthn_approval_challenge,
    compute_webauthn_approval_challenge_b64url, decode_base64url_nopad, encode_base64url_nopad,
    extract_origin_host, p256_public_coords_from_seed, parse_and_validate_webauthn_enrollment,
    sign_webauthn_approval_assertion_es256, verify_webauthn_approval_assertion,
};
pub use x25519::{X25519_KEY_LEN, X25519KeyPair};

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use epsilon_proto::{
        ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, JoinCertClaims,
        MOBILE_PAIRING_BUNDLE_VERSION, MobilePairingBundle, NodeCertClaims, NodeTrustTier,
        PeerRole, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest,
        SignedMobileApprovalDecision, SwarmId, WorkspaceMode,
    };

    use super::*;

    fn test_keypair(seed_byte: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_secret_bytes(&[seed_byte; ED25519_KEY_LEN])
    }

    #[test]
    fn base64_roundtrip_and_strict_canonical_rejection() {
        for sample in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0u8, 1, 2, 253, 254, 255],
        ] {
            let encoded = encode_base64(sample);
            let decoded = decode_base64(&encoded).expect("valid canonical base64");
            assert_eq!(decoded, sample);
        }

        // Known RFC 4648 test vectors.
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(decode_base64("Zm9vYmFy").expect("rfc"), b"foobar");

        // Reject non-multiple-of-4, whitespace, bad alphabet, misplaced padding, non-canonical bits.
        for invalid in [
            "Zm9",        // bad length
            "Zm9v ",      // trailing whitespace
            " Zm9v",      // leading whitespace
            "Zm\n9v",     // embedded newline
            "Zm9=",       // non-canonical trailing bits ('9' = 61, 61 & 0x03 = 1 != 0)
            "AB==",       // non-canonical trailing bits ('B' = 1, 1 & 0x0f = 1 != 0)
            "====",       // invalid padding
            "AA=A",       // misplaced padding
            "AA==AAAA",   // padding in non-final quad
            "Zm9!",       // invalid alphabet char
            "Zm9vYmFy==", // extra padding
        ] {
            assert!(
                decode_base64(invalid).is_err(),
                "expected non-canonical/invalid base64 '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn sha256_and_constant_time_eq_match_known_vectors() {
        // FIPS 180-4 empty and "abc" vectors.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex::encode(sha256(b"abc")), sha256_hex(b"abc"));

        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
    }

    #[test]
    fn ed25519_keypair_debug_redaction_ct_eq_and_strict_verify() {
        let kp = test_keypair(0x42);
        let kp_same = Ed25519KeyPair::from_secret_hex(&"42".repeat(32)).expect("from_secret_hex");
        let kp_other = test_keypair(0x43);

        assert_eq!(kp, kp_same);
        assert_ne!(kp, kp_other);
        assert_eq!(
            Ed25519KeyPair::from_secret_key_bytes(&[0x42; 32]),
            Ed25519KeyPair::from_bytes(&[0x42; 32])
        );
        assert!(Ed25519KeyPair::from_secret_slice(&[0x42; 31]).is_err());
        assert!(Ed25519KeyPair::from_secret_hex(&"42".repeat(31)).is_err());
        assert!(Ed25519KeyPair::from_secret_hex(&"AB".repeat(32)).is_err());

        let secret_hex = hex::encode(kp.secret_bytes());
        let debug_str = format!("{kp:?}");
        assert!(debug_str.contains(&kp.public_key_hex()));
        assert!(debug_str.contains("<redacted>"));
        assert!(!debug_str.contains(&secret_hex));

        let verifier = Ed25519Verifier;
        let msg = b"epsilon-crypto zero-trust payload";
        let sig_hex = kp.sign(msg);
        assert!(verifier.verify(&kp.public_key_hex(), msg, &sig_hex));
        assert!(Ed25519Verifier::verify_strict_hex(
            &kp.public_key_hex(),
            msg,
            &sig_hex
        ));

        // Wrong key, wrong message, uppercase hex must fail closed.
        assert!(!verifier.verify(&kp_other.public_key_hex(), msg, &sig_hex));
        assert!(!verifier.verify(&kp.public_key_hex(), b"tampered", &sig_hex));
        assert!(!verifier.verify(&kp.public_key_hex().to_uppercase(), msg, &sig_hex));
        assert!(!verifier.verify(&kp.public_key_hex(), msg, &sig_hex.to_uppercase()));

        // Non-canonical signature with S >= L (all 0xff in S half) must fail closed.
        let mut sig_bytes = hex::decode(&sig_hex).expect("hex");
        sig_bytes[32..64].fill(0xff);
        assert!(!verifier.verify(&kp.public_key_hex(), msg, &hex::encode(sig_bytes)));

        // Small-order identity point public key must fail closed.
        let mut small_order_pk = [0u8; 32];
        small_order_pk[0] = 1;
        assert!(!verifier.verify(&hex::encode(small_order_pk), msg, &hex::encode([0u8; 64])));
    }

    #[test]
    fn swarm_key_and_chacha20_poly1305_roundtrip_and_tamper_rejection() {
        let key = SwarmKey::from_hex(&"0123456789abcdef".repeat(4)).expect("valid swarm key");
        assert_eq!(format!("{key:?}"), "SwarmKey(<redacted>)");
        assert_eq!(key, SwarmKey::from_bytes(*key.as_bytes()));
        assert_ne!(key, SwarmKey::from_bytes([0xff; 32]));
        assert!(SwarmKey::from_slice(&[0u8; 31]).is_err());
        assert!(SwarmKey::from_slice(&[0u8; 33]).is_err());
        assert!(SwarmKey::from_hex(&"0123456789ABCDEF".repeat(4)).is_err());

        let cipher = ChaCha20Poly1305Cipher;
        let nonce = [7u8; CHACHA20_POLY1305_NONCE_LEN];
        let aad = b"aad-v1";
        let pt = b"confidential swarm frame";

        let ct = cipher
            .seal_with_nonce(key.as_bytes(), &nonce, aad, pt)
            .expect("seal");
        assert_eq!(ct.len(), pt.len() + CHACHA20_POLY1305_TAG_LEN);
        let opened = cipher
            .open_with_nonce(key.as_bytes(), &nonce, aad, &ct)
            .expect("open");
        assert_eq!(opened, pt);

        // Wrong key / wrong nonce / wrong AAD / tampered ciphertext / truncated tag fail closed.
        assert!(
            cipher
                .open_with_nonce(&[0xee; 32], &nonce, aad, &ct)
                .is_err()
        );
        assert!(
            cipher
                .open_with_nonce(key.as_bytes(), &[8u8; 12], aad, &ct)
                .is_err()
        );
        assert!(
            cipher
                .open_with_nonce(key.as_bytes(), &nonce, b"aad-v2", &ct)
                .is_err()
        );
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(
            cipher
                .open_with_nonce(key.as_bytes(), &nonce, aad, &tampered)
                .is_err()
        );
        assert!(
            cipher
                .decrypt(key.as_bytes(), &nonce, aad, &[0u8; 15])
                .is_err()
        );
        assert!(cipher.encrypt(key.as_bytes(), &[1u8; 11], aad, pt).is_err());
        assert!(
            cipher
                .encrypt_with_key_slice(&[0u8; 31], &nonce, aad, pt)
                .is_err()
        );

        #[cfg(not(target_arch = "wasm32"))]
        {
            let gen_key = SwarmKey::generate();
            let (gen_nonce, gen_ct) = cipher.seal(gen_key.as_bytes(), aad, pt).expect("seal");
            let dec = cipher
                .decrypt(gen_key.as_bytes(), &gen_nonce, aad, &gen_ct)
                .expect("decrypt");
            assert_eq!(dec, pt);
        }
    }

    #[test]
    fn rendezvous_envelope_roundtrip_and_aad_binding() {
        let swarm_id = SwarmId::from("sw-zk-01");
        let sender = test_keypair(0x11).peer_id();
        let key = SwarmKey::from_bytes([0x5a; 32]);
        let nonce = [0x33; 12];
        let pt = br#"{"kind":"ping"}"#;

        let env = seal_rendezvous_envelope(
            &swarm_id,
            sender,
            &nonce,
            12_345,
            pt,
            key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )
        .expect("seal envelope");
        assert_eq!(env.swarm_id_hash, hash_swarm_id(&swarm_id));

        let opened =
            open_rendezvous_envelope(&env, &swarm_id, key.as_bytes(), &ChaCha20Poly1305Cipher)
                .expect("open envelope");
        assert_eq!(opened, pt);

        // Wrong swarm fails closed.
        assert!(
            open_rendezvous_envelope(
                &env,
                &SwarmId::from("sw-other"),
                key.as_bytes(),
                &ChaCha20Poly1305Cipher,
            )
            .is_err()
        );

        // Tampered timestamp (AAD) fails closed.
        let mut tampered_ts = env.clone();
        tampered_ts.created_at_ms += 1;
        assert!(
            open_rendezvous_envelope(
                &tampered_ts,
                &swarm_id,
                key.as_bytes(),
                &ChaCha20Poly1305Cipher,
            )
            .is_err()
        );

        // Tampered sender_peer (AAD) fails closed.
        let mut tampered_sender = env.clone();
        tampered_sender.sender_peer = test_keypair(0x99).peer_id();
        assert!(
            open_rendezvous_envelope(
                &tampered_sender,
                &swarm_id,
                key.as_bytes(),
                &ChaCha20Poly1305Cipher,
            )
            .is_err()
        );

        // Non-canonical base64 ciphertext fails closed.
        let mut bad_b64 = env;
        bad_b64.nonce_b64 = "AB==".to_owned();
        assert!(
            open_rendezvous_envelope(&bad_b64, &swarm_id, key.as_bytes(), &ChaCha20Poly1305Cipher,)
                .is_err()
        );
    }

    #[test]
    fn pairing_uri_enforces_fragment_only_and_https_invariants() {
        let target = test_keypair(0x22).peer_id();
        let bundle = MobilePairingBundle {
            version: MOBILE_PAIRING_BUNDLE_VERSION,
            rendezvous_url: "https://rendezvous.example.test/v1".to_owned(),
            swarm_id: SwarmId::from("sw-pair-01"),
            target_peer_id: target.clone(),
            swarm_key_hex: "ab".repeat(32),
        };
        let uri = format_pairing_uri(&bundle).expect("format https pairing uri");
        assert!(uri.starts_with("epsilon-pair://v1#"));
        assert!(!uri.contains('?'));
        let parsed = parse_pairing_uri(&uri).expect("parse https pairing uri");
        assert_eq!(parsed, bundle);

        // Reject `?query` secrets.
        let query_uri = uri.replacen('#', "?", 1);
        assert!(parse_pairing_uri(&query_uri).is_err());

        // Reject non-HTTPS remote URLs.
        let mut plain_remote = bundle.clone();
        plain_remote.rendezvous_url = "http://rendezvous.example.test/v1".to_owned();
        assert!(format_pairing_uri(&plain_remote).is_err());

        // Allow loopback HTTP for local/hermetic dev.
        let mut loopback = bundle;
        loopback.rendezvous_url = "http://127.0.0.1:8787".to_owned();
        let lb_uri = format_pairing_uri(&loopback).expect("loopback http allowed");
        assert_eq!(
            parse_pairing_uri(&lb_uri).expect("parse loopback"),
            loopback
        );
    }

    #[test]
    fn mobile_approval_sign_and_verify_enforces_owner_scope_and_ttl() {
        let owner = test_keypair(0x31);
        let attacker = test_keypair(0x32);
        let target = test_keypair(0x33).peer_id();
        let payload_sha = sha256_hex(b"remote-dispatch-payload");

        let pending = ApprovalRecord {
            approval_id: "appr-1".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            requester_peer: test_keypair(0x34).peer_id(),
            requester_label: "dev-box".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id: SwarmId::from("sw-1"),
            project: ProjectSlug::from("epsilon"),
            op_summary: "spawn_member worker-1".to_owned(),
            payload_sha256_hex: payload_sha.clone(),
            request: RemoteDispatchRequest {
                dispatch_id: "disp-1".to_owned(),
                requester_peer: test_keypair(0x34).peer_id(),
                target_peer: target.clone(),
                swarm_id: SwarmId::from("sw-1"),
                project: ProjectSlug::from("epsilon"),
                op: RemoteDispatchOp::SpawnMember {
                    swarm_id: SwarmId::from("sw-1"),
                    project: ProjectSlug::from("epsilon"),
                    member_name: "worker-1".to_owned(),
                    brief: "test".to_owned(),
                    model: None,
                    workspace_mode: WorkspaceMode::Worktree,
                    git_bundle_b64: None,
                    git_ref: None,
                },
                issued_at_ms: 9_000,
                expires_at_ms: 90_000,
                payload_sha256_hex: payload_sha.clone(),
                signature_hex: "00".repeat(64),
            },
            status: ApprovalStatus::Pending,
            created_at_ms: 9_500,
            expires_at_ms: 90_000,
            decided_at_ms: None,
            decided_by: None,
        };

        let unsigned = SignedMobileApprovalDecision {
            approval_id: "appr-1".to_owned(),
            dispatch_id: "disp-1".to_owned(),
            payload_sha256_hex: payload_sha,
            target_peer_id: target.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: Some("looks good".to_owned()),
            issued_at_ms: 10_000,
            expires_at_ms: 70_000,
            owner_public_key_hex: owner.public_key_hex(),
            signature_hex: String::new(),
        };
        assert!(!canonical_mobile_approval_payload(&unsigned).is_empty());

        let signed = sign_mobile_approval_decision(unsigned, &owner).expect("sign");
        let mut authorized = BTreeSet::new();
        authorized.insert(owner.public_key_hex());

        verify_mobile_approval_decision(
            &signed,
            &pending,
            &target,
            &authorized,
            15_000,
            &Ed25519Verifier,
        )
        .expect("valid owner approval must pass");

        // Expired at boundary fails closed.
        assert!(
            verify_mobile_approval_decision(
                &signed,
                &pending,
                &target,
                &authorized,
                70_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Unauthorized signer fails closed.
        let mut attacker_auth = BTreeSet::new();
        attacker_auth.insert(attacker.public_key_hex());
        assert!(
            verify_mobile_approval_decision(
                &signed,
                &pending,
                &target,
                &attacker_auth,
                15_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Tampered decision kind fails closed.
        let mut tampered = signed;
        tampered.decision = ApprovalDecisionKind::Deny;
        assert!(
            verify_mobile_approval_decision(
                &tampered,
                &pending,
                &target,
                &authorized,
                15_000,
                &Ed25519Verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn join_cert_and_mesh_node_cert_delegation_and_cascading_revocation() {
        let ca = test_keypair(0x50);
        let peer_a = test_keypair(0x51);
        let peer_vm = test_keypair(0x52);
        let swarm_id = SwarmId::from("sw-authz");
        let proj = ProjectSlug::from("epsilon");

        // 1. Join cert issuance, verification, revocation, and scope checks.
        let join_claims = JoinCertClaims {
            cert_id: "jcert-1".to_owned(),
            swarm_id: swarm_id.clone(),
            project: Some(proj.clone()),
            peer_id: peer_a.peer_id(),
            role: PeerRole::Worker,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
        };
        let join_cert = issue_join_cert(join_claims, &ca).expect("issue join cert");
        assert!(!canonical_join_cert_payload(&join_cert).is_empty());
        assert_eq!(
            verify_join_cert(
                &join_cert,
                &ca.public_key_hex(),
                &swarm_id,
                Some(&proj),
                &peer_a.peer_id(),
                5_000,
                &Ed25519Verifier,
            )
            .expect("verify join cert"),
            PeerRole::Worker
        );
        // Wrong transport peer fails closed.
        assert!(
            verify_join_cert(
                &join_cert,
                &ca.public_key_hex(),
                &swarm_id,
                Some(&proj),
                &peer_vm.peer_id(),
                5_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // 2. Depth-0 root DevServer cert -> Depth-1 delegated EphemeralVm cert + cascading revocation.
        let dev_claims = NodeCertClaims {
            cert_id: "nc-dev-1".to_owned(),
            peer_id: peer_a.peer_id(),
            label: "dev-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![proj.clone()],
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms: 1_000,
            expires_at_ms: 50_000,
        };
        let dev_cert = issue_node_cert(dev_claims, &ca).expect("issue root dev cert");
        assert!(!canonical_node_cert_payload(&dev_cert).is_empty());
        let verified_dev = verify_node_cert(
            &dev_cert,
            &ca.public_key_hex(),
            &peer_a.peer_id(),
            2_000,
            &Ed25519Verifier,
        )
        .expect("verify dev cert");
        assert_eq!(verified_dev.delegation_depth, 0);

        let vm_claims = NodeCertClaims {
            cert_id: "nc-vm-1".to_owned(),
            peer_id: peer_vm.peer_id(),
            label: "ephemeral-worker".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![proj.clone()],
            delegation_depth: 1,
            issuer_cert_id: Some("nc-dev-1".to_owned()),
            issued_at_ms: 2_000,
            expires_at_ms: 20_000,
        };
        let vm_cert = issue_delegated_ephemeral_cert(
            vm_claims,
            &dev_cert,
            &peer_a,
            &ca.public_key_hex(),
            2_000,
            &Ed25519Verifier,
        )
        .expect("issue delegated ephemeral cert");

        // MultiScopeAuthorizer authorizes both mesh control and swarm streams.
        let mut multi = MultiScopeAuthorizer::new()
            .with_mesh_authorizer(MeshNodeAuthorizer::new(ca.public_key_hex()))
            .with_swarm_authorizer(JoinCertAuthorizer::new(
                ca.public_key_hex(),
                swarm_id.clone(),
                Some(proj.clone()),
            ));
        assert!(multi.has_any_authorizer());

        let auth_vm = multi
            .authorize_mesh_control(&vm_cert, &peer_vm.peer_id(), 5_000, &Ed25519Verifier)
            .expect("authorize delegated vm");
        assert_eq!(auth_vm.delegation_depth, 1);
        assert_eq!(auth_vm.enrolled_by_cert_id.as_deref(), Some("nc-dev-1"));

        assert_eq!(
            multi
                .authorize_swarm(
                    &swarm_id,
                    Some(&proj),
                    &join_cert,
                    &peer_a.peer_id(),
                    5_000,
                    &Ed25519Verifier,
                )
                .expect("authorize swarm"),
            PeerRole::Worker
        );

        // Cascading revocation: revoking delegate cert immediately invalidates its delegated VM!
        multi
            .revoke_mesh_cert("nc-dev-1")
            .expect("revoke delegate cert");
        assert!(
            multi
                .authorize_mesh_control(&vm_cert, &peer_vm.peer_id(), 5_000, &Ed25519Verifier)
                .is_err()
        );

        // Swarm cert revocation invalidates join cert.
        multi
            .revoke_swarm_cert(&swarm_id, "jcert-1")
            .expect("revoke swarm cert");
        assert!(
            multi
                .authorize_swarm(
                    &swarm_id,
                    Some(&proj),
                    &join_cert,
                    &peer_a.peer_id(),
                    5_000,
                    &Ed25519Verifier,
                )
                .is_err()
        );
    }

    #[test]
    fn authorized_node_populates_validity_window_clamps_depth_1_and_cascades_revocation() {
        let ca = test_keypair(91);
        let dev_key = test_keypair(92);
        let vm_key = test_keypair(93);
        let proj = ProjectSlug::parse("epsilon").unwrap();

        let dev_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "nc-dev-exp".to_owned(),
                peer_id: dev_key.peer_id(),
                label: "dev-box".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: true,
                allowed_projects: vec![proj.clone()],
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: 10_000,
                expires_at_ms: 50_000,
            },
            &ca,
        )
        .expect("issue root dev cert");

        let mut authz = MeshNodeAuthorizer::new(ca.public_key_hex());
        let auth_dev = authz
            .authorize(&dev_cert, &dev_key.peer_id(), 15_000, &Ed25519Verifier)
            .expect("authorize depth-0 dev cert");
        assert_eq!(auth_dev.issued_at_ms, 10_000);
        assert_eq!(auth_dev.expires_at_ms, 50_000);
        assert_eq!(auth_dev.delegation_depth, 0);

        // Depth-1 child cert matching delegate expiry succeeds and reports clamped expires_at_ms.
        let vm_cert = issue_delegated_ephemeral_cert(
            NodeCertClaims {
                cert_id: "nc-vm-exp".to_owned(),
                peer_id: vm_key.peer_id(),
                label: "vm-worker".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                allowed_projects: vec![proj.clone()],
                delegation_depth: 1,
                issuer_cert_id: Some("nc-dev-exp".to_owned()),
                issued_at_ms: 12_000,
                expires_at_ms: 40_000,
            },
            &dev_cert,
            &dev_key,
            &ca.public_key_hex(),
            15_000,
            &Ed25519Verifier,
        )
        .expect("issue depth-1 vm cert");

        let auth_vm = authz
            .authorize(&vm_cert, &vm_key.peer_id(), 15_000, &Ed25519Verifier)
            .expect("authorize depth-1 vm cert");
        assert_eq!(auth_vm.issued_at_ms, 12_000);
        assert_eq!(auth_vm.expires_at_ms, 40_000);
        assert!(auth_vm.expires_at_ms <= dev_cert.claims.expires_at_ms);

        // Child cert whose expiry outlives delegate is rejected both at issuance and verification.
        let mut forged_overlong_vm = vm_cert.clone();
        forged_overlong_vm.claims.expires_at_ms = 60_000;
        forged_overlong_vm.signature_hex = dev_key.sign(&forged_overlong_vm.canonical_bytes());
        assert!(
            authz
                .authorize(
                    &forged_overlong_vm,
                    &vm_key.peer_id(),
                    15_000,
                    &Ed25519Verifier,
                )
                .is_err(),
            "depth-1 cert outliving delegate MUST fail closed"
        );

        // Cascading revocation by delegate peer_id immediately invalidates depth-1 child cert.
        authz.revoke_peer(dev_key.peer_id());
        assert!(
            authz
                .authorize(&vm_cert, &vm_key.peer_id(), 15_000, &Ed25519Verifier)
                .is_err(),
            "revoking delegate peer_id MUST cascade to depth-1 ephemeral child"
        );
    }
}
