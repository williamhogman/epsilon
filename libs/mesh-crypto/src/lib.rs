//! Pure, deterministic, `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown`-clean Layer-1
//! cryptography crate for mesh networking.
//!
//! Provides Ed25519 signing/verification, X25519 Diffie-Hellman, ChaCha20-Poly1305 AEAD,
//! Noise Protocol Framework rev 34 `Noise_IK_25519_ChaChaPoly_SHA256`, Ristretto255 SPAKE2
//! PAKE, pure-Rust `p256` ES256 WebAuthn `UV=1` assertion verification, delegated Ed25519
//! node certificate authorization, ephemeral v3 pairing, and zero-knowledge Rendezvous `/v2`
//! contact cards & offline notes, with configurable cryptographic domain separation via
//! [`ProtocolDomain`].

#![forbid(unsafe_code)]

pub mod authz;
pub mod blobs;
pub mod domain;
pub mod encoding;
pub mod error;
pub mod keys;
pub mod noise_ik;
pub mod pairing;
pub mod peer_store;
pub mod push;
pub mod rendezvous_v2;
pub mod spake2;
#[cfg(feature = "transport")]
pub mod transport;
pub mod webauthn;
pub mod x25519;

pub use authz::{
    AuthorizedNode, MeshNodeAuthorizer, canonical_node_cert_payload,
    canonical_node_cert_payload_with_domain, default_validate_scope,
    issue_delegated_ephemeral_cert, issue_delegated_ephemeral_cert_with_domain_and_scope_validator,
    issue_node_cert, issue_root_node_cert, issue_root_node_cert_with_domain_and_scope_validator,
    verify_node_cert, verify_node_cert_with_domain_and_scope_validator,
};
pub use blobs::{
    BLOB_AEAD_TAG_LEN, BLOB_ID_LEN, BLOB_KEY_LEN, BLOB_NONCE_PREFIX_LEN, DEFAULT_MAX_BLOB_CHUNKS,
    MAX_BLOB_CHUNK_PLAINTEXT_BYTES, SealedBlobStreamMeta, blob_chunk_aad, decrypt_blob_chunk,
    derive_blob_chunk_nonce, derive_blob_slot_id, encrypt_blob_chunk, reconstruct_blob_chunks,
    seal_blob_chunks, validate_blob_slot_id,
};
pub use domain::ProtocolDomain;
pub use encoding::{
    constant_time_eq, decode_base64, decode_strict_lowercase_hex, encode_base64,
    is_strict_64_lower_hex, sha256, sha256_hex,
};
pub use error::{CryptoError, CryptoResult};
pub use keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_TAG_LEN,
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519KeyPair,
    Ed25519Verifier, EnvelopeCipher, SignatureSigner, SignatureVerifier, SwarmKey,
};
pub use noise_ik::{
    CipherState, DEFAULT_FLIGHT1_SKEW_MS, DEFAULT_REPLAY_WINDOW_MS, Flight1ReplayCache,
    HkdfNoise3Outputs, MAX_FLIGHT1_BYTES, MAX_NOISE_MUX_PAYLOAD_BYTES, MIN_FLIGHT1_BYTES,
    MIN_NOISE_IK_MSG1_BYTES, MIN_NOISE_IK_MSG2_BYTES, NOISE_IK_PROTOCOL_NAME,
    NOISE_IK_SIGN_INPUT_LEN, NOISE_MUX_ALLOWED_FLAGS_MASK, NOISE_MUX_HEADER_LEN,
    NoiseFlight1Payload, NoiseFlight1Received, NoiseFlight2Payload, NoiseIkInitiator,
    NoiseIkResponder, NoiseLane, NoiseMuxFrame, NoiseTransport, SymmetricState, WIRE_TAG_NOISE_IK,
    WIRE_TAG_PAIR_SPAKE2, hkdf_noise_2, hkdf_noise_3, hkdf_sha256, hkdf_sha256_expand,
    hkdf_sha256_extract, noise_ik_c2s_sign_input, noise_ik_c2s_sign_input_with_domain,
    noise_ik_s2c_sign_input, noise_ik_s2c_sign_input_with_domain,
};
pub use pairing::{
    MAX_PAIR_V3_FAILED_ATTEMPTS, PairV3ConfirmOutcome, PairV3SessionConfig, PairV3SessionManager,
    compute_host_proof_mac, compute_host_proof_mac_with_domain, compute_joiner_proof_mac,
    compute_joiner_proof_mac_with_domain, decode_pair_v3_secret, derive_pair_v3_sas,
    derive_pair_v3_sas_with_domain, format_pairing_uri_v3, format_pairing_uri_v3_with_domain,
    format_sas_display, normalize_rendezvous_v2_url, parse_pairing_uri_v3,
    parse_pairing_uri_v3_with_domain, verify_host_proof_mac_ct,
    verify_host_proof_mac_ct_with_domain, verify_joiner_proof_mac_ct,
    verify_joiner_proof_mac_ct_with_domain, verify_sas_code_ct,
};
pub use peer_store::{
    MAX_CERT_ID_LEN, MAX_ENDPOINT_ADDR_LEN, MAX_ENDPOINT_DIRECT_ADDRS, MAX_REPLAY_ENTRIES_GLOBAL,
    MAX_REPLAY_ENTRIES_PER_PEER, MAX_REPLAY_REQUEST_ID_LEN, PeerStore, RpcReplayCache,
    sign_peer_endpoint_record, sign_peer_endpoint_record_with_domain,
    verify_signed_peer_endpoint_record, verify_signed_peer_endpoint_record_with_domain,
};
#[cfg(not(target_arch = "wasm32"))]
pub use push::seal_push_envelope;
pub use push::{
    MAX_PUSH_ENVELOPE_INNER_BYTES, MAX_VAPID_CLAIM_STR_LEN, OpenedPushPayload,
    PUSH_ENVELOPE_AAD_DOMAIN, PUSH_ENVELOPE_PADDING_BUCKETS, PUSH_ENVELOPE_VERSION,
    SealedPushEnvelope, VAPID_DEFAULT_EXP_SECS, VAPID_ES256_SIG_LEN, VAPID_MAX_EXP_SECS,
    VAPID_UNCOMPRESSED_PUBKEY_LEN, VapidClaims, VapidKeyPair, build_vapid_authorization_header,
    build_vapid_jwt, canonical_push_payload_sig_bytes, derive_mesh_push_secret,
    derive_push_aead_key, derive_push_collapse_tag, derive_push_topic_id, is_strict_32_lower_hex,
    open_push_envelope, push_envelope_aad, seal_push_envelope_with_nonce, verify_vapid_jwt,
};
pub use rendezvous_v2::{
    MeshRendezvousKey, contact_card_aad, contact_card_aad_with_domain, derive_contact_aead_key,
    derive_contact_aead_key_with_domain, derive_contact_slot_id,
    derive_contact_slot_id_with_domain, derive_contact_slot_writer_seed,
    derive_contact_slot_writer_seed_with_domain, derive_note_aead_key,
    derive_note_aead_key_with_domain, derive_note_mailbox_id, derive_note_mailbox_id_with_domain,
    offline_note_aad, offline_note_aad_with_domain, open_and_verify_contact_card,
    open_and_verify_contact_card_with_domain, open_and_verify_offline_note,
    open_and_verify_offline_note_with_domain, seal_contact_card, seal_contact_card_with_domain,
    seal_offline_note, seal_offline_note_with_domain, sign_contact_card,
    sign_contact_card_with_domain, sign_offline_note, sign_offline_note_with_domain,
    verify_sealed_contact_write_signature, verify_sealed_contact_write_signature_with_domain,
};
pub use spake2::{
    PairConfirmFrame, PairIdentityProof, PairRole, SHORT_PAIR_CODE_ALPHABET, SealedSpake2Bundle,
    ShortPairCodeBinding, Spake2DerivedKeys, Spake2Host, Spake2Joiner, canonicalize_pin,
    canonicalize_short_pair_code, derive_pair_sas, derive_pair_sas_with_domain,
    derive_short_pair_code_binding, derive_short_pair_code_binding_with_domain,
    open_pair_confirm_frame, open_pair_confirm_frame_with_domain, open_spake2_bundle,
    open_spake2_bundle_with_domain, seal_pair_confirm_frame_with_nonce,
    seal_pair_confirm_frame_with_nonce_and_domain, seal_spake2_bundle_with_nonce,
    seal_spake2_bundle_with_nonce_and_domain, validate_pake_point, validate_slot_id,
};
#[cfg(not(target_arch = "wasm32"))]
pub use spake2::{seal_pair_confirm_frame, seal_pair_confirm_frame_with_domain};
#[cfg(feature = "transport")]
pub use transport::BusTransport;
pub use webauthn::{
    WEBAUTHN_APPROVAL_CHALLENGE_DOMAIN, WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV,
    WEBAUTHN_MAX_AUTH_DATA_LEN, WEBAUTHN_MAX_CLIENT_DATA_LEN, WEBAUTHN_MAX_CREDENTIAL_ID_LEN,
    WEBAUTHN_MAX_DER_SIG_LEN, WEBAUTHN_MIN_AUTH_DATA_LEN, compute_webauthn_approval_challenge,
    compute_webauthn_approval_challenge_b64url,
    compute_webauthn_approval_challenge_b64url_with_domain,
    compute_webauthn_approval_challenge_with_domain, decode_base64url_nopad,
    encode_base64url_nopad, extract_origin_host, p256_public_coords_from_seed,
    parse_and_validate_webauthn_enrollment, sign_webauthn_approval_assertion_es256,
    verify_webauthn_approval_assertion,
};
pub use x25519::{X25519_KEY_LEN, X25519KeyPair};
pub use zeroize::{Zeroize, Zeroizing};

/// Deterministic or wall-clock time source.
pub trait Clock: Send + Sync {
    /// Current timestamp in milliseconds since Unix epoch (or virtual epoch in simulation).
    fn now_ms(&self) -> u64;
}

#[cfg(test)]
mod tests {
    use mesh_wire::{
        ContactCard, NodeCertClaims, NodeTrustTier, OfflineNote, OpaqueNotePayload,
        PAIRING_V3_VERSION, PairV3JoinRequest, PairV3Payload, RENDEZVOUS_V2_VERSION,
    };

    use super::*;

    const CUSTOM_DOMAIN: ProtocolDomain = ProtocolDomain {
        noise_c2s_sig_domain: b"acme-noise-ik-c2s-v1\0",
        noise_s2c_sig_domain: b"acme-noise-ik-s2c-v1\0",
        pair_v3_uri_prefix: "acme-pair://v3#",
        pair_v3_sas_domain: b"acme.pair.v3.sas\0",
        pair_v3_joiner_mac_domain: b"acme.pair.v3.joiner-mac\0",
        pair_v3_host_mac_domain: b"acme.pair.v3.host-mac\0",
        spake2_m_seed: b"acme-spake2-v1-M",
        spake2_n_seed: b"acme-spake2-v1-N",
        spake2_pw_domain: b"acme-spake2-v1-pw",
        spake2_tt_domain: b"acme-spake2-v1-tt",
        spake2_sk_domain: b"acme-spake2-v1-sk",
        spake2_hc_domain: b"acme-spake2-v1-hc",
        spake2_jc_domain: b"acme-spake2-v1-jc",
        spake2_sas_domain: b"acme-spake2-v1-sas",
        spake2_scalar_rehash_domain: b"acme-spake2-v1-scalar-rehash",
        pair_id_domain: b"acme-pair-id-v1",
        pair_confirm_aad_domain: b"acme-pair-confirm-v1",
        webauthn_challenge_domain: b"acme-webauthn-approval-v1\0",
        node_cert_domain: b"acme-mesh-node-cert-v1\0",
        contact_slot_domain: b"acme.rendezvous.v2.contact_slot\0",
        contact_aead_domain: b"acme.rendezvous.v2.contact_aead\0",
        slot_auth_domain: b"acme.rendezvous.v2.slot_auth\0",
        note_mailbox_domain: b"acme.rendezvous.v2.note_mailbox\0",
        note_aead_domain: b"acme.rendezvous.v2.note_aead\0",
        contact_aad_domain: b"acme.rendezvous.v2.contact_aad\0",
        note_aad_domain: b"acme.rendezvous.v2.note_aad\0",
        contact_card_domain: b"acme.rendezvous.contact_card.v1\0",
        contact_write_domain: b"acme.rendezvous.v2.contact_write\0",
        offline_note_domain: b"acme.rendezvous.offline_note.v1\0",
    };

    fn test_keypair(seed_byte: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_secret_bytes(&[seed_byte; ED25519_KEY_LEN])
    }

    #[test]
    fn base64_sha256_ed25519_and_chacha_primitives() {
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(decode_base64("Zm9vYmFy").expect("rfc"), b"foobar");
        assert!(decode_base64("Zm9=").is_err());

        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));

        let kp = test_keypair(0x42);
        let sig = kp.sign(b"mesh-crypto payload");
        assert!(Ed25519Verifier::verify_strict_hex(
            &kp.public_key_hex(),
            b"mesh-crypto payload",
            &sig
        ));
        assert!(!Ed25519Verifier::verify_strict_hex(
            &kp.public_key_hex(),
            b"tampered",
            &sig
        ));

        let key = SwarmKey::from_bytes([0x55; 32]);
        let nonce = [7u8; CHACHA20_POLY1305_NONCE_LEN];
        let ct = ChaCha20Poly1305Cipher
            .seal_with_nonce(key.as_bytes(), &nonce, b"aad", b"hello")
            .expect("seal");
        let pt = ChaCha20Poly1305Cipher
            .open_with_nonce(key.as_bytes(), &nonce, b"aad", &ct)
            .expect("open");
        assert_eq!(pt, b"hello");
        assert!(
            ChaCha20Poly1305Cipher
                .open_with_nonce(key.as_bytes(), &nonce, b"bad-aad", &ct)
                .is_err()
        );
    }

    #[test]
    fn custom_protocol_domain_isolates_all_subsystems_and_fails_cross_domain_closed() {
        let ca = test_keypair(0x01);
        let peer_a = test_keypair(0x11);
        let peer_b = test_keypair(0x22);
        let verifier = Ed25519Verifier;
        let now_ms = 1_750_000_000_000u64;

        // 1. Node certificate domain isolation (depth-0 + depth-1 delegation).
        let dev_claims: NodeCertClaims<String> = NodeCertClaims {
            cert_id: "cert-dev-1".to_owned(),
            peer_id: peer_a.peer_id(),
            label: "dev-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec!["proj-a".to_owned()],
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 300_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        };
        let default_cert = issue_root_node_cert(dev_claims.clone(), &ca).expect("default cert");
        let custom_cert = issue_root_node_cert_with_domain_and_scope_validator(
            dev_claims,
            &ca,
            CUSTOM_DOMAIN,
            |s| default_validate_scope(s),
        )
        .expect("custom cert");
        assert_ne!(default_cert.signature_hex, custom_cert.signature_hex);

        let default_authz = MeshNodeAuthorizer::<String>::new(ca.public_key_hex());
        let custom_authz =
            MeshNodeAuthorizer::<String>::new(ca.public_key_hex()).with_domain(CUSTOM_DOMAIN);

        default_authz
            .authorize(&default_cert, &peer_a.peer_id(), now_ms + 1000, &verifier)
            .expect("default cert valid under default domain");
        custom_authz
            .authorize(&custom_cert, &peer_a.peer_id(), now_ms + 1000, &verifier)
            .expect("custom cert valid under custom domain");
        // Cross-domain verification MUST fail closed.
        assert!(
            default_authz
                .authorize(&custom_cert, &peer_a.peer_id(), now_ms + 1000, &verifier)
                .is_err()
        );
        assert!(
            custom_authz
                .authorize(&default_cert, &peer_a.peer_id(), now_ms + 1000, &verifier)
                .is_err()
        );

        // 2. Noise_IK Flight 1 & Flight 2 signing domain isolation.
        let h1 = [0xaa; 32];
        let h2 = [0xbb; 32];
        let s_pub = [0xcc; 32];
        assert_eq!(
            noise_ik_c2s_sign_input(&h1, &s_pub, now_ms).as_slice(),
            noise_ik_c2s_sign_input_with_domain(
                ProtocolDomain::EPSILON_DEFAULT,
                &h1,
                &s_pub,
                now_ms
            )
            .as_slice()
        );
        assert_ne!(
            noise_ik_c2s_sign_input(&h1, &s_pub, now_ms).as_slice(),
            noise_ik_c2s_sign_input_with_domain(CUSTOM_DOMAIN, &h1, &s_pub, now_ms).as_slice()
        );
        let f1_custom = NoiseFlight1Payload::sign_with_domain(
            CUSTOM_DOMAIN,
            custom_cert.clone(),
            &peer_a,
            &h1,
            &s_pub,
            now_ms,
            1,
            None,
        );
        f1_custom
            .verify_signature_with_domain(CUSTOM_DOMAIN, &h1, &s_pub, now_ms, 60_000)
            .expect("f1 valid under custom domain");
        assert!(
            f1_custom
                .verify_signature(&h1, &s_pub, now_ms, 60_000)
                .is_err()
        );

        let f2_custom = NoiseFlight2Payload::sign_with_domain(
            CUSTOM_DOMAIN,
            custom_cert,
            &peer_a,
            &h2,
            &s_pub,
            now_ms,
            1,
            None,
        );
        f2_custom
            .verify_signature_with_domain(CUSTOM_DOMAIN, &h2, &s_pub, now_ms, 60_000)
            .expect("f2 valid under custom domain");
        assert!(
            f2_custom
                .verify_signature(&h2, &s_pub, now_ms, 60_000)
                .is_err()
        );

        // 3. Pairing v3 URI, SAS, MAC, and session manager domain isolation.
        let secret = [0x33u8; 32];
        let sid = hex::encode([0x44u8; 16]);
        let payload = PairV3Payload {
            v: PAIRING_V3_VERSION,
            session_id: sid.clone(),
            host_peer_id: peer_a.peer_id(),
            ephemeral_secret: hex::encode(secret),
            node_label: Some("host-a".to_owned()),
            direct_addrs: vec![],
            relay_url: None,
            expires_at_ms: now_ms + 60_000,
        };
        let uri_custom =
            format_pairing_uri_v3_with_domain(CUSTOM_DOMAIN, &payload).expect("custom uri");
        assert!(uri_custom.expose_uri().starts_with("acme-pair://v3#"));
        assert!(parse_pairing_uri_v3(uri_custom.expose_uri()).is_err());
        assert_eq!(
            parse_pairing_uri_v3_with_domain(CUSTOM_DOMAIN, uri_custom.expose_uri())
                .expect("parse custom uri"),
            payload
        );

        let j_nonce = hex::encode([0x01; 16]);
        let h_nonce = hex::encode([0x02; 16]);
        let default_jmac = compute_joiner_proof_mac(
            &sid,
            &peer_a.peer_id(),
            &peer_b.peer_id(),
            &j_nonce,
            &secret,
        );
        let custom_jmac = compute_joiner_proof_mac_with_domain(
            CUSTOM_DOMAIN,
            &sid,
            &peer_a.peer_id(),
            &peer_b.peer_id(),
            &j_nonce,
            &secret,
        );
        assert_ne!(default_jmac, custom_jmac);
        assert!(!verify_joiner_proof_mac_ct(
            &sid,
            &peer_a.peer_id(),
            &peer_b.peer_id(),
            &j_nonce,
            &secret,
            &custom_jmac
        ));
        assert!(verify_joiner_proof_mac_ct_with_domain(
            CUSTOM_DOMAIN,
            &sid,
            &peer_a.peer_id(),
            &peer_b.peer_id(),
            &j_nonce,
            &secret,
            &custom_jmac
        ));

        let custom_hmac = compute_host_proof_mac_with_domain(
            CUSTOM_DOMAIN,
            &sid,
            &peer_a.peer_id(),
            &peer_b.peer_id(),
            &j_nonce,
            &h_nonce,
            &secret,
        );
        assert!(!verify_host_proof_mac_ct(
            &sid,
            &peer_a.peer_id(),
            &peer_b.peer_id(),
            &j_nonce,
            &h_nonce,
            &secret,
            &custom_hmac
        ));

        let mut mgr_custom = PairV3SessionManager::<String>::with_domain(CUSTOM_DOMAIN);
        mgr_custom
            .create_session(
                PairV3SessionConfig {
                    session_id: sid.clone(),
                    host_peer_id: peer_a.peer_id(),
                    ephemeral_secret: Zeroizing::new(secret),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    can_enroll_ephemeral: false,
                    allowed_projects: vec![],
                    cert_ttl_ms: 60_000,
                    label_override: None,
                    ttl_ms: 60_000,
                },
                now_ms,
            )
            .expect("create session");
        let default_req = PairV3JoinRequest {
            version: PAIRING_V3_VERSION,
            session_id: sid.clone(),
            joiner_peer_id: peer_b.peer_id(),
            joiner_label: None,
            joiner_nonce_hex: j_nonce.clone(),
            proof_mac_hex: default_jmac,
        };
        assert!(
            mgr_custom
                .accept_join_request(
                    &default_req,
                    &peer_b.peer_id(),
                    h_nonce.clone(),
                    now_ms + 10
                )
                .is_err()
        );
        let custom_req = PairV3JoinRequest {
            proof_mac_hex: custom_jmac,
            ..default_req
        };
        mgr_custom
            .accept_join_request(&custom_req, &peer_b.peer_id(), h_nonce, now_ms + 20)
            .expect("custom mac accepted by custom manager");

        // 4. SPAKE2 domain isolation.
        let slot_id = "0123456789abcdef0123456789abcdef";
        let (h_def, pa_def) =
            Spake2Host::start_with_entropy(slot_id, "482917", [0x11; 64]).unwrap();
        let (j_def, pb_def) =
            Spake2Joiner::start_with_entropy(slot_id, "482917", [0x22; 64]).unwrap();
        let k_def = h_def.derive_keys(&pb_def).unwrap();
        assert_eq!(
            k_def.session_key,
            j_def.finish(&pa_def).unwrap().session_key
        );

        let (h_cus, pa_cus) =
            Spake2Host::start_with_entropy_and_domain(CUSTOM_DOMAIN, slot_id, "482917", [0x11; 64])
                .unwrap();
        let (j_cus, pb_cus) = Spake2Joiner::start_with_entropy_and_domain(
            CUSTOM_DOMAIN,
            slot_id,
            "482917",
            [0x22; 64],
        )
        .unwrap();
        let k_cus = h_cus.derive_keys(&pb_cus).unwrap();
        assert_eq!(
            k_cus.session_key,
            j_cus.finish(&pa_cus).unwrap().session_key
        );
        assert_ne!(pa_def, pa_cus);
        assert_ne!(k_def.session_key, k_cus.session_key);
        assert_ne!(k_def.transcript_hash, k_cus.transcript_hash);

        let proof_cus = PairIdentityProof::sign_with_domain(
            CUSTOM_DOMAIN,
            PairRole::Host,
            peer_a.peer_id(),
            &peer_a,
            "ab".repeat(32),
            &k_cus.transcript_hash,
        );
        assert!(
            proof_cus
                .verify(PairRole::Host, &k_cus.transcript_hash)
                .is_err()
        );
        proof_cus
            .verify_with_domain(CUSTOM_DOMAIN, PairRole::Host, &k_cus.transcript_hash)
            .expect("custom proof valid");
        let frame_cus = seal_pair_confirm_frame_with_nonce_and_domain(
            CUSTOM_DOMAIN,
            slot_id,
            PairRole::Host,
            &k_cus,
            &proof_cus,
            [0x09; 12],
        )
        .expect("seal custom confirm frame");
        assert!(open_pair_confirm_frame(slot_id, PairRole::Host, &k_cus, &frame_cus).is_err());
        open_pair_confirm_frame_with_domain(
            CUSTOM_DOMAIN,
            slot_id,
            PairRole::Host,
            &k_cus,
            &frame_cus,
        )
        .expect("open custom confirm frame");

        // 5. WebAuthn challenge domain isolation.
        let digest = sha256(b"approval-payload");
        assert_ne!(
            compute_webauthn_approval_challenge(&digest),
            compute_webauthn_approval_challenge_with_domain(CUSTOM_DOMAIN, &digest)
        );
        assert_ne!(
            compute_webauthn_approval_challenge_b64url(&digest),
            compute_webauthn_approval_challenge_b64url_with_domain(CUSTOM_DOMAIN, &digest)
        );

        // 6. Rendezvous v2 slot/mailbox/AEAD/signing domain isolation.
        let rv_key = MeshRendezvousKey::from_bytes([0x77; 32]);
        let ca_hex = ca.public_key_hex();
        assert_ne!(
            derive_contact_slot_id(&rv_key, &ca_hex, &peer_a.peer_id()).unwrap(),
            derive_contact_slot_id_with_domain(CUSTOM_DOMAIN, &rv_key, &ca_hex, &peer_a.peer_id())
                .unwrap()
        );
        assert_ne!(
            derive_contact_aead_key(&rv_key, &ca_hex, &peer_a.peer_id()).unwrap(),
            derive_contact_aead_key_with_domain(CUSTOM_DOMAIN, &rv_key, &ca_hex, &peer_a.peer_id())
                .unwrap()
        );
        assert_ne!(
            derive_contact_slot_writer_seed(&peer_a.secret_bytes()),
            derive_contact_slot_writer_seed_with_domain(CUSTOM_DOMAIN, &peer_a.secret_bytes())
        );
        assert_ne!(
            derive_note_mailbox_id(&rv_key, &ca_hex, &peer_b.peer_id()).unwrap(),
            derive_note_mailbox_id_with_domain(CUSTOM_DOMAIN, &rv_key, &ca_hex, &peer_b.peer_id())
                .unwrap()
        );
        assert_ne!(
            derive_note_aead_key(&rv_key, &ca_hex, &peer_b.peer_id()).unwrap(),
            derive_note_aead_key_with_domain(CUSTOM_DOMAIN, &rv_key, &ca_hex, &peer_b.peer_id())
                .unwrap()
        );

        let writer_cus = Ed25519KeyPair::from_secret_bytes(
            &derive_contact_slot_writer_seed_with_domain(CUSTOM_DOMAIN, &peer_a.secret_bytes()),
        );
        let card_cus = sign_contact_card_with_domain(
            CUSTOM_DOMAIN,
            ContactCard {
                version: RENDEZVOUS_V2_VERSION,
                peer_id: peer_a.peer_id(),
                direct_addrs: vec![],
                relay_url: Some("https://relay.example.com".to_owned()),
                ts_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                signature_hex: String::new(),
            },
            &peer_a,
        )
        .unwrap();
        let sealed_card_cus = seal_contact_card_with_domain(
            CUSTOM_DOMAIN,
            &rv_key,
            &ca_hex,
            &card_cus,
            &writer_cus.public_key_hex(),
            &writer_cus,
            now_ms,
            60_000,
            [0x15; 12],
        )
        .unwrap();
        assert!(verify_sealed_contact_write_signature(&sealed_card_cus, &verifier).is_err());
        verify_sealed_contact_write_signature_with_domain(
            CUSTOM_DOMAIN,
            &sealed_card_cus,
            &verifier,
        )
        .expect("custom write sig valid");
        assert!(
            open_and_verify_contact_card(
                &rv_key,
                &ca_hex,
                &peer_a.peer_id(),
                &sealed_card_cus,
                now_ms + 1_000,
                &verifier,
            )
            .is_err()
        );
        open_and_verify_contact_card_with_domain(
            CUSTOM_DOMAIN,
            &rv_key,
            &ca_hex,
            &peer_a.peer_id(),
            &sealed_card_cus,
            now_ms + 1_000,
            &verifier,
        )
        .expect("custom card opens under custom domain");

        let note_cus = sign_offline_note_with_domain(
            CUSTOM_DOMAIN,
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-cus-1".to_owned(),
                sender_peer: peer_a.peer_id(),
                recipient_peer: peer_b.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OpaqueNotePayload(b"custom-domain-note".to_vec()),
                signature_hex: String::new(),
            },
            &peer_a,
        )
        .unwrap();
        let sealed_note_cus = seal_offline_note_with_domain(
            CUSTOM_DOMAIN,
            &rv_key,
            &ca_hex,
            &note_cus,
            60_000,
            [0x16; 12],
        )
        .unwrap();
        assert!(
            open_and_verify_offline_note::<OpaqueNotePayload>(
                &rv_key,
                &ca_hex,
                &peer_b.peer_id(),
                &sealed_note_cus,
                now_ms + 1_000,
                &verifier,
            )
            .is_err()
        );
        open_and_verify_offline_note_with_domain::<OpaqueNotePayload>(
            CUSTOM_DOMAIN,
            &rv_key,
            &ca_hex,
            &peer_b.peer_id(),
            &sealed_note_cus,
            now_ms + 1_000,
            &verifier,
        )
        .expect("custom note opens under custom domain");
    }
}
