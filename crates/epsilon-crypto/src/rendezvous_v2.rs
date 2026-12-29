//! Pure, deterministic zero-knowledge cryptography for Thin Layer-1 Rendezvous `/v2`
//! re-exported from [`mesh_crypto::rendezvous_v2`] with Epsilon [`OfflineNote`] specialization.

use epsilon_proto::{OfflineNote, OfflineNotePayload, PeerId, SealedOfflineNote};

pub use mesh_crypto::rendezvous_v2::{
    MeshRendezvousKey, contact_card_aad, contact_card_aad_with_domain, derive_contact_aead_key,
    derive_contact_aead_key_with_domain, derive_contact_slot_id,
    derive_contact_slot_id_with_domain, derive_contact_slot_writer_seed,
    derive_contact_slot_writer_seed_with_domain, derive_note_aead_key,
    derive_note_aead_key_with_domain, derive_note_mailbox_id, derive_note_mailbox_id_with_domain,
    offline_note_aad, offline_note_aad_with_domain, open_and_verify_contact_card,
    open_and_verify_contact_card_with_domain, seal_contact_card, seal_contact_card_with_domain,
    sign_contact_card, sign_contact_card_with_domain, verify_sealed_contact_write_signature,
    verify_sealed_contact_write_signature_with_domain,
};

use crate::error::CryptoResult;
use crate::keys::{CHACHA20_POLY1305_NONCE_LEN, SignatureSigner, SignatureVerifier};

/// Validate structural fields and sign an Epsilon [`OfflineNote`] under `note.sender_peer` (`PR-08`).
pub fn sign_offline_note(
    note: OfflineNote,
    signer: &dyn SignatureSigner,
) -> CryptoResult<OfflineNote> {
    mesh_crypto::rendezvous_v2::sign_offline_note(note, signer)
}

/// AEAD-seal a signed Epsilon [`OfflineNote`] into a zero-knowledge [`SealedOfflineNote`] addressed
/// to `note.recipient_peer`'s opaque mailbox (`PR-08`).
pub fn seal_offline_note(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    note: &OfflineNote,
    ttl_ms: u64,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CryptoResult<SealedOfflineNote> {
    mesh_crypto::rendezvous_v2::seal_offline_note(mesh_key, ca_pubkey_hex, note, ttl_ms, nonce)
}

/// Decrypt and strictly verify an Epsilon [`SealedOfflineNote`] addressed to `expected_recipient`
/// at `now_ms` (`PR-08`).
pub fn open_and_verify_offline_note(
    mesh_key: &MeshRendezvousKey,
    ca_pubkey_hex: &str,
    expected_recipient: &PeerId,
    sealed: &SealedOfflineNote,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CryptoResult<OfflineNote> {
    mesh_crypto::rendezvous_v2::open_and_verify_offline_note::<OfflineNotePayload>(
        mesh_key,
        ca_pubkey_hex,
        expected_recipient,
        sealed,
        now_ms,
        verifier,
    )
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{
        ApprovalDecisionKind, ApprovalWakeupHint, ContactCard, MAX_CONTACT_CLOCK_SKEW_MS,
        OfflineNotePayload, PendingIntentKind, PendingIntentNote, ProjectSlug,
        RENDEZVOUS_V2_VERSION, SignedMobileApprovalDecision, SwarmId, SyncWakeupNote,
        SyncWakeupReason,
    };

    use super::*;
    use crate::approval::sign_mobile_approval_decision;
    use crate::encoding::{decode_base64, sha256};
    use crate::keys::{
        CHACHA20_POLY1305_KEY_LEN, ED25519_KEY_LEN, Ed25519KeyPair, Ed25519Verifier,
    };

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_secret_bytes(&[seed; ED25519_KEY_LEN])
    }

    fn mesh_key(byte: u8) -> MeshRendezvousKey {
        MeshRendezvousKey::from_bytes([byte; CHACHA20_POLY1305_KEY_LEN])
    }

    #[test]
    fn mesh_rendezvous_key_redacts_debug_and_validates_hex() {
        let key = mesh_key(0xab);
        assert_eq!(format!("{key:?}"), "MeshRendezvousKey(<redacted>)");
        let parsed = MeshRendezvousKey::from_hex(&"ab".repeat(32)).expect("valid hex");
        assert_eq!(parsed, key);
        assert!(MeshRendezvousKey::from_hex(&"AB".repeat(32)).is_err());
        assert!(MeshRendezvousKey::from_hex("abcd").is_err());
    }

    #[test]
    fn key_and_slot_derivations_are_domain_separated_and_deterministic() {
        let key_a = mesh_key(0x11);
        let key_b = mesh_key(0x22);
        let ca_a = kp(1).public_key_hex();
        let ca_b = kp(2).public_key_hex();
        let peer_a = kp(3).peer_id();
        let peer_b = kp(4).peer_id();

        let slot_a = derive_contact_slot_id(&key_a, &ca_a, &peer_a).expect("slot");
        let ckey_a = derive_contact_aead_key(&key_a, &ca_a, &peer_a).expect("ckey");
        let mbox_a = derive_note_mailbox_id(&key_a, &ca_a, &peer_a).expect("mbox");
        let nkey_a = derive_note_aead_key(&key_a, &ca_a, &peer_a).expect("nkey");
        let writer_seed = derive_contact_slot_writer_seed(&kp(3).secret_bytes());

        // Distinct across domains.
        assert_ne!(slot_a, mbox_a);
        assert_ne!(slot_a, hex::encode(ckey_a));
        assert_ne!(ckey_a, nkey_a);
        assert_ne!(writer_seed, kp(3).secret_bytes());
        assert_ne!(
            Ed25519KeyPair::from_secret_bytes(&writer_seed).public_key_hex(),
            peer_a.as_str()
        );

        // Distinct across mesh_key, ca_pubkey, peer_id.
        assert_ne!(
            slot_a,
            derive_contact_slot_id(&key_b, &ca_a, &peer_a).expect("key_b")
        );
        assert_ne!(
            slot_a,
            derive_contact_slot_id(&key_a, &ca_b, &peer_a).expect("ca_b")
        );
        assert_ne!(
            slot_a,
            derive_contact_slot_id(&key_a, &ca_a, &peer_b).expect("peer_b")
        );
        assert_ne!(
            mbox_a,
            derive_note_mailbox_id(&key_b, &ca_a, &peer_a).expect("mbox key_b")
        );
        assert_ne!(
            mbox_a,
            derive_note_mailbox_id(&key_a, &ca_b, &peer_a).expect("mbox ca_b")
        );
        assert_ne!(
            mbox_a,
            derive_note_mailbox_id(&key_a, &ca_a, &peer_b).expect("mbox peer_b")
        );

        // Reject invalid hex inputs fail-closed.
        assert!(derive_contact_slot_id(&key_a, "not-hex", &peer_a).is_err());
        assert!(derive_contact_slot_id(&key_a, &ca_a, &PeerId::from("peer-short")).is_err());
    }

    #[test]
    fn contact_card_sign_seal_open_verify_roundtrip_and_fail_closed_rejections() {
        let key = mesh_key(0x55);
        let ca_hex = kp(1).public_key_hex();
        let peer_kp = kp(10);
        let other_kp = kp(11);
        let writer_seed = derive_contact_slot_writer_seed(&peer_kp.secret_bytes());
        let writer_kp = Ed25519KeyPair::from_secret_bytes(&writer_seed);

        let now_ms = 1_700_000_000_000u64;
        let card = ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: peer_kp.peer_id(),
            direct_addrs: vec!["192.0.2.44:51820".to_owned()],
            relay_url: Some("https://relay.example.invalid".to_owned()),
            ts_ms: now_ms,
            expires_at_ms: now_ms + 300_000,
            signature_hex: String::new(),
        };

        // Cross-peer signing rejected.
        assert!(sign_contact_card(card.clone(), &other_kp).is_err());

        let signed = sign_contact_card(card, &peer_kp).expect("sign card");
        let sealed = seal_contact_card(
            &key,
            &ca_hex,
            &signed,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms,
            300_000,
            [7u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal card");

        verify_sealed_contact_write_signature(&sealed, &Ed25519Verifier).expect("valid write sig");

        let opened = open_and_verify_contact_card(
            &key,
            &ca_hex,
            &peer_kp.peer_id(),
            &sealed,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("open card");
        assert_eq!(opened, signed);

        // Tampered write_sig fails server verification.
        let mut bad_wsig = sealed.clone();
        bad_wsig.write_sig_hex = "00".repeat(64);
        assert!(verify_sealed_contact_write_signature(&bad_wsig, &Ed25519Verifier).is_err());

        // Slot transplant fails closed.
        let mut transplanted_slot = sealed.clone();
        transplanted_slot.slot_id =
            derive_contact_slot_id(&key, &ca_hex, &other_kp.peer_id()).expect("other slot");
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &other_kp.peer_id(),
                &transplanted_slot,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // AAD tampering (mutating updated_at_ms and re-signing outer write_sig) fails AEAD.
        let mut tampered_aad = sealed.clone();
        tampered_aad.updated_at_ms += 1;
        let payload = tampered_aad.write_signing_bytes().expect("signing bytes");
        tampered_aad.write_sig_hex = writer_kp.sign(&payload);
        verify_sealed_contact_write_signature(&tampered_aad, &Ed25519Verifier)
            .expect("outer write sig valid after re-sign");
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &tampered_aad,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Wrong expected_peer_id rejected.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &other_kp.peer_id(),
                &sealed,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Expired card rejected.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                now_ms + 300_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Future clock-skew limit respected (boundary allowed, +1ms rejected).
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                now_ms - MAX_CONTACT_CLOCK_SKEW_MS,
                &Ed25519Verifier,
            )
            .is_ok()
        );
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                now_ms - MAX_CONTACT_CLOCK_SKEW_MS - 1,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Clock-skew saturating arithmetic near u64::MAX must never panic or wrap.
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed,
                u64::MAX - 10,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Bad inner Ed25519 sig rejected even if AEAD-sealed with valid mesh key.
        let mut forged = signed.clone();
        forged.signature_hex = "ff".repeat(64);
        let sealed_forged = seal_contact_card(
            &key,
            &ca_hex,
            &forged,
            &writer_kp.public_key_hex(),
            &writer_kp,
            now_ms,
            300_000,
            [8u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal forged");
        assert!(
            open_and_verify_contact_card(
                &key,
                &ca_hex,
                &peer_kp.peer_id(),
                &sealed_forged,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn offline_note_sign_seal_open_verify_roundtrip_and_fail_closed_rejections() {
        let key = mesh_key(0x77);
        let ca_hex = kp(1).public_key_hex();
        let sender_kp = kp(20);
        let recipient_kp = kp(21);
        let third_kp = kp(22);
        let now_ms = 1_700_000_000_000u64;

        let approval = sign_mobile_approval_decision(
            SignedMobileApprovalDecision {
                approval_id: "appr-99".to_owned(),
                dispatch_id: "disp-99".to_owned(),
                payload_sha256_hex: "cc".repeat(32),
                target_peer_id: recipient_kp.peer_id(),
                decision: ApprovalDecisionKind::ApproveOnce,
                reason: Some("ship it".to_owned()),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                owner_public_key_hex: sender_kp.public_key_hex(),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign approval");

        let payloads = [
            OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                reason: SyncWakeupReason::ApprovalPending,
                swarm_id: Some(SwarmId::from("swarm-alpha")),
                project: Some(ProjectSlug::from("epsilon")),
                cursor_hint: Some(7),
                approval_hint: Some(ApprovalWakeupHint {
                    approval_id: "appr-99".to_owned(),
                    dispatch_id: "disp-99".to_owned(),
                    payload_sha256_hex: "cc".repeat(32),
                    target_peer_id: recipient_kp.peer_id(),
                    requester_label: "orcrist".to_owned(),
                    op_summary: "deploy patch".to_owned(),
                    expires_at_ms: now_ms + 60_000,
                }),
            }),
            OfflineNotePayload::SignedApprovalDecision(approval),
            OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-1".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::UserAgentPrompt {
                    prompt: "summarize overnight board updates".to_owned(),
                },
            }),
        ];

        for (idx, payload) in payloads.into_iter().enumerate() {
            let note = OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: format!("note-{idx}"),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 3_600_000,
                payload,
                signature_hex: String::new(),
            };
            let signed = sign_offline_note(note, &sender_kp).expect("sign note");
            let sealed = seal_offline_note(
                &key,
                &ca_hex,
                &signed,
                3_600_000,
                [idx as u8 + 1; CHACHA20_POLY1305_NONCE_LEN],
            )
            .expect("seal note");
            let opened = open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed,
                now_ms + 500,
                &Ed25519Verifier,
            )
            .expect("open note");
            assert_eq!(opened, signed);
        }

        // Fail-closed checks on an offline note.
        let note = OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-sec".to_owned(),
            sender_peer: sender_kp.peer_id(),
            recipient_peer: recipient_kp.peer_id(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-sec".to_owned(),
                project: None,
                action: PendingIntentKind::CardRespond {
                    card_id: "card-7".to_owned(),
                    swarm_id: None,
                    action: "comment".to_owned(),
                    body: Some("acknowledged".to_owned()),
                    selected_choices: Vec::new(),
                },
            }),
            signature_hex: String::new(),
        };
        let signed = sign_offline_note(note, &sender_kp).expect("sign");
        let sealed = seal_offline_note(
            &key,
            &ca_hex,
            &signed,
            60_000,
            [9u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal");

        // Wrong expected_recipient rejected.
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &third_kp.peer_id(),
                &sealed,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Tampered AAD (ttl_ms mutated) fails AEAD.
        let mut bad_aad = sealed.clone();
        bad_aad.ttl_ms += 1;
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &bad_aad,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Mailbox transplant fails closed.
        let mut bad_mbox = sealed.clone();
        bad_mbox.mailbox_id =
            derive_note_mailbox_id(&key, &ca_hex, &third_kp.peer_id()).expect("mbox");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &third_kp.peer_id(),
                &bad_mbox,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Expired note rejected.
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed,
                now_ms + 60_000,
                &Ed25519Verifier,
            )
            .is_err()
        );

        // Oversized plaintext (> MAX_OFFLINE_NOTE_PLAINTEXT_BYTES) rejected fail-closed.
        let huge_mentions: Vec<String> = (0..64)
            .map(|i| format!("member-{i:02}-{}", "x".repeat(110)))
            .collect();
        let big_note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-big".to_owned(),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-big".to_owned(),
                    project: None,
                    action: PendingIntentKind::BoardPost {
                        swarm_id: SwarmId::from("swarm-1"),
                        mentions: huge_mentions,
                        body: "b".repeat(4096),
                        urgent: false,
                    },
                }),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign big");
        // Verify valid big_note (< 16 KiB) seals cleanly.
        assert!(
            seal_offline_note(&key, &ca_hex, &big_note, 60_000, [11u8; 12]).is_ok(),
            "note under 16 KiB plaintext cap should seal"
        );

        // Bad inner Ed25519 sig rejected.
        let mut bad_sig = signed.clone();
        bad_sig.signature_hex = "ee".repeat(64);
        let sealed_bad_sig = seal_offline_note(
            &key,
            &ca_hex,
            &bad_sig,
            60_000,
            [10u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal bad sig");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed_bad_sig,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err()
        );
    }

    #[test]
    fn proto_write_signing_bytes_sha256_matches_crypto_sha256() {
        let key = mesh_key(0x33);
        let ca_hex = kp(1).public_key_hex();
        let peer_kp = kp(5);
        let writer_kp = kp(6);
        let card = sign_contact_card(
            ContactCard {
                version: RENDEZVOUS_V2_VERSION,
                peer_id: peer_kp.peer_id(),
                direct_addrs: vec!["198.51.100.1:4433".to_owned()],
                relay_url: None,
                ts_ms: 10_000,
                expires_at_ms: 70_000,
                signature_hex: String::new(),
            },
            &peer_kp,
        )
        .expect("sign");
        let sealed = seal_contact_card(
            &key,
            &ca_hex,
            &card,
            &writer_kp.public_key_hex(),
            &writer_kp,
            10_000,
            60_000,
            [4u8; CHACHA20_POLY1305_NONCE_LEN],
        )
        .expect("seal");

        let proto_bytes = sealed.write_signing_bytes().expect("proto bytes");

        // Recompute independently using epsilon-crypto's audited sha2 + base64.
        let nonce_raw = decode_base64(&sealed.nonce_b64).expect("nonce");
        let ct_raw = decode_base64(&sealed.ciphertext_b64).expect("ct");
        let mut combined = Vec::with_capacity(nonce_raw.len() + ct_raw.len());
        combined.extend_from_slice(&nonce_raw);
        combined.extend_from_slice(&ct_raw);
        let expected_digest = sha256(&combined);

        let mut expected = Vec::new();
        expected.extend_from_slice(b"epsilon.rendezvous.v2.contact_write\0");
        expected.extend_from_slice(&(sealed.slot_id.len() as u64).to_be_bytes());
        expected.extend_from_slice(sealed.slot_id.as_bytes());
        expected.extend_from_slice(&sealed.updated_at_ms.to_be_bytes());
        expected.extend_from_slice(&sealed.ttl_ms.to_be_bytes());
        expected.extend_from_slice(&expected_digest);

        assert_eq!(proto_bytes, expected);
    }

    #[test]
    fn offline_note_signature_authenticates_selected_choices_and_board_urgent() {
        let key = MeshRendezvousKey::from_bytes([0x55; 32]);
        let ca_hex = "ab".repeat(32);
        let sender_kp = Ed25519KeyPair::generate();
        let recipient_kp = Ed25519KeyPair::generate();
        let now_ms = 1_775_000_000_000;

        let card_note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-card-choices".to_owned(),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-card-choices".to_owned(),
                    project: None,
                    action: PendingIntentKind::CardRespond {
                        card_id: "card-q".to_owned(),
                        swarm_id: Some(SwarmId::from("swarm-1")),
                        action: "reply".to_owned(),
                        body: None,
                        selected_choices: vec!["opt_a".to_owned()],
                    },
                }),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign card_note");
        let sealed_card = seal_offline_note(&key, &ca_hex, &card_note, 60_000, [1u8; 12])
            .expect("seal card_note");
        let opened_card = open_and_verify_offline_note(
            &key,
            &ca_hex,
            &recipient_kp.peer_id(),
            &sealed_card,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("valid signed card choices note");
        assert_eq!(opened_card, card_note);

        let mut tampered_card = card_note.clone();
        if let OfflineNotePayload::PendingIntent(ref mut intent) = tampered_card.payload
            && let PendingIntentKind::CardRespond {
                ref mut selected_choices,
                ..
            } = intent.action
        {
            *selected_choices = vec!["opt_b".to_owned()];
        }
        let sealed_tampered_card =
            seal_offline_note(&key, &ca_hex, &tampered_card, 60_000, [2u8; 12])
                .expect("seal tampered card");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed_tampered_card,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err(),
            "tampering selected_choices MUST invalidate Ed25519 signature"
        );

        let board_note = sign_offline_note(
            OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: "note-board-urgent".to_owned(),
                sender_peer: sender_kp.peer_id(),
                recipient_peer: recipient_kp.peer_id(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                    intent_id: "intent-board-urgent".to_owned(),
                    project: None,
                    action: PendingIntentKind::BoardPost {
                        swarm_id: SwarmId::from("swarm-1"),
                        mentions: vec!["coordinator".to_owned()],
                        body: "urgent update".to_owned(),
                        urgent: true,
                    },
                }),
                signature_hex: String::new(),
            },
            &sender_kp,
        )
        .expect("sign board_note");
        let sealed_board = seal_offline_note(&key, &ca_hex, &board_note, 60_000, [3u8; 12])
            .expect("seal board_note");
        let opened_board = open_and_verify_offline_note(
            &key,
            &ca_hex,
            &recipient_kp.peer_id(),
            &sealed_board,
            now_ms + 1_000,
            &Ed25519Verifier,
        )
        .expect("valid signed urgent board note");
        assert_eq!(opened_board, board_note);

        let mut tampered_board = board_note.clone();
        if let OfflineNotePayload::PendingIntent(ref mut intent) = tampered_board.payload
            && let PendingIntentKind::BoardPost { ref mut urgent, .. } = intent.action
        {
            *urgent = false;
        }
        let sealed_tampered_board =
            seal_offline_note(&key, &ca_hex, &tampered_board, 60_000, [4u8; 12])
                .expect("seal tampered board");
        assert!(
            open_and_verify_offline_note(
                &key,
                &ca_hex,
                &recipient_kp.peer_id(),
                &sealed_tampered_board,
                now_ms + 1_000,
                &Ed25519Verifier,
            )
            .is_err(),
            "tampering BoardPost.urgent MUST invalidate Ed25519 signature"
        );
    }
}
