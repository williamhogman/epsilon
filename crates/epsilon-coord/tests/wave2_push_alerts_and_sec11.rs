//! Integration tests for ADR 0029 Wave 2 in `epsilon-coord`:
//! - `PushAlertPlaintextV1` sealing/opening with Ed25519 sender signature verification,
//! - `SEC-11` `Sealed` project redaction at BOTH seal-time and decrypt-time (normalized case, `\`,
//!   `.`, fail-closed `..`, and `:`, `/`, `.` scope delimiters),
//! - Forged coordinator alert and expired alert fail-closed rejection,
//! - `CommandAckV1` serialization & `deny_unknown_fields`.

use std::collections::BTreeSet;

use epsilon_coord::{
    CommandAckStatus, CommandAckV1, PUSH_ALERT_VERSION, PushAlertAction, PushAlertKind,
    PushAlertPlaintextV1, SEALED_PUSH_BODY, SEALED_PUSH_TITLE, open_epsilon_push_alert,
    seal_epsilon_push_alert, seal_epsilon_push_alert_with_nonce,
};
use epsilon_crypto::push::{
    derive_mesh_push_secret, derive_push_aead_key, derive_push_collapse_tag, derive_push_topic_id,
    open_push_envelope, seal_push_envelope_with_nonce,
};
use epsilon_crypto::{ED25519_KEY_LEN, Ed25519KeyPair};
use epsilon_proto::{PeerId, ProjectSlug};

fn sample_alert(
    daemon: &Ed25519KeyPair,
    project_slug: Option<&str>,
    tree_path: Option<&str>,
    swarm_id: Option<&str>,
    project_sealed: bool,
    now_ms: u64,
) -> PushAlertPlaintextV1 {
    PushAlertPlaintextV1 {
        v: PUSH_ALERT_VERSION,
        event_id: "ev-001".to_owned(),
        dedup_key: "appr-001".to_owned(),
        action: PushAlertAction::Notify,
        kind: PushAlertKind::Approval,
        project_sealed,
        project_slug: project_slug.map(ProjectSlug::from),
        tree_path: tree_path.map(str::to_owned),
        title: "Approve production deploy for secret-corp".to_owned(),
        subtitle: Some("secret-corp / worker-1".to_owned()),
        body: "Run terraform apply on prod-db".to_owned(),
        badge_count: 3,
        node_peer_id: PeerId::from(daemon.public_key_hex()),
        swarm_id: swarm_id.map(str::to_owned),
        card_id: Some("card-42".to_owned()),
        approval_id: Some("appr-42".to_owned()),
        snapshot_seq: 99,
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 300_000,
        sender_pubkey_hex: daemon.public_key_hex(),
        sender_sig_ed25519: String::new(),
    }
}

#[test]
fn push_alert_roundtrip_and_forged_or_expired_rejections() {
    let push_secret = derive_mesh_push_secret(&[0x44; 32]);
    let topic = derive_push_topic_id(&push_secret, "iphone-1").unwrap();
    let aead_key = derive_push_aead_key(&push_secret, "iphone-1", 1).unwrap();
    let collapse = derive_push_collapse_tag(&push_secret, &topic, "appr-001").unwrap();
    let daemon = Ed25519KeyPair::from_secret_bytes(&[0x51; ED25519_KEY_LEN]);
    let attacker = Ed25519KeyPair::from_secret_bytes(&[0x52; ED25519_KEY_LEN]);
    let now_ms = 1_750_000_000_000u64;
    let sealed_set = BTreeSet::from([ProjectSlug::from("secret-corp")]);

    let alert = sample_alert(
        &daemon,
        Some("public-proj"),
        Some("/public-proj/worker-1"),
        Some("swarm-public"),
        false,
        now_ms,
    );
    let env = seal_epsilon_push_alert(
        &alert,
        &topic,
        1,
        &collapse,
        &aead_key,
        &daemon,
        &sealed_set,
    )
    .expect("seal public alert");

    let opened = open_epsilon_push_alert(
        &env,
        &aead_key,
        &[daemon.public_key_hex()],
        Some(&sealed_set),
        now_ms + 1_000,
    )
    .expect("open public alert");
    assert!(!opened.project_sealed);
    assert_eq!(opened.title, alert.title);
    assert_eq!(opened.body, alert.body);
    assert_eq!(opened.badge_count, 3);

    // Expired alert rejected fail-closed.
    assert!(
        open_epsilon_push_alert(
            &env,
            &aead_key,
            &[daemon.public_key_hex()],
            Some(&sealed_set),
            alert.expires_at_ms,
        )
        .is_err()
    );

    // Unpinned / hostile coordinator sender rejected fail-closed.
    let forged = seal_epsilon_push_alert(
        &alert,
        &topic,
        1,
        &collapse,
        &aead_key,
        &attacker,
        &sealed_set,
    )
    .expect("attacker seals");
    assert!(
        open_epsilon_push_alert(
            &forged,
            &aead_key,
            &[daemon.public_key_hex()],
            Some(&sealed_set),
            now_ms + 1_000,
        )
        .is_err()
    );
}

#[test]
fn sec11_sealed_redaction_enforced_at_both_seal_time_and_decrypt_time() {
    let push_secret = derive_mesh_push_secret(&[0x45; 32]);
    let topic = derive_push_topic_id(&push_secret, "iphone-1").unwrap();
    let aead_key = derive_push_aead_key(&push_secret, "iphone-1", 2).unwrap();
    let collapse = derive_push_collapse_tag(&push_secret, &topic, "appr-sealed").unwrap();
    let daemon = Ed25519KeyPair::from_secret_bytes(&[0x53; ED25519_KEY_LEN]);
    let now_ms = 1_750_000_000_000u64;
    let sealed_set = BTreeSet::from([ProjectSlug::from("secret-corp")]);

    // 1. Seal-time redaction: normalized case, backslash, `./`, `..`, and `project:` / `swarm.` scopes
    //    must all redact BEFORE encryption so sensitive strings NEVER enter ciphertext!
    let cases = [
        (Some("SECRET-CORP"), None, None, false),
        (None, Some(r"\.\Secret-Corp\worker"), None, false),
        (None, Some("/public/../escape"), None, false),
        (None, None, Some("project:SECRET-CORP:main"), false),
        (None, None, Some("swarm.secret-corp.w1"), false),
        (Some("public-proj"), None, None, true),
    ];
    for (idx, (slug, path, swarm, flag)) in cases.iter().enumerate() {
        let alert = sample_alert(&daemon, *slug, *path, *swarm, *flag, now_ms);
        let env = seal_epsilon_push_alert_with_nonce(
            &alert,
            &topic,
            2,
            &collapse,
            &aead_key,
            &daemon,
            &sealed_set,
            &[idx as u8 + 1; 12],
        )
        .expect("seal sealed alert");

        // Inspect raw decrypted inner JSON BEFORE open_epsilon_push_alert's decrypt-time guard:
        // verify sensitive title/subtitle/body NEVER entered the ciphertext!
        let raw_opened =
            open_push_envelope(&env, &aead_key, &[daemon.public_key_hex()], now_ms + 5)
                .expect("raw open");
        let raw_str = String::from_utf8(raw_opened.payload).unwrap();
        assert!(
            !raw_str.contains("terraform") && !raw_str.contains("secret-corp"),
            "case {idx}: sealed plaintext MUST NOT enter ciphertext: {raw_str}"
        );

        let opened = open_epsilon_push_alert(
            &env,
            &aead_key,
            &[daemon.public_key_hex()],
            Some(&sealed_set),
            now_ms + 5,
        )
        .expect("open sealed alert");
        assert!(opened.project_sealed);
        assert_eq!(opened.title, SEALED_PUSH_TITLE);
        assert_eq!(opened.subtitle, None);
        assert_eq!(opened.body, SEALED_PUSH_BODY);
        assert_eq!(opened.project_slug, None);
        assert_eq!(opened.tree_path, None);
    }

    // 2. Decrypt-time defense-in-depth: simulate a buggy daemon that set `project_sealed: true`
    //    (or sent an unredacted alert for a locally sealed project) WITHOUT redacting before sealing.
    let mut buggy_alert = sample_alert(
        &daemon,
        Some("secret-corp"),
        Some("/secret-corp/worker"),
        None,
        true,
        now_ms,
    );
    buggy_alert.sender_sig_ed25519 = daemon.sign_bytes(&buggy_alert.canonical_bytes());
    let buggy_json = serde_json::to_vec(&buggy_alert).unwrap();
    let buggy_env = seal_push_envelope_with_nonce(
        &topic,
        2,
        buggy_alert.expires_at_ms,
        &collapse,
        &buggy_json,
        &aead_key,
        &daemon,
        &[0x99; 12],
    )
    .expect("seal buggy unredacted envelope");

    // Even with `sealed_projects = None` (minimal iOS NSE), `project_sealed: true` triggers redaction!
    let opened_nse = open_epsilon_push_alert(
        &buggy_env,
        &aead_key,
        &[daemon.public_key_hex()],
        None,
        now_ms + 5,
    )
    .expect("open buggy alert");
    assert!(opened_nse.project_sealed);
    assert_eq!(opened_nse.title, SEALED_PUSH_TITLE);
    assert_eq!(opened_nse.subtitle, None);
    assert_eq!(opened_nse.body, SEALED_PUSH_BODY);
    assert_eq!(opened_nse.project_slug, None);
    assert_eq!(opened_nse.tree_path, None);
}

#[test]
fn command_ack_v1_roundtrip_and_deny_unknown_fields() {
    for status in [
        CommandAckStatus::Delivered,
        CommandAckStatus::Duplicate,
        CommandAckStatus::Rejected {
            reason: "target not found".to_owned(),
        },
    ] {
        let ack = CommandAckV1 {
            intent_id: "int-1".to_owned(),
            idempotency_key: "idem-1".to_owned(),
            status,
            acked_at_ms: 1_750_000_000_123,
        };
        let json = serde_json::to_string(&ack).unwrap();
        let parsed: CommandAckV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, ack);

        let mut val = serde_json::to_value(&ack).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), serde_json::json!(1));
        assert!(serde_json::from_value::<CommandAckV1>(val).is_err());
    }
}
