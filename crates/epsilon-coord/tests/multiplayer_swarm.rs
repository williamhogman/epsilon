//! Adversarial Suite 4: Two-person cross-CA multiplayer swarm ("swarm promptable by two people"):
//! Alice (`AliceRootCA`) + Bob (`BobRootCA`) pair over mobile PIN, join a shared cross-CA
//! `SwarmMembershipLog`, unwrap per-epoch X25519-wrapped `SwarmKey`, collaborate via blinded
//! coordinator mailbox and direct policy checks, enforce strict `Collaborator`/`Observer`
//! isolation (denying `UserAgent`, other projects/swarms, `LocalOnly`, `OwnerAdmin`, local bash),
//! and verify immediate policy + cryptographic denial upon `RevokeMember(Bob)` key rotation
//! (ADR 0027, ADR 0024 Proposed).

use std::sync::Arc;

use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle,
    CreatePairSlotRequest, HostingMode, MailboxPayloadKind, ManualClock, MultiplayerAction,
    OpenModeConfig, PairConfirmAction, PairIdentityProof, PairRole, SignedSwarmRequest, Spake2Host,
    Spake2Joiner, SubmitPairAttemptRequest, SubmitPairConfirmRequest, SwarmAccessPolicy,
    SwarmCapabilityScope, SwarmMembershipLog, SwarmRole, X25519KeyPair, derive_blinded_mailbox_id,
    open_mailbox_envelope, seal_mailbox_envelope, seal_pair_confirm_frame, unwrap_swarm_key,
};
use epsilon_crypto::{Ed25519KeyPair, SwarmKey, decode_base64, encode_base64};
use epsilon_proto::{DaemonRpcMethod, SwarmId};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[tokio::test]
async fn cross_ca_multiplayer_swarm_pairing_collaboration_isolation_and_revocation() {
    let now = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(now));
    let coord = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind coord");
    let client = CoordClient::new(coord.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let mut rng = ChaCha20Rng::seed_from_u64(8080);

    // Distinct Personal Root CAs for Alice, Bob, and Carol!
    let alice_root_ca = Ed25519KeyPair::from_secret_bytes(&[0xA1; 32]);
    let alice_node = Ed25519KeyPair::from_secret_bytes(&[0xA2; 32]);
    let alice_x = X25519KeyPair::generate(&mut rng);

    let bob_root_ca = Ed25519KeyPair::from_secret_bytes(&[0xB1; 32]);
    let bob_node = Ed25519KeyPair::from_secret_bytes(&[0xB2; 32]);
    let bob_x = X25519KeyPair::generate(&mut rng);

    let carol_root_ca = Ed25519KeyPair::from_secret_bytes(&[0xC1; 32]);
    let carol_node = Ed25519KeyPair::from_secret_bytes(&[0xC2; 32]);
    let carol_x = X25519KeyPair::generate(&mut rng);

    assert_ne!(alice_root_ca.public_key_hex(), bob_root_ca.public_key_hex());

    // Step 1: Alice and Bob exchange verified identities via mobile short PIN over epsilon-coord.
    let slot_id = "aaaa1111bbbb2222cccc3333dddd4444";
    let mobile_pin = "maple-river-482";
    let (host_pake, p_a) = Spake2Host::start(slot_id, mobile_pin, &mut rng).expect("host start");
    client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_id.to_owned()),
            host_p_a_b64: encode_base64(&p_a),
            ttl_ms: Some(300_000),
        })
        .await
        .expect("create slot");

    let (joiner_pake, p_b) =
        Spake2Joiner::start(slot_id, mobile_pin, &mut rng).expect("joiner start");
    let att = client
        .submit_pair_attempt(
            slot_id,
            &SubmitPairAttemptRequest {
                joiner_p_b_b64: encode_base64(&p_b),
            },
        )
        .await
        .expect("attempt");
    let pa_bytes: [u8; 32] = decode_base64(&att.host_p_a_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let bob_pake_keys = joiner_pake.finish(&pa_bytes).expect("bob finish");
    let bob_proof = PairIdentityProof::sign(
        PairRole::Joiner,
        bob_node.peer_id(),
        &bob_node,
        bob_x.public_key_hex(),
        &bob_pake_keys.transcript_hash,
    );
    let bob_frame = seal_pair_confirm_frame(
        slot_id,
        PairRole::Joiner,
        &bob_pake_keys,
        &bob_proof,
        &mut rng,
    )
    .expect("seal bob frame");
    client
        .submit_pair_confirm(
            slot_id,
            &SubmitPairConfirmRequest {
                attempt_id: att.attempt_id.clone(),
                role: PairRole::Joiner,
                action: PairConfirmAction::SubmitFrame {
                    frame: bob_frame.clone(),
                },
            },
        )
        .await
        .expect("submit bob frame");

    let paired_bob = client
        .host_process_attempt(
            slot_id,
            &att.attempt_id,
            &host_pake,
            &encode_base64(&p_b),
            &bob_frame,
            alice_node.peer_id(),
            &alice_node,
            &alice_x.public_key_hex(),
            &mut rng,
        )
        .await
        .expect("alice verifies bob via PAKE");
    assert_eq!(paired_bob.peer_proof.node_id, bob_node.peer_id());
    assert_eq!(
        paired_bob.peer_proof.x25519_pubkey_hex,
        bob_x.public_key_hex()
    );

    // Step 2: Alice creates shared cross-CA SwarmMembershipLog (epoch 1) and adds Bob (Collaborator) + Carol (Observer).
    let shared_swarm = SwarmId::from("swarm-pair-feature");
    let epoch1_key = SwarmKey::from_bytes([0xE1; 32]);

    let mut log = SwarmMembershipLog::create(
        shared_swarm.clone(),
        alice_node.peer_id(),
        &alice_node,
        alice_x.public_key_hex(),
        alice_root_ca.public_key_hex(),
        &epoch1_key,
        now,
        &mut rng,
    )
    .expect("create swarm log");

    log.add_member(
        &alice_node,
        paired_bob.peer_proof.node_id.clone(),
        paired_bob.peer_proof.node_pubkey_hex.clone(),
        paired_bob.peer_proof.x25519_pubkey_hex.clone(),
        bob_root_ca.public_key_hex(),
        SwarmRole::Collaborator,
        SwarmCapabilityScope::collaborator_default(),
        &epoch1_key,
        now + 10,
        &mut rng,
    )
    .expect("add bob collaborator");

    log.add_member(
        &alice_node,
        carol_node.peer_id(),
        carol_node.public_key_hex(),
        carol_x.public_key_hex(),
        carol_root_ca.public_key_hex(),
        SwarmRole::Observer,
        SwarmCapabilityScope::observer_default(),
        &epoch1_key,
        now + 20,
        &mut rng,
    )
    .expect("add carol observer");

    // Step 3: Bob verifies the membership log from genesis and unwraps epoch-1 SwarmKey.
    let state_ep1 = log.verify_and_project().expect("verify ep1");
    assert_eq!(state_ep1.current_epoch, 1);
    let bob_ep1_key = state_ep1
        .unwrap_current_epoch_key(&bob_node.public_key_hex(), &bob_x)
        .expect("bob unwraps epoch-1 key");
    assert_eq!(bob_ep1_key, epoch1_key);

    // Step 4: Bob prompts the shared swarm through the blinded coordinator mailbox AND via direct signed requests.
    let swarm_mbox = derive_blinded_mailbox_id(bob_ep1_key.as_bytes(), shared_swarm.as_str());
    let bob_prompt_req = SignedSwarmRequest::sign(
        shared_swarm.clone(),
        1,
        bob_node.peer_id(),
        &bob_node,
        MultiplayerAction::SwarmPrompt,
        Some(shared_swarm.clone()),
        b"Please refactor the retry loop",
        now + 30,
    )
    .expect("sign bob prompt");
    let prompt_bytes = serde_json::to_vec(&bob_prompt_req).unwrap();
    let sealed_prompt = seal_mailbox_envelope(
        &swarm_mbox,
        bob_node.peer_id(),
        &bob_node,
        bob_ep1_key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SwarmPrompt,
        &prompt_bytes,
        now + 30,
        now + 120_000,
        &mut rng,
    )
    .expect("seal bob prompt");
    client
        .push_mailbox(&swarm_mbox, &sealed_prompt)
        .await
        .expect("push bob prompt");

    // Alice polls the blinded mailbox, decrypts with epoch-1 key, and authorizes Bob's request!
    let polled = client.poll_mailbox(&swarm_mbox, 0, 0).await.expect("poll");
    let inner = open_mailbox_envelope(
        &polled.envelopes[0].envelope,
        epoch1_key.as_bytes(),
        &swarm_mbox,
        Some(&bob_node.public_key_hex()),
        now + 35,
    )
    .expect("alice decrypts bob prompt");
    let received_req: SignedSwarmRequest =
        serde_json::from_slice(&decode_base64(&inner.body_b64).unwrap()).unwrap();
    let authorized_bob =
        SwarmAccessPolicy::authorize_request(&log, &received_req, now + 35, 60_000)
            .expect("bob prompt authorized");
    assert_eq!(authorized_bob.role, SwarmRole::Collaborator);
    assert_eq!(
        authorized_bob.personal_ca_pubkey_hex,
        bob_root_ca.public_key_hex()
    );

    // Allowed Collaborator actions + mapped shared-swarm RPCs succeed.
    for allowed_action in [
        MultiplayerAction::SwarmBoardRead,
        MultiplayerAction::SwarmBoardPost,
        MultiplayerAction::SwarmCardRead,
        MultiplayerAction::SwarmCardRespond,
        MultiplayerAction::SwarmPrompt,
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::BoardTail,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::BoardPost,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::CardList,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::CardRespond,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::SessionPrompt,
        },
    ] {
        let req = SignedSwarmRequest::sign(
            shared_swarm.clone(),
            1,
            bob_node.peer_id(),
            &bob_node,
            allowed_action.clone(),
            Some(shared_swarm.clone()),
            b"ok",
            now + 40,
        )
        .unwrap();
        assert!(
            SwarmAccessPolicy::authorize_request(&log, &req, now + 40, 60_000).is_ok(),
            "expected Collaborator action {allowed_action:?} to be ALLOWED"
        );
    }

    // Step 5: Fail-closed isolation — Bob is DENIED Alice's UserAgent, other projects/swarms,
    //         LocalOnly, OwnerAdmin, and unauthorized local bash / ProjectMutate RPCs!
    for denied_action in [
        MultiplayerAction::UserAgentAccess,
        MultiplayerAction::LocalBash,
        MultiplayerAction::OtherProjectAccess {
            project_slug: "alice-private-project".to_owned(),
        },
        MultiplayerAction::OtherSwarmAccess {
            target_swarm_id: SwarmId::from("alice-private-swarm"),
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::UserAgentPrompt,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::CosPrompt,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::ProjectDelete,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::InboxApproveSigned,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::ComputeProvision,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::MeshInit,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::MeshRevoke,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::PolicySet,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::AgentSpawn,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::TaskInput,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::McpCall,
        },
        MultiplayerAction::Rpc {
            method: DaemonRpcMethod::FileRead,
        },
    ] {
        let req = SignedSwarmRequest::sign(
            shared_swarm.clone(),
            1,
            bob_node.peer_id(),
            &bob_node,
            denied_action.clone(),
            Some(shared_swarm.clone()),
            b"evil",
            now + 40,
        )
        .unwrap();
        assert!(
            matches!(
                SwarmAccessPolicy::authorize_request(&log, &req, now + 40, 60_000),
                Err(CoordError::PolicyDenied(_))
            ),
            "expected cross-CA Collaborator action {denied_action:?} to be DENIED"
        );
    }

    // Cross-swarm target_swarm_id is also DENIED even for SwarmPrompt.
    let cross_swarm_req = SignedSwarmRequest::sign(
        shared_swarm.clone(),
        1,
        bob_node.peer_id(),
        &bob_node,
        MultiplayerAction::SwarmPrompt,
        Some(SwarmId::from("alice-other-swarm")),
        b"lateral-move",
        now + 40,
    )
    .unwrap();
    assert!(matches!(
        SwarmAccessPolicy::authorize_request(&log, &cross_swarm_req, now + 40, 60_000),
        Err(CoordError::PolicyDenied(_))
    ));

    // Carol (Observer) can read Board/Cards but is DENIED mutating/prompting!
    let carol_read = SignedSwarmRequest::sign(
        shared_swarm.clone(),
        1,
        carol_node.peer_id(),
        &carol_node,
        MultiplayerAction::SwarmBoardRead,
        Some(shared_swarm.clone()),
        b"read",
        now + 45,
    )
    .unwrap();
    assert!(SwarmAccessPolicy::authorize_request(&log, &carol_read, now + 45, 60_000).is_ok());
    let carol_post = SignedSwarmRequest::sign(
        shared_swarm.clone(),
        1,
        carol_node.peer_id(),
        &carol_node,
        MultiplayerAction::SwarmPrompt,
        Some(shared_swarm.clone()),
        b"write",
        now + 45,
    )
    .unwrap();
    assert!(matches!(
        SwarmAccessPolicy::authorize_request(&log, &carol_post, now + 45, 60_000),
        Err(CoordError::PolicyDenied(_))
    ));

    // Step 6: Alice signs RevokeMember(Bob) rotating to epoch 2 with fresh SwarmKey #2!
    let epoch2_key = SwarmKey::from_bytes([0xE2; 32]);
    log.revoke_member(
        &alice_node,
        &bob_node.public_key_hex(),
        &epoch2_key,
        now + 50,
        &mut rng,
    )
    .expect("revoke bob");

    let state_ep2 = log.verify_and_project().expect("verify ep2");
    assert_eq!(state_ep2.current_epoch, 2);
    assert!(
        state_ep2
            .revoked_pubkeys
            .contains(&bob_node.public_key_hex())
    );
    assert!(
        state_ep2
            .wrapped_key_for(&bob_node.public_key_hex())
            .is_none()
    );

    // Bob is IMMEDIATELY denied by receiver policy on both epoch 1 and epoch 2 requests!
    for ep in [1u64, 2u64] {
        let bob_post_revoke = SignedSwarmRequest::sign(
            shared_swarm.clone(),
            ep,
            bob_node.peer_id(),
            &bob_node,
            MultiplayerAction::SwarmBoardRead,
            Some(shared_swarm.clone()),
            b"after-revoke",
            now + 60,
        )
        .unwrap();
        assert!(
            matches!(
                SwarmAccessPolicy::authorize_request(&log, &bob_post_revoke, now + 60, 60_000),
                Err(CoordError::PolicyDenied(_))
            ),
            "revoked Bob must be denied at epoch {ep}"
        );
    }

    // Bob CRYPTOGRAPHICALLY FAILS to unwrap epoch-2 SwarmKey (both via helper and directly on Alice's/Carol's wrapped keys)!
    assert!(matches!(
        state_ep2.unwrap_current_epoch_key(&bob_node.public_key_hex(), &bob_x),
        Err(CoordError::KeyUnwrapFailed)
    ));
    let carol_wrapped_ep2 = state_ep2
        .wrapped_key_for(&carol_node.public_key_hex())
        .expect("carol wrapped ep2");
    assert!(matches!(
        unwrap_swarm_key(
            &shared_swarm,
            2,
            &carol_node.public_key_hex(),
            &bob_x,
            carol_wrapped_ep2,
        ),
        Err(CoordError::KeyUnwrapFailed)
    ));

    // Remaining active member Carol unwraps epoch-2 SwarmKey cleanly; Bob fails to decrypt epoch-2 envelope!
    let carol_ep2_key = state_ep2
        .unwrap_current_epoch_key(&carol_node.public_key_hex(), &carol_x)
        .expect("carol unwraps ep2 key");
    assert_eq!(carol_ep2_key, epoch2_key);

    let ep2_mbox = derive_blinded_mailbox_id(epoch2_key.as_bytes(), shared_swarm.as_str());
    let ep2_env = seal_mailbox_envelope(
        &ep2_mbox,
        alice_node.peer_id(),
        &alice_node,
        epoch2_key.as_bytes(),
        1,
        None,
        MailboxPayloadKind::SwarmPrompt,
        b"epoch-2-secret-after-bob-revoked",
        now + 70,
        now + 120_000,
        &mut rng,
    )
    .expect("seal ep2");

    // Bob with old epoch-1 key CANNOT decrypt epoch-2 envelope!
    assert!(
        open_mailbox_envelope(&ep2_env, bob_ep1_key.as_bytes(), &ep2_mbox, None, now + 70).is_err()
    );
    // Carol with epoch-2 key decrypts it cleanly!
    let carol_dec = open_mailbox_envelope(
        &ep2_env,
        carol_ep2_key.as_bytes(),
        &ep2_mbox,
        None,
        now + 70,
    )
    .expect("carol decrypts ep2");
    assert_eq!(
        decode_base64(&carol_dec.body_b64).unwrap(),
        b"epoch-2-secret-after-bob-revoked"
    );

    coord.shutdown().await;
}
