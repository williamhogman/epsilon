//! Deterministic simulation tests for Wave 3a (ADR 0016, `[D39]`–`[D43]`, `[D49]`–`[D52]`, `[D61]`):
//! 1. Zero-trust `JoinCertAuthorizer` fail-closed checks (CA, transport PeerId binding, swarm,
//!    project boundary, validity window, revocation, signature & tamper detection).
//! 2. Offline multi-master partition & convergence (`PR-01`) over `FakeBusNetwork` with drops,
//!    duplicates, and out-of-order delivery across double-run seeded replay.
//! 3. Role-scoped `RevokeCert` authorization and propagation blocking revoked peers.
//! 4. Fail-closed chunked `FileTransferReceiver` (`[D61]`) over `FakeBusTransport`.
//! 5. Zero-knowledge `RendezvousEnvelope` (`[D52]`) confidentiality and tamper detection.

use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_core::{
    BusTransport, Clock, CoreError, CryptoError, FileTransferReceiver, JoinCertAuthorizer,
    ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind, SignatureSigner, chunk_file_for_transfer,
    encode_base64, issue_join_cert, open_rendezvous_envelope, seal_rendezvous_envelope, sha256_hex,
};
use epsilon_proto::{
    ALPN_FILE_TRANSFER, ALPN_RENDEZVOUS, ALPN_SWARM_SYNC, CausalClock, FileTransferChunk,
    FileTransferHeader, JoinCertClaims, MemberState, PeerId, PeerRole, ProjectSlug,
    RendezvousEnvelope, ScopeId, SignedJoinCert, SwarmId, TransportLayer,
};
use epsilon_sim::{
    FakeBusNetwork, FakeBusStats, FakeBusTransport, FakeEd25519Signer, FakeEd25519Verifier,
    FakeEnvelopeCipher, FaultProfile, SeededRng, VirtualClock,
};

fn issue_test_cert(
    ca: &FakeEd25519Signer,
    cert_id: &str,
    swarm_id: &str,
    project: Option<&str>,
    peer_id: PeerId,
    role: PeerRole,
    validity: (u64, u64),
) -> SignedJoinCert {
    issue_join_cert(
        JoinCertClaims {
            cert_id: cert_id.to_owned(),
            swarm_id: SwarmId::from(swarm_id),
            project: project.map(ProjectSlug::from),
            peer_id,
            role,
            issued_at_ms: validity.0,
            expires_at_ms: validity.1,
        },
        ca,
    )
    .expect("issue valid join cert")
}

#[test]
fn zero_trust_join_cert_authorizer_fails_closed_on_every_violation() {
    let verifier = FakeEd25519Verifier;
    let ca = FakeEd25519Signer::from_label("swarm-ca-root");
    let rogue_ca = FakeEd25519Signer::from_label("rogue-ca");
    let peer_a = FakeEd25519Signer::from_label("peer-a");
    let peer_b = FakeEd25519Signer::from_label("peer-b");

    let mut authz = JoinCertAuthorizer::new(
        ca.public_key_hex(),
        SwarmId::from("sw-alpha"),
        Some(ProjectSlug::from("epsilon")),
    );

    let valid_cert = issue_test_cert(
        &ca,
        "cert-a-1",
        "sw-alpha",
        Some("epsilon"),
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 2_000),
    );

    // Valid at exact issued_at_ms and inside window.
    assert_eq!(
        authz
            .authorize(&valid_cert, &peer_a.peer_id(), 1_000, &verifier)
            .expect("valid at issued_at_ms"),
        PeerRole::Worker
    );
    assert_eq!(
        authz
            .authorize(&valid_cert, &peer_a.peer_id(), 1_999, &verifier)
            .expect("valid before expires_at_ms"),
        PeerRole::Worker
    );

    // (1) Wrong CA public key -> fail closed.
    let rogue_cert = issue_test_cert(
        &rogue_ca,
        "cert-rogue",
        "sw-alpha",
        Some("epsilon"),
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 2_000),
    );
    let err = authz
        .authorize(&rogue_cert, &peer_a.peer_id(), 1_500, &verifier)
        .expect_err("wrong CA must be rejected");
    assert!(
        matches!(err, CryptoError::Unauthorized(ref msg) if msg.contains("untrusted") || msg.contains("CA"))
    );

    // (2) Stolen cert replayed by another TLS transport peer -> fail closed.
    let err = authz
        .authorize(&valid_cert, &peer_b.peer_id(), 1_500, &verifier)
        .expect_err("mismatched transport_peer_id must be rejected");
    assert!(matches!(err, CryptoError::Unauthorized(ref msg) if msg.contains("transport peer")));

    // (3) Wrong swarm_id -> fail closed.
    let wrong_swarm_cert = issue_test_cert(
        &ca,
        "cert-wrong-swarm",
        "sw-beta",
        Some("epsilon"),
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 2_000),
    );
    let err = authz
        .authorize(&wrong_swarm_cert, &peer_a.peer_id(), 1_500, &verifier)
        .expect_err("wrong swarm_id must be rejected");
    assert!(matches!(err, CryptoError::Unauthorized(ref msg) if msg.contains("swarm_id")));

    // (4) Wrong project:<slug> or missing project claim -> fail closed ([D58]).
    let wrong_project_cert = issue_test_cert(
        &ca,
        "cert-wrong-proj",
        "sw-alpha",
        Some("other-proj"),
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 2_000),
    );
    assert!(
        authz
            .authorize(&wrong_project_cert, &peer_a.peer_id(), 1_500, &verifier)
            .is_err()
    );
    let unscoped_cert = issue_test_cert(
        &ca,
        "cert-no-proj",
        "sw-alpha",
        None,
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 2_000),
    );
    assert!(
        authz
            .authorize(&unscoped_cert, &peer_a.peer_id(), 1_500, &verifier)
            .is_err()
    );
    let unscoped_authz =
        JoinCertAuthorizer::new(ca.public_key_hex(), SwarmId::from("sw-alpha"), None);
    assert!(
        unscoped_authz
            .authorize(&valid_cert, &peer_a.peer_id(), 1_500, &verifier)
            .is_err()
    );

    // (5) Not-yet-valid, expired (exact boundary and past), and inverted validity window -> fail closed.
    let err = authz
        .authorize(&valid_cert, &peer_a.peer_id(), 999, &verifier)
        .expect_err("not-yet-valid cert must be rejected");
    assert!(matches!(err, CryptoError::InvalidState(ref msg) if msg.contains("not yet valid")));

    let err = authz
        .authorize(&valid_cert, &peer_a.peer_id(), 2_000, &verifier)
        .expect_err("cert at exact expires_at_ms must be rejected");
    assert!(matches!(err, CryptoError::InvalidState(ref msg) if msg.contains("expired")));

    assert!(
        authz
            .authorize(&valid_cert, &peer_a.peer_id(), 2_500, &verifier)
            .is_err()
    );

    let mut inverted_cert = valid_cert.clone();
    inverted_cert.claims.issued_at_ms = 2_000;
    inverted_cert.claims.expires_at_ms = 1_000;
    inverted_cert.signature_hex = ca.sign(&inverted_cert.canonical_bytes());
    let err = authz
        .authorize(&inverted_cert, &peer_a.peer_id(), 1_500, &verifier)
        .expect_err("inverted validity window must be rejected");
    assert!(matches!(err, CryptoError::InvalidState(ref msg) if msg.contains("inverted")));

    // (6) Tampered signature and tampered role claim -> fail closed.
    let mut tampered_sig = valid_cert.clone();
    tampered_sig.signature_hex = "0".repeat(128);
    let err = authz
        .authorize(&tampered_sig, &peer_a.peer_id(), 1_500, &verifier)
        .expect_err("tampered signature must be rejected");
    assert!(matches!(err, CryptoError::Unauthorized(ref msg) if msg.contains("signature")));

    let mut escalated_role = valid_cert.clone();
    escalated_role.claims.role = PeerRole::Owner;
    assert!(
        authz
            .authorize(&escalated_role, &peer_a.peer_id(), 1_500, &verifier)
            .is_err()
    );

    // (7) Revoked cert -> fail closed.
    authz.revoke_cert("cert-a-1");
    let err = authz
        .authorize(&valid_cert, &peer_a.peer_id(), 1_500, &verifier)
        .expect_err("revoked cert must be rejected");
    assert!(matches!(err, CryptoError::Unauthorized(ref msg) if msg.contains("revoked")));
}

struct PeerNode {
    signer: FakeEd25519Signer,
    cert: SignedJoinCert,
    transport: FakeBusTransport,
    sync: ScopeSyncLog,
}

async fn run_partition_convergence_sim(seed: u64) -> (Vec<String>, CausalClock, FakeBusStats) {
    let clock = Arc::new(VirtualClock::new(10_000));
    let rng = Arc::new(SeededRng::new(seed));
    let network = FakeBusNetwork::new(Arc::clone(&clock), Arc::clone(&rng));
    let verifier = FakeEd25519Verifier;

    let ca = FakeEd25519Signer::from_label("sim-swarm-ca");
    let swarm_id = SwarmId::from("sw-offline");
    let project = Some(ProjectSlug::from("epsilon"));
    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), project.clone());

    let specs = [
        ("owner-a", PeerRole::Owner, TransportLayer::LocalUnix),
        ("coord-b", PeerRole::Coordinator, TransportLayer::SshStdio),
        ("worker-c", PeerRole::Worker, TransportLayer::IrohQuic),
    ];

    let mut peers: Vec<PeerNode> = Vec::new();
    let mut certs_by_peer: BTreeMap<PeerId, SignedJoinCert> = BTreeMap::new();
    for (idx, (label, role, layer)) in specs.iter().enumerate() {
        let signer = FakeEd25519Signer::from_label(label);
        let peer_id = signer.peer_id();
        let cert = issue_test_cert(
            &ca,
            &format!("cert-{label}-{idx}"),
            swarm_id.as_str(),
            Some("epsilon"),
            peer_id.clone(),
            *role,
            (1_000, 1_000_000),
        );
        let transport = network
            .register_peer(peer_id.clone(), *layer)
            .expect("register peer");
        assert_eq!(transport.layer(), *layer);
        assert_eq!(transport.local_peer_id(), &peer_id);
        certs_by_peer.insert(peer_id, cert.clone());
        peers.push(PeerNode {
            signer,
            cert,
            transport,
            sync: ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap()),
        });
    }

    let id_a = peers[0].signer.peer_id();
    let id_b = peers[1].signer.peer_id();
    let id_c = peers[2].signer.peer_id();

    // Split into 2 partitions: {A, B} and {C}.
    network.partition(&id_a, &id_c);
    network.partition(&id_b, &id_c);
    assert!(network.is_partitioned(&id_a, &id_c));
    assert!(network.is_partitioned(&id_c, &id_a));

    // Confirm sends across partition fail closed.
    let blocked = peers[0]
        .transport
        .send_frame(&id_c, ALPN_SWARM_SYNC, b"blocked".to_vec())
        .await
        .expect_err("partitioned send must fail closed");
    assert!(matches!(blocked, CryptoError::Io(_)));
    assert_eq!(network.stats().partition_blocked_frames, 1);

    // Concurrent offline posts inside Partition 1 ({A, B}) and Partition 2 ({C}).
    for round in 1..=3u64 {
        clock.advance(25);
        let now = clock.now_ms();
        let env_a = peers[0].sync.create_signed_envelope(
            format!("op-a-{round}"),
            id_a.clone(),
            now,
            ScopeSyncOpKind::Message {
                from: "owner-a".to_owned(),
                mentions: vec!["@coord-b".to_owned()],
                body: format!("partition-1 owner update #{round}"),
                thread_id: None,
                reply_to: None,
                delegated_by: None,
            },
            &peers[0].signer,
        );
        let cert_a = peers[0].cert.clone();
        assert!(
            peers[0]
                .sync
                .apply(env_a.clone(), &cert_a, now, &authz, &verifier)
                .expect("apply local A")
        );

        clock.advance(10);
        let now = clock.now_ms();
        let env_b = peers[1].sync.create_signed_envelope(
            format!("op-b-{round}"),
            id_b.clone(),
            now,
            ScopeSyncOpKind::Message {
                from: "coord-b".to_owned(),
                mentions: vec!["@worker-c".to_owned()],
                body: format!("partition-1 coordinator note #{round}"),
                thread_id: None,
                reply_to: None,
                delegated_by: None,
            },
            &peers[1].signer,
        );
        let cert_b = peers[1].cert.clone();
        assert!(
            peers[1]
                .sync
                .apply(env_b.clone(), &cert_b, now, &authz, &verifier)
                .expect("apply local B")
        );

        // A and B exchange directly while partitioned from C.
        let bytes_a = serde_json::to_vec(&env_a).expect("serialize A");
        let bytes_b = serde_json::to_vec(&env_b).expect("serialize B");
        peers[0]
            .transport
            .send_frame(&id_b, ALPN_SWARM_SYNC, bytes_a)
            .await
            .expect("A->B connected");
        peers[1]
            .transport
            .send_frame(&id_a, ALPN_SWARM_SYNC, bytes_b)
            .await
            .expect("B->A connected");

        // Drain A and B inboxes.
        for peer_idx in [0usize, 1usize] {
            while let Some((from_peer, alpn, payload)) = peers[peer_idx]
                .transport
                .recv_frame()
                .await
                .expect("recv connected")
            {
                assert_eq!(alpn, ALPN_SWARM_SYNC);
                let env: ScopeSyncEnvelope =
                    serde_json::from_slice(&payload).expect("decode envelope");
                assert_eq!(env.author_peer, from_peer);
                let cert = certs_by_peer.get(&from_peer).expect("sender cert");
                peers[peer_idx]
                    .sync
                    .apply(env, cert, clock.now_ms(), &authz, &verifier)
                    .expect("apply in partition 1");
            }
        }

        // Partition 2: C posts offline independently (plus a member state update).
        clock.advance(15);
        let now = clock.now_ms();
        let env_c = peers[2].sync.create_signed_envelope(
            format!("op-c-{round}"),
            id_c.clone(),
            now,
            ScopeSyncOpKind::Message {
                from: "worker-c".to_owned(),
                mentions: vec!["@owner-a".to_owned()],
                body: format!("partition-2 offline worker commit #{round}"),
                thread_id: None,
                reply_to: None,
                delegated_by: None,
            },
            &peers[2].signer,
        );
        let cert_c = peers[2].cert.clone();
        assert!(
            peers[2]
                .sync
                .apply(env_c, &cert_c, now, &authz, &verifier)
                .expect("apply local C")
        );
    }

    // Add a non-board op on C to verify ordered_board_posts skips non-board ops deterministically.
    clock.advance(10);
    let state_op = peers[2].sync.create_signed_envelope(
        "op-c-state-1",
        id_c.clone(),
        clock.now_ms(),
        ScopeSyncOpKind::MemberStateUpdate {
            member: "worker-c".to_owned(),
            state: MemberState::Waiting,
        },
        &peers[2].signer,
    );
    let cert_c = peers[2].cert.clone();
    assert!(
        peers[2]
            .sync
            .apply(state_op, &cert_c, clock.now_ms(), &authz, &verifier)
            .expect("apply state update")
    );

    // Before heal: partitions diverged.
    assert_eq!(
        epsilon_core::project_scope_stream(&peers[0].sync, 0)
            .entries
            .len(),
        6
    );
    assert_eq!(
        epsilon_core::project_scope_stream(&peers[1].sync, 0)
            .entries
            .len(),
        6
    );
    assert_eq!(
        epsilon_core::project_scope_stream(&peers[2].sync, 0)
            .entries
            .len(),
        3
    );

    // Heal partition and inject packet drops, duplicate deliveries, and out-of-order jitter!
    network.heal(&id_a, &id_c);
    network.heal(&id_b, &id_c);
    network.set_fault_profile(FaultProfile {
        drop_permille: 200,
        duplicate_permille: 500,
        min_latency_ms: 5,
        max_jitter_ms: 40,
    });

    // Initial vector-clock catch-up via diff_since + anti-entropy rounds until full convergence.
    let mut duplicate_count = 0usize;
    for sync_round in 0..12usize {
        for src in 0..peers.len() {
            for dst in 0..peers.len() {
                if src == dst {
                    continue;
                }
                let missing = if sync_round == 0 {
                    // First round uses vector clock diff_since after partition heal.
                    peers[src].sync.diff_since(peers[dst].sync.clock())
                } else {
                    // Subsequent anti-entropy rounds recover any transiently dropped packets.
                    peers[src]
                        .sync
                        .diff_missing_ops(peers[dst].sync.seen_op_ids())
                };
                let dst_id = peers[dst].signer.peer_id();
                for env in missing {
                    let payload = serde_json::to_vec(&env).expect("encode sync op");
                    peers[src]
                        .transport
                        .send_frame(&dst_id, ALPN_SWARM_SYNC, payload)
                        .await
                        .expect("send over healed link");
                }
            }
        }

        // Advance virtual clock past max jitter so delayed & reordered frames become ready.
        clock.advance(60);
        for peer in &mut peers {
            while let Some((_sender, alpn, payload)) = peer
                .transport
                .recv_frame()
                .await
                .expect("recv synced frame")
            {
                assert_eq!(alpn, ALPN_SWARM_SYNC);
                let env: ScopeSyncEnvelope =
                    serde_json::from_slice(&payload).expect("decode envelope");
                let author_cert = certs_by_peer.get(&env.author_peer).expect("author cert");
                let applied = peer
                    .sync
                    .apply(env, author_cert, clock.now_ms(), &authz, &verifier)
                    .expect("apply synced op");
                if !applied {
                    duplicate_count += 1;
                }
            }
        }

        let converged = peers.iter().all(|p| p.sync.ops().len() == 10);
        if converged && network.total_pending() == 0 {
            break;
        }
    }

    assert!(
        duplicate_count > 0,
        "expected duplicate retries to be idempotently deduplicated"
    );
    let stats = network.stats();
    assert!(stats.dropped_frames > 0, "expected simulated packet drops");
    assert!(
        stats.duplicated_frames > 0,
        "expected simulated duplicate deliveries"
    );

    // Every peer must hold byte-identical 1-indexed ordered board logs and identical CausalClocks.
    let serialized_logs: Vec<String> = peers
        .iter()
        .map(|p| {
            let posts = epsilon_core::project_scope_stream(&p.sync, 0).entries;
            assert_eq!(posts.len(), 9);
            for (idx, entry) in posts.iter().enumerate() {
                let seq = &entry.seq;
                assert_eq!(*seq, (idx as u64) + 1);
            }
            serde_json::to_string(&posts).expect("serialize ordered board posts")
        })
        .collect();

    assert_eq!(serialized_logs[0], serialized_logs[1]);
    assert_eq!(serialized_logs[1], serialized_logs[2]);
    assert_eq!(peers[0].sync.clock(), peers[1].sync.clock());
    assert_eq!(peers[1].sync.clock(), peers[2].sync.clock());
    assert_eq!(peers[0].sync.clock().get(&id_a), 3);
    assert_eq!(peers[0].sync.clock().get(&id_b), 3);
    assert_eq!(peers[0].sync.clock().get(&id_c), 4);

    (serialized_logs, peers[0].sync.clock().clone(), stats)
}

#[tokio::test]
async fn offline_multi_master_partition_converges_byte_identically_across_seeded_replays() {
    let seed = 0x5eed_cafe_1234_u64;
    let (logs_run_1, clock_run_1, stats_run_1) = run_partition_convergence_sim(seed).await;
    let (logs_run_2, clock_run_2, stats_run_2) = run_partition_convergence_sim(seed).await;

    assert_eq!(logs_run_1, logs_run_2, "PR-01 byte-identical log replay");
    assert_eq!(clock_run_1, clock_run_2, "PR-01 identical clock replay");
    assert_eq!(
        stats_run_1, stats_run_2,
        "PR-01 identical fault stats replay"
    );
}

#[tokio::test]
async fn role_scoped_revocation_enforces_capabilities_and_propagates_across_bus() {
    let clock = Arc::new(VirtualClock::new(50_000));
    let rng = Arc::new(SeededRng::new(99));
    let network = FakeBusNetwork::new(Arc::clone(&clock), Arc::clone(&rng));
    let verifier = FakeEd25519Verifier;

    let ca = FakeEd25519Signer::from_label("rev-ca");
    let owner = FakeEd25519Signer::from_label("rev-owner");
    let coord = FakeEd25519Signer::from_label("rev-coord");
    let worker = FakeEd25519Signer::from_label("rev-worker");
    let observer = FakeEd25519Signer::from_label("rev-observer");

    let swarm_id = SwarmId::from("sw-sec");
    let mut authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), None);

    let owner_cert = issue_test_cert(
        &ca,
        "cert-owner",
        "sw-sec",
        None,
        owner.peer_id(),
        PeerRole::Owner,
        (1_000, 100_000),
    );
    let coord_cert = issue_test_cert(
        &ca,
        "cert-coord",
        "sw-sec",
        None,
        coord.peer_id(),
        PeerRole::Coordinator,
        (1_000, 100_000),
    );
    let worker_cert = issue_test_cert(
        &ca,
        "cert-worker",
        "sw-sec",
        None,
        worker.peer_id(),
        PeerRole::Worker,
        (1_000, 100_000),
    );
    let observer_cert = issue_test_cert(
        &ca,
        "cert-observer",
        "sw-sec",
        None,
        observer.peer_id(),
        PeerRole::Observer,
        (1_000, 100_000),
    );

    let owner_tx = network
        .register_peer(owner.peer_id(), TransportLayer::IrohQuic)
        .expect("reg owner");
    let coord_tx = network
        .register_peer(coord.peer_id(), TransportLayer::IrohQuic)
        .expect("reg coord");

    let mut owner_sync = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    let mut coord_sync = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());

    // Observer cannot post to board, update member state, or revoke certs.
    let obs_post = owner_sync.create_signed_envelope(
        "op-obs-post",
        observer.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::Message {
            from: "observer".to_owned(),
            mentions: Vec::new(),
            body: "unauthorized post".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &observer,
    );
    assert!(
        owner_sync
            .apply(obs_post, &observer_cert, clock.now_ms(), &authz, &verifier)
            .is_err()
    );

    let obs_revoke = owner_sync.create_signed_envelope(
        "op-obs-rev",
        observer.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-worker".to_owned(),
        },
        &observer,
    );
    assert!(
        owner_sync
            .apply(
                obs_revoke,
                &observer_cert,
                clock.now_ms(),
                &authz,
                &verifier
            )
            .is_err()
    );

    // Worker cannot revoke certs -> fail closed.
    let worker_revoke = owner_sync.create_signed_envelope(
        "op-worker-rev",
        worker.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-owner".to_owned(),
        },
        &worker,
    );
    let err = owner_sync
        .apply(
            worker_revoke,
            &worker_cert,
            clock.now_ms(),
            &authz,
            &verifier,
        )
        .expect_err("Worker RevokeCert must fail closed");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("revoke")));

    // Forged envelope (worker signs payload while claiming owner peer_id) -> fail closed.
    let forged = owner_sync.create_signed_envelope(
        "op-forged",
        owner.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-coord".to_owned(),
        },
        &worker,
    );
    assert!(
        owner_sync
            .apply(forged, &owner_cert, clock.now_ms(), &authz, &verifier)
            .is_err()
    );

    // Worker can post normally BEFORE revocation.
    let worker_post_ok = owner_sync.create_signed_envelope(
        "op-worker-ok",
        worker.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "valid work report".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );
    assert!(
        owner_sync
            .apply(
                worker_post_ok,
                &worker_cert,
                clock.now_ms(),
                &authz,
                &verifier
            )
            .expect("worker post before revocation succeeds")
    );

    // Owner issues RevokeCert for worker; propagates over FakeBusTransport to Coordinator!
    clock.advance(5);
    let owner_revoke = owner_sync.create_signed_envelope(
        "op-owner-rev-worker",
        owner.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-worker".to_owned(),
        },
        &owner,
    );
    assert!(
        owner_sync
            .apply(
                owner_revoke.clone(),
                &owner_cert,
                clock.now_ms(),
                &authz,
                &verifier
            )
            .expect("owner revocation accepted")
    );

    owner_tx
        .send_frame(
            &coord.peer_id(),
            ALPN_SWARM_SYNC,
            serde_json::to_vec(&owner_revoke).expect("encode revocation"),
        )
        .await
        .expect("send revocation");

    let (_from, alpn, frame) = coord_tx
        .recv_frame()
        .await
        .expect("recv revocation")
        .expect("revocation frame present");
    assert_eq!(alpn, ALPN_SWARM_SYNC);
    let received_revoke: ScopeSyncEnvelope =
        serde_json::from_slice(&frame).expect("decode revocation");
    assert!(
        coord_sync
            .apply(
                received_revoke,
                &owner_cert,
                clock.now_ms(),
                &authz,
                &verifier
            )
            .expect("coordinator applies owner revocation")
    );

    // Coordinator can also revoke another cert (Observer).
    clock.advance(5);
    let coord_revoke = coord_sync.create_signed_envelope(
        "op-coord-rev-obs",
        coord.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-observer".to_owned(),
        },
        &coord,
    );
    assert!(
        coord_sync
            .apply(coord_revoke, &coord_cert, clock.now_ms(), &authz, &verifier)
            .expect("coordinator revocation accepted")
    );

    // Revoked worker is immediately blocked on Coordinator even before syncing authz.
    clock.advance(5);
    let worker_post_after = coord_sync.create_signed_envelope(
        "op-worker-after-revoke",
        worker.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "post after revocation".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );
    let err = coord_sync
        .apply(
            worker_post_after,
            &worker_cert,
            clock.now_ms(),
            &authz,
            &verifier,
        )
        .expect_err("revoked worker must be blocked");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("revoked")));

    // Syncing revocations into JoinCertAuthorizer blocks future transport handshakes too.
    coord_sync.sync_revocations_to(&mut authz);
    assert!(authz.is_revoked("cert-worker"));
    assert!(authz.is_revoked("cert-observer"));
    assert!(
        authz
            .authorize(&worker_cert, &worker.peer_id(), clock.now_ms(), &verifier)
            .is_err()
    );
}

#[tokio::test]
async fn chunked_file_transfer_round_trip_and_fail_closed_defenses() {
    let clock = Arc::new(VirtualClock::new(1_000));
    let rng = Arc::new(SeededRng::new(77));
    let network = FakeBusNetwork::new(Arc::clone(&clock), Arc::clone(&rng));

    let sender_id = FakeEd25519Signer::from_label("ft-sender").peer_id();
    let receiver_id = FakeEd25519Signer::from_label("ft-receiver").peer_id();
    let sender_tx = network
        .register_peer(sender_id.clone(), TransportLayer::IrohQuic)
        .expect("reg sender");
    let receiver_tx = network
        .register_peer(receiver_id.clone(), TransportLayer::IrohQuic)
        .expect("reg receiver");

    // 1. Multi-chunk transfer round-trip over FakeBusTransport.
    let payload: Vec<u8> = (0..1_024u32).map(|i| ((i * 37 + 13) % 256) as u8).collect();
    let (header, chunks) =
        chunk_file_for_transfer("xfer-001", "artifacts/build/output.bin", &payload, 250)
            .expect("chunk payload");
    assert_eq!(chunks.len(), 5);

    sender_tx
        .send_frame(
            &receiver_id,
            ALPN_FILE_TRANSFER,
            serde_json::to_vec(&header).expect("encode header"),
        )
        .await
        .expect("send header");
    for chunk in &chunks {
        sender_tx
            .send_frame(
                &receiver_id,
                ALPN_FILE_TRANSFER,
                serde_json::to_vec(chunk).expect("encode chunk"),
            )
            .await
            .expect("send chunk");
    }

    let (from, alpn, hdr_bytes) = receiver_tx
        .recv_frame()
        .await
        .expect("recv header")
        .expect("header frame");
    assert_eq!(from, sender_id);
    assert_eq!(alpn, ALPN_FILE_TRANSFER);
    let rx_header: FileTransferHeader = serde_json::from_slice(&hdr_bytes).expect("decode header");

    let mut receiver = FileTransferReceiver::new(rx_header, 4_096).expect("init receiver");
    let mut completed = false;
    while let Some((_from, alpn, chunk_bytes)) = receiver_tx.recv_frame().await.expect("recv chunk")
    {
        assert_eq!(alpn, ALPN_FILE_TRANSFER);
        let chunk: FileTransferChunk = serde_json::from_slice(&chunk_bytes).expect("decode chunk");
        completed = receiver
            .push_chunk(&chunk)
            .expect("accept sequential chunk");
    }
    assert!(completed);
    assert!(receiver.is_complete());
    assert_eq!(receiver.received_bytes(), payload.len() as u64);

    // Post-EOF chunk must be rejected fail-closed!
    let extra_chunk = FileTransferChunk {
        transfer_id: "xfer-001".to_owned(),
        offset: payload.len() as u64,
        data_b64: encode_base64(b"extra"),
        eof: true,
    };
    assert!(receiver.push_chunk(&extra_chunk).is_err());

    let assembled = receiver.finish().expect("finish verified transfer");
    assert_eq!(assembled, payload);

    // 2. Zero-byte file round-trip succeeds cleanly.
    let (empty_hdr, empty_chunks) =
        chunk_file_for_transfer("xfer-empty", "empty.txt", b"", 64).expect("chunk empty");
    let mut empty_rx = FileTransferReceiver::new(empty_hdr, 64).expect("init empty rx");
    assert!(
        empty_rx
            .push_chunk(&empty_chunks[0])
            .expect("accept empty EOF")
    );
    assert_eq!(empty_rx.finish().expect("finish empty"), b"");

    // 3. Path traversal & unsafe rel_path rejections.
    for bad_path in [
        "../secret",
        "/etc/passwd",
        "dir/../../escape",
        ".",
        "dir/./file",
        "dir\\file",
        "-leading-dash",
        "sub/-dash",
        "",
        "bad\0nul",
        "C:/Windows/evil",
        "C:evil.txt",
        "foo:bar",
    ] {
        let bad_hdr = FileTransferHeader {
            transfer_id: "xfer-bad-path".to_owned(),
            rel_path: bad_path.to_owned(),
            total_bytes: 4,
            sha256_hex: sha256_hex(b"abcd"),
        };
        assert!(
            FileTransferReceiver::new(bad_hdr, 1024).is_err(),
            "rel_path '{bad_path}' must fail closed"
        );
    }

    // 4. Size exceeding max_bytes rejected in header.
    let too_big_hdr = FileTransferHeader {
        transfer_id: "xfer-big".to_owned(),
        rel_path: "big.bin".to_owned(),
        total_bytes: 1_025,
        sha256_hex: sha256_hex(&vec![0u8; 1_025]),
    };
    assert!(FileTransferReceiver::new(too_big_hdr, 1_024).is_err());

    // 5. Offset gap, offset overlap, exceeding total_bytes, truncated EOF, wrong transfer_id, SHA mismatch.
    let sample = b"hello world!";
    let sample_hdr = FileTransferHeader {
        transfer_id: "xfer-checks".to_owned(),
        rel_path: "hello.txt".to_owned(),
        total_bytes: sample.len() as u64,
        sha256_hex: sha256_hex(sample),
    };

    // Offset gap
    let mut rx = FileTransferReceiver::new(sample_hdr.clone(), 64).expect("init");
    assert!(
        rx.push_chunk(&FileTransferChunk {
            transfer_id: "xfer-checks".to_owned(),
            offset: 2,
            data_b64: encode_base64(b"llo"),
            eof: false,
        })
        .is_err()
    );

    // Valid first chunk, then offset overlap
    assert!(
        !rx.push_chunk(&FileTransferChunk {
            transfer_id: "xfer-checks".to_owned(),
            offset: 0,
            data_b64: encode_base64(b"hello "),
            eof: false,
        })
        .expect("first chunk")
    );
    assert!(
        rx.push_chunk(&FileTransferChunk {
            transfer_id: "xfer-checks".to_owned(),
            offset: 4,
            data_b64: encode_base64(b"o world!"),
            eof: true,
        })
        .is_err()
    );

    // Wrong transfer_id
    assert!(
        rx.push_chunk(&FileTransferChunk {
            transfer_id: "xfer-other".to_owned(),
            offset: 6,
            data_b64: encode_base64(b"world!"),
            eof: true,
        })
        .is_err()
    );

    // Exceeding total_bytes
    assert!(
        rx.push_chunk(&FileTransferChunk {
            transfer_id: "xfer-checks".to_owned(),
            offset: 6,
            data_b64: encode_base64(b"world!EXTRA"),
            eof: true,
        })
        .is_err()
    );

    // Truncated EOF
    let mut rx_trunc = FileTransferReceiver::new(sample_hdr.clone(), 64).expect("init trunc");
    assert!(
        rx_trunc
            .push_chunk(&FileTransferChunk {
                transfer_id: "xfer-checks".to_owned(),
                offset: 0,
                data_b64: encode_base64(b"hello"),
                eof: true,
            })
            .is_err()
    );
    assert!(rx_trunc.finish().is_err());

    // Tampered content failing SHA-256 on EOF
    let mut rx_sha = FileTransferReceiver::new(sample_hdr, 64).expect("init sha");
    let err = rx_sha
        .push_chunk(&FileTransferChunk {
            transfer_id: "xfer-checks".to_owned(),
            offset: 0,
            data_b64: encode_base64(b"HELLO world!"),
            eof: true,
        })
        .expect_err("SHA-256 mismatch must fail closed");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("SHA-256")));
}

#[tokio::test]
async fn zero_knowledge_rendezvous_envelope_hides_plaintext_and_fails_closed_on_tamper() {
    let clock = Arc::new(VirtualClock::new(200_000));
    let rng = Arc::new(SeededRng::new(2026));
    let network = FakeBusNetwork::new(Arc::clone(&clock), Arc::clone(&rng));
    let cipher = FakeEnvelopeCipher;

    let sender_id = FakeEd25519Signer::from_label("rz-sender").peer_id();
    let relay_id = FakeEd25519Signer::from_label("rz-untrusted-relay").peer_id();
    let recipient_id = FakeEd25519Signer::from_label("rz-recipient").peer_id();

    let sender_tx = network
        .register_peer(sender_id.clone(), TransportLayer::IrohQuic)
        .expect("reg sender");
    let relay_tx = network
        .register_peer(relay_id.clone(), TransportLayer::IrohQuic)
        .expect("reg relay");
    let recipient_tx = network
        .register_peer(recipient_id.clone(), TransportLayer::IrohQuic)
        .expect("reg recipient");

    let swarm_id = SwarmId::from("sw-top-secret-project-42");
    let swarm_key = [0x5au8; 32];
    let wrong_key = [0xa5u8; 32];
    let nonce = b"deterministic-nonce-0001";
    let secret_plaintext =
        b"CONFIDENTIAL: production deploy key rotation plan for sw-top-secret-project-42";

    let sealed = seal_rendezvous_envelope(
        &swarm_id,
        sender_id.clone(),
        nonce,
        clock.now_ms(),
        secret_plaintext,
        &swarm_key,
        &cipher,
    )
    .expect("seal rendezvous envelope");

    let wire_json = serde_json::to_string(&sealed).expect("serialize rendezvous envelope");
    // Zero-knowledge guarantee ([D52]): neither plaintext nor raw swarm_id appears on the wire!
    assert!(
        !wire_json.contains("CONFIDENTIAL"),
        "plaintext must never appear in serialized RendezvousEnvelope"
    );
    assert!(
        !wire_json.contains("deploy key"),
        "plaintext must never appear in serialized RendezvousEnvelope"
    );
    assert!(
        !wire_json.contains(swarm_id.as_str()),
        "raw swarm_id must never appear in serialized RendezvousEnvelope"
    );

    // Relay envelope through untrusted rendezvous peer -> recipient peer.
    sender_tx
        .send_frame(&relay_id, ALPN_RENDEZVOUS, wire_json.into_bytes())
        .await
        .expect("send to relay");
    let (_from, alpn, relay_bytes) = relay_tx
        .recv_frame()
        .await
        .expect("relay recv")
        .expect("relay frame");
    assert_eq!(alpn, ALPN_RENDEZVOUS);
    relay_tx
        .send_frame(&recipient_id, ALPN_RENDEZVOUS, relay_bytes)
        .await
        .expect("relay forward");
    let (_from, alpn, rx_bytes) = recipient_tx
        .recv_frame()
        .await
        .expect("recipient recv")
        .expect("recipient frame");
    assert_eq!(alpn, ALPN_RENDEZVOUS);

    let received: RendezvousEnvelope =
        serde_json::from_slice(&rx_bytes).expect("decode rendezvous envelope");
    let opened = open_rendezvous_envelope(&received, &swarm_id, &swarm_key, &cipher)
        .expect("decrypt valid envelope");
    assert_eq!(opened, secret_plaintext);

    // Wrong swarm key -> fail closed.
    assert!(open_rendezvous_envelope(&received, &swarm_id, &wrong_key, &cipher).is_err());

    // Wrong expected swarm_id -> fail closed.
    assert!(
        open_rendezvous_envelope(&received, &SwarmId::from("sw-other"), &swarm_key, &cipher)
            .is_err()
    );

    // Tampered ciphertext -> fail closed.
    let mut bad_ct = received.clone();
    bad_ct.ciphertext_b64 = encode_base64(&[0xffu8; 64]);
    assert!(open_rendezvous_envelope(&bad_ct, &swarm_id, &swarm_key, &cipher).is_err());

    // Untrusted relay tampering with AAD-bound metadata (created_at_ms or sender_peer) -> fail closed.
    let mut bad_ts = received.clone();
    bad_ts.created_at_ms += 1;
    assert!(open_rendezvous_envelope(&bad_ts, &swarm_id, &swarm_key, &cipher).is_err());

    let mut bad_sender = received.clone();
    bad_sender.sender_peer = recipient_id;
    assert!(open_rendezvous_envelope(&bad_sender, &swarm_id, &swarm_key, &cipher).is_err());
}

fn sign_custom_envelope(
    op_id: &str,
    swarm_id: &SwarmId,
    lamport_ts: u64,
    clock: CausalClock,
    created_at_ms: u64,
    kind: ScopeSyncOpKind,
    signer: &FakeEd25519Signer,
) -> ScopeSyncEnvelope {
    let mut env = ScopeSyncEnvelope {
        op_id: op_id.to_owned(),
        scope_id: ScopeId::new(swarm_id.as_str()).unwrap(),
        swarm_id: Some(swarm_id.clone()),
        author_peer: signer.peer_id(),
        lamport_ts,
        clock,
        created_at_ms,
        kind,
        signature_hex: String::new(),
    };
    env.signature_hex = signer.sign(&env.canonical_bytes());
    env
}

#[test]
fn sync_rejects_same_peer_equivocation_and_cross_peer_op_id_hijacking() {
    let verifier = FakeEd25519Verifier;
    let ca = FakeEd25519Signer::from_label("equiv-ca");
    let peer_a = FakeEd25519Signer::from_label("equiv-peer-a");
    let peer_b = FakeEd25519Signer::from_label("equiv-peer-b");

    let swarm_id = SwarmId::from("sw-equiv");
    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), None);
    let cert_a = issue_test_cert(
        &ca,
        "cert-a",
        swarm_id.as_str(),
        None,
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 100_000),
    );
    let cert_b = issue_test_cert(
        &ca,
        "cert-b",
        swarm_id.as_str(),
        None,
        peer_b.peer_id(),
        PeerRole::Worker,
        (1_000, 100_000),
    );

    let mut sync = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    let op_a_honest = sync.create_signed_envelope(
        "op-shared-1",
        peer_a.peer_id(),
        10_000,
        ScopeSyncOpKind::Message {
            from: "peer-a".to_owned(),
            mentions: Vec::new(),
            body: "honest message".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &peer_a,
    );

    assert!(
        sync.apply(op_a_honest.clone(), &cert_a, 10_000, &authz, &verifier)
            .expect("initial apply succeeds")
    );
    // Exact canonical retry is idempotent Ok(false).
    assert!(
        !sync
            .apply(op_a_honest.clone(), &cert_a, 10_001, &authz, &verifier)
            .expect("exact retry is idempotent")
    );

    // Same-peer equivocation: peer A signs conflicting payload under the same op_id -> fail closed.
    let op_a_equiv = sign_custom_envelope(
        "op-shared-1",
        &swarm_id,
        op_a_honest.lamport_ts,
        op_a_honest.clock.clone(),
        10_000,
        ScopeSyncOpKind::Message {
            from: "peer-a".to_owned(),
            mentions: Vec::new(),
            body: "CONFLICTING equivocated message".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &peer_a,
    );
    let err = sync
        .apply(op_a_equiv, &cert_a, 10_002, &authz, &verifier)
        .expect_err("same-peer equivocation must fail closed");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("equivocation")));

    // Cross-peer op_id hijacking: peer B signs its own op claiming peer A's op_id -> fail closed.
    let mut clock_b = CausalClock::new();
    clock_b.tick(&peer_b.peer_id());
    let op_b_hijack = sign_custom_envelope(
        "op-shared-1",
        &swarm_id,
        2,
        clock_b,
        10_003,
        ScopeSyncOpKind::Message {
            from: "peer-b".to_owned(),
            mentions: Vec::new(),
            body: "hijacked op_id".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &peer_b,
    );
    let err = sync
        .apply(op_b_hijack, &cert_b, 10_003, &authz, &verifier)
        .expect_err("cross-peer op_id hijacking must fail closed");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("hijacking")));

    // Original honest op remains intact and no corrupted state was committed.
    let posts = epsilon_core::project_scope_stream(&sync, 0).entries;
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].op_id.as_deref(), Some(op_a_honest.op_id.as_str()));
    assert_eq!(sync.clock().get(&peer_a.peer_id()), 1);
    assert_eq!(sync.clock().get(&peer_b.peer_id()), 0);
}

#[test]
fn sync_causal_clock_contiguous_prefix_and_anti_poisoning() {
    let verifier = FakeEd25519Verifier;
    let ca = FakeEd25519Signer::from_label("clock-ca");
    let owner = FakeEd25519Signer::from_label("clock-owner");
    let peer_a = FakeEd25519Signer::from_label("clock-peer-a");
    let peer_b = FakeEd25519Signer::from_label("clock-peer-b");
    let worker = FakeEd25519Signer::from_label("clock-worker");

    let swarm_id = SwarmId::from("sw-clock");
    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), None);
    let owner_cert = issue_test_cert(
        &ca,
        "cert-owner",
        swarm_id.as_str(),
        None,
        owner.peer_id(),
        PeerRole::Owner,
        (1_000, 100_000),
    );
    let cert_a = issue_test_cert(
        &ca,
        "cert-a",
        swarm_id.as_str(),
        None,
        peer_a.peer_id(),
        PeerRole::Worker,
        (1_000, 100_000),
    );
    let cert_b = issue_test_cert(
        &ca,
        "cert-b",
        swarm_id.as_str(),
        None,
        peer_b.peer_id(),
        PeerRole::Coordinator,
        (1_000, 100_000),
    );
    let worker_cert = issue_test_cert(
        &ca,
        "cert-worker",
        swarm_id.as_str(),
        None,
        worker.peer_id(),
        PeerRole::Worker,
        (1_000, 100_000),
    );

    // (a) Out-of-order same-author delivery: {A:2} arrives before {A:1}.
    let mut sync_a = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    let op_a1 = sync_a.create_signed_envelope(
        "op-a-1",
        peer_a.peer_id(),
        10_000,
        ScopeSyncOpKind::Message {
            from: "peer-a".to_owned(),
            mentions: Vec::new(),
            body: "a seq 1".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &peer_a,
    );
    assert!(
        sync_a
            .apply(op_a1.clone(), &cert_a, 10_000, &authz, &verifier)
            .expect("apply a1 on A")
    );
    let op_a2 = sync_a.create_signed_envelope(
        "op-a-2",
        peer_a.peer_id(),
        10_010,
        ScopeSyncOpKind::Message {
            from: "peer-a".to_owned(),
            mentions: Vec::new(),
            body: "a seq 2".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &peer_a,
    );
    assert!(
        sync_a
            .apply(op_a2.clone(), &cert_a, 10_010, &authz, &verifier)
            .expect("apply a2 on A")
    );

    let mut sync_y = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    assert!(
        sync_y
            .apply(op_a2.clone(), &cert_a, 10_020, &authz, &verifier)
            .expect("apply out-of-order a2 on Y")
    );
    // Contiguous prefix for A must stay 0 until A:1 arrives!
    assert_eq!(sync_y.clock().get(&peer_a.peer_id()), 0);
    assert!(!sync_y.clock().entries.contains_key(&peer_a.peer_id()));

    let missing_for_y = sync_a.diff_since(sync_y.clock());
    assert!(
        missing_for_y.iter().any(|op| op.op_id == "op-a-1"),
        "diff_since must always send missing A:1 when A:2 arrived out of order"
    );
    for env in missing_for_y {
        sync_y
            .apply(env, &cert_a, 10_030, &authz, &verifier)
            .expect("catch up Y");
    }
    assert_eq!(sync_y.clock().get(&peer_a.peer_id()), 2);
    assert!(sync_a.diff_since(sync_y.clock()).is_empty());

    // (b) Transitive delivery: B:1 citing {A:1, B:1} arrives before A:1.
    let mut sync_b = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    assert!(
        sync_b
            .apply(op_a1.clone(), &cert_a, 10_040, &authz, &verifier)
            .expect("apply a1 on B")
    );
    let op_b1 = sync_b.create_signed_envelope(
        "op-b-1",
        peer_b.peer_id(),
        10_050,
        ScopeSyncOpKind::Message {
            from: "peer-b".to_owned(),
            mentions: Vec::new(),
            body: "b citing a1".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &peer_b,
    );
    assert_eq!(op_b1.clock.get(&peer_a.peer_id()), 1);
    assert_eq!(op_b1.clock.get(&peer_b.peer_id()), 1);
    assert!(
        sync_b
            .apply(op_b1.clone(), &cert_b, 10_050, &authz, &verifier)
            .expect("apply b1 on B")
    );

    let mut sync_z = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    assert!(
        sync_z
            .apply(op_b1, &cert_b, 10_060, &authz, &verifier)
            .expect("apply transitive b1 on Z")
    );
    assert_eq!(sync_z.clock().get(&peer_b.peer_id()), 1);
    assert_eq!(
        sync_z.clock().get(&peer_a.peer_id()),
        0,
        "remote env.clock citing A:1 must never advance local clock[A]"
    );
    let missing_for_z = sync_b.diff_since(sync_z.clock());
    assert_eq!(missing_for_z.len(), 1);
    assert_eq!(missing_for_z[0].op_id, "op-a-1");
    assert!(
        sync_z
            .apply(missing_for_z[0].clone(), &cert_a, 10_070, &authz, &verifier)
            .expect("apply missing a1 on Z")
    );
    assert_eq!(sync_z.clock().get(&peer_a.peer_id()), 1);
    assert_eq!(sync_z.clock().get(&peer_b.peer_id()), 1);

    // (c) Worker clock-poisoning DoS: malicious worker signs env.clock = { worker: 1, owner: u64::MAX }.
    let mut poisoned_clock = CausalClock::new();
    poisoned_clock.entries.insert(worker.peer_id(), 1);
    poisoned_clock.entries.insert(owner.peer_id(), u64::MAX);
    let op_poison = sign_custom_envelope(
        "op-worker-poison",
        &swarm_id,
        10,
        poisoned_clock,
        10_080,
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "attempting owner clock poison".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );
    assert!(
        sync_z
            .apply(op_poison, &worker_cert, 10_080, &authz, &verifier)
            .expect("worker op itself is valid for worker seq 1")
    );
    assert_eq!(sync_z.clock().get(&worker.peer_id()), 1);
    assert_eq!(
        sync_z.clock().get(&owner.peer_id()),
        0,
        "malicious worker must never poison local clock[owner]"
    );

    let mut owner_sync = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    let op_owner_1 = owner_sync.create_signed_envelope(
        "op-owner-1",
        owner.peer_id(),
        10_090,
        ScopeSyncOpKind::Message {
            from: "owner".to_owned(),
            mentions: Vec::new(),
            body: "owner directive must still sync".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &owner,
    );
    assert!(
        owner_sync
            .apply(op_owner_1, &owner_cert, 10_090, &authz, &verifier)
            .expect("apply owner op")
    );
    let owner_diff = owner_sync.diff_since(sync_z.clock());
    assert_eq!(owner_diff.len(), 1);
    assert_eq!(owner_diff[0].op_id, "op-owner-1");
    assert!(
        sync_z
            .apply(
                owner_diff[0].clone(),
                &owner_cert,
                10_100,
                &authz,
                &verifier
            )
            .expect("owner op applies cleanly after poison attempt")
    );
    assert_eq!(sync_z.clock().get(&owner.peer_id()), 1);

    // (d) Zero author_seq and duplicate author_seq equivocation both fail closed.
    let op_zero_seq = sign_custom_envelope(
        "op-worker-zero",
        &swarm_id,
        11,
        CausalClock::new(),
        10_110,
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "zero author_seq".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );
    let err = sync_z
        .apply(op_zero_seq, &worker_cert, 10_110, &authz, &verifier)
        .expect_err("zero author_seq must fail closed");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("author_seq")));

    let mut dup_seq_clock = CausalClock::new();
    dup_seq_clock.entries.insert(worker.peer_id(), 1);
    let op_dup_seq = sign_custom_envelope(
        "op-worker-fork-seq1",
        &swarm_id,
        12,
        dup_seq_clock,
        10_120,
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "duplicate author_seq with different op_id".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );
    let err = sync_z
        .apply(op_dup_seq, &worker_cert, 10_120, &authz, &verifier)
        .expect_err("duplicate author_seq equivocation must fail closed");
    assert!(matches!(err, CoreError::InvalidState(ref msg) if msg.contains("equivocates")));
}

#[test]
fn out_of_order_revoke_cert_converges_byte_identically() {
    let verifier = FakeEd25519Verifier;
    let ca = FakeEd25519Signer::from_label("ooo-rev-ca");
    let owner = FakeEd25519Signer::from_label("ooo-rev-owner");
    let coord = FakeEd25519Signer::from_label("ooo-rev-coord");
    let worker = FakeEd25519Signer::from_label("ooo-rev-worker");

    let swarm_id = SwarmId::from("sw-ooo-rev");
    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), None);
    let owner_cert = issue_test_cert(
        &ca,
        "cert-owner",
        swarm_id.as_str(),
        None,
        owner.peer_id(),
        PeerRole::Owner,
        (1_000, 100_000),
    );
    let coord_cert = issue_test_cert(
        &ca,
        "cert-coord",
        swarm_id.as_str(),
        None,
        coord.peer_id(),
        PeerRole::Coordinator,
        (1_000, 100_000),
    );
    let worker_cert = issue_test_cert(
        &ca,
        "cert-worker",
        swarm_id.as_str(),
        None,
        worker.peer_id(),
        PeerRole::Worker,
        (1_000, 100_000),
    );

    // Worker authors two ops (including a high lamport_ts to verify max_lamport_ts recomputation).
    let mut w_clock_1 = CausalClock::new();
    w_clock_1.tick(&worker.peer_id());
    let op_w1 = sign_custom_envelope(
        "op-w-1",
        &swarm_id,
        1,
        w_clock_1.clone(),
        20_000,
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "worker post 1 before revocation".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );
    let mut w_clock_2 = w_clock_1;
    w_clock_2.tick(&worker.peer_id());
    let op_w2 = sign_custom_envelope(
        "op-w-2",
        &swarm_id,
        50,
        w_clock_2,
        20_010,
        ScopeSyncOpKind::Message {
            from: "worker".to_owned(),
            mentions: Vec::new(),
            body: "worker post 2 before revocation".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &worker,
    );

    // Coordinator authors an unrelated valid board post.
    let mut c_clock = CausalClock::new();
    c_clock.tick(&coord.peer_id());
    let op_c1 = sign_custom_envelope(
        "op-c-1",
        &swarm_id,
        3,
        c_clock,
        20_020,
        ScopeSyncOpKind::Message {
            from: "coord".to_owned(),
            mentions: Vec::new(),
            body: "coordinator post remains intact".to_owned(),
            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &coord,
    );

    // Owner revokes cert-worker.
    let mut o_clock = CausalClock::new();
    o_clock.tick(&owner.peer_id());
    let op_rev = sign_custom_envelope(
        "op-owner-rev-worker",
        &swarm_id,
        4,
        o_clock,
        20_030,
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-worker".to_owned(),
        },
        &owner,
    );

    // Peer X receives worker ops BEFORE RevokeCert: (op_w1, op_w2, op_c1, op_rev).
    let mut peer_x = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    assert!(
        peer_x
            .apply(op_w1.clone(), &worker_cert, 20_040, &authz, &verifier)
            .expect("X applies w1")
    );
    assert!(
        peer_x
            .apply(op_w2.clone(), &worker_cert, 20_040, &authz, &verifier)
            .expect("X applies w2")
    );
    assert!(
        peer_x
            .apply(op_c1.clone(), &coord_cert, 20_040, &authz, &verifier)
            .expect("X applies c1")
    );
    assert_eq!(
        epsilon_core::project_scope_stream(&peer_x, 0).entries.len(),
        3
    );
    assert_eq!(peer_x.clock().get(&worker.peer_id()), 2);
    assert_eq!(peer_x.max_lamport_ts(), 50);

    assert!(
        peer_x
            .apply(op_rev.clone(), &owner_cert, 20_050, &authz, &verifier)
            .expect("X applies revocation and retroactively purges worker ops")
    );
    assert_eq!(
        epsilon_core::project_scope_stream(&peer_x, 0).entries.len(),
        1
    );
    assert_eq!(peer_x.clock().get(&worker.peer_id()), 0);
    assert!(!peer_x.clock().entries.contains_key(&worker.peer_id()));
    assert_eq!(peer_x.max_lamport_ts(), 4);

    // Peer Y receives RevokeCert BEFORE worker ops: (op_rev, op_c1, op_w1, op_w2).
    let mut peer_y = ScopeSyncLog::new(ScopeId::new(swarm_id.as_str()).unwrap());
    assert!(
        peer_y
            .apply(op_rev, &owner_cert, 20_040, &authz, &verifier)
            .expect("Y applies revocation first")
    );
    assert!(
        peer_y
            .apply(op_c1, &coord_cert, 20_040, &authz, &verifier)
            .expect("Y applies c1")
    );
    let err1 = peer_y
        .apply(op_w1, &worker_cert, 20_050, &authz, &verifier)
        .expect_err("Y must reject w1 under revoked cert");
    assert!(matches!(err1, CoreError::InvalidState(ref msg) if msg.contains("revoked")));
    let err2 = peer_y
        .apply(op_w2, &worker_cert, 20_050, &authz, &verifier)
        .expect_err("Y must reject w2 under revoked cert");
    assert!(matches!(err2, CoreError::InvalidState(ref msg) if msg.contains("revoked")));

    // Peer X and Peer Y MUST converge 100% byte-identically across all sync state!
    assert_eq!(
        serde_json::to_string(&epsilon_core::project_scope_stream(&peer_x, 0).entries)
            .expect("serialize X posts"),
        serde_json::to_string(&epsilon_core::project_scope_stream(&peer_y, 0).entries)
            .expect("serialize Y posts"),
    );
    assert_eq!(
        serde_json::to_string(peer_x.clock()).expect("serialize X clock"),
        serde_json::to_string(peer_y.clock()).expect("serialize Y clock"),
    );
    assert_eq!(peer_x.revoked_certs(), peer_y.revoked_certs());
    assert_eq!(peer_x.ops(), peer_y.ops());
    assert_eq!(peer_x.max_lamport_ts(), peer_y.max_lamport_ts());
    assert_eq!(peer_x, peer_y);
}
