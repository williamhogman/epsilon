//! Offline local-loopback integration tests for `epsilon-bus`
//! (`[D8]` zero internet/relay calls, `[D39]`–`[D43]`, `[D49]`–`[D52]`, `PR-08`, ADR 0016).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_bus::{
    BusError, BusTransport, ChaCha20Poly1305Cipher, Clock, Ed25519KeyPair, Ed25519KeyPairExt,
    Ed25519Verifier, EnvelopeCipher, IrohBusConfig, IrohBusTransport, JoinCertAuthorizer,
    KeySource, MAX_FRAME_BYTES, RelayConfig, SignatureSigner, SignatureVerifier, SwarmKey,
    decode_base64, encode_base64, hash_swarm_id, issue_join_cert, open_rendezvous_envelope,
    seal_rendezvous_envelope, sha256_hex,
};
use epsilon_proto::{
    ALPN_FILE_TRANSFER, ALPN_SWARM_SYNC, CausalClock, FileTransferChunk, FileTransferHeader,
    JoinCertClaims, MemberState, PeerId, PeerRole, ProjectSlug, SignedJoinCert, SwarmId,
    SyncEnvelope, SyncOpKind, TransportLayer,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use url::Url;

#[derive(Debug)]
struct FixedClock {
    now_ms: AtomicU64,
}

impl FixedClock {
    fn new(ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(ms),
        }
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncWireFrame {
    cert: SignedJoinCert,
    envelope: SyncEnvelope,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FileWireFrame {
    Header(FileTransferHeader),
    Chunk(FileTransferChunk),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestSyncLog {
    swarm_id: SwarmId,
    clock: CausalClock,
    ops: BTreeMap<String, SyncEnvelope>,
}

impl TestSyncLog {
    fn new(swarm_id: SwarmId) -> Self {
        Self {
            swarm_id,
            clock: CausalClock::new(),
            ops: BTreeMap::new(),
        }
    }

    fn create_signed_envelope(
        &self,
        op_id: &str,
        author_peer: PeerId,
        created_at_ms: u64,
        kind: SyncOpKind,
        signer: &dyn SignatureSigner,
    ) -> SyncEnvelope {
        let mut next_clock = self.clock.clone();
        let lamport_ts = next_clock.tick(&author_peer);
        let mut env = SyncEnvelope {
            op_id: op_id.to_owned(),
            swarm_id: self.swarm_id.clone(),
            author_peer,
            lamport_ts,
            clock: next_clock,
            created_at_ms,
            kind,
            signature_hex: String::new(),
        };
        env.signature_hex = signer.sign(&env.canonical_bytes());
        env
    }

    fn apply(
        &mut self,
        envelope: SyncEnvelope,
        cert: &SignedJoinCert,
        now_ms: u64,
        authz: &JoinCertAuthorizer,
        verifier: &dyn SignatureVerifier,
    ) -> bool {
        authz
            .authorize(cert, &envelope.author_peer, now_ms, verifier)
            .expect("cert authorized");
        assert!(
            verifier.verify(
                envelope.author_peer.as_str(),
                &envelope.canonical_bytes(),
                &envelope.signature_hex,
            ),
            "invalid envelope signature"
        );
        if self.ops.contains_key(&envelope.op_id) {
            return false;
        }
        self.clock.merge(&envelope.clock);
        self.ops.insert(envelope.op_id.clone(), envelope);
        true
    }
}

fn test_chunk_file(
    transfer_id: &str,
    rel_path: &str,
    data: &[u8],
    chunk_size: usize,
) -> (FileTransferHeader, Vec<FileTransferChunk>) {
    let header = FileTransferHeader {
        transfer_id: transfer_id.to_owned(),
        rel_path: rel_path.to_owned(),
        total_bytes: data.len() as u64,
        sha256_hex: sha256_hex(data),
    };
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + chunk_size).min(data.len());
        chunks.push(FileTransferChunk {
            transfer_id: transfer_id.to_owned(),
            offset: offset as u64,
            data_b64: encode_base64(&data[offset..end]),
            eof: end == data.len(),
        });
        offset = end;
    }
    (header, chunks)
}

fn make_cert(
    ca: &Ed25519KeyPair,
    cert_id: &str,
    swarm_id: &str,
    project: Option<&str>,
    peer_id: PeerId,
    role: PeerRole,
    validity_ms: (u64, u64),
) -> SignedJoinCert {
    let (issued_at_ms, expires_at_ms) = validity_ms;
    let claims = JoinCertClaims {
        cert_id: cert_id.to_owned(),
        swarm_id: SwarmId::from(swarm_id),
        project: project.map(ProjectSlug::from),
        peer_id,
        role,
        issued_at_ms,
        expires_at_ms,
    };
    issue_join_cert(claims, ca).expect("issue valid join cert")
}

#[test]
fn test1_ed25519_strict_verify_0600_persistence_and_chacha20_poly1305_rendezvous() {
    // --- Part A: Real Ed25519KeyPair + Ed25519Verifier (verify_strict) ---
    let ca = Ed25519KeyPair::generate();
    let other = Ed25519KeyPair::generate();
    let verifier = Ed25519Verifier;

    let payload = b"epsilon swarm root CA test payload";
    let sig_hex = ca.sign(payload);
    assert_eq!(ca.public_key_hex().len(), 64);
    assert_eq!(sig_hex.len(), 128);
    assert!(verifier.verify(&ca.public_key_hex(), payload, &sig_hex));

    // Wrong key or 1-bit payload tamper must fail closed.
    assert!(!verifier.verify(&other.public_key_hex(), payload, &sig_hex));
    let mut tampered_payload = payload.to_vec();
    tampered_payload[0] ^= 0x01;
    assert!(!verifier.verify(&ca.public_key_hex(), &tampered_payload, &sig_hex));

    // 1-bit signature tamper must fail closed.
    let mut sig_bytes = hex::decode(&sig_hex).expect("hex sig");
    sig_bytes[63] ^= 0x01;
    assert!(!verifier.verify(&ca.public_key_hex(), payload, &hex::encode(&sig_bytes)));

    // Non-canonical malleable S >= L must fail verify_strict.
    let mut non_canonical = hex::decode(&sig_hex).expect("hex sig");
    non_canonical[32..64].fill(0xff);
    assert!(!verifier.verify(&ca.public_key_hex(), payload, &hex::encode(&non_canonical)));

    // Redacted Debug must never expose private key hex.
    let secret_hex = hex::encode(ca.secret_bytes());
    let debug_out = format!("{ca:?}");
    assert!(!debug_out.contains(&secret_hex));
    assert!(debug_out.contains("<redacted>"));

    // --- Part B: Strict 0600 atomic persistence & fail-closed 0644 / symlink rejection ---
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("keys").join("swarm-ca.key");
    ca.save_to_file(&key_path).expect("save 0600 key");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path)
            .expect("stat saved key")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600, "saved Ed25519 key must be strictly 0600");
    }

    let loaded = Ed25519KeyPair::load_from_file(&key_path).expect("load 0600 key");
    assert_eq!(loaded, ca);
    assert_eq!(loaded.public_key_hex(), ca.public_key_hex());

    // load_or_generate must return existing key without regenerating.
    let loaded_again = Ed25519KeyPair::load_or_generate(&key_path).expect("load_or_generate");
    assert_eq!(loaded_again, ca);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bad_mode in [0o644, 0o640, 0o604, 0o660, 0o700] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad mode");
            assert!(
                Ed25519KeyPair::load_from_file(&key_path).is_err(),
                "expected mode {bad_mode:04o} to fail closed on load_from_file"
            );
            assert!(
                Ed25519KeyPair::load_or_generate(&key_path).is_err(),
                "expected mode {bad_mode:04o} to fail closed on load_or_generate without overwriting"
            );
        }
        // Restore 0600 and confirm original key was never overwritten.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore 0600");
        assert_eq!(
            Ed25519KeyPair::load_from_file(&key_path).expect("key intact"),
            ca
        );

        // Symlink must be rejected on both load and save.
        let link_path = tmp.path().join("keys").join("link.key");
        std::os::unix::fs::symlink(&key_path, &link_path).expect("symlink");
        assert!(Ed25519KeyPair::load_from_file(&link_path).is_err());
        assert!(ca.save_to_file(&link_path).is_err());
    }

    // --- Part C: Real ChaCha20-Poly1305 AEAD zero-knowledge RendezvousEnvelope ---
    let cipher = ChaCha20Poly1305Cipher;
    let swarm_key = SwarmKey::generate();
    let wrong_key = SwarmKey::generate();
    let nonce = ChaCha20Poly1305Cipher::generate_nonce();
    let swarm_id = SwarmId::from("swarm-zk-alpha");
    let sender = ca.peer_id();
    let plaintext = b"confidential prompt and board post never visible to rendezvous";

    let env = seal_rendezvous_envelope(
        &swarm_id,
        sender.clone(),
        &nonce,
        1_700_000_000_000,
        plaintext,
        swarm_key.as_bytes(),
        &cipher,
    )
    .expect("seal rendezvous envelope");

    // Zero-knowledge invariants: ciphertext and swarm_id_hash expose no plaintext.
    assert_eq!(env.swarm_id_hash, hash_swarm_id(&swarm_id));
    assert_ne!(env.swarm_id_hash, swarm_id.as_str());
    assert!(!env.ciphertext_b64.contains("confidential"));

    let opened = open_rendezvous_envelope(&env, &swarm_id, swarm_key.as_bytes(), &cipher)
        .expect("open valid envelope");
    assert_eq!(opened, plaintext);

    // Wrong key fails closed.
    assert!(open_rendezvous_envelope(&env, &swarm_id, wrong_key.as_bytes(), &cipher).is_err());

    // Wrong expected swarm_id fails closed.
    assert!(
        open_rendezvous_envelope(
            &env,
            &SwarmId::from("swarm-zk-other"),
            swarm_key.as_bytes(),
            &cipher,
        )
        .is_err()
    );

    // Tampered ciphertext (1-bit flip) fails closed.
    let mut bad_ct_env = env.clone();
    let mut ct_bytes = decode_base64(&bad_ct_env.ciphertext_b64).expect("decode ct");
    ct_bytes[0] ^= 0x80;
    bad_ct_env.ciphertext_b64 = encode_base64(&ct_bytes);
    assert!(
        open_rendezvous_envelope(&bad_ct_env, &swarm_id, swarm_key.as_bytes(), &cipher).is_err()
    );

    // Tampered AAD metadata (created_at_ms and sender_peer) fails closed.
    let mut bad_ts_env = env.clone();
    bad_ts_env.created_at_ms += 1;
    assert!(
        open_rendezvous_envelope(&bad_ts_env, &swarm_id, swarm_key.as_bytes(), &cipher).is_err()
    );

    let mut bad_sender_env = env.clone();
    bad_sender_env.sender_peer = other.peer_id();
    assert!(
        open_rendezvous_envelope(&bad_sender_env, &swarm_id, swarm_key.as_bytes(), &cipher)
            .is_err()
    );

    // Wrong key length and wrong nonce length fail closed.
    assert!(
        cipher
            .encrypt_with_key_slice(&[0u8; 31], &nonce, b"aad", plaintext)
            .is_err()
    );
    assert!(
        cipher
            .encrypt_with_key_slice(&[0u8; 33], &nonce, b"aad", plaintext)
            .is_err()
    );
    assert!(
        cipher
            .decrypt_with_key_slice(&[0u8; 16], &nonce, b"aad", &ct_bytes)
            .is_err()
    );
    for bad_nonce_len in [0usize, 8, 11, 13, 24] {
        let bad_nonce = vec![0x42u8; bad_nonce_len];
        assert!(
            cipher
                .encrypt(swarm_key.as_bytes(), &bad_nonce, b"aad", plaintext)
                .is_err()
        );
        assert!(
            cipher
                .decrypt(swarm_key.as_bytes(), &bad_nonce, b"aad", &ct_bytes)
                .is_err()
        );
    }
}

#[tokio::test]
async fn test2_iroh_quic_offline_sync_convergence_and_chunked_file_transfer() {
    let now_ms = 1_700_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let ca = Ed25519KeyPair::generate();
    let swarm_id = SwarmId::from("swarm-local-sync");
    let project = Some(ProjectSlug::from("epsilon"));

    // Peer A persists its 0600 key on disk; Peer B uses an in-memory key.
    let tmp = TempDir::new().expect("tempdir");
    let peer_a_key_path = tmp.path().join("peer-a.key");
    let peer_a_key =
        Ed25519KeyPair::load_or_generate(&peer_a_key_path).expect("persist peer A key");
    let peer_b_key = Ed25519KeyPair::generate();

    let cert_a = make_cert(
        &ca,
        "cert-a",
        swarm_id.as_str(),
        Some("epsilon"),
        peer_a_key.peer_id(),
        PeerRole::Coordinator,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let cert_b = make_cert(
        &ca,
        "cert-b",
        swarm_id.as_str(),
        Some("epsilon"),
        peer_b_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );

    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), project.clone());

    let peer_a = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::Persisted(peer_a_key_path))
            .with_authorizer(authz.clone())
            .with_join_cert(cert_a.clone())
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind peer A local iroh");

    let peer_b = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(peer_b_key.clone()))
            .with_authorizer(authz.clone())
            .with_join_cert(cert_b.clone())
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind peer B local iroh");

    assert_eq!(peer_a.layer(), TransportLayer::IrohQuic);
    assert_eq!(peer_b.layer(), TransportLayer::IrohQuic);
    assert_eq!(peer_a.local_peer_id(), &peer_a_key.peer_id());
    assert_eq!(peer_b.local_peer_id(), &peer_b_key.peer_id());
    assert!(
        peer_a
            .bound_sockets()
            .iter()
            .all(|sock| sock.ip().is_loopback()),
        "DisabledLocalOnly must bind strictly on loopback"
    );
    assert!(
        peer_b
            .bound_sockets()
            .iter()
            .all(|sock| sock.ip().is_loopback()),
        "DisabledLocalOnly must bind strictly on loopback"
    );

    peer_a
        .register_peer_addr(peer_b.local_endpoint_addr())
        .expect("register peer B on A");
    peer_b
        .register_peer_addr(peer_a.local_endpoint_addr())
        .expect("register peer A on B");

    // --- Part A: Offline multi-master signed sync convergence over real QUIC ---
    let mut sync_a = TestSyncLog::new(swarm_id.clone());
    let mut sync_b = TestSyncLog::new(swarm_id.clone());
    let verifier = Ed25519Verifier;

    // Both peers produce concurrent offline ops independently.
    let op_a1 = sync_a.create_signed_envelope(
        "op-a-1",
        peer_a_key.peer_id(),
        now_ms + 10,
        SyncOpKind::BoardPost {
            from: "coordinator".to_owned(),
            mentions: vec!["worker-b".to_owned()],
            body: "kick off wave 3b verification".to_owned(),
        },
        &peer_a_key,
    );
    assert!(sync_a.apply(op_a1.clone(), &cert_a, now_ms, &authz, &verifier));

    let op_a2 = sync_a.create_signed_envelope(
        "op-a-2",
        peer_a_key.peer_id(),
        now_ms + 20,
        SyncOpKind::MemberStateUpdate {
            member: "worker-b".to_owned(),
            state: MemberState::Working,
        },
        &peer_a_key,
    );
    assert!(sync_a.apply(op_a2.clone(), &cert_a, now_ms, &authz, &verifier));

    let op_b1 = sync_b.create_signed_envelope(
        "op-b-1",
        peer_b_key.peer_id(),
        now_ms + 15,
        SyncOpKind::BoardPost {
            from: "worker-b".to_owned(),
            mentions: vec!["coordinator".to_owned()],
            body: "iroh quic mTLS link ready".to_owned(),
        },
        &peer_b_key,
    );
    assert!(sync_b.apply(op_b1.clone(), &cert_b, now_ms, &authz, &verifier));

    // Exchange ops over real local QUIC (including a duplicate retry of op_a1 for idempotence).
    for op in [&op_a1, &op_a2, &op_a1] {
        let wire = serde_json::to_vec(&SyncWireFrame {
            cert: cert_a.clone(),
            envelope: op.clone(),
        })
        .expect("serialize sync frame");
        peer_a
            .send_frame(peer_b.local_peer_id(), ALPN_SWARM_SYNC, wire)
            .await
            .expect("send sync frame A -> B");
    }

    let wire_b1 = serde_json::to_vec(&SyncWireFrame {
        cert: cert_b.clone(),
        envelope: op_b1.clone(),
    })
    .expect("serialize sync frame b1");
    peer_b
        .send_frame(peer_a.local_peer_id(), ALPN_SWARM_SYNC, wire_b1)
        .await
        .expect("send sync frame B -> A");

    // Receive and apply on Peer B (3 frames: op_a1, op_a2, duplicate op_a1).
    let mut applied_on_b = 0usize;
    for _ in 0..3 {
        let (from_peer, alpn, payload) = peer_b
            .recv_frame()
            .await
            .expect("recv on B")
            .expect("frame present");
        assert_eq!(from_peer, peer_a_key.peer_id());
        assert_eq!(alpn, ALPN_SWARM_SYNC);
        let frame: SyncWireFrame = serde_json::from_slice(&payload).expect("decode sync frame");
        if sync_b.apply(frame.envelope, &frame.cert, now_ms, &authz, &verifier) {
            applied_on_b += 1;
        }
    }
    assert_eq!(
        applied_on_b, 2,
        "duplicate op_a1 must deduplicate idempotently"
    );

    // Receive and apply on Peer A (1 frame: op_b1).
    let (from_peer, alpn, payload) = peer_a
        .recv_frame()
        .await
        .expect("recv on A")
        .expect("frame present");
    assert_eq!(from_peer, peer_b_key.peer_id());
    assert_eq!(alpn, ALPN_SWARM_SYNC);
    let frame: SyncWireFrame = serde_json::from_slice(&payload).expect("decode sync frame");
    assert!(sync_a.apply(frame.envelope, &frame.cert, now_ms, &authz, &verifier));

    // Byte-identical multi-master convergence!
    assert_eq!(sync_a, sync_b);
    assert_eq!(sync_a.ops.len(), 3);
    assert_eq!(sync_a.clock.get(&peer_a_key.peer_id()), 2);
    assert_eq!(sync_a.clock.get(&peer_b_key.peer_id()), 1);

    // --- Part B: Chunked file transfer round-trip with SHA-256 verification over real QUIC ---
    let file_data: Vec<u8> = (0..200_000usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 3)) & 0xff) as u8)
        .collect();
    let (header, chunks) =
        test_chunk_file("xfer-quic-1", "artifacts/wave3b.bin", &file_data, 16 * 1024);
    assert!(chunks.len() > 1, "expected multi-chunk transfer");

    let header_bytes = serde_json::to_vec(&FileWireFrame::Header(header.clone())).expect("header");
    peer_a
        .send_frame(peer_b.local_peer_id(), ALPN_FILE_TRANSFER, header_bytes)
        .await
        .expect("send file header");
    for chunk in &chunks {
        let chunk_bytes = serde_json::to_vec(&FileWireFrame::Chunk(chunk.clone())).expect("chunk");
        peer_a
            .send_frame(peer_b.local_peer_id(), ALPN_FILE_TRANSFER, chunk_bytes)
            .await
            .expect("send file chunk");
    }

    let (from_peer, alpn, hdr_payload) = peer_b
        .recv_frame()
        .await
        .expect("recv file header")
        .expect("header frame");
    assert_eq!(from_peer, peer_a_key.peer_id());
    assert_eq!(alpn, ALPN_FILE_TRANSFER);
    let FileWireFrame::Header(recv_header) =
        serde_json::from_slice(&hdr_payload).expect("decode header")
    else {
        panic!("expected FileTransferHeader");
    };

    let mut recovered = Vec::with_capacity(recv_header.total_bytes as usize);
    let mut completed = false;
    for _ in 0..chunks.len() {
        let (from_peer, alpn, chunk_payload) = peer_b
            .recv_frame()
            .await
            .expect("recv file chunk")
            .expect("chunk frame");
        assert_eq!(from_peer, peer_a_key.peer_id());
        assert_eq!(alpn, ALPN_FILE_TRANSFER);
        let FileWireFrame::Chunk(chunk) =
            serde_json::from_slice(&chunk_payload).expect("decode chunk")
        else {
            panic!("expected FileTransferChunk");
        };
        assert_eq!(chunk.transfer_id, recv_header.transfer_id);
        assert_eq!(chunk.offset, recovered.len() as u64);
        recovered.extend_from_slice(&decode_base64(&chunk.data_b64).expect("decode chunk b64"));
        completed = chunk.eof;
    }
    assert!(completed);
    assert_eq!(recovered.len() as u64, recv_header.total_bytes);
    assert_eq!(sha256_hex(&recovered), recv_header.sha256_hex);
    assert_eq!(recovered, file_data);

    // --- Part C: Clean shutdown semantics ---
    peer_a.shutdown().await.expect("shutdown peer A");
    peer_b.shutdown().await.expect("shutdown peer B");
    assert!(peer_a.recv_frame().await.expect("eof on A").is_none());
    assert!(peer_b.recv_frame().await.expect("eof on B").is_none());
    assert!(
        peer_a
            .send_frame(peer_b.local_peer_id(), ALPN_SWARM_SYNC, b"after".to_vec())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test3_iroh_quic_unauthorized_peers_fail_closed_before_any_frame_delivered() {
    let now_ms = 1_700_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let ca = Ed25519KeyPair::generate();
    let rogue_ca = Ed25519KeyPair::generate();
    let swarm_id = SwarmId::from("swarm-zero-trust");
    let project = Some(ProjectSlug::from("epsilon"));

    // Guard check: relay enabled without JoinCertAuthorizer must fail closed at bind()
    // without touching any external network!
    assert!(
        IrohBusTransport::bind(IrohBusConfig::new(
            KeySource::Ephemeral,
            RelayConfig::PublicDefault,
        ))
        .await
        .is_err()
    );
    assert!(
        IrohBusTransport::bind(IrohBusConfig::new(
            KeySource::Ephemeral,
            RelayConfig::Custom(Url::parse("https://relay.example.invalid").expect("url")),
        ))
        .await
        .is_err()
    );

    let server_key = Ed25519KeyPair::generate();
    let good_key = Ed25519KeyPair::generate();
    let attacker_key = Ed25519KeyPair::generate();

    let server_cert = make_cert(
        &ca,
        "cert-server",
        swarm_id.as_str(),
        Some("epsilon"),
        server_key.peer_id(),
        PeerRole::Coordinator,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let good_cert = make_cert(
        &ca,
        "cert-good",
        swarm_id.as_str(),
        Some("epsilon"),
        good_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );

    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), project.clone());

    let server = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
            .with_authorizer(authz.clone())
            .with_join_cert(server_cert.clone())
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind server");

    let good_peer = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(good_key.clone()))
            .with_authorizer(authz.clone())
            .with_join_cert(good_cert.clone())
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind good peer");
    good_peer
        .register_peer_addr(server.local_endpoint_addr())
        .expect("register server on good peer");

    // Helper: spin up a local-only attacker endpoint with a chosen cert and verify send fails closed.
    let try_attack = |cert: Option<SignedJoinCert>, tag: &'static str| {
        let attacker_key = attacker_key.clone();
        let server_addr = server.local_endpoint_addr();
        let server_id = server.local_peer_id().clone();
        let clock = clock.clone();
        async move {
            let mut cfg =
                IrohBusConfig::local_only(KeySource::InMemory(attacker_key)).with_clock(clock);
            cfg.local_join_cert = cert;
            let attacker = IrohBusTransport::bind(cfg).await.expect("bind attacker");
            attacker
                .register_peer_addr(server_addr)
                .expect("register server on attacker");
            let res = attacker
                .send_frame(
                    &server_id,
                    ALPN_SWARM_SYNC,
                    format!("evil:{tag}").into_bytes(),
                )
                .await;
            assert!(
                res.is_err(),
                "expected unauthorized case '{tag}' to fail closed"
            );
            attacker.shutdown().await.expect("shutdown attacker");
        }
    };

    // (a) Missing join cert
    try_attack(None, "missing_cert").await;

    // (b) Wrong CA
    let wrong_ca_cert = make_cert(
        &rogue_ca,
        "cert-wrong-ca",
        swarm_id.as_str(),
        Some("epsilon"),
        attacker_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );
    try_attack(Some(wrong_ca_cert), "wrong_ca").await;

    // (c) Expired cert
    let expired_cert = make_cert(
        &ca,
        "cert-expired",
        swarm_id.as_str(),
        Some("epsilon"),
        attacker_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 10_000, now_ms),
    );
    try_attack(Some(expired_cert), "expired").await;

    // (d) Not-yet-valid cert
    let future_cert = make_cert(
        &ca,
        "cert-future",
        swarm_id.as_str(),
        Some("epsilon"),
        attacker_key.peer_id(),
        PeerRole::Worker,
        (now_ms + 1, now_ms + 600_000),
    );
    try_attack(Some(future_cert), "not_yet_valid").await;

    // (e) Stolen valid cert issued to good_peer, replayed by attacker's EndpointId!
    try_attack(Some(good_cert.clone()), "stolen_cert_peer_id_mismatch").await;

    // (f) Wrong project scope ([D58])
    let wrong_project_cert = make_cert(
        &ca,
        "cert-wrong-project",
        swarm_id.as_str(),
        Some("other-project"),
        attacker_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );
    try_attack(Some(wrong_project_cert), "wrong_project").await;

    // (g) Verify ZERO frames from any attack above entered the server inbox by sending
    //     one authorized canary frame from good_peer and asserting it is the VERY FIRST frame!
    good_peer
        .send_frame(
            server.local_peer_id(),
            ALPN_SWARM_SYNC,
            b"canary-ok".to_vec(),
        )
        .await
        .expect("authorized canary must succeed");
    let (from_peer, alpn, payload) = server
        .recv_frame()
        .await
        .expect("recv canary")
        .expect("canary frame");
    assert_eq!(from_peer, good_key.peer_id());
    assert_eq!(alpn, ALPN_SWARM_SYNC);
    assert_eq!(payload, b"canary-ok");

    // (h) Live revocation on an already-connected peer: revoke good_peer's cert on server,
    //     then verify good_peer's VERY NEXT frame is rejected fail-closed before delivery!
    server.revoke_cert("cert-good").expect("revoke cert-good");
    let revoked_res = good_peer
        .send_frame(
            server.local_peer_id(),
            ALPN_SWARM_SYNC,
            b"post-revocation-should-fail".to_vec(),
        )
        .await;
    assert!(
        revoked_res.is_err(),
        "revoked peer must fail closed on next stream"
    );

    // (i) Oversized frame (> MAX_FRAME_BYTES) fails closed immediately.
    let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
    assert!(
        good_peer
            .send_frame(server.local_peer_id(), ALPN_SWARM_SYNC, oversized)
            .await
            .is_err()
    );

    // (j) Mutual auth: client with authorizer rejects a rogue server presenting a wrong-CA cert
    //     BEFORE transmitting any application frame bytes!
    let rogue_server_key = Ed25519KeyPair::generate();
    let rogue_server_cert = make_cert(
        &rogue_ca,
        "cert-rogue-server",
        swarm_id.as_str(),
        Some("epsilon"),
        rogue_server_key.peer_id(),
        PeerRole::Coordinator,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let rogue_server = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(rogue_server_key))
            .with_authorizer(authz.clone())
            .with_join_cert(rogue_server_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind rogue server");
    good_peer
        .register_peer_addr(rogue_server.local_endpoint_addr())
        .expect("register rogue server");
    assert!(
        good_peer
            .send_frame(
                rogue_server.local_peer_id(),
                ALPN_SWARM_SYNC,
                b"secret-must-not-leak".to_vec(),
            )
            .await
            .is_err(),
        "client must reject rogue server cert before sending application frame"
    );

    // Confirm server and rogue_server both have completely empty inboxes on clean shutdown.
    good_peer.shutdown().await.expect("shutdown good peer");
    server.shutdown().await.expect("shutdown server");
    rogue_server
        .shutdown()
        .await
        .expect("shutdown rogue server");
    assert!(
        server.recv_frame().await.expect("server eof").is_none(),
        "no unauthorized or post-revocation frames may ever be delivered"
    );
    assert!(
        rogue_server
            .recv_frame()
            .await
            .expect("rogue server eof")
            .is_none(),
        "client must not deliver frames to rogue server"
    );
}

#[tokio::test]
async fn test4_server_rejects_oversized_handshake_and_oversized_frame_fail_closed() {
    use std::net::Ipv4Addr;

    use epsilon_bus::{EPSILON_BUS_ALPN, MAX_HANDSHAKE_BYTES};
    use iroh::endpoint::{NetReportConfig, PortmapperConfig, presets};
    use iroh::{Endpoint, RelayMode};

    let now_ms = 1_700_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let ca = Ed25519KeyPair::generate();
    let swarm_id = SwarmId::from("swarm-bounds");
    let project = Some(ProjectSlug::from("epsilon"));
    let server_key = Ed25519KeyPair::generate();
    let peer_key = Ed25519KeyPair::generate();

    let server_cert = make_cert(
        &ca,
        "cert-srv",
        swarm_id.as_str(),
        Some("epsilon"),
        server_key.peer_id(),
        PeerRole::Coordinator,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let peer_cert = make_cert(
        &ca,
        "cert-peer",
        swarm_id.as_str(),
        Some("epsilon"),
        peer_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), project.clone());

    let server = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(server_key))
            .with_authorizer(authz)
            .with_join_cert(server_cert)
            .with_clock(clock),
    )
    .await
    .expect("bind server");

    let raw_client = Endpoint::builder(presets::Minimal)
        .secret_key(peer_key.to_iroh_secret_key())
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .expect("bind raw client addr")
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind()
        .await
        .expect("bind raw client");

    // Attack 1: Claim oversized handshake length (> MAX_HANDSHAKE_BYTES) -> server closes immediately.
    let conn1 = raw_client
        .connect(server.local_endpoint_addr(), EPSILON_BUS_ALPN)
        .await
        .expect("connect raw 1");
    let (mut send1, mut recv1) = conn1.open_bi().await.expect("open_bi 1");
    let mut bad_hdr = [0u8; 5];
    bad_hdr[0] = 1; // WIRE_VERSION
    bad_hdr[1..5].copy_from_slice(&((MAX_HANDSHAKE_BYTES as u32) + 1).to_be_bytes());
    send1.write_all(&bad_hdr).await.expect("write bad hdr");
    let _ = send1.finish();
    let mut probe = [0u8; 1];
    assert!(
        recv1.read_exact(&mut probe).await.is_err(),
        "server must close connection on oversized handshake length"
    );

    // Attack 2: Complete valid authorized handshake, then claim payload_len = MAX_FRAME_BYTES + 1!
    let conn2 = raw_client
        .connect(server.local_endpoint_addr(), EPSILON_BUS_ALPN)
        .await
        .expect("connect raw 2");
    let (mut send2, mut recv2) = conn2.open_bi().await.expect("open_bi 2");
    let hello_json = serde_json::to_vec(&serde_json::json!({ "join_cert": peer_cert }))
        .expect("serialize hello");
    let mut hello_hdr = [0u8; 5];
    hello_hdr[0] = 1;
    hello_hdr[1..5].copy_from_slice(&(hello_json.len() as u32).to_be_bytes());
    send2.write_all(&hello_hdr).await.expect("write hello hdr");
    send2
        .write_all(&hello_json)
        .await
        .expect("write hello body");

    // Read ServerHello response.
    let mut srv_hdr = [0u8; 5];
    recv2
        .read_exact(&mut srv_hdr)
        .await
        .expect("read server hello hdr");
    let srv_len = u32::from_be_bytes([srv_hdr[1], srv_hdr[2], srv_hdr[3], srv_hdr[4]]) as usize;
    let mut srv_body = vec![0u8; srv_len];
    recv2
        .read_exact(&mut srv_body)
        .await
        .expect("read server hello body");

    // Now send valid ALPN + oversized payload_len (MAX_FRAME_BYTES + 1) without sending body.
    let alpn_bytes = ALPN_SWARM_SYNC.as_bytes();
    send2
        .write_all(&(alpn_bytes.len() as u16).to_be_bytes())
        .await
        .expect("write alpn_len");
    send2.write_all(alpn_bytes).await.expect("write alpn");
    send2
        .write_all(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes())
        .await
        .expect("write oversized payload_len");
    let _ = send2.finish();

    let mut ack = [0u8; 1];
    // Server may either return an error ACK byte or close the connection immediately; both fail closed.
    if let Ok(()) = recv2.read_exact(&mut ack).await {
        assert_ne!(ack[0], 0x00, "server must not ACK oversized frame");
    }

    raw_client.close().await;
    server.shutdown().await.expect("shutdown server");
    assert!(
        server.recv_frame().await.expect("server eof").is_none(),
        "no malformed or oversized frame may ever reach inbox"
    );
}

#[tokio::test]
async fn test5_client_without_authorizer_fails_closed_without_sending_payload() {
    let now_ms = 1_700_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let ca = Ed25519KeyPair::generate();
    let swarm_id = SwarmId::from("swarm-client-fail-closed");
    let project = Some(ProjectSlug::from("epsilon"));
    let authz = JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), project.clone());

    let server_key = Ed25519KeyPair::generate();
    let client_key = Ed25519KeyPair::generate();
    let canary_key = Ed25519KeyPair::generate();

    let server_cert = make_cert(
        &ca,
        "cert-server",
        swarm_id.as_str(),
        Some("epsilon"),
        server_key.peer_id(),
        PeerRole::Coordinator,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let client_cert = make_cert(
        &ca,
        "cert-client-no-authz",
        swarm_id.as_str(),
        Some("epsilon"),
        client_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );
    let canary_cert = make_cert(
        &ca,
        "cert-canary",
        swarm_id.as_str(),
        Some("epsilon"),
        canary_key.peer_id(),
        PeerRole::Worker,
        (now_ms - 1_000, now_ms + 600_000),
    );

    let server = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(server_key))
            .with_authorizer(authz.clone())
            .with_join_cert(server_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind server");

    // Client holds a valid CA-signed join cert so the server returns ServerHello::Accepted,
    // but intentionally has authorizer: None so client-side verify_server_cert MUST fail closed
    // before transmitting any application payload bytes.
    let client_no_authz = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(client_key))
            .with_join_cert(client_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind client without authorizer");
    client_no_authz
        .register_peer_addr(server.local_endpoint_addr())
        .expect("register server on client_no_authz");

    let send_res = client_no_authz
        .send_frame(
            server.local_peer_id(),
            ALPN_SWARM_SYNC,
            b"secret-payload-must-not-be-sent".to_vec(),
        )
        .await;
    match send_res {
        Err(BusError::InvalidState(msg)) => {
            assert!(
                msg.contains("peer authorizer is not configured"),
                "expected fail-closed authorizer error, got: {msg}"
            );
        }
        other => panic!("expected InvalidState(peer authorizer is not configured), got: {other:?}"),
    }

    // Send a canary from a properly configured peer and confirm it is the VERY FIRST frame
    // delivered to the server inbox (proving zero payload was transmitted by client_no_authz).
    let canary_peer = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(canary_key.clone()))
            .with_authorizer(authz)
            .with_join_cert(canary_cert)
            .with_clock(clock),
    )
    .await
    .expect("bind canary peer");
    canary_peer
        .register_peer_addr(server.local_endpoint_addr())
        .expect("register server on canary peer");
    canary_peer
        .send_frame(
            server.local_peer_id(),
            ALPN_SWARM_SYNC,
            b"authorized-canary-only".to_vec(),
        )
        .await
        .expect("canary frame must succeed");

    let (from_peer, alpn, payload) = server
        .recv_frame()
        .await
        .expect("recv canary")
        .expect("canary frame");
    assert_eq!(from_peer, canary_key.peer_id());
    assert_eq!(alpn, ALPN_SWARM_SYNC);
    assert_eq!(payload, b"authorized-canary-only");

    client_no_authz
        .shutdown()
        .await
        .expect("shutdown client_no_authz");
    canary_peer.shutdown().await.expect("shutdown canary_peer");
    server.shutdown().await.expect("shutdown server");
    assert!(
        server.recv_frame().await.expect("server eof").is_none(),
        "no payload from client with authorizer: None may ever reach server inbox"
    );
}
