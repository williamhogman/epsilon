//! Deterministic multi-node simulation tests for Wave 5 Slice 5b (`[D40]`, `[D56]`, `[D69]`,
//! `[D71]`, `PR-01`, `PR-02`, `PR-05`, `PR-06`, `PR-08`, ADR 0016, ADR 0019):
//! - 3-node partitioned swarm -> concurrent offline board posts -> reconnect & shuffled
//!   anti-entropy -> identical canonical `(lamport_ts, origin_peer, op_id)` order while preserving
//!   strictly monotonic local `BoardMessage::seq`
//! - Duplicate/replayed envelopes across direct + rendezvous + simulated restart -> zero
//!   double-wakes via durable `<swarm_dir>/delivered_ops.json`
//! - Tampered signature, wrong swarm, forged `op_id` digest, and revoked cert fail-closed rejection
//! - Cross-node `ProjectSlug` auto-link across SSH/HTTPS remotes + fail-closed collision & suggestion
//! - `UserAgent` migration -> signed `EpochFenceNotice` broadcast -> fenced old home write rejected,
//!   stale-epoch backup rejected, new-epoch backup verified & applied.

use std::sync::Arc;

use epsilon_core::{
    AddWorkerRequest, BusTransport, COORDINATOR_NAME, Clock, CosInstanceStore,
    CreateProjectRequest, CreateSwarmConfig, JoinCertAuthorizer, ProjectStore, RngSource,
    ScopeSyncEnvelope, ScopeSyncOpKind, SignatureSigner, SwarmDeps, SwarmManager, WorkspaceFs,
    issue_join_cert, normalize_git_remote, resolve_cross_node_project_slug, sign_backup_snapshot,
    sign_epoch_fence, verify_backup_snapshot, verify_epoch_fence,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, ALPN_SWARM_SYNC, EntryId, EntryKind, JoinCertClaims, MemberState, ModelConfig,
    PeerId, PeerRole, ProjectSlug, ProjectSlugResolution, PromptMode, RemoteProjectSummary,
    SessionEntry, SignedJoinCert, SwarmId, TransportLayer, UserAgentPlacement, WorkspaceMode,
};
use epsilon_sim::{
    FakeBusNetwork, FakeBusTransport, FakeEd25519Signer, FakeEd25519Verifier, FakeFs,
    FakeWorkspaceBackend, SeededRng, VirtualClock,
};

struct SimSwarmNode {
    label: &'static str,
    signer: FakeEd25519Signer,
    cert: SignedJoinCert,
    fs: Arc<FakeFs>,
    clock: Arc<VirtualClock>,
    rng: Arc<SeededRng>,
    swarm_dir: String,
    manager: SwarmManager,
    transport: FakeBusTransport,
}

impl SimSwarmNode {
    fn peer_id(&self) -> PeerId {
        self.signer.peer_id()
    }

    fn deps(&self) -> SwarmDeps {
        SwarmDeps {
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            rng: Arc::clone(&self.rng) as Arc<dyn RngSource>,
            fs: Arc::clone(&self.fs) as Arc<dyn WorkspaceFs>,
            workspace: Arc::new(FakeWorkspaceBackend::new()),
        }
    }

    async fn restart(&mut self) {
        self.manager = SwarmManager::load(self.deps(), &self.swarm_dir)
            .await
            .expect("reload swarm after simulated restart");
        self.manager
            .mark_all_stopped()
            .await
            .expect("mark_all_stopped on restart");
    }
}

#[allow(clippy::too_many_arguments)]
async fn make_node(
    label: &'static str,
    seed: u64,
    swarm_id: &SwarmId,
    project: &ProjectSlug,
    ca: &FakeEd25519Signer,
    role: PeerRole,
    network: &FakeBusNetwork,
    clock: Arc<VirtualClock>,
) -> SimSwarmNode {
    let signer = FakeEd25519Signer::from_label(label);
    let cert = issue_join_cert(
        JoinCertClaims {
            cert_id: format!("cert-{label}"),
            swarm_id: swarm_id.clone(),
            project: Some(project.clone()),
            peer_id: signer.peer_id(),
            role,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000_000,
        },
        ca,
    )
    .expect("issue join cert");

    let fs = Arc::new(FakeFs::new());
    let rng = Arc::new(SeededRng::new(seed));
    let deps = SwarmDeps {
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        rng: Arc::clone(&rng) as Arc<dyn RngSource>,
        fs: Arc::clone(&fs) as Arc<dyn WorkspaceFs>,
        workspace: Arc::new(FakeWorkspaceBackend::new()),
    };
    let swarm_dir = format!("/nodes/{label}/swarms/{swarm_id}");
    let mut manager = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: Some(swarm_id.clone()),
            title: "Mesh Sync Swarm".to_owned(),
            base_repo_path: format!("/nodes/{label}/repo"),
            swarm_dir: swarm_dir.clone(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: None,
            project: Some(project.clone()),
        },
    )
    .await
    .expect("create swarm");

    // Add a local named worker per node and put coordinator + worker into Waiting state.
    let worker_name = format!("worker-{label}");
    manager
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: worker_name.clone(),
            workspace_mode: WorkspaceMode::Inherit,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: String::new(),
            ephemeral: false,
        })
        .await
        .expect("add local worker");
    manager
        .set_member_state(COORDINATOR_NAME, MemberState::Waiting)
        .await
        .expect("coord waiting");
    manager
        .set_member_state(&worker_name, MemberState::Waiting)
        .await
        .expect("worker waiting");

    let transport = network
        .register_peer(signer.peer_id(), TransportLayer::IrohQuic)
        .expect("register peer");
    SimSwarmNode {
        label,
        signer,
        cert,
        fs,
        clock,
        rng,
        swarm_dir,
        manager,
        transport,
    }
}

#[tokio::test]
async fn three_node_partition_offline_posts_converge_canonically_with_monotonic_local_seq() {
    let clock = Arc::new(VirtualClock::new(10_000));
    let net_rng = Arc::new(SeededRng::new(501));
    let network = FakeBusNetwork::new(Arc::clone(&clock), net_rng);
    let verifier = FakeEd25519Verifier;

    let ca = FakeEd25519Signer::from_label("swarm-root-ca");
    let swarm_id = SwarmId::from("sw-mesh-5b");
    let project = ProjectSlug::from("mesh-app");
    let authz =
        JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), Some(project.clone()));

    let mut laptop = make_node(
        "laptop",
        101,
        &swarm_id,
        &project,
        &ca,
        PeerRole::Owner,
        &network,
        Arc::clone(&clock),
    )
    .await;
    let mut dev = make_node(
        "dev-server",
        202,
        &swarm_id,
        &project,
        &ca,
        PeerRole::Coordinator,
        &network,
        Arc::clone(&clock),
    )
    .await;
    let mut home = make_node(
        "home-server",
        303,
        &swarm_id,
        &project,
        &ca,
        PeerRole::Worker,
        &network,
        Arc::clone(&clock),
    )
    .await;

    let all_certs = [laptop.cert.clone(), dev.cert.clone(), home.cert.clone()];
    for cert in &all_certs {
        laptop.manager.register_peer_cert(cert.clone());
        dev.manager.register_peer_cert(cert.clone());
        home.manager.register_peer_cert(cert.clone());
    }

    // 1. Partition all 3 nodes from each other.
    network.partition(&laptop.peer_id(), &dev.peer_id());
    network.partition(&laptop.peer_id(), &home.peer_id());
    network.partition(&dev.peer_id(), &home.peer_id());

    // 2. Concurrent offline board posts on all 3 isolated partitions!
    clock.advance(100);
    let (m_l1, env_l1, _) = laptop
        .manager
        .post_board_signed(
            "coordinator",
            "@all laptop offline post 1",
            &[],
            false,
            laptop.peer_id(),
            &laptop.signer,
            &verifier,
        )
        .await
        .expect("laptop post 1");
    assert_eq!(m_l1.seq, 1);
    assert_eq!(m_l1.lamport_ts, Some(1));

    clock.advance(50);
    let (m_d1, _env_d1, _) = dev
        .manager
        .post_board_signed(
            "coordinator",
            "@all dev-server offline post 1",
            &[],
            false,
            dev.peer_id(),
            &dev.signer,
            &verifier,
        )
        .await
        .expect("dev post 1");
    assert_eq!(m_d1.seq, 1);
    assert_eq!(m_d1.lamport_ts, Some(1));

    let (m_d2, _env_d2, _) = dev
        .manager
        .post_board_signed(
            "worker-dev-server",
            "@coordinator dev-server offline post 2",
            &[],
            false,
            dev.peer_id(),
            &dev.signer,
            &verifier,
        )
        .await
        .expect("dev post 2");
    assert_eq!(m_d2.seq, 2);
    assert_eq!(m_d2.lamport_ts, Some(2));

    clock.advance(50);
    let (m_h1, _env_h1, _) = home
        .manager
        .post_board_signed(
            "worker-home-server",
            "@all home-server offline post 1",
            &[],
            false,
            home.peer_id(),
            &home.signer,
            &verifier,
        )
        .await
        .expect("home post 1");
    assert_eq!(m_h1.seq, 1);
    assert_eq!(m_h1.lamport_ts, Some(1));

    // Verify partition blocks sends while isolated.
    let blocked = laptop
        .transport
        .send_frame(
            &dev.peer_id(),
            ALPN_SWARM_SYNC,
            serde_json::to_vec(&env_l1).unwrap(),
        )
        .await;
    assert!(blocked.is_err());

    // 3. Heal partition and perform anti-entropy with shuffled arrival order across all 3 nodes.
    network.heal_all();
    let mut nodes = [laptop, dev, home];
    for src_idx in 0..nodes.len() {
        for dst_idx in 0..nodes.len() {
            if src_idx == dst_idx {
                continue;
            }
            let dst_seen = nodes[dst_idx].manager.sync_state().seen_op_ids().clone();
            let missing = nodes[src_idx].manager.sync_diff_missing(&dst_seen);
            let dst_peer = nodes[dst_idx].peer_id();
            for env in missing {
                let wire = serde_json::to_vec(&env).expect("serialize env");
                nodes[src_idx]
                    .transport
                    .send_frame(&dst_peer, ALPN_SWARM_SYNC, wire)
                    .await
                    .expect("send sync frame");
            }
        }
    }

    // Shuffle inboxes deterministically so each node receives envelopes in a different order.
    for node in &nodes {
        network.shuffle_inbox(&node.peer_id());
    }

    let now_ms = clock.now_ms();
    for node in &mut nodes {
        while let Some((_from, alpn, bytes)) = node.transport.recv_frame().await.expect("recv") {
            assert_eq!(alpn, ALPN_SWARM_SYNC);
            let env: ScopeSyncEnvelope = serde_json::from_slice(&bytes).expect("parse env");
            let outcome = node
                .manager
                .apply_remote_sync_envelope(env, now_ms, Some(&authz), &verifier)
                .await
                .expect("apply remote env");
            assert!(outcome.applied);
        }
    }

    // 4. Verify convergence:
    //    - Every node has strictly monotonic local `seq` 1..=4 (`PR-05`/`PR-06`)
    //    - Every node's `canonical_board_messages()` yields the EXACT SAME global sequence of
    //      `(lamport_ts, origin_peer, op_id, body)`!
    let mut canonical_projections = Vec::new();
    for node in &nodes {
        let local_board = node.manager.board_tail(0);
        assert_eq!(local_board.len(), 4, "node {} board len", node.label);
        let seqs: Vec<u64> = local_board.iter().map(|m| m.seq).collect();
        assert_eq!(
            seqs,
            vec![1, 2, 3, 4],
            "monotonic local seq on {}",
            node.label
        );

        type CanonicalEntry = (Option<u64>, Option<PeerId>, Option<String>, String);
        let canonical: Vec<CanonicalEntry> = node
            .manager
            .canonical_board_messages()
            .into_iter()
            .map(|m| (m.lamport_ts, m.origin_peer, m.op_id, m.body))
            .collect();
        canonical_projections.push(canonical);
    }

    assert_eq!(canonical_projections[0], canonical_projections[1]);
    assert_eq!(canonical_projections[1], canonical_projections[2]);
}

#[tokio::test]
async fn duplicate_replays_and_restart_never_double_wake_and_tampering_or_revocation_fails_closed()
{
    let clock = Arc::new(VirtualClock::new(20_000));
    let net_rng = Arc::new(SeededRng::new(777));
    let network = FakeBusNetwork::new(Arc::clone(&clock), net_rng);
    let verifier = FakeEd25519Verifier;

    let ca = FakeEd25519Signer::from_label("swarm-ca-dedup");
    let swarm_id = SwarmId::from("sw-dedup");
    let project = ProjectSlug::from("mesh-app");
    let authz =
        JoinCertAuthorizer::new(ca.public_key_hex(), swarm_id.clone(), Some(project.clone()));

    let mut owner = make_node(
        "laptop",
        11,
        &swarm_id,
        &project,
        &ca,
        PeerRole::Owner,
        &network,
        Arc::clone(&clock),
    )
    .await;
    let mut worker_node = make_node(
        "dev-server",
        22,
        &swarm_id,
        &project,
        &ca,
        PeerRole::Worker,
        &network,
        Arc::clone(&clock),
    )
    .await;

    owner.manager.register_peer_cert(owner.cert.clone());
    owner.manager.register_peer_cert(worker_node.cert.clone());
    worker_node.manager.register_peer_cert(owner.cert.clone());
    worker_node
        .manager
        .register_peer_cert(worker_node.cert.clone());

    // Owner posts mentioning `@worker-dev-server`.
    let (_msg, env1, _owner_wakes) = owner
        .manager
        .post_board_signed(
            "coordinator",
            "@worker-dev-server build slice 5b",
            &[],
            false,
            owner.peer_id(),
            &owner.signer,
            &verifier,
        )
        .await
        .expect("owner post");

    // 1. First delivery on worker_node wakes `worker-dev-server` ONCE.
    let now_ms = clock.now_ms();
    let first = worker_node
        .manager
        .apply_remote_sync_envelope(env1.clone(), now_ms, Some(&authz), &verifier)
        .await
        .expect("first apply");
    assert!(first.applied);
    assert_eq!(first.wake_ups.len(), 1);
    assert_eq!(first.wake_ups[0].member, "worker-dev-server");
    assert!(
        worker_node
            .manager
            .delivered_op_ids()
            .get("worker-dev-server")
            .is_some_and(|s| s.contains(&env1.op_id))
    );

    // 2. Duplicate delivery (direct + rendezvous overlap) -> ZERO double-wake!
    let dup = worker_node
        .manager
        .apply_remote_sync_envelope(env1.clone(), now_ms, Some(&authz), &verifier)
        .await
        .expect("duplicate apply is idempotent");
    assert!(!dup.applied);
    assert!(dup.board_message.is_none());
    assert!(dup.wake_ups.is_empty());

    // 3. Simulated daemon restart (`SwarmManager::load`) reloads `sync_log.jsonl` + `delivered_ops.json`
    //    -> replaying `env1` after restart STILL produces ZERO double-wake!
    worker_node.restart().await;
    worker_node.manager.register_peer_cert(owner.cert.clone());
    worker_node
        .manager
        .register_peer_cert(worker_node.cert.clone());

    let after_restart = worker_node
        .manager
        .apply_remote_sync_envelope(env1.clone(), now_ms, Some(&authz), &verifier)
        .await
        .expect("post-restart replay is idempotent");
    assert!(!after_restart.applied);
    assert!(after_restart.wake_ups.is_empty());
    assert_eq!(worker_node.manager.board_tail(0).len(), 1);

    // 4. Fail-closed checks: tampered signature, wrong swarm, and forged op_id digest!
    let mut tampered_sig = env1.clone();
    tampered_sig.op_id = "op-tampered-sig".to_owned();
    tampered_sig.signature_hex = "00".repeat(64);
    assert!(
        worker_node
            .manager
            .apply_remote_sync_envelope(tampered_sig, now_ms, Some(&authz), &verifier)
            .await
            .is_err()
    );

    let mut wrong_swarm = owner.manager.sync_state().create_signed_envelope(
        "op-wrong-swarm",
        owner.peer_id(),
        now_ms,
        ScopeSyncOpKind::Message {
            from: "coordinator".to_owned(),
            mentions: vec![],
            body: "wrong".to_owned(),

            thread_id: None,
            reply_to: None,
            delegated_by: None,
        },
        &owner.signer,
    );
    wrong_swarm.scope_id = epsilon_proto::ScopeId::new("sw-other").unwrap();
    wrong_swarm.swarm_id = Some(SwarmId::from("sw-other"));
    wrong_swarm.signature_hex = owner.signer.sign(&wrong_swarm.canonical_bytes());
    assert!(
        worker_node
            .manager
            .apply_remote_sync_envelope(wrong_swarm, now_ms, Some(&authz), &verifier)
            .await
            .is_err()
    );

    // Forged op_id digest (reusing env1.op_id with different body, validly signed!).
    let mut equivocation = env1.clone();
    equivocation.kind = ScopeSyncOpKind::Message {
        from: "coordinator".to_owned(),
        mentions: vec!["worker-dev-server".to_owned()],
        body: "@worker-dev-server FORGED BODY".to_owned(),

        thread_id: None,
        reply_to: None,
        delegated_by: None,
    };
    equivocation.signature_hex = owner.signer.sign(&equivocation.canonical_bytes());
    assert!(
        worker_node
            .manager
            .apply_remote_sync_envelope(equivocation, now_ms, Some(&authz), &verifier)
            .await
            .is_err()
    );

    // 5. Revoke worker_node's cert via signed RevokeCert envelope -> future envelopes from that
    //    cert fail closed BEFORE and AFTER restart!
    let revoke_env = owner.manager.sync_state().create_signed_envelope(
        "op-revoke-worker",
        owner.peer_id(),
        now_ms + 10,
        ScopeSyncOpKind::RevokeCert {
            cert_id: worker_node.cert.claims.cert_id.clone(),
        },
        &owner.signer,
    );
    let rev_applied = owner
        .manager
        .apply_remote_sync_envelope(revoke_env.clone(), now_ms + 10, Some(&authz), &verifier)
        .await
        .expect("apply revoke cert");
    assert!(rev_applied.applied);

    let (_wmsg, w_env, _) = worker_node
        .manager
        .post_board_signed(
            "worker-dev-server",
            "post from revoked cert",
            &[],
            false,
            worker_node.peer_id(),
            &worker_node.signer,
            &verifier,
        )
        .await
        .expect("worker offline post");

    assert!(
        owner
            .manager
            .apply_remote_sync_envelope(w_env.clone(), now_ms + 20, Some(&authz), &verifier)
            .await
            .is_err(),
        "envelope from revoked cert must fail closed"
    );

    // Restart owner and verify revocation persisted via `sync_log.jsonl`.
    owner.restart().await;
    owner.manager.register_peer_cert(owner.cert.clone());
    owner.manager.register_peer_cert(worker_node.cert.clone());
    assert!(
        owner
            .manager
            .apply_remote_sync_envelope(w_env, now_ms + 30, Some(&authz), &verifier)
            .await
            .is_err(),
        "revocation must persist across restart"
    );
}

#[tokio::test]
async fn cross_node_project_slug_auto_links_normalized_remotes_and_blocks_collisions() {
    let clock = Arc::new(VirtualClock::new(50_000));
    let fs = Arc::new(FakeFs::new());
    let store = ProjectStore::new("/home/dev-server", fs, clock);

    let rec = store
        .create(CreateProjectRequest {
            slug: ProjectSlug::from("app"),
            title: "Main App".to_owned(),
            repo_path: "/repos/app".to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: Some("git@example.com:Org/App.git".to_owned()),
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: None,
            direnv_mode: None,
            cos: None,
        })
        .await
        .expect("create project with ssh remote");
    assert_eq!(
        rec.canonical_git_remote.as_deref(),
        Some("example.com/org/app")
    );

    // Reject path-traversal remote fail-closed on store create.
    assert!(
        store
            .create(CreateProjectRequest {
                slug: ProjectSlug::from("bad-remote"),
                title: "Bad".to_owned(),
                repo_path: "/repos/bad".to_owned(),
                kind: epsilon_proto::ProjectKind::Repo,
                area_uuid: None,
                canonical_git_remote: Some("https://example.com/org/../escape.git".to_owned()),
                default_model: None,
                token_budget: None,
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: Vec::new(),
                reflection_policy: None,
                direnv_mode: None,
                cos: None,
            })
            .await
            .is_err()
    );

    let peer_dev = PeerId::from("peer-dev-server");
    let peer_catalog = vec![RemoteProjectSummary {
        peer_id: peer_dev.clone(),
        slug: rec.slug.clone(),
        title: rec.title.clone(),
        canonical_git_remote: rec.canonical_git_remote.clone(),
        area_uuid: None,
    }];

    // Same repo via HTTPS trailing slash auto-links to `app`!
    assert_eq!(
        normalize_git_remote("https://example.com/org/app/").as_deref(),
        Some("example.com/org/app")
    );
    let auto_linked = resolve_cross_node_project_slug(
        None,
        Some("https://example.com/org/app/"),
        "/home/laptop/work/app-checkout",
        &peer_catalog,
    )
    .expect("resolve auto-link");
    assert_eq!(
        auto_linked,
        ProjectSlugResolution::AutoLinked {
            slug: ProjectSlug::from("app"),
            matched_peers: vec![peer_dev.clone()],
            canonical_remote: "example.com/org/app".to_owned(),
            area_uuid: None,
        }
    );

    // Different remote wanting the same slug `app` fails closed with Collision + deterministic suggestion!
    let collision = resolve_cross_node_project_slug(
        Some(&ProjectSlug::from("app")),
        Some("https://example.com/otherteam/app.git"),
        "/home/laptop/work/other-app",
        &peer_catalog,
    )
    .expect("resolve collision");
    assert_eq!(
        collision,
        ProjectSlugResolution::Collision {
            slug: ProjectSlug::from("app"),
            conflicting_peers: vec![peer_dev],
            suggested_slug: ProjectSlug::from("app-otherteam"),
        }
    );
}

#[tokio::test]
async fn user_agent_epoch_fence_broadcast_and_backup_replication_fail_closed_on_stale_home() {
    let clock = Arc::new(VirtualClock::new(100_000));
    let net_rng = Arc::new(SeededRng::new(909));
    let network = FakeBusNetwork::new(Arc::clone(&clock), net_rng);
    let verifier = FakeEd25519Verifier;

    let home_a = FakeEd25519Signer::from_label("home-server-a");
    let home_b = FakeEd25519Signer::from_label("home-server-b");
    let rogue = FakeEd25519Signer::from_label("rogue-node");

    let tx_a = network
        .register_peer(home_a.peer_id(), TransportLayer::IrohQuic)
        .expect("reg A");
    let tx_b = network
        .register_peer(home_b.peer_id(), TransportLayer::IrohQuic)
        .expect("reg B");

    let fs_a = Arc::new(FakeFs::new());
    let fs_b = Arc::new(FakeFs::new());
    let rng_a = Arc::new(SeededRng::new(1001));
    let rng_b = Arc::new(SeededRng::new(1002));

    let store_a = CosInstanceStore::mesh(
        "/home/a",
        fs_a,
        Arc::clone(&clock) as Arc<dyn Clock>,
        rng_a as Arc<dyn RngSource>,
    );
    let mut store_b = CosInstanceStore::mesh(
        "/home/b",
        fs_b,
        Arc::clone(&clock) as Arc<dyn Clock>,
        rng_b as Arc<dyn RngSource>,
    );

    // 1. Initialize UserAgent on home_a at epoch 1 and append an entry.
    let rec_a1 = store_a
        .init_pinned_cos(
            "Persistent User Agent",
            home_a.peer_id().as_str(),
            ModelConfig::new("gemini-4-neon"),
            epsilon_proto::CosBoundaryPolicy::Standard,
            epsilon_proto::ReplicationScope::MeshWide,
        )
        .await
        .expect("init pinned on A");
    assert_eq!(rec_a1.epoch, 1);
    store_a
        .assert_active_home_writer(home_a.peer_id().as_str())
        .await
        .expect("A is active writer");

    let tree_a1 = store_a.load_session_tree().await.expect("load tree A");
    let root_id = tree_a1.head_id().cloned().expect("root id");
    store_a
        .append_entry_fenced(
            1,
            SessionEntry {
                id: EntryId::from("ent-u1"),
                parent_id: Some(root_id),
                ts_ms: clock.now_ms() + 10,
                kind: EntryKind::UserMessage {
                    text: "Summarize mesh status".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
        )
        .await
        .expect("append entry at epoch 1");

    let tree_a1 = store_a.load_session_tree().await.expect("reload tree A");
    let entries_a1: Vec<SessionEntry> = tree_a1
        .entry_ids()
        .iter()
        .filter_map(|id| tree_a1.get(id).cloned())
        .collect();
    let snap_epoch1 = sign_backup_snapshot(
        rec_a1.session_id.clone(),
        home_a.peer_id(),
        1,
        entries_a1,
        clock.now_ms() + 20,
        &home_a,
    )
    .expect("sign epoch-1 backup");
    verify_backup_snapshot(&snap_epoch1, &verifier).expect("verify epoch-1 backup");

    // 2. Replicate epoch-1 backup to home_b; home_b is read-only backup (cannot write!).
    let applied_ep1 = store_b
        .apply_backup_snapshot(&snap_epoch1, &verifier)
        .await
        .expect("apply epoch-1 backup on B");
    assert_eq!(applied_ep1, 1);
    assert!(
        store_b
            .assert_active_home_writer(home_b.peer_id().as_str())
            .await
            .is_err(),
        "backup peer B must not be allowed to write while A is pinned home"
    );

    // 3. Migrate UserAgent from home_a -> home_b (epoch 1 -> 2), sign EpochFenceNotice, and
    //    broadcast over FakeBusTransport (`ALPN_MESH_CTRL`)!
    clock.advance(1_000);
    let rec_a2 = store_a
        .migrate_home(1, home_b.peer_id().as_str())
        .await
        .expect("migrate A -> B");
    assert_eq!(rec_a2.epoch, 2);

    // Old home A is immediately fenced against writes!
    assert!(
        store_a
            .assert_active_home_writer(home_a.peer_id().as_str())
            .await
            .is_err(),
        "old home A must be fenced after migration"
    );

    let fence_notice = sign_epoch_fence(
        rec_a2.session_id.clone(),
        home_b.peer_id(),
        2,
        1,
        clock.now_ms(),
        &home_a,
    )
    .expect("sign epoch fence");
    verify_epoch_fence(&fence_notice, &verifier).expect("verify epoch fence");

    let wire = serde_json::to_vec(&fence_notice).expect("serialize fence");
    tx_a.send_frame(&home_b.peer_id(), ALPN_MESH_CTRL, wire)
        .await
        .expect("broadcast fence");
    let (_from, alpn, received) = tx_b.recv_frame().await.expect("recv").expect("frame");
    assert_eq!(alpn, ALPN_MESH_CTRL);
    let recv_notice: epsilon_proto::EpochFenceNotice =
        serde_json::from_slice(&received).expect("parse fence");

    let rec_b2 = store_b
        .apply_epoch_fence(&recv_notice, Some(home_b.peer_id().as_str()), &verifier)
        .await
        .expect("apply fence on B");
    assert_eq!(rec_b2.epoch, 2);
    assert_eq!(
        rec_b2.placement,
        UserAgentPlacement::Pinned {
            server_id: home_b.peer_id().as_str().to_owned(),
        }
    );
    store_b
        .assert_active_home_writer(home_b.peer_id().as_str())
        .await
        .expect("B is now active home writer");

    // 4. Fail-closed checks on fenced/stale/tampered notices & backups:
    //    - Replaying equal epoch-2 fence fails closed
    assert!(
        store_b
            .apply_epoch_fence(&recv_notice, Some(home_b.peer_id().as_str()), &verifier)
            .await
            .is_err()
    );
    //    - Tampered fence signature fails closed
    let mut bad_fence = recv_notice.clone();
    bad_fence.new_epoch = 3;
    assert!(
        store_b
            .apply_epoch_fence(&bad_fence, Some(home_b.peer_id().as_str()), &verifier)
            .await
            .is_err()
    );
    //    - Stale epoch-1 backup from old home A fails closed on B
    assert!(
        store_b
            .apply_backup_snapshot(&snap_epoch1, &verifier)
            .await
            .is_err()
    );
    //    - Forged epoch-2 backup from old home A (wrong home_peer) fails closed on B
    let forged_from_a = sign_backup_snapshot(
        rec_b2.session_id.clone(),
        home_a.peer_id(),
        2,
        snap_epoch1.entries.clone(),
        clock.now_ms() + 10,
        &home_a,
    )
    .expect("sign forged from A");
    assert!(
        store_b
            .apply_backup_snapshot(&forged_from_a, &verifier)
            .await
            .is_err()
    );
    //    - Rogue signer pretending to be home_b fails closed on sign AND verify!
    assert!(
        sign_backup_snapshot(
            rec_b2.session_id.clone(),
            home_b.peer_id(),
            2,
            snap_epoch1.entries.clone(),
            clock.now_ms() + 10,
            &rogue,
        )
        .is_err()
    );

    // 5. New home B appends epoch-2 entry to promoted `session.jsonl`, signs epoch-2 backup,
    //    and fenced old home A verifies & accepts it as read-only backup!
    let tree_b2 = store_b
        .load_session_tree()
        .await
        .expect("promoted tree on B");
    let head_b = tree_b2.head_id().cloned().expect("head B");
    store_b
        .append_entry_fenced(
            2,
            SessionEntry {
                id: EntryId::from("ent-u2"),
                parent_id: Some(head_b),
                ts_ms: clock.now_ms() + 50,
                kind: EntryKind::UserMessage {
                    text: "Continuing from new home B".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
        )
        .await
        .expect("append on new home B");

    let tree_b2 = store_b.load_session_tree().await.expect("reload tree B");
    let entries_b2: Vec<SessionEntry> = tree_b2
        .entry_ids()
        .iter()
        .filter_map(|id| tree_b2.get(id).cloned())
        .collect();
    let snap_epoch2 = sign_backup_snapshot(
        rec_b2.session_id.clone(),
        home_b.peer_id(),
        2,
        entries_b2,
        clock.now_ms() + 60,
        &home_b,
    )
    .expect("sign epoch-2 backup on B");

    // Tampered entry body breaks SHA-256 digest verification fail-closed.
    let mut tampered_snap = snap_epoch2.clone();
    tampered_snap.entries.pop();
    assert!(verify_backup_snapshot(&tampered_snap, &verifier).is_err());

    let mut store_a_mut = store_a;
    let applied_ep2 = store_a_mut
        .apply_backup_snapshot(&snap_epoch2, &verifier)
        .await
        .expect("old home A accepts verified epoch-2 backup from new home B");
    assert_eq!(applied_ep2, 2);
}

#[tokio::test]
async fn must3_apply_peer_signed_rejects_unprivileged_revoke_cert_fail_closed() {
    let clock = Arc::new(VirtualClock::new(30_000));
    let net_rng = Arc::new(SeededRng::new(303));
    let network = FakeBusNetwork::new(Arc::clone(&clock), net_rng);
    let verifier = FakeEd25519Verifier;

    let ca = FakeEd25519Signer::from_label("ca-must3");
    let swarm_id = SwarmId::from("sw-must3");
    let project = ProjectSlug::from("mesh-app");

    let mut worker = make_node(
        "dev-server",
        31,
        &swarm_id,
        &project,
        &ca,
        PeerRole::Worker,
        &network,
        Arc::clone(&clock),
    )
    .await;

    // Non-admin worker crafts a validly signed `RevokeCert` envelope without JoinCertAuthorizer.
    let forged_revoke = worker.manager.sync_state().create_signed_envelope(
        "op-unprivileged-revoke",
        worker.peer_id(),
        clock.now_ms(),
        ScopeSyncOpKind::RevokeCert {
            cert_id: "cert-laptop".to_owned(),
        },
        &worker.signer,
    );

    // Must fail closed when `authz = None` (`apply_peer_signed`).
    assert!(
        worker
            .manager
            .apply_remote_sync_envelope(forged_revoke, clock.now_ms(), None, &verifier)
            .await
            .is_err(),
        "apply_peer_signed must reject ScopeSyncOpKind::RevokeCert fail-closed"
    );
    assert!(worker.manager.sync_state().revoked_certs().is_empty());
}

#[tokio::test]
async fn must1_and_must2_rogue_fence_rejected_and_roundtrip_plus_three_node_migrations_preserve_history()
 {
    let clock = Arc::new(VirtualClock::new(200_000));
    let verifier = FakeEd25519Verifier;

    let node_a = FakeEd25519Signer::from_label("ua-node-a");
    let node_b = FakeEd25519Signer::from_label("ua-node-b");
    let node_c = FakeEd25519Signer::from_label("ua-node-c");
    let rogue = FakeEd25519Signer::from_label("ua-rogue");

    let fs_a = Arc::new(FakeFs::new());
    let fs_b = Arc::new(FakeFs::new());
    let fs_c = Arc::new(FakeFs::new());

    let mut store_a = CosInstanceStore::mesh(
        "/ua/a",
        Arc::clone(&fs_a) as Arc<dyn WorkspaceFs>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::new(SeededRng::new(11)) as Arc<dyn RngSource>,
    );
    let mut store_b = CosInstanceStore::mesh(
        "/ua/b",
        Arc::clone(&fs_b) as Arc<dyn WorkspaceFs>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::new(SeededRng::new(22)) as Arc<dyn RngSource>,
    );
    let mut store_c = CosInstanceStore::mesh(
        "/ua/c",
        Arc::clone(&fs_c) as Arc<dyn WorkspaceFs>,
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::new(SeededRng::new(33)) as Arc<dyn RngSource>,
    );

    // Epoch 1 on A: append turn 1 and replicate backup to both B and C.
    let rec_a1 = store_a
        .init_pinned_cos(
            "Persistent User Agent",
            node_a.peer_id().as_str(),
            ModelConfig::new("gemini-4-neon"),
            epsilon_proto::CosBoundaryPolicy::Standard,
            epsilon_proto::ReplicationScope::MeshWide,
        )
        .await
        .expect("init A");
    let root_id = store_a
        .load_session_tree()
        .await
        .expect("tree A")
        .head_id()
        .cloned()
        .expect("root");
    store_a
        .append_entry_fenced(
            1,
            SessionEntry {
                id: EntryId::from("ent-turn-1"),
                parent_id: Some(root_id),
                ts_ms: clock.now_ms() + 1,
                kind: EntryKind::UserMessage {
                    text: "epoch-1 turn".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
        )
        .await
        .expect("append turn 1 on A");

    let tree_a1 = store_a.load_session_tree().await.expect("tree A1");
    let entries_a1: Vec<SessionEntry> = tree_a1
        .entry_ids()
        .iter()
        .filter_map(|id| tree_a1.get(id).cloned())
        .collect();
    let snap1 = sign_backup_snapshot(
        rec_a1.session_id.clone(),
        node_a.peer_id(),
        1,
        entries_a1,
        clock.now_ms() + 2,
        &node_a,
    )
    .expect("sign snap1");
    store_b
        .apply_backup_snapshot(&snap1, &verifier)
        .await
        .expect("apply snap1 on B");
    store_c
        .apply_backup_snapshot(&snap1, &verifier)
        .await
        .expect("apply snap1 on C");

    // MUST #1: Rogue self-signed EpochFenceNotice with u64::MAX must FAIL CLOSED!
    let rogue_fence = sign_epoch_fence(
        rec_a1.session_id.clone(),
        rogue.peer_id(),
        u64::MAX,
        1,
        clock.now_ms() + 5,
        &rogue,
    )
    .expect("rogue self-signs fence");
    assert!(
        store_b
            .apply_epoch_fence(&rogue_fence, Some(node_b.peer_id().as_str()), &verifier)
            .await
            .is_err(),
        "rogue un-authorized EpochFenceNotice must fail closed"
    );

    // Migrate A -> B (epoch 2): broadcast fence to B (new home) and C (bystander backup!).
    clock.advance(100);
    store_a
        .migrate_home(1, node_b.peer_id().as_str())
        .await
        .expect("migrate A -> B");
    let fence_ab = sign_epoch_fence(
        rec_a1.session_id.clone(),
        node_b.peer_id(),
        2,
        1,
        clock.now_ms(),
        &node_a,
    )
    .expect("sign fence A -> B");
    store_b
        .apply_epoch_fence(&fence_ab, Some(node_b.peer_id().as_str()), &verifier)
        .await
        .expect("apply fence A -> B on B");
    store_c
        .apply_epoch_fence(&fence_ab, Some(node_c.peer_id().as_str()), &verifier)
        .await
        .expect("apply fence A -> B on bystander C");

    // Bystander C MUST NOT have prematurely materialized `session.jsonl`!
    assert!(
        !fs_c.exists(&store_c.session_path()).await.expect("exists"),
        "bystander C must not create session.jsonl when B becomes home"
    );

    // Epoch 2 on B: append turn 2 and replicate backup to both A (for A->B->A) and C (for A->B->C)!
    let head_b = store_b
        .load_session_tree()
        .await
        .expect("tree B")
        .head_id()
        .cloned()
        .expect("head B");
    store_b
        .append_entry_fenced(
            2,
            SessionEntry {
                id: EntryId::from("ent-turn-2"),
                parent_id: Some(head_b),
                ts_ms: clock.now_ms() + 10,
                kind: EntryKind::UserMessage {
                    text: "epoch-2 turn MUST SURVIVE".to_owned(),
                    mode: PromptMode::Normal,

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
        )
        .await
        .expect("append turn 2 on B");

    let tree_b2 = store_b.load_session_tree().await.expect("tree B2");
    let entries_b2: Vec<SessionEntry> = tree_b2
        .entry_ids()
        .iter()
        .filter_map(|id| tree_b2.get(id).cloned())
        .collect();
    let snap2 = sign_backup_snapshot(
        rec_a1.session_id.clone(),
        node_b.peer_id(),
        2,
        entries_b2,
        clock.now_ms() + 20,
        &node_b,
    )
    .expect("sign snap2");
    store_a
        .apply_backup_snapshot(&snap2, &verifier)
        .await
        .expect("apply snap2 on old home A");
    store_c
        .apply_backup_snapshot(&snap2, &verifier)
        .await
        .expect("apply snap2 on bystander C");

    // Scenario A: Round-trip migration B -> A (epoch 3) MUST overwrite A's stale epoch-1 session.jsonl!
    let fence_ba = sign_epoch_fence(
        rec_a1.session_id.clone(),
        node_a.peer_id(),
        3,
        2,
        clock.now_ms() + 30,
        &node_b,
    )
    .expect("sign fence B -> A");
    store_a
        .apply_epoch_fence(&fence_ba, Some(node_a.peer_id().as_str()), &verifier)
        .await
        .expect("apply round-trip fence B -> A on A");
    let restored_a = store_a
        .load_session_tree()
        .await
        .expect("tree A after B->A");
    assert!(
        restored_a.get(&EntryId::from("ent-turn-1")).is_some(),
        "A->B->A must preserve epoch-1 turn"
    );
    assert!(
        restored_a.get(&EntryId::from("ent-turn-2")).is_some(),
        "A->B->A must preserve epoch-2 turn from backup.jsonl"
    );

    // Scenario B: 3-node migration B -> C (epoch 3) MUST promote C's epoch-2 backup.jsonl!
    let fence_bc = sign_epoch_fence(
        rec_a1.session_id.clone(),
        node_c.peer_id(),
        3,
        2,
        clock.now_ms() + 40,
        &node_b,
    )
    .expect("sign fence B -> C");
    store_c
        .apply_epoch_fence(&fence_bc, Some(node_c.peer_id().as_str()), &verifier)
        .await
        .expect("apply 3-node fence B -> C on C");
    let restored_c = store_c
        .load_session_tree()
        .await
        .expect("tree C after A->B->C");
    assert!(
        restored_c.get(&EntryId::from("ent-turn-1")).is_some(),
        "A->B->C must preserve epoch-1 turn"
    );
    assert!(
        restored_c.get(&EntryId::from("ent-turn-2")).is_some(),
        "A->B->C must preserve epoch-2 turn from backup.jsonl"
    );
}
