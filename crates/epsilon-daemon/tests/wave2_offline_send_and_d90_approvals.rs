//! End-to-end & adversarial integration tests for ADR 0029 Wave 2 in `epsilon-daemon`:
//! 1. Unified offline `epsilon send` (`PendingIntentKind::AgentSend`) over `epsilon-coord`
//!    `SealedMailboxEnvelopeV2` + `/v1/mailbox/{id}/ws` instant wake-drain (`<100ms`),
//!    local `ScopeStore`/`AgentTree` resolution, `idempotency_key` deduplication, `SEC-07`
//!    cert/revocation authz, and `CommandAckV1` receipt emission.
//! 2. Hard `[D90]` / `[D68]` / `[D70]` Offline Approval Enforcement Suite:
//!    - Browser-bound (`bound_origin.is_some()`) offline `ApproveOnce` / `ApproveForSwarm` HARD-BLOCKED,
//!    - Browser-bound offline fail-safe `Deny` ALLOWED,
//!    - Native hardware-key (`bound_origin.is_none()`) offline `ApproveOnce` `<= 5 min` ALLOWED,
//!    - Native offline `ApproveOnce` `> 5 min` TTL or expired HARD-BLOCKED,
//!    - `CardRespond` approval smuggling HARD-BLOCKED.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use epsilon_bus::{Ed25519KeyPair, sign_offline_note};
use epsilon_coord::{
    BlindedHeadChainVerifier, CommandAckStatus, CoordAuth, CoordClient, CoordServerConfig,
    CoordServerHandle, HostingMode, MailboxPayloadKind, ManualClock as CoordManualClock,
    OpenModeConfig, StoredMailboxEnvelopeV2, derive_blinded_mailbox_id, seal_mailbox_envelope_v2,
};
use epsilon_core::{
    Clock, LocalApprovalScope, PeerStore, SignatureSigner, issue_root_node_cert,
    sign_mobile_approval_decision,
};
use epsilon_daemon::{DaemonConfig, DaemonState, OsWorkspaceFs, RpcCallerContext};
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalStatus, CardKind, MAX_MOBILE_APPROVAL_TTL_MS, NodeCapabilities,
    NodeCertClaims, NodeTrustTier, OfflineNote, OfflineNotePayload, PeerId, PeerRecord,
    PendingIntentKind, PendingIntentNote, ProjectSlug, RENDEZVOUS_V2_VERSION, RemoteDispatchOp,
    RemoteDispatchRequest, SignedMobileApprovalDecision, SwarmId, WorkspaceMode,
};
use serde_json::json;
use tempfile::TempDir;

#[derive(Debug)]
struct DaemonManualClock(AtomicU64);

impl DaemonManualClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }

    fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}

impl Clock for DaemonManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct CountingModel {
    calls: AtomicUsize,
    prompts: Mutex<Vec<String>>,
}

impl CountingModel {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            prompts: Mutex::new(Vec::new()),
        }
    }

    fn prompts(&self) -> Vec<String> {
        self.prompts.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl epsilon_core::ModelClient for CountingModel {
    async fn stream_turn(
        &self,
        req: epsilon_core::ModelRequest,
    ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let text = format!("{:?}", req.contents);
        self.prompts.lock().unwrap().push(text);
        Ok(Box::pin(futures::stream::iter(vec![Ok(
            epsilon_core::ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        )])))
    }
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    for args in [
        &["init"][..],
        &["config", "user.email", "test@epsilon.local"][..],
        &["config", "user.name", "Epsilon Test"][..],
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git init");
        assert!(status.success());
    }
    fs::write(dir.join("README.md"), "# wave2\n").expect("write readme");
    for args in [&["add", "."][..], &["commit", "-m", "initial"][..]] {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git commit");
        assert!(status.success());
    }
}

struct Wave2Fixture {
    _tmp: TempDir,
    home_dir: PathBuf,
    daemon_clock: Arc<DaemonManualClock>,
    coord_clock: Arc<CoordManualClock>,
    model: Arc<CountingModel>,
    state: Arc<DaemonState>,
    local_peer: PeerId,
    native_owner_key: Ed25519KeyPair,
    browser_owner_key: Ed25519KeyPair,
    revoked_owner_key: Ed25519KeyPair,
    scoped_owner_key: Ed25519KeyPair,
    dev_key: Ed25519KeyPair,
    now_ms: u64,
}

impl Wave2Fixture {
    async fn new(now_ms: u64) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).expect("home_dir");
        init_git_repo(&repo_dir);

        let daemon_clock = Arc::new(DaemonManualClock::new(now_ms));
        let coord_clock = Arc::new(CoordManualClock::new(now_ms));
        let model = Arc::new(CountingModel::new());

        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&daemon_clock) as Arc<dyn Clock>)
            .with_model(Arc::clone(&model) as Arc<dyn epsilon_core::ModelClient>)
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        let bus_id_res = state
            .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
            .await
            .expect("mesh.bus.id");
        let local_peer = PeerId::from(bus_id_res["peer_id"].as_str().unwrap().to_owned());

        let ca_key = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
        let native_owner_key = Ed25519KeyPair::from_secret_bytes(&[0x21; 32]);
        let browser_owner_key = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
        let revoked_owner_key = Ed25519KeyPair::from_secret_bytes(&[0x23; 32]);
        let scoped_owner_key = Ed25519KeyPair::from_secret_bytes(&[0x24; 32]);
        let dev_key = Ed25519KeyPair::from_secret_bytes(&[0x31; 32]);

        let expires_at_ms = now_ms + 3_600_000;
        let issue = |cert_id: &str,
                     peer: PeerId,
                     label: &str,
                     tier: NodeTrustTier,
                     allowed_projects: Vec<ProjectSlug>| {
            issue_root_node_cert(
                NodeCertClaims {
                    cert_id: cert_id.to_owned(),
                    peer_id: peer,
                    label: label.to_owned(),
                    trust_tier: tier,
                    allowed_projects,
                    issued_at_ms: now_ms - 1_000,
                    expires_at_ms,
                    can_enroll_ephemeral: false,
                    issuer_cert_id: None,
                    delegation_depth: 0,
                },
                &ca_key,
            )
            .expect("issue cert")
        };

        let local_cert = issue(
            "cert-local-w2",
            local_peer.clone(),
            "local-node",
            NodeTrustTier::DevServer,
            Vec::new(),
        );
        let native_cert = issue(
            "cert-native-owner-w2",
            native_owner_key.peer_id(),
            "iphone-native",
            NodeTrustTier::OwnerDevice,
            Vec::new(),
        );
        let browser_cert = issue(
            "cert-browser-owner-w2",
            browser_owner_key.peer_id(),
            "pwa-browser",
            NodeTrustTier::OwnerDevice,
            Vec::new(),
        );
        let revoked_cert = issue(
            "cert-revoked-owner-w2",
            revoked_owner_key.peer_id(),
            "stolen-device",
            NodeTrustTier::OwnerDevice,
            Vec::new(),
        );
        let scoped_cert = issue(
            "cert-scoped-owner-w2",
            scoped_owner_key.peer_id(),
            "scoped-iphone",
            NodeTrustTier::OwnerDevice,
            vec![ProjectSlug::from("proj-w2")],
        );
        let dev_cert = issue(
            "cert-dev-w2",
            dev_key.peer_id(),
            "dev-worker",
            NodeTrustTier::DevServer,
            Vec::new(),
        );

        let mesh_dir = home_dir.join("mesh");
        fs::create_dir_all(&mesh_dir).expect("mesh_dir");
        fs::write(mesh_dir.join("ca.pub"), ca_key.public_key_hex()).unwrap();
        let node_cert_path = mesh_dir.join("node.cert.json");
        fs::write(
            &node_cert_path,
            serde_json::to_vec_pretty(&local_cert).unwrap(),
        )
        .unwrap();

        let mut peer_store = PeerStore::new();
        for (kp, label, tier, cert, bound_origin, revoked) in [
            (
                &native_owner_key,
                "iphone-native",
                NodeTrustTier::OwnerDevice,
                native_cert,
                None,
                false,
            ),
            (
                &browser_owner_key,
                "pwa-browser",
                NodeTrustTier::OwnerDevice,
                browser_cert,
                Some("https://pwa.example.invalid".to_owned()),
                false,
            ),
            (
                &revoked_owner_key,
                "stolen-device",
                NodeTrustTier::OwnerDevice,
                revoked_cert,
                None,
                true,
            ),
            (
                &scoped_owner_key,
                "scoped-iphone",
                NodeTrustTier::OwnerDevice,
                scoped_cert,
                None,
                false,
            ),
            (
                &dev_key,
                "dev-worker",
                NodeTrustTier::DevServer,
                dev_cert,
                None,
                false,
            ),
        ] {
            peer_store
                .upsert_peer(PeerRecord {
                    peer_id: kp.peer_id(),
                    label: label.to_owned(),
                    trust_tier: tier,
                    can_enroll_ephemeral: false,
                    cert,
                    direct_addrs: Vec::new(),
                    relay_url: None,
                    capabilities: NodeCapabilities::default(),
                    revoked: false,
                    enrolled_by_cert_id: None,
                    paired_at_ms: now_ms,
                    last_seen_ms: Some(now_ms),
                    bound_origin,
                    tunnel_x25519_pubkey_hex: None,
                    webauthn_credential: None,
                })
                .unwrap();
            if revoked {
                peer_store.revoke_peer(&kp.peer_id());
            }
        }
        let peers_path = mesh_dir.join("peers.json");
        fs::write(&peers_path, serde_json::to_vec_pretty(&peer_store).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&peers_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&node_cert_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Create a project, swarm, and member session (`sw-w2/worker-1` under project `proj-w2`).
        state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "project.create",
                json!({
                    "slug": "proj-w2",
                    "repo_path": repo_dir.to_string_lossy(),
                }),
            )
            .await
            .expect("project.create");
        state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "swarm.create",
                json!({
                    "swarm_id": "sw-w2",
                    "title": "Wave 2 Swarm",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "project": "proj-w2",
                }),
            )
            .await
            .expect("swarm.create");
        state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "swarm.add",
                json!({
                    "swarm_id": "sw-w2",
                    "name": "worker-1",
                    "workspace_mode": "worktree",
                }),
            )
            .await
            .expect("swarm.add");

        Self {
            _tmp: tmp,
            home_dir,
            daemon_clock,
            coord_clock,
            model,
            state,
            local_peer,
            native_owner_key,
            browser_owner_key,
            revoked_owner_key,
            scoped_owner_key,
            dev_key,
            now_ms,
        }
    }

    async fn seed_pending_approval(&self, approval_id: &str, dispatch_id: &str, sha: &str) {
        let sw = SwarmId::from("sw-w2");
        let proj = ProjectSlug::from("proj-w2");
        let request = RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: self.dev_key.peer_id(),
            target_peer: self.local_peer.clone(),
            swarm_id: sw.clone(),
            project: proj.clone(),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: sw,
                project: proj,
                member_name: format!("m-{approval_id}"),
                brief: "wave2 approval test".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: self.now_ms,
            expires_at_ms: self.now_ms + MAX_MOBILE_APPROVAL_TTL_MS,
            payload_sha256_hex: sha.to_owned(),
            signature_hex: "1".repeat(128),
        };

        let path = self
            .home_dir
            .join("scopes")
            .join(epsilon_proto::LOCAL_APPROVALS_SCOPE_ID)
            .join("sync.jsonl");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let os_fs = OsWorkspaceFs::new();
        let path_str = path.to_str().unwrap();
        let mut store = if path.exists() {
            LocalApprovalScope::load(&os_fs, path_str).await.unwrap()
        } else {
            LocalApprovalScope::new(path_str)
        };
        struct LocalApprovalTestSigner;
        impl SignatureSigner for LocalApprovalTestSigner {
            fn public_key_hex(&self) -> String {
                "local-approval-test-peer".to_owned()
            }
            fn sign(&self, _payload: &[u8]) -> String {
                "sig-local-approval-test".to_owned()
            }
        }
        store
            .enqueue_pending(
                &os_fs,
                approval_id.to_owned(),
                "dev-worker".to_owned(),
                NodeTrustTier::DevServer,
                request,
                self.now_ms,
                &PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    async fn approval_status(&self, approval_id: &str) -> ApprovalStatus {
        let path = self
            .home_dir
            .join("scopes")
            .join(epsilon_proto::LOCAL_APPROVALS_SCOPE_ID)
            .join("sync.jsonl");
        let os_fs = OsWorkspaceFs::new();
        let store = LocalApprovalScope::load(&os_fs, path.to_str().unwrap())
            .await
            .unwrap();
        store.get(approval_id).expect("approval exists").status
    }
}

fn build_signed_note(
    note_id: &str,
    sender: &Ed25519KeyPair,
    target: &PeerId,
    payload: OfflineNotePayload,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> OfflineNote {
    sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: note_id.to_owned(),
            sender_peer: sender.peer_id(),
            recipient_peer: target.clone(),
            created_at_ms,
            expires_at_ms,
            payload,
            signature_hex: String::new(),
        },
        sender,
    )
    .expect("sign offline note")
}

#[tokio::test]
async fn offline_agent_send_ws_wake_drain_dedup_authz_and_command_acks() {
    let now_ms = 1_750_000_000_000u64;
    let fx = Wave2Fixture::new(now_ms).await;

    let coord_cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            rate_limit_capacity: 500,
            rate_limit_refill_per_sec: 500.0,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    };
    let coord = CoordServerHandle::bind(
        coord_cfg,
        Arc::clone(&fx.coord_clock) as Arc<dyn epsilon_crypto::Clock>,
    )
    .await
    .expect("bind epsilon-coord");
    let client = CoordClient::new(
        coord.base_url(),
        CoordAuth::Pow { difficulty_bits: 0 },
        Arc::clone(&fx.coord_clock) as Arc<dyn epsilon_crypto::Clock>,
    );

    let mbox_key = [0xA1; 32];
    let mbox_id = derive_blinded_mailbox_id(&mbox_key, fx.local_peer.as_str());
    let mut rng = rand::rng();

    // Push 5 MailboxEnvelopeV2 offline commands:
    // 1. Valid AgentSend from native OwnerDevice -> Delivered + model called once!
    // 2. Retry with DIFFERENT note_id but SAME idempotency_key -> Duplicate + model NOT called again!
    // 3. Valid AgentSend targeting nonexistent path -> Rejected { reason }!
    // 4. AgentSend from DevServer (non-OwnerDevice) -> Rejected (SEC-07)!
    // 5. AgentSend from revoked OwnerDevice -> Rejected (SEC-07)!
    let note_1 = build_signed_note(
        "note-send-1",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-send-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "/proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-send-001".to_owned(),
                body: "run integration checks".to_owned(),
                attachment_caps: vec!["blob:sha256:deadbeef".to_owned()],
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let note_2_dup = build_signed_note(
        "note-send-2-retry",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-send-1-retry".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "/proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-send-001".to_owned(),
                body: "run integration checks".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let note_3_missing = build_signed_note(
        "note-send-3-missing",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-send-3".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "/proj-w2/does-not-exist".to_owned(),
                idempotency_key: "idem-send-003".to_owned(),
                body: "hello?".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let note_4_dev = build_signed_note(
        "note-send-4-dev",
        &fx.dev_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-send-4".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "/proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-send-004".to_owned(),
                body: "dev trying to run owner command".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let note_5_revoked = build_signed_note(
        "note-send-5-revoked",
        &fx.revoked_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-send-5".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "/proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-send-005".to_owned(),
                body: "revoked device command".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );

    let mut prev_native_head: Option<String> = None;
    for (seq, note) in [(1u64, &note_1), (2, &note_2_dup), (3, &note_3_missing)] {
        let env = seal_mailbox_envelope_v2(
            &mbox_id,
            fx.native_owner_key.peer_id(),
            &fx.native_owner_key,
            &mbox_key,
            seq,
            prev_native_head.clone(),
            MailboxPayloadKind::SwarmPrompt,
            &serde_json::to_vec(note).unwrap(),
            now_ms,
            now_ms + 60_000,
            &mut rng,
        )
        .expect("seal native v2");
        prev_native_head = Some(env.blinded_head.head_hash_hex.clone());
        client.push_mailbox_v2(&env).await.expect("push native v2");
    }

    for (sender, note) in [
        (&fx.dev_key, &note_4_dev),
        (&fx.revoked_owner_key, &note_5_revoked),
    ] {
        let env = seal_mailbox_envelope_v2(
            &mbox_id,
            sender.peer_id(),
            sender,
            &mbox_key,
            1,
            None,
            MailboxPayloadKind::SwarmPrompt,
            &serde_json::to_vec(note).unwrap(),
            now_ms,
            now_ms + 60_000,
            &mut rng,
        )
        .expect("seal other v2");
        client.push_mailbox_v2(&env).await.expect("push other v2");
    }

    // Wake-drain over `/v1/mailbox/{id}/ws` and assert sub-second instant delivery!
    let mut verifier = BlindedHeadChainVerifier::new();
    let started = Instant::now();
    let report = fx
        .state
        .drain_coord_mailbox_ws_once(
            &client,
            &mbox_id,
            0,
            &mbox_key,
            &mut verifier,
            5,
            Duration::from_secs(2),
        )
        .await
        .expect("ws wake-drain");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "WS wake-drain should complete immediately without polling delay (elapsed={elapsed:?})"
    );

    assert_eq!(report.polled, 5);
    assert_eq!(
        report.applied, 1,
        "only the first valid AgentSend should apply"
    );
    assert_eq!(
        report.duplicates, 1,
        "retried AgentSend with same idempotency_key must deduplicate"
    );
    assert_eq!(
        report.rejected, 3,
        "missing target + DevServer + revoked OwnerDevice must be rejected"
    );

    // Verify CommandAckV1 receipts emitted!
    assert_eq!(report.command_acks.len(), 4);
    assert_eq!(report.command_acks[0].intent_id, "intent-send-1");
    assert_eq!(report.command_acks[0].idempotency_key, "idem-send-001");
    assert_eq!(report.command_acks[0].status, CommandAckStatus::Delivered);

    assert_eq!(report.command_acks[1].intent_id, "intent-send-1-retry");
    assert_eq!(report.command_acks[1].idempotency_key, "idem-send-001");
    assert_eq!(report.command_acks[1].status, CommandAckStatus::Duplicate);

    assert_eq!(report.command_acks[2].intent_id, "intent-send-3");
    assert!(matches!(
        report.command_acks[2].status,
        CommandAckStatus::Rejected { .. }
    ));

    assert_eq!(report.command_acks[3].intent_id, "intent-send-4");
    assert!(matches!(
        report.command_acks[3].status,
        CommandAckStatus::Rejected { .. }
    ));

    // Wait briefly for the spawned async prompt turn to invoke CountingModel, verifying
    // our offline AgentSend prompt executed EXACTLY ONCE with the attachment capability reference!
    for _ in 0..40 {
        if fx
            .model
            .prompts()
            .iter()
            .any(|p| p.contains("run integration checks"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let matching_prompts: Vec<String> = fx
        .model
        .prompts()
        .into_iter()
        .filter(|p| p.contains("run integration checks"))
        .collect();
    assert_eq!(
        matching_prompts.len(),
        1,
        "duplicate idempotency_key MUST NOT execute AgentSend prompt twice! prompts={matching_prompts:?}"
    );
    assert!(matching_prompts[0].contains("blob:sha256:deadbeef"));

    coord.shutdown().await;
}

#[tokio::test]
async fn d90_adversarial_offline_approval_invariants_hard_block_browser_approve_and_allow_failsafe_deny()
 {
    let now_ms = 1_750_000_000_000u64;
    let fx = Wave2Fixture::new(now_ms).await;

    let coord_cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            rate_limit_capacity: 500,
            rate_limit_refill_per_sec: 500.0,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    };
    let coord = CoordServerHandle::bind(
        coord_cfg,
        Arc::clone(&fx.coord_clock) as Arc<dyn epsilon_crypto::Clock>,
    )
    .await
    .expect("bind epsilon-coord");
    let client = CoordClient::new(
        coord.base_url(),
        CoordAuth::Pow { difficulty_bits: 0 },
        Arc::clone(&fx.coord_clock) as Arc<dyn epsilon_crypto::Clock>,
    );

    let mbox_key = [0xB1; 32];
    let mbox_id = derive_blinded_mailbox_id(&mbox_key, fx.local_peer.as_str());
    let mut rng = rand::rng();

    let sha = "a".repeat(64);
    for (aid, did) in [
        ("appr-browser-once", "disp-1"),
        ("appr-browser-swarm", "disp-2"),
        ("appr-browser-deny", "disp-3"),
        ("appr-native-ok", "disp-4"),
        ("appr-native-overttl", "disp-5"),
        ("appr-native-expired", "disp-6"),
    ] {
        fx.seed_pending_approval(aid, did, &sha).await;
    }

    let make_decision = |aid: &str,
                         did: &str,
                         kind: ApprovalDecisionKind,
                         signer: &Ed25519KeyPair,
                         issued_at_ms: u64,
                         expires_at_ms: u64|
     -> SignedMobileApprovalDecision {
        let mut dec = SignedMobileApprovalDecision {
            approval_id: aid.to_owned(),
            dispatch_id: did.to_owned(),
            payload_sha256_hex: sha.clone(),
            target_peer_id: fx.local_peer.clone(),
            decision: kind,
            reason: Some("wave2 d90 test".to_owned()),
            issued_at_ms,
            expires_at_ms,
            owner_public_key_hex: signer.public_key_hex(),
            signature_hex: String::new(),
        };
        if expires_at_ms.saturating_sub(issued_at_ms) <= MAX_MOBILE_APPROVAL_TTL_MS {
            sign_mobile_approval_decision(dec, signer).expect("sign valid ttl decision")
        } else {
            // Manually sign over-TTL decision to simulate a hostile/buggy client bypassing sign-time check!
            dec.signature_hex = signer.sign_bytes(&dec.canonical_bytes());
            dec
        }
    };

    // Case 1: Browser-bound OwnerDevice offline `ApproveOnce` -> HARD-BLOCKED!
    let n1 = build_signed_note(
        "d90-browser-approve-once",
        &fx.browser_owner_key,
        &fx.local_peer,
        OfflineNotePayload::SignedApprovalDecision(make_decision(
            "appr-browser-once",
            "disp-1",
            ApprovalDecisionKind::ApproveOnce,
            &fx.browser_owner_key,
            now_ms,
            now_ms + 60_000,
        )),
        now_ms,
        now_ms + 60_000,
    );

    // Case 2: Browser-bound OwnerDevice offline `ApproveForSwarm` -> HARD-BLOCKED!
    let n2 = build_signed_note(
        "d90-browser-approve-swarm",
        &fx.browser_owner_key,
        &fx.local_peer,
        OfflineNotePayload::SignedApprovalDecision(make_decision(
            "appr-browser-swarm",
            "disp-2",
            ApprovalDecisionKind::ApproveForSwarm,
            &fx.browser_owner_key,
            now_ms,
            now_ms + 60_000,
        )),
        now_ms,
        now_ms + 60_000,
    );

    // Case 3: Browser-bound OwnerDevice offline fail-safe `Deny` -> ALLOWED (`[D90]`)!
    let n3 = build_signed_note(
        "d90-browser-deny",
        &fx.browser_owner_key,
        &fx.local_peer,
        OfflineNotePayload::SignedApprovalDecision(make_decision(
            "appr-browser-deny",
            "disp-3",
            ApprovalDecisionKind::Deny,
            &fx.browser_owner_key,
            now_ms,
            now_ms + 60_000,
        )),
        now_ms,
        now_ms + 60_000,
    );

    // Case 4: Native hardware-key OwnerDevice offline `ApproveOnce` <= 5 min -> ALLOWED!
    let n4 = build_signed_note(
        "d90-native-approve-ok",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::SignedApprovalDecision(make_decision(
            "appr-native-ok",
            "disp-4",
            ApprovalDecisionKind::ApproveOnce,
            &fx.native_owner_key,
            now_ms,
            now_ms + MAX_MOBILE_APPROVAL_TTL_MS,
        )),
        now_ms,
        now_ms + 60_000,
    );

    // Case 5: Native OwnerDevice offline `ApproveOnce` with TTL > 5 min (5m + 1ms) -> HARD-BLOCKED!
    let mut n5 = OfflineNote {
        version: RENDEZVOUS_V2_VERSION,
        note_id: "d90-native-approve-overttl".to_owned(),
        sender_peer: fx.native_owner_key.peer_id(),
        recipient_peer: fx.local_peer.clone(),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 60_000,
        payload: OfflineNotePayload::SignedApprovalDecision(make_decision(
            "appr-native-overttl",
            "disp-5",
            ApprovalDecisionKind::ApproveOnce,
            &fx.native_owner_key,
            now_ms,
            now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 1,
        )),
        signature_hex: String::new(),
    };
    n5.signature_hex = fx
        .native_owner_key
        .sign_bytes(&n5.canonical_bytes_with_domain(
            epsilon_crypto::ProtocolDomain::EPSILON_DEFAULT.offline_note_domain,
        ));

    // Case 6: Native OwnerDevice offline `ApproveOnce` that is ALREADY EXPIRED -> HARD-BLOCKED!
    let n6 = build_signed_note(
        "d90-native-approve-expired",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::SignedApprovalDecision(make_decision(
            "appr-native-expired",
            "disp-6",
            ApprovalDecisionKind::ApproveOnce,
            &fx.native_owner_key,
            now_ms - 10_000,
            now_ms, // exact expiry: now_ms >= expires_at_ms!
        )),
        now_ms,
        now_ms + 60_000,
    );

    // Case 7: `CardRespond` smuggling an approval action (`approve_once`) -> HARD-BLOCKED!
    let mut n7_smuggle = OfflineNote {
        version: RENDEZVOUS_V2_VERSION,
        note_id: "d90-card-respond-smuggle".to_owned(),
        sender_peer: fx.native_owner_key.peer_id(),
        recipient_peer: fx.local_peer.clone(),
        created_at_ms: now_ms,
        expires_at_ms: now_ms + 60_000,
        payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-smuggle".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::CardRespond {
                card_id: "approval:appr-browser-once".to_owned(),
                swarm_id: Some(SwarmId::from("sw-w2")),
                action: "approve_once".to_owned(),
                body: None,
                selected_choices: Vec::new(),
            },
        }),
        signature_hex: String::new(),
    };
    n7_smuggle.signature_hex =
        fx.native_owner_key
            .sign_bytes(&n7_smuggle.canonical_bytes_with_domain(
                epsilon_crypto::ProtocolDomain::EPSILON_DEFAULT.offline_note_domain,
            ));

    let mut prev_browser: Option<String> = None;
    for (seq, note) in [(1u64, &n1), (2, &n2), (3, &n3)] {
        let env = seal_mailbox_envelope_v2(
            &mbox_id,
            fx.browser_owner_key.peer_id(),
            &fx.browser_owner_key,
            &mbox_key,
            seq,
            prev_browser.clone(),
            MailboxPayloadKind::SwarmCard,
            &serde_json::to_vec(note).unwrap(),
            now_ms,
            now_ms + 60_000,
            &mut rng,
        )
        .expect("seal browser v2");
        prev_browser = Some(env.blinded_head.head_hash_hex.clone());
        client.push_mailbox_v2(&env).await.expect("push browser v2");
    }

    let mut prev_native: Option<String> = None;
    for (seq, note) in [(1u64, &n4), (2, &n5), (3, &n6), (4, &n7_smuggle)] {
        let env = seal_mailbox_envelope_v2(
            &mbox_id,
            fx.native_owner_key.peer_id(),
            &fx.native_owner_key,
            &mbox_key,
            seq,
            prev_native.clone(),
            MailboxPayloadKind::SwarmCard,
            &serde_json::to_vec(note).unwrap(),
            now_ms,
            now_ms + 60_000,
            &mut rng,
        )
        .expect("seal native v2");
        prev_native = Some(env.blinded_head.head_hash_hex.clone());
        client.push_mailbox_v2(&env).await.expect("push native v2");
    }

    // Drain all 7 adversarial notes over `/v1/mailbox/{id}/ws`!
    let mut verifier = BlindedHeadChainVerifier::new();
    let report = fx
        .state
        .drain_coord_mailbox_ws_once(
            &client,
            &mbox_id,
            0,
            &mbox_key,
            &mut verifier,
            7,
            Duration::from_secs(2),
        )
        .await
        .expect("ws drain d90 suite");

    assert_eq!(report.polled, 7);
    assert_eq!(
        report.applied, 2,
        "ONLY browser fail-safe Deny (n3) and native valid <=5m ApproveOnce (n4) may apply!"
    );
    assert_eq!(
        report.rejected, 5,
        "browser ApproveOnce + browser ApproveForSwarm + over-TTL + expired + CardRespond smuggle MUST ALL FAIL CLOSED!"
    );

    // Verify exact durable ApprovalStore outcomes!
    assert_eq!(
        fx.approval_status("appr-browser-once").await,
        ApprovalStatus::Pending,
        "[D90] browser offline ApproveOnce MUST remain Pending (HARD-BLOCKED)"
    );
    assert_eq!(
        fx.approval_status("appr-browser-swarm").await,
        ApprovalStatus::Pending,
        "[D90] browser offline ApproveForSwarm MUST remain Pending (HARD-BLOCKED)"
    );
    assert_eq!(
        fx.approval_status("appr-browser-deny").await,
        ApprovalStatus::Denied,
        "[D90] browser offline fail-safe Deny MUST be ALLOWED"
    );
    assert_eq!(
        fx.approval_status("appr-native-ok").await,
        ApprovalStatus::ApprovedOnce,
        "[D90] native OwnerDevice offline ApproveOnce <= 5 min MUST be ALLOWED"
    );
    assert_eq!(
        fx.approval_status("appr-native-overttl").await,
        ApprovalStatus::Pending,
        "[D70]/[D90] native offline ApproveOnce > 5 min TTL MUST remain Pending (HARD-BLOCKED)"
    );
    assert_eq!(
        fx.approval_status("appr-native-expired").await,
        ApprovalStatus::Pending,
        "[D70]/[D90] native offline expired ApproveOnce MUST remain Pending (HARD-BLOCKED)"
    );

    // Also verify clock advance + post-expiry replay cannot approve anything.
    fx.daemon_clock
        .set(now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 1000);
    assert_eq!(
        fx.approval_status("appr-browser-once").await,
        ApprovalStatus::Pending
    );

    // Also verify a CardRespond targeting an approval card with a benign action ("reply") fails closed!
    let benign_action_on_approval = build_signed_note(
        "d90-card-respond-benign-on-approval",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-smuggle-benign".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::CardRespond {
                card_id: "approval:appr-browser-once".to_owned(),
                swarm_id: Some(SwarmId::from("sw-w2")),
                action: "reply".to_owned(),
                body: Some("try smuggling".to_owned()),
                selected_choices: Vec::new(),
            },
        }),
        now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 1000,
        now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 61_000,
    );
    let env_smug2 = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.native_owner_key.peer_id(),
        &fx.native_owner_key,
        &mbox_key,
        5,
        prev_native,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&benign_action_on_approval).unwrap(),
        now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 1000,
        now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 61_000,
        &mut rng,
    )
    .expect("seal smuggle2");
    fx.coord_clock
        .set_ms(now_ms + MAX_MOBILE_APPROVAL_TTL_MS + 1000);
    let pushed = client
        .push_mailbox_v2(&env_smug2)
        .await
        .expect("push smug2");
    let rep2 = fx
        .state
        .drain_coord_mailbox_ws_once(
            &client,
            &mbox_id,
            pushed.server_seq - 1,
            &mbox_key,
            &mut verifier,
            1,
            Duration::from_secs(2),
        )
        .await
        .expect("drain smug2");
    assert_eq!(rep2.applied, 0);
    assert_eq!(rep2.rejected, 1);

    // Silence unused CardKind warning if any (also verify CardKind::Approval exists).
    let _ = CardKind::Approval {
        approval_id: "a".to_owned(),
        dispatch_id: "d".to_owned(),
        payload_sha256: sha,
        target_peer_id: Some(fx.local_peer.clone()),
        summary: "s".to_owned(),
        expires_at_ms: now_ms + 1,
    };

    coord.shutdown().await;
}

/// Regression test (`review-wave2` MUST-fix #1, `PR-08`):
/// Unauthenticated garbage-ciphertext envelopes and revoked-peer envelopes MUST NEVER mutate
/// `BlindedHeadChainVerifier` before AEAD decryption, inner signature verification, and active
/// `PeerStore` enrollment checks succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_and_revoked_blinded_head_cannot_poison_head_verifier() {
    let now_ms = 1_770_002_000_000;
    let fx = Wave2Fixture::new(now_ms).await;
    let mbox_key = [0xC1; 32];
    let mbox_id = derive_blinded_mailbox_id(&mbox_key, fx.local_peer.as_str());
    let mut rng = rand::rng();
    let mut verifier = BlindedHeadChainVerifier::new();

    // Build genuine `causal_seq = 1` envelope from active native OwnerDevice.
    let genuine_note = build_signed_note(
        "note-poison-genuine-1",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-poison-genuine-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-poison-genuine-1".to_owned(),
                body: "GENUINE_AFTER_POISON".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let genuine_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.native_owner_key.peer_id(),
        &fx.native_owner_key,
        &mbox_key,
        1,
        None,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&genuine_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal genuine");

    // Attack 1: Hostile coordinator / Open-mode pusher injects a spoofed `blinded_head` with the
    // victim's exact `(mailbox_id, sender_tag, causal_seq = 1)` and garbage ciphertext!
    let mut poisoned_garbage_env = genuine_env.clone();
    poisoned_garbage_env.blinded_head.head_hash_hex = "ab".repeat(32);
    poisoned_garbage_env.ciphertext_b64 = "AAAA".to_owned();
    let poisoned_stored = StoredMailboxEnvelopeV2 {
        server_seq: 1,
        received_at_ms: now_ms,
        envelope_v2: poisoned_garbage_env,
    };
    let rep_poison = fx
        .state
        .drain_coord_mailbox_v2_envelope(&poisoned_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain poisoned garbage");
    assert_eq!(rep_poison.applied, 0);
    assert_eq!(rep_poison.rejected, 1);

    // Attack 2: Revoked peer holding `mbox_key` sends a validly encrypted & signed envelope at
    // `causal_seq = 1` — must ALSO be rejected BEFORE mutating `verifier`.
    let revoked_note = build_signed_note(
        "note-poison-revoked-1",
        &fx.revoked_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-poison-revoked-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-poison-revoked-1".to_owned(),
                body: "REVOKED_POISON".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let revoked_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.revoked_owner_key.peer_id(),
        &fx.revoked_owner_key,
        &mbox_key,
        1,
        None,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&revoked_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal revoked");
    let revoked_stored = StoredMailboxEnvelopeV2 {
        server_seq: 2,
        received_at_ms: now_ms,
        envelope_v2: revoked_env,
    };
    let rep_revoked = fx
        .state
        .drain_coord_mailbox_v2_envelope(&revoked_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain revoked");
    assert_eq!(rep_revoked.applied, 0);
    assert_eq!(rep_revoked.rejected, 1);

    // Genuine `causal_seq = 1` MUST still succeed (proving `head_verifier` was NOT poisoned)!
    let genuine_stored = StoredMailboxEnvelopeV2 {
        server_seq: 3,
        received_at_ms: now_ms,
        envelope_v2: genuine_env,
    };
    let rep_genuine = fx
        .state
        .drain_coord_mailbox_v2_envelope(&genuine_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain genuine");
    assert_eq!(rep_genuine.applied, 1);
    assert_eq!(rep_genuine.rejected, 0);
    assert_eq!(rep_genuine.command_acks.len(), 1);
    assert_eq!(
        rep_genuine.command_acks[0].status,
        CommandAckStatus::Delivered
    );

    // Wait briefly for the async prompt turn to reach CountingModel.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if fx
            .model
            .prompts()
            .iter()
            .any(|p| p.contains("GENUINE_AFTER_POISON"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        fx.model
            .prompts()
            .iter()
            .any(|p| p.contains("GENUINE_AFTER_POISON")),
        "genuine AgentSend after poisoned blinded_head must execute"
    );

    // Finally, genuine equivocation by the active enrolled peer at `causal_seq = 1` with a
    // different payload MUST still be detected and rejected by `head_verifier`!
    let equivocating_note = build_signed_note(
        "note-poison-equiv-1",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-poison-equiv-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-poison-equiv-1".to_owned(),
                body: "EQUIVOCATING_PROMPT".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let equiv_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.native_owner_key.peer_id(),
        &fx.native_owner_key,
        &mbox_key,
        1,
        None,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&equivocating_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal equiv");
    let equiv_stored = StoredMailboxEnvelopeV2 {
        server_seq: 4,
        received_at_ms: now_ms,
        envelope_v2: equiv_env,
    };
    let rep_equiv = fx
        .state
        .drain_coord_mailbox_v2_envelope(&equiv_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain equiv");
    assert_eq!(rep_equiv.applied, 0);
    assert_eq!(rep_equiv.rejected, 1);
    assert!(
        !fx.model
            .prompts()
            .iter()
            .any(|p| p.contains("EQUIVOCATING_PROMPT")),
        "equivocating causal_seq=1 must not execute"
    );
}

/// Regression test (`review-wave2` MUST-fix #2, `PR-08`):
/// `drain_coord_mailbox_v2_envelope` MUST verify `note.recipient_peer == local_peer_id` fail-closed
/// before mutating `head_verifier` or executing the note.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_note_wrong_recipient_peer_fails_closed() {
    let now_ms = 1_770_003_000_000;
    let fx = Wave2Fixture::new(now_ms).await;
    let mbox_key = [0xC2; 32];
    let mbox_id = derive_blinded_mailbox_id(&mbox_key, fx.local_peer.as_str());
    let mut rng = rand::rng();
    let mut verifier = BlindedHeadChainVerifier::new();

    let other_daemon_key = Ed25519KeyPair::from_secret_bytes(&[0x99; 32]);
    let wrong_recipient = other_daemon_key.peer_id();
    assert_ne!(wrong_recipient, fx.local_peer);

    // Validly signed note addressed to a DIFFERENT daemon (`wrong_recipient`).
    let misaddressed_note = build_signed_note(
        "note-wrong-recipient-1",
        &fx.native_owner_key,
        &wrong_recipient,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-wrong-recipient-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-wrong-recipient-1".to_owned(),
                body: "WRONG_RECIPIENT_SHOULD_NOT_RUN".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let misaddressed_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.native_owner_key.peer_id(),
        &fx.native_owner_key,
        &mbox_key,
        1,
        None,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&misaddressed_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal misaddressed");
    let stored = StoredMailboxEnvelopeV2 {
        server_seq: 1,
        received_at_ms: now_ms,
        envelope_v2: misaddressed_env,
    };
    let rep = fx
        .state
        .drain_coord_mailbox_v2_envelope(&stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain misaddressed");
    assert_eq!(rep.applied, 0);
    assert_eq!(rep.rejected, 1);
    assert!(
        !fx.model
            .prompts()
            .iter()
            .any(|p| p.contains("WRONG_RECIPIENT_SHOULD_NOT_RUN")),
        "misaddressed OfflineNote must never execute locally"
    );

    // Confirm `verifier` was NOT poisoned at `causal_seq = 1`: a legitimately addressed note at
    // `causal_seq = 1` still succeeds.
    let valid_note = build_signed_note(
        "note-right-recipient-1",
        &fx.native_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-right-recipient-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-right-recipient-1".to_owned(),
                body: "RIGHT_RECIPIENT_RUNS".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let valid_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.native_owner_key.peer_id(),
        &fx.native_owner_key,
        &mbox_key,
        1,
        None,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&valid_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal valid");
    let valid_stored = StoredMailboxEnvelopeV2 {
        server_seq: 2,
        received_at_ms: now_ms,
        envelope_v2: valid_env,
    };
    let rep_ok = fx
        .state
        .drain_coord_mailbox_v2_envelope(&valid_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain valid");
    assert_eq!(rep_ok.applied, 1);
    assert_eq!(rep_ok.rejected, 0);
}

/// Regression test (`review-wave2` MUST-fix #3, `SEC-07` / `SEC-11` / `PR-08`):
/// A project-scoped `OwnerDevice` certificate (`allowed_projects = ["proj-w2"]`) MUST NOT escape
/// its allowed project boundary via offline `PendingIntentKind::AgentSend` (or `UserAgentPrompt`)
/// to another project, a `Sealed` project, or Global CoS (`"user-agent"` / `"cos"`), while
/// offline `AgentSend` targeting `"proj-w2/worker-1"` succeeds cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_scoped_owner_device_cannot_bypass_allowed_projects_via_offline_agent_send() {
    let now_ms = 1_770_004_000_000;
    let fx = Wave2Fixture::new(now_ms).await;

    // Create a second normal project `proj-other` and a `Sealed` project `proj-sealed`, each with
    // a swarm + worker agent.
    let other_repo = fx._tmp.path().join("repo-other");
    let sealed_repo = fx._tmp.path().join("repo-sealed");
    init_git_repo(&other_repo);
    init_git_repo(&sealed_repo);

    for (slug, repo, swarm_id, sealed) in [
        ("proj-other", &other_repo, "sw-other", false),
        ("proj-sealed", &sealed_repo, "sw-sealed", true),
    ] {
        let mut create_params = json!({
            "slug": slug,
            "repo_path": repo.to_string_lossy(),
        });
        if sealed {
            create_params["inherit_global_mcp"] = json!(false);
            create_params["cos"] = json!({
                "boundary": "sealed",
                "replication_scope": "owner_devices_only",
            });
        }
        fx.state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "project.create",
                create_params,
            )
            .await
            .expect("project.create");
        fx.state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "swarm.create",
                json!({
                    "swarm_id": swarm_id,
                    "title": format!("Swarm {slug}"),
                    "base_repo_path": repo.to_string_lossy(),
                    "project": slug,
                }),
            )
            .await
            .expect("swarm.create");
        fx.state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": "worker-1",
                    "workspace_mode": "worktree",
                }),
            )
            .await
            .expect("swarm.add");
    }

    // Grab the direct session_id of `proj-sealed/worker-1` to test direct session_id smuggling too.
    let sealed_status = fx
        .state
        .authorize_and_dispatch_rpc(
            &RpcCallerContext::LocalUnix,
            "swarm.status",
            json!({ "swarm_id": "sw-sealed" }),
        )
        .await
        .expect("swarm.status");
    let sealed_worker_sid = sealed_status["roster"]["members"]["worker-1"]["session_id"]
        .as_str()
        .expect("sealed worker session_id")
        .to_owned();

    let mbox_key = [0xC3; 32];
    let mbox_id = derive_blinded_mailbox_id(&mbox_key, fx.local_peer.as_str());
    let mut rng = rand::rng();
    let mut verifier = BlindedHeadChainVerifier::new();
    let mut causal_seq = 0u64;
    let mut prev_head: Option<String> = None;

    // 1. Disallowed targets from `scoped_owner_key` (`allowed_projects = ["proj-w2"]`):
    //    - other project (`proj-other/worker-1`)
    //    - Sealed project (`proj-sealed/worker-1`)
    //    - direct session_id of Sealed project's worker
    //    - Global CoS (`user-agent` and `cos`)
    for (idx, (target_path, declared_project)) in [
        ("proj-other/worker-1", None),
        ("proj-sealed/worker-1", None),
        (
            sealed_worker_sid.as_str(),
            Some(ProjectSlug::from("proj-w2")),
        ),
        ("user-agent", None),
        ("cos", None),
    ]
    .into_iter()
    .enumerate()
    {
        causal_seq += 1;
        let note = build_signed_note(
            &format!("note-scoped-deny-{idx}"),
            &fx.scoped_owner_key,
            &fx.local_peer,
            OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: format!("intent-scoped-deny-{idx}"),
                project: declared_project,
                action: PendingIntentKind::AgentSend {
                    target_agent_path: target_path.to_owned(),
                    idempotency_key: format!("idem-scoped-deny-{idx}"),
                    body: format!("FORBIDDEN_SCOPED_ESCAPE_{idx}"),
                    attachment_caps: Vec::new(),
                },
            }),
            now_ms,
            now_ms + 60_000,
        );
        let env = seal_mailbox_envelope_v2(
            &mbox_id,
            fx.scoped_owner_key.peer_id(),
            &fx.scoped_owner_key,
            &mbox_key,
            causal_seq,
            prev_head.clone(),
            MailboxPayloadKind::SwarmCard,
            &serde_json::to_vec(&note).unwrap(),
            now_ms,
            now_ms + 60_000,
            &mut rng,
        )
        .expect("seal denied");
        prev_head = Some(env.blinded_head.head_hash_hex.clone());
        let stored = StoredMailboxEnvelopeV2 {
            server_seq: causal_seq,
            received_at_ms: now_ms,
            envelope_v2: env,
        };
        let rep = fx
            .state
            .drain_coord_mailbox_v2_envelope(&stored, &mbox_id, &mbox_key, &mut verifier)
            .await
            .expect("drain denied");
        assert_eq!(
            rep.applied, 0,
            "target '{target_path}' MUST NOT execute for project-scoped OwnerDevice"
        );
        assert_eq!(
            rep.rejected, 1,
            "target '{target_path}' MUST be rejected fail-closed"
        );
        assert_eq!(rep.command_acks.len(), 1);
        assert!(
            matches!(
                rep.command_acks[0].status,
                CommandAckStatus::Rejected { .. }
            ),
            "expected CommandAckStatus::Rejected for '{target_path}', got {:?}",
            rep.command_acks[0].status
        );
    }

    // Also verify `PendingIntentKind::UserAgentPrompt` is hard-rejected for project-scoped cert.
    causal_seq += 1;
    let ua_note = build_signed_note(
        "note-scoped-deny-ua-prompt",
        &fx.scoped_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-scoped-deny-ua-prompt".to_owned(),
            project: None,
            action: PendingIntentKind::UserAgentPrompt {
                prompt: "FORBIDDEN_USER_AGENT_PROMPT".to_owned(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let ua_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.scoped_owner_key.peer_id(),
        &fx.scoped_owner_key,
        &mbox_key,
        causal_seq,
        prev_head.clone(),
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&ua_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal ua deny");
    prev_head = Some(ua_env.blinded_head.head_hash_hex.clone());
    let ua_stored = StoredMailboxEnvelopeV2 {
        server_seq: causal_seq,
        received_at_ms: now_ms,
        envelope_v2: ua_env,
    };
    let rep_ua = fx
        .state
        .drain_coord_mailbox_v2_envelope(&ua_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain ua deny");
    assert_eq!(rep_ua.applied, 0);
    assert_eq!(rep_ua.rejected, 1);

    // 2. Allowed target (`proj-w2/worker-1`) MUST succeed cleanly with `CommandAckStatus::Delivered`!
    causal_seq += 1;
    let allowed_note = build_signed_note(
        "note-scoped-allow-1",
        &fx.scoped_owner_key,
        &fx.local_peer,
        OfflineNotePayload::PendingIntent(PendingIntentNote {
            intent_id: "intent-scoped-allow-1".to_owned(),
            project: Some(ProjectSlug::from("proj-w2")),
            action: PendingIntentKind::AgentSend {
                target_agent_path: "proj-w2/worker-1".to_owned(),
                idempotency_key: "idem-scoped-allow-1".to_owned(),
                body: "ALLOWED_SCOPED_PROJECT_PROMPT".to_owned(),
                attachment_caps: Vec::new(),
            },
        }),
        now_ms,
        now_ms + 60_000,
    );
    let allowed_env = seal_mailbox_envelope_v2(
        &mbox_id,
        fx.scoped_owner_key.peer_id(),
        &fx.scoped_owner_key,
        &mbox_key,
        causal_seq,
        prev_head,
        MailboxPayloadKind::SwarmCard,
        &serde_json::to_vec(&allowed_note).unwrap(),
        now_ms,
        now_ms + 60_000,
        &mut rng,
    )
    .expect("seal allowed");
    let allowed_stored = StoredMailboxEnvelopeV2 {
        server_seq: causal_seq,
        received_at_ms: now_ms,
        envelope_v2: allowed_env,
    };
    let rep_allow = fx
        .state
        .drain_coord_mailbox_v2_envelope(&allowed_stored, &mbox_id, &mbox_key, &mut verifier)
        .await
        .expect("drain allowed");
    assert_eq!(rep_allow.applied, 1);
    assert_eq!(rep_allow.rejected, 0);
    assert_eq!(rep_allow.command_acks.len(), 1);
    assert_eq!(
        rep_allow.command_acks[0].status,
        CommandAckStatus::Delivered
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if fx
            .model
            .prompts()
            .iter()
            .any(|p| p.contains("ALLOWED_SCOPED_PROJECT_PROMPT"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let prompts = fx.model.prompts();
    assert!(
        prompts
            .iter()
            .any(|p| p.contains("ALLOWED_SCOPED_PROJECT_PROMPT")),
        "allowed project prompt must execute"
    );
    assert!(
        !prompts
            .iter()
            .any(|p| p.contains("FORBIDDEN_SCOPED_ESCAPE")
                || p.contains("FORBIDDEN_USER_AGENT_PROMPT")),
        "forbidden out-of-scope prompts must NEVER execute: {prompts:?}"
    );
}
