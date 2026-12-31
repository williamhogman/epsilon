//! Integration tests for Phase 1A security gates (`[D68]`, `[D70]`, `PR-08`, ADR 0024):
//! 1. Closing the remote `MeshPeer` `card.respond` `CardKind::Approval` bypass (trust-tier and
//!    mandatory Ed25519 owner-signature enforcement across `approve_once`, `approve_swarm`, `deny`,
//!    while preserving backwards-compatible unsigned `LocalUnix` responses).
//! 2. Daemon-wide live revocation watch (`DaemonState::subscribe_mesh_revocations`) terminating
//!    active `serve_stream_with_caller` remote streams immediately on `mesh.revoke` (by `peer_id`
//!    or `cert_id`) with ZERO `IrohBusTransport` running.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use epsilon_bus::Ed25519KeyPair;
use epsilon_core::{
    AuthorizedNode, Clock, LocalApprovalScope, PeerStore, issue_root_node_cert,
    sign_approval_card_response, sign_mobile_approval_decision,
};
use epsilon_daemon::{
    DaemonConfig, DaemonState, OsWorkspaceFs, RpcCallerContext, VerifiedMeshPeer, error_codes,
    serve_stream_with_caller,
};
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, CardKind, DaemonEvent, EventScope,
    NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId, PeerRecord, ProjectSlug,
    RemoteDispatchOp, RemoteDispatchRequest, RpcError, SignedMobileApprovalDecision,
    SignedNodeCert, SwarmId, WorkspaceMode,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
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
        assert!(status.success(), "git {args:?} failed");
    }
    fs::write(dir.join("README.md"), "# phase1a\n").expect("write readme");
    for args in [&["add", "."][..], &["commit", "-m", "initial"][..]] {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git commit");
        assert!(status.success(), "git {args:?} failed");
    }
}

struct StubTestModel;

#[async_trait::async_trait]
impl epsilon_core::ModelClient for StubTestModel {
    async fn stream_turn(
        &self,
        _req: epsilon_core::ModelRequest,
    ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
        Ok(Box::pin(futures::stream::iter(vec![Ok(
            epsilon_core::ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        )])))
    }
}

struct MeshFixture {
    _tmp: TempDir,
    home_dir: PathBuf,
    state: Arc<DaemonState>,
    local_peer: PeerId,
    owner_key: Ed25519KeyPair,
    dev_key: Ed25519KeyPair,
    owner_caller: RpcCallerContext,
    dev_caller: RpcCallerContext,
    ephemeral_caller: RpcCallerContext,
}

impl MeshFixture {
    async fn new(now_ms: u64) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).expect("home_dir");
        init_git_repo(&repo_dir);

        let clock = Arc::new(ManualClock::new(now_ms));
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");
        assert!(
            state.iroh_transport().await.is_none(),
            "iroh transport must not be running in fixture"
        );

        let bus_id_res = state
            .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
            .await
            .expect("mesh.bus.id");
        let local_peer = PeerId::from(bus_id_res["peer_id"].as_str().expect("peer_id").to_owned());

        let ca_key = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
        let owner_key = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
        let dev_key = Ed25519KeyPair::from_secret_bytes(&[0x33; 32]);
        let ephemeral_key = Ed25519KeyPair::from_secret_bytes(&[0x44; 32]);

        let expires_at_ms = now_ms + 3_600_000;
        let local_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-local".to_owned(),
                peer_id: local_peer.clone(),
                label: "local-daemon".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("local cert");

        let owner_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-owner-1".to_owned(),
                peer_id: owner_key.peer_id(),
                label: "owner-laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("owner cert");

        let dev_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-dev-1".to_owned(),
                peer_id: dev_key.peer_id(),
                label: "dev-server".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                allowed_projects: vec![ProjectSlug::from("proj-alpha")],
                issued_at_ms: now_ms - 1000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("dev cert");

        let eph_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: "cert-eph-1".to_owned(),
                peer_id: ephemeral_key.peer_id(),
                label: "eph-vm".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                allowed_projects: vec![ProjectSlug::from("proj-alpha")],
                issued_at_ms: now_ms - 1000,
                expires_at_ms,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("eph cert");

        // Persist Mesh CA pubkey, local node cert, and PeerStore (without starting iroh).
        let mesh_dir = home_dir.join("mesh");
        fs::create_dir_all(&mesh_dir).expect("mesh_dir");
        fs::write(mesh_dir.join("ca.pub"), ca_key.public_key_hex()).expect("write ca.pub");
        let node_cert_path = mesh_dir.join("node.cert.json");
        fs::write(
            &node_cert_path,
            serde_json::to_vec_pretty(&local_cert).expect("ser local cert"),
        )
        .expect("write local cert");

        let mut peer_store = PeerStore::new();
        for (kp, cert, label, tier) in [
            (
                &owner_key,
                owner_cert.clone(),
                "owner-laptop",
                NodeTrustTier::OwnerDevice,
            ),
            (
                &dev_key,
                dev_cert.clone(),
                "dev-server",
                NodeTrustTier::DevServer,
            ),
            (
                &ephemeral_key,
                eph_cert.clone(),
                "eph-vm",
                NodeTrustTier::EphemeralVm,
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
                    bound_origin: None,
                    tunnel_x25519_pubkey_hex: None,
                    webauthn_credential: None,
                })
                .expect("upsert_peer");
        }
        let peers_path = mesh_dir.join("peers.json");
        fs::write(
            &peers_path,
            serde_json::to_vec_pretty(&peer_store).expect("ser peer store"),
        )
        .expect("write peer store");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&peers_path, fs::Permissions::from_mode(0o600))
                .expect("chmod peers.json");
            fs::set_permissions(&node_cert_path, fs::Permissions::from_mode(0o600))
                .expect("chmod node.cert.json");
        }

        // Register project `proj-alpha` and create swarm `sw-appr-gate`.
        state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "project.create",
                json!({
                    "slug": "proj-alpha",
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
                    "swarm_id": "sw-appr-gate",
                    "title": "Phase 1A Gate Swarm",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "project": "proj-alpha",
                }),
            )
            .await
            .expect("swarm.create");

        let make_caller = |cert: &SignedNodeCert| -> RpcCallerContext {
            RpcCallerContext::MeshPeer(VerifiedMeshPeer {
                auth_node: AuthorizedNode {
                    cert_id: cert.claims.cert_id.clone(),
                    peer_id: cert.claims.peer_id.clone(),
                    label: cert.claims.label.clone(),
                    trust_tier: cert.claims.trust_tier,
                    allowed_projects: cert.claims.allowed_projects.clone(),
                    issued_at_ms: cert.claims.issued_at_ms,
                    expires_at_ms: cert.claims.expires_at_ms,
                    can_enroll_ephemeral: cert.claims.can_enroll_ephemeral,
                    enrolled_by_cert_id: cert.claims.issuer_cert_id.clone(),
                    enrolled_by_peer_id: None,
                    delegation_depth: cert.claims.delegation_depth,
                },
                hop_count: 0,
                negotiated_protocol: 1,
                remote_daemon_version: Some("test-peer".to_owned()),
            })
        };

        let owner_caller = make_caller(&owner_cert);
        let dev_caller = make_caller(&dev_cert);
        let ephemeral_caller = make_caller(&eph_cert);

        Self {
            _tmp: tmp,
            home_dir,
            state,
            local_peer,
            owner_key,
            dev_key,
            owner_caller,
            dev_caller,
            ephemeral_caller,
        }
    }

    async fn call(
        &self,
        caller: &RpcCallerContext,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.state
            .authorize_and_dispatch_rpc(caller, method, params)
            .await
    }

    async fn seed_approval_card(
        &self,
        approval_id: &str,
        dispatch_id: &str,
        sha: &str,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> String {
        let sw = SwarmId::from("sw-appr-gate");
        let proj = ProjectSlug::from("proj-alpha");
        let request = RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: self.dev_key.peer_id(),
            target_peer: self.local_peer.clone(),
            swarm_id: sw.clone(),
            project: proj.clone(),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: sw.clone(),
                project: proj.clone(),
                member_name: format!("w-{approval_id}"),
                brief: "run check".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: now_ms,
            expires_at_ms,
            payload_sha256_hex: sha.to_owned(),
            signature_hex: "1".repeat(128),
        };

        let scopes_dir = self
            .home_dir
            .join("scopes")
            .join(epsilon_proto::LOCAL_APPROVALS_SCOPE_ID);
        std::fs::create_dir_all(&scopes_dir).expect("create local approvals scope dir");
        let path = scopes_dir.join("sync.jsonl");
        let os_fs = OsWorkspaceFs::new();
        let path_str = path.to_str().expect("utf8 path");
        let mut store = if path.exists() {
            LocalApprovalScope::load(&os_fs, path_str)
                .await
                .expect("load approvals")
        } else {
            LocalApprovalScope::new(path_str)
        };
        store
            .enqueue_pending(
                &os_fs,
                approval_id.to_owned(),
                "dev-server".to_owned(),
                NodeTrustTier::DevServer,
                request,
                now_ms,
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .expect("enqueue_pending");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }

        let posted = self
            .call(
                &RpcCallerContext::LocalUnix,
                "card.post",
                json!({
                    "swarm_id": "sw-appr-gate",
                    "from": "coordinator",
                    "kind": CardKind::Approval {
                        approval_id: approval_id.to_owned(),
                        dispatch_id: dispatch_id.to_owned(),
                        payload_sha256: sha.to_owned(),
                        target_peer_id: Some(self.local_peer.clone()),
                        expires_at_ms,
                        summary: format!("Approval {approval_id}"),
                    }
                }),
            )
            .await
            .expect("card.post approval");
        posted["card_id"].as_str().expect("card_id").to_owned()
    }

    async fn approval_status(&self, approval_id: &str) -> ApprovalStatus {
        let path = self
            .home_dir
            .join("scopes")
            .join(epsilon_proto::LOCAL_APPROVALS_SCOPE_ID)
            .join("sync.jsonl");
        let os_fs = OsWorkspaceFs::new();
        let store = LocalApprovalScope::load(&os_fs, path.to_str().expect("utf8 path"))
            .await
            .expect("load approvals");
        let rec: &ApprovalRecord = store.get(approval_id).expect("approval record");
        rec.status
    }
}

#[tokio::test]
async fn card_respond_approval_blocks_dev_server_and_ephemeral_vm_mesh_peers_fail_closed() {
    let now_ms = 500_000;
    let fx = MeshFixture::new(now_ms).await;

    // Permit `DevServer` mutations in `InboundPolicy` (`auto`) so `DevServer` reaches
    // `rpc_card_respond` directly (proving the `[D68]`/`[D70]` Approval gate is enforced even
    // when project mutation policy is permissive!).
    fx.call(
        &RpcCallerContext::LocalUnix,
        "policy.set",
        json!({ "default_dev_server": "auto" }),
    )
    .await
    .expect("policy.set auto for dev_server");

    // Confirm DevServer CAN respond to a normal Question card in `proj-alpha`.
    let q_posted = fx
        .call(
            &RpcCallerContext::LocalUnix,
            "card.ask",
            json!({
                "swarm_id": "sw-appr-gate",
                "from": "coordinator",
                "prompt": "Status check?"
            }),
        )
        .await
        .expect("card.ask");
    let q_card_id = q_posted["card_id"].as_str().expect("q_card_id");
    fx.call(
        &fx.dev_caller,
        "card.respond",
        json!({
            "swarm_id": "sw-appr-gate",
            "card_id": q_card_id,
            "from": "coordinator",
            "text": "healthy"
        }),
    )
    .await
    .expect("DevServer may respond to non-Approval cards under auto policy");

    let sha = "aa".repeat(32);
    let card_id = fx
        .seed_approval_card("appr-tier-1", "disp-tier-1", &sha, now_ms, now_ms + 60_000)
        .await;

    // 1. MeshPeer(DevServer) unsigned -> MUST fail closed with MESH_AUTH_DENIED.
    let err = fx
        .call(
            &fx.dev_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_id,
                "from": "user",
                "action": "deny",
            }),
        )
        .await
        .expect_err("DevServer unsigned approval must fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 2. MeshPeer(DevServer) EVEN WITH a valid OwnerDevice detached signature -> MUST fail closed!
    let valid_owner_sig = sign_approval_card_response(
        &SwarmId::from("sw-appr-gate"),
        &card_id,
        "appr-tier-1",
        "disp-tier-1",
        &sha,
        "deny",
        Some(&fx.local_peer),
        &fx.owner_key,
    );
    let err = fx
        .call(
            &fx.dev_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_id,
                "from": "user",
                "action": "deny",
                "owner_pubkey_hex": fx.owner_key.public_key_hex(),
                "owner_signature_hex": valid_owner_sig,
            }),
        )
        .await
        .expect_err("DevServer with forwarded owner sig must still fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 3. MeshPeer(DevServer) EVEN WITH a valid signed_decision -> MUST fail closed!
    let signed_dec = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: "appr-tier-1".to_owned(),
            dispatch_id: "disp-tier-1".to_owned(),
            payload_sha256_hex: sha.clone(),
            target_peer_id: fx.local_peer.clone(),
            decision: ApprovalDecisionKind::Deny,
            reason: Some("forwarded".to_owned()),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 30_000,
            owner_public_key_hex: fx.owner_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &fx.owner_key,
    )
    .expect("sign decision");
    let err = fx
        .call(
            &fx.dev_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_id,
                "from": "user",
                "signed_decision": signed_dec,
            }),
        )
        .await
        .expect_err("DevServer with signed_decision must fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 4. MeshPeer(EphemeralVm) calling card.respond -> MUST fail closed with MESH_AUTH_DENIED!
    let err = fx
        .call(
            &fx.ephemeral_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_id,
                "from": "user",
                "action": "deny",
            }),
        )
        .await
        .expect_err("EphemeralVm must fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // Approval must remain Pending after all rejected calls (zero side effects).
    assert_eq!(
        fx.approval_status("appr-tier-1").await,
        ApprovalStatus::Pending
    );
}

#[tokio::test]
async fn card_respond_approval_enforces_owner_signature_for_remote_owner_device_and_preserves_local_unix()
 {
    let now_ms = 600_000;
    let fx = MeshFixture::new(now_ms).await;

    // --- Case A: OwnerDevice WITHOUT signature fails closed for approve_once, approve_swarm, AND deny ---
    let sha_a = "11".repeat(32);
    let card_a = fx
        .seed_approval_card("appr-sig-a", "disp-sig-a", &sha_a, now_ms, now_ms + 60_000)
        .await;

    for action in ["approve_once", "approve_swarm", "deny"] {
        let err = fx
            .call(
                &fx.owner_caller,
                "card.respond",
                json!({
                    "swarm_id": "sw-appr-gate",
                    "card_id": card_a,
                    "from": "user",
                    "action": action,
                }),
            )
            .await
            .expect_err("unsigned OwnerDevice action must fail closed");
        assert_eq!(
            err.code,
            error_codes::MESH_AUTH_DENIED,
            "expected MESH_AUTH_DENIED for unsigned '{action}', got {err:?}"
        );
    }

    // Sibling path: remote OwnerDevice calling `inbox.respond` unsigned on Approval card also fails closed!
    let err = fx
        .call(
            &fx.owner_caller,
            "inbox.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_a,
                "from": "user",
                "action": "deny",
            }),
        )
        .await
        .expect_err("unsigned OwnerDevice inbox.respond on approval must fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // Forged / invalid signature from OwnerDevice fails closed!
    let untrusted = Ed25519KeyPair::from_secret_bytes(&[0x99; 32]);
    let forged_sig = sign_approval_card_response(
        &SwarmId::from("sw-appr-gate"),
        &card_a,
        "appr-sig-a",
        "disp-sig-a",
        &sha_a,
        "deny",
        Some(&fx.local_peer),
        &untrusted,
    );
    assert!(
        fx.call(
            &fx.owner_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_a,
                "from": "user",
                "action": "deny",
                "owner_pubkey_hex": fx.owner_key.public_key_hex(),
                "owner_signature_hex": forged_sig,
            }),
        )
        .await
        .is_err(),
        "forged signature must fail closed"
    );
    assert_eq!(
        fx.approval_status("appr-sig-a").await,
        ApprovalStatus::Pending
    );

    // --- Case B: OwnerDevice WITH valid detached owner_signature_hex + owner_pubkey_hex SUCCEEDS ---
    let good_sig = sign_approval_card_response(
        &SwarmId::from("sw-appr-gate"),
        &card_a,
        "appr-sig-a",
        "disp-sig-a",
        &sha_a,
        "deny",
        Some(&fx.local_peer),
        &fx.owner_key,
    );
    let resp_a = fx
        .call(
            &fx.owner_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_a,
                "from": "user",
                "action": "deny",
                "text": "signed remote deny",
                "owner_pubkey_hex": fx.owner_key.public_key_hex(),
                "owner_signature_hex": good_sig,
            }),
        )
        .await
        .expect("OwnerDevice with valid detached Ed25519 signature must succeed");
    assert_eq!(resp_a["card"]["state"], json!("resolved"));
    assert_eq!(
        fx.approval_status("appr-sig-a").await,
        ApprovalStatus::Denied
    );

    // --- Case C: OwnerDevice WITH valid `signed_decision` SUCCEEDS ---
    let sha_b = "22".repeat(32);
    let card_b = fx
        .seed_approval_card("appr-sig-b", "disp-sig-b", &sha_b, now_ms, now_ms + 60_000)
        .await;
    let signed_dec = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: "appr-sig-b".to_owned(),
            dispatch_id: "disp-sig-b".to_owned(),
            payload_sha256_hex: sha_b,
            target_peer_id: fx.local_peer.clone(),
            decision: ApprovalDecisionKind::Deny,
            reason: Some("signed mobile decision".to_owned()),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 30_000,
            owner_public_key_hex: fx.owner_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &fx.owner_key,
    )
    .expect("sign decision");
    let resp_b = fx
        .call(
            &fx.owner_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_b,
                "from": "user",
                "signed_decision": signed_dec,
            }),
        )
        .await
        .expect("OwnerDevice with valid signed_decision must succeed");
    assert_eq!(resp_b["card"]["state"], json!("resolved"));
    assert_eq!(
        fx.approval_status("appr-sig-b").await,
        ApprovalStatus::Denied
    );

    // --- Case D: LocalUnix WITHOUT signature continues to succeed (backwards compatible) ---
    let sha_c = "33".repeat(32);
    let card_c = fx
        .seed_approval_card(
            "appr-local-c",
            "disp-local-c",
            &sha_c,
            now_ms,
            now_ms + 60_000,
        )
        .await;
    let resp_c = fx
        .call(
            &RpcCallerContext::LocalUnix,
            "card.respond",
            json!({
                "swarm_id": "sw-appr-gate",
                "card_id": card_c,
                "from": "user",
                "action": "deny",
                "text": "local socket unsigned deny",
            }),
        )
        .await
        .expect("LocalUnix unsigned approval response must remain backwards compatible");
    assert_eq!(resp_c["card"]["state"], json!("resolved"));
    assert_eq!(
        fx.approval_status("appr-local-c").await,
        ApprovalStatus::Denied
    );
}

#[tokio::test]
async fn mesh_revoke_terminates_live_mesh_stream_without_iroh_transport() {
    let now_ms = 700_000;
    let fx = MeshFixture::new(now_ms).await;
    assert!(
        fx.state.iroh_transport().await.is_none(),
        "test requires NO IrohBusTransport running"
    );

    // --- Subtest 1: Revoke by `peer_id` immediately terminates active stream ---
    {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (srv_r, srv_w) = tokio::io::split(server_io);
        let (cli_r, mut cli_w) = tokio::io::split(client_io);
        let mut cli_lines = BufReader::new(cli_r).lines();

        let state_bg = Arc::clone(&fx.state);
        let caller = fx.owner_caller.clone();
        let rev_rx = fx.state.subscribe_mesh_revocations();
        let srv_handle = tokio::spawn(async move {
            serve_stream_with_caller(state_bg, caller, srv_r, srv_w, Some(rev_rx)).await
        });

        // Prove stream is live: daemon.ping + events.subscribe.
        cli_w
            .write_all(b"{\"id\":1,\"method\":\"daemon.ping\",\"params\":{}}\n")
            .await
            .expect("write ping");
        cli_w.flush().await.expect("flush ping");
        let ping_line = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
            .await
            .expect("ping timeout")
            .expect("ping io")
            .expect("ping frame");
        let ping_val: Value = serde_json::from_str(&ping_line).expect("ping json");
        assert!(ping_val["result"].is_object(), "ping response: {ping_val}");

        cli_w
            .write_all(
                b"{\"id\":2,\"method\":\"events.subscribe\",\"params\":{\"scope\":{\"kind\":\"global\"}}}\n",
            )
            .await
            .expect("write subscribe");
        cli_w.flush().await.expect("flush subscribe");
        let sub_line = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
            .await
            .expect("sub timeout")
            .expect("sub io")
            .expect("sub frame");
        let sub_val: Value = serde_json::from_str(&sub_line).expect("sub json");
        assert!(sub_val["result"].is_object(), "sub response: {sub_val}");

        // Revoke `owner_key` by peer_id with NO iroh transport running!
        fx.call(
            &RpcCallerContext::LocalUnix,
            "mesh.revoke",
            json!({ "peer_id": fx.owner_key.peer_id() }),
        )
        .await
        .expect("mesh.revoke peer_id");

        // Publish an event immediately afterwards; revoked stream MUST emit ZERO further frames!
        fx.state.events().publish(
            EventScope::Global,
            DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Global,
                latest_seq: 99,
                snapshot: json!({ "post_revocation": true }),
            },
        );

        // Server task must terminate promptly.
        tokio::time::timeout(Duration::from_secs(2), srv_handle)
            .await
            .expect("serve_stream_with_caller must exit immediately on peer_id revocation")
            .expect("join")
            .expect("ok");

        // Client sees clean EOF (zero further frames emitted).
        let next = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
            .await
            .expect("eof timeout")
            .expect("eof io");
        assert!(
            next.is_none(),
            "revoked stream must emit zero further frames, got: {next:?}"
        );
    }

    // --- Subtest 2: Revoke by `cert_id` immediately terminates active stream ---
    {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (srv_r, srv_w) = tokio::io::split(server_io);
        let (cli_r, mut cli_w) = tokio::io::split(client_io);
        let mut cli_lines = BufReader::new(cli_r).lines();

        let state_bg = Arc::clone(&fx.state);
        let caller = fx.dev_caller.clone();
        let rev_rx = fx.state.subscribe_mesh_revocations();
        let srv_handle = tokio::spawn(async move {
            serve_stream_with_caller(state_bg, caller, srv_r, srv_w, Some(rev_rx)).await
        });

        cli_w
            .write_all(b"{\"id\":10,\"method\":\"daemon.ping\",\"params\":{}}\n")
            .await
            .expect("write ping");
        cli_w.flush().await.expect("flush ping");
        let ping_line = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
            .await
            .expect("ping timeout")
            .expect("ping io")
            .expect("ping frame");
        let ping_val: Value = serde_json::from_str(&ping_line).expect("ping json");
        assert!(ping_val["result"].is_object());

        // Revoke `dev_caller` by `cert_id` only!
        fx.call(
            &RpcCallerContext::LocalUnix,
            "mesh.revoke",
            json!({ "cert_id": "cert-dev-1" }),
        )
        .await
        .expect("mesh.revoke cert_id");

        tokio::time::timeout(Duration::from_secs(2), srv_handle)
            .await
            .expect("serve_stream_with_caller must exit immediately on cert_id revocation")
            .expect("join")
            .expect("ok");

        let next = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
            .await
            .expect("eof timeout")
            .expect("eof io");
        assert!(
            next.is_none(),
            "cert-revoked stream must emit zero further frames, got: {next:?}"
        );
    }
}

#[tokio::test]
async fn direct_unsigned_inbox_approve_and_deny_reject_remote_mesh_peer_and_allow_local_unix() {
    let now_ms = 800_000;
    let fx = MeshFixture::new(now_ms).await;
    let sha = "44".repeat(32);
    let _card_id = fx
        .seed_approval_card(
            "appr-direct-1",
            "disp-direct-1",
            &sha,
            now_ms,
            now_ms + 60_000,
        )
        .await;

    // Remote OwnerDevice calling unsigned `inbox.approve` (both modes) MUST fail closed.
    for mode in ["once", "swarm"] {
        let err = fx
            .call(
                &fx.owner_caller,
                "inbox.approve",
                json!({
                    "approval_id": "appr-direct-1",
                    "mode": mode,
                }),
            )
            .await
            .expect_err("remote MeshPeer unsigned inbox.approve must fail closed");
        assert_eq!(
            err.code,
            error_codes::MESH_AUTH_DENIED,
            "expected MESH_AUTH_DENIED for remote inbox.approve mode='{mode}', got {err:?}"
        );
    }

    // Remote OwnerDevice calling unsigned `inbox.deny` MUST fail closed.
    let err = fx
        .call(
            &fx.owner_caller,
            "inbox.deny",
            json!({
                "approval_id": "appr-direct-1",
                "reason": "unsigned remote deny",
            }),
        )
        .await
        .expect_err("remote MeshPeer unsigned inbox.deny must fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // Approval must remain Pending after rejected remote calls.
    assert_eq!(
        fx.approval_status("appr-direct-1").await,
        ApprovalStatus::Pending
    );

    // Trusted LocalUnix calling unsigned `inbox.deny` continues to succeed.
    fx.call(
        &RpcCallerContext::LocalUnix,
        "inbox.deny",
        json!({
            "approval_id": "appr-direct-1",
            "reason": "local owner deny",
        }),
    )
    .await
    .expect("LocalUnix inbox.deny must remain backwards compatible");
    assert_eq!(
        fx.approval_status("appr-direct-1").await,
        ApprovalStatus::Denied
    );
}

#[tokio::test]
async fn serve_stream_with_caller_none_revocation_rx_auto_subscribes_and_terminates_without_iroh() {
    let now_ms = 900_000;
    let fx = MeshFixture::new(now_ms).await;
    assert!(
        fx.state.iroh_transport().await.is_none(),
        "test requires NO IrohBusTransport running"
    );

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    let state_bg = Arc::clone(&fx.state);
    let caller = fx.owner_caller.clone();
    // Pass `None` for `revocation_rx` so `serve_stream_with_caller` auto-subscribes
    // to `state.subscribe_mesh_revocations()` BEFORE verifying peer liveness.
    let srv_handle = tokio::spawn(async move {
        serve_stream_with_caller(state_bg, caller, srv_r, srv_w, None).await
    });

    cli_w
        .write_all(b"{\"id\":1,\"method\":\"daemon.ping\",\"params\":{}}\n")
        .await
        .expect("write ping");
    cli_w.flush().await.expect("flush ping");
    let ping_line = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
        .await
        .expect("ping timeout")
        .expect("ping io")
        .expect("ping frame");
    let ping_val: Value = serde_json::from_str(&ping_line).expect("ping json");
    assert!(ping_val["result"].is_object(), "ping response: {ping_val}");

    // Revoke peer with NO iroh transport running; auto-subscribed watch must terminate stream.
    fx.call(
        &RpcCallerContext::LocalUnix,
        "mesh.revoke",
        json!({ "peer_id": fx.owner_key.peer_id() }),
    )
    .await
    .expect("mesh.revoke peer_id");

    tokio::time::timeout(Duration::from_secs(2), srv_handle)
        .await
        .expect("serve_stream_with_caller(..., None) must exit immediately on revocation")
        .expect("join")
        .expect("ok");

    let next = tokio::time::timeout(Duration::from_secs(2), cli_lines.next_line())
        .await
        .expect("eof timeout")
        .expect("eof io");
    assert!(
        next.is_none(),
        "auto-subscribed revoked stream must emit zero further frames, got: {next:?}"
    );
}

struct LocalApprovalTestSigner;
impl epsilon_core::SignatureSigner for LocalApprovalTestSigner {
    fn public_key_hex(&self) -> String {
        "local-approval-test-peer".to_owned()
    }
    fn sign(&self, _payload: &[u8]) -> String {
        "sig-local-approval-test".to_owned()
    }
}
