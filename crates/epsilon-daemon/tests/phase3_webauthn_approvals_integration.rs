//! Adversarial integration tests for Phase 3 Pillar 3:
//! Pure-Rust `p256` `ES256` WebAuthn `UV=1` Passkey enrollment (`mesh.webauthn.enroll`)
//! and mandatory hardware approval verification gate in `card.respond` (and `inbox.approve_signed`
//! bypass prevention) for browser peers (`bound_origin.is_some()`), while preserving native
//! non-browser `OwnerDevice` Ed25519 approvals (`bound_origin: None`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_bus::Ed25519KeyPair;
use epsilon_core::{
    AuthorizedNode, Clock, LocalApprovalScope, PeerStore, issue_root_node_cert,
    sign_approval_card_response, sign_mobile_approval_decision,
};
use epsilon_crypto::{
    WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV, canonical_webauthn_approval_digest,
    compute_webauthn_approval_challenge_b64url, encode_base64url_nopad,
    p256_public_coords_from_seed, sign_webauthn_approval_assertion_es256,
};
use epsilon_daemon::{
    DaemonConfig, DaemonState, OsWorkspaceFs, RpcCallerContext, VerifiedMeshPeer, error_codes,
};
use epsilon_proto::{
    ApprovalDecisionKind, CardKind, NodeCapabilities, NodeCertClaims, NodeTrustTier, PeerId,
    PeerRecord, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, RpcError,
    SignedMobileApprovalDecision, SignedNodeCert, SwarmId, WorkspaceMode,
};
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Debug)]
struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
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
    fs::write(dir.join("README.md"), "# phase3\n").expect("write readme");
    for args in [&["add", "."][..], &["commit", "-m", "initial"][..]] {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git commit");
        assert!(status.success());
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

struct WebAuthnFixture {
    _tmp: TempDir,
    home_dir: PathBuf,
    state: Arc<DaemonState>,
    local_peer: PeerId,
    browser_origin: String,
    browser_rp_id: String,
    browser_key: Ed25519KeyPair,
    native_owner_key: Ed25519KeyPair,
    dev_key: Ed25519KeyPair,
    browser_caller: RpcCallerContext,
    native_owner_caller: RpcCallerContext,
    now_ms: u64,
}

impl WebAuthnFixture {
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

        let bus_id_res = state
            .authorize_and_dispatch_rpc(&RpcCallerContext::LocalUnix, "mesh.bus.id", json!({}))
            .await
            .expect("mesh.bus.id");
        let local_peer = PeerId::from(bus_id_res["peer_id"].as_str().unwrap().to_owned());

        let ca_key = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
        let browser_key = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
        let native_owner_key = Ed25519KeyPair::from_secret_bytes(&[0x23; 32]);
        let dev_key = Ed25519KeyPair::from_secret_bytes(&[0x33; 32]);

        let expires_at_ms = now_ms + 3_600_000;
        let issue = |cert_id: &str, peer: PeerId, label: &str, tier: NodeTrustTier| {
            issue_root_node_cert(
                NodeCertClaims {
                    cert_id: cert_id.to_owned(),
                    peer_id: peer,
                    label: label.to_owned(),
                    trust_tier: tier,
                    allowed_projects: Vec::new(),
                    issued_at_ms: now_ms - 5_000,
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
            "cert-local",
            local_peer.clone(),
            "local-daemon",
            NodeTrustTier::DevServer,
        );
        let browser_cert = issue(
            "cert-browser",
            browser_key.peer_id(),
            "hosted-browser",
            NodeTrustTier::OwnerDevice,
        );
        let native_cert = issue(
            "cert-native",
            native_owner_key.peer_id(),
            "native-laptop",
            NodeTrustTier::OwnerDevice,
        );
        let dev_cert = issue(
            "cert-dev",
            dev_key.peer_id(),
            "dev-server",
            NodeTrustTier::DevServer,
        );

        let browser_origin = "https://app.epsilon.example".to_owned();
        let browser_rp_id = "app.epsilon.example".to_owned();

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
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: browser_key.peer_id(),
                label: "hosted-browser".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert: browser_cert.clone(),
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: Some(now_ms),
                bound_origin: Some(browser_origin.clone()),
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .unwrap();
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: native_owner_key.peer_id(),
                label: "native-laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert: native_cert.clone(),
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
            .unwrap();
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: dev_key.peer_id(),
                label: "dev-server".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: false,
                cert: dev_cert,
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
            .unwrap();

        let peers_path = mesh_dir.join("peers.json");
        fs::write(&peers_path, serde_json::to_vec_pretty(&peer_store).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&peers_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&node_cert_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        state
            .authorize_and_dispatch_rpc(
                &RpcCallerContext::LocalUnix,
                "project.create",
                json!({
                    "slug": "proj-p3",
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
                    "swarm_id": "sw-p3",
                    "title": "Phase 3 WebAuthn Swarm",
                    "base_repo_path": repo_dir.to_string_lossy(),
                    "project": "proj-p3",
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
                remote_daemon_version: Some("phase3-test".to_owned()),
            })
        };

        let browser_caller = make_caller(&browser_cert);
        let native_owner_caller = make_caller(&native_cert);

        Self {
            _tmp: tmp,
            home_dir,
            state,
            local_peer,
            browser_origin,
            browser_rp_id,
            browser_key,
            native_owner_key,
            dev_key,
            browser_caller,
            native_owner_caller,
            now_ms,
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

    async fn seed_approval_card(&self, approval_id: &str, dispatch_id: &str, sha: &str) -> String {
        let sw = SwarmId::from("sw-p3");
        let proj = ProjectSlug::from("proj-p3");
        let expires_at_ms = self.now_ms + 60_000;
        let request = RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: self.dev_key.peer_id(),
            target_peer: self.local_peer.clone(),
            swarm_id: sw.clone(),
            project: proj.clone(),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: sw,
                project: proj,
                member_name: format!("w-{approval_id}"),
                brief: "phase3 hardware approval check".to_owned(),
                model: None,
                workspace_mode: WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: self.now_ms,
            expires_at_ms,
            payload_sha256_hex: sha.to_owned(),
            signature_hex: "1".repeat(128),
        };

        let path = self.home_dir.join("mesh").join("approvals.jsonl");
        let os_fs = OsWorkspaceFs::new();
        let path_str = path.to_str().unwrap();
        let mut store = if path.exists() {
            LocalApprovalScope::load(&os_fs, path_str).await.unwrap()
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
                self.now_ms,
                &epsilon_proto::PeerId::from("local-approval-test-peer"),
                &LocalApprovalTestSigner,
            )
            .await
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let posted = self
            .call(
                &RpcCallerContext::LocalUnix,
                "card.post",
                json!({
                    "swarm_id": "sw-p3",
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
        posted["card_id"].as_str().unwrap().to_owned()
    }

    fn read_browser_sign_count(&self) -> u32 {
        let raw = fs::read(self.home_dir.join("mesh").join("peers.json")).unwrap();
        let store: PeerStore = serde_json::from_slice(&raw).unwrap();
        store
            .peers
            .get(&self.browser_key.peer_id())
            .unwrap()
            .webauthn_credential
            .as_ref()
            .unwrap()
            .sign_count
    }
}

#[tokio::test]
async fn browser_peer_mandatory_uv1_webauthn_gate_adversarial_matrix_and_native_compat() {
    let now_ms = 1_735_000_000_000;
    let fx = WebAuthnFixture::new(now_ms).await;
    let sw = SwarmId::from("sw-p3");
    let sha = "ab".repeat(32);

    // P-256 hardware keypair for the browser peer + an attacker P-256 keypair.
    let p256_seed = [0x42u8; 32];
    let attacker_p256_seed = [0x99u8; 32];
    let (cose_x_hex, cose_y_hex) = p256_public_coords_from_seed(&p256_seed).unwrap();
    let cred_id = encode_base64url_nopad(b"yubikey-cred-browser-01");

    let card_unrolled = fx
        .seed_approval_card("appr-unrolled", "disp-unrolled", &sha)
        .await;
    let ed_sig_unrolled = sign_approval_card_response(
        &sw,
        &card_unrolled,
        "appr-unrolled",
        "disp-unrolled",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
        &fx.browser_key,
    );

    // 1. Browser peer WITHOUT enrolled passkey (even WITH valid Ed25519 signature) -> FAIL CLOSED!
    let err = fx
        .call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_unrolled,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig_unrolled,
            }),
        )
        .await
        .expect_err("browser peer without enrolled passkey MUST fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 2. Browser peer trying to bypass via `inbox.approve_signed` -> FAIL CLOSED!
    let signed_dec = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: "appr-unrolled".to_owned(),
            dispatch_id: "disp-unrolled".to_owned(),
            target_peer_id: fx.local_peer.clone(),
            payload_sha256_hex: sha.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 60_000,
            owner_public_key_hex: fx.browser_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &fx.browser_key,
    )
    .unwrap();
    let err = fx
        .call(
            &fx.browser_caller,
            "inbox.approve_signed",
            json!({ "decision": signed_dec }),
        )
        .await
        .expect_err("browser peer MUST NOT bypass WebAuthn via inbox.approve_signed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 3. Enroll passkey via `mesh.webauthn.enroll` — wrong origin rejected fail-closed!
    let bad_enroll = fx
        .call(
            &fx.browser_caller,
            "mesh.webauthn.enroll",
            json!({
                "credential_id_b64url": cred_id,
                "rp_id": "evil.example",
                "origin": "https://evil.example",
                "cose_x_hex": cose_x_hex,
                "cose_y_hex": cose_y_hex,
                "sign_count": 10,
            }),
        )
        .await
        .expect_err("mismatched origin MUST fail enrollment closed");
    assert_eq!(bad_enroll.code, error_codes::MESH_AUTH_DENIED);

    // 4. Valid first-time enrollment by authenticated browser OwnerDevice peer succeeds!
    let enrolled = fx
        .call(
            &fx.browser_caller,
            "mesh.webauthn.enroll",
            json!({
                "credential_id_b64url": cred_id,
                "rp_id": fx.browser_rp_id,
                "origin": fx.browser_origin,
                "cose_x_hex": cose_x_hex,
                "cose_y_hex": cose_y_hex,
                "sign_count": 10,
            }),
        )
        .await
        .expect("valid passkey enrollment");
    assert_eq!(enrolled["ok"], true);
    assert_eq!(fx.read_browser_sign_count(), 10);

    // 5. Remote browser peer CANNOT silently overwrite an already-enrolled passkey!
    let (atk_x, atk_y) = p256_public_coords_from_seed(&attacker_p256_seed).unwrap();
    let overwrite_err = fx
        .call(
            &fx.browser_caller,
            "mesh.webauthn.enroll",
            json!({
                "credential_id_b64url": encode_base64url_nopad(b"attacker-key"),
                "rp_id": fx.browser_rp_id,
                "origin": fx.browser_origin,
                "cose_x_hex": atk_x,
                "cose_y_hex": atk_y,
                "sign_count": 0,
            }),
        )
        .await
        .expect_err("remote overwrite of existing passkey MUST fail closed");
    assert_eq!(overwrite_err.code, error_codes::MESH_AUTH_DENIED);

    // Seed a fresh approval card for the full adversarial assertion matrix!
    let card_id = fx.seed_approval_card("appr-adv", "disp-adv", &sha).await;
    let ed_sig = sign_approval_card_response(
        &sw,
        &card_id,
        "appr-adv",
        "disp-adv",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
        &fx.browser_key,
    );
    let digest = canonical_webauthn_approval_digest(
        &sw,
        &card_id,
        "appr-adv",
        "disp-adv",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
    );
    let challenge = compute_webauthn_approval_challenge_b64url(&digest);

    // 6. Missing webauthn_assertion (even WITH valid Ed25519 signature) -> FAIL CLOSED!
    let err = fx
        .call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig,
            }),
        )
        .await
        .expect_err("missing assertion MUST fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 7. UV=0 (flags = 0x01, UP only) -> FAIL CLOSED!
    let uv0 = sign_webauthn_approval_assertion_es256(
        &p256_seed,
        &cred_id,
        &fx.browser_rp_id,
        &fx.browser_origin,
        &challenge,
        WEBAUTHN_FLAG_UP,
        11,
        None,
    )
    .unwrap();
    let err = fx
        .call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig,
                "webauthn_assertion": uv0,
            }),
        )
        .await
        .expect_err("UV=0 assertion MUST fail closed");
    assert_eq!(err.code, error_codes::MESH_AUTH_DENIED);

    // 8. Wrong rpIdHash -> FAIL CLOSED!
    let bad_rp = sign_webauthn_approval_assertion_es256(
        &p256_seed,
        &cred_id,
        "wrong.example",
        &fx.browser_origin,
        &challenge,
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
        11,
        None,
    )
    .unwrap();
    assert_eq!(
        fx.call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig,
                "webauthn_assertion": bad_rp,
            }),
        )
        .await
        .expect_err("wrong rpIdHash MUST fail closed")
        .code,
        error_codes::MESH_AUTH_DENIED
    );

    // 9. Wrong origin & crossOrigin: true -> FAIL CLOSED!
    for (orig, co) in [
        ("https://phish.example", None),
        (fx.browser_origin.as_str(), Some(true)),
    ] {
        let bad = sign_webauthn_approval_assertion_es256(
            &p256_seed,
            &cred_id,
            &fx.browser_rp_id,
            orig,
            &challenge,
            WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
            11,
            co,
        )
        .unwrap();
        assert_eq!(
            fx.call(
                &fx.browser_caller,
                "card.respond",
                json!({
                    "swarm_id": "sw-p3",
                    "card_id": card_id,
                    "from": "user",
                    "action": "approve_once",
                    "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                    "owner_signature_hex": ed_sig,
                    "webauthn_assertion": bad,
                }),
            )
            .await
            .expect_err("wrong origin/crossOrigin MUST fail closed")
            .code,
            error_codes::MESH_AUTH_DENIED
        );
    }

    // 10. Mutated approval digest (flipped approve_once -> approve_swarm) -> FAIL CLOSED!
    let ed_sig_swarm = sign_approval_card_response(
        &sw,
        &card_id,
        "appr-adv",
        "disp-adv",
        &sha,
        "approve_swarm",
        Some(&fx.local_peer),
        &fx.browser_key,
    );
    let valid_once_assertion = sign_webauthn_approval_assertion_es256(
        &p256_seed,
        &cred_id,
        &fx.browser_rp_id,
        &fx.browser_origin,
        &challenge,
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
        11,
        Some(false),
    )
    .unwrap();
    assert_eq!(
        fx.call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_swarm",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig_swarm,
                "webauthn_assertion": valid_once_assertion,
            }),
        )
        .await
        .expect_err("mutated action digest MUST fail closed")
        .code,
        error_codes::MESH_AUTH_DENIED
    );

    // 11. Non-increasing sign_count (10 <= 10) -> FAIL CLOSED!
    let stale_count = sign_webauthn_approval_assertion_es256(
        &p256_seed,
        &cred_id,
        &fx.browser_rp_id,
        &fx.browser_origin,
        &challenge,
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
        10,
        None,
    )
    .unwrap();
    assert_eq!(
        fx.call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig,
                "webauthn_assertion": stale_count,
            }),
        )
        .await
        .expect_err("stale sign_count MUST fail closed")
        .code,
        error_codes::MESH_AUTH_DENIED
    );

    // 12. Forged DER signature (wrong P-256 key) -> FAIL CLOSED!
    let forged = sign_webauthn_approval_assertion_es256(
        &attacker_p256_seed,
        &cred_id,
        &fx.browser_rp_id,
        &fx.browser_origin,
        &challenge,
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
        11,
        None,
    )
    .unwrap();
    assert_eq!(
        fx.call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig,
                "webauthn_assertion": forged,
            }),
        )
        .await
        .expect_err("forged ES256 signature MUST fail closed")
        .code,
        error_codes::MESH_AUTH_DENIED
    );

    // Verify none of the failed attempts modified stored sign_count!
    assert_eq!(fx.read_browser_sign_count(), 10);

    // 13. Valid P-256 ES256 UV=1 assertion -> PASSES and atomically increments sign_count to 11!
    let ok_resp = fx
        .call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig,
                "webauthn_assertion": valid_once_assertion,
            }),
        )
        .await
        .expect("valid ES256 UV=1 approval MUST succeed");
    assert_eq!(ok_resp["card"]["state"], "resolved");
    assert_eq!(
        fx.read_browser_sign_count(),
        11,
        "verified sign_count MUST be persisted atomically in peers.json"
    );

    // 14. Replaying sign_count=11 on a SECOND approval card -> FAIL CLOSED!
    let card_id_2 = fx
        .seed_approval_card("appr-replay", "disp-replay", &sha)
        .await;
    let ed_sig_2 = sign_approval_card_response(
        &sw,
        &card_id_2,
        "appr-replay",
        "disp-replay",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
        &fx.browser_key,
    );
    let digest_2 = canonical_webauthn_approval_digest(
        &sw,
        &card_id_2,
        "appr-replay",
        "disp-replay",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
    );
    let challenge_2 = compute_webauthn_approval_challenge_b64url(&digest_2);
    let replayed_count_11 = sign_webauthn_approval_assertion_es256(
        &p256_seed,
        &cred_id,
        &fx.browser_rp_id,
        &fx.browser_origin,
        &challenge_2,
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
        11,
        None,
    )
    .unwrap();
    assert_eq!(
        fx.call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_id_2,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": ed_sig_2,
                "webauthn_assertion": replayed_count_11,
            }),
        )
        .await
        .expect_err("replayed sign_count=11 <= stored 11 MUST fail closed")
        .code,
        error_codes::MESH_AUTH_DENIED
    );

    // 15. Native non-browser OwnerDevice peer (`bound_origin: None`) with Ed25519 signature STILL PASSES!
    let native_card = fx
        .seed_approval_card("appr-native", "disp-native", &sha)
        .await;
    let native_sig = sign_approval_card_response(
        &sw,
        &native_card,
        "appr-native",
        "disp-native",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
        &fx.native_owner_key,
    );
    let native_resp = fx
        .call(
            &fx.native_owner_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": native_card,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.native_owner_key.public_key_hex(),
                "owner_signature_hex": native_sig,
            }),
        )
        .await
        .expect("native non-browser OwnerDevice Ed25519 approval MUST still pass");
    assert_eq!(native_resp["card"]["state"], "resolved");

    // 16. MUST-1 Regression: Browser-bound Ed25519 key MUST NEVER decide approvals without a
    //     verified WebAuthn UV=1 assertion, regardless of caller or rendezvous delivery path!
    let card_bypass = fx
        .seed_approval_card("appr-must1", "disp-must1", &sha)
        .await;
    let browser_signed_decision = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: "appr-must1".to_owned(),
            dispatch_id: "disp-must1".to_owned(),
            target_peer_id: fx.local_peer.clone(),
            payload_sha256_hex: sha.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: None,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 30_000,
            owner_public_key_hex: fx.browser_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &fx.browser_key,
    )
    .unwrap();

    // (a) `inbox.approve_signed` (which calls `apply_signed_mobile_approval(..., None)`, the exact
    //     same fail-closed path as rendezvous & offline-note ingestion) submitted by non-browser
    //     `OwnerDevice` OR `LocalUnix` -> FAIL CLOSED!
    for (label, caller) in [
        ("native_owner", &fx.native_owner_caller),
        ("local_unix", &RpcCallerContext::LocalUnix),
    ] {
        let err = fx
            .call(
                caller,
                "inbox.approve_signed",
                json!({ "decision": browser_signed_decision }),
            )
            .await
            .expect_err(&format!(
                "inbox.approve_signed via {label} MUST reject browser-bound Ed25519 key"
            ));
        assert!(
            err.message.contains("not an authorized"),
            "via {label}: expected unauthorized error, got: {}",
            err.message
        );
    }

    // (c) `card.respond` submitted by non-browser `OwnerDevice` carrying browser key's detached sig -> FAIL CLOSED!
    let browser_detached_sig = sign_approval_card_response(
        &sw,
        &card_bypass,
        "appr-must1",
        "disp-must1",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
        &fx.browser_key,
    );
    let detached_err = fx
        .call(
            &fx.native_owner_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_bypass,
                "from": "user",
                "action": "approve_once",
                "owner_pubkey_hex": fx.browser_key.public_key_hex(),
                "owner_signature_hex": browser_detached_sig,
            }),
        )
        .await
        .expect_err("non-browser caller presenting browser-bound Ed25519 sig MUST fail closed");
    assert!(
        detached_err.message.contains("not an authorized"),
        "expected unauthorized error, got: {}",
        detached_err.message
    );

    // (d) Same `browser_signed_decision` submitted by the browser peer itself WITH valid UV=1
    //     WebAuthn assertion (sign_count=12 > 11) SUCCEEDS and increments sign_count to 12!
    let digest_must1 = canonical_webauthn_approval_digest(
        &sw,
        &card_bypass,
        "appr-must1",
        "disp-must1",
        &sha,
        "approve_once",
        Some(&fx.local_peer),
    );
    let challenge_must1 = compute_webauthn_approval_challenge_b64url(&digest_must1);
    let valid_uv1_12 = sign_webauthn_approval_assertion_es256(
        &p256_seed,
        &cred_id,
        &fx.browser_rp_id,
        &fx.browser_origin,
        &challenge_must1,
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
        12,
        Some(false),
    )
    .unwrap();
    let ok_signed = fx
        .call(
            &fx.browser_caller,
            "card.respond",
            json!({
                "swarm_id": "sw-p3",
                "card_id": card_bypass,
                "from": "user",
                "signed_decision": browser_signed_decision,
                "webauthn_assertion": valid_uv1_12,
            }),
        )
        .await
        .expect("browser peer signed_decision + valid UV=1 assertion MUST succeed");
    assert_eq!(ok_signed["card"]["state"], "resolved");
    assert_eq!(fx.read_browser_sign_count(), 12);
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
