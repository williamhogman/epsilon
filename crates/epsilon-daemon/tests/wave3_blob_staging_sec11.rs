//! Wave 3 daemon integration & adversarial security tests for `STREAM`-chunked E2EE `/v1/blobs/*`
//! staging (ADR 0029, `SEC-11`):
//! - `SEC-11` `Sealed` project (normalized case / `..` / delimiter variants) & `UserAgent` fail-closed
//! - Tier-2 secret scanner `SECRET_CONTENT_DETECTED` fail-closed
//! - Eager thumbnail size bound (`<= 64 KiB`)
//! - End-to-end Tier A upload -> fetch -> AEAD + SHA-256 verification -> `404`/`410` expiry
//!   fallback to `ExpiredFallbackToLiveArtifactRead`

use std::collections::BTreeSet;
use std::sync::Arc;

use epsilon_coord::ManualClock;
use epsilon_coord::auth::CoordAuth;
use epsilon_coord::client::{CoordClient, MultiCoordClient};
use epsilon_coord::config::{CoordServerConfig, HostingMode, OpenModeConfig};
use epsilon_coord::relay_ux::MAX_EAGER_THUMBNAIL_BYTES;
use epsilon_coord::server::CoordServerHandle;
use epsilon_crypto::Clock;
use epsilon_daemon::artifact_rpc::{
    StagedBlobFetchOutcome, TierABlobStageInput, fetch_staged_blob_or_fallback,
    stage_artifact_for_tier_a_relay, upload_staged_artifact_to_tier_a_relay,
};
use epsilon_proto::{ArtifactProvenance, ProjectSlug, ScopeId, SessionId, SwarmId};
use rand::SeedableRng;
use rand::rngs::StdRng;

fn base_provenance(project: Option<&str>, scope: Option<&str>) -> ArtifactProvenance {
    ArtifactProvenance {
        origin_peer: None,
        creator_agent: None,
        project: project.map(|s| ProjectSlug::parse(s).unwrap()),
        scope_id: scope.map(|s| ScopeId::new(s).unwrap()),
        swarm_id: None,
        session_id: None,
        card_id: None,
        source_rel_path: None,
        source_git_rev: None,
        is_user_agent: false,
    }
}

#[test]
fn stage_artifact_rejects_sealed_user_agent_secrets_and_oversized_thumbnails_fail_closed() {
    let sealed = BTreeSet::from([ProjectSlug::parse("vault-x").unwrap()]);
    let cos_sid = SessionId("sess-cos-private-1".to_owned());
    let cos_sessions = BTreeSet::from([cos_sid.clone()]);
    let mut rng = StdRng::seed_from_u64(77);
    let coords = vec!["https://coord.example.com".to_owned()];

    let assert_sec11_denied =
        |prov: &ArtifactProvenance, tree_path: Option<&str>, rng: &mut StdRng, label: &str| {
            let err = stage_artifact_for_tier_a_relay(
                &TierABlobStageInput {
                    provenance: prov,
                    tree_path,
                    is_user_agent: false,
                    cos_session_ids: &cos_sessions,
                    media_type: "text/plain",
                    plaintext: b"harmless text",
                    coord_urls: coords.clone(),
                    chunk_size: 4096,
                    expires_at_ms: 2_000_000_000_000,
                    is_thumbnail: false,
                },
                &sealed,
                rng,
            )
            .err()
            .unwrap_or_else(|| panic!("{label} must fail closed"));
            assert_eq!(
                err.data.as_ref().and_then(|d| d["error_code"].as_str()),
                Some("SEC11_SEALED_BLOB_FORBIDDEN"),
                "{label} must return SEC11_SEALED_BLOB_FORBIDDEN"
            );
        };

    // 1. Sealed project rejected (`SEC11_SEALED_BLOB_FORBIDDEN`).
    let sealed_prov = base_provenance(Some("vault-x"), None);
    assert_sec11_denied(&sealed_prov, None, &mut rng, "sealed project");

    // 2. Traversal path & namespace-rooted paths into sealed project rejected.
    let open_prov = base_provenance(Some("open-app"), None);
    assert_sec11_denied(
        &open_prov,
        Some("/open-app/../VAULT-X/report.md"),
        &mut rng,
        "traversal path into sealed project",
    );
    assert_sec11_denied(
        &open_prov,
        Some("/cos/vault-x/brief.md"),
        &mut rng,
        "/cos/<sealed> tree_path",
    );
    assert_sec11_denied(
        &open_prov,
        Some("/project/vault-x/report.md"),
        &mut rng,
        "/project/<sealed> tree_path",
    );

    // 3. UserAgent & CoS provenance surfaces rejected (`scope_id`, `creator_agent`, `session_id`, `tree_path`).
    let ua_prov = base_provenance(None, Some(epsilon_core::USER_AGENT_SCOPE_ID));
    assert_sec11_denied(&ua_prov, None, &mut rng, "USER_AGENT_SCOPE_ID");

    let cos_scope_prov = base_provenance(Some("open-app"), Some("cos.open-app"));
    assert_sec11_denied(&cos_scope_prov, None, &mut rng, "cos.<slug> scope_id");

    let mut cos_agent_prov = base_provenance(Some("open-app"), None);
    cos_agent_prov.creator_agent = Some("cos/open-app".to_owned());
    assert_sec11_denied(&cos_agent_prov, None, &mut rng, "cos/<slug> creator_agent");

    let mut ua_agent_prov = base_provenance(Some("open-app"), None);
    ua_agent_prov.creator_agent = Some(epsilon_core::USER_AGENT_SCOPE_ID.to_owned());
    assert_sec11_denied(&ua_agent_prov, None, &mut rng, "user-agent creator_agent");

    let mut cos_session_prov = base_provenance(Some("open-app"), None);
    cos_session_prov.session_id = Some(cos_sid);
    assert_sec11_denied(&cos_session_prov, None, &mut rng, "CoS session_id");

    let mut sealed_swarm_prov = base_provenance(None, None);
    sealed_swarm_prov.swarm_id = Some(SwarmId("swarm-vault-x".to_owned()));
    assert_sec11_denied(&sealed_swarm_prov, None, &mut rng, "sealed swarm_id");

    assert_sec11_denied(
        &open_prov,
        Some("/user-agent/notes.md"),
        &mut rng,
        "/user-agent tree_path",
    );

    // 4. Tier-2 secret scanner rejects credential material fail-closed (`SECRET_CONTENT_DETECTED`).
    let secret_payload =
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\n-----END OPENSSH PRIVATE KEY-----\n";
    let err = stage_artifact_for_tier_a_relay(
        &TierABlobStageInput {
            provenance: &open_prov,
            tree_path: Some("/open-app/deploy"),
            is_user_agent: false,
            cos_session_ids: &cos_sessions,
            media_type: "text/plain",
            plaintext: secret_payload,
            coord_urls: coords.clone(),
            chunk_size: 4096,
            expires_at_ms: 2_000_000_000_000,
            is_thumbnail: false,
        },
        &sealed,
        &mut rng,
    )
    .err()
    .expect("secret material must fail closed with SECRET_CONTENT_DETECTED");
    assert_eq!(
        err.data.as_ref().and_then(|d| d["error_code"].as_str()),
        Some("SECRET_CONTENT_DETECTED")
    );

    // 5. Eager thumbnail > 64 KiB fails closed; <= 64 KiB succeeds.
    let big_thumb = vec![0x42u8; MAX_EAGER_THUMBNAIL_BYTES + 1];
    assert!(
        stage_artifact_for_tier_a_relay(
            &TierABlobStageInput {
                provenance: &open_prov,
                tree_path: Some("/open-app/thumb"),
                is_user_agent: false,
                cos_session_ids: &cos_sessions,
                media_type: "image/png",
                plaintext: &big_thumb,
                coord_urls: coords.clone(),
                chunk_size: 16_384,
                expires_at_ms: 2_000_000_000_000,
                is_thumbnail: true,
            },
            &sealed,
            &mut rng,
        )
        .is_err()
    );
    let ok_thumb = vec![0x42u8; MAX_EAGER_THUMBNAIL_BYTES];
    let pkg = stage_artifact_for_tier_a_relay(
        &TierABlobStageInput {
            provenance: &open_prov,
            tree_path: Some("/open-app/thumb"),
            is_user_agent: false,
            cos_session_ids: &cos_sessions,
            media_type: "image/png",
            plaintext: &ok_thumb,
            coord_urls: coords,
            chunk_size: 16_384,
            expires_at_ms: 2_000_000_000_000,
            is_thumbnail: true,
        },
        &sealed,
        &mut rng,
    )
    .expect("<= 64 KiB thumbnail stages cleanly");
    assert_eq!(pkg.cap.total_chunks, 4);
    assert!(pkg.cap.is_thumbnail);
}

#[tokio::test]
async fn stage_upload_fetch_and_expiry_fallback_to_live_artifact_read() {
    let clock = Arc::new(ManualClock::new(1_760_000_000_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        ..CoordServerConfig::default()
    };
    let server = CoordServerHandle::bind(cfg, clock.clone())
        .await
        .expect("bind coord");
    let base_url = format!("http://{}", server.local_addr());
    let client = CoordClient::new(base_url.clone(), CoordAuth::None, clock.clone());
    let multi = MultiCoordClient::new(vec![client]).unwrap();

    let sealed = BTreeSet::from([ProjectSlug::parse("vault-x").unwrap()]);
    let open_prov = base_provenance(Some("open-app"), Some("project.open-app"));
    let payload = b"chart svg bytes for instant mobile render!".repeat(40);
    let expires_at_ms = clock.now_ms() + 30_000;

    let mut rng = StdRng::seed_from_u64(88);
    let empty_cos_sessions: BTreeSet<SessionId> = BTreeSet::new();
    let pkg = stage_artifact_for_tier_a_relay(
        &TierABlobStageInput {
            provenance: &open_prov,
            tree_path: Some("/open-app/charts"),
            is_user_agent: false,
            cos_session_ids: &empty_cos_sessions,
            media_type: "image/svg+xml",
            plaintext: &payload,
            coord_urls: vec![base_url],
            chunk_size: 512,
            expires_at_ms,
            is_thumbnail: true,
        },
        &sealed,
        &mut rng,
    )
    .expect("stage artifact");

    let cap = upload_staged_artifact_to_tier_a_relay(&multi, &pkg)
        .await
        .expect("upload staged chunks");

    // Fetch before expiry -> recovers exact plaintext with verified AEAD + SHA-256!
    let outcome = fetch_staged_blob_or_fallback(&multi, &cap)
        .await
        .expect("fetch staged blob");
    assert_eq!(outcome, StagedBlobFetchOutcome::Recovered(payload));

    // Advance clock past TTL -> coordinator returns 404 -> graceful fallback to live artifact.read!
    clock.advance_ms(31_000);
    let expired = fetch_staged_blob_or_fallback(&multi, &cap)
        .await
        .expect("expired blob falls back cleanly");
    assert_eq!(
        expired,
        StagedBlobFetchOutcome::ExpiredFallbackToLiveArtifactRead
    );

    server.shutdown().await;
}
