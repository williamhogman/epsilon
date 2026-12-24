//! Comprehensive deterministic offline integration tests for Slice A1:
//! - Multi-CoS registry (`CosRegistryStore`), `cos.list`, `cos.enable` (idempotency, fail-closed
//!   node mismatch, concurrent race safety), `cos.disable` (lossless `session.jsonl` + `MEMORY.md` +
//!   `epoch`), re-enable, `cos.status`, `user_agent.*` backward compatibility.
//! - `cos.digest`: deterministic `slug` ASC sort, live swarm/member/approval/question/alert counts,
//!   `## Status` / `## Summary` / body fallback extraction, 512 B per-project & 8 KiB total caps,
//!   offline backup `memory_stale: true`, and `Sealed` anti-oracle isolation for Global CoS.
//! - Cold `session.open` on `cos.<slug>`, `ModelChange` sync to `cos/meta.json` & `ScopeStore`,
//!   live system prompt (`owner-context.md` + isolated `MEMORY.md` + `Sealed` exclusion from
//!   Global CoS), per-CoS `expected_epoch` verification in `driver.rs` & `drain.rs` revive.
//! - `TokenBudgetHook` enforcement on `cos.<slug>` (`swarm_id == None`).
//! - `project.delete` active `cos.<slug>` turn refusal + orphan `cos/meta.json` / `ScopeStore`
//!   cleanup preventing zombie CoS resurrection.
//! - All 8 `Sealed` & `SEC-11` containment fixes (mesh authz/artifacts/gateway snapshot,
//!   `ProjectCatalogResponse` via `project.resolve_slug`, cross-swarm `board.post`, `card.promote`
//!   pre-CAS rejection, global MCP non-inheritance for both `repo_path` and
//!   `<home>/projects/<slug>/cos`, and Global CoS `caller_token` anti-oracle read isolation).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    AuthorizedNode, CoreResult, MAX_COS_DIGEST_SUMMARY_BYTES, MAX_COS_DIGEST_TOTAL_MEMORY_BYTES,
    ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent, ScopeStore, USER_AGENT_SCOPE_ID,
};
use epsilon_daemon::state::{CallerIdentity, error_codes};
use epsilon_daemon::{
    DRAIN_REVIVE_FILENAME, DaemonConfig, DaemonServer, DaemonState, DrainReviveEntry,
    DrainReviveManifest, DrainReviveWork, RpcCallerContext, RpcClient, RpcClientError,
    RunningDaemon, VerifiedMeshPeer,
};
use epsilon_proto::{
    AlertSeverity, ArtifactPublishSource, CardKind, CosBoundaryPolicy, CosDigestSnapshot,
    CosRecord, CosSummary, FilePresentationRef, FileRef, FileRootRef, GatewayNodeSnapshot,
    NodeTrustTier, PeerId, PresentationDisposition, PresentedFile, ProjectKind, ProjectRecord,
    ProjectSlug, PromptMode, ScopeId, SessionId, TokenBudget, TokenUsage,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;

struct RecordingModel {
    reply: String,
    usage: TokenUsage,
    recorded_system_prompts: Arc<Mutex<Vec<String>>>,
    gate: Option<Arc<Notify>>,
    entered: Option<Arc<Notify>>,
}

impl RecordingModel {
    fn new(reply: &str, usage: TokenUsage) -> (Self, Arc<Mutex<Vec<String>>>) {
        let prompts = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                reply: reply.to_owned(),
                usage,
                recorded_system_prompts: Arc::clone(&prompts),
                gate: None,
                entered: None,
            },
            prompts,
        )
    }

    fn gated(reply: &str, usage: TokenUsage) -> (Self, Arc<Notify>, Arc<Notify>) {
        let gate = Arc::new(Notify::new());
        let entered = Arc::new(Notify::new());
        (
            Self {
                reply: reply.to_owned(),
                usage,
                recorded_system_prompts: Arc::new(Mutex::new(Vec::new())),
                gate: Some(Arc::clone(&gate)),
                entered: Some(Arc::clone(&entered)),
            },
            entered,
            gate,
        )
    }
}

#[async_trait]
impl ModelClient for RecordingModel {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        if let Some(sys) = req.system_instruction.clone() {
            self.recorded_system_prompts.lock().unwrap().push(sys);
        }
        if let Some(ref entered) = self.entered {
            entered.notify_waiters();
        }
        if let Some(ref gate) = self.gate {
            gate.notified().await;
        }
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(self.usage),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

async fn start_daemon(
    home: &Path,
    model: Arc<dyn ModelClient>,
) -> (RunningDaemon, RpcClient, Arc<DaemonState>) {
    let cfg = DaemonConfig::for_home_dir(home).with_model(model);
    let handle = DaemonServer::bind(cfg)
        .await
        .expect("bind test daemon")
        .spawn();
    let state = handle.state();
    let client = RpcClient::connect_unix(handle.socket_path())
        .await
        .expect("connect unix rpc client");
    (handle, client, state)
}

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).expect("mkdir repo");
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@epsilon.local"],
        vec!["config", "user.name", "Epsilon Test"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .status()
            .expect("git init/config");
        assert!(status.success(), "git {args:?} failed");
    }
    std::fs::write(dir.join("README.md"), "# test repo\n").expect("write readme");
    for args in [
        vec!["add", "README.md"],
        vec!["commit", "-q", "-m", "initial"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .status()
            .expect("git add/commit");
        assert!(status.success(), "git {args:?} failed");
    }
}

fn assert_rpc_code(res: Result<Value, RpcClientError>, expected_code: i32, ctx: &str) {
    match res {
        Err(RpcClientError::Rpc { code, message, .. }) => {
            assert_eq!(
                code, expected_code,
                "{ctx}: expected RPC code {expected_code}, got {code} ({message})"
            );
        }
        other => panic!("{ctx}: expected RPC error {expected_code}, got {other:?}"),
    }
}

fn make_verified_peer(
    peer_id: &str,
    trust_tier: NodeTrustTier,
    allowed: Vec<ProjectSlug>,
) -> RpcCallerContext {
    RpcCallerContext::MeshPeer(VerifiedMeshPeer {
        auth_node: AuthorizedNode {
            cert_id: format!("cert-{peer_id}"),
            peer_id: PeerId::from(peer_id),
            label: format!("peer-{trust_tier}"),
            trust_tier,
            can_enroll_ephemeral: false,
            allowed_projects: allowed,
            issued_at_ms: 1,
            expires_at_ms: u64::MAX,
            delegation_depth: 0,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
        },
        hop_count: 0,
        negotiated_protocol: 1,
        remote_daemon_version: Some("0.1.0-test".to_owned()),
    })
}

#[tokio::test]
async fn cos_lifecycle_enable_disable_reenable_idempotency_concurrency_and_user_agent_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    std::fs::create_dir_all(&repo_alpha).unwrap();

    let (model, _) = RecordingModel::new("ok", TokenUsage::default());
    let (daemon, client, _state) = start_daemon(&home, Arc::new(model)).await;

    // 1. Legacy user_agent.* backward compat + cos.status / cos.prompt default delegation.
    let ua_init = client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .expect("user_agent.init");
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();

    let cos_status_default = client
        .call("cos.status", json!({}))
        .await
        .expect("cos.status default");
    assert_eq!(cos_status_default["cos_id"], json!(USER_AGENT_SCOPE_ID));
    assert_eq!(cos_status_default["initialized"], json!(true));
    assert_eq!(cos_status_default["cos"]["session_id"], json!(ua_sid));

    let cos_prompt_mesh = client
        .call(
            "cos.prompt",
            json!({ "prompt": "hello global cos", "wait": true }),
        )
        .await
        .expect("cos.prompt delegates user-agent");
    assert_eq!(cos_prompt_mesh["reply"], json!("ok"));

    // 2. Project creation exposes kind, area_uuid, inherit_global_mcp, cos + enforces Sealed invariants.
    assert_rpc_code(
        client
            .call(
                "project.create",
                json!({
                    "slug": "bad-sealed-repl",
                    "title": "Bad Sealed",
                    "kind": "area",
                    "cos": {
                        "enabled": false,
                        "boundary": "sealed",
                        "replication_scope": "mesh_wide"
                    }
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "Sealed + MeshWide must fail closed",
    );

    assert_rpc_code(
        client
            .call(
                "project.create",
                json!({
                    "slug": "bad-sealed-mcp",
                    "title": "Bad Sealed MCP",
                    "kind": "area",
                    "inherit_global_mcp": true,
                    "cos": {
                        "enabled": false,
                        "boundary": "sealed",
                        "replication_scope": "owner_devices_only"
                    }
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "Sealed + inherit_global_mcp=true must fail closed",
    );

    // Valid standard repo project + valid sealed area project.
    let alpha_created = client
        .call(
            "project.create",
            json!({
                "slug": "alpha",
                "title": "Alpha Repo",
                "repo_path": repo_alpha.to_string_lossy(),
            }),
        )
        .await
        .expect("create alpha");
    assert_eq!(alpha_created["project"]["kind"], json!("repo"));

    let finances_created = client
        .call(
            "project.create",
            json!({
                "slug": "finances",
                "title": "Finances Area",
                "kind": "area",
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                }
            }),
        )
        .await
        .expect("create sealed area finances");
    let fin_rec: ProjectRecord =
        serde_json::from_value(finances_created["project"].clone()).unwrap();
    assert_eq!(fin_rec.kind, ProjectKind::Area);
    assert!(fin_rec.area_uuid.is_some());
    assert!(fin_rec.is_sealed());
    assert_eq!(fin_rec.inherit_global_mcp, Some(false));

    // 3. Concurrent cos.enable race test (8 concurrent calls on same slug -> identical session_id, epoch 1).
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let sock = daemon.socket_path().to_path_buf();
        join_set.spawn(async move {
            let c = RpcClient::connect_unix(&sock).await.expect("connect");
            c.call(
                "cos.enable",
                json!({
                    "project": "alpha",
                    "server": "local",
                    "model": "gpt-6.3-astra"
                }),
            )
            .await
            .expect("concurrent cos.enable must succeed idempotently")
        });
    }
    let mut seen_sids = std::collections::BTreeSet::new();
    while let Some(res) = join_set.join_next().await {
        let val = res.expect("join");
        let cos: CosRecord = serde_json::from_value(val["cos"].clone()).unwrap();
        assert_eq!(cos.cos_id.as_str(), "cos.alpha");
        assert_eq!(cos.epoch, 1);
        assert!(cos.enabled);
        seen_sids.insert(cos.session_id);
    }
    assert_eq!(
        seen_sids.len(),
        1,
        "per-slug init mutex must prevent duplicate cos-sess-* sessions"
    );
    let alpha_cos_sid = seen_sids.into_iter().next().unwrap();

    // Verify ScopeStore hierarchy: Mesh -> Project(alpha) -> cos.alpha.
    let scope_store_path = ScopeStore::store_path(&home.to_string_lossy());
    let scopes: ScopeStore =
        serde_json::from_str(&tokio::fs::read_to_string(&scope_store_path).await.unwrap()).unwrap();
    let cos_scope_node = scopes
        .get_scope(&ScopeId::from("cos.alpha"))
        .expect("cos.alpha in ScopeStore");
    assert_eq!(
        cos_scope_node.parent_id,
        Some(ScopeId::from("alpha")),
        "cos.alpha parent must be project scope alpha"
    );

    // 4. Fail closed when re-enabling on a DIFFERENT pinned_node.
    assert_rpc_code(
        client
            .call(
                "cos.enable",
                json!({ "project": "alpha", "pinned_node": "other-server" }),
            )
            .await,
        error_codes::INVALID_STATE,
        "re-enabling cos.alpha on different pinned_node must fail closed",
    );

    // 5. Write durable MEMORY.md, disable cos.alpha, verify lossless preservation, list filtering, and prompt rejection.
    let alpha_mem_path = home.join("projects/alpha/cos/memory/MEMORY.md");
    std::fs::create_dir_all(alpha_mem_path.parent().unwrap()).unwrap();
    std::fs::write(
        &alpha_mem_path,
        "# Alpha\n## Status\nPreserved across disable\n",
    )
    .unwrap();

    let disabled = client
        .call("cos.disable", json!({ "project": "alpha" }))
        .await
        .expect("cos.disable");
    assert_eq!(disabled["cos"]["enabled"], json!(false));
    assert_eq!(disabled["cos"]["epoch"], json!(1));
    assert_eq!(disabled["project"]["cos"]["enabled"], json!(false));

    // Disabled cos.alpha is hidden from default cos.list, shown with include_disabled: true.
    let list_default: Vec<CosSummary> = serde_json::from_value(
        client.call("cos.list", json!({})).await.expect("cos.list")["cos_agents"].clone(),
    )
    .unwrap();
    assert_eq!(list_default.len(), 1);
    assert_eq!(list_default[0].cos_id.as_str(), "user-agent");

    let list_all: Vec<CosSummary> = serde_json::from_value(
        client
            .call("cos.list", json!({ "include_disabled": true }))
            .await
            .expect("cos.list include_disabled")["cos_agents"]
            .clone(),
    )
    .unwrap();
    assert_eq!(list_all.len(), 2);
    assert_eq!(list_all[1].cos_id.as_str(), "cos.alpha");
    assert!(!list_all[1].enabled);

    // Prompting a disabled CoS fails closed.
    assert_rpc_code(
        client
            .call(
                "session.prompt",
                json!({ "session_id": alpha_cos_sid, "text": "ping", "wait": true }),
            )
            .await,
        error_codes::INVALID_STATE,
        "prompting disabled cos.alpha must fail closed",
    );

    // Re-enabling preserves exact session_id, epoch, and MEMORY.md!
    let reenabled = client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local" }),
        )
        .await
        .expect("re-enable cos.alpha");
    assert_eq!(reenabled["cos"]["session_id"], json!(alpha_cos_sid));
    assert_eq!(reenabled["cos"]["epoch"], json!(1));
    assert_eq!(reenabled["cos"]["enabled"], json!(true));
    assert_eq!(
        std::fs::read_to_string(&alpha_mem_path).unwrap(),
        "# Alpha\n## Status\nPreserved across disable\n"
    );

    // 6. project.update syncs boundary/replication_scope/model to cos/meta.json & rejects invalid transitions.
    assert_rpc_code(
        client
            .call(
                "project.update",
                json!({
                    "slug": "alpha",
                    "cos": {
                        "enabled": true,
                        "boundary": "standard",
                        "replication_scope": "mesh_wide",
                        "pinned_node": "other-node"
                    }
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "project.update changing pinned_node on initialized CoS must fail closed",
    );
    assert_rpc_code(
        client
            .call("project.update", json!({ "slug": "alpha", "cos": null }))
            .await,
        error_codes::INVALID_STATE,
        "project.update clearing enabled cos must fail closed",
    );
    client
        .call(
            "project.update",
            json!({
                "slug": "alpha",
                "cos": {
                    "enabled": true,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only",
                    "model": { "model": "gemini-4-neon" }
                }
            }),
        )
        .await
        .expect("project.update valid boundary/model sync");
    let alpha_status = client
        .call("cos.status", json!({ "project": "alpha" }))
        .await
        .expect("cos.status alpha");
    assert_eq!(alpha_status["cos"]["boundary"], json!("sealed"));
    assert_eq!(
        alpha_status["cos"]["replication_scope"],
        json!("owner_devices_only")
    );
    assert_eq!(
        alpha_status["cos"]["model"]["model"],
        json!("gemini-4-neon")
    );

    // 7. Mismatched-epoch project CoS migration and non-home backup export fail closed with INVALID_STATE.
    for (method, params) in [
        (
            "cos.migrate",
            json!({ "project": "alpha", "expected_epoch": 99, "server_id": "srv-2" }),
        ),
        ("cos.backup.export", json!({ "project": "alpha" })),
    ] {
        assert_rpc_code(
            client.call(method, params).await,
            error_codes::INVALID_STATE,
            &format!(
                "{method} on project CoS must fail closed with INVALID_STATE for mismatched-epoch migration or non-home backup export"
            ),
        );
    }

    // Conflicting cos_id & project fails closed with INVALID_PARAMS.
    assert_rpc_code(
        client
            .call(
                "cos.status",
                json!({ "cos_id": "cos.finances", "project": "alpha" }),
            )
            .await,
        epsilon_proto::RpcError::INVALID_PARAMS,
        "conflicting cos_id and project must fail closed",
    );

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cos_digest_sorting_counts_memory_bounds_and_sealed_anti_oracle() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_zeta = tmp.path().join("repo-zeta");
    init_git_repo(&repo_alpha);
    init_git_repo(&repo_zeta);

    let (model, _) = RecordingModel::new("done", TokenUsage::default());
    let (daemon, client, state) = start_daemon(&home, Arc::new(model)).await;

    // Create projects out of alphabetical order to verify deterministic slug ASC sorting.
    client
        .call(
            "project.create",
            json!({ "slug": "zeta", "title": "Zeta", "repo_path": repo_zeta.to_string_lossy() }),
        )
        .await
        .unwrap();
    client
        .call(
            "project.create",
            json!({
                "slug": "finances",
                "title": "Finances",
                "kind": "area",
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                }
            }),
        )
        .await
        .unwrap();
    client
        .call(
            "project.create",
            json!({ "slug": "alpha", "title": "Alpha", "repo_path": repo_alpha.to_string_lossy() }),
        )
        .await
        .unwrap();

    client
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local" }),
        )
        .await
        .unwrap();
    client
        .call(
            "cos.enable",
            json!({ "project": "finances", "server": "local" }),
        )
        .await
        .unwrap();
    // Pin zeta to a remote offline 64-hex peer with backup-memory.md to test memory_stale: true.
    let offline_peer = "ee".repeat(32);
    client
        .call(
            "cos.enable",
            json!({ "project": "zeta", "pinned_node": offline_peer }),
        )
        .await
        .unwrap();

    // Write MEMORY.md for alpha (with ## Status), backup-memory.md for zeta (offline -> stale).
    let alpha_mem = home.join("projects/alpha/cos/memory/MEMORY.md");
    std::fs::create_dir_all(alpha_mem.parent().unwrap()).unwrap();
    std::fs::write(
        &alpha_mem,
        "# Alpha\n## Summary\nOld summary\n## Status\nShipping Slice A1!\n## Notes\nExtra\n",
    )
    .unwrap();
    let zeta_backup = home.join("projects/zeta/cos/backup-memory.md");
    std::fs::write(&zeta_backup, "# Zeta\nBackup fallback body line.\n").unwrap();

    // Create a swarm under alpha and post an open Question card + an open Alert card.
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-alpha",
                "title": "Alpha Swarm",
                "project": "alpha",
                "base_repo_path": repo_alpha.to_string_lossy()
            }),
        )
        .await
        .unwrap();
    client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Need decision",
                "prompt": "Ship now?",
                "choices": [{ "id": "yes", "label": "Yes" }]
            }),
        )
        .await
        .unwrap();
    client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Build alert",
                "body": "CI warning",
                "kind": CardKind::Alert {
                    severity: AlertSeverity::Warning,
                    code: "ci_warn".to_owned(),
                    summary: "CI warning".to_owned(),
                    details: std::collections::BTreeMap::new(),
                }
            }),
        )
        .await
        .unwrap();

    // HumanOperator sees ALL 3 projects sorted ASC: alpha, finances (Sealed), zeta.
    let human_digest: CosDigestSnapshot = serde_json::from_value(
        client
            .call("cos.digest", json!({}))
            .await
            .expect("human cos.digest"),
    )
    .unwrap();
    let human_slugs: Vec<&str> = human_digest
        .projects
        .iter()
        .map(|p| p.slug.as_str())
        .collect();
    assert_eq!(human_slugs, vec!["alpha", "finances", "zeta"]);

    let alpha_d = &human_digest.projects[0];
    assert!(alpha_d.cos_enabled);
    assert!(alpha_d.pinned_node_online);
    assert_eq!(alpha_d.active_swarms, 1);
    assert_eq!(alpha_d.open_questions, 1);
    assert_eq!(alpha_d.open_alerts, 1);
    assert_eq!(
        alpha_d.memory_summary.as_deref(),
        Some("Shipping Slice A1!")
    );
    assert!(!alpha_d.memory_stale);
    assert!(alpha_d.latest_activity_ms.is_some());

    let fin_d = &human_digest.projects[1];
    assert_eq!(fin_d.boundary, CosBoundaryPolicy::Sealed);
    assert!(fin_d.cos_enabled);

    let zeta_d = &human_digest.projects[2];
    assert!(!zeta_d.pinned_node_online);
    assert!(zeta_d.memory_stale);
    assert_eq!(
        zeta_d.memory_summary.as_deref(),
        Some("Backup fallback body line.")
    );

    // Global CoS caller_token omits Sealed finances & gets uniform NOT_FOUND on explicit query.
    let global_cos_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from("ua-sess-test"),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: None,
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let cos_digest: CosDigestSnapshot = serde_json::from_value(
        client
            .call("cos.digest", json!({ "caller_token": global_cos_token }))
            .await
            .expect("global cos digest"),
    )
    .unwrap();
    let cos_slugs: Vec<&str> = cos_digest
        .projects
        .iter()
        .map(|p| p.slug.as_str())
        .collect();
    assert_eq!(
        cos_slugs,
        vec!["alpha", "zeta"],
        "Global CoS digest must exclude Sealed projects"
    );

    let err_sealed = client
        .call(
            "cos.digest",
            json!({ "project": "finances", "caller_token": global_cos_token }),
        )
        .await
        .expect_err("sealed project digest must fail closed");
    let err_missing = client
        .call(
            "cos.digest",
            json!({ "project": "does-not-exist", "caller_token": global_cos_token }),
        )
        .await
        .expect_err("missing project digest must fail closed");
    match (err_sealed, err_missing) {
        (
            RpcClientError::Rpc {
                code: code_a,
                message: msg_a,
                ..
            },
            RpcClientError::Rpc {
                code: code_b,
                message: msg_b,
                ..
            },
        ) => {
            assert_eq!(code_a, error_codes::NOT_FOUND);
            assert_eq!(code_b, error_codes::NOT_FOUND);
            assert_eq!(msg_a, "project 'finances' not found");
            assert_eq!(msg_b, "project 'does-not-exist' not found");
        }
        other => panic!("expected uniform NOT_FOUND errors, got {other:?}"),
    }

    // 512 B per-project cap & 8 KiB total cap across 20 projects with huge MEMORY.md files.
    for i in 0..20 {
        let slug = format!("cap-{i:02}");
        client
            .call(
                "project.create",
                json!({ "slug": slug, "title": format!("Cap {i}"), "kind": "area" }),
            )
            .await
            .unwrap();
        client
            .call("cos.enable", json!({ "project": slug, "server": "local" }))
            .await
            .unwrap();
        let mpath = home.join(format!("projects/{slug}/cos/memory/MEMORY.md"));
        std::fs::create_dir_all(mpath.parent().unwrap()).unwrap();
        std::fs::write(&mpath, format!("## Status\n{}", "x".repeat(2048))).unwrap();
    }
    let big_digest: CosDigestSnapshot =
        serde_json::from_value(client.call("cos.digest", json!({})).await.unwrap()).unwrap();
    let mut total_mem_bytes = 0usize;
    for p in &big_digest.projects {
        if let Some(ref s) = p.memory_summary {
            assert!(
                s.len() <= MAX_COS_DIGEST_SUMMARY_BYTES,
                "project {} exceeded 512 B memory cap: {}",
                p.slug,
                s.len()
            );
            total_mem_bytes += s.len();
        }
    }
    assert!(
        total_mem_bytes <= MAX_COS_DIGEST_TOTAL_MEMORY_BYTES,
        "total digest memory ({total_mem_bytes} B) exceeded 8 KiB cap"
    );
    assert!(total_mem_bytes >= 8000, "expected budget to be exercised");

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cos_cold_open_model_sync_live_system_prompt_epoch_fence_and_drain_revive() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo_alpha = tmp.path().join("repo-alpha");
    std::fs::create_dir_all(&repo_alpha).unwrap();
    std::fs::create_dir_all(&home).unwrap();

    // Shared owner-context.md
    std::fs::write(
        home.join("owner-context.md"),
        "Owner prefers concise Rust diffs and zero flaky sleeps.\n",
    )
    .unwrap();

    let (model1, prompts1) = RecordingModel::new("turn-1-ok", TokenUsage::default());
    let (daemon1, client1, _state1) = start_daemon(&home, Arc::new(model1)).await;

    client1
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .unwrap();
    client1
        .call(
            "project.create",
            json!({ "slug": "alpha", "title": "Alpha", "repo_path": repo_alpha.to_string_lossy() }),
        )
        .await
        .unwrap();
    client1
        .call(
            "project.create",
            json!({
                "slug": "secret-finances",
                "title": "Secret Finances",
                "kind": "area",
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                }
            }),
        )
        .await
        .unwrap();

    let alpha_cos = client1
        .call(
            "cos.enable",
            json!({ "project": "alpha", "server": "local", "model": "gemini-4-neon" }),
        )
        .await
        .unwrap();
    let alpha_sid = alpha_cos["cos"]["session_id"].as_str().unwrap().to_owned();

    // Isolated MEMORY.md for user-agent and cos.alpha
    std::fs::create_dir_all(home.join("user-agent/memory")).unwrap();
    std::fs::write(
        home.join("user-agent/memory/MEMORY.md"),
        "GLOBAL_COS_UNIQUE_MEMORY_TOKEN\n",
    )
    .unwrap();
    std::fs::create_dir_all(home.join("projects/alpha/cos/memory")).unwrap();
    std::fs::write(
        home.join("projects/alpha/cos/memory/MEMORY.md"),
        "ALPHA_COS_UNIQUE_MEMORY_TOKEN\n",
    )
    .unwrap();

    // Run live turns on both user-agent and cos.alpha.
    client1
        .call(
            "user_agent.prompt",
            json!({ "prompt": "check global", "wait": true }),
        )
        .await
        .expect("ua prompt");
    client1
        .call(
            "session.prompt",
            json!({ "session_id": alpha_sid, "text": "check alpha", "wait": true }),
        )
        .await
        .expect("cos.alpha prompt");

    {
        let recorded = prompts1.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let ua_sys = &recorded[0];
        let alpha_sys = &recorded[1];

        assert!(ua_sys.contains("Owner prefers concise Rust diffs"));
        assert!(ua_sys.contains("GLOBAL_COS_UNIQUE_MEMORY_TOKEN"));
        assert!(ua_sys.contains("alpha"));
        assert!(
            !ua_sys.contains("secret-finances"),
            "Global CoS live system prompt MUST exclude Sealed projects"
        );
        assert!(!ua_sys.contains("ALPHA_COS_UNIQUE_MEMORY_TOKEN"));

        assert!(alpha_sys.contains("Owner prefers concise Rust diffs"));
        assert!(alpha_sys.contains("ALPHA_COS_UNIQUE_MEMORY_TOKEN"));
        assert!(alpha_sys.contains("alpha"));
        assert!(!alpha_sys.contains("GLOBAL_COS_UNIQUE_MEMORY_TOKEN"));
        assert!(!alpha_sys.contains("secret-finances"));
    }

    // Switch model on cos.alpha via session.set_model -> persists to cos/meta.json & ScopeStore.
    client1
        .call(
            "session.set_model",
            json!({ "session_id": alpha_sid, "model": "gpt-6.3-astra" }),
        )
        .await
        .expect("session.set_model on cos.alpha");
    let st_before = client1
        .call("cos.status", json!({ "project": "alpha" }))
        .await
        .unwrap();
    assert_eq!(st_before["cos"]["model"]["model"], json!("gpt-6.3-astra"));

    // session.promote must reject cos.alpha session!
    assert_rpc_code(
        client1
            .call(
                "session.promote",
                json!({ "session_id": alpha_sid, "swarm_id": "sw-illegal" }),
            )
            .await,
        error_codes::INVALID_STATE,
        "session.promote must reject cos.<slug> session",
    );

    daemon1.shutdown().await.expect("shutdown daemon1");

    // Restart daemon (cold boot): verify session.list & agent.list include cos.alpha BEFORE open,
    // cold session.open works with persisted model, and drain_revive.json epoch fencing works!
    let revive_manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 1000,
        entries: vec![DrainReviveEntry {
            session_id: SessionId::from(alpha_sid.clone()),
            swarm_id: None,
            member: None,
            member_state: None,
            scope_id: None,
            mesh_replicated: false,
            queued_prompts: Vec::new(),
            pending_work: vec![DrainReviveWork::Prompt {
                revive_op_id: "op-cos-alpha-1".to_owned(),
                text: "revived-cos-alpha-prompt".to_owned(),
                mode: PromptMode::Normal,
                expected_epoch: Some(1),
            }],
        }],
    };
    std::fs::write(
        home.join(DRAIN_REVIVE_FILENAME),
        serde_json::to_string_pretty(&revive_manifest).unwrap(),
    )
    .unwrap();

    let (model2, prompts2) = RecordingModel::new("revived-ok", TokenUsage::default());
    let (daemon2, client2, state2) = start_daemon(&home, Arc::new(model2)).await;

    // DaemonServer::bind() automatically runs `resume_from_drain_revive_manifest()` on startup!
    // Wait for revived turn to commit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !prompts2.lock().unwrap().is_empty() {
            let opened = client2
                .call("session.open", json!({ "session_id": alpha_sid }))
                .await
                .unwrap();
            let raw = serde_json::to_string(&opened).unwrap();
            if raw.contains("revived-ok") {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for cos.alpha drain revive turn"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify cold session.open model, session.list, and agent.list all reflect cos.alpha!
    let opened = client2
        .call("session.open", json!({ "session_id": alpha_sid }))
        .await
        .expect("cold session.open on cos.alpha");
    assert_eq!(opened["session"]["model"]["model"], json!("gpt-6.3-astra"));

    let sess_list = client2.call("session.list", json!({})).await.unwrap();
    assert!(
        sess_list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["session_id"] == json!(alpha_sid)),
        "session.list must include cos.alpha"
    );
    let agent_list = client2.call("agent.list", json!({})).await.unwrap();
    assert!(
        agent_list["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["agent_id"] == json!("cos/alpha")),
        "agent.list must include cos/alpha"
    );

    let entries_before = opened["session"]["entries_count"].as_u64().unwrap();
    let _ = state2;
    daemon2.shutdown().await.expect("shutdown daemon2");

    // Stale expected_epoch (99 != 1) in drain_revive.json MUST fail closed on daemon3 boot
    // without running a turn or mutating cos.alpha's session.jsonl!
    let stale_manifest = DrainReviveManifest {
        version: 2,
        created_at_ms: 2000,
        entries: vec![DrainReviveEntry {
            session_id: SessionId::from(alpha_sid.clone()),
            swarm_id: None,
            member: None,
            member_state: None,
            scope_id: None,
            mesh_replicated: false,
            queued_prompts: Vec::new(),
            pending_work: vec![DrainReviveWork::Prompt {
                revive_op_id: "op-cos-alpha-stale".to_owned(),
                text: "stale-epoch-must-not-run".to_owned(),
                mode: PromptMode::Normal,
                expected_epoch: Some(99),
            }],
        }],
    };
    std::fs::write(
        home.join(DRAIN_REVIVE_FILENAME),
        serde_json::to_string_pretty(&stale_manifest).unwrap(),
    )
    .unwrap();
    let (model3, prompts3) = RecordingModel::new("should-never-run", TokenUsage::default());
    let (daemon3, client3, _state3) = start_daemon(&home, Arc::new(model3)).await;
    let opened_after = client3
        .call("session.open", json!({ "session_id": alpha_sid }))
        .await
        .unwrap();
    assert_eq!(
        opened_after["session"]["entries_count"].as_u64().unwrap(),
        entries_before,
        "stale expected_epoch on cos.alpha must fail closed without mutating session.jsonl"
    );
    assert!(
        prompts3.lock().unwrap().is_empty(),
        "stale expected_epoch must never invoke ModelClient"
    );

    daemon3.shutdown().await.expect("shutdown daemon3");
}

#[tokio::test]
async fn cos_token_budget_enforced_and_project_delete_guards_active_turn_and_orphans() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    // 1. TokenBudgetHook enforcement on cos.<slug> (swarm_id == None).
    let (budget_model, _) = RecordingModel::new(
        "budget-reply",
        TokenUsage {
            prompt_tokens: 60,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 40,
            total_tokens: 100,
        },
    );
    let (daemon, client, _state) = start_daemon(&home, Arc::new(budget_model)).await;

    client
        .call(
            "project.create",
            json!({
                "slug": "budgeted",
                "title": "Budgeted Area",
                "kind": "area",
                "token_budget": TokenBudget {
                    max_total_tokens: Some(100),
                    ..TokenBudget::default()
                }
            }),
        )
        .await
        .unwrap();
    let cos_rec = client
        .call(
            "cos.enable",
            json!({ "project": "budgeted", "server": "local" }),
        )
        .await
        .unwrap();
    let budgeted_sid = cos_rec["cos"]["session_id"].as_str().unwrap().to_owned();

    // First turn uses 100/100 tokens -> succeeds.
    client
        .call(
            "session.prompt",
            json!({ "session_id": budgeted_sid, "text": "turn 1", "wait": true }),
        )
        .await
        .expect("first turn within budget succeeds");

    let proj_after = client
        .call("project.get", json!({ "slug": "budgeted" }))
        .await
        .unwrap();
    assert_eq!(
        proj_after["project"]["token_budget"]["spent_total_tokens"],
        json!(100),
        "cos.<slug> turn usage MUST be recorded in project token_budget"
    );

    // Second turn must fail closed due to exhausted TokenBudget!
    assert_rpc_code(
        client
            .call(
                "session.prompt",
                json!({ "session_id": budgeted_sid, "text": "turn 2", "wait": true }),
            )
            .await,
        error_codes::INVALID_STATE,
        "second turn on cos.budgeted after cap must fail closed",
    );
    daemon.shutdown().await.expect("shutdown budget daemon");

    // 2. project.delete refuses active cos.<slug> turn & cleans up ScopeStore + cos/meta.json after completion.
    let home2 = tmp.path().join("home2");
    let (gated_model, entered, gate) = RecordingModel::gated("slow-done", TokenUsage::default());
    let (daemon2, client2, _state2) = start_daemon(&home2, Arc::new(gated_model)).await;

    client2
        .call(
            "project.create",
            json!({ "slug": "busy", "title": "Busy Area", "kind": "area" }),
        )
        .await
        .unwrap();
    let busy_cos = client2
        .call(
            "cos.enable",
            json!({ "project": "busy", "server": "local" }),
        )
        .await
        .unwrap();
    let busy_sid = busy_cos["cos"]["session_id"].as_str().unwrap().to_owned();

    let sock2 = daemon2.socket_path().to_path_buf();
    let busy_sid_clone = busy_sid.clone();
    let prompt_task = tokio::spawn(async move {
        let c = RpcClient::connect_unix(&sock2).await.unwrap();
        c.call(
            "session.prompt",
            json!({ "session_id": busy_sid_clone, "text": "hold turn", "wait": true }),
        )
        .await
    });

    // Wait until model stream_turn is actively executing.
    entered.notified().await;

    // project.delete MUST fail closed while cos.busy has an active turn!
    assert_rpc_code(
        client2
            .call("project.delete", json!({ "slug": "busy" }))
            .await,
        error_codes::INVALID_STATE,
        "project.delete must refuse deletion while cos.<slug> has an active turn",
    );

    // Release the turn and await completion.
    gate.notify_waiters();
    prompt_task.await.unwrap().expect("slow turn completes");

    // Now project.delete succeeds and removes cos/meta.json + ScopeStore entry (no zombie CoS).
    client2
        .call("project.delete", json!({ "slug": "busy" }))
        .await
        .expect("project.delete after turn idle");
    assert!(
        !home2.join("projects/busy/cos/meta.json").exists(),
        "cos/meta.json must be cleaned up on project.delete"
    );

    let list_after = client2
        .call("cos.list", json!({ "include_disabled": true }))
        .await
        .unwrap();
    assert!(
        list_after["cos_agents"].as_array().unwrap().is_empty(),
        "deleted project CoS must NEVER resurrect in cos.list"
    );
    assert_rpc_code(
        client2
            .call("cos.status", json!({ "project": "busy" }))
            .await,
        error_codes::NOT_FOUND,
        "cos.status on deleted project must return NOT_FOUND",
    );
    let agents_after = client2.call("agent.list", json!({})).await.unwrap();
    assert!(
        !agents_after["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["agent_id"] == json!("cos/busy")),
        "deleted project CoS must be removed from agent.list / ScopeStore"
    );

    daemon2.shutdown().await.expect("shutdown daemon2");
}

#[tokio::test]
async fn sealed_and_sec11_all_eight_containment_fixes() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let global_cfg_dir = home.join("config");
    let repo_std = tmp.path().join("repo-std");
    let repo_sealed = tmp.path().join("repo-sealed");
    init_git_repo(&repo_std);
    init_git_repo(&repo_sealed);
    std::fs::create_dir_all(&global_cfg_dir).unwrap();

    // Hole #6 fixture: Global ~/.epsilon/mcp.json + project-local .epsilon/mcp.json.
    std::fs::write(
        global_cfg_dir.join("mcp.json"),
        json!({
            "mcpServers": {
                "global-secret-mcp": {
                    "command": "/bin/true",
                    "args": []
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::create_dir_all(repo_sealed.join(".epsilon")).unwrap();
    std::fs::write(
        repo_sealed.join(".epsilon/mcp.json"),
        json!({
            "mcpServers": {
                "sealed-local-mcp": {
                    "command": "/bin/true",
                    "args": []
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let (model, _) = RecordingModel::new("ok", TokenUsage::default());
    let (daemon, client, state) = start_daemon(&home, Arc::new(model)).await;

    // Initialize Global CoS + Standard repo project + Sealed repo project + both Project CoS.
    let ua_init = client
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .unwrap();
    let ua_sid = ua_init["user_agent"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    client
        .call(
            "project.create",
            json!({
                "slug": "stdproj",
                "title": "Standard Project",
                "repo_path": repo_std.to_string_lossy()
            }),
        )
        .await
        .unwrap();
    client
        .call(
            "project.create",
            json!({
                "slug": "sealedproj",
                "title": "Sealed Project",
                "repo_path": repo_sealed.to_string_lossy(),
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only"
                }
            }),
        )
        .await
        .unwrap();
    let std_cos = client
        .call(
            "cos.enable",
            json!({ "project": "stdproj", "server": "local" }),
        )
        .await
        .unwrap();
    let std_cos_sid = std_cos["cos"]["session_id"].as_str().unwrap().to_owned();
    let sealed_cos = client
        .call(
            "cos.enable",
            json!({ "project": "sealedproj", "server": "local" }),
        )
        .await
        .unwrap();
    let sealed_cos_sid = sealed_cos["cos"]["session_id"].as_str().unwrap().to_owned();

    // Hole #6 verification: Standard project inherits global MCP; Sealed repo_path AND
    // <home>/projects/sealedproj/cos workspace NEVER inherit global ~/.epsilon/mcp.json!
    let std_mcp = client
        .call(
            "mcp.servers",
            json!({ "workspace_path": repo_std.to_string_lossy() }),
        )
        .await
        .expect("mcp.servers stdproj");
    assert!(
        std_mcp["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == json!("global-secret-mcp")),
        "Standard project must inherit global mcp.json"
    );

    let sealed_repo_mcp = client
        .call(
            "mcp.servers",
            json!({ "workspace_path": repo_sealed.to_string_lossy() }),
        )
        .await
        .expect("mcp.servers sealed repo");
    let sealed_repo_names: Vec<&str> = sealed_repo_mcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(
        !sealed_repo_names.contains(&"global-secret-mcp"),
        "Sealed project repo_path must NOT inherit global mcp.json: {sealed_repo_names:?}"
    );
    assert!(sealed_repo_names.contains(&"sealed-local-mcp"));

    let sealed_cos_ws = home.join("projects/sealedproj/cos");
    let sealed_cos_mcp = client
        .call(
            "mcp.servers",
            json!({ "workspace_path": sealed_cos_ws.to_string_lossy() }),
        )
        .await
        .expect("mcp.servers sealed cos workspace");
    let sealed_cos_names: Vec<&str> = sealed_cos_mcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(
        !sealed_cos_names.contains(&"global-secret-mcp"),
        "Sealed cos.<slug> workspace must NOT inherit global mcp.json: {sealed_cos_names:?}"
    );

    // Create swarms in Standard and Sealed projects (+ a second swarm inside Sealed project).
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-std",
                "title": "Std Swarm",
                "project": "stdproj",
                "base_repo_path": repo_std.to_string_lossy()
            }),
        )
        .await
        .unwrap();
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-sealed-1",
                "title": "Sealed Swarm 1",
                "project": "sealedproj",
                "base_repo_path": repo_sealed.to_string_lossy()
            }),
        )
        .await
        .unwrap();
    client
        .call(
            "swarm.create",
            json!({
                "swarm_id": "sw-sealed-2",
                "title": "Sealed Swarm 2",
                "project": "sealedproj",
                "base_repo_path": repo_sealed.to_string_lossy()
            }),
        )
        .await
        .unwrap();

    // Hole #4 verification: Cross-swarm board.post across Sealed boundary rejected; same Sealed project allowed.
    assert_rpc_code(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-std",
                    "from": "coordinator",
                    "from_swarm": "sw-sealed-1",
                    "body": "attempt leak out of sealed"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "cross-swarm board.post from Sealed to Standard must be rejected",
    );
    assert_rpc_code(
        client
            .call(
                "board.post",
                json!({
                    "swarm_id": "sw-sealed-1",
                    "from": "coordinator",
                    "from_swarm": "sw-std",
                    "body": "attempt post into sealed"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "cross-swarm board.post from Standard to Sealed must be rejected",
    );
    client
        .call(
            "board.post",
            json!({
                "swarm_id": "sw-sealed-2",
                "from": "coordinator",
                "from_swarm": "sw-sealed-1",
                "body": "internal sealed coordination"
            }),
        )
        .await
        .expect("cross-swarm board.post within SAME Sealed project must be allowed");

    // Hole #5 verification: card.promote out of Sealed into user-agent or Standard rejected BEFORE CAS snapshot!
    std::fs::write(repo_sealed.join("tax.txt"), "top secret tax return\n").unwrap();
    let sealed_art_card = client
        .call(
            "card.post",
            json!({
                "swarm_id": "sw-sealed-1",
                "from": "coordinator",
                "to": ["user"],
                "title": "Tax File",
                "body": "Confidential",
                "kind": CardKind::Artifact {
                    title: "Tax File".to_owned(),
                    path: Some("tax.txt".to_owned()),
                    media_type: "text/plain".to_owned(),
                    source_session_id: None,
                    source_entry_id: None,
                    preview: None,
                    reference: Some(FilePresentationRef::Live(Box::new(FileRef {
                        origin_peer: None,
                        node_label: None,
                        root: FileRootRef::Project {
                            slug: ProjectSlug::from("sealedproj"),
                        },
                        rel_path: "tax.txt".to_owned(),
                        anchor: None,
                        snapshot_hint: None,
                    }))),
                    files: vec![PresentedFile {
                        title: "tax.txt".to_owned(),
                        description: None,
                        media_type: "text/plain".to_owned(),
                        disposition: PresentationDisposition::InlinePreview,
                        reference: FilePresentationRef::Live(Box::new(FileRef {
                            origin_peer: None,
                            node_label: None,
                            root: FileRootRef::Project {
                                slug: ProjectSlug::from("sealedproj"),
                            },
                            rel_path: "tax.txt".to_owned(),
                            anchor: None,
                            snapshot_hint: None,
                        })),
                    }],
                    pinned: false,
                }
            }),
        )
        .await
        .expect("post artifact card in sealed swarm");
    let sealed_card_id = sealed_art_card["card"]["card_id"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_rpc_code(
        client
            .call(
                "card.promote",
                json!({
                    "card_id": sealed_card_id,
                    "source_scope_id": "sw-sealed-1",
                    "target_scope_id": "user-agent",
                    "from": "coordinator"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "card.promote from Sealed to user-agent must be rejected",
    );
    assert_rpc_code(
        client
            .call(
                "card.promote",
                json!({
                    "card_id": sealed_card_id,
                    "source_scope_id": "sw-sealed-1",
                    "target_scope_id": "sw-std",
                    "from": "coordinator"
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "card.promote from Sealed to Standard swarm must be rejected",
    );
    // Verify zero blobs were snapshotted into L1 CAS during the rejected promotions!
    let cas_list = client.call("artifact.list", json!({})).await.unwrap();
    assert!(
        cas_list["items"].as_array().unwrap().is_empty(),
        "rejected card.promote out of Sealed must NOT snapshot live files into CAS"
    );

    // Also post a question card in stdproj and sealedproj for Hole #7 tests.
    let std_q = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-std",
                "from": "coordinator",
                "to": ["user"],
                "title": "Std Question",
                "prompt": "Public question"
            }),
        )
        .await
        .unwrap();
    let std_q_id = std_q["card"]["card_id"].as_str().unwrap().to_owned();
    let sealed_q = client
        .call(
            "card.ask",
            json!({
                "swarm_id": "sw-sealed-1",
                "from": "coordinator",
                "to": ["user"],
                "title": "Sealed Question",
                "prompt": "Private question"
            }),
        )
        .await
        .unwrap();
    let sealed_q_id = sealed_q["card"]["card_id"].as_str().unwrap().to_owned();

    // Hole #2 verification: ProjectCatalogResponse (exercised via project.resolve_slug) excludes
    // Sealed projects so attempting to resolve slug "sealedproj" does NOT report a Collision!
    let resolve_sealed = client
        .call(
            "project.resolve_slug",
            json!({
                "proposed_slug": "sealedproj",
                "repo_path": "/tmp/unrelated"
            }),
        )
        .await
        .expect("project.resolve_slug");
    assert_eq!(
        resolve_sealed["resolution"]["kind"],
        json!("new"),
        "Sealed project must NOT be advertised in local_project_summaries / ProjectCatalogResponse"
    );
    let resolve_std = client
        .call(
            "project.resolve_slug",
            json!({
                "proposed_slug": "stdproj",
                "repo_path": "/tmp/unrelated"
            }),
        )
        .await
        .expect("project.resolve_slug std");
    assert_eq!(
        resolve_std["resolution"]["kind"],
        json!("collision"),
        "Standard project IS advertised in local_project_summaries"
    );

    // Spawn a worker member inside `sw-sealed-1` with an external worktree directory OUTSIDE
    // `repo_sealed` so we verify BOTH:
    // - Finding #1: `DevServer` `mesh.node.summary` & `session.list` redact `sw-sealed-1` + its
    //   worker session, `SessionWorkspace` & `artifact.publish` deny Sealed, `card.show` denies
    //   CoS & Sealed cards.
    // - Finding #3: `Sealed` project swarm worktrees outside `repo_path` NEVER inherit global
    //   `~/.epsilon/mcp.json`.
    let sealed_spawn = client
        .call(
            "swarm.spawn",
            json!({
                "swarm_id": "sw-sealed-1",
                "name": "worker-sealed",
                "workspace_mode": "worktree"
            }),
        )
        .await
        .expect("spawn sealed worker");
    let sealed_worker_sid = sealed_spawn["members"][0]["session_id"]
        .as_str()
        .expect("sealed worker session_id")
        .to_owned();
    let sealed_wt_path = sealed_spawn["members"][0]["workspace_path"]
        .as_str()
        .expect("sealed worker workspace_path")
        .to_owned();
    assert!(
        !Path::new(&sealed_wt_path).starts_with(&repo_sealed),
        "git worktree '{sealed_wt_path}' must live outside repo_sealed '{}'",
        repo_sealed.display()
    );
    std::fs::write(
        Path::new(&sealed_wt_path).join("secret_wt.txt"),
        "sealed worktree secret\n",
    )
    .unwrap();

    // Finding #3: Sealed swarm worktree (outside `repo_sealed`) must NOT inherit global mcp.json!
    let sealed_wt_mcp = client
        .call("mcp.servers", json!({ "workspace_path": sealed_wt_path }))
        .await
        .expect("mcp.servers sealed swarm worktree");
    let sealed_wt_names: Vec<&str> = sealed_wt_mcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(
        !sealed_wt_names.contains(&"global-secret-mcp"),
        "Sealed project swarm worktree outside repo_path must NOT inherit global mcp.json: {sealed_wt_names:?}"
    );

    // Contrast: Standard project swarm worktree DOES inherit global mcp.json!
    let std_spawn = client
        .call(
            "swarm.spawn",
            json!({
                "swarm_id": "sw-std",
                "name": "worker-std",
                "workspace_mode": "worktree"
            }),
        )
        .await
        .expect("spawn std worker");
    let std_wt_path = std_spawn["members"][0]["workspace_path"]
        .as_str()
        .expect("std worker workspace_path")
        .to_owned();
    let std_wt_mcp = client
        .call("mcp.servers", json!({ "workspace_path": std_wt_path }))
        .await
        .expect("mcp.servers std swarm worktree");
    let std_wt_names: Vec<&str> = std_wt_mcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(
        std_wt_names.contains(&"global-secret-mcp"),
        "Standard project swarm worktree should inherit global mcp.json: {std_wt_names:?}"
    );

    // Post a CoS-scoped card (in `cos.stdproj`) to verify `DevServer` `card.show` denies it both
    // by qualified `card_id` AND by unqualified bare `card_id`.
    let std_cos_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(std_cos_sid.as_str()),
        scope_id: ScopeId::from("cos.stdproj"),
        swarm_id: None,
        member_name: Some("cos/stdproj".to_owned()),
        role_or_skill: "project-cos".to_owned(),
    });
    let cos_card = client
        .call(
            "card.ask",
            json!({
                "scope_id": "cos.stdproj",
                "from": "cos/stdproj",
                "to": ["user"],
                "title": "CoS Private Card",
                "prompt": "Owner-only CoS question",
                "caller_token": std_cos_token,
            }),
        )
        .await
        .expect("post cos.stdproj card");
    let cos_card_id = cos_card["card"]["card_id"].as_str().unwrap().to_owned();

    // Hole #1 verification (SEC-11): DevServer peer is blocked/redacted from ALL CoS sessions,
    // scopes, artifacts, GatewayNodeSnapshot/MeshNodeSummary cos_agents, and Sealed projects!
    let cos_art = client
        .call(
            "artifact.publish",
            json!({
                "source": ArtifactPublishSource::InlineBase64 {
                    data_b64: "Y29zIHByaXZhdGUgbm90ZQ==".to_owned(),
                },
                "filename": "note.txt",
                "media_type": "text/plain",
                "provenance": { "session_id": std_cos_sid }
            }),
        )
        .await
        .expect("publish cos artifact");
    let cos_art_sha = cos_art["meta"]["sha256"]
        .as_str()
        .or_else(|| cos_art["entry"]["sha256"].as_str())
        .or_else(|| cos_art["sha256"].as_str())
        .expect("published artifact sha256")
        .to_owned();

    // Verify local mesh.gateway.snapshot populates cos_agents with all 3 CoS summaries.
    let gw_snap = client
        .call("mesh.gateway.snapshot", json!({ "timeout_ms": 500 }))
        .await
        .expect("mesh.gateway.snapshot");
    let local_node: GatewayNodeSnapshot =
        serde_json::from_value(gw_snap["nodes"][0].clone()).unwrap();
    let gw_cos_ids: Vec<&str> = local_node
        .cos_agents
        .iter()
        .map(|c| c.cos_id.as_str())
        .collect();
    assert_eq!(
        gw_cos_ids,
        vec!["user-agent", "cos.sealedproj", "cos.stdproj"]
    );

    // Initialize Personal Mesh and enroll DevServer + OwnerDevice peers so zero-trust PEP runs
    // against real persisted PeerStore certificates.
    client
        .call("mesh.init", json!({ "label": "local-home" }))
        .await
        .expect("mesh.init");
    let dev_peer_id = "dd".repeat(32);
    let dev_inv = client
        .call(
            "mesh.invite",
            json!({
                "peer_id": dev_peer_id,
                "label": "dev-box",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000
            }),
        )
        .await
        .expect("mesh.invite dev");
    client
        .call(
            "mesh.pair",
            json!({ "cert": dev_inv["token"]["issued_cert"], "direct_addrs": [] }),
        )
        .await
        .expect("mesh.pair dev");
    let owner_peer_id = "aa".repeat(32);
    let owner_inv = client
        .call(
            "mesh.invite",
            json!({
                "peer_id": owner_peer_id,
                "label": "owner-mac",
                "trust_tier": "owner_device",
                "ttl_ms": 3_600_000
            }),
        )
        .await
        .expect("mesh.invite owner");
    client
        .call(
            "mesh.pair",
            json!({ "cert": owner_inv["token"]["issued_cert"], "direct_addrs": [] }),
        )
        .await
        .expect("mesh.pair owner");

    let dev_ctx = make_verified_peer(&dev_peer_id, NodeTrustTier::DevServer, vec![]);

    // Also publish an artifact with `provenance: { project: "sealedproj" }` as local owner so we
    // verify Finding #1: `provenance.is_user_agent` is set true and DevServer cannot list/stat it!
    let sealed_proj_art = client
        .call(
            "artifact.publish",
            json!({
                "source": ArtifactPublishSource::InlineBase64 {
                    data_b64: "c2VhbGVkIHByb2plY3QgZGF0YQ==".to_owned(),
                },
                "filename": "sealed_note.txt",
                "media_type": "text/plain",
                "provenance": { "project": "sealedproj" }
            }),
        )
        .await
        .expect("publish sealed project artifact as owner");
    assert_eq!(
        sealed_proj_art["meta"]["provenance"]["is_user_agent"],
        json!(true),
        "Finding #1: Sealed project artifact provenance MUST be tagged is_user_agent = true"
    );
    let sealed_proj_art_sha = sealed_proj_art["meta"]["sha256"]
        .as_str()
        .expect("sealed artifact sha256")
        .to_owned();

    // 1a. DevServer session.list redacts ALL 3 CoS sessions AND Sealed worker sessions!
    let dev_sessions = state
        .authorize_and_dispatch_rpc(&dev_ctx, "session.list", json!({}))
        .await
        .expect("dev session.list ok");
    let dev_sess_arr = dev_sessions["sessions"].as_array().unwrap();
    for forbidden in [&ua_sid, &std_cos_sid, &sealed_cos_sid, &sealed_worker_sid] {
        assert!(
            !dev_sess_arr
                .iter()
                .any(|s| s["session_id"] == json!(forbidden)),
            "SEC-11: DevServer session.list must redact CoS/Sealed session {forbidden}"
        );
    }

    // 1b. DevServer session.open on cos.stdproj denied (even though stdproj is in allowed_projects!).
    let dev_open_cos = state
        .authorize_and_dispatch_rpc(
            &dev_ctx,
            "session.open",
            json!({ "session_id": std_cos_sid }),
        )
        .await;
    assert!(
        dev_open_cos.is_err(),
        "SEC-11: DevServer must be denied session.open on cos.stdproj"
    );

    // 1c. DevServer agent.list redacts user-agent, cos/stdproj, cos/sealedproj.
    let dev_agents = state
        .authorize_and_dispatch_rpc(&dev_ctx, "agent.list", json!({}))
        .await
        .expect("dev agent.list ok");
    let dev_agents_arr = dev_agents["agents"].as_array().unwrap();
    for forbidden in ["user-agent", "cos/stdproj", "cos/sealedproj"] {
        assert!(
            !dev_agents_arr
                .iter()
                .any(|a| a["agent_id"] == json!(forbidden)),
            "SEC-11: DevServer agent.list must redact {forbidden}"
        );
    }

    // 1d. DevServer artifact.stat & artifact.list cannot see cos.stdproj OR Sealed project artifacts,
    //     and DevServer CANNOT publish artifacts with Sealed project provenance or read Sealed
    //     SessionWorkspace files!
    let dev_art_stat = state
        .authorize_and_dispatch_rpc(&dev_ctx, "artifact.stat", json!({ "sha256": cos_art_sha }))
        .await;
    assert!(
        dev_art_stat.is_err(),
        "SEC-11: DevServer must not stat cos.<slug> artifacts"
    );
    let dev_sealed_art_stat = state
        .authorize_and_dispatch_rpc(
            &dev_ctx,
            "artifact.stat",
            json!({ "sha256": sealed_proj_art_sha }),
        )
        .await;
    assert!(
        dev_sealed_art_stat.is_err(),
        "Finding #1: DevServer must not stat Sealed project artifacts"
    );
    let dev_art_list = state
        .authorize_and_dispatch_rpc(&dev_ctx, "artifact.list", json!({}))
        .await
        .expect("dev artifact.list ok");
    assert!(
        dev_art_list["items"].as_array().unwrap().is_empty(),
        "SEC-11: DevServer artifact.list must redact BOTH cos.<slug> and Sealed project artifacts"
    );
    let dev_sealed_publish = state
        .authorize_and_dispatch_rpc(
            &dev_ctx,
            "artifact.publish",
            json!({
                "source": ArtifactPublishSource::InlineBase64 {
                    data_b64: "YXR0YWNr".to_owned(),
                },
                "filename": "inject.txt",
                "media_type": "text/plain",
                "provenance": { "project": "sealedproj" }
            }),
        )
        .await;
    assert!(
        dev_sealed_publish.is_err(),
        "Finding #1: DevServer must be denied artifact.publish with Sealed project provenance"
    );
    let dev_sealed_ws_stat = state
        .authorize_and_dispatch_rpc(
            &dev_ctx,
            "file.stat",
            json!({
                "file": FileRef {
                    origin_peer: None,
                    node_label: None,
                    root: FileRootRef::SessionWorkspace {
                        session_id: SessionId::from(sealed_worker_sid.clone()),
                    },
                    rel_path: "secret_wt.txt".to_owned(),
                    anchor: None,
                    snapshot_hint: None,
                }
            }),
        )
        .await;
    assert!(
        dev_sealed_ws_stat.is_err(),
        "Finding #1: DevServer must be denied file.stat on Sealed SessionWorkspace"
    );

    // 1d-ii. Finding #1: DevServer `card.show` denies CoS & Sealed cards (both qualified & bare)!
    for bad_cid in [
        format!("card:cos.stdproj:{cos_card_id}"),
        format!("cos.stdproj:{cos_card_id}"),
        cos_card_id.clone(),
        format!("card:sw-sealed-1:{sealed_q_id}"),
        sealed_q_id.clone(),
    ] {
        let res = state
            .authorize_and_dispatch_rpc(&dev_ctx, "card.show", json!({ "card_id": bad_cid }))
            .await;
        assert!(
            res.is_err(),
            "Finding #1: DevServer card.show MUST deny CoS/Sealed card_id '{bad_cid}'"
        );
    }

    // 1e. DevServer mesh.node.summary has cos_agents == [], omits Sealed projects, omits Sealed
    //     swarms (`sw-sealed-1`, `sw-sealed-2`), AND omits Sealed worker sessions!
    let dev_summary_val = state
        .authorize_and_dispatch_rpc(&dev_ctx, "mesh.node.summary", json!({}))
        .await
        .expect("dev mesh.node.summary");
    assert!(
        dev_summary_val["cos_agents"].as_array().unwrap().is_empty(),
        "SEC-11: DevServer mesh.node.summary MUST redact cos_agents"
    );
    assert!(
        !dev_summary_val["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["slug"] == json!("sealedproj")),
        "SEC-11: DevServer mesh.node.summary MUST redact Sealed projects"
    );
    assert!(
        !dev_summary_val["swarms"]
            .as_array()
            .unwrap()
            .iter()
            .any(|sw| {
                sw["swarm_id"] == json!("sw-sealed-1")
                    || sw["swarm_id"] == json!("sw-sealed-2")
                    || sw["project"] == json!("sealedproj")
            }),
        "Finding #1: DevServer mesh.node.summary MUST redact Sealed swarms: {}",
        dev_summary_val["swarms"]
    );
    assert!(
        !dev_summary_val["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["session_id"] == json!(sealed_worker_sid)),
        "Finding #1: DevServer mesh.node.summary MUST redact Sealed worker sessions"
    );

    // 1f. OwnerDevice peer calling mesh.node.summary DOES receive cos_agents!
    let owner_ctx = make_verified_peer(&owner_peer_id, NodeTrustTier::OwnerDevice, vec![]);
    let owner_summary = state
        .authorize_and_dispatch_rpc(&owner_ctx, "mesh.node.summary", json!({}))
        .await
        .expect("owner mesh.node.summary");
    assert_eq!(owner_summary["cos_agents"].as_array().unwrap().len(), 3);

    // Hole #7 verification: Global CoS caller_token read isolation & uniform NOT_FOUND anti-oracle!
    let global_cos_token = state.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid.clone()),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: None,
        role_or_skill: "chief-of-staff".to_owned(),
    });

    // project.list omits Sealed; project.get returns uniform NOT_FOUND.
    let cos_proj_list = client
        .call("project.list", json!({ "caller_token": global_cos_token }))
        .await
        .unwrap();
    let cos_proj_slugs: Vec<&str> = cos_proj_list["projects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["slug"].as_str())
        .collect();
    assert_eq!(cos_proj_slugs, vec!["stdproj"]);
    assert_rpc_code(
        client
            .call(
                "project.get",
                json!({ "slug": "sealedproj", "caller_token": global_cos_token }),
            )
            .await,
        error_codes::NOT_FOUND,
        "Global CoS project.get on Sealed must return NOT_FOUND",
    );

    // cos.list omits Sealed cos; cos.status returns uniform NOT_FOUND.
    let cos_list_for_global = client
        .call("cos.list", json!({ "caller_token": global_cos_token }))
        .await
        .unwrap();
    let global_visible_cos: Vec<&str> = cos_list_for_global["cos_agents"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["cos_id"].as_str())
        .collect();
    assert_eq!(global_visible_cos, vec!["user-agent", "cos.stdproj"]);
    assert_rpc_code(
        client
            .call(
                "cos.status",
                json!({ "project": "sealedproj", "caller_token": global_cos_token }),
            )
            .await,
        error_codes::NOT_FOUND,
        "Global CoS cos.status on Sealed must return NOT_FOUND",
    );

    // swarm.list omits Sealed swarms.
    let cos_swarms = client
        .call("swarm.list", json!({ "caller_token": global_cos_token }))
        .await
        .unwrap();
    let cos_swarm_ids: Vec<&str> = cos_swarms["swarms"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["swarm_id"].as_str())
        .collect();
    assert_eq!(cos_swarm_ids, vec!["sw-std"]);

    // card.list omits Sealed cards; card.show returns uniform NOT_FOUND on Sealed card.
    let cos_cards = client
        .call("card.list", json!({ "caller_token": global_cos_token }))
        .await
        .unwrap();
    let cos_card_ids: Vec<&str> = cos_cards["cards"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["card_id"].as_str())
        .collect();
    assert!(cos_card_ids.contains(&std_q_id.as_str()));
    assert!(cos_card_ids.contains(&cos_card_id.as_str()));
    assert!(!cos_card_ids.contains(&sealed_q_id.as_str()));
    assert!(!cos_card_ids.contains(&sealed_card_id.as_str()));
    assert_rpc_code(
        client
            .call(
                "card.show",
                json!({ "card_id": sealed_q_id, "caller_token": global_cos_token }),
            )
            .await,
        error_codes::NOT_FOUND,
        "Global CoS card.show on Sealed card must return NOT_FOUND",
    );

    // inbox.list omits Sealed cards/items for Global CoS, while HumanOperator STILL sees them!
    let cos_inbox = client
        .call(
            "inbox.list",
            json!({ "include_remote": false, "caller_token": global_cos_token }),
        )
        .await
        .unwrap();
    assert!(
        !cos_inbox["open_cards"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["card_id"] == json!(sealed_q_id)),
        "Finding #4: Global CoS inbox.list must strip Sealed swarm cards from open_cards"
    );
    assert!(
        !cos_inbox["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["item_id"] == json!(sealed_q_id)),
        "Finding #4: Global CoS inbox.list must strip Sealed swarm cards from items"
    );
    assert!(
        !cos_inbox["projection"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["card_id"] == json!(sealed_q_id)),
        "Finding #4: Global CoS inbox.list must strip Sealed swarm cards from projection.items"
    );
    assert!(
        cos_inbox["open_cards"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["card_id"] == json!(std_q_id))
    );

    let human_inbox = client
        .call("inbox.list", json!({ "include_remote": false }))
        .await
        .unwrap();
    assert!(
        human_inbox["open_cards"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["card_id"] == json!(sealed_q_id)),
        "HumanOperator MUST still see Sealed cards in inbox.list"
    );

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn cos_startup_reconciliation_and_fail_closed_project_cos_enabled_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let global_cfg = tmp.path().join("global-cfg");
    let repo_crash = tmp.path().join("repo-crash");
    let repo_uninit = tmp.path().join("repo-uninit");
    std::fs::create_dir_all(&global_cfg).unwrap();
    std::fs::create_dir_all(&repo_crash).unwrap();
    std::fs::create_dir_all(&repo_uninit).unwrap();

    // Global ~/.epsilon/mcp.json containing an owner-global server.
    std::fs::write(
        global_cfg.join("mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "global-secret-mcp": { "command": "echo", "args": ["global"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let (model, _) = RecordingModel::new("ok", TokenUsage::default());
    let mut cfg = DaemonConfig::for_home_dir(&home).with_model(Arc::new(model));
    cfg.global_config_dir = global_cfg.clone();
    let daemon1 = DaemonServer::bind(cfg).await.expect("bind daemon1").spawn();
    let client1 = RpcClient::connect_unix(daemon1.socket_path())
        .await
        .unwrap();

    // 1. Finding #2: project.create with cos.enabled = true MUST fail closed with INVALID_STATE.
    assert_rpc_code(
        client1
            .call(
                "project.create",
                json!({
                    "slug": "bad-create",
                    "title": "Bad Create",
                    "repo_path": repo_uninit.to_string_lossy(),
                    "cos": {
                        "enabled": true,
                        "boundary": "standard",
                        "replication_scope": "mesh_wide"
                    }
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "project.create with cos.enabled = true must fail closed",
    );

    // 2. Finding #2: project.update with cos.enabled = true when cos/meta.json is absent MUST fail
    //    closed with INVALID_STATE.
    client1
        .call(
            "project.create",
            json!({
                "slug": "uninit-proj",
                "title": "Uninit Proj",
                "repo_path": repo_uninit.to_string_lossy()
            }),
        )
        .await
        .unwrap();
    assert_rpc_code(
        client1
            .call(
                "project.update",
                json!({
                    "slug": "uninit-proj",
                    "cos": {
                        "enabled": true,
                        "boundary": "standard",
                        "replication_scope": "mesh_wide"
                    }
                }),
            )
            .await,
        error_codes::INVALID_STATE,
        "project.update enabling CoS without cos/meta.json must fail closed",
    );

    // 3. Create `crash-sealed`, enable Sealed CoS, and initialize Global CoS.
    client1
        .call(
            "project.create",
            json!({
                "slug": "crash-sealed",
                "title": "Crash Sealed",
                "repo_path": repo_crash.to_string_lossy()
            }),
        )
        .await
        .unwrap();
    client1
        .call(
            "cos.enable",
            json!({
                "project": "crash-sealed",
                "server": "local",
                "boundary": "sealed",
                "replication_scope": "owner_devices_only"
            }),
        )
        .await
        .expect("enable sealed cos");
    let ua = client1
        .call("user_agent.init", json!({ "server_id": "local" }))
        .await
        .unwrap();
    let ua_sid = ua["user_agent"]["session_id"].as_str().unwrap().to_owned();
    daemon1.shutdown().await.expect("shutdown daemon1");

    // 4. Simulate daemon crash mid-dual-write: `cos/meta.json` has `boundary: "sealed"`, while
    //    `project.json` still has stale `cos: null` and `inherit_global_mcp: null`.
    let proj_json_path = home.join("projects/crash-sealed/project.json");
    let mut stale_proj: Value =
        serde_json::from_str(&std::fs::read_to_string(&proj_json_path).unwrap()).unwrap();
    stale_proj["cos"] = Value::Null;
    stale_proj["inherit_global_mcp"] = Value::Null;
    std::fs::write(
        &proj_json_path,
        serde_json::to_string_pretty(&stale_proj).unwrap(),
    )
    .unwrap();

    // 5. Restart daemon -> hydrate_scope_store() MUST reconcile `project.json` from `cos/meta.json`
    //    and enforce Sealed across project.get, project.list, cos.digest, local_project_summaries,
    //    and global MCP non-inheritance!
    let (model2, _) = RecordingModel::new("ok", TokenUsage::default());
    let mut cfg2 = DaemonConfig::for_home_dir(&home).with_model(Arc::new(model2));
    cfg2.global_config_dir = global_cfg.clone();
    let daemon2 = DaemonServer::bind(cfg2)
        .await
        .expect("bind daemon2")
        .spawn();
    let state2 = daemon2.state();
    let client2 = RpcClient::connect_unix(daemon2.socket_path())
        .await
        .unwrap();

    // 5a. Reconciled project.json has cos.enabled == true, cos.boundary == "sealed",
    //     and inherit_global_mcp == false!
    let got_proj = client2
        .call("project.get", json!({ "slug": "crash-sealed" }))
        .await
        .expect("project.get crash-sealed");
    assert_eq!(got_proj["project"]["cos"]["enabled"], json!(true));
    assert_eq!(got_proj["project"]["cos"]["boundary"], json!("sealed"));
    assert_eq!(got_proj["project"]["inherit_global_mcp"], json!(false));

    // 5b. Global CoS cannot see `crash-sealed` in project.list, project.get, or cos.digest!
    let global_cos_token = state2.mint_caller_token(CallerIdentity {
        session_id: SessionId::from(ua_sid),
        scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
        swarm_id: None,
        member_name: None,
        role_or_skill: "chief-of-staff".to_owned(),
    });
    let cos_proj_list = client2
        .call("project.list", json!({ "caller_token": global_cos_token }))
        .await
        .unwrap();
    assert!(
        !cos_proj_list["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["slug"] == json!("crash-sealed")),
        "reconciled Sealed project must be omitted from Global CoS project.list"
    );
    let cos_digest = client2
        .call("cos.digest", json!({ "caller_token": global_cos_token }))
        .await
        .unwrap();
    assert!(
        !cos_digest["projects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["slug"] == json!("crash-sealed")),
        "reconciled Sealed project must be omitted from Global CoS cos.digest"
    );

    // 5c. local_project_summaries (via project.resolve_slug) omits reconciled Sealed project!
    let resolve_crash = client2
        .call(
            "project.resolve_slug",
            json!({
                "proposed_slug": "crash-sealed",
                "repo_path": "/tmp/unrelated"
            }),
        )
        .await
        .unwrap();
    assert_ne!(
        resolve_crash["resolution"]["kind"],
        json!("collision"),
        "reconciled Sealed project must NOT be advertised in local_project_summaries"
    );

    // 5d. Global MCP is NOT inherited for reconciled Sealed project!
    let crash_mcp = client2
        .call(
            "mcp.servers",
            json!({ "workspace_path": repo_crash.to_string_lossy() }),
        )
        .await
        .unwrap();
    let crash_mcp_names: Vec<&str> = crash_mcp["servers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(
        !crash_mcp_names.contains(&"global-secret-mcp"),
        "reconciled Sealed project must NOT inherit global mcp.json: {crash_mcp_names:?}"
    );

    daemon2.shutdown().await.expect("shutdown daemon2");
}
