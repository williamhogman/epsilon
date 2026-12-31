//! End-to-end integration tests for unified File & Artifact Presentation RPCs
//! (`artifact.*`, `file.*`, generalized `ScopeId` `card.*`, `card.promote`, `card.cite`,
//! `EntryKind::CardRef`, `DaemonEvent::CardUpserted`, and per-peer-tier mesh authz matrix;
//! ADR 0020, ADR 0021, Spec §3–§6).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_core::{AuthorizedNode, Clock, USER_AGENT_SCOPE_ID};
use epsilon_daemon::{DaemonConfig, DaemonState, RpcCallerContext, VerifiedMeshPeer, error_codes};
use epsilon_proto::{
    ArtifactPublishResponse, ArtifactReadResponse, ArtifactStatResponse, CardKind, CardRefRole,
    DaemonEvent, EntryKind, EventScope, FileDiffResponse, FilePresentationRef, FileReadResponse,
    FileRef, FileRootRef, FileStatResponse, InboundPolicyConfig, InboundPolicyMode,
    LiveFileSnapshotHint, LiveFileStatus, MeshErrorKind, NodeTrustTier, PeerId, ProjectSlug,
    RpcRequest, ScopeId, SessionId, Sha256Digest,
};
use serde_json::{Value, json};
use tempfile::TempDir;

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

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

fn init_git_repo(dir: &Path) -> String {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
    ] {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }
    fs::write(dir.join("README.md"), "line 1\nline 2\nline 3\nline 4\n").expect("write readme");
    for args in [
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "initial readme"][..],
    ] {
        let status = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed");
    }
    let out = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("git rev-parse");
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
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

struct TestHarness {
    _tmp: TempDir,
    home_dir: PathBuf,
    repo_a: PathBuf,
    _repo_b: PathBuf,
    initial_rev_a: String,
    clock: Arc<ManualClock>,
    state: Arc<DaemonState>,
}

impl TestHarness {
    async fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_a = tmp.path().join("repo-a");
        let repo_b = tmp.path().join("repo-b");
        fs::create_dir_all(&repo_a).expect("mkdir repo_a");
        fs::create_dir_all(&repo_b).expect("mkdir repo_b");
        let initial_rev_a = init_git_repo(&repo_a);
        let _ = init_git_repo(&repo_b);

        let clock = Arc::new(ManualClock::new(1_750_000_000_000));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock_dyn)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg)
            .await
            .expect("initialize daemon state");

        // Register two projects: `proj-a` and `proj-b`.
        let r1 = state
            .handle_request(RpcRequest::new(
                1u64,
                "project.create",
                json!({ "slug": "proj-a", "repo_path": repo_a.to_string_lossy() }),
            ))
            .await;
        assert!(
            r1.error().is_none(),
            "project.create proj-a: {:?}",
            r1.error()
        );
        let r2 = state
            .handle_request(RpcRequest::new(
                2u64,
                "project.create",
                json!({ "slug": "proj-b", "repo_path": repo_b.to_string_lossy() }),
            ))
            .await;
        assert!(
            r2.error().is_none(),
            "project.create proj-b: {:?}",
            r2.error()
        );

        Self {
            _tmp: tmp,
            home_dir,
            repo_a,
            _repo_b: repo_b,
            initial_rev_a,
            clock,
            state,
        }
    }

    async fn call_local(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, epsilon_proto::RpcError> {
        let resp = self
            .state
            .handle_request(RpcRequest::new(1u64, method, params))
            .await;
        match (resp.result().cloned(), resp.error().cloned()) {
            (Some(v), None) => Ok(v),
            (_, Some(e)) => Err(e),
            _ => unreachable!(),
        }
    }

    async fn call_as(
        &self,
        caller: &RpcCallerContext,
        method: &str,
        params: Value,
    ) -> Result<Value, epsilon_proto::RpcError> {
        let resp = self
            .state
            .handle_request_with_caller(caller, RpcRequest::new(1u64, method, params))
            .await;
        match (resp.result().cloned(), resp.error().cloned()) {
            (Some(v), None) => Ok(v),
            (_, Some(e)) => Err(e),
            _ => unreachable!(),
        }
    }

    async fn init_mesh_and_peer(
        &self,
        peer_hex: &str,
        tier: NodeTrustTier,
        allowed_projects: Vec<&str>,
    ) -> RpcCallerContext {
        let _ = self
            .call_local("mesh.init", json!({ "label": "local-node" }))
            .await;
        let now = self.clock.now_ms();
        let auth_node = AuthorizedNode {
            peer_id: PeerId::from(peer_hex),
            cert_id: format!("cert-{peer_hex}"),
            label: format!("peer-{tier}"),
            trust_tier: tier,
            allowed_projects: allowed_projects
                .into_iter()
                .map(|s| ProjectSlug::parse(s).unwrap())
                .collect(),
            can_enroll_ephemeral: false,
            delegation_depth: 0,
            enrolled_by_peer_id: None,
            enrolled_by_cert_id: None,
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now.saturating_add(3_600_000),
        };
        RpcCallerContext::MeshPeer(VerifiedMeshPeer {
            auth_node,
            hop_count: 0,
            negotiated_protocol: 1,
            remote_daemon_version: Some("0.1.0".to_owned()),
        })
    }
}

#[tokio::test]
async fn artifact_cas_lifecycle_publish_stream_read_get_list_pin_and_gc() {
    let h = TestHarness::new().await;

    // 1. `artifact.publish` from WorkspaceFile.
    let pub_ws_val = h
        .call_local(
            "artifact.publish",
            json!({
                "filename": "README.md",
                "source": {
                    "source_kind": "workspace_file",
                    "file": {
                        "root": { "root_kind": "project", "slug": "proj-a" },
                        "rel_path": "README.md"
                    }
                },
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .expect("artifact.publish workspace_file");
    let pub_ws: ArtifactPublishResponse = serde_json::from_value(pub_ws_val).unwrap();
    assert_eq!(pub_ws.artifact.filename, "README.md");
    assert_eq!(
        pub_ws
            .meta
            .provenance
            .project
            .as_ref()
            .map(ProjectSlug::as_str),
        Some("proj-a")
    );

    // 2. `artifact.publish` from InlineBase64.
    let inline_bytes = b"alpha\nbeta\ngamma\ndelta\n";
    let pub_inline_val = h
        .call_local(
            "artifact.publish",
            json!({
                "filename": "notes.txt",
                "media_type": "text/plain",
                "source": {
                    "source_kind": "inline_base64",
                    "data_b64": BASE64_STANDARD.encode(inline_bytes),
                },
                "provenance": { "project": "proj-a", "scope_id": "scope-notes" }
            }),
        )
        .await
        .expect("artifact.publish inline_base64");
    let pub_inline: ArtifactPublishResponse = serde_json::from_value(pub_inline_val).unwrap();
    assert_eq!(pub_inline.artifact.size_bytes, inline_bytes.len() as u64);

    // 3. Streaming `artifact.put_begin` + `artifact.put_chunk`.
    let begin_val = h
        .call_local(
            "artifact.put_begin",
            json!({
                "filename": "stream.csv",
                "media_type": "text/csv",
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .expect("artifact.put_begin");
    let upload_id = begin_val["upload_id"].as_str().unwrap().to_owned();
    let chunk1 = b"col1,col2\n";
    let chunk2 = b"1,2\n3,4\n";
    let r_c1 = h
        .call_local(
            "artifact.put_chunk",
            json!({
                "upload_id": upload_id,
                "offset": 0,
                "data_b64": BASE64_STANDARD.encode(chunk1),
                "eof": false,
            }),
        )
        .await
        .expect("chunk 1");
    assert_eq!(r_c1["bytes_written"].as_u64(), Some(chunk1.len() as u64));
    let r_c2 = h
        .call_local(
            "artifact.put_chunk",
            json!({
                "upload_id": upload_id,
                "offset": chunk1.len() as u64,
                "data_b64": BASE64_STANDARD.encode(chunk2),
                "eof": true,
            }),
        )
        .await
        .expect("chunk 2");
    assert!(r_c2["published"]["artifact"]["sha256"].is_string());

    // 4. `artifact.stat` & `artifact.read` (Bytes and Lines).
    let stat_val = h
        .call_local(
            "artifact.stat",
            json!({ "sha256": pub_inline.artifact.sha256.as_str() }),
        )
        .await
        .expect("artifact.stat");
    let stat: ArtifactStatResponse = serde_json::from_value(stat_val).unwrap();
    assert!(stat.present_locally);

    let read_bytes_val = h
        .call_local(
            "artifact.read",
            json!({
                "sha256": pub_inline.artifact.sha256.as_str(),
                "slice": { "slice_kind": "bytes", "offset": 6, "max_bytes": 4 }
            }),
        )
        .await
        .expect("artifact.read bytes");
    let read_bytes: ArtifactReadResponse = serde_json::from_value(read_bytes_val).unwrap();
    assert_eq!(
        BASE64_STANDARD.decode(&read_bytes.data_b64).unwrap(),
        b"beta"
    );

    let read_lines_val = h
        .call_local(
            "artifact.read",
            json!({
                "sha256": pub_inline.artifact.sha256.as_str(),
                "slice": { "slice_kind": "lines", "start_line": 2, "end_line": 3 }
            }),
        )
        .await
        .expect("artifact.read lines");
    let read_lines: ArtifactReadResponse = serde_json::from_value(read_lines_val).unwrap();
    assert_eq!(
        BASE64_STANDARD.decode(&read_lines.data_b64).unwrap(),
        b"beta\ngamma\n"
    );

    // 5. Post a non-swarm card referencing `pub_inline` and fetch via `artifact.get` by `card_id`.
    let posted = h
        .call_local(
            "card.post",
            json!({
                "scope_id": "scope-notes",
                "from": "maker",
                "title": "Notes",
                "kind": CardKind::Artifact {
                    title: "Notes".to_owned(),
                    media_type: "text/plain".to_owned(),
                    preview: Some("notes preview".to_owned()),
                    path: Some("notes.txt".to_owned()),
                    reference: Some(FilePresentationRef::artifact(pub_inline.artifact.clone())),
                    files: Vec::new(),
                    source_session_id: None,
                    source_entry_id: None,
                    pinned: false,
                }
            }),
        )
        .await
        .expect("card.post artifact");
    let card_id = posted["card_id"].as_str().unwrap().to_owned();

    let get_by_card_val = h
        .call_local(
            "artifact.get",
            json!({ "card_id": card_id, "scope_id": "scope-notes" }),
        )
        .await
        .expect("artifact.get by card_id");
    let get_by_card: ArtifactReadResponse = serde_json::from_value(get_by_card_val).unwrap();
    assert_eq!(
        BASE64_STANDARD.decode(&get_by_card.data_b64).unwrap(),
        inline_bytes
    );

    // 6. `artifact.list`, `artifact.pin`, `artifact.unpin`.
    let list_val = h
        .call_local("artifact.list", json!({ "project": "proj-a" }))
        .await
        .expect("artifact.list");
    assert!(list_val["items"].as_array().unwrap().len() >= 3);

    h.call_local(
        "artifact.pin",
        json!({ "sha256": pub_ws.artifact.sha256.as_str() }),
    )
    .await
    .expect("artifact.pin");
    h.call_local(
        "artifact.unpin",
        json!({ "sha256": pub_ws.artifact.sha256.as_str() }),
    )
    .await
    .expect("artifact.unpin");

    // 7. `artifact.gc` dry_run + real sweep after advancing past grace window.
    h.clock.advance(20 * 60 * 1000);
    let gc_dry = h
        .call_local("artifact.gc", json!({ "dry_run": true }))
        .await
        .expect("artifact.gc dry_run");
    assert_eq!(gc_dry["dry_run"].as_bool(), Some(true));
    assert!(gc_dry["deleted_blobs"].as_u64().unwrap() >= 1);

    let gc_real = h
        .call_local("artifact.gc", json!({ "dry_run": false }))
        .await
        .expect("artifact.gc real");
    assert_eq!(gc_real["dry_run"].as_bool(), Some(false));

    // 8. `artifact.gc` fails closed with `CORRUPT_LOG` if a scope board JSONL is corrupted.
    let corrupt_dir = h.home_dir.join("scopes").join("corrupt-scope");
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join("board.jsonl"), "{not valid json\n").unwrap();
    let gc_corrupt = h
        .call_local("artifact.gc", json!({ "dry_run": false }))
        .await
        .expect_err("gc must fail closed on corrupt board.jsonl");
    assert_eq!(gc_corrupt.code, error_codes::CORRUPT_LOG);
}

#[tokio::test]
async fn live_file_stat_read_drift_git_fallback_etag_and_diff() {
    let h = TestHarness::new().await;
    let file_ref = FileRef {
        origin_peer: None,
        node_label: None,
        root: FileRootRef::Project {
            slug: ProjectSlug::parse("proj-a").unwrap(),
        },
        rel_path: "README.md".to_owned(),
        anchor: None,
        snapshot_hint: Some(LiveFileSnapshotHint {
            git_rev: Some(h.initial_rev_a.clone()),
            ..Default::default()
        }),
    };

    // 1. Fresh `file.stat` with SHA-256.
    let st_val = h
        .call_local(
            "file.stat",
            json!({ "file": file_ref, "compute_sha256": true }),
        )
        .await
        .expect("file.stat fresh");
    let st: FileStatResponse = serde_json::from_value(st_val).unwrap();
    assert_eq!(st.status, LiveFileStatus::Fresh);
    let initial_sha = st.sha256.clone().expect("sha256");
    let etag = st.etag.clone().expect("etag");

    // 2. `file.read` with matching `if_none_match` short-circuits (`not_modified: true`).
    let nm_val = h
        .call_local(
            "file.read",
            json!({
                "file": file_ref,
                "slice": { "slice_kind": "bytes", "offset": 0, "max_bytes": 1024 },
                "if_none_match": etag,
            }),
        )
        .await
        .expect("file.read if_none_match");
    let nm: FileReadResponse = serde_json::from_value(nm_val).unwrap();
    assert!(nm.not_modified);
    assert!(nm.data_b64.is_empty());

    // 3. Modify README.md -> `Drifted` + `file.diff` returns unified diff.
    fs::write(
        h.repo_a.join("README.md"),
        "line 1\nline 2 modified\nline 3\nline 4\n",
    )
    .unwrap();
    let mut drifted_ref = file_ref.clone();
    drifted_ref.snapshot_hint.as_mut().unwrap().content_sha256 = Some(initial_sha);
    let drift_stat_val = h
        .call_local(
            "file.stat",
            json!({ "file": drifted_ref, "compute_sha256": true }),
        )
        .await
        .expect("file.stat drifted");
    let drift_stat: FileStatResponse = serde_json::from_value(drift_stat_val).unwrap();
    assert!(matches!(drift_stat.status, LiveFileStatus::Drifted { .. }));

    let diff_val = h
        .call_local("file.diff", json!({ "file": file_ref, "context_lines": 2 }))
        .await
        .expect("file.diff");
    let diff: FileDiffResponse = serde_json::from_value(diff_val).unwrap();
    assert!(diff.diff_text.contains("-line 2"));
    assert!(diff.diff_text.contains("+line 2 modified"));

    // 4. Delete README.md -> `allow_git_fallback: true` returns `HistoricalGit`.
    fs::remove_file(h.repo_a.join("README.md")).unwrap();
    let hist_val = h
        .call_local(
            "file.read",
            json!({
                "file": file_ref,
                "slice": { "slice_kind": "lines", "start_line": 1, "end_line": 2 },
                "allow_git_fallback": true
            }),
        )
        .await
        .expect("file.read historical git fallback");
    let hist: FileReadResponse = serde_json::from_value(hist_val).unwrap();
    assert_eq!(
        hist.status,
        LiveFileStatus::HistoricalGit {
            resolved_git_rev: h.initial_rev_a.clone(),
        }
    );
    assert_eq!(
        BASE64_STANDARD.decode(&hist.data_b64).unwrap(),
        b"line 1\nline 2\n"
    );
}

#[tokio::test]
async fn generalized_scope_cards_card_ref_events_promote_and_cite() {
    let h = TestHarness::new().await;

    // Create a solo session in proj-a so we can test `attach_to_session` and `card.cite`.
    let created = h
        .call_local(
            "session.create",
            json!({
                "workspace_path": h.repo_a.to_string_lossy(),
                "title": "Artifact Test Session"
            }),
        )
        .await
        .expect("session.create");
    let session_id = SessionId::from(created["session_id"].as_str().unwrap());
    let scope_id = ScopeId::new(session_id.as_str()).unwrap();

    // Subscribe to EventScope::Scope to observe DaemonEvent::CardUpserted.
    let mut sub = h
        .state
        .subscribe_events(EventScope::Scope(scope_id.clone()), None);

    let live_file_ref = FileRef {
        origin_peer: None,
        node_label: None,
        root: FileRootRef::Project {
            slug: ProjectSlug::parse("proj-a").unwrap(),
        },
        rel_path: "README.md".to_owned(),
        anchor: None,
        snapshot_hint: None,
    };

    let posted = h
        .call_local(
            "card.post",
            json!({
                "scope_id": scope_id.as_str(),
                "from": "solo",
                "title": "Live README",
                "attach_to_session": session_id.as_str(),
                "tool_call_id": "call_show_1",
                "kind": CardKind::Artifact {
                    title: "Live README".to_owned(),
                    media_type: "text/markdown".to_owned(),
                    preview: Some("live readme".to_owned()),
                    path: Some("README.md".to_owned()),
                    reference: Some(FilePresentationRef::live(live_file_ref)),
                    files: Vec::new(),
                    source_session_id: Some(session_id.clone()),
                    source_entry_id: None,
                    pinned: false,
                }
            }),
        )
        .await
        .expect("card.post non-swarm scope");
    let card_id = posted["card_id"].as_str().unwrap().to_owned();
    assert!(posted["card_ref_entry_id"].is_string());

    // Persisted at `<home>/scopes/<scope_id>/sync.jsonl` (unified ScopeSyncLog).
    assert!(
        h.home_dir
            .join("scopes")
            .join(scope_id.as_str())
            .join("sync.jsonl")
            .exists()
    );

    // `DaemonEvent::CardUpserted` emitted on the scope stream.
    let env = sub.rx.recv().await.expect("CardUpserted event");
    assert!(matches!(
        env.event,
        DaemonEvent::CardUpserted { ref card, .. } if card.card_id == card_id
    ));

    // `EntryKind::CardRef` persisted in `session.tree`.
    let tree = h
        .call_local("session.tree", json!({ "session_id": session_id.as_str() }))
        .await
        .expect("session.tree");
    let entries: Vec<epsilon_proto::SessionEntry> =
        serde_json::from_value(tree["entries"].clone()).unwrap();
    assert!(entries.iter().any(|e| matches!(
        &e.kind,
        EntryKind::CardRef {
            card_id: cid,
            role: CardRefRole::Produced,
            tool_call_id: Some(tcid),
            ..
        } if cid == &card_id && tcid == "call_show_1"
    )));

    // `card.promote` auto-snapshots live-only card to CAS + pins into `project-proj-a`.
    let promoted = h
        .call_local(
            "card.promote",
            json!({
                "source_scope_id": scope_id.as_str(),
                "card_id": card_id,
                "target_scope_id": "project-proj-a",
                "from": "solo",
                "pin": true
            }),
        )
        .await
        .expect("card.promote");
    let promoted_card_id = promoted["card_id"].as_str().unwrap().to_owned();
    assert_eq!(promoted["card"]["kind"]["pinned"].as_bool(), Some(true));
    assert_eq!(
        promoted["card"]["kind"]["reference"]["ref_kind"].as_str(),
        Some("hybrid")
    );

    // `card.cite` cites the promoted card back into the session with `CardRefRole::Cited`.
    let cited = h
        .call_local(
            "card.cite",
            json!({
                "session_id": session_id.as_str(),
                "scope_id": "project-proj-a",
                "card_id": promoted_card_id,
            }),
        )
        .await
        .expect("card.cite");
    assert!(cited["entry_id"].is_string());
}

#[tokio::test]
async fn mesh_authz_matrix_for_artifact_file_and_user_agent_isolation() {
    let h = TestHarness::new().await;

    // Publish one blob in proj-a, one in proj-b, and one UserAgent blob.
    let pub_a: ArtifactPublishResponse = serde_json::from_value(
        h.call_local(
            "artifact.publish",
            json!({
                "filename": "a.txt",
                "source": { "source_kind": "inline_base64", "data_b64": BASE64_STANDARD.encode(b"project A") },
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .expect("pub_a"),
    )
    .unwrap();
    let pub_b: ArtifactPublishResponse = serde_json::from_value(
        h.call_local(
            "artifact.publish",
            json!({
                "filename": "b.txt",
                "source": { "source_kind": "inline_base64", "data_b64": BASE64_STANDARD.encode(b"project B") },
                "provenance": { "project": "proj-b" }
            }),
        )
        .await
        .expect("pub_b"),
    )
    .unwrap();
    let pub_ua: ArtifactPublishResponse = serde_json::from_value(
        h.call_local(
            "artifact.publish",
            json!({
                "filename": "private.md",
                "source": { "source_kind": "inline_base64", "data_b64": BASE64_STANDARD.encode(b"owner secret") },
                "provenance": { "scope_id": USER_AGENT_SCOPE_ID, "is_user_agent": true }
            }),
        )
        .await
        .expect("pub_ua"),
    )
    .unwrap();

    let owner = h
        .init_mesh_and_peer(
            "1111111111111111111111111111111111111111111111111111111111111111",
            NodeTrustTier::OwnerDevice,
            vec![],
        )
        .await;
    let dev_server = h
        .init_mesh_and_peer(
            "2222222222222222222222222222222222222222222222222222222222222222",
            NodeTrustTier::DevServer,
            vec!["proj-a"],
        )
        .await;
    let ephem_vm = h
        .init_mesh_and_peer(
            "3333333333333333333333333333333333333333333333333333333333333333",
            NodeTrustTier::EphemeralVm,
            vec!["proj-a"],
        )
        .await;

    // 1. EphemeralVm: allowed artifact.stat on proj-a; anti-oracle NOT_FOUND on proj-b & UserAgent;
    //    HARD-DENIED on live `file.stat` and `artifact.publish` (`ProjectMutate`) and `artifact.gc`.
    h.call_as(
        &ephem_vm,
        "artifact.stat",
        json!({ "sha256": pub_a.artifact.sha256.as_str() }),
    )
    .await
    .expect("ephemeral_vm can stat allowed proj-a blob");

    let err_b = h
        .call_as(
            &ephem_vm,
            "artifact.stat",
            json!({ "sha256": pub_b.artifact.sha256.as_str() }),
        )
        .await
        .expect_err("ephemeral_vm denied proj-b blob");
    assert_eq!(err_b.code, error_codes::NOT_FOUND);

    let err_ua = h
        .call_as(
            &ephem_vm,
            "artifact.stat",
            json!({ "sha256": pub_ua.artifact.sha256.as_str() }),
        )
        .await
        .expect_err("ephemeral_vm denied UserAgent blob (SEC-11)");
    assert_eq!(err_ua.code, error_codes::NOT_FOUND);

    let err_file = h
        .call_as(
            &ephem_vm,
            "file.stat",
            json!({
                "file": {
                    "root": { "root_kind": "project", "slug": "proj-a" },
                    "rel_path": "README.md"
                }
            }),
        )
        .await
        .expect_err("ephemeral_vm hard-denied live file.stat");
    assert_eq!(err_file.code, MeshErrorKind::AuthDenied.rpc_error_code());

    let err_pub = h
        .call_as(
            &ephem_vm,
            "artifact.publish",
            json!({
                "filename": "x.txt",
                "source": { "source_kind": "inline_base64", "data_b64": BASE64_STANDARD.encode(b"x") },
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .expect_err("ephemeral_vm hard-denied ProjectMutate");
    assert_eq!(err_pub.code, MeshErrorKind::AuthDenied.rpc_error_code());

    // 2. SEC-10: remote peer cannot supply `origin_peer` on `artifact.stat`.
    let err_hop = h
        .call_as(
            &owner,
            "artifact.stat",
            json!({
                "sha256": pub_a.artifact.sha256.as_str(),
                "origin_peer": "4444444444444444444444444444444444444444444444444444444444444444"
            }),
        )
        .await
        .expect_err("remote origin_peer forwarding forbidden (SEC-10)");
    assert_eq!(err_hop.code, MeshErrorKind::ProxyHopLimit.rpc_error_code());

    // 3. DevServer: live `file.stat` denied by default until inbound-policy.json == Auto.
    let err_dev_file = h
        .call_as(
            &dev_server,
            "file.stat",
            json!({
                "file": {
                    "root": { "root_kind": "project", "slug": "proj-a" },
                    "rel_path": "README.md"
                }
            }),
        )
        .await
        .expect_err("dev_server denied live file.stat by default");
    assert_eq!(
        err_dev_file.code,
        MeshErrorKind::PolicyDenied.rpc_error_code()
    );

    // Enable Auto policy for DevServer -> live `file.stat` on proj-a now succeeds!
    let policy = InboundPolicyConfig {
        default_dev_server: InboundPolicyMode::Auto,
        ..Default::default()
    };
    let policy_path = h.home_dir.join("inbound-policy.json");
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    h.call_as(
        &dev_server,
        "file.stat",
        json!({
            "file": {
                "root": { "root_kind": "project", "slug": "proj-a" },
                "rel_path": "README.md"
            }
        }),
    )
    .await
    .expect("dev_server allowed live file.stat under Auto policy");

    // 4. OwnerDevice: allowed live `file.stat` and UserAgent `artifact.stat` (`SEC-11`).
    h.call_as(
        &owner,
        "artifact.stat",
        json!({ "sha256": pub_ua.artifact.sha256.as_str() }),
    )
    .await
    .expect("unscoped OwnerDevice can stat UserAgent blob");
    h.call_as(
        &owner,
        "file.stat",
        json!({
            "file": {
                "root": { "root_kind": "project", "slug": "proj-a" },
                "rel_path": "README.md"
            }
        }),
    )
    .await
    .expect("OwnerDevice allowed pinned FileRootRef file.stat");

    // 5. DevServer `artifact.list` hides both proj-b AND UserAgent blobs (`SEC-11`).
    let dev_list = h
        .call_as(&dev_server, "artifact.list", json!({}))
        .await
        .expect("dev_server artifact.list");
    let shas: Vec<&str> = dev_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["sha256"].as_str())
        .collect();
    assert!(shas.contains(&pub_a.artifact.sha256.as_str()));
    assert!(!shas.contains(&pub_b.artifact.sha256.as_str()));
    assert!(!shas.contains(&pub_ua.artifact.sha256.as_str()));

    // Verify `Sha256Digest` round-trip sanity.
    assert!(Sha256Digest::is_valid(pub_a.artifact.sha256.as_str()));
}

#[tokio::test]
async fn reviewer_refutation_regressions_all_eight_must_fix() {
    let h = TestHarness::new().await;
    let owner = h
        .init_mesh_and_peer(
            "1111111111111111111111111111111111111111111111111111111111111111",
            NodeTrustTier::OwnerDevice,
            vec![],
        )
        .await;
    let dev_server = h
        .init_mesh_and_peer(
            "2222222222222222222222222222222222222222222222222222222222222222",
            NodeTrustTier::DevServer,
            vec!["proj-a"],
        )
        .await;

    // Enable Auto policy for DevServer so policy checks don't mask authz / SEC-11 checks.
    let policy = InboundPolicyConfig {
        default_dev_server: InboundPolicyMode::Auto,
        ..Default::default()
    };
    let policy_path = h.home_dir.join("inbound-policy.json");
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // MUST-FIX #1: Path traversal via unvalidated ScopeId on card.post / card.list / card.promote / card.cite.
    for bad_scope in ["/tmp/pwned-epsilon", "../../swarms/victim", "../escape"] {
        let err = h
            .call_local(
                "card.post",
                json!({
                    "scope_id": bad_scope,
                    "from": "attacker",
                    "kind": {
                        "kind": "artifact",
                        "title": "bad",
                        "media_type": "text/plain",
                        "preview": "x"
                    }
                }),
            )
            .await
            .expect_err("traversal scope_id must fail closed on card.post");
        assert_eq!(err.code, epsilon_proto::RpcError::INVALID_PARAMS);

        let err = h
            .call_local("card.list", json!({ "scope_id": bad_scope }))
            .await
            .expect_err("traversal scope_id must fail closed on card.list");
        assert_eq!(err.code, epsilon_proto::RpcError::INVALID_PARAMS);
    }

    // MUST-FIX #2: attach_to_session SEC-11 & allowed_projects bypass on card.post.
    let sw_a_id = "sw-a".to_owned();
    let _ = h
        .call_local(
            "swarm.create",
            json!({
                "swarm_id": sw_a_id,
                "title": "sw-a",
                "base_repo_path": h.repo_a.to_string_lossy(),
                "project": "proj-a"
            }),
        )
        .await
        .expect("swarm.create proj-a");

    let sess_b = h
        .call_local(
            "session.create",
            json!({ "workspace_path": h._repo_b.to_string_lossy() }),
        )
        .await
        .expect("session.create proj-b");
    let sess_b_id = sess_b["session_id"].as_str().unwrap().to_owned();

    let err = h
        .call_as(
            &dev_server,
            "card.post",
            json!({
                "scope_id": sw_a_id,
                "from": "dev-peer",
                "attach_to_session": sess_b_id,
                "kind": {
                    "kind": "artifact",
                    "title": "cross-proj attach",
                    "media_type": "text/plain",
                    "preview": "nope"
                }
            }),
        )
        .await
        .expect_err("DevServer scoped to proj-a must be denied attaching card to proj-b session");
    assert_eq!(err.code, MeshErrorKind::AuthDenied.rpc_error_code());

    // MUST-FIX #3: Unscoped OwnerDevice can complete artifact.put_begin -> put_chunk for UserAgent blob.
    let begin_ua = h
        .call_as(
            &owner,
            "artifact.put_begin",
            json!({
                "filename": "ua-stream.txt",
                "provenance": { "scope_id": USER_AGENT_SCOPE_ID }
            }),
        )
        .await
        .expect("unscoped OwnerDevice put_begin for UserAgent");
    let ua_upload_id = begin_ua["upload_id"].as_str().unwrap().to_owned();
    let chunk_ua = h
        .call_as(
            &owner,
            "artifact.put_chunk",
            json!({
                "upload_id": ua_upload_id,
                "offset": 0,
                "data_b64": BASE64_STANDARD.encode(b"owner private stream"),
                "eof": true
            }),
        )
        .await
        .expect("unscoped OwnerDevice put_chunk for UserAgent must succeed");
    let ua_sha = chunk_ua["published"]["artifact"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    // MUST-FIX #4: Tier 2 secret content scan on small/boundary-straddling Bytes slice in file.read.
    fs::write(
        h.repo_a.join("notes.txt"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdefghijklmnop\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    let err = h
        .call_local(
            "file.read",
            json!({
                "file": {
                    "root": { "root_kind": "project", "slug": "proj-a" },
                    "rel_path": "notes.txt"
                },
                "slice": { "slice_kind": "bytes", "offset": 0, "max_bytes": 16 }
            }),
        )
        .await
        .expect_err(
            "16-byte slice of secret-bearing file must fail closed with SECRET_CONTENT_DETECTED",
        );
    assert_eq!(err.code, epsilon_daemon::error_codes::SECURITY_DENIED);
    assert!(err.message.contains("SECRET_CONTENT_DETECTED"));

    // Also test a secret located beyond the 64 KiB header prefix, split right across the slice boundary.
    let mut big_secret = vec![b'a'; 70_000];
    big_secret.extend_from_slice(
        concat!("\n", "ghp_", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\n").as_bytes(),
    );
    fs::write(h.repo_a.join("big_notes.txt"), &big_secret).unwrap();
    let err = h
        .call_local(
            "file.read",
            json!({
                "file": {
                    "root": { "root_kind": "project", "slug": "proj-a" },
                    "rel_path": "big_notes.txt"
                },
                "slice": { "slice_kind": "bytes", "offset": 70_001, "max_bytes": 10 }
            }),
        )
        .await
        .expect_err("boundary-straddling slice beyond 64 KiB must fail closed via overlap scan");
    assert_eq!(err.code, epsilon_daemon::error_codes::SECURITY_DENIED);
    assert!(err.message.contains("SECRET_CONTENT_DETECTED"));

    // MUST-FIX #5: Hardlink (`st_nlink > 1`) bypass rejected in file.diff.
    #[cfg(unix)]
    {
        let decoy = h.home_dir.join("outside_secret_file.txt");
        fs::write(&decoy, "sensitive non-pem data\n").unwrap();
        let readme_path = h.repo_a.join("README.md");
        fs::remove_file(&readme_path).unwrap();
        fs::hard_link(&decoy, &readme_path).unwrap();
        let err = h
            .call_local(
                "file.diff",
                json!({
                    "file": {
                        "root": { "root_kind": "project", "slug": "proj-a" },
                        "rel_path": "README.md"
                    }
                }),
            )
            .await
            .expect_err("hardlinked file in working tree must be rejected by file.diff");
        assert_eq!(err.code, epsilon_daemon::error_codes::SECURITY_DENIED);
        assert!(err.message.contains("st_nlink"));
        // Restore README.md for hygiene.
        fs::remove_file(&readme_path).unwrap();
        fs::write(&readme_path, "restored\n").unwrap();
    }

    // MUST-FIX #6: Uniform anti-oracle error on artifact.pin across missing / UserAgent / proj-b.
    let pub_b: ArtifactPublishResponse = serde_json::from_value(
        h.call_local(
            "artifact.publish",
            json!({
                "filename": "b.txt",
                "source": { "source_kind": "inline_base64", "data_b64": BASE64_STANDARD.encode(b"secret-proj-b") },
                "provenance": { "project": "proj-b" }
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let missing_sha = "f".repeat(64);
    let err_missing = h
        .call_as(
            &dev_server,
            "artifact.pin",
            json!({ "sha256": missing_sha }),
        )
        .await
        .expect_err("missing sha pin denied");
    let err_ua = h
        .call_as(&dev_server, "artifact.pin", json!({ "sha256": ua_sha }))
        .await
        .expect_err("UserAgent sha pin denied");
    let err_b = h
        .call_as(
            &dev_server,
            "artifact.pin",
            json!({ "sha256": pub_b.artifact.sha256.as_str() }),
        )
        .await
        .expect_err("proj-b sha pin denied");
    assert_eq!(err_missing.code, MeshErrorKind::AuthDenied.rpc_error_code());
    assert_eq!(err_ua.code, MeshErrorKind::AuthDenied.rpc_error_code());
    assert_eq!(err_b.code, MeshErrorKind::AuthDenied.rpc_error_code());
    assert!(!err_ua.message.contains("UserAgent"));
    assert!(!err_b.message.contains("proj-b"));
    assert_eq!(
        err_missing.message.replace(&missing_sha, "<SHA>"),
        err_ua.message.replace(&ua_sha, "<SHA>")
    );
    assert_eq!(
        err_missing.message.replace(&missing_sha, "<SHA>"),
        err_b
            .message
            .replace(pub_b.artifact.sha256.as_str(), "<SHA>")
    );

    // MUST-FIX #7: CAS dedup with ArtifactRetention::Pinned upgrades retention & survives GC.
    let dedup_payload = BASE64_STANDARD.encode(b"dedup-then-pin-payload");
    let first: ArtifactPublishResponse = serde_json::from_value(
        h.call_local(
            "artifact.publish",
            json!({
                "filename": "report.txt",
                "source": { "source_kind": "inline_base64", "data_b64": dedup_payload },
                "retention": { "policy": "reachable" },
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let second: ArtifactPublishResponse = serde_json::from_value(
        h.call_local(
            "artifact.publish",
            json!({
                "filename": "report.txt",
                "source": { "source_kind": "inline_base64", "data_b64": dedup_payload },
                "retention": { "policy": "pinned" },
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(second.deduplicated);
    assert_eq!(first.artifact.sha256, second.artifact.sha256);
    assert!(matches!(
        second.meta.retention,
        epsilon_proto::ArtifactRetention::Pinned { .. }
    ));
    h.clock.advance(20 * 60 * 1000);
    let _ = h
        .call_local("artifact.gc", json!({ "dry_run": false }))
        .await
        .expect("artifact.gc");
    h.call_local(
        "artifact.stat",
        json!({ "sha256": second.artifact.sha256.as_str() }),
    )
    .await
    .expect("dedup-upgraded pinned blob must survive GC");

    // MUST-FIX #8: Daemon InlineBase64 & artifact.put_begin reject Tier 0/1 secret filenames (`.env`).
    let err_inline = h
        .call_local(
            "artifact.publish",
            json!({
                "filename": ".env",
                "source": { "source_kind": "inline_base64", "data_b64": BASE64_STANDARD.encode(b"DATABASE_PASSWORD=supersecret\n") },
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .expect_err("InlineBase64 with .env filename must fail closed with SECRET_PATH_DENIED");
    assert_eq!(
        err_inline.code,
        epsilon_daemon::error_codes::SECURITY_DENIED
    );
    assert!(err_inline.message.contains("SECRET_PATH_DENIED"));

    let err_begin = h
        .call_local(
            "artifact.put_begin",
            json!({
                "filename": ".env",
                "provenance": { "project": "proj-a" }
            }),
        )
        .await
        .expect_err(
            "artifact.put_begin with .env filename must fail closed with SECRET_PATH_DENIED",
        );
    assert_eq!(err_begin.code, epsilon_daemon::error_codes::SECURITY_DENIED);
    assert!(err_begin.message.contains("SECRET_PATH_DENIED"));
}
