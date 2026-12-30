//! Deterministic simulation tests for unified File & Artifact Presentation
//! (`epsilon://` URIs, `CardKind::Artifact` v1/v2 canonical signing & `GAP-3` containment,
//! `EntryKind::CardRef` branch isolation & JSONL replay, and `WebUiState` + `render_app_html`
//! determinism across Light & Dark themes; ADR 0011, ADR 0020, ADR 0021).
//!
//! Strictly deterministic: zero `HashMap`/`HashSet`, zero wall-clock reads, zero `thread_rng`.

use std::collections::BTreeMap;

use epsilon_core::bus::{SignatureSigner, SignatureVerifier};
use epsilon_core::session_tree::SessionTree;
use epsilon_proto::{
    ArtifactRef, AssistantPart, BoardEntry, CardKind, CardPayload, CardRefRole, EntryId, EntryKind,
    EpsilonUri, FileAnchor, FilePresentationRef, FileRef, FileRootRef,
    MAX_PRESENTED_FILES_PER_CARD, ModelConfig, PresentationDisposition, PresentedFile, ProjectSlug,
    PromptMode, ScopeId, SessionEntry, SessionId, SessionMeta, Sha256Digest, SwarmId,
    parse_epsilon_uri,
};
use epsilon_sim::{FakeEd25519Signer, FakeEd25519Verifier};
use epsilon_web_ui::{
    ArtifactBoardFilter, ArtifactPreviewMode, ArtifactTabItem, AssistantTurnView,
    PlaintextJsonCodec, QueueTransport, SwarmTab, ThemeMode, TransportKind, TurnArtifactItem,
    UiEvent, WebArtifactFileSummary, WebCardKind, WebCardStatus, WebCardView, WebTranscriptItem,
    WebUiState, WebView, render_app_html, render_artifact_preview_html,
};

const VALID_SHA_A: &str = "8a3f1c2d4e5f061728394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f9";
const VALID_SHA_B: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            write_len_prefixed_str(buf, s);
        }
        None => buf.push(0),
    }
}

fn sample_v2_artifact_kind() -> CardKind {
    CardKind::Artifact {
        title: "Q4 Latency Bundle".to_owned(),
        media_type: "text/markdown".to_owned(),
        path: Some("docs/report.md".to_owned()),
        preview: Some("# Latency Summary".to_owned()),
        reference: Some(FilePresentationRef::artifact(ArtifactRef {
            sha256: Sha256Digest::parse(VALID_SHA_A).unwrap(),
            size_bytes: 4096,
            media_type: "text/markdown".to_owned(),
            filename: "report.md".to_owned(),
            origin_peer: None,
            preview_sha256: None,
            preview_media_type: None,
        })),
        files: vec![PresentedFile {
            title: "Card Source".to_owned(),
            description: Some("Canonical signing lines".to_owned()),
            media_type: "text/x-rust".to_owned(),
            disposition: PresentationDisposition::InlinePreview,
            reference: FilePresentationRef::live(FileRef {
                origin_peer: None,
                node_label: Some("orcrist".to_owned()),
                root: FileRootRef::Project {
                    slug: ProjectSlug::parse("epsilon").unwrap(),
                },
                rel_path: "crates/epsilon-proto/src/card.rs".to_owned(),
                anchor: Some(FileAnchor::LineRange {
                    start_line: 444,
                    end_line: 455,
                    start_col: None,
                    end_col: None,
                }),
                snapshot_hint: None,
            }),
        }],
        source_session_id: Some(SessionId::from("sess-fp-01")),
        source_entry_id: Some(EntryId::from("e-10")),
        pinned: true,
    }
}

// ---------------------------------------------------------------------------
// 1. CardKind::Artifact v1 vs v2 canonical signing (0x05 vs 0x08) & GAP-3
// ---------------------------------------------------------------------------

#[test]
fn card_kind_artifact_v1_vs_v2_canonical_signing_and_gap3_traversal_rejection() {
    let signer = FakeEd25519Signer::from_label("artifact-signer-seed-42");
    let verifier = FakeEd25519Verifier;

    // v1 CardKind::Artifact (zero v2 fields populated) MUST preserve tag 0x05 bit-for-bit.
    let v1 = CardKind::Artifact {
        title: "Legacy Report".to_owned(),
        media_type: "text/markdown".to_owned(),
        path: Some("docs/legacy.md".to_owned()),
        preview: Some("# Legacy".to_owned()),
        reference: None,
        files: Vec::new(),
        source_session_id: None,
        source_entry_id: None,
        pinned: false,
    };
    assert!(v1.validate().is_ok());

    let mut actual_v1 = Vec::new();
    v1.write_canonical_into(&mut actual_v1);
    assert_eq!(actual_v1[0], 0x05, "v1 Artifact MUST use tag 0x05");

    // Bit-for-bit check against historical v1 wire layout: [0x05, title, media_type, opt(path), opt(preview)].
    let mut expected_v1 = Vec::new();
    expected_v1.push(0x05);
    write_len_prefixed_str(&mut expected_v1, "Legacy Report");
    write_len_prefixed_str(&mut expected_v1, "text/markdown");
    write_opt_str(&mut expected_v1, Some("docs/legacy.md"));
    write_opt_str(&mut expected_v1, Some("# Legacy"));
    assert_eq!(
        actual_v1, expected_v1,
        "v1 Artifact canonical bytes MUST match historical v1 encoding bit-for-bit"
    );

    let v1_sig = signer.sign(&actual_v1);
    assert!(
        verifier.verify(&signer.public_key_hex(), &actual_v1, &v1_sig),
        "v1 canonical signature must verify"
    );

    // v2 CardKind::Artifact MUST emit prefix-free tag 0x08 and bind every v2 field under Ed25519.
    let v2 = sample_v2_artifact_kind();
    assert!(v2.validate().is_ok());

    let mut actual_v2 = Vec::new();
    v2.write_canonical_into(&mut actual_v2);
    assert_eq!(actual_v2[0], 0x08, "v2 Artifact MUST emit tag 0x08");
    assert_ne!(actual_v1, actual_v2);

    let payload = CardPayload {
        title: Some("Deliverable".to_owned()),
        parent_card_id: None,
        to: Vec::new(),
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        kind: v2.clone(),
    };
    assert!(payload.validate().is_ok());
    let mut payload_bytes = Vec::new();
    payload.write_canonical_into(&mut payload_bytes);
    let payload_sig = signer.sign(&payload_bytes);
    assert!(
        verifier.verify(&signer.public_key_hex(), &payload_bytes, &payload_sig),
        "v2 CardPayload signature must verify cleanly"
    );

    // Tampering ANY v2 field MUST change canonical bytes and fail signature verification.
    let mut tampered_variants: BTreeMap<&'static str, CardKind> = BTreeMap::new();

    if let CardKind::Artifact {
        title,
        media_type,
        path,
        preview,
        reference,
        files,
        source_session_id,
        source_entry_id,
        pinned,
    } = v2
    {
        // Tamper pinned flag.
        tampered_variants.insert(
            "pinned",
            CardKind::Artifact {
                title: title.clone(),
                media_type: media_type.clone(),
                path: path.clone(),
                preview: preview.clone(),
                reference: reference.clone(),
                files: files.clone(),
                source_session_id: source_session_id.clone(),
                source_entry_id: source_entry_id.clone(),
                pinned: !pinned,
            },
        );
        // Tamper sha256 digest in reference.
        tampered_variants.insert(
            "reference_sha256",
            CardKind::Artifact {
                title: title.clone(),
                media_type: media_type.clone(),
                path: path.clone(),
                preview: preview.clone(),
                reference: Some(FilePresentationRef::artifact(ArtifactRef {
                    sha256: Sha256Digest::parse(VALID_SHA_B).unwrap(),
                    size_bytes: 4096,
                    media_type: "text/markdown".to_owned(),
                    filename: "report.md".to_owned(),
                    origin_peer: None,
                    preview_sha256: None,
                    preview_media_type: None,
                })),
                files: files.clone(),
                source_session_id: source_session_id.clone(),
                source_entry_id: source_entry_id.clone(),
                pinned,
            },
        );
        // Tamper files[0].disposition.
        let mut files_tampered = files.clone();
        files_tampered[0].disposition = PresentationDisposition::Download;
        tampered_variants.insert(
            "files_disposition",
            CardKind::Artifact {
                title: title.clone(),
                media_type: media_type.clone(),
                path: path.clone(),
                preview: preview.clone(),
                reference: reference.clone(),
                files: files_tampered,
                source_session_id: source_session_id.clone(),
                source_entry_id: source_entry_id.clone(),
                pinned,
            },
        );
        // Tamper source_session_id.
        tampered_variants.insert(
            "source_session_id",
            CardKind::Artifact {
                title: title.clone(),
                media_type: media_type.clone(),
                path: path.clone(),
                preview: preview.clone(),
                reference: reference.clone(),
                files: files.clone(),
                source_session_id: Some(SessionId::from("sess-tampered")),
                source_entry_id: source_entry_id.clone(),
                pinned,
            },
        );
        // Tamper source_entry_id.
        tampered_variants.insert(
            "source_entry_id",
            CardKind::Artifact {
                title,
                media_type,
                path,
                preview,
                reference,
                files,
                source_session_id,
                source_entry_id: Some(EntryId::from("e-tampered")),
                pinned,
            },
        );
    }

    for (label, tampered_kind) in tampered_variants {
        let tampered_payload = CardPayload {
            title: Some("Deliverable".to_owned()),
            parent_card_id: None,
            to: Vec::new(),
            expires_at_ms: None,
            dedup_key: None,
            reply_to_member: None,
            kind: tampered_kind,
        };
        let mut tampered_bytes = Vec::new();
        tampered_payload.write_canonical_into(&mut tampered_bytes);
        assert_ne!(
            tampered_bytes, payload_bytes,
            "tampering '{label}' MUST alter canonical bytes"
        );
        assert!(
            !verifier.verify(&signer.public_key_hex(), &tampered_bytes, &payload_sig),
            "signature verification MUST fail closed when '{label}' is tampered"
        );
    }

    // GAP-3: CardKind::validate MUST fail closed on path traversal, absolute paths, backslashes,
    // NUL/control bytes, BiDi spoofing characters, and Windows reserved device names.
    let gap3_bad_paths = [
        "../etc/passwd",
        "a/../.git/config",
        "../.env",
        "/abs/path",
        "a\\b",
        "C:secret.txt",
        "foo\0bar",
        "foo\nbar",
        "bidi\u{202E}txt.rs",
        "iso\u{2066}spoof.rs",
        "zwsp\u{200B}file.rs",
        "bom\u{FEFF}file.rs",
        "dir/CON.txt",
        "NUL",
        "lpt1",
        "-leading-dash.txt",
        "trailing.",
        "trailing ",
        "a//b",
        "a/./b",
    ];
    for bad in gap3_bad_paths {
        let evil_card = CardKind::Artifact {
            title: "Evil".to_owned(),
            media_type: "text/plain".to_owned(),
            path: Some(bad.to_owned()),
            preview: None,
            reference: None,
            files: Vec::new(),
            source_session_id: None,
            source_entry_id: None,
            pinned: false,
        };
        assert!(
            evil_card.validate().is_err(),
            "GAP-3: expected CardKind::validate to reject path '{bad}'"
        );

        let evil_file_ref = CardKind::Artifact {
            title: "Evil FileRef".to_owned(),
            media_type: "text/plain".to_owned(),
            path: None,
            preview: None,
            reference: Some(FilePresentationRef::live(FileRef {
                origin_peer: None,
                node_label: None,
                root: FileRootRef::Project {
                    slug: ProjectSlug::parse("epsilon").unwrap(),
                },
                rel_path: bad.to_owned(),
                anchor: None,
                snapshot_hint: None,
            })),
            files: Vec::new(),
            source_session_id: None,
            source_entry_id: None,
            pinned: false,
        };
        assert!(
            evil_file_ref.validate().is_err(),
            "GAP-3: expected FileRef inside CardKind::Artifact to reject rel_path '{bad}'"
        );
    }

    // Exceeding MAX_PRESENTED_FILES_PER_CARD MUST fail closed.
    let too_many_files: Vec<PresentedFile> = (0..=MAX_PRESENTED_FILES_PER_CARD)
        .map(|i| PresentedFile {
            title: format!("file_{i}.txt"),
            description: None,
            media_type: "text/plain".to_owned(),
            disposition: PresentationDisposition::Link,
            reference: FilePresentationRef::artifact(ArtifactRef {
                sha256: Sha256Digest::parse(VALID_SHA_A).unwrap(),
                size_bytes: 16,
                media_type: "text/plain".to_owned(),
                filename: format!("file_{i}.txt"),
                origin_peer: None,
                preview_sha256: None,
                preview_media_type: None,
            }),
        })
        .collect();
    let oversized = CardKind::Artifact {
        title: "Too many files".to_owned(),
        media_type: "text/plain".to_owned(),
        path: None,
        preview: None,
        reference: None,
        files: too_many_files,
        source_session_id: None,
        source_entry_id: None,
        pinned: false,
    };
    assert!(oversized.validate().is_err());
}

// ---------------------------------------------------------------------------
// 2. EntryKind::CardRef branch isolation (active_branch()) & JSONL replay
// ---------------------------------------------------------------------------

#[test]
fn entry_kind_card_ref_branch_isolation_and_jsonl_replay_determinism() {
    let sid = SessionId::from("sess-branch-iso-01");
    let scope_a = ScopeId::new("sess-branch-iso-01").unwrap();
    let scope_b = ScopeId::new("swarm-branch-b").unwrap();

    let mut tree = SessionTree::new();
    let root_id = EntryId::from("e0");
    let shared_user_id = EntryId::from("e1");
    let branch_a_turn_id = EntryId::from("e2a");
    let branch_a_card_id = EntryId::from("e3a");
    let branch_b_turn_id = EntryId::from("e2b");
    let branch_b_card_id = EntryId::from("e3b");

    tree.append(SessionEntry {
        id: root_id.clone(),
        parent_id: None,
        ts_ms: 1_000,
        idempotency_key: None,
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id: sid,
            project_key: "epsilon".to_owned(),
            workspace_path: "/workspace/epsilon".to_owned(),
            title: Some("Branch Isolation Sim".to_owned()),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1_000,
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: Default::default(),
        }),
    })
    .unwrap();

    tree.append(SessionEntry {
        id: shared_user_id.clone(),
        parent_id: Some(root_id),
        ts_ms: 1_001,
        idempotency_key: None,
        kind: EntryKind::UserMessage {
            text: "Compare two designs".to_owned(),
            mode: PromptMode::Normal,

            from: None,
            delegated_by: None,
        },
    })
    .unwrap();

    // Branch A: AssistantTurn + EntryKind::CardRef for art_branch_a
    tree.append(SessionEntry {
        id: branch_a_turn_id.clone(),
        parent_id: Some(shared_user_id.clone()),
        ts_ms: 1_002,
        idempotency_key: None,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: "Design A report attached.".to_owned(),
                thought_signature: None,
            }],
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        },
    })
    .unwrap();

    tree.append(SessionEntry {
        id: branch_a_card_id.clone(),
        parent_id: Some(branch_a_turn_id),
        ts_ms: 1_003,
        idempotency_key: Some("idem-card-a".to_owned()),
        kind: EntryKind::CardRef {
            scope_id: scope_a.clone(),
            card_id: "art_branch_a".to_owned(),
            role: CardRefRole::Produced,
            tool_call_id: Some("call-show-a".to_owned()),
            title: Some("design_a.md".to_owned()),
            media_type: Some("text/markdown".to_owned()),
            file_count: Some(2),
        },
    })
    .unwrap();

    // Fork Branch B off `shared_user_id` with its own EntryKind::CardRef.
    tree.switch_branch(&shared_user_id).unwrap();
    tree.append(SessionEntry {
        id: branch_b_turn_id.clone(),
        parent_id: Some(shared_user_id),
        ts_ms: 1_004,
        idempotency_key: None,
        kind: EntryKind::AssistantTurn {
            parts: vec![AssistantPart::Text {
                text: "Design B patch attached.".to_owned(),
                thought_signature: None,
            }],
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        },
    })
    .unwrap();

    tree.append(SessionEntry {
        id: branch_b_card_id.clone(),
        parent_id: Some(branch_b_turn_id),
        ts_ms: 1_005,
        idempotency_key: Some("idem-card-b".to_owned()),
        kind: EntryKind::CardRef {
            scope_id: scope_b.clone(),
            card_id: "art_branch_b".to_owned(),
            role: CardRefRole::Cited,
            tool_call_id: Some("call-show-b".to_owned()),
            title: Some("design_b.diff".to_owned()),
            media_type: Some("text/x-diff".to_owned()),
            file_count: Some(1),
        },
    })
    .unwrap();

    // Active head is on Branch B -> must contain ONLY art_branch_b.
    let branch_b_refs: Vec<&str> = tree
        .active_branch()
        .unwrap()
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::CardRef { card_id, .. } => Some(card_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(branch_b_refs, vec!["art_branch_b"]);

    // Switch to Branch A -> must contain ONLY art_branch_a.
    tree.switch_branch(&branch_a_card_id).unwrap();
    let branch_a_refs: Vec<&str> = tree
        .active_branch()
        .unwrap()
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::CardRef { card_id, .. } => Some(card_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(branch_a_refs, vec!["art_branch_a"]);

    // JSONL deterministic serialization & replay preserves every CardRef field on both branches.
    let jsonl = tree.to_jsonl().expect("serialize tree to jsonl");
    let mut replayed = SessionTree::from_jsonl(&jsonl).expect("replay tree from jsonl");
    assert_eq!(
        replayed.to_jsonl().unwrap(),
        jsonl,
        "JSONL replay MUST be byte-for-byte deterministic"
    );

    replayed.switch_branch(&branch_a_card_id).unwrap();
    let replayed_a = replayed
        .active_branch()
        .unwrap()
        .into_iter()
        .find(|e| e.id == branch_a_card_id)
        .expect("branch A CardRef present after replay");
    assert_eq!(
        replayed_a.kind,
        EntryKind::CardRef {
            scope_id: scope_a,
            card_id: "art_branch_a".to_owned(),
            role: CardRefRole::Produced,
            tool_call_id: Some("call-show-a".to_owned()),
            title: Some("design_a.md".to_owned()),
            media_type: Some("text/markdown".to_owned()),
            file_count: Some(2),
        }
    );

    replayed.switch_branch(&branch_b_card_id).unwrap();
    let replayed_b = replayed
        .active_branch()
        .unwrap()
        .into_iter()
        .find(|e| e.id == branch_b_card_id)
        .expect("branch B CardRef present after replay");
    assert_eq!(
        replayed_b.kind,
        EntryKind::CardRef {
            scope_id: scope_b,
            card_id: "art_branch_b".to_owned(),
            role: CardRefRole::Cited,
            tool_call_id: Some("call-show-b".to_owned()),
            title: Some("design_b.diff".to_owned()),
            media_type: Some("text/x-diff".to_owned()),
            file_count: Some(1),
        }
    );
}

// ---------------------------------------------------------------------------
// 3. parse_epsilon_uri RFC 3986 validation & anti-spoofing canonical labels
// ---------------------------------------------------------------------------

#[test]
fn parse_epsilon_uri_rfc3986_validation_and_anti_spoofing_labels() {
    let oid40 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
    let oid64 = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2a1b2c3d4e5f6a1b2c3d4e5f6";

    let u_art = parse_epsilon_uri("epsilon://artifact/art_7f3a9c21").unwrap();
    assert_eq!(u_art.to_canonical_uri(), "epsilon://artifact/art_7f3a9c21");
    assert_eq!(u_art.canonical_display_label(), "art_7f3a9c21");

    let u_bundle = parse_epsilon_uri("epsilon://artifact/art_7f3a9c21/2#L10-L25").unwrap();
    assert_eq!(
        u_bundle,
        EpsilonUri::Artifact {
            card_id: "art_7f3a9c21".to_owned(),
            item_idx: Some(2),
            scope_id: None,
            anchor: Some(FileAnchor::LineRange {
                start_line: 10,
                end_line: 25,
                start_col: None,
                end_col: None,
            }),
        }
    );
    assert_eq!(u_bundle.canonical_display_label(), "art_7f3a9c21/2:10-25");

    let u_scoped =
        parse_epsilon_uri("epsilon://artifact/art_7f3a9c21/1?scope=swarm-alpha#L42").unwrap();
    assert_eq!(
        u_scoped.to_canonical_uri(),
        "epsilon://artifact/art_7f3a9c21/1?scope=swarm-alpha#L42"
    );
    assert_eq!(u_scoped.canonical_display_label(), "art_7f3a9c21/1:42");

    let u_ws =
        parse_epsilon_uri("epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455").unwrap();
    assert_eq!(
        u_ws.canonical_display_label(),
        "crates/epsilon-proto/src/card.rs:444-455"
    );

    let u_ws_rev40 = parse_epsilon_uri(&format!(
        "epsilon://ws/crates/epsilon-proto/src/card.rs?rev={oid40}#L444-L455"
    ))
    .unwrap();
    assert_eq!(
        u_ws_rev40.canonical_display_label(),
        "crates/epsilon-proto/src/card.rs:444-455"
    );

    let u_ws_rev64 = parse_epsilon_uri(&format!("epsilon://ws/README.md?rev={oid64}")).unwrap();
    assert_eq!(u_ws_rev64.canonical_display_label(), "README.md");

    // Percent-encoded valid segment (e.g. space `%20`) decodes once to canonical display label.
    let u_pct = parse_epsilon_uri("epsilon://ws/docs/Q4%20Report.md#L1-L10").unwrap();
    assert_eq!(u_pct.canonical_display_label(), "docs/Q4 Report.md:1-10");

    // Anti-spoofing: canonical_display_label ALWAYS reflects the validated target path/ID,
    // resisting attempts to disguise `[README.md](epsilon://ws/secrets/config.yaml)`.
    let u_target = parse_epsilon_uri("epsilon://ws/secrets/config.yaml#L1").unwrap();
    assert_eq!(u_target.canonical_display_label(), "secrets/config.yaml:1");
    assert_ne!(u_target.canonical_display_label(), "README.md");

    // Fail-closed rejection of invalid, traversal, scheme-confusion, and spoofing URIs.
    let rejected = [
        "epsilon://ws/../etc/passwd",
        "epsilon://ws/a/../.env",
        "epsilon://ws//etc/passwd",
        "epsilon://ws/a\\b",
        "epsilon://ws/a%2Fb",
        "epsilon://ws/a%2fb",
        "epsilon://ws/a%5Cb",
        "epsilon://ws/a%5cb",
        "epsilon://ws/a%00b",
        "epsilon://ws/a%ZZb",
        "epsilon://ws/bidi\u{202E}txt.rs",
        "epsilon://ws/zwsp\u{200B}a.rs",
        "epsilon://ws/null\0byte.rs",
        "epsilon://ws/ctrl\nline.rs",
        "epsilon://ws/CON.txt",
        "epsilon://artifact/bad/0",
        "epsilon://artifact/art_1/33",
        "epsilon://artifact/art_1/01",
        "epsilon://artifact/art_1/1/extra",
        "epsilon://artifact/../evil",
        "epsilon://artifact/",
        "epsilon://artifact/art_1?scope=sw1&scope=sw2",
        "epsilon://artifact/art_1?unknown=1",
        "epsilon://ws/src/main.rs#L10?rev=a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        "epsilon://ws/src/main.rs?rev=A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2",
        "epsilon://ws/src/main.rs?rev=short",
        "epsilon://ws/src/main.rs#L0",
        "epsilon://ws/src/main.rs#L25-L10",
        "epsilon://ws/src/main.rs#L10#L20",
        "epsilon://unknown/src/main.rs",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://example.com/report.md",
        "EPSILON://ws/README.md",
    ];
    for bad in rejected {
        assert!(
            parse_epsilon_uri(bad).is_err(),
            "expected parse_epsilon_uri to reject '{bad}'"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. WebUiState + render_app_html deterministic state, themes & XSS safety
// ---------------------------------------------------------------------------

/// Reusable helper builder for Turn Artifact Strip items (ready for post-merge DOM assertions).
fn build_turn_artifact_items() -> Vec<TurnArtifactItem> {
    vec![
        TurnArtifactItem {
            card_id: "art_8a3f1c2d".to_owned(),
            scope_id: "sess-webui-01".to_owned(),
            title: "Q4 Latency Report".to_owned(),
            media_type: "text/markdown".to_owned(),
            filename: "report.md".to_owned(),
            file_count: 2,
            is_snapshot: true,
            node_label: Some("orcrist".to_owned()),
            short_sha: Some("8a3f1c".to_owned()),
            uri: "epsilon://artifact/art_8a3f1c2d".to_owned(),
            tool_call_id: Some("call-1".to_owned()),
            entry_id: Some("e-10".to_owned()),
        },
        TurnArtifactItem {
            card_id: "art_live_card".to_owned(),
            scope_id: "sess-webui-01".to_owned(),
            title: "card.rs".to_owned(),
            media_type: "text/x-rust".to_owned(),
            filename: "card.rs".to_owned(),
            file_count: 1,
            is_snapshot: false,
            node_label: None,
            short_sha: None,
            uri: "epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455".to_owned(),
            tool_call_id: None,
            entry_id: Some("e-11".to_owned()),
        },
    ]
}

/// Reusable helper builder for Swarm Board `WebCardKind::Artifact` cards.
fn build_board_artifact_card() -> WebCardView {
    WebCardView {
        card_id: "art_board_01".to_owned(),
        parent_card_id: None,
        thread_id: None,
        swarm_id: Some(SwarmId::from("swarm-fp-sim")),
        peer_id: None,
        node_label: Some("orcrist".to_owned()),
        author: "eng-worker".to_owned(),
        delegated_by: None,
        title: "Board Artifact <script>alert('xss')</script>".to_owned(),
        status: WebCardStatus::Open,
        kind: WebCardKind::Artifact {
            artifact_kind: "text/markdown".to_owned(),
            preview: "# Report\n<script>alert('preview_xss')</script>".to_owned(),
            path: Some("docs/report.md".to_owned()),
            files: vec![WebArtifactFileSummary {
                title: "report.md".to_owned(),
                filename: "report.md".to_owned(),
                media_type: "text/markdown".to_owned(),
                size_bytes: Some(4096),
                sha256: Some(VALID_SHA_A.to_owned()),
                rel_path: Some("docs/report.md".to_owned()),
                is_snapshot: true,
                node_label: Some("orcrist".to_owned()),
                line_start: None,
                line_end: None,
            }],
            is_snapshot: true,
            short_sha: Some("8a3f1c".to_owned()),
            node_label: Some("orcrist".to_owned()),
            pinned: true,
        },
        response_summary: None,
        created_at_ms: 1_700_000_000_000,
        updated_at_ms: 1_700_000_000_500,
    }
}

/// Reusable helper builder for Slide-Over Artifact Drawer tabs.
fn build_drawer_tabs() -> Vec<ArtifactTabItem> {
    vec![
        ArtifactTabItem {
            title: "report.md".to_owned(),
            filename: "report.md".to_owned(),
            media_type: "text/markdown".to_owned(),
            size_bytes: Some(4096),
            sha256: Some(VALID_SHA_A.to_owned()),
            rel_path: Some("docs/report.md".to_owned()),
            node_label: Some("orcrist".to_owned()),
            is_snapshot: true,
            line_start: None,
            line_end: None,
            preview_url: None,
            download_url: None,
            raw_url: None,
        },
        ArtifactTabItem {
            title: "card.rs".to_owned(),
            filename: "card.rs".to_owned(),
            media_type: "text/x-rust".to_owned(),
            size_bytes: Some(12_800),
            sha256: None,
            rel_path: Some("crates/epsilon-proto/src/card.rs".to_owned()),
            node_label: Some("orcrist".to_owned()),
            is_snapshot: false,
            line_start: Some(444),
            line_end: Some(455),
            preview_url: None,
            download_url: None,
            raw_url: None,
        },
    ]
}

fn build_populated_web_ui_state(theme: ThemeMode) -> WebUiState {
    let mut state = WebUiState::new();
    state.theme = theme;
    state.active_view = WebView::Swarm;
    state.active_session_id = Some(SessionId::from("sess-webui-01"));
    state.turn_artifacts = build_turn_artifact_items();
    state.board_cards.push(build_board_artifact_card());
    state.board_cards.push(WebCardView {
        card_id: "art_8a3f1c2d".to_owned(),
        parent_card_id: None,
        thread_id: None,
        swarm_id: Some(SwarmId::from("swarm-fp-sim")),
        peer_id: None,
        node_label: Some("orcrist".to_owned()),
        author: "eng-worker".to_owned(),
        delegated_by: None,
        title: "Q4 Latency Report".to_owned(),
        status: WebCardStatus::Open,
        kind: WebCardKind::Artifact {
            artifact_kind: "text/markdown".to_owned(),
            preview: "# Safe Heading".to_owned(),
            path: Some("docs/report.md".to_owned()),
            files: vec![
                WebArtifactFileSummary {
                    title: "report.md".to_owned(),
                    filename: "report.md".to_owned(),
                    media_type: "text/markdown".to_owned(),
                    size_bytes: Some(4096),
                    sha256: Some(VALID_SHA_A.to_owned()),
                    rel_path: Some("docs/report.md".to_owned()),
                    is_snapshot: true,
                    node_label: Some("orcrist".to_owned()),
                    line_start: None,
                    line_end: None,
                },
                WebArtifactFileSummary {
                    title: "card.rs".to_owned(),
                    filename: "card.rs".to_owned(),
                    media_type: "text/x-rust".to_owned(),
                    size_bytes: Some(12_800),
                    sha256: None,
                    rel_path: Some("crates/epsilon-proto/src/card.rs".to_owned()),
                    is_snapshot: false,
                    node_label: Some("orcrist".to_owned()),
                    line_start: Some(444),
                    line_end: Some(455),
                },
            ],
            is_snapshot: true,
            short_sha: Some("a1b2c3".to_owned()),
            node_label: Some("orcrist".to_owned()),
            pinned: false,
        },
        response_summary: None,
        created_at_ms: 1_700_000_000_500,
        updated_at_ms: 1_700_000_000_500,
    });
    state.artifact_drawer.tabs = build_drawer_tabs();
    state.artifact_drawer.content_text =
        Some("# Safe Heading\n<script>alert('drawer_xss')</script>\nBody text.".to_owned());
    state
}

#[test]
fn web_ui_state_and_render_app_html_deterministic_themes_and_xss_safety() {
    let mut transport = QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);
    let mut state = build_populated_web_ui_state(ThemeMode::Dark);

    // 1. OpenFileRef transitions drawer open + loading.
    state.handle_ui_event(
        UiEvent::OpenFileRef {
            uri: "epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455".to_owned(),
            title: Some("card.rs:444-455".to_owned()),
        },
        &mut transport,
    );
    assert!(state.artifact_drawer.open);
    assert_eq!(
        state.artifact_drawer.uri.as_deref(),
        Some("epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455")
    );
    assert_eq!(state.artifact_drawer.title, "card.rs:444-455");
    assert!(state.artifact_drawer.loading);
    assert!(state.artifact_drawer.error.is_none());

    // 2. OpenArtifactCard selects card + scope + initial tab.
    state.handle_ui_event(
        UiEvent::OpenArtifactCard {
            card_id: "art_8a3f1c2d".to_owned(),
            scope_id: Some("swarm-fp-sim".to_owned()),
            item_idx: Some(0),
        },
        &mut transport,
    );
    assert!(state.artifact_drawer.open);
    assert_eq!(
        state.artifact_drawer.card_id.as_deref(),
        Some("art_8a3f1c2d")
    );
    assert_eq!(
        state.artifact_drawer.scope_id.as_deref(),
        Some("swarm-fp-sim")
    );
    assert_eq!(state.artifact_drawer.active_tab, 0);

    // 3. SelectArtifactTab validates bounds cleanly.
    state.handle_ui_event(UiEvent::SelectArtifactTab { index: 1 }, &mut transport);
    assert_eq!(state.artifact_drawer.active_tab, 1);
    assert_eq!(
        state.artifact_drawer.active_item().unwrap().copyable_path(),
        "orcrist:crates/epsilon-proto/src/card.rs:L444-L455"
    );
    assert_eq!(
        state
            .artifact_drawer
            .active_item()
            .unwrap()
            .provenance_badge(),
        "orcrist · live"
    );
    state.handle_ui_event(UiEvent::SelectArtifactTab { index: 99 }, &mut transport);
    assert_eq!(
        state.artifact_drawer.active_tab, 1,
        "out-of-range tab index must be ignored"
    );

    // 4. SetArtifactPreviewMode transitions cleanly across all 4 modes.
    for (raw, expected) in [
        ("source", ArtifactPreviewMode::Source),
        ("sandboxed_static", ArtifactPreviewMode::SandboxedStatic),
        (
            "sandboxed_interactive",
            ArtifactPreviewMode::SandboxedInteractive,
        ),
        ("rendered", ArtifactPreviewMode::Rendered),
    ] {
        state.handle_ui_event(
            UiEvent::SetArtifactPreviewMode {
                mode: raw.to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.artifact_drawer.mode, expected);
    }

    // 5. SetBoardArtifactFilter transitions cleanly across All / OpenCards / Artifacts.
    for (raw, expected) in [
        ("artifacts", ArtifactBoardFilter::Artifacts),
        ("open_cards", ArtifactBoardFilter::OpenCards),
        ("all", ArtifactBoardFilter::All),
    ] {
        state.handle_ui_event(
            UiEvent::SetBoardArtifactFilter {
                filter: raw.to_owned(),
            },
            &mut transport,
        );
        assert_eq!(state.board_artifact_filter, expected);
    }

    // 6. Deterministic render_app_html in BOTH Dark and Light themes with zero raw XSS.
    state.theme = ThemeMode::Dark;
    let dark_html_1 = render_app_html(&state);
    let dark_html_2 = render_app_html(&state);
    assert_eq!(
        dark_html_1, dark_html_2,
        "Dark theme render_app_html MUST be byte-for-byte deterministic"
    );
    assert!(
        dark_html_1.contains("theme-dark"),
        "Dark theme HTML must include theme-dark class"
    );
    assert!(
        !dark_html_1.contains("<script>"),
        "Dark theme HTML MUST NOT contain unescaped <script> tags"
    );

    state.theme = ThemeMode::Light;
    let light_html_1 = render_app_html(&state);
    let light_html_2 = render_app_html(&state);
    assert_eq!(
        light_html_1, light_html_2,
        "Light theme render_app_html MUST be byte-for-byte deterministic"
    );
    assert!(
        light_html_1.contains("theme-light"),
        "Light theme HTML must include theme-light class"
    );
    assert_ne!(dark_html_1, light_html_1);
    assert!(
        !light_html_1.contains("<script>"),
        "Light theme HTML MUST NOT contain unescaped <script> tags"
    );

    // Also verify Tier-A preview renderer escapes hostile <script> deterministically.
    let preview_a = render_artifact_preview_html(
        "text/markdown",
        "report.md",
        "# Safe\n<script>alert(1)</script>",
        None,
    );
    let preview_b = render_artifact_preview_html(
        "text/markdown",
        "report.md",
        "# Safe\n<script>alert(1)</script>",
        None,
    );
    assert_eq!(preview_a, preview_b);
    assert!(!preview_a.contains("<script>"));

    // 7. CloseArtifactDrawer closes drawer and clears loading cleanly.
    state.handle_ui_event(UiEvent::CloseArtifactDrawer, &mut transport);
    assert!(!state.artifact_drawer.open);
    assert!(!state.artifact_drawer.loading);
}

#[test]
fn web_ui_end_to_end_strip_chronological_board_and_sandboxed_drawer_light_and_dark() {
    let mut transport = QueueTransport::new(TransportKind::LocalWebSocket, PlaintextJsonCodec);

    for (theme, expected_theme_cls) in [
        (ThemeMode::Light, "theme-light"),
        (ThemeMode::Dark, "theme-dark"),
    ] {
        // 1. 1:1 Transcript view: Turn Artifact Strip + open Slide-Over Drawer (HTML sandbox static & interactive).
        let mut state = WebUiState::new();
        state.theme = theme;
        state.active_view = WebView::Transcript;
        state.active_session_id = Some(SessionId::from("sess-fp-e2e"));
        state
            .transcript
            .push(WebTranscriptItem::AssistantTurn(AssistantTurnView {
                id: Some(EntryId::from("e-turn-1")),
                thought: None,
                text: "Generated dashboard and migration audit.".to_owned(),
                streaming: false,
                usage: None,
                finish_reason: Some("stop".to_owned()),
            }));
        // Include a duplicate card_id to verify Turn Artifact Strip deduplication.
        let mut strip = build_turn_artifact_items();
        strip.push(strip[0].clone());
        state.turn_artifacts = strip;

        state.artifact_drawer.open = true;
        state.artifact_drawer.loading = false;
        state.artifact_drawer.title = "Q4 Latency Package".to_owned();
        state.artifact_drawer.tabs = vec![
            ArtifactTabItem {
                title: "Latency Dashboard".to_owned(),
                filename: "dashboard.html".to_owned(),
                media_type: "text/html".to_owned(),
                size_bytes: Some(24_576),
                sha256: Some(VALID_SHA_A.to_owned()),
                rel_path: Some("out/dashboard.html".to_owned()),
                node_label: Some("orcrist".to_owned()),
                is_snapshot: true,
                line_start: None,
                line_end: None,
                preview_url: Some("/api/artifacts/art_8a3f1c2d/0/preview".to_owned()),
                download_url: Some("/api/artifacts/art_8a3f1c2d/0".to_owned()),
                raw_url: Some("/api/artifacts/art_8a3f1c2d/0?raw=1".to_owned()),
            },
            ArtifactTabItem {
                title: "card.rs".to_owned(),
                filename: "card.rs".to_owned(),
                media_type: "text/x-rust".to_owned(),
                size_bytes: Some(12_800),
                sha256: None,
                rel_path: Some("crates/epsilon-proto/src/card.rs".to_owned()),
                node_label: Some("orcrist".to_owned()),
                is_snapshot: false,
                line_start: Some(444),
                line_end: Some(455),
                preview_url: None,
                download_url: None,
                raw_url: None,
            },
        ];
        state.artifact_drawer.active_tab = 0;
        state.artifact_drawer.mode = ArtifactPreviewMode::Rendered;

        let static_html = render_app_html(&state);
        assert!(static_html.contains(expected_theme_cls));
        assert!(static_html.contains("has-artifact-drawer"));
        assert!(static_html.contains("eps-turn-artifact-strip"));
        // Deduplicated by card_id: 3 input items (2 distinct + 1 duplicate) -> exactly 2 pills.
        assert_eq!(
            static_html.matches("eps-turn-artifact-pill").count(),
            2,
            "Turn Artifact Strip must deduplicate by card_id (3 items -> 2 unique pills)"
        );
        assert!(static_html.contains("role=\"complementary\""));
        assert!(static_html.contains("eps-artifact-drawer"));
        assert!(static_html.contains("aria-selected=\"true\""));
        assert!(static_html.contains("sandbox=\"\""));
        assert!(static_html.contains("referrerpolicy=\"no-referrer\""));
        assert!(
            !static_html.contains("allow-same-origin"),
            "HTML sandbox iframe MUST NEVER include allow-same-origin"
        );
        assert!(
            !static_html.contains("srcdoc"),
            "HTML sandbox iframe MUST NEVER use srcdoc"
        );

        // Opt-in interactive mode switches to sandbox="allow-scripts" (still ZERO allow-same-origin / srcdoc).
        state.handle_ui_event(
            UiEvent::SetArtifactPreviewMode {
                mode: "sandboxed_interactive".to_owned(),
            },
            &mut transport,
        );
        let interactive_html = render_app_html(&state);
        assert!(interactive_html.contains("sandbox=\"allow-scripts\""));
        assert!(!interactive_html.contains("allow-same-origin"));
        assert!(!interactive_html.contains("srcdoc"));

        // 2. Swarm Board view: chronological stream with CardKind::Artifact + [All | Open Cards | Artifacts] filter.
        state.active_view = WebView::Swarm;
        state.swarm_tab = SwarmTab::Board;
        state.active_swarm_id = Some(SwarmId::from("swarm-fp-sim"));
        state.artifact_drawer.close();
        state.board_messages = vec![
            BoardEntry {
                swarm_id: SwarmId::from("swarm-fp-sim"),
                seq: 1,
                from: "planner".to_owned(),
                body: "First message before artifact".to_owned(),
                mentions: vec![],
                ts_ms: 1_700_000_000_000,
                delegated_by: None,
                op_id: None,
                origin_peer: None,
                lamport_ts: None,
                kind: epsilon_proto::BoardEntryKind::Message,
                thread_id: None,
                reply_to: None,
                payload: None,
                resolves_op_id: None,
                resolution: None,
            },
            BoardEntry {
                swarm_id: SwarmId::from("swarm-fp-sim"),
                seq: 2,
                from: "reviewer".to_owned(),
                body: "Follow-up message after artifact".to_owned(),
                mentions: vec![],
                ts_ms: 1_700_000_002_000,
                delegated_by: None,
                op_id: None,
                origin_peer: None,
                lamport_ts: None,
                kind: epsilon_proto::BoardEntryKind::Message,
                thread_id: None,
                reply_to: None,
                payload: None,
                resolves_op_id: None,
                resolution: None,
            },
        ];
        let mut art_card = build_board_artifact_card();
        art_card.created_at_ms = 1_700_000_001_000; // chronologically between msg #1 and msg #2
        state.board_cards = vec![art_card];

        state.handle_ui_event(
            UiEvent::SetBoardArtifactFilter {
                filter: "all".to_owned(),
            },
            &mut transport,
        );
        let board_all_html = render_app_html(&state);
        assert!(board_all_html.contains(expected_theme_cls));
        assert!(board_all_html.contains("data-action=\"set-board-artifact-filter\""));
        assert!(board_all_html.contains("eps-card-artifact"));
        let pos_m1 = board_all_html
            .find("First message before artifact")
            .expect("msg 1 present");
        let pos_art = board_all_html
            .find("Board Artifact &lt;script&gt;")
            .expect("artifact card present with XSS-escaped title");
        let pos_m2 = board_all_html
            .find("Follow-up message after artifact")
            .expect("msg 2 present");
        assert!(
            pos_m1 < pos_art && pos_art < pos_m2,
            "CardKind::Artifact must render chronologically inline between msg 1 and msg 2"
        );

        // Filtering to Artifacts shows only Artifact cards, hiding plain board messages.
        state.handle_ui_event(
            UiEvent::SetBoardArtifactFilter {
                filter: "artifacts".to_owned(),
            },
            &mut transport,
        );
        let board_art_html = render_app_html(&state);
        assert!(board_art_html.contains("Board Artifact &lt;script&gt;"));
        assert!(!board_art_html.contains("First message before artifact"));
    }
}
