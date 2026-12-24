use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use epsilon_proto::{
    ArtifactRef, AssistantPart, Card, CardKind, CardLifecycleState, CardRefRole, DaemonEvent,
    EntryId, EntryKind, EventEnvelope, EventScope, FileAnchor, FilePresentationRef, FileRef,
    FileRootRef, ModelConfig, PresentationDisposition, PresentedFile, ProjectSlug, ScopeId,
    SessionEntry, SessionId, SessionMeta, SessionState, Sha256Digest, SwarmId,
};
use epsilon_tui::{
    ActiveView, AppState, ConnectionTarget, ExternalArtifactTool, SessionSnapshot, TuiAction,
    TuiArtifactItem, extract_epsilon_uris, render, sanitize_tui_text,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
}

fn type_text(state: &mut AppState, text: &str) {
    for ch in text.chars() {
        state.handle_key(key(KeyCode::Char(ch)));
    }
}

fn render_to_string(state: &AppState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| render(frame, state))
        .expect("draw frame without panic");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_sha() -> Sha256Digest {
    Sha256Digest::parse("8a3f1c2d4e5f061728394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f9").unwrap()
}

fn make_artifact_card(card_id: &str, kind: CardKind) -> Card {
    Card {
        card_id: card_id.to_owned(),
        swarm_id: SwarmId::from("swarm-fp-test"),
        scope_id: Some(ScopeId::new("swarm-fp-test").unwrap()),
        seq: 1,
        from: "eng-worker".to_owned(),
        delegated_by: None,
        to: Vec::new(),
        title: None,
        parent_card_id: None,
        thread_id: None,
        kind,
        state: CardLifecycleState::Open,
        created_at_ms: 1_700_000_000_000,
        expires_at_ms: None,
        dedup_key: None,
        reply_to_member: None,
        responses: Vec::new(),
    }
}

fn build_rich_state() -> AppState {
    let mut state = AppState::new(ConnectionTarget::Local);
    let sid = SessionId::from("sess-artifacts-01");
    let meta = SessionMeta {
        session_id: sid.clone(),
        project_key: "epsilon".to_owned(),
        workspace_path: "/workspace/epsilon".to_owned(),
        title: Some("Artifact Test Session".to_owned()),
        model: ModelConfig::new("gemini-4-neon"),
        created_at_ms: 1_700_000_000_000,
        head_id: Some(EntryId::from("e3")),
        swarm_id: None,
        agent_name: None,
        is_reflector: false,
        direnv_mode: Default::default(),
    };

    let entries = vec![
        SessionEntry {
            id: EntryId::from("e1"),
            parent_id: None,
            ts_ms: 1_700_000_000_001,
            idempotency_key: None,
            kind: EntryKind::SessionMeta(meta.clone()),
        },
        SessionEntry {
            id: EntryId::from("e2"),
            parent_id: Some(EntryId::from("e1")),
            ts_ms: 1_700_000_000_002,
            idempotency_key: None,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Audited [card.rs](epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455) \
                           and ignored bad bare path ../etc/passwd and bad uri epsilon://ws/../secret."
                        .to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        },
        SessionEntry {
            id: EntryId::from("e3"),
            parent_id: Some(EntryId::from("e2")),
            ts_ms: 1_700_000_000_003,
            idempotency_key: None,
            kind: EntryKind::CardRef {
                scope_id: ScopeId::new("sess-artifacts-01").unwrap(),
                card_id: "art_8a3f1c2d".to_owned(),
                role: CardRefRole::Produced,
                tool_call_id: Some("call-1".to_owned()),
                title: Some("report.md".to_owned()),
                media_type: Some("text/markdown".to_owned()),
                file_count: Some(1),
            },
        },
    ];

    state.apply_session_snapshot(SessionSnapshot {
        meta,
        state: SessionState::Idle,
        entries,
        tree_entries: Vec::new(),
        running_tasks: Vec::new(),
        last_seq: 3,
        prompt_templates: Vec::new(),
    });

    // Enrich `art_8a3f1c2d` with full v2 CardKind::Artifact snapshot + remote live card.
    let snap_card = make_artifact_card(
        "art_8a3f1c2d",
        CardKind::Artifact {
            title: "report.md".to_owned(),
            media_type: "text/markdown".to_owned(),
            path: Some("docs/report.md".to_owned()),
            preview: Some("# Q4 Latency Report\nAll checks passed.\nLine 3\nLine 4\nLine 5\nLine 6\nLine 7\nLine 8\nLine 9\nLine 10\nLine 11\nLine 12".to_owned()),
            reference: Some(FilePresentationRef::artifact(ArtifactRef {
                sha256: sample_sha(),
                size_bytes: 9_625,
                media_type: "text/markdown".to_owned(),
                filename: "report.md".to_owned(),
                origin_peer: None,
                preview_sha256: None,
                preview_media_type: None,
            })),
            files: Vec::new(),
            source_session_id: Some(sid.clone()),
            source_entry_id: Some(EntryId::from("e3")),
            pinned: true,
        },
    );

    let remote_card = make_artifact_card(
        "art_orcrist01",
        CardKind::Artifact {
            title: "orcrist_trace.rs".to_owned(),
            media_type: "text/x-rust".to_owned(),
            path: Some("crates/epsilon-daemon/src/rpc.rs".to_owned()),
            preview: Some("fn handle_rpc() {\n    println!(\"remote\");\n}".to_owned()),
            reference: Some(FilePresentationRef::live(FileRef {
                origin_peer: None,
                node_label: Some("orcrist".to_owned()),
                root: FileRootRef::Project {
                    slug: ProjectSlug::parse("epsilon").unwrap(),
                },
                rel_path: "crates/epsilon-daemon/src/rpc.rs".to_owned(),
                anchor: Some(FileAnchor::LineRange {
                    start_line: 42,
                    end_line: 88,
                    start_col: None,
                    end_col: None,
                }),
                snapshot_hint: None,
            })),
            files: Vec::new(),
            source_session_id: Some(sid),
            source_entry_id: None,
            pinned: false,
        },
    );

    state.apply_cards_list(vec![snap_card, remote_card]);
    state
}

#[test]
fn extract_epsilon_uris_uses_strict_rfc3986_and_rejects_spoofing_and_bare_paths() {
    let text = "Check [good](epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455) \
                and epsilon://artifact/art_7f3a9c21/2#L10-L25. \
                Reject bare src/main.rs, ../etc/passwd, epsilon://ws/../etc/passwd, \
                epsilon://artifact/art_1/0, and javascript:alert(1).";
    let uris = extract_epsilon_uris(text);
    assert_eq!(uris.len(), 2);
    assert_eq!(
        uris[0].to_canonical_uri(),
        "epsilon://ws/crates/epsilon-proto/src/card.rs#L444-L455"
    );
    assert_eq!(
        uris[1].to_canonical_uri(),
        "epsilon://artifact/art_7f3a9c21/2#L10-L25"
    );
}

#[test]
fn inline_numbered_artifact_badges_render_cleanly_when_overlay_closed() {
    let state = build_rich_state();
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert_eq!(state.artifacts_overlay.items.len(), 3);
    assert_eq!(state.artifacts_overlay.items[0].index, 1);
    assert_eq!(state.artifacts_overlay.items[1].index, 2);
    assert_eq!(state.artifacts_overlay.items[2].index, 3);

    let screen = render_to_string(&state, 100, 24);
    assert!(
        screen.contains("[1] card.rs:444-455"),
        "expected inline numbered workspace badge, got:\n{screen}"
    );
    assert!(
        screen.contains("[2] report.md · snap"),
        "expected inline numbered CardRef snapshot badge, got:\n{screen}"
    );
}

#[test]
fn ctrl_f_slash_files_open_n_navigation_copy_and_remote_readonly_honesty() {
    let mut state = build_rich_state();

    // Ctrl+F opens ArtifactsOverlay, and Ctrl+F again closes it.
    state.handle_key(ctrl('f'));
    assert_eq!(state.active_view, ActiveView::ArtifactsOverlay);
    state.handle_key(ctrl('f'));
    assert_eq!(state.active_view, ActiveView::Transcript);

    // /files opens ArtifactsOverlay.
    type_text(&mut state, "/files");
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::ArtifactsOverlay);

    // Esc closes overlay.
    state.handle_key(key(KeyCode::Esc));
    assert_eq!(state.active_view, ActiveView::Transcript);

    // /open 99 reports clear out-of-range error without opening overlay.
    type_text(&mut state, "/open 99");
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::Transcript);
    let err_status = state.status_message.as_deref().unwrap_or("");
    assert!(
        err_status.contains("99") && err_status.contains("1..=3"),
        "expected out-of-range status, got: {err_status}"
    );

    // /open 0 reports usage error.
    type_text(&mut state, "/open 0");
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::Transcript);
    assert!(
        state
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("Usage: /open")
    );

    // /open 1 opens overlay with item [1] selected.
    type_text(&mut state, "/open 1");
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.active_view, ActiveView::ArtifactsOverlay);
    assert_eq!(state.artifacts_overlay.selected, 0);

    // `y` on item [1] (local live workspace citation) emits canonical local path with lines.
    let actions = state.handle_key(key(KeyCode::Char('y')));
    assert_eq!(
        actions,
        vec![TuiAction::CopyText {
            text: "crates/epsilon-proto/src/card.rs:L444-L455".to_owned(),
            label: "[1] card.rs".to_owned(),
        }]
    );

    // `j` moves to item [2] (immutable snapshot).
    state.handle_key(key(KeyCode::Char('j')));
    assert_eq!(state.artifacts_overlay.selected, 1);

    // `J` / `PageDown` and `K` / `PageUp` scroll preview.
    state.handle_key(key(KeyCode::Char('J')));
    assert_eq!(state.artifacts_overlay.scroll_offset, 5);
    state.handle_key(key(KeyCode::PageDown));
    assert_eq!(state.artifacts_overlay.scroll_offset, 15);
    state.handle_key(key(KeyCode::Char('K')));
    assert_eq!(state.artifacts_overlay.scroll_offset, 10);
    state.handle_key(key(KeyCode::PageUp));
    assert_eq!(state.artifacts_overlay.scroll_offset, 0);

    // `y` on snapshot emits `snapshot:<short_sha> (<filename>)`.
    let snap_copy = state.handle_key(key(KeyCode::Char('y')));
    assert_eq!(
        snap_copy,
        vec![TuiAction::CopyText {
            text: "snapshot:8a3f1c (report.md)".to_owned(),
            label: "[2] report.md".to_owned(),
        }]
    );

    // `e` on immutable snapshot enforces read_only: true and explicit status.
    let snap_edit = state.handle_key(key(KeyCode::Char('e')));
    assert!(matches!(
        snap_edit.as_slice(),
        [TuiAction::OpenArtifactExternal {
            tool: ExternalArtifactTool::Editor,
            read_only: true,
            ..
        }]
    ));
    assert!(
        state
            .artifacts_overlay
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("Immutable snapshot (0400)")
    );

    // `G` jumps to last item ([3] remote [orcrist] live file).
    state.handle_key(key(KeyCode::Char('G')));
    assert_eq!(state.artifacts_overlay.selected, 2);

    // `y` on remote [orcrist] live file emits `orcrist:<rel_path>:L42-L88`.
    let remote_copy = state.handle_key(key(KeyCode::Char('y')));
    assert_eq!(
        remote_copy,
        vec![TuiAction::CopyText {
            text: "orcrist:crates/epsilon-daemon/src/rpc.rs:L42-L88".to_owned(),
            label: "[3] rpc.rs".to_owned(),
        }]
    );

    // `e` on remote [orcrist] live file enforces read_only: true and shows explicit [orcrist] (0400) status.
    let remote_edit = state.handle_key(key(KeyCode::Char('e')));
    assert!(matches!(
        remote_edit.as_slice(),
        [TuiAction::OpenArtifactExternal {
            tool: ExternalArtifactTool::Editor,
            read_only: true,
            ..
        }]
    ));
    let ro_status = state
        .artifacts_overlay
        .status_message
        .as_deref()
        .unwrap_or("");
    assert!(
        ro_status.contains("Read-only [orcrist] (0400)"),
        "expected remote [orcrist] read-only status, got: {ro_status}"
    );

    // Rendered overlay displays remote [orcrist] read-only 0400 banner.
    let screen = render_to_string(&state, 100, 28);
    assert!(
        screen.contains("Read-only from [orcrist] (0400 cache)"),
        "expected remote [orcrist] banner in overlay, got:\n{screen}"
    );
    assert!(
        screen.contains("orcrist · live"),
        "expected provenance badge in overlay, got:\n{screen}"
    );

    // `o` emits `$PAGER` action with read_only: true for remote [orcrist].
    let remote_pager = state.handle_key(key(KeyCode::Char('o')));
    assert!(matches!(
        remote_pager.as_slice(),
        [TuiAction::OpenArtifactExternal {
            tool: ExternalArtifactTool::Pager,
            read_only: true,
            ..
        }]
    ));

    // `g` jumps back to first item, `k` clamps at 0, `q` closes overlay.
    state.handle_key(key(KeyCode::Char('g')));
    assert_eq!(state.artifacts_overlay.selected, 0);
    state.handle_key(key(KeyCode::Char('k')));
    assert_eq!(state.artifacts_overlay.selected, 0);
    state.handle_key(key(KeyCode::Char('q')));
    assert_eq!(state.active_view, ActiveView::Transcript);
}

#[test]
fn testbackend_panic_free_and_sanitizes_hostile_ansi_osc_bidi_and_multibyte_utf8() {
    let mut state = build_rich_state();

    // Inject hostile artifact with OSC 52 clipboard hijack, OSC 8 hyperlink spoofing,
    // CSI color/clear codes, C1 CSI, BiDi RLO override, zero-width spaces, and multibyte UTF-8.
    let hostile_title = "\x1b]52;c;cHduZWQ=\x07🚀 日本語_café_\u{202E}txt.rs\x1b[31m";
    let hostile_preview = "\x1b[2J\x1b[H\x1b]8;;file:///etc/passwd\x07click\x1b]8;;\x07\n\
                           \x1b[31mRED_TEXT\x1b[0m \u{009B}32mC1_SAFE\n\
                           BiDi: a\u{202E}evil\u{2066}iso\u{200B}zwsp\u{FEFF}bom\n\
                           Emoji & CJK: 📊 naïve 漢字テスト \x07\x08clean_end";

    state.artifacts_overlay.items.push(TuiArtifactItem {
        index: 4,
        title: hostile_title.to_owned(),
        filename: hostile_title.to_owned(),
        uri: "epsilon://artifact/art_hostile01".to_owned(),
        rel_path: None,
        card_id: Some("art_hostile01".to_owned()),
        media_type: "text/plain".to_owned(),
        size_bytes: Some(256),
        is_snapshot: true,
        short_sha: Some("deadbe".to_owned()),
        node_label: Some("orcrist".to_owned()),
        read_only_cache_path: Some("/tmp/cache/0400/hostile\x1b[31m.txt".to_owned()),
        preview_text: Some(hostile_preview.to_owned()),
        line_start: Some(1),
        line_end: Some(4),
        provenance_badge: TuiArtifactItem::compute_provenance_badge(
            true,
            Some("orcrist"),
            Some("deadbe"),
        ),
    });
    state.artifacts_overlay.selected = 3;

    // Verify pure sanitizer strips ESC, BEL, BS, C1, and every BiDi/invisible codepoint.
    let cleaned = sanitize_tui_text(hostile_preview);
    assert!(!cleaned.contains('\x1b'));
    assert!(!cleaned.contains('\x07'));
    assert!(!cleaned.contains('\x08'));
    assert!(!cleaned.contains('\u{009B}'));
    assert!(!cleaned.contains('\u{202E}'));
    assert!(!cleaned.contains('\u{2066}'));
    assert!(!cleaned.contains('\u{200B}'));
    assert!(!cleaned.contains('\u{FEFF}'));
    assert!(cleaned.contains("RED_TEXT"));
    assert!(cleaned.contains("C1_SAFE"));
    assert!(cleaned.contains("漢字テスト"));
    assert!(cleaned.contains("clean_end"));

    // Render BOTH closed (transcript + inline badges) AND open (ArtifactsOverlay)
    // across 0x0, 20x6, 80x24, and 160x50 — ZERO panics, ZERO raw ESC or BiDi survival!
    for &(w, h) in &[(0u16, 0u16), (20, 6), (80, 24), (160, 50)] {
        state.active_view = ActiveView::Transcript;
        let closed_buf = render_to_string(&state, w, h);
        assert!(
            !closed_buf.contains('\x1b') && !closed_buf.contains('\u{202E}'),
            "closed render at {w}x{h} leaked ESC or BiDi override"
        );

        state.active_view = ActiveView::ArtifactsOverlay;
        let open_buf = render_to_string(&state, w, h);
        assert!(
            !open_buf.contains('\x1b'),
            "open overlay at {w}x{h} leaked raw ESC byte"
        );
        assert!(
            !open_buf.contains('\u{202E}')
                && !open_buf.contains('\u{2066}')
                && !open_buf.contains('\u{200B}')
                && !open_buf.contains('\u{FEFF}'),
            "open overlay at {w}x{h} leaked forbidden BiDi/invisible char"
        );
        if w >= 80 && h >= 24 {
            assert!(
                open_buf.contains("RED_TEXT"),
                "expected sanitized text content at {w}x{h}, got:\n{open_buf}"
            );
            assert!(
                open_buf.contains("Immutable snapshot from [orcrist] (0400)"),
                "expected immutable snapshot banner at {w}x{h}, got:\n{open_buf}"
            );
        }
    }
}

#[test]
fn card_upserted_event_with_multifile_bundle_indexes_all_items() {
    let mut state = AppState::new(ConnectionTarget::Local);
    let bundle = make_artifact_card(
        "art_bundle99",
        CardKind::Artifact {
            title: "Bench Suite".to_owned(),
            media_type: "text/markdown".to_owned(),
            path: None,
            preview: Some("Summary".to_owned()),
            reference: None,
            files: vec![
                PresentedFile {
                    title: "summary.md".to_owned(),
                    description: Some("# Summary".to_owned()),
                    media_type: "text/markdown".to_owned(),
                    disposition: PresentationDisposition::InlinePreview,
                    reference: FilePresentationRef::artifact(ArtifactRef {
                        sha256: sample_sha(),
                        size_bytes: 512,
                        media_type: "text/markdown".to_owned(),
                        filename: "summary.md".to_owned(),
                        origin_peer: None,
                        preview_sha256: None,
                        preview_media_type: None,
                    }),
                },
                PresentedFile {
                    title: "metrics.csv".to_owned(),
                    description: Some("region,p99\nus-west,8.1".to_owned()),
                    media_type: "text/csv".to_owned(),
                    disposition: PresentationDisposition::Download,
                    reference: FilePresentationRef::live(FileRef {
                        origin_peer: None,
                        node_label: Some("orcrist".to_owned()),
                        root: FileRootRef::Project {
                            slug: ProjectSlug::parse("epsilon").unwrap(),
                        },
                        rel_path: "bench/metrics.csv".to_owned(),
                        anchor: None,
                        snapshot_hint: None,
                    }),
                },
            ],
            source_session_id: None,
            source_entry_id: None,
            pinned: false,
        },
    );

    let env = EventEnvelope {
        scope: EventScope::Swarm(SwarmId::from("swarm-fp-test")),
        seq: 1,
        event: DaemonEvent::CardUpserted {
            scope_id: ScopeId::new("swarm-fp-test").unwrap(),
            card: Box::new(bundle),
        },
    };
    assert!(state.apply_event(env));
    assert_eq!(state.artifacts_overlay.items.len(), 2);
    assert_eq!(
        state.artifacts_overlay.items[0].uri,
        "epsilon://artifact/art_bundle99/1"
    );
    assert_eq!(
        state.artifacts_overlay.items[0].provenance_badge,
        "snap · 8a3f1c"
    );
    assert_eq!(
        state.artifacts_overlay.items[1].uri,
        "epsilon://artifact/art_bundle99/2"
    );
    assert_eq!(
        state.artifacts_overlay.items[1].provenance_badge,
        "orcrist · live"
    );
}
