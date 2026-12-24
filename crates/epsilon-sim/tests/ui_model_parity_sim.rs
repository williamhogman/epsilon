//! Deterministic simulation verification for `crates/epsilon-ui-model` (ADR 0011, ADR 0024, ADR 0025):
//!
//! 1. Double-run byte-identical replay (`PR-01`) over 1,000+ seeded `UiIntent` / `UiWireInput` / `Tick` steps.
//! 2. Dirty-bit completeness across all 17 sectional projections.
//! 3. 60fps `UiHotPatch` streaming shadow-buffer equivalence + `StreamingMarkdownSplitter` frozen-block soundness.
//! 4. 4-surface logical parity (`Web`, `MacOs`, `Ios`, `Tui`) across Inbox, Agent Tree, Board, and Header.
//! 5. Fail-closed `TargetNode` peer authorization, Artifact Drawer bounds (`PR-08`), and Duplex Voice seam.

use std::collections::BTreeMap;

use epsilon_proto::{
    DaemonEvent, EntryId, EventEnvelope, EventScope, GatewayNodeSnapshot, InboxProjectionItem,
    InboxProjectionSnapshot, InboxTier, MemberState, ModelConfig, NodeCapabilities,
    NodeHealthState, NodeTrustTier, PeerId, PeerRecord, ProjectSlug, RpcId, RpcResponse,
    ServerFrame, SessionId, StreamChannel, SwarmId, SwarmMember, SwarmRoster, TokenUsage,
    TransportPath, WorkspaceMode, cmp_inbox_projection_items,
};
use epsilon_ui_model::{
    ArtifactSource, DirtySections, FilePreviewContent, InboxFilter, MAX_DRAWER_TABS,
    MAX_TEXT_PREVIEW_BYTES, ReadOnlyReason, RpcAccessClass, SurfaceCapabilities, TargetNode,
    UiEffect, UiEvent, UiHotPatchKind, UiIntent, UiModel, UiWireInput, VoiceEffect, VoiceHostEvent,
    VoiceSessionPhase, VoiceTarget, WritabilityCheck, sort_inbox_snapshot,
};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde_json::json;

const ALL_SECTION_BITS: [DirtySections; 19] = [
    DirtySections::STREAMING_TAIL,
    DirtySections::PALETTE,
    DirtySections::SLASH_MENU,
    DirtySections::TRANSCRIPT_FULL,
    DirtySections::CONVERSATION_HEADER,
    DirtySections::BOARD,
    DirtySections::SIDEBAR_TREE,
    DirtySections::MODAL,
    DirtySections::DIAGNOSTICS,
    DirtySections::SHELL_CHROME,
    DirtySections::COMPOSER,
    DirtySections::INBOX,
    DirtySections::AGENTS_ROSTER,
    DirtySections::INSPECTOR,
    DirtySections::FILE_DRAWER,
    DirtySections::VOICE_BAR,
    DirtySections::TOASTS,
    DirtySections::IUI,
    DirtySections::ONBOARDING,
];

fn snapshot_all_sections(model: &UiModel) -> BTreeMap<u32, String> {
    ALL_SECTION_BITS
        .iter()
        .map(|s| {
            (
                s.bits(),
                model
                    .read_section_json(s.bits())
                    .expect("all 17 section bits must serialize deterministically"),
            )
        })
        .collect()
}

fn mk_node(
    peer_id: &str,
    label: &str,
    trust_tier: NodeTrustTier,
    is_local: bool,
    online: bool,
    health_state: Option<NodeHealthState>,
    transport_path: TransportPath,
) -> GatewayNodeSnapshot {
    GatewayNodeSnapshot {
        peer_id: PeerId::from(peer_id),
        label: label.to_owned(),
        trust_tier,
        is_local,
        online,
        capabilities: NodeCapabilities::default(),
        projects: Vec::new(),
        swarms: Vec::new(),
        sessions: Vec::new(),
        cos_agents: Vec::new(),
        last_refreshed_ms: Some(1_000_000),
        health_state,
        transport_path,
        rtt_ms: Some(12),
        active_addr: None,
        daemon_version: Some("0.1.0".to_owned()),
        protocol_version: Some(1),
        cert_expires_at_ms: None,
        last_error_code: None,
        last_error: None,
    }
}

fn mk_peer_record(
    peer_id: &str,
    label: &str,
    trust_tier: NodeTrustTier,
    revoked: bool,
) -> PeerRecord {
    PeerRecord {
        peer_id: PeerId::from(peer_id),
        label: label.to_owned(),
        trust_tier,
        can_enroll_ephemeral: false,
        cert: epsilon_proto::SignedNodeCert {
            claims: epsilon_proto::NodeCertClaims {
                cert_id: format!("cert-{peer_id}"),
                peer_id: PeerId::from(peer_id),
                label: label.to_owned(),
                trust_tier,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: 1,
                expires_at_ms: 9_999_999,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            issuer_public_key_hex: "00".repeat(32),
            signature_hex: "00".repeat(64),
            delegation_chain: None,
        },
        direct_addrs: Vec::new(),
        relay_url: None,
        capabilities: NodeCapabilities::default(),
        revoked,
        enrolled_by_cert_id: None,
        paired_at_ms: 1,
        last_seen_ms: Some(1_000_000),
        bound_origin: None,
        tunnel_x25519_pubkey_hex: None,
        webauthn_credential: None,
    }
}

fn mk_roster(swarm_id: &str, members_spec: &[(&str, MemberState, Option<&str>)]) -> SwarmRoster {
    let mut members = BTreeMap::new();
    for (name, st, parent) in members_spec {
        members.insert(
            (*name).to_owned(),
            SwarmMember {
                name: (*name).to_owned(),
                session_id: SessionId::from(format!("sess-{swarm_id}-{name}")),
                state: *st,
                model: ModelConfig::new("gemini-2.5-pro"),
                workspace_path: "/tmp/ws".to_owned(),
                workspace_mode: WorkspaceMode::Inherit,
                branch: None,
                parent: parent.map(str::to_owned),
                spawned_by: parent.map(str::to_owned),
                depth: if parent.is_some() { 1 } else { 0 },
                last_board_seq: 0,
                host_peer: None,
                dispatch_epoch: 0,
                ephemeral: false,
                fault_counters: Default::default(),
                disposition: None,
            },
        );
    }
    SwarmRoster {
        swarm_id: SwarmId::from(swarm_id),
        title: format!("Swarm {swarm_id}"),
        base_repo_path: "/tmp/ws".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        members,
        stall_timeout_ms: None,
        created_at_ms: 1_000,
        archived: false,
        archived_at_ms: None,
    }
}

fn run_seeded_workload(seed: u64, steps: usize) -> (BTreeMap<u32, String>, u64, usize) {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut model = UiModel::new(SurfaceCapabilities::macos(), 1_700_000_000_000);
    let _ = model.bootstrap();

    let sid = SessionId::from("sess-sim-1");
    model.state_mut().active_session_id = Some(sid.clone());
    model.state_mut().local_peer_id = Some(PeerId::from("peer-local"));
    model.state_mut().mesh_nodes = vec![
        mk_node(
            "peer-local",
            "local-mac",
            NodeTrustTier::OwnerDevice,
            true,
            true,
            Some(NodeHealthState::Online),
            TransportPath::Local,
        ),
        mk_node(
            "peer-dev",
            "dev-server",
            NodeTrustTier::DevServer,
            false,
            true,
            Some(NodeHealthState::Online),
            TransportPath::DirectQuic,
        ),
        mk_node(
            "peer-vm",
            "ephem-vm",
            NodeTrustTier::EphemeralVm,
            false,
            true,
            Some(NodeHealthState::Online),
            TransportPath::Relay,
        ),
    ];

    let mut next_seq = 1u64;
    let mut total_effects = 0usize;

    for step in 0..steps {
        let now_ms = 1_700_000_000_000u64 + (step as u64) * 50;
        let _ = model.apply_wire(UiWireInput::Tick { now_ms });

        let op: u8 = rng.random_range(0..10);
        let upd = match op {
            0..=2 => {
                let seq = next_seq;
                next_seq += 1;
                let chunk = format!("tok-{step} ");
                model.apply_wire(UiWireInput::ServerFrame {
                    peer_id: None,
                    frame: ServerFrame::event(EventEnvelope {
                        seq,
                        scope: EventScope::Session(sid.clone()),
                        event: DaemonEvent::TurnTextDelta {
                            session_id: sid.clone(),
                            delta: chunk,
                        },
                    }),
                })
            }
            3 => {
                // Deliberate duplicate seq injection (`PR-05`): must be dropped cleanly.
                let dup_seq = next_seq.saturating_sub(1).max(1);
                model.apply_wire(UiWireInput::ServerFrame {
                    peer_id: None,
                    frame: ServerFrame::event(EventEnvelope {
                        seq: dup_seq,
                        scope: EventScope::Session(sid.clone()),
                        event: DaemonEvent::TurnTextDelta {
                            session_id: sid.clone(),
                            delta: "DUPLICATE_MUST_DROP".to_owned(),
                        },
                    }),
                })
            }
            4 => {
                let filter = match rng.random_range(0..5) {
                    0 => InboxFilter::AllOpen,
                    1 => InboxFilter::Approvals,
                    2 => InboxFilter::Questions,
                    3 => InboxFilter::Snoozed,
                    _ => InboxFilter::Resolved,
                };
                model.dispatch(UiIntent::Ui(UiEvent::SetInboxFilter { filter }))
            }
            5 => model.dispatch(UiIntent::Ui(UiEvent::ToggleTrace)),
            6 => model.dispatch(UiIntent::Ui(UiEvent::ToggleSidebar)),
            7 => model.dispatch(UiIntent::OpenArtifactSource {
                source: ArtifactSource::WorkspaceFile {
                    path: format!("src/file_{step}.rs"),
                    project: Some(ProjectSlug::from("epsilon")),
                    line_anchor: Some((step as u32 % 40) + 1),
                },
            }),
            8 => model.apply_wire(UiWireInput::VoiceHost {
                event: VoiceHostEvent::AudioLevels {
                    input_level: rng.random_range(0..=120),
                    output_level: rng.random_range(0..=120),
                },
            }),
            _ => {
                let seq = next_seq;
                next_seq += 1;
                model.apply_wire(UiWireInput::ServerFrame {
                    peer_id: None,
                    frame: ServerFrame::event(EventEnvelope {
                        seq,
                        scope: EventScope::Session(sid.clone()),
                        event: DaemonEvent::TurnCompleted {
                            session_id: sid.clone(),
                            entry_id: EntryId::from(format!("e-{step}")),
                            usage: Some(TokenUsage {
                                prompt_tokens: 10,
                                output_tokens: 5,
                                cached_tokens: 0,
                                thought_tokens: 0,
                                total_tokens: 15,
                            }),
                        },
                    }),
                })
            }
        };
        total_effects += upd.effects.len();
    }

    (
        snapshot_all_sections(&model),
        model.revision(),
        total_effects,
    )
}

#[test]
fn pr01_seeded_double_run_replay_is_byte_identical_over_1000_steps() {
    for seed in [0x5EED_0001_u64, 0xA11C_E025_u64, 0x00DE_ADBE_EF42_u64] {
        let (snap_a, rev_a, eff_a) = run_seeded_workload(seed, 1_000);
        let (snap_b, rev_b, eff_b) = run_seeded_workload(seed, 1_000);
        assert_eq!(rev_a, rev_b, "seed={seed:#x} revision drift on replay");
        assert_eq!(eff_a, eff_b, "seed={seed:#x} effect count drift on replay");
        assert_eq!(
            snap_a, snap_b,
            "seed={seed:#x} section snapshot drift on replay"
        );
    }
}

#[test]
fn dirty_bit_completeness_matches_every_changed_section() {
    let mut model = UiModel::new(SurfaceCapabilities::web(), 10_000);
    let sid = SessionId::from("sess-dirty");
    model.state_mut().active_session_id = Some(sid.clone());
    let _ = model.bootstrap();
    // Prime streaming turn via TurnStarted so subsequent token deltas test pure 60fps hot-path isolation.
    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::event(EventEnvelope {
            seq: 1,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnStarted {
                session_id: sid.clone(),
                turn_entry_id: Some(EntryId::from("t-1")),
            },
        }),
    });

    // Verify targeted transitions always mark every changed section's dirty bit.
    type ScenarioFn = Box<dyn FnOnce(&mut UiModel) -> epsilon_ui_model::UiUpdate>;
    let scenarios: Vec<(&str, ScenarioFn)> = vec![
        (
            "stream_delta",
            Box::new({
                let sid = sid.clone();
                move |m| {
                    m.apply_wire(UiWireInput::ServerFrame {
                        peer_id: None,
                        frame: ServerFrame::event(EventEnvelope {
                            seq: 2,
                            scope: EventScope::Session(sid.clone()),
                            event: DaemonEvent::TurnTextDelta {
                                session_id: sid,
                                delta: "hello world".to_owned(),
                            },
                        }),
                    })
                }
            }),
        ),
        (
            "open_file_drawer",
            Box::new(|m| {
                m.dispatch(UiIntent::OpenArtifactSource {
                    source: ArtifactSource::WorkspaceFile {
                        path: "crates/epsilon-ui-model/src/lib.rs".to_owned(),
                        project: None,
                        line_anchor: Some(1),
                    },
                })
            }),
        ),
        (
            "file_preview_loaded",
            Box::new(|m| {
                m.apply_wire(UiWireInput::FilePreviewLoaded {
                    uri: "epsilon://workspace/crates/epsilon-ui-model/src/lib.rs".to_owned(),
                    content: FilePreviewContent::Text {
                        language_hint: "rust".to_owned(),
                        text: "#![forbid(unsafe_code)]\n".to_owned(),
                        total_bytes: 24,
                        truncated: false,
                        line_offset: 1,
                    },
                })
            }),
        ),
        (
            "start_voice",
            Box::new(|m| {
                m.dispatch(UiIntent::StartVoiceSession {
                    target: VoiceTarget::ChiefOfStaff { peer_id: None },
                    provider_hint: Some("gemini-live".to_owned()),
                })
            }),
        ),
        (
            "voice_ready",
            Box::new(|m| {
                m.apply_wire(UiWireInput::VoiceHost {
                    event: VoiceHostEvent::SessionReady {
                        session_id: "vs-sim".to_owned(),
                        sample_rate_hz: 24_000,
                        provider: "gemini-live".to_owned(),
                    },
                })
            }),
        ),
        (
            "toggle_sidebar",
            Box::new(|m| m.dispatch(UiIntent::Ui(UiEvent::ToggleSidebar))),
        ),
        (
            "dismiss_toast",
            Box::new(|m| m.dispatch(UiIntent::DismissToast)),
        ),
    ];

    for (label, action) in scenarios {
        let before = snapshot_all_sections(&model);
        let upd = action(&mut model);
        let after = snapshot_all_sections(&model);

        for sec in ALL_SECTION_BITS {
            // Note: SHELL_CHROME includes `revision`, which increments on any update;
            // verify every domain section whose JSON changed (excluding revision-only chrome)
            // has its exact dirty bit set, AND STREAMING_TAIL delta never sets TRANSCRIPT_FULL!
            if sec == DirtySections::SHELL_CHROME {
                continue;
            }
            if before[&sec.bits()] != after[&sec.bits()] {
                if label == "stream_delta" && sec == DirtySections::TRANSCRIPT_FULL {
                    assert!(
                        upd.dirty.contains(DirtySections::STREAMING_TAIL),
                        "stream_delta must set STREAMING_TAIL"
                    );
                    assert!(
                        !upd.dirty.contains(DirtySections::TRANSCRIPT_FULL),
                        "stream_delta must NOT set TRANSCRIPT_FULL (60fps hot-path invariant)"
                    );
                    continue;
                }
                assert!(
                    upd.dirty.contains(sec),
                    "scenario '{label}': section 0x{:x} changed without its dirty bit set (dirty=0x{:x})",
                    sec.bits(),
                    upd.dirty.bits()
                );
            }
        }
    }
}

#[test]
fn hot_patch_shadow_buffer_equals_final_transcript_over_500_streaming_deltas() {
    let mut model = UiModel::new(SurfaceCapabilities::ios(), 20_000);
    let sid = SessionId::from("sess-60fps");
    model.state_mut().active_session_id = Some(sid.clone());

    let mut shadow_text = String::new();
    let mut shadow_thought = String::new();
    let mut shadow_stdout = String::new();

    for i in 1..=500u64 {
        let event = if i % 10 == 0 {
            DaemonEvent::ThoughtDelta {
                session_id: sid.clone(),
                delta: format!("think-{i} "),
            }
        } else if i % 17 == 0 {
            DaemonEvent::BashOutputChunk {
                session_id: sid.clone(),
                call_id: "call-1".to_owned(),
                task_id: None,
                channel: StreamChannel::Stdout,
                chunk: format!("line-{i}\n"),
            }
        } else {
            let suffix = if i % 25 == 0 { "\n\n" } else { " " };
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: format!("word{i}{suffix}"),
            }
        };

        let upd = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: i,
                scope: EventScope::Session(sid.clone()),
                event,
            }),
        });
        for patch in upd.patches {
            match patch.kind {
                UiHotPatchKind::AssistantText => shadow_text.push_str(&patch.chunk),
                UiHotPatchKind::AssistantThought => shadow_thought.push_str(&patch.chunk),
                UiHotPatchKind::BashStdout => shadow_stdout.push_str(&patch.chunk),
                UiHotPatchKind::BashStderr
                | UiHotPatchKind::ResetDraft
                | UiHotPatchKind::IuiPatch => {}
            }
        }
    }

    let _ = model.apply_wire(UiWireInput::ServerFrame {
        peer_id: None,
        frame: ServerFrame::event(EventEnvelope {
            seq: 501,
            scope: EventScope::Session(sid.clone()),
            event: DaemonEvent::TurnCompleted {
                session_id: sid,
                entry_id: EntryId::from("e-final"),
                usage: None,
            },
        }),
    });

    let tv = model.transcript_view();
    let mut actual_text = String::new();
    let mut actual_thought = String::new();
    let mut actual_stdout = String::new();
    for item in tv.items {
        match item {
            epsilon_ui_model::WebTranscriptItem::AssistantTurn(t) => {
                actual_text.push_str(&t.text);
                if let Some(th) = &t.thought {
                    actual_thought.push_str(&th.text);
                }
            }
            epsilon_ui_model::WebTranscriptItem::BashBlock(b) => {
                actual_stdout.push_str(&b.stdout);
            }
            _ => {}
        }
    }

    assert_eq!(
        shadow_text, actual_text,
        "AssistantText hot-patch shadow buffer mismatch"
    );
    assert_eq!(
        shadow_thought, actual_thought,
        "AssistantThought hot-patch shadow buffer mismatch"
    );
    assert_eq!(
        shadow_stdout, actual_stdout,
        "BashStdout hot-patch shadow buffer mismatch"
    );
    assert!(shadow_text.len() > 2_000);
}

#[test]
fn four_surface_logical_parity_across_web_macos_ios_and_tui() {
    let mut models = [
        UiModel::new(SurfaceCapabilities::web(), 900_000),
        UiModel::new(SurfaceCapabilities::macos(), 900_000),
        UiModel::new(SurfaceCapabilities::ios(), 900_000),
        UiModel::new(SurfaceCapabilities::tui(), 900_000),
    ];

    // Cyclic + multi-depth swarm roster (verifies cycle safety & coordinator+active-first sort)
    let roster = mk_roster(
        "sw-core",
        &[
            ("coordinator", MemberState::Waiting, None),
            ("z-worker", MemberState::Working, Some("coordinator")),
            ("a-worker", MemberState::Waiting, Some("coordinator")),
            ("m-retired", MemberState::Stopped, Some("coordinator")),
            ("cyc-a", MemberState::Working, Some("cyc-b")),
            ("cyc-b", MemberState::Waiting, Some("cyc-a")),
        ],
    );

    let mut inbox_items = vec![
        InboxProjectionItem {
            id: "resolved-older".to_owned(),
            tier: InboxTier::Resolved,
            created_at_ms: 100,
            updated_at_ms: 200,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "resolved-newest".to_owned(),
            tier: InboxTier::Resolved,
            created_at_ms: 50,
            updated_at_ms: 900,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "snoozed-later".to_owned(),
            tier: InboxTier::Snoozed,
            created_at_ms: 10,
            snoozed_until_ms: Some(9_000),
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "snoozed-earlier".to_owned(),
            tier: InboxTier::Snoozed,
            created_at_ms: 20,
            snoozed_until_ms: Some(3_000),
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "q-newer".to_owned(),
            tier: InboxTier::Questions,
            created_at_ms: 400,
            updated_at_ms: 400,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "q-oldest".to_owned(),
            tier: InboxTier::Questions,
            created_at_ms: 100,
            updated_at_ms: 999,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "appr-no-exp".to_owned(),
            tier: InboxTier::NeedsApproval,
            created_at_ms: 1,
            expires_at_ms: None,
            ..InboxProjectionItem::default()
        },
        InboxProjectionItem {
            id: "appr-exp-soon".to_owned(),
            tier: InboxTier::NeedsApproval,
            created_at_ms: 500,
            expires_at_ms: Some(950_000),
            ..InboxProjectionItem::default()
        },
    ];
    inbox_items.sort_by(cmp_inbox_projection_items);
    let mut snap = InboxProjectionSnapshot::from_items(inbox_items, 900_000, 42, None);
    sort_inbox_snapshot(&mut snap);

    for m in &mut models {
        m.state_mut().hydrate_swarm(roster.clone(), Vec::new(), 0);
        m.state_mut().inbox_projection = snap.clone();
    }

    let base_inbox = models[0].inbox_view();
    let base_sidebar = models[0].sidebar_tree_view();
    let base_board = models[0].board_view();
    let base_roster = models[0].agents_roster_view();
    let base_header = models[0].conversation_header_view();

    // Verify canonical 5-tier order on baseline
    let open_ids: Vec<&str> = base_inbox
        .visible_items
        .iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(
        open_ids,
        vec!["appr-exp-soon", "appr-no-exp", "q-oldest", "q-newer"]
    );
    let snoozed_ids: Vec<&str> = base_inbox
        .snoozed_items
        .iter()
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(snoozed_ids, vec!["snoozed-earlier", "snoozed-later"]);

    // Verify cycle-safe flattened tree (coordinator omitted; running Working agents visible by default,
    // Waiting/Stopped folded unless toggled) includes cyclic working node without dropping or looping
    let row_names: Vec<&str> = base_roster.rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(row_names, vec!["z-worker", "cyc-a"]);
    assert_eq!(base_roster.hidden_retired_count, 3); // a-worker, m-retired, cyc-b
    assert!(!row_names.contains(&"coordinator"));
    assert!(!row_names.contains(&"m-retired"));

    // Assert byte-identical logical views across Web, macOS, iOS, and TUI!
    for (idx, m) in models.iter().enumerate().skip(1) {
        assert_eq!(m.inbox_view(), base_inbox, "surface {idx} InboxView drift");
        assert_eq!(
            m.sidebar_tree_view(),
            base_sidebar,
            "surface {idx} SidebarTreeView drift"
        );
        assert_eq!(m.board_view(), base_board, "surface {idx} BoardView drift");
        assert_eq!(
            m.agents_roster_view(),
            base_roster,
            "surface {idx} AgentsRosterView drift"
        );
        assert_eq!(
            m.conversation_header_view(),
            base_header,
            "surface {idx} ConversationHeaderView drift"
        );
    }
}

#[test]
fn adversarial_fail_closed_target_node_bounds_and_duplex_voice_safety() {
    let mut model = UiModel::new(SurfaceCapabilities::ios(), 50_000);
    model.state_mut().local_peer_id = Some(PeerId::from("local"));
    model.state_mut().mesh_nodes = vec![
        mk_node(
            "local",
            "mac",
            NodeTrustTier::OwnerDevice,
            true,
            true,
            Some(NodeHealthState::Online),
            TransportPath::Local,
        ),
        mk_node(
            "owner-2",
            "ipad",
            NodeTrustTier::OwnerDevice,
            false,
            true,
            Some(NodeHealthState::Degraded),
            TransportPath::Relay,
        ),
        mk_node(
            "ephem",
            "vm",
            NodeTrustTier::EphemeralVm,
            false,
            true,
            Some(NodeHealthState::Online),
            TransportPath::DirectQuic,
        ),
        mk_node(
            "offline",
            "box",
            NodeTrustTier::DevServer,
            false,
            false,
            Some(NodeHealthState::Offline),
            TransportPath::Unreachable,
        ),
        mk_node(
            "skew",
            "old",
            NodeTrustTier::DevServer,
            false,
            true,
            Some(NodeHealthState::VersionSkew),
            TransportPath::DirectQuic,
        ),
        mk_node(
            "denied",
            "bad",
            NodeTrustTier::DevServer,
            false,
            true,
            Some(NodeHealthState::AuthDenied),
            TransportPath::DirectQuic,
        ),
    ];
    model.state_mut().mesh_peers = vec![mk_peer_record(
        "revoked-peer",
        "rev",
        NodeTrustTier::OwnerDevice,
        true,
    )];

    assert_eq!(
        model
            .state()
            .check_writability(&TargetNode::Local, RpcAccessClass::LocalOnly),
        WritabilityCheck::Writable
    );
    assert_eq!(
        model.state().check_writability(
            &TargetNode::Remote(PeerId::from("owner-2")),
            RpcAccessClass::LocalOrWritablePeer
        ),
        WritabilityCheck::Writable
    );
    assert_eq!(
        model.state().check_writability(
            &TargetNode::Remote(PeerId::from("ephem")),
            RpcAccessClass::LocalOrWritablePeer
        ),
        WritabilityCheck::ReadOnly {
            reason: ReadOnlyReason::EphemeralVmReadOnly
        }
    );
    assert_eq!(
        model.state().check_writability(
            &TargetNode::Remote(PeerId::from("offline")),
            RpcAccessClass::LocalOrWritablePeer
        ),
        WritabilityCheck::ReadOnly {
            reason: ReadOnlyReason::PeerOffline
        }
    );
    assert_eq!(
        model.state().check_writability(
            &TargetNode::Remote(PeerId::from("skew")),
            RpcAccessClass::LocalOrWritablePeer
        ),
        WritabilityCheck::ReadOnly {
            reason: ReadOnlyReason::PeerUnhealthy {
                state: NodeHealthState::VersionSkew
            }
        }
    );
    assert_eq!(
        model.state().check_writability(
            &TargetNode::Remote(PeerId::from("denied")),
            RpcAccessClass::LocalOrWritablePeer
        ),
        WritabilityCheck::ReadOnly {
            reason: ReadOnlyReason::PeerUnhealthy {
                state: NodeHealthState::AuthDenied
            }
        }
    );
    assert_eq!(
        model.state().check_writability(
            &TargetNode::Remote(PeerId::from("revoked-peer")),
            RpcAccessClass::LocalOrWritablePeer
        ),
        WritabilityCheck::ReadOnly {
            reason: ReadOnlyReason::PeerRevoked
        }
    );

    // Artifact Drawer: reject traversal, NUL, absolute paths, SVG images, and cap >256 KiB text & >12 tabs (`PR-08`).
    for bad in ["../secret", "/etc/passwd", "foo\0bar", "a\\b"] {
        let u = model.dispatch(UiIntent::OpenArtifactSource {
            source: ArtifactSource::WorkspaceFile {
                path: bad.to_owned(),
                project: None,
                line_anchor: None,
            },
        });
        assert!(u.effects.is_empty(), "must fail closed on bad path '{bad}'");
    }

    let huge = "x".repeat(MAX_TEXT_PREVIEW_BYTES + 10_000);
    let _ = model.apply_wire(UiWireInput::FilePreviewLoaded {
        uri: "epsilon://workspace/big.log".to_owned(),
        content: FilePreviewContent::Text {
            language_hint: "text".to_owned(),
            text: huge,
            total_bytes: (MAX_TEXT_PREVIEW_BYTES + 10_000) as u64,
            truncated: false,
            line_offset: 1,
        },
    });
    let drawer = model.file_drawer_view().drawer;
    assert!(drawer.truncated);
    assert!(drawer.content_text.unwrap().len() <= MAX_TEXT_PREVIEW_BYTES);

    let _ = model.apply_wire(UiWireInput::FilePreviewLoaded {
        uri: "epsilon://workspace/xss.svg".to_owned(),
        content: FilePreviewContent::Image {
            mime_type: "image/svg+xml".to_owned(),
            base64_data: "PHN2Zz48L3N2Zz4=".to_owned(),
        },
    });
    assert!(model.file_drawer_view().drawer.content_data_uri.is_none());
    assert!(model.file_drawer_view().drawer.error.is_some());

    for idx in 0..20 {
        model
            .state_mut()
            .artifact_drawer
            .tabs
            .push(epsilon_ui_model::ArtifactTabItem {
                title: format!("tab-{idx}"),
                filename: format!("file-{idx}.rs"),
                ..Default::default()
            });
    }
    model.state_mut().artifact_drawer.enforce_tab_bound();
    assert_eq!(model.file_drawer_view().drawer.tabs.len(), MAX_DRAWER_TABS);

    // Duplex Voice seam: barge-in + disconnect recovery + stop
    let start = model.dispatch(UiIntent::StartVoiceSession {
        target: VoiceTarget::ChiefOfStaff {
            peer_id: Some(PeerId::from("owner-2")),
        },
        provider_hint: Some("openai-realtime".to_owned()),
    });
    assert!(matches!(
        start.effects.as_slice(),
        [UiEffect::Voice {
            command: VoiceEffect::OpenDuplexSession { .. }
        }]
    ));
    let _ = model.apply_wire(UiWireInput::VoiceHost {
        event: VoiceHostEvent::SessionReady {
            session_id: "vs-99".to_owned(),
            sample_rate_hz: 24_000,
            provider: "openai-realtime".to_owned(),
        },
    });
    let _ = model.apply_wire(UiWireInput::VoiceHost {
        event: VoiceHostEvent::Disconnected {
            reason: "network drop".to_owned(),
            recoverable: true,
        },
    });
    assert!(matches!(
        model.voice_bar_view().phase,
        VoiceSessionPhase::Reconnecting { attempt: 1, .. }
    ));
    let stop = model.dispatch(UiIntent::StopVoiceSession);
    assert!(matches!(
        stop.effects.as_slice(),
        [UiEffect::Voice {
            command: VoiceEffect::CloseDuplexSession { .. }
        }]
    ));
    assert_eq!(model.voice_bar_view().phase, VoiceSessionPhase::Idle);

    let _ = RpcResponse::ok(RpcId::from(1), json!({}));
}

#[test]
fn project_first_sidebar_and_org_tree_four_surface_parity_and_double_run_determinism() {
    use epsilon_proto::{
        GatewayNodeSnapshot, MeshGatewaySnapshot, NodeCapabilities, NodeTrustTier, ProjectRecord,
        WorkspaceMode,
    };
    use epsilon_ui_model::{SidebarFilterMode, SwarmKey};

    fn make_project(slug: &str, title: &str, repo_path: &str) -> ProjectRecord {
        ProjectRecord {
            slug: ProjectSlug::from(slug),
            title: title.to_owned(),
            repo_path: repo_path.to_owned(),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: Vec::new(),
            reflection_policy: Default::default(),
            direnv_mode: None,
            cos: None,
            created_at_ms: 10,
            updated_at_ms: 20,
        }
    }

    fn make_member(
        name: &str,
        sid: &str,
        state: MemberState,
        parent: Option<&str>,
        depth: u32,
        host_peer: Option<PeerId>,
    ) -> SwarmMember {
        SwarmMember {
            name: name.to_owned(),
            session_id: SessionId::from(sid),
            state,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: format!("/code/ws/{name}"),
            branch: Some(format!("epsilon/{name}")),
            spawned_by: parent.map(str::to_owned),
            parent: parent.map(str::to_owned),
            host_peer,
            ephemeral: false,
            depth,
            last_board_seq: 5,
            dispatch_epoch: 1,
            fault_counters: Default::default(),
            disposition: None,
        }
    }

    fn run_trace(caps: SurfaceCapabilities) -> Vec<(String, String)> {
        let mut model = UiModel::new(caps, 1_700_000_000_000);
        let boot = model.bootstrap();
        let gw_id = boot
            .effects
            .iter()
            .find_map(|e| match e {
                UiEffect::RpcCall { id, method, .. } if method == "mesh.gateway.snapshot" => {
                    Some(*id)
                }
                _ => None,
            })
            .expect("bootstrap gateway snapshot id");

        let local_peer = PeerId::from("peer-laptop");
        let remote_peer = PeerId::from("peer-workstation");

        // 3-level local swarm under `epsilon`
        let mut local_members = BTreeMap::new();
        local_members.insert(
            "coordinator".to_owned(),
            make_member("coordinator", "s-l-0", MemberState::Waiting, None, 0, None),
        );
        local_members.insert(
            "dir-ui".to_owned(),
            make_member(
                "dir-ui",
                "s-l-1",
                MemberState::Working,
                Some("coordinator"),
                1,
                None,
            ),
        );
        local_members.insert(
            "eng-active".to_owned(),
            make_member(
                "eng-active",
                "s-l-2",
                MemberState::Working,
                Some("dir-ui"),
                2,
                None,
            ),
        );
        local_members.insert(
            "eng-retired".to_owned(),
            make_member(
                "eng-retired",
                "s-l-3",
                MemberState::Stopped,
                Some("dir-ui"),
                2,
                None,
            ),
        );
        local_members.insert(
            "dir-retired".to_owned(),
            make_member(
                "dir-retired",
                "s-l-4",
                MemberState::Killed,
                Some("coordinator"),
                1,
                None,
            ),
        );
        let local_swarm = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Local Self Host".to_owned(),
            base_repo_path: "/code/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members: local_members,
            stall_timeout_ms: None,
            created_at_ms: 10,
            archived: false,
            archived_at_ms: None,
        };

        // Remote swarm sharing identical SwarmId `self-host` under `epsilon` on remote peer
        let mut remote_members = BTreeMap::new();
        remote_members.insert(
            "coordinator".to_owned(),
            make_member(
                "coordinator",
                "s-r-0",
                MemberState::Working,
                None,
                0,
                Some(remote_peer.clone()),
            ),
        );
        remote_members.insert(
            "worker-r".to_owned(),
            make_member(
                "worker-r",
                "s-r-1",
                MemberState::Working,
                Some("coordinator"),
                1,
                Some(remote_peer.clone()),
            ),
        );
        let remote_swarm = SwarmRoster {
            swarm_id: SwarmId::from("self-host"),
            title: "Remote Self Host".to_owned(),
            base_repo_path: "/srv/epsilon".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            members: remote_members,
            stall_timeout_ms: None,
            created_at_ms: 20,
            archived: false,
            archived_at_ms: None,
        };

        // Idle local swarm under `archive`
        let mut idle_members = BTreeMap::new();
        idle_members.insert(
            "coordinator".to_owned(),
            make_member("coordinator", "s-i-0", MemberState::Stopped, None, 0, None),
        );
        let idle_swarm = SwarmRoster {
            swarm_id: SwarmId::from("old-run"),
            title: "Old Run".to_owned(),
            base_repo_path: "/code/archive".to_owned(),
            project: Some(ProjectSlug::from("archive")),
            members: idle_members,
            stall_timeout_ms: None,
            created_at_ms: 1,
            archived: false,
            archived_at_ms: None,
        };

        let snapshot = MeshGatewaySnapshot {
            local_peer_id: local_peer.clone(),
            nodes: vec![
                GatewayNodeSnapshot {
                    peer_id: local_peer,
                    label: "Laptop".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: true,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![
                        make_project("epsilon", "Epsilon", "/code/epsilon"),
                        make_project("archive", "Archive Lab", "/code/archive"),
                    ],
                    swarms: vec![local_swarm.clone(), idle_swarm],
                    sessions: vec![
                        json!({
                            "session_id": "sess-direct-eps",
                            "title": "Direct Fix",
                            "workspace_path": "/code/epsilon/crates",
                            "state": "running_tool",
                            "project_key": "epsilon"
                        }),
                        json!({
                            "session_id": "sess-solo-free",
                            "title": "Freeform",
                            "workspace_path": "/tmp/free",
                            "state": "idle"
                        }),
                    ],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(100),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
                GatewayNodeSnapshot {
                    peer_id: remote_peer.clone(),
                    label: "Workstation".to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    is_local: false,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![make_project(
                        "remote-only",
                        "Remote Core",
                        "/srv/remote-only",
                    )],
                    swarms: vec![remote_swarm],
                    sessions: vec![],
                    cos_agents: Vec::new(),
                    last_refreshed_ms: Some(200),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
            ],
            budgets: vec![],
            pending_approvals_count: 0,
            relay: None,
        };

        let _ = model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::from(gw_id),
                serde_json::to_value(snapshot).unwrap(),
            )),
        });
        model.state_mut().hydrate_swarm(local_swarm, Vec::new(), 5);

        let snap = |m: &UiModel| {
            (
                serde_json::to_string(&m.sidebar_tree_view()).expect("sidebar json"),
                serde_json::to_string(&m.agents_roster_view()).expect("roster json"),
            )
        };

        let mut trace = Vec::new();
        trace.push(snap(&model));

        // Verify initial invariants
        let sb0 = model.sidebar_tree_view();
        assert_eq!(sb0.active_projects.len(), 1);
        assert_eq!(sb0.active_projects[0].slug, ProjectSlug::from("epsilon"));
        assert_eq!(sb0.active_projects[0].active_swarms.len(), 2);
        assert_eq!(sb0.active_projects[0].sessions.len(), 1);
        assert_eq!(sb0.idle_projects_count, 2);
        assert_eq!(sb0.solo_sessions.len(), 1);

        // Coordinator flattened out of tree: dir-ui promoted to depth 0, eng-active to depth 1.
        let ar0 = model.agents_roster_view();
        assert_eq!(ar0.rows.len(), 2);
        assert_eq!(ar0.rows[0].role_label, "Director");
        assert_eq!(ar0.rows[0].depth, 0);
        assert_eq!(ar0.rows[0].prefix, "");
        assert_eq!(ar0.rows[1].role_label, "Worker");
        assert_eq!(ar0.rows[1].depth, 1);
        assert_eq!(ar0.rows[1].prefix, "└─ ");
        assert_eq!(ar0.rows[1].ancestor_continuations, vec![false]);

        let intents = vec![
            UiIntent::ToggleSwarmTreeNode {
                swarm_id: "self-host".to_owned(),
                host_peer: None,
                member_name: "dir-ui".to_owned(),
            },
            UiIntent::ToggleProjectGroup {
                slug: ProjectSlug::from("archive"),
            },
            UiIntent::ToggleIdleProjects,
            UiIntent::SetSidebarFilterMode {
                mode: SidebarFilterMode::All,
            },
            UiIntent::ToggleProjectIdleSwarms {
                slug: ProjectSlug::from("archive"),
            },
            UiIntent::SetSidebarQuery {
                query: "eng-active".to_owned(),
            },
            UiIntent::SetSidebarQuery {
                query: String::new(),
            },
            UiIntent::Ui(UiEvent::ToggleAgentsRetired),
            UiIntent::ToggleSwarmTreeNode {
                swarm_id: "self-host".to_owned(),
                host_peer: None,
                member_name: "dir-ui".to_owned(),
            },
        ];

        for intent in intents {
            let _ = model.dispatch(intent);
            trace.push(snap(&model));
        }

        // Verify local collapse did NOT collapse remote `self-host`
        assert!(
            !model
                .state()
                .collapsed_swarm_nodes
                .contains_key(&SwarmKey::remote(remote_peer, SwarmId::from("self-host")))
        );

        // Final AgentsRosterView has all 4 non-coordinator workers with unbroken rails
        let ar_final = model.agents_roster_view();
        assert_eq!(ar_final.rows.len(), 4);
        assert_eq!(ar_final.rows[0].depth, 0);
        assert_eq!(ar_final.rows[0].prefix, "");
        assert_eq!(ar_final.rows[1].prefix, "├─ ");
        assert_eq!(ar_final.rows[1].ancestor_continuations, vec![true]);
        assert_eq!(ar_final.rows[2].prefix, "└─ ");
        assert_eq!(ar_final.rows[3].depth, 0);
        assert_eq!(ar_final.rows[3].prefix, "");

        trace
    }

    let surfaces = [
        SurfaceCapabilities::web(),
        SurfaceCapabilities::macos(),
        SurfaceCapabilities::ios(),
        SurfaceCapabilities::tui(),
    ];

    let baseline = run_trace(surfaces[0]);
    // Double-run replay determinism on baseline
    assert_eq!(baseline, run_trace(surfaces[0]), "double-run replay drift");

    // 4-surface cross-client parity
    for (idx, caps) in surfaces.iter().enumerate().skip(1) {
        assert_eq!(
            run_trace(*caps),
            baseline,
            "surface {idx} SidebarTreeView/AgentsRosterView parity drift"
        );
    }
}
