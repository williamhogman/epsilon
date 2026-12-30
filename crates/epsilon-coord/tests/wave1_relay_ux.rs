//! Wave 1 (ADR 0029) Epsilon domain tests:
//! 1. Mandatory `SEC-11` `Sealed` project exclusion for Tier A public relays across
//!    `PresenceBeaconV1`, `ActiveFocusPointerV1`, and `EncryptedUiSnapshotV1`.
//! 2. Deterministic `AgentTree` fleet auto-router (`resolve_best_node_for_path`) ranking:
//!    Local win, `AlwaysOn > Portable > Mobile`, `Live > Sleeping`, lowest cached RTT,
//!    lexicographical `PeerId` tie-break, `RemoteSleepingQueueOffline`, and explicit `--node` override.

use std::collections::{BTreeMap, BTreeSet};

use epsilon_coord::{
    ActiveFocusPointerV1, CoordError, EncryptedUiSnapshotV1, FleetPeerEntry, LocalNodeRouteState,
    NodeAnnouncement, NodeLifecycleState, PowerClass, PresenceBeaconV1, ProtocolVersionRange,
    RelayPrivacyTier, RouteDecision, ScopeSyncWatermark, SnapshotAgentNode, SnapshotAttentionItem,
    SubtreePlacementHint, SubtreeRole, filter_focus_for_tier, filter_focus_for_tier_a,
    filter_presence_for_tier, filter_presence_for_tier_a, filter_ui_snapshot_for_tier,
    filter_ui_snapshot_for_tier_a, path_matches_sealed_project, resolve_best_node_for_path,
    scope_matches_sealed_project,
};
use epsilon_crypto::Ed25519KeyPair;
use epsilon_proto::{PeerId, ProjectSlug};

fn sample_beacon(
    seed: u8,
    slot: &str,
    power_class: PowerClass,
    lifecycle_state: NodeLifecycleState,
    hints: Vec<SubtreePlacementHint>,
) -> (PeerId, PresenceBeaconV1) {
    let kp = Ed25519KeyPair::from_secret_bytes(&[seed; 32]);
    let peer_id = kp.peer_id();
    let ann = NodeAnnouncement::sign(
        peer_id.clone(),
        &kp,
        Some("https://relay.example.test".to_owned()),
        vec!["198.51.100.10:4433".to_owned()],
        1,
        1_800_000_000_000,
    )
    .expect("sign ann");
    let beacon = PresenceBeaconV1 {
        announcement: ann,
        relay_slot_id: slot.to_owned(),
        daemon_static_x25519_pub: "aa".repeat(32),
        daemon_version: "0.9.0".to_owned(),
        protocol_range: ProtocolVersionRange {
            min_version: 1,
            max_version: 2,
        },
        power_class,
        lifecycle_state,
        placement_hints: hints,
    };
    (peer_id, beacon)
}

#[test]
fn sec11_sealed_projects_stripped_from_presence_focus_and_ui_snapshot_on_tier_a() {
    let mut sealed = BTreeSet::new();
    sealed.insert(ProjectSlug::from("secret-vault"));
    sealed.insert(ProjectSlug::from("private-tax"));

    let (peer_id, beacon) = sample_beacon(
        0x11,
        "0123456789abcdef0123456789abcdef",
        PowerClass::AlwaysOn,
        NodeLifecycleState::Live,
        vec![
            SubtreePlacementHint {
                tree_prefix: "/epsilon".to_owned(),
                project_slug: ProjectSlug::from("epsilon"),
                role: SubtreeRole::Authoritative,
                active_session_count: 2,
                active_swarms: vec!["swarm-1".to_owned()],
            },
            SubtreePlacementHint {
                tree_prefix: "/secret-vault".to_owned(),
                project_slug: ProjectSlug::from("secret-vault"),
                role: SubtreeRole::Authoritative,
                active_session_count: 1,
                active_swarms: vec!["vault-swarm".to_owned()],
            },
            // Even if project_slug were mismatched, a tree_prefix under a sealed project is stripped!
            SubtreePlacementHint {
                tree_prefix: "/private-tax/2026".to_owned(),
                project_slug: ProjectSlug::from("other"),
                role: SubtreeRole::Replica,
                active_session_count: 1,
                active_swarms: vec![],
            },
        ],
    );

    // 1. PresenceBeaconV1 Tier A filter strips all Sealed placement hints.
    let filtered_beacon = filter_presence_for_tier_a(&beacon, &sealed);
    assert_eq!(filtered_beacon.placement_hints.len(), 1);
    assert_eq!(
        filtered_beacon.placement_hints[0].project_slug.as_str(),
        "epsilon"
    );
    let beacon_json = serde_json::to_string(&filtered_beacon).expect("json");
    assert!(!beacon_json.contains("secret-vault"));
    assert!(!beacon_json.contains("private-tax"));
    assert!(!beacon_json.contains("vault-swarm"));
    assert_eq!(
        filter_presence_for_tier(RelayPrivacyTier::TierAPublic, &beacon, &sealed),
        filtered_beacon
    );

    // 2. ActiveFocusPointerV1 Tier A filter returns None for Sealed projects & Some for Standard!
    let sealed_focus = ActiveFocusPointerV1 {
        source_peer_id: peer_id.clone(),
        host_peer_id: peer_id.clone(),
        project_slug: ProjectSlug::from("secret-vault"),
        tree_path: "/secret-vault/worker".to_owned(),
        session_id: "sess-sealed-1".to_owned(),
        active_turn_id: Some("turn-99".to_owned()),
        updated_at_ms: 1_750_000_000_000,
    };
    assert!(
        filter_focus_for_tier_a(&sealed_focus, &sealed).is_none(),
        "Sealed ActiveFocusPointerV1 MUST return None on Tier A"
    );
    assert!(filter_focus_for_tier(RelayPrivacyTier::TierAPublic, &sealed_focus, &sealed).is_none());

    // Even if project_slug differs, a tree_path inside a Sealed project returns None fail-closed!
    let path_leak_focus = ActiveFocusPointerV1 {
        project_slug: ProjectSlug::from("epsilon"),
        tree_path: "/private-tax/sub".to_owned(),
        ..sealed_focus.clone()
    };
    assert!(filter_focus_for_tier_a(&path_leak_focus, &sealed).is_none());

    let standard_focus = ActiveFocusPointerV1 {
        project_slug: ProjectSlug::from("epsilon"),
        tree_path: "/epsilon/maker".to_owned(),
        ..sealed_focus
    };
    standard_focus.validate_size().expect("<= 1 KiB");
    assert_eq!(
        filter_focus_for_tier_a(&standard_focus, &sealed),
        Some(standard_focus.clone())
    );

    // Oversized ActiveFocusPointerV1 (> 1 KiB) fails closed!
    let huge_focus = ActiveFocusPointerV1 {
        session_id: "x".repeat(1100),
        ..standard_focus
    };
    assert!(matches!(
        huge_focus.validate_size(),
        Err(CoordError::PayloadTooLarge)
    ));

    // 3. EncryptedUiSnapshotV1 Tier A filter strips ALL Sealed tree nodes, subtrees, cards, and watermarks!
    let snapshot = EncryptedUiSnapshotV1 {
        version: 1,
        source_peer_id: peer_id.clone(),
        agent_tree: vec![SnapshotAgentNode {
            path: "/".to_owned(),
            agent_id: "user-agent".to_owned(),
            name: "User Agent".to_owned(),
            project_slug: None,
            state: "idle".to_owned(),
            host_peer: Some(peer_id.clone()),
            active_turn_id: None,
            children: vec![
                SnapshotAgentNode {
                    path: "/epsilon".to_owned(),
                    agent_id: "epsilon-root".to_owned(),
                    name: "Epsilon".to_owned(),
                    project_slug: Some(ProjectSlug::from("epsilon")),
                    state: "working".to_owned(),
                    host_peer: Some(peer_id.clone()),
                    active_turn_id: Some("turn-1".to_owned()),
                    children: vec![],
                },
                SnapshotAgentNode {
                    path: "/secret-vault".to_owned(),
                    agent_id: "vault-root".to_owned(),
                    name: "TOP SECRET VAULT TITLE".to_owned(),
                    project_slug: Some(ProjectSlug::from("secret-vault")),
                    state: "streaming".to_owned(),
                    host_peer: Some(peer_id.clone()),
                    active_turn_id: Some("vault-turn-42".to_owned()),
                    children: vec![SnapshotAgentNode {
                        path: "/secret-vault/child".to_owned(),
                        agent_id: "vault-child".to_owned(),
                        name: "NESTED SECRET CHILD".to_owned(),
                        project_slug: None,
                        state: "working".to_owned(),
                        host_peer: None,
                        active_turn_id: None,
                        children: vec![],
                    }],
                },
            ],
        }],
        attention_inbox: vec![
            SnapshotAttentionItem {
                item_id: "card-open-1".to_owned(),
                kind: "decision_request".to_owned(),
                project_slug: Some(ProjectSlug::from("epsilon")),
                tree_path: Some("/epsilon/maker".to_owned()),
                title: "Approve public PR".to_owned(),
                summary: "Ready for review".to_owned(),
                created_at_ms: 1_750_000_000_000,
            },
            SnapshotAttentionItem {
                item_id: "card-sealed-1".to_owned(),
                kind: "approval".to_owned(),
                project_slug: Some(ProjectSlug::from("secret-vault")),
                tree_path: Some("/secret-vault/op".to_owned()),
                title: "SEALED CARD TITLE".to_owned(),
                summary: "CONFIDENTIAL PAYLOAD".to_owned(),
                created_at_ms: 1_750_000_000_001,
            },
            SnapshotAttentionItem {
                item_id: "card-sealed-path-only".to_owned(),
                kind: "alert".to_owned(),
                project_slug: None,
                tree_path: Some("/private-tax/filing".to_owned()),
                title: "PRIVATE TAX ALERT".to_owned(),
                summary: "NEVER LEAK".to_owned(),
                created_at_ms: 1_750_000_000_002,
            },
        ],
        scope_watermarks: vec![
            ScopeSyncWatermark {
                scope_id: "project:epsilon".to_owned(),
                project_slug: Some(ProjectSlug::from("epsilon")),
                latest_seq: 12,
                head_hash_hex: "11".repeat(32),
            },
            ScopeSyncWatermark {
                scope_id: "project:secret-vault".to_owned(),
                project_slug: Some(ProjectSlug::from("secret-vault")),
                latest_seq: 7,
                head_hash_hex: "22".repeat(32),
            },
            ScopeSyncWatermark {
                scope_id: "swarm:private-tax/audit".to_owned(),
                project_slug: None,
                latest_seq: 3,
                head_hash_hex: "33".repeat(32),
            },
        ],
        created_at_ms: 1_750_000_000_010,
    };

    let filtered_snap = filter_ui_snapshot_for_tier_a(&snapshot, &sealed);
    assert_eq!(filtered_snap.agent_tree[0].children.len(), 1);
    assert_eq!(filtered_snap.agent_tree[0].children[0].path, "/epsilon");
    assert_eq!(filtered_snap.attention_inbox.len(), 1);
    assert_eq!(filtered_snap.attention_inbox[0].item_id, "card-open-1");
    assert_eq!(filtered_snap.scope_watermarks.len(), 1);
    assert_eq!(
        filtered_snap.scope_watermarks[0].scope_id,
        "project:epsilon"
    );

    let snap_json = serde_json::to_string(&filtered_snap).expect("serialize snapshot");
    for forbidden in [
        "secret-vault",
        "private-tax",
        "TOP SECRET VAULT TITLE",
        "NESTED SECRET CHILD",
        "vault-turn-42",
        "SEALED CARD TITLE",
        "CONFIDENTIAL PAYLOAD",
        "PRIVATE TAX ALERT",
        "NEVER LEAK",
        "card-sealed-1",
    ] {
        assert!(
            !snap_json.contains(forbidden),
            "Tier A snapshot JSON MUST NOT contain sealed string '{forbidden}': {snap_json}"
        );
    }
    assert_eq!(
        filter_ui_snapshot_for_tier(RelayPrivacyTier::TierAPublic, &snapshot, &sealed),
        filtered_snap
    );
}

#[test]
fn fleet_auto_router_deterministic_ranking_and_explicit_override() {
    let local_kp = Ed25519KeyPair::from_secret_bytes(&[0x01; 32]);
    let local_peer = local_kp.peer_id();

    let hint_eps = SubtreePlacementHint {
        tree_prefix: "/epsilon".to_owned(),
        project_slug: ProjectSlug::from("epsilon"),
        role: SubtreeRole::Authoritative,
        active_session_count: 1,
        active_swarms: vec![],
    };
    let hint_sleep_only = SubtreePlacementHint {
        tree_prefix: "/laptop-proj".to_owned(),
        project_slug: ProjectSlug::from("laptop-proj"),
        role: SubtreeRole::Authoritative,
        active_session_count: 1,
        active_swarms: vec![],
    };

    let (always_on_peer, always_on_beacon) = sample_beacon(
        0x10,
        "10101010101010101010101010101010",
        PowerClass::AlwaysOn,
        NodeLifecycleState::Live,
        vec![hint_eps.clone()],
    );
    let (portable_peer, portable_beacon) = sample_beacon(
        0x20,
        "20202020202020202020202020202020",
        PowerClass::Portable,
        NodeLifecycleState::Live,
        vec![hint_eps.clone()],
    );
    let (sleeping_peer, sleeping_beacon) = sample_beacon(
        0x30,
        "30303030303030303030303030303030",
        PowerClass::AlwaysOn,
        NodeLifecycleState::Sleeping { since_ms: 999_000 },
        vec![hint_eps.clone(), hint_sleep_only],
    );

    let mut fleet = BTreeMap::new();
    fleet.insert(
        always_on_peer.clone(),
        FleetPeerEntry {
            beacon: always_on_beacon.clone(),
            cached_rtt_ms: Some(45),
        },
    );
    fleet.insert(
        portable_peer.clone(),
        FleetPeerEntry {
            beacon: portable_beacon.clone(),
            cached_rtt_ms: Some(12),
        },
    );
    fleet.insert(
        sleeping_peer.clone(),
        FleetPeerEntry {
            beacon: sleeping_beacon.clone(),
            cached_rtt_ms: Some(5),
        },
    );

    // 1. Local node wins when it hosts `/epsilon`.
    let local_with_eps = LocalNodeRouteState {
        peer_id: local_peer.clone(),
        placement_hints: vec![hint_eps.clone()],
    };
    assert_eq!(
        resolve_best_node_for_path("/epsilon/worker", None, &local_with_eps, &fleet),
        RouteDecision::Local
    );

    // 2. When local does NOT host `/epsilon`, `AlwaysOn` Live beats `Portable` Live (even with lower RTT).
    let local_empty = LocalNodeRouteState {
        peer_id: local_peer.clone(),
        placement_hints: vec![],
    };
    assert_eq!(
        resolve_best_node_for_path("/epsilon/worker", None, &local_empty, &fleet),
        RouteDecision::RemoteLive {
            peer_id: always_on_peer.clone(),
            beacon: Box::new(always_on_beacon.clone()),
        }
    );

    // 3. `Live` Portable beats `Sleeping` AlwaysOn!
    let mut fleet_no_live_server = fleet.clone();
    fleet_no_live_server.remove(&always_on_peer);
    assert_eq!(
        resolve_best_node_for_path("/epsilon", None, &local_empty, &fleet_no_live_server),
        RouteDecision::RemoteLive {
            peer_id: portable_peer.clone(),
            beacon: Box::new(portable_beacon.clone()),
        }
    );

    // 4. Only `Sleeping` remote hosts `/laptop-proj` -> returns RemoteSleepingQueueOffline!
    assert_eq!(
        resolve_best_node_for_path("/laptop-proj/task", None, &local_empty, &fleet),
        RouteDecision::RemoteSleepingQueueOffline {
            peer_id: sleeping_peer.clone(),
            since_ms: 999_000,
        }
    );

    // 5. Lowest cached RTT & lexicographical PeerId tie-break among equal `(Live, AlwaysOn)` peers!
    let (server_fast_peer, server_fast_beacon) = sample_beacon(
        0x40,
        "40404040404040404040404040404040",
        PowerClass::AlwaysOn,
        NodeLifecycleState::Live,
        vec![hint_eps.clone()],
    );
    let mut fleet_rtt = fleet.clone();
    fleet_rtt.insert(
        server_fast_peer.clone(),
        FleetPeerEntry {
            beacon: server_fast_beacon.clone(),
            cached_rtt_ms: Some(15),
        },
    );
    assert_eq!(
        resolve_best_node_for_path("/epsilon", None, &local_empty, &fleet_rtt),
        RouteDecision::RemoteLive {
            peer_id: server_fast_peer.clone(),
            beacon: Box::new(server_fast_beacon),
        }
    );
    // Equal RTT -> lexicographically smaller PeerId wins deterministically!
    fleet_rtt.get_mut(&server_fast_peer).unwrap().cached_rtt_ms = Some(45);
    let expected_tie_winner = if always_on_peer.as_str() < server_fast_peer.as_str() {
        always_on_peer.clone()
    } else {
        server_fast_peer.clone()
    };
    match resolve_best_node_for_path("/epsilon", None, &local_empty, &fleet_rtt) {
        RouteDecision::RemoteLive { peer_id, .. } => assert_eq!(peer_id, expected_tie_winner),
        other => panic!("expected RemoteLive tie winner, got {other:?}"),
    }

    // 6. Explicit `--node` override ALWAYS wins (even over Local!).
    assert_eq!(
        resolve_best_node_for_path(
            "/epsilon",
            Some(portable_peer.as_str()),
            &local_with_eps,
            &fleet,
        ),
        RouteDecision::RemoteLive {
            peer_id: portable_peer,
            beacon: Box::new(portable_beacon),
        }
    );
    assert_eq!(
        resolve_best_node_for_path(
            "/epsilon",
            Some(sleeping_peer.as_str()),
            &local_with_eps,
            &fleet,
        ),
        RouteDecision::RemoteSleepingQueueOffline {
            peer_id: sleeping_peer,
            since_ms: 999_000,
        }
    );
    assert_eq!(
        resolve_best_node_for_path("/epsilon", Some("local"), &local_empty, &fleet),
        RouteDecision::Local
    );

    // 7. Unknown path -> NotFound.
    assert_eq!(
        resolve_best_node_for_path("/unknown-project", None, &local_empty, &fleet),
        RouteDecision::NotFound
    );
}

#[test]
fn sec11_sealed_exclusion_blocks_case_backslash_dot_traversal_and_scope_delimiter_bypasses() {
    let mut sealed = BTreeSet::new();
    sealed.insert(ProjectSlug::from("secret-vault"));

    // 1. Path normalization + ASCII case-insensitivity + fail-closed `..` traversal!
    for bypass_path in [
        "/secret-vault/agent",
        "/SECRET-VAULT/agent",
        "//SeCrEt-VaUlT/task",
        "/./secret-vault/agent",
        "\\secret-vault\\agent",
        "\\SECRET-VAULT\\sub\\task",
        "/public/../secret-vault/agent",
        "/public/sub/../../anything",
        "..\\secret-vault",
    ] {
        assert!(
            path_matches_sealed_project(bypass_path, &sealed),
            "bypass path '{bypass_path}' MUST be excluded fail-closed"
        );
    }
    assert!(!path_matches_sealed_project("/public/agent", &sealed));
    assert!(!path_matches_sealed_project(
        "/secret-vault-public/agent",
        &sealed
    ));

    // 2. Scope normalization across `:`, `/`, `.` + case + `..` traversal!
    for bypass_scope in [
        "project:secret-vault",
        "PROJECT:SECRET-VAULT",
        "project:SECRET-VAULT.sub",
        "project:secret-vault:child",
        "swarm:SECRET-VAULT/worker",
        "swarm:secret-vault.room",
        "project:./secret-vault/task",
        "project:public/../secret-vault",
        "SECRET-VAULT.meta",
    ] {
        assert!(
            scope_matches_sealed_project(bypass_scope, &sealed),
            "bypass scope '{bypass_scope}' MUST be excluded fail-closed"
        );
    }
    assert!(!scope_matches_sealed_project("project:public", &sealed));
    assert!(!scope_matches_sealed_project(
        "project:secret-vault-open",
        &sealed
    ));

    // 3. End-to-end Tier A filters reject case-variant slugs & traversal paths!
    let (peer, beacon) = sample_beacon(
        0x77,
        "aa".repeat(16).as_str(),
        PowerClass::AlwaysOn,
        NodeLifecycleState::Live,
        vec![
            SubtreePlacementHint {
                project_slug: ProjectSlug::from("public"),
                tree_prefix: "/public/../secret-vault".to_owned(),
                role: SubtreeRole::Authoritative,
                active_session_count: 1,
                active_swarms: vec![],
            },
            SubtreePlacementHint {
                project_slug: ProjectSlug::from("public"),
                tree_prefix: "/./SECRET-VAULT/x".to_owned(),
                role: SubtreeRole::Authoritative,
                active_session_count: 1,
                active_swarms: vec![],
            },
            SubtreePlacementHint {
                project_slug: ProjectSlug::from("SECRET-VAULT"),
                tree_prefix: "/innocent-looking".to_owned(),
                role: SubtreeRole::Authoritative,
                active_session_count: 1,
                active_swarms: vec![],
            },
            SubtreePlacementHint {
                project_slug: ProjectSlug::from("public"),
                tree_prefix: "/public/ok".to_owned(),
                role: SubtreeRole::Authoritative,
                active_session_count: 2,
                active_swarms: vec![],
            },
        ],
    );
    let filtered_beacon = filter_presence_for_tier_a(&beacon, &sealed);
    assert_eq!(filtered_beacon.placement_hints.len(), 1);
    assert_eq!(filtered_beacon.placement_hints[0].tree_prefix, "/public/ok");

    let focus_bypass_trav = ActiveFocusPointerV1 {
        source_peer_id: peer.clone(),
        host_peer_id: peer.clone(),
        project_slug: ProjectSlug::from("public"),
        tree_path: "/public/../secret-vault/task".to_owned(),
        session_id: "sess-1".to_owned(),
        active_turn_id: None,
        updated_at_ms: 1000,
    };
    assert!(filter_focus_for_tier_a(&focus_bypass_trav, &sealed).is_none());

    let focus_bypass_case_slug = ActiveFocusPointerV1 {
        project_slug: ProjectSlug::from("SECRET-VAULT"),
        tree_path: "/innocent/task".to_owned(),
        ..focus_bypass_trav
    };
    assert!(filter_focus_for_tier_a(&focus_bypass_case_slug, &sealed).is_none());

    let snapshot = EncryptedUiSnapshotV1 {
        version: 1,
        source_peer_id: peer.clone(),
        agent_tree: vec![
            SnapshotAgentNode {
                path: "/public/../secret-vault/worker".to_owned(),
                agent_id: "n-bad-trav".to_owned(),
                name: "bad".to_owned(),
                project_slug: Some(ProjectSlug::from("public")),
                state: "running".to_owned(),
                host_peer: Some(peer.clone()),
                active_turn_id: None,
                children: Vec::new(),
            },
            SnapshotAgentNode {
                path: "\\SECRET-VAULT\\worker".to_owned(),
                agent_id: "n-bad-case".to_owned(),
                name: "bad2".to_owned(),
                project_slug: None,
                state: "running".to_owned(),
                host_peer: None,
                active_turn_id: None,
                children: Vec::new(),
            },
            SnapshotAgentNode {
                path: "/public/worker".to_owned(),
                agent_id: "n-ok".to_owned(),
                name: "ok".to_owned(),
                project_slug: Some(ProjectSlug::from("public")),
                state: "idle".to_owned(),
                host_peer: Some(peer),
                active_turn_id: None,
                children: Vec::new(),
            },
        ],
        attention_inbox: vec![SnapshotAttentionItem {
            item_id: "att-bad".to_owned(),
            kind: "approval".to_owned(),
            project_slug: Some(ProjectSlug::from("public")),
            tree_path: Some("/./SECRET-VAULT/task".to_owned()),
            title: "SECRET".to_owned(),
            summary: "secret".to_owned(),
            created_at_ms: 1000,
        }],
        scope_watermarks: vec![ScopeSyncWatermark {
            scope_id: "PROJECT:SECRET-VAULT.events".to_owned(),
            project_slug: None,
            latest_seq: 9,
            head_hash_hex: "cc".repeat(32),
        }],
        created_at_ms: 1000,
    };
    let filtered_snap = filter_ui_snapshot_for_tier_a(&snapshot, &sealed);
    assert_eq!(filtered_snap.agent_tree.len(), 1);
    assert_eq!(filtered_snap.agent_tree[0].agent_id, "n-ok");
    assert!(filtered_snap.attention_inbox.is_empty());
    assert!(filtered_snap.scope_watermarks.is_empty());
}
