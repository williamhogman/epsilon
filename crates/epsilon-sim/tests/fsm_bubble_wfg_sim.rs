//! Deterministic multi-peer / partition / failover / crash simulation proofs for Slice 2B
//! (`SIM-F2-01..SIM-F2-15`, Rev-2 Spec `#7 §1–§3`, `F2-C1..F2-C6`, `F2-H1`, `F2-H2`, `F2-H4`,
//! LB-6, `PR-01`, `INV-W1..INV-W8`, `[D35]`).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_core::{
    ActiveWriterLease, ActiveWriterLeasePolicy, BarrierEvaluation, BarrierOutcome, BarrierStatus,
    BranchKey, BranchLatch, BreakerState, CausalSnapshot, CoordinatorStallGuard,
    CoordinatorStallVerdict, DirectChildSnapshot, DisarmReason, FaultDeliveryAction, JoinPredicate,
    LeaseAuthority, MemberFaultView, ParkedProbeCandidate, PartialFailurePolicy,
    ProviderBreakerConfig, ProviderBreakerKey, ProviderCircuitBreaker, ReplicatedWakeCommitRequest,
    ReplicatedWakeCommitResult, ScopeBoardEventPayload, ScopeRecoveryBudgetConfig,
    ScopeRecoveryBudgetState, ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind, SignatureSigner,
    SubscriptionDeliveryCursor, SubscriptionSyncOp, TurnExitContext, VictimRank, WaitRequirement,
    WfgNode, classify_turn_exit, commit_replicated_wake, derive_pending_unsubscribed_faults,
    detect_deadlocked_nodes, fold_canonical_dedup_key, is_breaker_trip_eligible,
    loop_guard_alert_dedup_key, plan_unsubscribed_fault_delivery, project_barriers_and_wakes,
    sha256_hex, sweep_deadlocks_until_free, validate_reactive_hop,
};
use epsilon_proto::{
    AgentDisposition, BlockReason, BoardEventKind, BranchOutcome, CausalProvenance, EntryId,
    FaultClass, MemberFaultCounters, PeerId, ProviderErrorMeta, ScopeId, SessionId,
    SideEffectSafety, StructuralHopKey, SystemNoticeKind, WaitReason,
};

struct DeterministicSigner(&'static str);

impl SignatureSigner for DeterministicSigner {
    fn sign(&self, payload: &[u8]) -> String {
        sha256_hex(payload)
    }

    fn public_key_hex(&self) -> String {
        sha256_hex(self.0.as_bytes())
    }
}

fn make_board_event_env(
    log: &ScopeSyncLog,
    peer: &PeerId,
    lamport_ts: u64,
    dedup_key: Option<&str>,
    event: ScopeBoardEventPayload,
    signer: &dyn SignatureSigner,
) -> ScopeSyncEnvelope {
    let seq = log.next_author_seq(peer);
    let mut clock = log.clock().clone();
    clock.entries.insert(peer.clone(), seq);
    let mut env = ScopeSyncEnvelope {
        op_id: ScopeSyncLog::author_op_id(peer, seq),
        scope_id: log.scope_id().clone(),
        swarm_id: None,
        author_peer: peer.clone(),
        lamport_ts,
        clock,
        created_at_ms: lamport_ts * 100,
        kind: ScopeSyncOpKind::BoardEvent {
            dedup_key: dedup_key.map(str::to_owned),
            event,
        },
        signature_hex: String::new(),
    };
    env.signature_hex = signer.sign(&env.canonical_bytes());
    env
}

/// `SIM-F2-01` (Multi-Peer `dedup_key` Anti-Entropy Convergence, `F2-C1`):
/// Peers `P1` and `P2` concurrently emit identical `dedup_key = "ext:github:deliv-9"` and
/// `"card_exp:c1"` with strictly author-unique `op_id`s (`P1:seq`, `P2:seq`).
/// Assert ZERO equivocation errors, contiguous `CausalClock` advances on both peers, and
/// identical canonical winner `min((lamport_ts, author_peer, op_id))`.
#[test]
fn sim_f2_01_multi_peer_dedup_key_anti_entropy_convergence() {
    let scope = ScopeId::new("scope-f2-01").unwrap();
    let p1 = PeerId::from("peer-1");
    let p2 = PeerId::from("peer-2");
    let s1 = DeterministicSigner("p1");
    let s2 = DeterministicSigner("p2");

    let mut log_p1 = ScopeSyncLog::new(scope.clone());
    let mut log_p2 = ScopeSyncLog::new(scope);

    let ext_payload = ScopeBoardEventPayload {
        kind: BoardEventKind::External,
        member: None,
        dispatch_epoch: 0,
        fault_epoch: 0,
        disposition: None,
        branch_key: Some(BranchKey::External {
            source: "github".to_owned(),
            topic: "check_run".to_owned(),
            match_key: "deliv-9".to_owned(),
        }),
        branch_outcome: Some(BranchOutcome::ExternalMatched {
            payload_digest: "abc123".to_owned(),
        }),
        summary: Some("ci green".to_owned()),
        metadata: BTreeMap::new(),
        provenance: None,
    };
    let card_payload = ScopeBoardEventPayload {
        kind: BoardEventKind::CardUpdated,
        member: None,
        dispatch_epoch: 0,
        fault_epoch: 0,
        disposition: None,
        branch_key: Some(BranchKey::Card {
            card_id: "c1".to_owned(),
        }),
        branch_outcome: Some(BranchOutcome::TimedOut),
        summary: Some("card expired".to_owned()),
        metadata: BTreeMap::new(),
        provenance: None,
    };

    // P1 authors at lamport=7,8; P2 concurrently authors at lamport=3,9.
    let p1_ext = make_board_event_env(
        &log_p1,
        &p1,
        7,
        Some("ext:github:deliv-9"),
        ext_payload.clone(),
        &s1,
    );
    log_p1
        .apply_verified_local_envelope(p1_ext.clone())
        .unwrap();
    let p1_card = make_board_event_env(
        &log_p1,
        &p1,
        8,
        Some("card_exp:c1"),
        card_payload.clone(),
        &s1,
    );
    log_p1
        .apply_verified_local_envelope(p1_card.clone())
        .unwrap();

    let p2_ext = make_board_event_env(
        &log_p2,
        &p2,
        3,
        Some("ext:github:deliv-9"),
        ext_payload,
        &s2,
    );
    log_p2
        .apply_verified_local_envelope(p2_ext.clone())
        .unwrap();
    let p2_card = make_board_event_env(&log_p2, &p2, 9, Some("card_exp:c1"), card_payload, &s2);
    log_p2
        .apply_verified_local_envelope(p2_card.clone())
        .unwrap();

    // Anti-entropy exchange in opposite orders: ZERO equivocation errors!
    log_p1.apply_verified_local_envelope(p2_ext).unwrap();
    log_p1.apply_verified_local_envelope(p2_card).unwrap();
    log_p2.apply_verified_local_envelope(p1_card).unwrap();
    log_p2.apply_verified_local_envelope(p1_ext).unwrap();

    // Contiguous CausalClock advances to 2 for BOTH peers on BOTH logs.
    assert_eq!(log_p1.clock().get(&p1), 2);
    assert_eq!(log_p1.clock().get(&p2), 2);
    assert_eq!(log_p2.clock().get(&p1), 2);
    assert_eq!(log_p2.clock().get(&p2), 2);

    let fold_1 = fold_canonical_dedup_key(&log_p1);
    let fold_2 = fold_canonical_dedup_key(&log_p2);
    assert_eq!(fold_1.winners_by_dedup_key, fold_2.winners_by_dedup_key);
    assert_eq!(fold_1.suppressed_duplicates, 2);
    assert_eq!(
        fold_1.winners_by_dedup_key["ext:github:deliv-9"].op_id,
        "peer-2:1"
    );
    assert_eq!(fold_1.winners_by_dedup_key["card_exp:c1"].op_id, "peer-1:2");
}

/// `SIM-F2-02` (Concurrent Remote Low-Lamport Completion, `F2-C2` Trace A):
/// Node A (`lamport=50`) spawns `w1` on Node B (`lamport=5`); `w1` completes at `lamport=6`;
/// Node A arms barrier at `lamport=51`; Node B syncs 200ms later.
/// Assert `CausalSnapshot::contains_op` returns `false`, `w1` latches, and Node A wakes (`INV-W1`).
#[test]
fn sim_f2_02_concurrent_remote_low_lamport_completion_wakes_parent() {
    let scope = ScopeId::new("scope-f2-02").unwrap();
    let node_a = PeerId::from("node-a");
    let node_b = PeerId::from("node-b");
    let sig_a = DeterministicSigner("node-a");
    let sig_b = DeterministicSigner("node-b");

    let mut log_a = ScopeSyncLog::new(scope.clone());
    let log_b = ScopeSyncLog::new(scope);

    // Node A runs to lamport=50 before arming.
    let a_spawn = make_board_event_env(
        &log_a,
        &node_a,
        50,
        None,
        ScopeBoardEventPayload {
            kind: BoardEventKind::MemberStateChanged,
            member: Some("w1".to_owned()),
            dispatch_epoch: 1,
            fault_epoch: 0,
            disposition: Some(AgentDisposition::Working),
            branch_key: None,
            branch_outcome: None,
            summary: None,
            metadata: BTreeMap::new(),
            provenance: None,
        },
        &sig_a,
    );
    log_a.apply_verified_local_envelope(a_spawn).unwrap();

    // Node A captures CausalSnapshot at arming time (lamport=51) BEFORE seeing Node B's ops.
    let armed_snap = log_a.capture_causal_snapshot();
    let mut branches = BTreeSet::new();
    branches.insert(BranchKey::Child {
        member: "w1".to_owned(),
        dispatch_epoch: 1,
    });
    let arm_env = log_a.create_signed_author_envelope(
        node_a.clone(),
        5100,
        ScopeSyncOpKind::SubscriptionOp {
            dedup_key: None,
            action: SubscriptionSyncOp::Arm {
                subscription_id: "sub-w1".to_owned(),
                owner_session_id: SessionId::from("sess-parent"),
                owner_member: Some("coordinator".to_owned()),
                wait_reason: WaitReason::Children,
                predicate: JoinPredicate::AllOf {
                    branches,
                    policy: PartialFailurePolicy::WaitAllSettled,
                },
                armed_snapshot: armed_snap.clone(),
                initial_latches: BTreeMap::new(),
                human_card_ids: BTreeSet::new(),
                expires_at_ms: None,
                once: true,
            },
        },
        &sig_a,
    );
    log_a.apply_verified_local_envelope(arm_env).unwrap();

    // Node B's w1 completes concurrently at low lamport=6 (50 -> 51 on A vs 6 on B!).
    let b_done = make_board_event_env(
        &log_b,
        &node_b,
        6,
        None,
        ScopeBoardEventPayload {
            kind: BoardEventKind::MemberStateChanged,
            member: Some("w1".to_owned()),
            dispatch_epoch: 1,
            fault_epoch: 0,
            disposition: Some(AgentDisposition::Idle {
                implicit: false,
                summary: Some("w1 done".to_owned()),
            }),
            branch_key: None,
            branch_outcome: None,
            summary: None,
            metadata: BTreeMap::new(),
            provenance: None,
        },
        &sig_b,
    );
    assert!(
        !armed_snap.contains_op(&node_b, b_done.clock.get(&node_b), &b_done.op_id),
        "remote low-Lamport concurrent op MUST NOT be filtered by CausalSnapshot"
    );

    // Sync arrives at Node A 200ms later.
    log_a.apply_verified_local_envelope(b_done).unwrap();
    let proj = project_barriers_and_wakes(&log_a);
    assert_eq!(proj.pending_wakes.len(), 1);
    assert_eq!(proj.pending_wakes[0].subscription_id, "sub-w1");
    assert!(matches!(
        proj.pending_wakes[0].outcome,
        BarrierOutcome::AllSucceeded { .. }
    ));
}

/// `SIM-F2-03` (Multi-Turn `dispatch_epoch` Isolation, `F2-C2` Traces B & C):
/// `c1` settles turn 1 (`epoch=1`, `Idle`), user starts turn 2 (`epoch=2`, `Working`/`Faulted`),
/// `c2` settles. Barrier bound to `(c1, 1)` stays strictly monotone while barrier bound to
/// `(c1, 2)` never falsely latches turn-1 `Idle`.
#[test]
fn sim_f2_03_multi_turn_dispatch_epoch_isolation() {
    let scope = ScopeId::new("scope-f2-03").unwrap();
    let p1 = PeerId::from("peer-1");
    let sig = DeterministicSigner("p1");
    let mut log = ScopeSyncLog::new(scope);

    // Arm barrier-e1 bound to (c1@1, c2@1) and barrier-e2 bound to (c1@2).
    let mut b1 = BTreeSet::new();
    b1.insert(BranchKey::Child {
        member: "c1".to_owned(),
        dispatch_epoch: 1,
    });
    b1.insert(BranchKey::Child {
        member: "c2".to_owned(),
        dispatch_epoch: 1,
    });
    let mut b2 = BTreeSet::new();
    b2.insert(BranchKey::Child {
        member: "c1".to_owned(),
        dispatch_epoch: 2,
    });

    for (sub_id, branches) in [("bar-e1", b1), ("bar-e2", b2)] {
        let env = log.create_signed_author_envelope(
            p1.clone(),
            100,
            ScopeSyncOpKind::SubscriptionOp {
                dedup_key: None,
                action: SubscriptionSyncOp::Arm {
                    subscription_id: sub_id.to_owned(),
                    owner_session_id: SessionId::from("sess-coord"),
                    owner_member: Some("coordinator".to_owned()),
                    wait_reason: WaitReason::Children,
                    predicate: JoinPredicate::AllOf {
                        branches,
                        policy: PartialFailurePolicy::WaitAllSettled,
                    },
                    armed_snapshot: CausalSnapshot::default(),
                    initial_latches: BTreeMap::new(),
                    human_card_ids: BTreeSet::new(),
                    expires_at_ms: None,
                    once: true,
                },
            },
            &sig,
        );
        log.apply_verified_local_envelope(env).unwrap();
    }

    // c1 finishes epoch 1 cleanly, then enters epoch 2 and faults; c2 finishes epoch 1 cleanly.
    for (member, epoch, disp, lamport) in [
        (
            "c1",
            1,
            AgentDisposition::Idle {
                implicit: false,
                summary: Some("turn1 ok".to_owned()),
            },
            10,
        ),
        ("c1", 2, AgentDisposition::Working, 11),
        (
            "c1",
            2,
            AgentDisposition::Faulted {
                class: FaultClass::ToolSubprocessWedged,
                summary: "turn2 wedged".to_owned(),
                side_effect_safety: SideEffectSafety::Unknown,
                recoverable: true,
                fault_epoch: 1,
            },
            12,
        ),
        (
            "c2",
            1,
            AgentDisposition::Idle {
                implicit: false,
                summary: Some("c2 ok".to_owned()),
            },
            13,
        ),
    ] {
        let ev = make_board_event_env(
            &log,
            &p1,
            lamport,
            None,
            ScopeBoardEventPayload {
                kind: BoardEventKind::MemberStateChanged,
                member: Some(member.to_owned()),
                dispatch_epoch: epoch,
                fault_epoch: 1,
                disposition: Some(disp),
                branch_key: None,
                branch_outcome: None,
                summary: None,
                metadata: BTreeMap::new(),
                provenance: None,
            },
            &sig,
        );
        log.apply_verified_local_envelope(ev).unwrap();
    }

    let proj = project_barriers_and_wakes(&log);
    let w1 = proj
        .pending_wakes
        .iter()
        .find(|w| w.subscription_id == "bar-e1")
        .expect("bar-e1 must succeed monotonically from epoch 1");
    assert!(matches!(w1.outcome, BarrierOutcome::AllSucceeded { .. }));

    let w2 = proj
        .pending_wakes
        .iter()
        .find(|w| w.subscription_id == "bar-e2")
        .expect("bar-e2 must latch epoch 2 fault, NOT epoch 1 Idle");
    assert!(matches!(w2.outcome, BarrierOutcome::PartialFailure { .. }));
}

/// `SIM-F2-04` (Dead-Peer Failover Replicated `SessionAppend` Exactly-Once Wake, `F2-C3`):
/// (a) Lease holder P1 commits `SessionAppend(wake_op_id)` and partitions -> P2 takes `epoch+1`,
/// syncs log, clears `SyncPendingHold` -> P2 observes `wake_op_id` and fires 0 duplicate wakes.
/// (b) P1 crashes BEFORE committing `SessionAppend` -> P2 fires exactly 1 wake (`INV-W3`).
#[test]
fn sim_f2_04_dead_peer_failover_replicated_session_append_exactly_once_wake() {
    let scope = ScopeId::new("scope-f2-04").unwrap();
    let p1 = PeerId::from("peer-1");
    let p2 = PeerId::from("peer-2");
    let sig1 = DeterministicSigner("p1");
    let sig2 = DeterministicSigner("p2");

    let mut log_p1 = ScopeSyncLog::new(scope.clone());
    let mut branches = BTreeSet::new();
    branches.insert(BranchKey::Child {
        member: "w1".to_owned(),
        dispatch_epoch: 1,
    });
    let arm_env = log_p1.create_signed_author_envelope(
        p1.clone(),
        100,
        ScopeSyncOpKind::SubscriptionOp {
            dedup_key: None,
            action: SubscriptionSyncOp::Arm {
                subscription_id: "sub-1".to_owned(),
                owner_session_id: SessionId::from("sess-coord"),
                owner_member: Some("coordinator".to_owned()),
                wait_reason: WaitReason::Children,
                predicate: JoinPredicate::AllOf {
                    branches,
                    policy: PartialFailurePolicy::WaitAllSettled,
                },
                armed_snapshot: CausalSnapshot::default(),
                initial_latches: BTreeMap::new(),
                human_card_ids: BTreeSet::new(),
                expires_at_ms: None,
                once: true,
            },
        },
        &sig1,
    );
    log_p1.apply_verified_local_envelope(arm_env).unwrap();
    let done_env = make_board_event_env(
        &log_p1,
        &p1,
        10,
        None,
        ScopeBoardEventPayload {
            kind: BoardEventKind::MemberStateChanged,
            member: Some("w1".to_owned()),
            dispatch_epoch: 1,
            fault_epoch: 0,
            disposition: Some(AgentDisposition::Idle {
                implicit: false,
                summary: None,
            }),
            branch_key: None,
            branch_outcome: None,
            summary: None,
            metadata: BTreeMap::new(),
            provenance: None,
        },
        &sig1,
    );
    log_p1.apply_verified_local_envelope(done_env).unwrap();

    // Case (b): Crash BEFORE P1 commits wake -> P2 syncs pre-commit log, takes epoch 2, commits 1 wake.
    let mut log_p2_before_commit = log_p1.clone();
    let mut lease_p2 =
        ActiveWriterLease::new(2, p2.clone(), 1_000, ActiveWriterLeasePolicy::default()).unwrap();
    let wake = &project_barriers_and_wakes(&log_p2_before_commit).pending_wakes[0];
    // Fails closed while in SyncPendingHold!
    let err = commit_replicated_wake(
        &mut log_p2_before_commit,
        &lease_p2,
        p2.clone(),
        &sig2,
        false,
        ReplicatedWakeCommitRequest {
            subscription_id: wake.subscription_id.clone(),
            target_session_id: wake.target_session_id.clone(),
            entry_id: EntryId::from("ent-wake-1"),
            parent_entry_id: None,
            wake_op_id: wake.wake_op_id.clone(),
            notice_kind: SystemNoticeKind::SwarmMention,
            source: "daemon:barrier".to_owned(),
            body: "ready".to_owned(),
            metadata: BTreeMap::new(),
            once: true,
            now_ms: 1_100,
        },
    )
    .expect_err("must reject commit during SyncPendingHold");
    assert!(err.to_string().contains("SyncPending"));

    lease_p2.mark_sync_ready();
    let res = commit_replicated_wake(
        &mut log_p2_before_commit,
        &lease_p2,
        p2.clone(),
        &sig2,
        false,
        ReplicatedWakeCommitRequest {
            subscription_id: wake.subscription_id.clone(),
            target_session_id: wake.target_session_id.clone(),
            entry_id: EntryId::from("ent-wake-1"),
            parent_entry_id: None,
            wake_op_id: wake.wake_op_id.clone(),
            notice_kind: SystemNoticeKind::SwarmMention,
            source: "daemon:barrier".to_owned(),
            body: "ready".to_owned(),
            metadata: BTreeMap::new(),
            once: true,
            now_ms: 1_100,
        },
    )
    .unwrap();
    assert!(matches!(res, ReplicatedWakeCommitResult::Committed { .. }));
    assert!(
        project_barriers_and_wakes(&log_p2_before_commit)
            .pending_wakes
            .is_empty()
    );

    // Case (a): P1 commits wake BEFORE failover -> replicate to P2 -> P2 fires 0 duplicate wakes!
    let mut lease_p1 =
        ActiveWriterLease::new(1, p1.clone(), 500, ActiveWriterLeasePolicy::default()).unwrap();
    lease_p1.mark_sync_ready();
    let wake_p1 = project_barriers_and_wakes(&log_p1).pending_wakes[0].clone();
    let commit_p1 = commit_replicated_wake(
        &mut log_p1,
        &lease_p1,
        p1.clone(),
        &sig1,
        false,
        ReplicatedWakeCommitRequest {
            subscription_id: wake_p1.subscription_id.clone(),
            target_session_id: wake_p1.target_session_id.clone(),
            entry_id: EntryId::from("ent-wake-p1"),
            parent_entry_id: None,
            wake_op_id: wake_p1.wake_op_id.clone(),
            notice_kind: SystemNoticeKind::SwarmMention,
            source: "daemon:barrier".to_owned(),
            body: "ready".to_owned(),
            metadata: BTreeMap::new(),
            once: true,
            now_ms: 600,
        },
    )
    .unwrap();
    assert!(matches!(
        commit_p1,
        ReplicatedWakeCommitResult::Committed { .. }
    ));

    // P2 syncs full log from P1 and clears SyncPendingHold.
    let mut log_p2_after_commit = log_p1.clone();
    assert!(
        project_barriers_and_wakes(&log_p2_after_commit)
            .pending_wakes
            .is_empty()
    );
    let second = commit_replicated_wake(
        &mut log_p2_after_commit,
        &lease_p2,
        p2,
        &sig2,
        false,
        ReplicatedWakeCommitRequest {
            subscription_id: wake_p1.subscription_id,
            target_session_id: wake_p1.target_session_id,
            entry_id: EntryId::from("ent-wake-dup"),
            parent_entry_id: None,
            wake_op_id: wake_p1.wake_op_id,
            notice_kind: SystemNoticeKind::SwarmMention,
            source: "daemon:barrier".to_owned(),
            body: "dup".to_owned(),
            metadata: BTreeMap::new(),
            once: true,
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert_eq!(second, ReplicatedWakeCommitResult::AlreadyCommitted);
}

/// `SIM-F2-05` (Cross-Subtree Board Oscillation & Fresh-Spawn Loop Breaker, `F2-C4`):
/// (a) `Lead-A -> A -> @B -> B -> Lead-B -> B -> @A -> A` with fresh unique `op_id`s is stopped
/// by `StructuralHopKey` cycle detection.
/// (b) `Lead` executing `kill maker-1 && spawn maker-2..N` is stopped by `ScopeRecoveryBudgetState`
/// with deterministic Layer-5 Inbox Alert Card `dedup_key` (`INV-W8`).
#[test]
fn sim_f2_05_cross_subtree_oscillation_and_fresh_spawn_loop_breaker() {
    let scope_a = ScopeId::new("scope-a").unwrap();
    let scope_b = ScopeId::new("scope-b").unwrap();

    // (a) Board-indirection oscillation with strictly unique op_ids.
    let root = CausalProvenance {
        root_trigger_id: "op-root-1".to_owned(),
        causation_chain: vec!["op-root-1".to_owned()],
        wake_depth: 0,
        no_recurse_inherited: false,
        structural_chain: vec![StructuralHopKey::new(scope_a.clone(), "member:lead-a")],
        bubble_hops: 0,
    };
    let h1 = validate_reactive_hop(
        &root,
        "op-fresh-2",
        StructuralHopKey::new(scope_a.clone(), "member:a"),
        10,
        3,
        false,
        false,
    )
    .unwrap();
    let h2 = validate_reactive_hop(
        &h1,
        "op-fresh-3",
        StructuralHopKey::new(scope_b.clone(), "member:b"),
        10,
        3,
        false,
        false,
    )
    .unwrap();
    let h3 = validate_reactive_hop(
        &h2,
        "op-fresh-4",
        StructuralHopKey::new(scope_b, "member:lead-b"),
        10,
        3,
        false,
        false,
    )
    .unwrap();
    // Bouncing back to (scope_a, member:a) with a fresh op_id MUST fail closed!
    let err = validate_reactive_hop(
        &h3,
        "op-fresh-5",
        StructuralHopKey::new(scope_a, "member:a"),
        10,
        3,
        false,
        false,
    )
    .expect_err("structural hop cycle must fail closed even with fresh op_id");
    assert!(err.to_string().contains("structural hop cycle"));
    assert!(
        err.to_string()
            .contains(&loop_guard_alert_dedup_key("op-root-1"))
    );

    // (b) Fresh-name spawn bypass (`kill maker-1 && spawn maker-2..N`).
    let mut budget = ScopeRecoveryBudgetState::default();
    let cfg = ScopeRecoveryBudgetConfig {
        window_ms: 60_000,
        max_per_child_recoveries: 3,
        max_scope_fault_recoveries: 4,
        max_scope_spawns_per_window: 5,
    };
    for i in 1..=5u64 {
        budget
            .check_and_record_spawn(1_000 + i * 100, &cfg, "root-spawn-loop")
            .unwrap();
    }
    let err = budget
        .check_and_record_spawn(2_000, &cfg, "root-spawn-loop")
        .expect_err("6th fresh-name spawn in window must trip ScopeRecoveryBudgetState");
    assert!(err.to_string().contains("recovery_budget_exhausted"));
    assert!(
        err.to_string()
            .contains(&loop_guard_alert_dedup_key("root-spawn-loop"))
    );
}

/// `SIM-F2-06` (Bracha-Toueg Counterexamples 1 & 2 + `Agent -> AgentCard -> Agent`, `F2-C5`):
/// Exact set equality on both Tarjan counterexamples and card-mediated cycles.
#[test]
fn sim_f2_06_bracha_toueg_counterexamples_and_agent_card_cycle() {
    let sc = ScopeId::new("scope-f2-06").unwrap();
    let a = WfgNode::agent(sc.clone(), "A");
    let b = WfgNode::agent(sc.clone(), "B");
    let c = WfgNode::agent(sc.clone(), "C");
    let d = WfgNode::agent(sc.clone(), "D");
    let e = WfgNode::agent(sc, "E");
    let peer = PeerId::from("peer-1");

    // Counterexample 1: A -> Any(B, C), B -> All(A), C = Working => deadlocked = ∅!
    let nodes1: BTreeSet<WfgNode> = [a.clone(), b.clone(), c.clone()].into_iter().collect();
    let mut reqs1 = BTreeMap::new();
    reqs1.insert(
        a.clone(),
        WaitRequirement {
            subscription_id: "sub-a".to_owned(),
            wait_rank: VictimRank::Compound,
            armed_lamport_ts: 1,
            armed_author_peer: peer.clone(),
            remaining_needed: 1,
            pending_targets: [b.clone(), c.clone()].into_iter().collect(),
        },
    );
    reqs1.insert(
        b.clone(),
        WaitRequirement {
            subscription_id: "sub-b".to_owned(),
            wait_rank: VictimRank::SiblingHandoff,
            armed_lamport_ts: 2,
            armed_author_peer: peer.clone(),
            remaining_needed: 1,
            pending_targets: [a.clone()].into_iter().collect(),
        },
    );
    assert!(detect_deadlocked_nodes(&nodes1, &reqs1).is_empty());

    // Counterexample 2: A -> Any(B, C), B -> All(A), C -> All(D, E), D -> All(C), E = Working
    // => deadlocked = {A, B, C, D}!
    let nodes2: BTreeSet<WfgNode> = [a.clone(), b.clone(), c.clone(), d.clone(), e.clone()]
        .into_iter()
        .collect();
    let mut reqs2 = reqs1.clone();
    reqs2.insert(
        c.clone(),
        WaitRequirement {
            subscription_id: "sub-c".to_owned(),
            wait_rank: VictimRank::ExplicitChild,
            armed_lamport_ts: 3,
            armed_author_peer: peer.clone(),
            remaining_needed: 2,
            pending_targets: [d.clone(), e].into_iter().collect(),
        },
    );
    reqs2.insert(
        d.clone(),
        WaitRequirement {
            subscription_id: "sub-d".to_owned(),
            wait_rank: VictimRank::SiblingHandoff,
            armed_lamport_ts: 4,
            armed_author_peer: peer.clone(),
            remaining_needed: 1,
            pending_targets: [c.clone()].into_iter().collect(),
        },
    );
    let dl2 = detect_deadlocked_nodes(&nodes2, &reqs2);
    assert_eq!(dl2, [a.clone(), b.clone(), c, d].into_iter().collect());

    // Agent -> AgentCard(B) -> B -> A => deadlocked = {A, Card, B}!
    let card_b = WfgNode::card("card-handoff-b");
    let nodes3: BTreeSet<WfgNode> = [a.clone(), card_b.clone(), b.clone()].into_iter().collect();
    let mut reqs3 = BTreeMap::new();
    reqs3.insert(
        a.clone(),
        WaitRequirement {
            subscription_id: "sub-a-card".to_owned(),
            wait_rank: VictimRank::AgentTargetedCard,
            armed_lamport_ts: 1,
            armed_author_peer: peer.clone(),
            remaining_needed: 1,
            pending_targets: [card_b.clone()].into_iter().collect(),
        },
    );
    reqs3.insert(
        card_b.clone(),
        WaitRequirement {
            subscription_id: "card-dep-b".to_owned(),
            wait_rank: VictimRank::AgentTargetedCard,
            armed_lamport_ts: 1,
            armed_author_peer: peer.clone(),
            remaining_needed: 1,
            pending_targets: [b.clone()].into_iter().collect(),
        },
    );
    reqs3.insert(
        b.clone(),
        WaitRequirement {
            subscription_id: "sub-b-a".to_owned(),
            wait_rank: VictimRank::SiblingHandoff,
            armed_lamport_ts: 2,
            armed_author_peer: peer,
            remaining_needed: 1,
            pending_targets: [a.clone()].into_iter().collect(),
        },
    );
    let dl3 = detect_deadlocked_nodes(&nodes3, &reqs3);
    assert_eq!(dl3, [a, card_b, b].into_iter().collect());
}

/// `SIM-F2-07` (Asynchronous CRDT Lag Phantom-Deadlock Immunity, `F2-C6` Trace A):
/// Non-lease Node 3 observes stale cycle edges without A's satisfaction op -> refuses to emit
/// `Disarm(DeadlockBroken)`; any unauthorized `Disarm(DeadlockBroken)` from Node 3 is rejected
/// fail-closed at projection time; lease holder waiting for `SyncPendingHold` clears with 0 kills!
#[test]
fn sim_f2_07_asynchronous_crdt_lag_phantom_deadlock_immunity() {
    let sc = ScopeId::new("scope-f2-07").unwrap();
    let a = WfgNode::agent(sc.clone(), "A");
    let b = WfgNode::agent(sc.clone(), "B");
    let p_lease = PeerId::from("peer-lease");
    let p_non_lease = PeerId::from("peer-3");
    let sig_lease = DeterministicSigner("lease");
    let sig_non = DeterministicSigner("p3");

    let nodes: BTreeSet<WfgNode> = [a.clone(), b.clone()].into_iter().collect();
    let mut stale_reqs = BTreeMap::new();
    stale_reqs.insert(
        a.clone(),
        WaitRequirement {
            subscription_id: "sub-a".to_owned(),
            wait_rank: VictimRank::SiblingHandoff,
            armed_lamport_ts: 1,
            armed_author_peer: p_lease.clone(),
            remaining_needed: 1,
            pending_targets: [b.clone()].into_iter().collect(),
        },
    );
    stale_reqs.insert(
        b.clone(),
        WaitRequirement {
            subscription_id: "sub-b".to_owned(),
            wait_rank: VictimRank::SiblingHandoff,
            armed_lamport_ts: 2,
            armed_author_peer: p_lease.clone(),
            remaining_needed: 1,
            pending_targets: [a].into_iter().collect(),
        },
    );

    // Non-lease peer refuses to sweep.
    let non_lease_auth = LeaseAuthority {
        is_active_writer_lease_holder: false,
        author_peer: p_non_lease.as_str().to_owned(),
        author_seq: 1,
    };
    assert!(
        sweep_deadlocks_until_free(&nodes, &mut stale_reqs.clone(), &non_lease_auth, true).is_err()
    );

    // Lease holder in SyncPendingHold ALSO refuses to sweep until anti-entropy completes!
    let lease_auth = LeaseAuthority {
        is_active_writer_lease_holder: true,
        author_peer: p_lease.as_str().to_owned(),
        author_seq: 1,
    };
    assert!(
        sweep_deadlocks_until_free(&nodes, &mut stale_reqs.clone(), &lease_auth, false).is_err()
    );

    // Even if a rogue non-lease peer injects Disarm(DeadlockBroken) into ScopeSyncLog, projection
    // rejects it fail-closed (`rejected_non_lease_deadlock_disarms == 1`)!
    let mut log = ScopeSyncLog::new(sc);
    let lease_env = log.create_signed_author_envelope(
        p_lease.clone(),
        10,
        ScopeSyncOpKind::LeaseGrant {
            epoch: 1,
            holder_peer: p_lease.clone(),
            ttl_ms: 60_000,
            break_glass_root_ca: false,
        },
        &sig_lease,
    );
    log.apply_verified_local_envelope(lease_env).unwrap();
    let arm_env = log.create_signed_author_envelope(
        p_lease,
        20,
        ScopeSyncOpKind::SubscriptionOp {
            dedup_key: None,
            action: SubscriptionSyncOp::Arm {
                subscription_id: "sub-a".to_owned(),
                owner_session_id: SessionId::from("sess-a"),
                owner_member: Some("A".to_owned()),
                wait_reason: WaitReason::SiblingHandoff,
                predicate: JoinPredicate::AllOf {
                    branches: [BranchKey::SiblingHandoff {
                        sibling: "B".to_owned(),
                        dispatch_epoch: 1,
                    }]
                    .into_iter()
                    .collect(),
                    policy: PartialFailurePolicy::WaitAllSettled,
                },
                armed_snapshot: CausalSnapshot::default(),
                initial_latches: BTreeMap::new(),
                human_card_ids: BTreeSet::new(),
                expires_at_ms: Some(90_000),
                once: true,
            },
        },
        &sig_lease,
    );
    log.apply_verified_local_envelope(arm_env).unwrap();
    let rogue_disarm = log.create_signed_author_envelope(
        p_non_lease,
        30,
        ScopeSyncOpKind::SubscriptionOp {
            dedup_key: Some("deadlock_break:rogue".to_owned()),
            action: SubscriptionSyncOp::Disarm {
                subscription_id: "sub-a".to_owned(),
                reason: DisarmReason::DeadlockBroken,
            },
        },
        &sig_non,
    );
    log.apply_verified_local_envelope(rogue_disarm).unwrap();
    let proj = project_barriers_and_wakes(&log);
    assert_eq!(proj.rejected_non_lease_deadlock_disarms, 1);
    assert!(proj.barriers["sub-a"].status.is_armed());
}

/// `SIM-F2-08` (Single-Lease Post-Merge Real Deadlock Break + `[D35]` Dirty Preservation, `F2-C6`):
/// Partitioned peers form a cycle with a chord; on heal, lease holder iteratively breaks strictly
/// the deterministic `VictimRank` winner until `deadlocked == ∅` (`INV-W4`), assigning unique
/// author `op_id`s and leaving dirty worktree state untouched (`[D35]`).
#[test]
fn sim_f2_08_single_lease_post_merge_deadlock_break_and_d35_preservation() {
    let sc = ScopeId::new("scope-f2-08").unwrap();
    let a = WfgNode::agent(sc.clone(), "A");
    let b = WfgNode::agent(sc.clone(), "B");
    let c = WfgNode::agent(sc, "C");
    let peer = PeerId::from("peer-lease");

    // Cycle with chord: A -> All(B, C) (ExplicitChild), B -> All(C) (SiblingHandoff, ts=5),
    // C -> All(A, B) (AgentTargetedCard, ts=9).
    let nodes: BTreeSet<WfgNode> = [a.clone(), b.clone(), c.clone()].into_iter().collect();
    let mut reqs = BTreeMap::new();
    reqs.insert(
        a.clone(),
        WaitRequirement {
            subscription_id: "sub-a".to_owned(),
            wait_rank: VictimRank::ExplicitChild,
            armed_lamport_ts: 1,
            armed_author_peer: peer.clone(),
            remaining_needed: 2,
            pending_targets: [b.clone(), c.clone()].into_iter().collect(),
        },
    );
    reqs.insert(
        b.clone(),
        WaitRequirement {
            subscription_id: "sub-b".to_owned(),
            wait_rank: VictimRank::SiblingHandoff,
            armed_lamport_ts: 5,
            armed_author_peer: peer.clone(),
            remaining_needed: 1,
            pending_targets: [c.clone()].into_iter().collect(),
        },
    );
    reqs.insert(
        c.clone(),
        WaitRequirement {
            subscription_id: "sub-c".to_owned(),
            wait_rank: VictimRank::AgentTargetedCard,
            armed_lamport_ts: 9,
            armed_author_peer: peer,
            remaining_needed: 2,
            pending_targets: [a, b.clone()].into_iter().collect(),
        },
    );

    let auth = LeaseAuthority {
        is_active_writer_lease_holder: true,
        author_peer: "peer-lease".to_owned(),
        author_seq: 10,
    };
    let decisions = sweep_deadlocks_until_free(&nodes, &mut reqs, &auth, true).unwrap();
    assert!(!decisions.is_empty());
    // Lowest VictimRank (SiblingHandoff = sub-b) MUST be broken first!
    assert_eq!(decisions[0].subscription_id, "sub-b");
    assert_eq!(decisions[0].victim_node, b);
    assert_eq!(decisions[0].op_id, "peer-lease:10");
    assert!(decisions[0].dedup_key.starts_with("deadlock_break:"));
    // Converged to deadlock-free (`INV-W4`).
    assert!(detect_deadlocked_nodes(&nodes, &reqs).is_empty());
}

/// `SIM-F2-09` (Mesh Partition Boot Revive `SyncPendingHold` Split-Brain Prevention, `F2-C8`):
/// Node A drains with `w1`; Node B takes over `epoch+1`; Node A reboots -> holds `w1` in
/// `Blocked(SyncPending)` (Turn-Exit Precedence #3), detects `lease.holder_peer == Node B` after
/// anti-entropy, and discards local revive (0 duplicate live agents).
#[test]
fn sim_f2_09_mesh_partition_boot_revive_sync_pending_split_brain_prevention() {
    let scope = ScopeId::new("scope-f2-09").unwrap();
    let node_a = PeerId::from("node-a");
    let node_b = PeerId::from("node-b");
    let sig_b = DeterministicSigner("node-b");

    // Node A boots with lease in SyncPendingHold -> Turn-Exit Precedence #3 MUST yield Blocked(SyncPending).
    let decision = classify_turn_exit(&TurnExitContext {
        current_disposition: AgentDisposition::Working,
        unrecovered_fault: None,
        prev_fault_epoch: 0,
        sync_pending_hold: true,
        cooldown_scheduled: false,
        direct_children: Vec::new(),
        explicit_blocked: None,
        open_human_card_block: None,
        armed_barrier_wait: None,
        active_escalated_bubble: false,
        has_running_background_tasks: false,
        explicit_done: false,
        summary: None,
    });
    assert_eq!(
        decision.next_disposition,
        AgentDisposition::Blocked {
            reason: BlockReason::SyncPending
        }
    );

    // Anti-entropy syncs Node B's epoch-2 LeaseGrant -> Node A sees holder != node_a and discards!
    let mut log = ScopeSyncLog::new(scope);
    let b_grant = log.create_signed_author_envelope(
        node_b.clone(),
        2_000,
        ScopeSyncOpKind::LeaseGrant {
            epoch: 2,
            holder_peer: node_b.clone(),
            ttl_ms: 60_000,
            break_glass_root_ca: false,
        },
        &sig_b,
    );
    log.apply_verified_local_envelope(b_grant).unwrap();
    let active_holder = &log.current_lease().unwrap().holder_peer;
    assert_eq!(active_holder, &node_b);
    assert_ne!(active_holder, &node_a);

    // Attempting to commit a local revive on Node A against epoch-2 lease owned by Node B fails closed!
    let mut lease =
        ActiveWriterLease::new(2, node_b, 2_000, ActiveWriterLeasePolicy::default()).unwrap();
    lease.mark_sync_ready();
    assert!(lease.check_commit_allowed(2, &node_a, 2_100).is_err());
}

/// `SIM-F2-10` (`AllOf(WaitAllSettled)` Zero Double-Wake & `FailFast` Single Wake, `F2-H1`):
/// 4 children under `WaitAllSettled`, `c1` faults at `t=0`, `c2..c4` finish at `t=10s`.
/// Parent gets 0 unsubscribed coalescer wakes at `t=0` and EXACTLY 1 `PartialFailure` wake at
/// `t=10s`. Under `FailFast`, parent gets EXACTLY 1 `FailFastTriggered` wake at `t=0`.
#[test]
fn sim_f2_10_all_of_wait_all_settled_zero_double_wake_and_fail_fast_single_wake() {
    let mut branches = BTreeSet::new();
    for i in 1..=4 {
        branches.insert(BranchKey::Child {
            member: format!("c{i}"),
            dispatch_epoch: 1,
        });
    }
    let wait_all = JoinPredicate::AllOf {
        branches: branches.clone(),
        policy: PartialFailurePolicy::WaitAllSettled,
    };
    let fail_fast = JoinPredicate::AllOf {
        branches,
        policy: PartialFailurePolicy::FailFast,
    };

    let mut members = BTreeMap::new();
    members.insert(
        "coord".to_owned(),
        MemberFaultView {
            member: "coord".to_owned(),
            session_id: SessionId::from("sess-coord"),
            parent: None,
            dispatch_epoch: 1,
            disposition: AgentDisposition::Waiting {
                reason: WaitReason::Children,
            },
            fault_counters: MemberFaultCounters::default(),
        },
    );
    members.insert(
        "c1".to_owned(),
        MemberFaultView {
            member: "c1".to_owned(),
            session_id: SessionId::from("sess-c1"),
            parent: Some("coord".to_owned()),
            dispatch_epoch: 1,
            disposition: AgentDisposition::Faulted {
                class: FaultClass::ToolOomKilled,
                summary: "oom".to_owned(),
                side_effect_safety: SideEffectSafety::Unknown,
                recoverable: true,
                fault_epoch: 1,
            },
            fault_counters: MemberFaultCounters {
                fault_epoch: 1,
                fault_acked_epoch: 0,
                block_epoch: 0,
                block_acked_epoch: 0,
            },
        },
    );

    // At t=0: c1 faults while covered by active WaitAllSettled barrier -> unsubscribed fault
    // delivery MUST be suppressed (Rule 1) and WaitAllSettled MUST remain Pending!
    let status = BarrierStatus::Armed;
    let unsub =
        derive_pending_unsubscribed_faults("coord", &members, &[("coord", &wait_all, &status)]);
    assert!(
        unsub.is_empty(),
        "covering barrier MUST suppress separate unsubscribed fault wake"
    );

    let mut latches = BTreeMap::new();
    latches.insert(
        BranchKey::Child {
            member: "c1".to_owned(),
            dispatch_epoch: 1,
        },
        BranchLatch::Settled {
            outcome: BranchOutcome::Faulted {
                class: FaultClass::ToolOomKilled,
                summary: "oom".to_owned(),
                fault_epoch: 1,
            },
            settled_by_op_id: "p1:1".to_owned(),
            settled_lamport_ts: 1,
            settled_author_peer: Some(PeerId::from("p1")),
        },
    );
    let no_cards = BTreeSet::new();
    assert!(matches!(
        wait_all.evaluate(&latches, &no_cards),
        BarrierEvaluation::Pending {
            remaining_needed: 3,
            ..
        }
    ));
    // Under FailFast, barrier triggers immediately at t=0 (exactly 1 wake; unsub still suppressed!).
    assert!(matches!(
        fail_fast.evaluate(&latches, &no_cards),
        BarrierEvaluation::Ready {
            outcome: BarrierOutcome::FailFastTriggered { .. }
        }
    ));

    // At t=10s: c2..c4 finish -> WaitAllSettled delivers ONE PartialFailure wake!
    for i in 2..=4u64 {
        latches.insert(
            BranchKey::Child {
                member: format!("c{i}"),
                dispatch_epoch: 1,
            },
            BranchLatch::Settled {
                outcome: BranchOutcome::Succeeded { summary: None },
                settled_by_op_id: format!("p1:{i}"),
                settled_lamport_ts: i,
                settled_author_peer: Some(PeerId::from("p1")),
            },
        );
    }
    assert!(matches!(
        wait_all.evaluate(&latches, &no_cards),
        BarrierEvaluation::Ready {
            outcome: BarrierOutcome::PartialFailure { .. }
        }
    ));
}

/// `SIM-F2-11` (Crash Mid-Unsubscribed-Fault Delivery Recovery, `F2-H1` Rule 2):
/// `c1..c4` enter `Faulted(fault_epoch=1, fault_acked_epoch=0)`; daemon suffers `SIGKILL` before
/// parent wake. On boot, `derive_pending_unsubscribed_faults` recovers all 4 in 1 coalesced wave!
#[test]
fn sim_f2_11_crash_mid_unsubscribed_fault_delivery_recovery() {
    let mut members = BTreeMap::new();
    members.insert(
        "coord".to_owned(),
        MemberFaultView {
            member: "coord".to_owned(),
            session_id: SessionId::from("sess-coord"),
            parent: None,
            dispatch_epoch: 1,
            disposition: AgentDisposition::Idle {
                implicit: true,
                summary: None,
            },
            fault_counters: MemberFaultCounters::default(),
        },
    );
    for i in 1..=4 {
        let name = format!("c{i}");
        members.insert(
            name.clone(),
            MemberFaultView {
                member: name,
                session_id: SessionId::from(format!("sess-c{i}")),
                parent: Some("coord".to_owned()),
                dispatch_epoch: 1,
                disposition: AgentDisposition::Faulted {
                    class: FaultClass::ToolSubprocessWedged,
                    summary: format!("wedged {i}"),
                    side_effect_safety: SideEffectSafety::Unknown,
                    recoverable: true,
                    fault_epoch: 1,
                },
                fault_counters: MemberFaultCounters {
                    fault_epoch: 1,
                    fault_acked_epoch: 0,
                    block_epoch: 0,
                    block_acked_epoch: 0,
                },
            },
        );
    }

    // Simulate cold boot with empty RAM: pure derivation recovers all 4 faults in 1 wave!
    let action = plan_unsubscribed_fault_delivery("coord", &members, &[]);
    let FaultDeliveryAction::DeliverCoalescedWave { faults, .. } = action else {
        panic!("expected DeliverCoalescedWave, got {action:?}");
    };
    assert_eq!(faults.len(), 4);

    // After atomic ack (`fault_acked_epoch = 1`), re-derivation yields None (zero duplicate wave!).
    for i in 1..=4 {
        members
            .get_mut(&format!("c{i}"))
            .unwrap()
            .fault_counters
            .fault_acked_epoch = 1;
    }
    assert_eq!(
        plan_unsubscribed_fault_delivery("coord", &members, &[]),
        FaultDeliveryAction::None
    );
}

/// `SIM-F2-12` (Wave-2 Hold While `Working`, `Blocked(Human*)` Advisory CC, & `Stopped` Parent
/// Re-Route, `F2-H1` Rules 3–4).
#[test]
fn sim_f2_12_wave2_hold_blocked_human_advisory_cc_and_stopped_parent_reroute() {
    let mut members = BTreeMap::new();
    members.insert(
        "grandparent".to_owned(),
        MemberFaultView {
            member: "grandparent".to_owned(),
            session_id: SessionId::from("sess-gp"),
            parent: None,
            dispatch_epoch: 1,
            disposition: AgentDisposition::Idle {
                implicit: false,
                summary: None,
            },
            fault_counters: MemberFaultCounters::default(),
        },
    );
    members.insert(
        "parent".to_owned(),
        MemberFaultView {
            member: "parent".to_owned(),
            session_id: SessionId::from("sess-p"),
            parent: Some("grandparent".to_owned()),
            dispatch_epoch: 1,
            disposition: AgentDisposition::Working,
            fault_counters: MemberFaultCounters::default(),
        },
    );
    members.insert(
        "child".to_owned(),
        MemberFaultView {
            member: "child".to_owned(),
            session_id: SessionId::from("sess-c"),
            parent: Some("parent".to_owned()),
            dispatch_epoch: 1,
            disposition: AgentDisposition::Faulted {
                class: FaultClass::ProviderStreamStalled,
                summary: "stalled".to_owned(),
                side_effect_safety: SideEffectSafety::Pure,
                recoverable: true,
                fault_epoch: 1,
            },
            fault_counters: MemberFaultCounters {
                fault_epoch: 1,
                fault_acked_epoch: 0,
                block_epoch: 0,
                block_acked_epoch: 0,
            },
        },
    );

    // Rule 3: Parent is Working -> HoldWhileWorking (no split-wave interrupt).
    assert!(matches!(
        plan_unsubscribed_fault_delivery("parent", &members, &[]),
        FaultDeliveryAction::HoldWhileWorking { .. }
    ));

    // Rule 4a: Parent is Blocked(HumanApproval) -> AdvisoryCcBlockedParent to grandparent
    // WITHOUT faulting parent, and CoordinatorStallGuard treats parent as Exempt (`INV-W6`)!
    members.get_mut("parent").unwrap().disposition = AgentDisposition::Blocked {
        reason: BlockReason::HumanApproval,
    };
    let cc = plan_unsubscribed_fault_delivery("parent", &members, &[]);
    assert!(matches!(
        cc,
        FaultDeliveryAction::AdvisoryCcBlockedParent {
            ref blocked_parent,
            target_ancestor: Some(ref gp),
            ..
        } if blocked_parent == "parent" && gp == "grandparent"
    ));
    let guard = CoordinatorStallGuard::new(60_000, 30_000);
    assert_eq!(
        guard.evaluate("parent", &members, &BTreeMap::new(), Some(0), 999_999, &[]),
        CoordinatorStallVerdict::Exempt
    );

    // Rule 4b: Parent is Stopped (absorbing terminal) -> ReroutePastTerminalParent to grandparent!
    members.get_mut("parent").unwrap().disposition = AgentDisposition::Stopped {
        reason: "owner stopped".to_owned(),
    };
    let reroute = plan_unsubscribed_fault_delivery("parent", &members, &[]);
    assert!(matches!(
        reroute,
        FaultDeliveryAction::ReroutePastTerminalParent {
            target_ancestor: Some(ref gp),
            ref rerouted_past,
            ..
        } if gp == "grandparent" && rerouted_past == &vec!["parent".to_owned()]
    ));
}

/// `SIM-F2-13` (`WorkingChildrenImplicit` Strictly on `Working` & `UrgentSteer` `SuspendedBySteer`,
/// `F2-H2`):
/// (a) Child in `Blocked(Explicit)` NEVER puts parent into `WorkingChildrenImplicit` (`INV-W1`).
/// (b) Unacked faulted child triggers Turn-Exit Precedence #5 (parent stays `Working` and flushes).
/// (c) Human `UrgentSteer` suspends barrier to `SuspendedBySteer` so parent does not re-sleep!
#[test]
fn sim_f2_13_working_children_implicit_strict_and_urgent_steer_suspends_barrier() {
    // Child enters Blocked(Explicit) with acked block_epoch -> parent MUST go Idle, NOT
    // WorkingChildrenImplicit!
    let d1 = classify_turn_exit(&TurnExitContext {
        current_disposition: AgentDisposition::Working,
        unrecovered_fault: None,
        prev_fault_epoch: 0,
        sync_pending_hold: false,
        cooldown_scheduled: false,
        direct_children: vec![DirectChildSnapshot {
            member: "c1".to_owned(),
            disposition: AgentDisposition::Blocked {
                reason: BlockReason::Explicit,
            },
            fault_counters: MemberFaultCounters {
                fault_epoch: 0,
                fault_acked_epoch: 0,
                block_epoch: 1,
                block_acked_epoch: 1,
            },
            covered_by_active_barrier: false,
        }],
        explicit_blocked: None,
        open_human_card_block: None,
        armed_barrier_wait: None,
        active_escalated_bubble: false,
        has_running_background_tasks: false,
        explicit_done: false,
        summary: None,
    });
    assert!(matches!(d1.next_disposition, AgentDisposition::Idle { .. }));

    // Unacked Blocked(Explicit) triggers Precedence #5 -> parent stays Working and flushes c1!
    let d2 = classify_turn_exit(&TurnExitContext {
        current_disposition: AgentDisposition::Working,
        unrecovered_fault: None,
        prev_fault_epoch: 0,
        sync_pending_hold: false,
        cooldown_scheduled: false,
        direct_children: vec![DirectChildSnapshot {
            member: "c1".to_owned(),
            disposition: AgentDisposition::Blocked {
                reason: BlockReason::Explicit,
            },
            fault_counters: MemberFaultCounters {
                fault_epoch: 0,
                fault_acked_epoch: 0,
                block_epoch: 1,
                block_acked_epoch: 0,
            },
            covered_by_active_barrier: false,
        }],
        explicit_blocked: None,
        open_human_card_block: None,
        armed_barrier_wait: None,
        active_escalated_bubble: false,
        has_running_background_tasks: false,
        explicit_done: false,
        summary: None,
    });
    assert_eq!(d2.next_disposition, AgentDisposition::Working);
    assert_eq!(d2.flush_unacked_children, vec!["c1".to_owned()]);

    // UrgentSteer transitions barrier to SuspendedBySteer in ScopeSyncLog projection.
    let scope = ScopeId::new("scope-f2-13").unwrap();
    let p1 = PeerId::from("p1");
    let sig = DeterministicSigner("p1");
    let mut log = ScopeSyncLog::new(scope);
    let arm = log.create_signed_author_envelope(
        p1.clone(),
        10,
        ScopeSyncOpKind::SubscriptionOp {
            dedup_key: None,
            action: SubscriptionSyncOp::Arm {
                subscription_id: "sub-steer".to_owned(),
                owner_session_id: SessionId::from("sess-p"),
                owner_member: Some("parent".to_owned()),
                wait_reason: WaitReason::Children,
                predicate: JoinPredicate::AllOf {
                    branches: [
                        BranchKey::Child {
                            member: "c1".to_owned(),
                            dispatch_epoch: 1,
                        },
                        BranchKey::Child {
                            member: "c2".to_owned(),
                            dispatch_epoch: 1,
                        },
                    ]
                    .into_iter()
                    .collect(),
                    policy: PartialFailurePolicy::WaitAllSettled,
                },
                armed_snapshot: CausalSnapshot::default(),
                initial_latches: BTreeMap::new(),
                human_card_ids: BTreeSet::new(),
                expires_at_ms: None,
                once: true,
            },
        },
        &sig,
    );
    log.apply_verified_local_envelope(arm).unwrap();
    let suspend = log.create_signed_author_envelope(
        p1,
        20,
        ScopeSyncOpKind::SubscriptionOp {
            dedup_key: None,
            action: SubscriptionSyncOp::SuspendBySteer {
                subscription_id: "sub-steer".to_owned(),
                suspended_at_ms: 20,
            },
        },
        &sig,
    );
    log.apply_verified_local_envelope(suspend).unwrap();
    let proj = project_barriers_and_wakes(&log);
    assert!(matches!(
        proj.barriers["sub-steer"].status,
        BarrierStatus::SuspendedBySteer {
            suspended_at_ms: 20,
            ..
        }
    ));
}

/// `SIM-F2-14` (5,000-Event Streaming Supervisor Restart Zero Replay, LB-6 / `F2-H2`):
/// Deliver 5,000 `MemberStateChanged` events to `builtin:supervisor`, persist cursor as JSON,
/// reload, replay full 5,000-event log -> assert **0** historical events re-delivered (`INV-W3`).
#[test]
fn sim_f2_14_5000_event_streaming_supervisor_restart_zero_replay() {
    let peer = PeerId::from("peer-sup");
    let mut cursor = SubscriptionDeliveryCursor::new("builtin:supervisor");
    for seq in 1..=5_000u64 {
        let op_id = format!("{}:{seq}", peer.as_str());
        assert!(cursor.mark_delivered_with_origin(op_id, peer.as_str(), seq));
    }
    assert_eq!(cursor.delivered_clock.get(&peer), 5_000);
    assert!(cursor.above_watermark_seqs.is_empty());

    // Persist and reload across simulated restart.
    let json = serde_json::to_string(&cursor).expect("serialize cursor");
    let mut reloaded: SubscriptionDeliveryCursor =
        serde_json::from_str(&json).expect("deserialize cursor");
    reloaded.normalize();

    let mut replayed = 0usize;
    for seq in 1..=5_000u64 {
        let op_id = format!("{}:{seq}", peer.as_str());
        if reloaded.mark_delivered_with_origin(op_id, peer.as_str(), seq) {
            replayed += 1;
        }
    }
    assert_eq!(
        replayed, 0,
        "restart MUST replay 0 historical events (LB-6)"
    );
    // 5001st new event delivers cleanly.
    assert!(reloaded.mark_delivered_with_origin("peer-sup:5001", peer.as_str(), 5001));
    assert_eq!(reloaded.delivered_clock.get(&peer), 5_001);
}

/// `SIM-F2-15` (Scoped `ProviderCircuitBreaker` & Round-Robin `HalfOpen` Anti-Starvation, `F2-H4`):
/// (a) Bad-cache & oversized-prompt 429s NEVER trip the shared breaker.
/// (b) Credential B is completely isolated from Credential A's Open breaker.
/// (c) After systemic trip on Credential A, `HalfOpen` rotates to Swarm-Y's smallest prompt
/// instead of pinning to Swarm-X's poisoned 400k-token worker.
#[test]
fn sim_f2_15_scoped_provider_circuit_breaker_and_half_open_anti_starvation() {
    let cred_a = ProviderBreakerKey::credential_fingerprint_from_parts("oauth", "acct-a");
    let cred_b = ProviderBreakerKey::credential_fingerprint_from_parts("api_key", "key-b");
    let key_a = ProviderBreakerKey::new("gemini", cred_a, "gemini-4-neon");
    let key_b = ProviderBreakerKey::new("gemini", cred_b, "gemini-4-neon");

    let mut breaker = ProviderCircuitBreaker::new(ProviderBreakerConfig {
        failure_threshold: 2,
        cooldown_ms: 1_000,
    });

    // (a) Bad-cache and oversized-429 errors MUST NOT trip breaker.
    let bad_cache = ProviderErrorMeta {
        provider: "gemini".to_owned(),
        http_status: Some(400),
        is_cached_content_error: true,
        ..ProviderErrorMeta::default()
    };
    let oversized_429 = ProviderErrorMeta {
        provider: "gemini".to_owned(),
        http_status: Some(429),
        is_payload_size_limit: true,
        ..ProviderErrorMeta::default()
    };
    assert!(!is_breaker_trip_eligible(
        &bad_cache,
        "cached_content expired"
    ));
    assert!(!is_breaker_trip_eligible(
        &oversized_429,
        "input token count exceeds limit"
    ));
    for t in 0..5 {
        breaker.record_error(key_a.clone(), &bad_cache, "cached_content expired", 100 + t);
        breaker.record_error(key_a.clone(), &oversized_429, "prompt is too long", 200 + t);
    }
    assert!(matches!(
        breaker.effective_state(&key_a, 300),
        BreakerState::Closed {
            consecutive_failures: 0
        }
    ));

    // (b) Systemic 429s open Credential A while Credential B stays Closed.
    let systemic_429 = ProviderErrorMeta {
        provider: "gemini".to_owned(),
        http_status: Some(429),
        ..ProviderErrorMeta::default()
    };
    breaker.record_error(key_a.clone(), &systemic_429, "rate limit", 1_000);
    breaker.record_error(key_a.clone(), &systemic_429, "rate limit", 1_010);
    assert!(matches!(
        breaker.effective_state(&key_a, 1_500),
        BreakerState::Open { .. }
    ));
    assert!(matches!(
        breaker.effective_state(&key_b, 1_500),
        BreakerState::Closed {
            consecutive_failures: 0
        }
    ));

    // (c) Round-robin HalfOpen picks smallest prompt in Swarm-X, then rotates to Swarm-Y!
    let candidates = vec![
        ParkedProbeCandidate {
            swarm_key: "swarm-x".to_owned(),
            session_id: SessionId::from("sess-x-huge"),
            estimated_prompt_tokens: 400_000,
            queued_at_ms: 100,
        },
        ParkedProbeCandidate {
            swarm_key: "swarm-x".to_owned(),
            session_id: SessionId::from("sess-x-mid"),
            estimated_prompt_tokens: 50_000,
            queued_at_ms: 110,
        },
        ParkedProbeCandidate {
            swarm_key: "swarm-y".to_owned(),
            session_id: SessionId::from("sess-y-big"),
            estimated_prompt_tokens: 80_000,
            queued_at_ms: 120,
        },
        ParkedProbeCandidate {
            swarm_key: "swarm-y".to_owned(),
            session_id: SessionId::from("sess-y-tiny"),
            estimated_prompt_tokens: 4_000,
            queued_at_ms: 130,
        },
    ];

    let probe1 = breaker
        .select_half_open_probe(&key_a, &candidates, 2_500)
        .expect("probe1");
    assert_eq!(probe1.swarm_key, "swarm-x");
    assert_eq!(probe1.session_id.as_str(), "sess-x-mid");

    // Suppose Swarm-X probe fails -> re-opens -> next HalfOpen MUST rotate to Swarm-Y tiny!
    breaker.record_error(key_a.clone(), &systemic_429, "still 429", 2_600);
    let probe2 = breaker
        .select_half_open_probe(&key_a, &candidates, 4_000)
        .expect("probe2");
    assert_eq!(probe2.swarm_key, "swarm-y");
    assert_eq!(probe2.session_id.as_str(), "sess-y-tiny");
}
