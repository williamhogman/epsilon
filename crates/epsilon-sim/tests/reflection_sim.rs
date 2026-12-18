//! Deterministic simulation suite for ADR 0021 Wave 2 Area 2B (`OPP-09` + scouts-next #6,
//! `[D79]`, `[D82]`, `[D85]`, `PR-01`, `PR-02`, `PR-08`):
//! 1. Causal anti-recursion: direct self-loop (`A -> A`), indirect cycles (`A -> B -> A`,
//!    `A -> B -> C -> A`), server-side `no_recurse_inherited` propagation defeating child `bash`
//!    flag-stripping across simulated restarts, and `wake_depth` cap enforcement.
//! 2. Offline partition sync convergence: two partitioned peers emitting `SessionCompleted`,
//!    `AnomalyDetected`, and `ScheduleFired` Board events converge to identical canonical
//!    `(lamport_ts, origin_peer, op_id)` order on shuffled/duplicate merge while durable
//!    `delivered_op_ids` cursors trigger `builtin:self-reflect` exactly once per unique causal
//!    event across restarts (zero duplicates, zero drops).
//! 3. Dedup, cooldown, outcome verification, synthesis gate, and calibration deterministic replay
//!    across simulated `FakeFs` restarts with printed seed (`PR-01`).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_core::reflection::{
    BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID, BoardEventSubscription, CausalProvenanceRegistry,
    CausalWakeRejection, DEFAULT_CALIBRATION_MIN_SAMPLES, DEFAULT_DEFECT_COOLDOWN_MS,
    DEFAULT_MAX_CAUSAL_WAKE_DEPTH, DefectSuppressionReason, ReflectionBoardEvent,
    ReflectionBoardLog, SubscriptionDeliveryCursor, SubscriptionMatchOutcome, TBD_MEASURE_FIRST,
    calibrate_telemetry, check_defect_suppression, drain_subscription_events, evaluate_causal_wake,
    evaluate_synthesis_gate, is_synthesis_trigger_id, match_and_advance_subscription,
    normalize_defect_key, should_reflect, synthesis_schedule_trigger_id,
    verify_reflection_outcomes,
};
use epsilon_core::{Clock, WorkspaceFs};
use epsilon_proto::reflection::OutcomeVerificationStatus;
use epsilon_proto::{
    BoardEventKind, CausalProvenance, ProjectSlug, ReflectionFinding, ReflectionPolicy,
    ReflectionRecord, ReflectionStatus, ReflectionTarget, SessionId, SessionMetrics,
    SessionOutcome,
};
use epsilon_sim::{FakeFs, VirtualClock};
use rand::SeedableRng;
use rand::seq::SliceRandom;
use rand_chacha::ChaCha8Rng;

#[allow(clippy::too_many_arguments)]
fn sample_metrics(
    sid: &str,
    project: &str,
    recorded_at_ms: u64,
    turns: u32,
    tool_calls: u32,
    tool_errors: u32,
    sleep_calls: u32,
    cache_hit_ratio: f64,
    wall_ms: u64,
) -> SessionMetrics {
    let prompt_tokens = 25_000u64;
    let cached_tokens = if cache_hit_ratio.is_finite() {
        ((prompt_tokens as f64) * cache_hit_ratio.clamp(0.0, 1.0)) as u64
    } else {
        0
    };
    SessionMetrics {
        session_id: SessionId::from(sid),
        project: Some(ProjectSlug::from(project)),
        swarm_id: None,
        agent_name: Some("worker".to_owned()),
        recorded_at_ms,
        turns,
        tool_calls,
        tool_errors,
        repeated_failed_cmds: u32::from(tool_errors >= 2),
        cache_hit_ratio,
        sleep_calls,
        compactions: 0,
        prompt_tokens,
        cached_tokens,
        output_tokens: 400,
        total_tokens: prompt_tokens + 400,
        wall_ms,
        outcome: if tool_errors >= 3 {
            SessionOutcome::Error
        } else {
            SessionOutcome::Completed
        },
    }
}

#[tokio::test]
async fn causal_anti_recursion_direct_indirect_flag_stripping_and_depth_cap() {
    let seed: u64 = 0x5EED_0021_0901;
    let fs = FakeFs::new();

    // 1. Direct self-loop: A -> A
    let root_a = evaluate_causal_wake(None, "agent:alpha", false, DEFAULT_MAX_CAUSAL_WAKE_DEPTH)
        .expect("root alpha wake");
    assert_eq!(root_a.wake_depth, 0);
    assert_eq!(
        evaluate_causal_wake(
            Some(&root_a),
            "agent:alpha",
            false,
            DEFAULT_MAX_CAUSAL_WAKE_DEPTH
        ),
        Err(CausalWakeRejection::CycleDetected {
            trigger_id: "agent:alpha".to_owned(),
            causation_chain: vec!["agent:alpha".to_owned()],
        }),
        "seed={seed:#x}: direct self-loop A -> A must fail closed"
    );

    // 2. Indirect cycles: A -> B -> A and A -> B -> C -> A
    let wake_b = evaluate_causal_wake(
        Some(&root_a),
        "agent:beta",
        false,
        DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
    )
    .expect("A -> B");
    assert_eq!(wake_b.wake_depth, 1);
    assert_eq!(
        evaluate_causal_wake(
            Some(&wake_b),
            "agent:alpha",
            false,
            DEFAULT_MAX_CAUSAL_WAKE_DEPTH
        ),
        Err(CausalWakeRejection::CycleDetected {
            trigger_id: "agent:alpha".to_owned(),
            causation_chain: vec!["agent:alpha".to_owned(), "agent:beta".to_owned()],
        }),
        "seed={seed:#x}: indirect cycle A -> B -> A must fail closed"
    );

    let wake_c = evaluate_causal_wake(
        Some(&wake_b),
        "agent:gamma",
        false,
        DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
    )
    .expect("A -> B -> C");
    assert_eq!(wake_c.wake_depth, 2);
    assert_eq!(
        evaluate_causal_wake(
            Some(&wake_c),
            "agent:alpha",
            false,
            DEFAULT_MAX_CAUSAL_WAKE_DEPTH
        ),
        Err(CausalWakeRejection::CycleDetected {
            trigger_id: "agent:alpha".to_owned(),
            causation_chain: vec![
                "agent:alpha".to_owned(),
                "agent:beta".to_owned(),
                "agent:gamma".to_owned(),
            ],
        }),
        "seed={seed:#x}: indirect 3-hop cycle A -> B -> C -> A must fail closed"
    );

    // 3. Wake depth cap enforcement (`DEFAULT_MAX_CAUSAL_WAKE_DEPTH = 4`)
    let wake_d = evaluate_causal_wake(
        Some(&wake_c),
        "agent:delta",
        false,
        DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
    )
    .expect("depth 3");
    let wake_e = evaluate_causal_wake(
        Some(&wake_d),
        "agent:epsilon",
        false,
        DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
    )
    .expect("depth 4 (at cap)");
    assert_eq!(wake_e.wake_depth, DEFAULT_MAX_CAUSAL_WAKE_DEPTH);
    assert_eq!(
        evaluate_causal_wake(
            Some(&wake_e),
            "agent:zeta",
            false,
            DEFAULT_MAX_CAUSAL_WAKE_DEPTH
        ),
        Err(CausalWakeRejection::WakeDepthExceeded {
            wake_depth: DEFAULT_MAX_CAUSAL_WAKE_DEPTH + 1,
            max_wake_depth: DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
        }),
        "seed={seed:#x}: exceeding wake_depth cap must fail closed"
    );

    // Empty trigger ID fails closed.
    assert_eq!(
        evaluate_causal_wake(None, "   ", false, DEFAULT_MAX_CAUSAL_WAKE_DEPTH),
        Err(CausalWakeRejection::EmptyTriggerId)
    );

    // 4. `no_recurse_inherited` propagation across child `bash` flag-stripping + simulated restart.
    let sub = BoardEventSubscription::builtin_self_reflect();
    let mut cursor = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
    let root_ev = ReflectionBoardEvent {
        op_id: "ev-anom-root".to_owned(),
        lamport_ts: 1,
        origin_peer: "peer-a".to_owned(),
        emitted_at_ms: 10_000,
        kind: BoardEventKind::AnomalyDetected,
        project: Some(ProjectSlug::from("epsilon")),
        swarm_id: None,
        source_session_id: Some(SessionId::from("sess-worker-1")),
        schedule_id: None,
        reasons: vec!["sleep_calls=1".to_owned()],
        metrics: None,
        provenance: CausalProvenance::default(),
    };
    let reflector_prov = match match_and_advance_subscription(&sub, &mut cursor, &root_ev) {
        SubscriptionMatchOutcome::Deliver {
            child_provenance, ..
        } => child_provenance,
        other => panic!("seed={seed:#x}: expected Deliver for root anomaly, got {other:?}"),
    };
    assert!(reflector_prov.no_recurse_inherited);
    assert_eq!(reflector_prov.wake_depth, 1);

    let mut reg = CausalProvenanceRegistry::default();
    let refl_sid = SessionId::from("refl_sess_sim_1");
    reg.register(refl_sid.clone(), reflector_prov);

    // Child #1 spawned via `bash` stripping flags (`client_requested_no_recurse = false`).
    let child1_sid = SessionId::from("child_bash_stripped_1");
    let child1_prov =
        reg.register_child_from_parent(&refl_sid, child1_sid.clone(), "bash:child-1", false);
    assert!(child1_prov.no_recurse_inherited);
    assert_eq!(child1_prov.wake_depth, 2);

    // Persist registry to FakeFs and reload to simulate daemon restart.
    let reg_json = serde_json::to_string(&reg).expect("serialize registry");
    fs.write_bytes(
        "/sim/telemetry/session_provenance.json",
        reg_json.as_bytes(),
    )
    .await
    .expect("persist provenance");
    let reloaded_bytes = fs
        .read_bytes("/sim/telemetry/session_provenance.json")
        .await
        .expect("reload provenance");
    let mut reloaded_reg: CausalProvenanceRegistry =
        serde_json::from_slice(&reloaded_bytes).expect("deserialize registry");
    reloaded_reg.normalize();

    // Grandchild #2 spawned after restart ALSO attempts flag-stripping (`false`).
    let child2_sid = SessionId::from("grandchild_bash_stripped_2");
    let child2_prov = reloaded_reg.register_child_from_parent(
        &child1_sid,
        child2_sid.clone(),
        "bash:grandchild-2",
        false,
    );
    assert!(
        child2_prov.no_recurse_inherited,
        "seed={seed:#x}: grandchild after restart must retain no_recurse_inherited"
    );
    assert_eq!(child2_prov.wake_depth, 3);
    assert!(child2_prov.has_cycle(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID));

    // Even under `ReflectionPolicy::Always` with severe anomalies, `should_reflect` and
    // `match_and_advance_subscription` MUST block wake-up fail-closed!
    let noisy = sample_metrics(
        "grandchild_bash_stripped_2",
        "epsilon",
        20_000,
        5,
        10,
        5,
        2,
        0.2,
        5_000,
    );
    let decision = should_reflect(&noisy, ReflectionPolicy::Always, Some(&child2_prov));
    assert!(!decision.should_reflect);
    assert_eq!(decision.reasons, vec!["causal_no_recurse_inherited"]);

    let recursive_ev = ReflectionBoardEvent {
        op_id: "ev-recursive-attempt".to_owned(),
        lamport_ts: 2,
        origin_peer: "peer-a".to_owned(),
        emitted_at_ms: 20_000,
        kind: BoardEventKind::AnomalyDetected,
        project: Some(ProjectSlug::from("epsilon")),
        swarm_id: None,
        source_session_id: Some(child2_sid),
        schedule_id: None,
        reasons: vec!["tool_errors=5".to_owned()],
        metrics: Some(noisy),
        provenance: child2_prov,
    };
    assert_eq!(
        match_and_advance_subscription(&sub, &mut cursor, &recursive_ev),
        SubscriptionMatchOutcome::CausalBlocked {
            op_id: "ev-recursive-attempt".to_owned(),
            rejection: CausalWakeRejection::NoRecurseInherited {
                root_trigger_id: "ev-anom-root".to_owned(),
            },
        },
        "seed={seed:#x}: recursive event from flag-stripped grandchild must be CausalBlocked"
    );
}

#[tokio::test]
async fn offline_partition_sync_convergence_and_exact_once_delivery_across_restarts() {
    let seed: u64 = 0x5EED_0021_0902;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let fs = FakeFs::new();
    let sub = BoardEventSubscription::builtin_self_reflect();

    let mut log_a = ReflectionBoardLog::new();
    let mut log_b = ReflectionBoardLog::new();
    let mut expected_deliverable_ops: BTreeSet<String> = BTreeSet::new();

    // Two peers emit events while partitioned.
    let kinds_a = [
        BoardEventKind::SessionCompleted,
        BoardEventKind::AnomalyDetected,
        BoardEventKind::ScheduleFired,
        BoardEventKind::StallDetected, // non-matching filter
        BoardEventKind::AnomalyDetected,
        BoardEventKind::SessionCompleted,
    ];
    for (idx, &kind) in kinds_a.iter().enumerate() {
        let ts = log_a.next_lamport_ts();
        let op_id = format!("op-alpha-{idx}");
        let is_blocked_recursive = idx == 4;
        let provenance = if is_blocked_recursive {
            CausalProvenance {
                root_trigger_id: "ev-parent-refl".to_owned(),
                causation_chain: vec![
                    "ev-parent-refl".to_owned(),
                    BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID.to_owned(),
                ],
                wake_depth: 1,
                no_recurse_inherited: true,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            }
        } else {
            CausalProvenance::default()
        };
        if matches!(
            kind,
            BoardEventKind::SessionCompleted
                | BoardEventKind::AnomalyDetected
                | BoardEventKind::ScheduleFired
        ) && !is_blocked_recursive
        {
            expected_deliverable_ops.insert(op_id.clone());
        }
        log_a.insert(ReflectionBoardEvent {
            op_id,
            lamport_ts: ts,
            origin_peer: "peer-alpha".to_owned(),
            emitted_at_ms: 10_000 + (idx as u64) * 500,
            kind,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: (kind != BoardEventKind::ScheduleFired)
                .then(|| SessionId::from(format!("sess-a-{idx}"))),
            schedule_id: (kind == BoardEventKind::ScheduleFired).then(|| "sched-a".to_owned()),
            reasons: vec![],
            metrics: None,
            provenance,
        });
    }

    let kinds_b = [
        BoardEventKind::AnomalyDetected,
        BoardEventKind::LeaseGranted, // non-matching filter
        BoardEventKind::ScheduleFired,
        BoardEventKind::SessionCompleted,
        BoardEventKind::AnomalyDetected,
    ];
    for (idx, &kind) in kinds_b.iter().enumerate() {
        let ts = log_b.next_lamport_ts();
        let op_id = format!("op-beta-{idx}");
        if matches!(
            kind,
            BoardEventKind::SessionCompleted
                | BoardEventKind::AnomalyDetected
                | BoardEventKind::ScheduleFired
        ) {
            expected_deliverable_ops.insert(op_id.clone());
        }
        log_b.insert(ReflectionBoardEvent {
            op_id,
            lamport_ts: ts,
            origin_peer: "peer-beta".to_owned(),
            emitted_at_ms: 10_200 + (idx as u64) * 400,
            kind,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: (kind != BoardEventKind::ScheduleFired)
                .then(|| SessionId::from(format!("sess-b-{idx}"))),
            schedule_id: (kind == BoardEventKind::ScheduleFired).then(|| "sched-b".to_owned()),
            reasons: vec![],
            metrics: None,
            provenance: CausalProvenance::default(),
        });
    }

    // Peer Alpha processes its local partition events BEFORE reconnect and persists cursor.
    let mut cursor_a = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
    let mut delivered_a_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (ev, prov) in drain_subscription_events(&sub, &mut cursor_a, &log_a) {
        assert!(prov.no_recurse_inherited);
        *delivered_a_counts.entry(ev.op_id).or_insert(0) += 1;
    }
    assert_eq!(
        delivered_a_counts.len(),
        4,
        "seed={seed:#x}: peer-alpha local valid events"
    );

    // Simulate Peer Alpha restart: persist & reload `cursor_a` via FakeFs.
    let cursor_a_json = serde_json::to_string(&cursor_a).expect("serialize cursor_a");
    fs.write_bytes(
        "/sim/peer-a/subscription_cursors.json",
        cursor_a_json.as_bytes(),
    )
    .await
    .expect("write cursor_a");
    let reloaded_bytes = fs
        .read_bytes("/sim/peer-a/subscription_cursors.json")
        .await
        .expect("read cursor_a");
    let mut cursor_a: SubscriptionDeliveryCursor =
        serde_json::from_slice(&reloaded_bytes).expect("deserialize cursor_a");
    cursor_a.normalize();

    // Partition heals: build shuffled + duplicated sync envelopes in both directions.
    let mut b_to_a = log_b.canonical_events();
    b_to_a.extend(log_b.canonical_events()); // duplicate replay
    b_to_a.extend(log_a.canonical_events()); // echoed local events
    b_to_a.shuffle(&mut rng);

    let mut a_to_b = log_a.canonical_events();
    a_to_b.extend(log_a.canonical_events()); // duplicate replay
    a_to_b.shuffle(&mut rng);

    log_a.merge(b_to_a);
    log_b.merge(a_to_b);

    // Deterministic convergence: both peers have identical canonical `(lamport_ts, origin_peer, op_id)` order!
    assert_eq!(
        log_a.canonical_events(),
        log_b.canonical_events(),
        "seed={seed:#x}: partitioned peers must converge to bit-identical canonical Board event logs"
    );

    // Peer Alpha drains merged log after restart -> only unseen Peer Beta events fire!
    for (ev, prov) in drain_subscription_events(&sub, &mut cursor_a, &log_a) {
        assert!(prov.no_recurse_inherited);
        *delivered_a_counts.entry(ev.op_id).or_insert(0) += 1;
    }

    // Peer Beta drains merged log from fresh cursor.
    let mut cursor_b = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
    let mut delivered_b_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (ev, prov) in drain_subscription_events(&sub, &mut cursor_b, &log_b) {
        assert!(prov.no_recurse_inherited);
        *delivered_b_counts.entry(ev.op_id).or_insert(0) += 1;
    }

    // Both peers delivered EVERY unique valid event EXACTLY ONCE (no duplicates, no drops).
    let expected_counts: BTreeMap<String, usize> = expected_deliverable_ops
        .iter()
        .map(|op| (op.clone(), 1usize))
        .collect();
    assert_eq!(
        delivered_a_counts, expected_counts,
        "seed={seed:#x}: peer-alpha must trigger once per unique causal event across partition & restart"
    );
    assert_eq!(
        delivered_b_counts, expected_counts,
        "seed={seed:#x}: peer-beta must trigger once per unique causal event after merge"
    );

    // Re-draining after another simulated restart yields strictly ZERO new triggers.
    let again_a = drain_subscription_events(&sub, &mut cursor_a, &log_a);
    let again_b = drain_subscription_events(&sub, &mut cursor_b, &log_b);
    assert!(
        again_a.is_empty(),
        "seed={seed:#x}: zero replay duplicates on peer-a"
    );
    assert!(
        again_b.is_empty(),
        "seed={seed:#x}: zero replay duplicates on peer-b"
    );
}

async fn run_dedup_cooldown_replay_trace(seed: u64) -> String {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let clock = VirtualClock::new(1_000_000);
    let fs = FakeFs::new();

    let mut sessions: Vec<SessionMetrics> = Vec::new();
    let mut reflections: Vec<ReflectionRecord> = Vec::new();
    let mut open_cards: BTreeSet<String> = BTreeSet::new();
    let mut trace_lines: Vec<String> = Vec::new();

    let finding_patch = ReflectionFinding {
        category: "harness_bug".to_owned(),
        summary: "Patch CLI strips trailing newline".to_owned(),
        evidence: "ent-4: exit_code=2".to_owned(),
        target: ReflectionTarget::Coordinator,
        proposed_fix: Some("Preserve exact EOF newline".to_owned()),
        defect_key: None,
        card_id: Some("card-sim-1".to_owned()),
        resolved_by_commit: None,
        resolved_at_ms: None,
        recurrence_count: 0,
    };
    let defect_key = normalize_defect_key(&finding_patch);

    // Step 1: Emit initial defect + open card.
    let t1 = clock.now_ms();
    sessions.push(sample_metrics(
        "sess-sim-1",
        "epsilon",
        t1,
        3,
        6,
        3,
        0,
        0.82,
        9_000,
    ));
    open_cards.insert("card-sim-1".to_owned());
    reflections.push(ReflectionRecord {
        reflection_id: "refl-sim-1".to_owned(),
        source_session_id: SessionId::from("sess-sim-1"),
        reflector_session_id: Some(SessionId::from("refl_sess_1")),
        project: Some(ProjectSlug::from("epsilon")),
        swarm_id: None,
        recorded_at_ms: t1 + 100,
        status: ReflectionStatus::DefectsFound,
        summary: "Observed patch CLI bug".to_owned(),
        findings: vec![finding_patch.clone()],
        emitted_card_ids: vec!["card-sim-1".to_owned()],
        suppressed_defect_keys: vec![],
        resolved_by_commit: None,
        resolved_at_ms: None,
        recurrence_count: 0,
    });

    // Step 2: Persist to FakeFs & reload (simulated restart), then check open-card dedup.
    let refl_json = serde_json::to_string(&reflections).expect("serialize reflections");
    fs.write_bytes("/sim/telemetry/reflections.json", refl_json.as_bytes())
        .await
        .expect("write reflections");
    let reloaded_refls: Vec<ReflectionRecord> = serde_json::from_slice(
        &fs.read_bytes("/sim/telemetry/reflections.json")
            .await
            .expect("read reflections"),
    )
    .expect("deserialize reflections");
    reflections = reloaded_refls;

    clock.advance(60_000);
    let sup_open = check_defect_suppression(
        &defect_key,
        &reflections,
        &open_cards,
        clock.now_ms(),
        DEFAULT_DEFECT_COOLDOWN_MS,
    );
    assert_eq!(
        sup_open,
        Some(DefectSuppressionReason::OpenCard {
            card_id: "card-sim-1".to_owned()
        }),
        "seed={seed:#x}: open card must suppress duplicate emission across restart"
    );
    trace_lines.push(format!("step2_sup={sup_open:?}"));

    // Step 3: Resolve card + mark defect resolved -> cooldown suppresses re-emission before expiry.
    open_cards.remove("card-sim-1");
    let resolved_at = clock.now_ms();
    reflections[0].resolved_at_ms = Some(resolved_at);
    reflections[0].resolved_by_commit = Some("abc1234".to_owned());
    reflections[0].findings[0].resolved_at_ms = Some(resolved_at);
    reflections[0].findings[0].resolved_by_commit = Some("abc1234".to_owned());

    clock.advance(DEFAULT_DEFECT_COOLDOWN_MS / 2);
    let sup_cool = check_defect_suppression(
        &defect_key,
        &reflections,
        &open_cards,
        clock.now_ms(),
        DEFAULT_DEFECT_COOLDOWN_MS,
    );
    assert_eq!(
        sup_cool,
        Some(DefectSuppressionReason::CooldownActive {
            resolved_at_ms: resolved_at,
            cooldown_until_ms: resolved_at + DEFAULT_DEFECT_COOLDOWN_MS,
        }),
        "seed={seed:#x}: active post-fix cooldown must suppress re-emission"
    );
    trace_lines.push(format!("step3_sup={sup_cool:?}"));

    // Step 4: Clean post-fix sessions -> verified_non_recurring + calibration quantiles.
    let mut ids: Vec<u64> = (2..=11).collect();
    ids.shuffle(&mut rng);
    for idx in ids {
        clock.advance(10_000);
        sessions.push(sample_metrics(
            &format!("sess-sim-{idx}"),
            "epsilon",
            clock.now_ms(),
            2,
            10,
            u32::from(idx == 11),
            0,
            0.80 + (idx as f64) * 0.01,
            idx * 2_000,
        ));
    }

    let verified = verify_reflection_outcomes(&reflections, &sessions);
    assert_eq!(verified.verified_non_recurring, 1);
    assert_eq!(verified.recurred_defects, 0);
    assert_eq!(
        verified.outcomes[0].status,
        OutcomeVerificationStatus::VerifiedNonRecurring
    );
    trace_lines.push(format!(
        "step4_verified={} post_fix={}",
        verified.verified_non_recurring, verified.outcomes[0].post_fix_sessions
    ));

    // Step 5: Advance past cooldown expiry -> suppression clears, recurrence allowed & tracked.
    clock.advance(DEFAULT_DEFECT_COOLDOWN_MS);
    let after_cool = check_defect_suppression(
        &defect_key,
        &reflections,
        &open_cards,
        clock.now_ms(),
        DEFAULT_DEFECT_COOLDOWN_MS,
    );
    assert_eq!(
        after_cool, None,
        "seed={seed:#x}: cooldown must expire cleanly"
    );

    // Step 6: Verify synthesis gate ignores both canonical ScheduleFired trigger ID and legacy ID.
    let canonical_sched_id = synthesis_schedule_trigger_id("sched-sim", clock.now_ms());
    assert!(is_synthesis_trigger_id(&canonical_sched_id));
    assert!(is_synthesis_trigger_id("sys-reflection-synthesis"));
    let mut synth_rec = reflections[0].clone();
    synth_rec.reflection_id = "refl-synth-1".to_owned();
    synth_rec.source_session_id = SessionId::from(canonical_sched_id);
    synth_rec.recorded_at_ms = clock.now_ms() + 1_000;
    synth_rec.resolved_at_ms = None;
    synth_rec.findings[0].resolved_at_ms = None;
    let gate = evaluate_synthesis_gate(&[], &[synth_rec], clock.now_ms());
    assert!(!gate.should_synthesize);
    assert_eq!(gate.status, ReflectionStatus::NothingNotable);

    // Step 7: Pure Layer-2 zero-token calibration over the 11 unique sessions.
    let cal = calibrate_telemetry(&sessions, DEFAULT_CALIBRATION_MIN_SAMPLES);
    assert!(cal.sufficient_samples);
    assert_eq!(cal.total_unique_sessions, 11);
    assert_eq!(cal.bash_duration_status, TBD_MEASURE_FIRST);
    let ttl = cal
        .recommendations
        .iter()
        .find(|r| r.metric == "lease_ttl_ms")
        .expect("lease_ttl_ms recommendation");
    assert_eq!(ttl.status, "calibrated");
    assert!(ttl.recommended_value.is_some());
    trace_lines.push(format!(
        "step7_cal_p50={:?}_p99={:?}_ttl={:?}",
        cal.turn_duration_ms.p50_ms, cal.turn_duration_ms.p99_ms, ttl.recommended_value
    ));

    trace_lines.join("\n")
}

#[tokio::test]
async fn deterministic_dedup_cooldown_outcome_verification_and_calibration_replay() {
    let seed: u64 = 0x5EED_0021_0906;
    let run1 = run_dedup_cooldown_replay_trace(seed).await;
    let run2 = run_dedup_cooldown_replay_trace(seed).await;
    assert_eq!(
        run1, run2,
        "seed={seed:#x}: deterministic replay must produce bit-for-bit identical trace"
    );
}

#[tokio::test]
async fn reflection_high_volume_partition_merge_over_4096_events_zero_replay_storm() {
    let seed: u64 = 0x5EED_0021_4097;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let fs = FakeFs::new();
    let sub = BoardEventSubscription::builtin_self_reflect();

    let mut log_a = ReflectionBoardLog::new();
    let mut log_b = ReflectionBoardLog::new();

    // Peer Alpha emits 5,000 events (>4096 cap) while partitioned from Peer Beta.
    for i in 1..=5_000u64 {
        let ts = log_a.next_lamport_ts();
        log_a.insert(ReflectionBoardEvent {
            op_id: format!("op-alpha-{i:05}"),
            lamport_ts: ts,
            origin_peer: "peer-alpha".to_owned(),
            emitted_at_ms: 10_000 + i,
            kind: BoardEventKind::SessionCompleted,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: Some(SessionId::from(format!("sess-a-{i:05}"))),
            schedule_id: None,
            reasons: vec![],
            metrics: None,
            provenance: CausalProvenance::default(),
        });
    }

    // Peer Beta emits 40 events with LOWER lamport_ts (1..=40) while offline.
    for i in 1..=40u64 {
        let ts = log_b.next_lamport_ts();
        log_b.insert(ReflectionBoardEvent {
            op_id: format!("op-beta-{i:05}"),
            lamport_ts: ts,
            origin_peer: "peer-beta".to_owned(),
            emitted_at_ms: 10_100 + i,
            kind: BoardEventKind::AnomalyDetected,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: Some(SessionId::from(format!("sess-b-{i:05}"))),
            schedule_id: None,
            reasons: vec![],
            metrics: None,
            provenance: CausalProvenance::default(),
        });
    }

    // Peer Alpha delivers all 5,000 local events, persists cursor via FakeFs, and restarts.
    let mut cursor_a = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
    let initial_a = drain_subscription_events(&sub, &mut cursor_a, &log_a);
    assert_eq!(initial_a.len(), 5_000);

    let persisted = serde_json::to_vec(&cursor_a).expect("serialize cursor_a");
    fs.write_bytes("/sim/high-vol/cursor_a.json", &persisted)
        .await
        .expect("write cursor_a");
    let reloaded_bytes = fs
        .read_bytes("/sim/high-vol/cursor_a.json")
        .await
        .expect("read cursor_a");
    let mut cursor_a: SubscriptionDeliveryCursor =
        serde_json::from_slice(&reloaded_bytes).expect("deserialize cursor_a");
    cursor_a.normalize();

    // Partition heals with shuffled + duplicated sync envelopes.
    let mut incoming = log_b.canonical_events();
    incoming.extend(log_b.canonical_events());
    incoming.extend(log_a.canonical_events().into_iter().take(500));
    incoming.shuffle(&mut rng);
    log_a.merge(incoming);

    // Re-draining merged 5,040-event log delivers ONLY the 40 unseen Peer Beta events (ZERO replays).
    let post_merge = drain_subscription_events(&sub, &mut cursor_a, &log_a);
    assert_eq!(
        post_merge.len(),
        40,
        "seed={seed:#x}: only the 40 unseen peer-beta events should fire after >4096 compaction"
    );
    assert!(
        post_merge
            .iter()
            .all(|(ev, _)| ev.origin_peer == "peer-beta"),
        "seed={seed:#x}: zero historical peer-alpha events may replay"
    );

    // Another simulated restart + full log re-scan yields strictly ZERO deliveries.
    let persisted2 = serde_json::to_vec(&cursor_a).expect("serialize cursor_a 2");
    fs.write_bytes("/sim/high-vol/cursor_a.json", &persisted2)
        .await
        .expect("write cursor_a 2");
    let reloaded_bytes2 = fs
        .read_bytes("/sim/high-vol/cursor_a.json")
        .await
        .expect("read cursor_a 2");
    let mut cursor_a: SubscriptionDeliveryCursor =
        serde_json::from_slice(&reloaded_bytes2).expect("deserialize cursor_a 2");
    cursor_a.normalize();
    assert!(
        drain_subscription_events(&sub, &mut cursor_a, &log_a).is_empty(),
        "seed={seed:#x}: second restart must yield zero replays"
    );
}
